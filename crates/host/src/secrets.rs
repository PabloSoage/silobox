//! Names and passwords for registries, in a file that only the user who runs silobox can read.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufRead, IsTerminal, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
use serde::{Deserialize, Serialize};

/// A name and its password.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Credentials {
    /// The name.
    pub user: String,
    /// The password, or a token used as one.
    pub password: String,
}

type All = BTreeMap<String, Credentials>;

fn place() -> io::Result<PathBuf> {
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(base) if Path::new(&base).is_absolute() => PathBuf::from(base),
        _ => {
            let home =
                std::env::var_os("HOME").ok_or_else(|| io::Error::other("HOME is not set"))?;
            Path::new(&home).join(".config")
        }
    };
    Ok(base.join("silobox").join("credentials.json"))
}

fn read(path: &Path) -> io::Result<All> {
    let text = match fs::read(path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(All::new()),
        Err(e) => return Err(e),
    };
    if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
        let why = format!("{} can be read by others: chmod 600 it", path.display());
        return Err(io::Error::other(why));
    }
    Ok(serde_json::from_slice(&text)?)
}

/// Changes them, one silobox at a time. Nobody ever finds half of the file.
fn change<T>(path: &Path, f: impl FnOnce(&mut All) -> T) -> io::Result<T> {
    let folder = path.parent().unwrap_or(Path::new("/"));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)?;
    let lock = File::create(folder.join("credentials.lock"))?;
    lock.lock()?;
    let mut all = read(path)?;
    let out = f(&mut all);
    let next = path.with_extension("new");
    let _ = fs::remove_file(&next);
    let mut options = File::options();
    let mut file = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&next)?;
    file.write_all(&serde_json::to_vec_pretty(&all)?)?;
    file.sync_all()?;
    fs::rename(&next, path)?;
    Ok(out)
}

impl Credentials {
    /// Keeps them for `registry`, in the place of others.
    pub fn save(&self, registry: &str) -> io::Result<()> {
        change(&place()?, |all| {
            all.insert(registry.to_owned(), self.clone());
        })
    }

    /// Those kept for `registry`.
    pub fn load(registry: &str) -> io::Result<Option<Self>> {
        Ok(read(&place()?)?.remove(registry))
    }

    /// Forgets those of `registry`. Tells whether there were any.
    pub fn forget(registry: &str) -> io::Result<bool> {
        let path = place()?;
        if !path.exists() {
            return Ok(false);
        }
        change(&path, |all| all.remove(registry).is_some())
    }
}

/// Reads a line from the input. On a terminal, asks for it with `question`, and does not show
/// what is typed if it is `secret`.
pub fn ask(question: &str, secret: bool) -> io::Result<String> {
    let input = io::stdin();
    let terminal = input.is_terminal();
    if terminal {
        eprint!("{question}: ");
        io::stderr().flush()?;
    }
    let mut before = None;
    if terminal && secret {
        let mode = tcgetattr(&input)?;
        let mut quiet = mode.clone();
        quiet.local_modes &= !LocalModes::ECHO;
        tcsetattr(&input, OptionalActions::Now, &quiet)?;
        before = Some(mode);
    }
    let mut line = String::new();
    let read = input.lock().read_line(&mut line);
    if let Some(mode) = before {
        tcsetattr(&input, OptionalActions::Now, &mode)?;
        eprintln!();
    }
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_come_back_and_only_for_their_user() {
        let folder = std::env::temp_dir().join(format!("silobox-secrets-{}", std::process::id()));
        let path = folder.join("credentials.json");
        let kept = Credentials {
            user: "ana".into(),
            password: "contrase\u{f1}a".into(),
        };
        change(&path, |all| all.insert("a.invalid".into(), kept.clone())).unwrap();
        assert!(read(&path).unwrap()["a.invalid"] == kept);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read(&path).is_err());
        fs::remove_dir_all(&folder).unwrap();
    }
}
