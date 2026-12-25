//! `cp`: files from this computer to a container and back. The `tar` of the container does its
//! half.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

use crate::Failure;
use crate::arguments::UsageError;
use crate::container::new_id;
use crate::home::{Home, Os};

/// A path in a container.
struct Inside {
    id: String,
    os: Os,
    path: String,
}

/// Splits `NAME:PATH`. A letter alone is a disk of this computer.
fn split(text: &str) -> Option<(&str, &str)> {
    let (name, path) = text.split_once(':')?;
    (name.len() > 1 && !name.contains(['/', '\\'])).then_some((name, path))
}

/// The directory where something is, and its name there. What ends in `.` is all that a directory
/// has.
fn place(path: &str, separators: &[char]) -> (String, String) {
    let whole = path.trim_end_matches(separators);
    match whole.rfind(separators) {
        Some(i) if whole[i + 1..] == *"." => (whole[..=i].into(), ".".into()),
        Some(i) => (whole[..=i].into(), whole[i + 1..].into()),
        None => (path.into(), ".".into()),
    }
}

impl Inside {
    fn new(name: &str, path: &str) -> Result<Self, Failure> {
        let (home, record) = Home::having(name)?;
        if !home.is_running(&record) {
            return Err(format!("{name} is not running, and files are copied by it").into());
        }
        let path = match home.os() {
            // From the root, as Docker does.
            Os::Linux => format!("/{}", path.trim_start_matches('/')),
            Os::Windows => path.into(),
        };
        Ok(Self {
            id: record.id,
            os: home.os(),
            path,
        })
    }

    fn separators(&self) -> &'static [char] {
        match self.os {
            Os::Linux => &['/'],
            Os::Windows => &['/', '\\'],
        }
    }

    fn exec(&self, command: &[&str]) -> Result<Command, Failure> {
        let mut exec = Command::new(std::env::current_exe()?);
        exec.args(["exec", "-i"]);
        // Whoever can write anywhere, as in Docker.
        let user = match self.os {
            Os::Linux => "0",
            Os::Windows => "ContainerAdministrator",
        };
        exec.args(["-u", user]);
        exec.arg(&self.id).args(command);
        Ok(exec)
    }

    fn is_directory(&self) -> Result<bool, Failure> {
        let line = format!("if exist \"{}\\\" (exit 0) else (exit 1)", self.path);
        let mut exec = match self.os {
            Os::Linux => self.exec(&["test", "-d", &self.path])?,
            Os::Windows => self.exec(&["cmd", "/c", &line])?,
        };
        Ok(exec.stdin(Stdio::null()).status()?.success())
    }
}

/// What the `tar` of the container says at the end.
fn check(status: ExitStatus) -> Result<(), Failure> {
    match status.code() {
        Some(0) => Ok(()),
        Some(125..=127) => Err("the container has no tar, and files are copied with it".into()),
        _ => Err("the tar of the container failed".into()),
    }
}

/// Copies from one to the other. One of them, `NAME:PATH`, is in a container, and `-` is a tar.
pub fn copy(from: &str, to: &str) -> Result<(), Failure> {
    match (split(from), split(to)) {
        (Some((name, path)), None) => take(&Inside::new(name, path)?, to),
        (None, Some((name, path))) => put(from, &Inside::new(name, path)?),
        _ => Err(UsageError("cp needs a path here and another one as NAME:PATH".into()).into()),
    }
}

fn put(from: &str, to: &Inside) -> Result<(), Failure> {
    let is_directory = to.is_directory()?;
    if from == "-" {
        if !is_directory {
            return Err(format!("{}: not a directory of the container", to.path).into());
        }
        let status = to.exec(&["tar", "-xf", "-", "-C", &to.path])?.status()?;
        return check(status);
    }
    let what = fs::metadata(from).map_err(|e| format!("{from}: {e}"))?;
    let contents = Path::new(from).ends_with(".") || from.ends_with("/.") || from.ends_with(r"\.");
    let (directory, name) = if is_directory {
        let real = fs::canonicalize(from)?;
        let own = real.file_name().map(|n| n.to_string_lossy().into_owned());
        let name = own.filter(|_| !contents).unwrap_or_else(|| ".".into());
        (to.path.clone(), name)
    } else if to.path.ends_with(to.separators()) && what.is_file() {
        return Err(format!("{}: no such directory in the container", to.path).into());
    } else {
        place(&to.path, to.separators())
    };
    let mut tar = to
        .exec(&["tar", "-xf", "-", "-C", &directory])?
        .stdin(Stdio::piped())
        .spawn()?;
    let sent = send(&mut tar, Path::new(from), &name, what.is_dir());
    let status = tar.wait()?;
    // If it ended before time, that is the reason, and not that nobody was reading.
    check(status)?;
    sent
}

fn send(tar: &mut Child, from: &Path, name: &str, is_directory: bool) -> Result<(), Failure> {
    let input = tar.stdin.take().ok_or("no way to write")?;
    let mut archive = tar::Builder::new(io::BufWriter::with_capacity(256 << 10, input));
    archive.follow_symlinks(false);
    if is_directory {
        archive.append_dir_all(name, from)?;
    } else {
        archive.append_file(name, &mut File::open(from)?)?;
    }
    archive.into_inner()?.flush()?;
    Ok(())
}

fn take(from: &Inside, to: &str) -> Result<(), Failure> {
    let (directory, name) = place(&from.path, from.separators());
    let mut tar = from.exec(&["tar", "-cf", "-", "-C", &directory, &name])?;
    tar.stdin(Stdio::null());
    if to == "-" {
        return check(tar.status()?);
    }
    let to = Path::new(to);
    let target = if to.is_dir() && name != "." {
        to.join(&name)
    } else {
        to.to_owned()
    };
    let above = std::path::absolute(&target)?;
    let above = above.parent().filter(|p| p.is_dir());
    let above = above.ok_or_else(|| format!("{}: no such folder", to.display()))?;
    // Put together beside its place, so that nothing is left half done there.
    let partial = above.join(format!(".silobox-{}", new_id()));
    fs::create_dir(&partial)?;
    let mut tar = tar.stdout(Stdio::piped()).spawn()?;
    let received = receive(&mut tar, &partial);
    let result = check(tar.wait()?).and(received).and_then(|()| {
        let whole = if name == "." {
            partial.clone()
        } else {
            partial.join(&name)
        };
        settle(&whole, &target)
    });
    let _ = fs::remove_dir_all(&partial);
    result
}

fn receive(tar: &mut Child, to: &Path) -> Result<(), Failure> {
    let output = tar.stdout.take().ok_or("no way to read")?;
    let mut archive = tar::Archive::new(io::BufReader::with_capacity(256 << 10, output));
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path: PathBuf = entry.path()?.into_owned();
        let is_link = entry.header().entry_type().is_symlink();
        // This never writes out of the directory.
        match entry.unpack_in(to) {
            Ok(_) => {}
            // Windows only lets administrators make them.
            Err(_) if is_link => eprintln!("silobox: link left out: {}", path.display()),
            Err(e) => return Err(format!("{}: {e}", path.display()).into()),
        }
    }
    Ok(())
}

/// Moves something to its place. A directory joins the one that is there.
fn settle(from: &Path, to: &Path) -> Result<(), Failure> {
    let is_directory = fs::symlink_metadata(from).is_ok_and(|m| m.is_dir());
    if is_directory && to.is_dir() {
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            settle(&entry.path(), &to.join(entry.file_name()))?;
        }
        return Ok(());
    }
    fs::rename(from, to).map_err(|e| format!("{}: {e}", to.display()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disk_is_not_a_container() {
        assert_eq!(split("web:/etc"), Some(("web", "/etc")));
        assert_eq!(split(r"web:C:\x"), Some(("web", r"C:\x")));
        for here in [r"C:\x", "file", r".\a:b", "./a:b", "-"] {
            assert_eq!(split(here), None, "{here}");
        }
    }

    #[test]
    fn paths_have_a_directory_and_a_name() {
        for (path, directory, name) in [
            ("/etc/hosts", "/etc/", "hosts"),
            ("/etc/", "/", "etc"),
            ("/etc/.", "/etc/", "."),
            ("/", "/", "."),
        ] {
            assert_eq!(
                place(path, &['/']),
                (directory.into(), name.into()),
                "{path}"
            );
        }
    }
}
