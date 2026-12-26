//! What there is to know of a computer with macOS.

use std::ffi::CStr;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustix::process::getuid;

use crate::{Check, Verdict};

/// The longest path of a folder where a socket fits: macOS gives 104 bytes to the whole.
const LONGEST: usize = 60;

/// Where silobox leaves what is only for while the computer is on. Nobody else can enter.
pub fn runtime() -> io::Result<PathBuf> {
    // Not in `/tmp` if it can be avoided: macOS deletes there what nobody has used for days.
    let home = std::env::var_os("HOME").map(|home| Path::new(&home).join(".silobox"));
    let folder = match home.filter(|path| path.as_os_str().len() <= LONGEST) {
        _ if is_root() => "/var/run/silobox".into(),
        Some(folder) => folder,
        None => format!("/tmp/silobox-{}", getuid().as_raw()).into(),
    };
    match fs::DirBuilder::new().mode(0o700).create(&folder) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let found = fs::symlink_metadata(&folder)?;
    if !found.is_dir()
        || found.uid() != getuid().as_raw()
        || found.permissions().mode() & 0o077 != 0
    {
        let why = format!("{} is not only of this user", folder.display());
        return Err(io::Error::other(why));
    }
    Ok(folder)
}

/// Whether it is the root of the computer who runs silobox.
pub fn is_root() -> bool {
    getuid().is_root()
}

/// Asks macOS for something by its name, and gives how many bytes it wrote.
fn ask(name: &CStr, out: &mut [u8]) -> usize {
    let mut size = out.len();
    let to = out.as_mut_ptr().cast();
    // SAFETY: it says how much room there is.
    let done = unsafe { libc::sysctlbyname(name.as_ptr(), to, &mut size, std::ptr::null_mut(), 0) };
    if done == 0 { size } else { 0 }
}

/// The memory of the computer, in bytes, or 0 if macOS does not tell.
pub fn memory() -> u64 {
    let mut out = [0; 8];
    ask(c"hw.memsize", &mut out);
    u64::from_ne_bytes(out)
}

/// A snapshot of the host.
#[derive(Debug, Clone)]
pub struct Host {
    /// The version of macOS.
    pub version: String,
    /// Whether the processor is of Apple.
    pub apple: bool,
    /// Whether it is root who runs silobox.
    pub root: bool,
}

impl Host {
    /// Reads the machine.
    pub fn probe() -> Self {
        let mut text = [0; 64];
        let count = ask(c"kern.osproductversion", &mut text);
        let version = String::from_utf8_lossy(&text[..count]);
        Self {
            version: version.trim_end_matches('\0').to_owned(),
            apple: cfg!(target_arch = "aarch64"),
            root: is_root(),
        }
    }

    /// Only the build number of Windows: there is none.
    pub fn build_number() -> u32 {
        0
    }
}

/// Judges whether `host` can run containers.
pub fn checks(host: &Host) -> Vec<Check> {
    let mut out = Vec::new();
    let mut add = |name, verdict, detail: String| {
        out.push(Check {
            name,
            verdict,
            detail,
        });
    };
    let number = host.version.split('.').next();
    // The oldest one where all of this is tried.
    if number.and_then(|n| n.parse().ok()).unwrap_or(0) >= 15 {
        add("macos", Verdict::Ok, host.version.clone());
    } else {
        let why = format!("{}: only tried in 15 and newer", host.version);
        add("macos", Verdict::Warn, why);
    }
    if host.apple {
        add(
            "processor",
            Verdict::Ok,
            "Apple: images for linux/arm64".into(),
        );
    } else {
        add("processor", Verdict::Fail, "only those of Apple".into());
    }
    if host.root {
        let why = "root, which silobox does not need: the programs would have its rights but for \
                   the sandbox";
        add("user", Verdict::Warn, why.into());
    } else {
        add("user", Verdict::Ok, "not root, as it should be".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_computer_is_read() {
        let host = Host::probe();
        assert!(host.version.contains('.'), "{}", host.version);
        assert!(memory() > 1 << 30);
        assert!(checks(&host).iter().all(|c| c.verdict != Verdict::Fail));
    }
}
