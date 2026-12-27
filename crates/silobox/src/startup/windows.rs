//! What makes Windows call silobox when it starts. For Linux images it is a shortcut in the
//! Startup folder of the user, and so they start when the user signs in. Those of Windows need
//! more rights, so it is a scheduled task, which does not wait for anybody.

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::Failure;
use crate::container::new_id;
use crate::home::{Home, Os};

/// The name of the task, and of the shortcut.
const NAME: &str = "silobox";

/// Makes the containers start with Windows from now on.
pub fn turn_on(os: Os) -> Result<(), Failure> {
    let program = std::env::current_exe()?;
    match os {
        Os::Linux => Ok(std::fs::write(shortcut()?, link(&program))?),
        Os::Windows => {
            let program = guarded(&program)?;
            let line = format!("\"{}\" startup now --platform windows", program.display());
            let whole = [
                "/create", "/f", "/tn", NAME, "/tr", &line, "/sc", "onstart", "/ru", "SYSTEM",
                "/rl", "highest",
            ];
            tasks(&whole)
        }
    }
}

/// A copy of this program where only administrators can change it. The system itself is going to
/// run it, and this one may be in a folder where any program of the user can put another.
fn guarded(program: &Path) -> Result<PathBuf, Failure> {
    let folder = Home::windows()?.folder("bin");
    std::fs::create_dir_all(&folder)?;
    let copy = folder.join("silobox.exe");
    if same_file(program, &copy) {
        return Ok(copy);
    }
    for entry in std::fs::read_dir(&folder)? {
        // Those that look after a container go on until it ends.
        let _ = std::fs::remove_file(entry?.path());
    }
    if copy.exists() {
        std::fs::rename(&copy, folder.join(format!("{}.old", new_id())))?;
    }
    std::fs::copy(program, &copy)?;
    Ok(copy)
}

fn same_file(one: &Path, other: &Path) -> bool {
    matches!((one.canonicalize(), other.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

/// Undoes [`turn_on`].
pub fn turn_off(os: Os) -> Result<(), Failure> {
    if !is_on(os)? {
        return Ok(());
    }
    match os {
        Os::Linux => remove(&shortcut()?),
        Os::Windows => tasks(&["/delete", "/f", "/tn", NAME]),
    }
}

/// Removes the shortcut. Windows has it open for a moment each time that it looks at it.
fn remove(shortcut: &Path) -> Result<(), Failure> {
    const IN_USE: i32 = 32;
    let start = Instant::now();
    loop {
        match std::fs::remove_file(shortcut) {
            Err(error)
                if error.raw_os_error() == Some(IN_USE)
                    && start.elapsed() < Duration::from_secs(5) =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            other => return Ok(other?),
        }
    }
}

/// Whether the containers start with Windows.
pub fn is_on(os: Os) -> Result<bool, Failure> {
    Ok(match os {
        Os::Linux => shortcut()?.exists(),
        Os::Windows => tasks(&["/query", "/tn", NAME]).is_ok(),
    })
}

fn tasks(arguments: &[&str]) -> Result<(), Failure> {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
    let program = Path::new(&root).join(r"System32\schtasks.exe");
    let output = Command::new(program)
        .args(arguments)
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    let why = String::from_utf8_lossy(&output.stderr);
    Err(format!("the scheduled task cannot be changed: {}", why.trim()).into())
}

fn shortcut() -> Result<PathBuf, Failure> {
    let base = std::env::var_os("APPDATA").ok_or("APPDATA is not set")?;
    let folder = Path::new(&base).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
    Ok(folder.join(NAME).with_extension("lnk"))
}

/// A shortcut to this program, as [MS-SHLLINK] says. It has the path only as text, which is
/// enough for Windows, and asks for a window that does not get in the way.
fn link(program: &Path) -> Vec<u8> {
    const ARGUMENTS: &str = "startup now --platform linux";
    /// It has arguments, says nothing about the disk, is Unicode, and has a path with variables.
    const FLAGS: u32 = 0x20 | 0x80 | 0x100 | 0x200;
    const MINIMIZED: u32 = 7;
    let path = program.to_string_lossy();
    let mut out = Vec::new();
    out.extend(0x4c_u32.to_le_bytes());
    out.extend([0x01, 0x14, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
    out.extend(FLAGS.to_le_bytes());
    // Its attributes, three times, its size and its icon.
    out.extend([0; 36]);
    out.extend(MINIMIZED.to_le_bytes());
    out.extend([0; 12]);
    out.extend((ARGUMENTS.len() as u16).to_le_bytes());
    out.extend(ARGUMENTS.encode_utf16().flat_map(u16::to_le_bytes));
    // The path, in the characters of before and in Unicode, each in its place.
    out.extend(0x314_u32.to_le_bytes());
    out.extend(0xa000_0001_u32.to_le_bytes());
    let mut old = path.as_bytes().to_vec();
    old.resize(260, 0);
    old[259] = 0;
    out.extend(old);
    let mut new: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
    new.resize(520, 0);
    new[518..].fill(0);
    out.extend(new);
    out.extend([0; 4]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shortcut_has_the_right_sizes() {
        let link = link(Path::new(r"C:\some folder\silobox.exe"));
        assert_eq!(link[..4], [0x4c, 0, 0, 0]);
        assert_eq!(link.len(), 0x4c + 2 + 28 * 2 + 0x314 + 4);
    }
}
