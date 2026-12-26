//! A mark that lasts as long as who put it: the system takes it away when that one ends, in
//! whatever way.

use std::fs::File;
use std::io;
use std::path::Path;

/// Whether somebody has the mark at `path`.
#[cfg(windows)]
pub fn is_held(path: &Path) -> bool {
    // There is only a file while it is open.
    path.exists()
}

/// Puts the mark at `path`, or fails if somebody has it.
#[cfg(windows)]
pub fn hold(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    const DELETE_AND_WRITE: u32 = 0x0001_0000 | 0x4000_0000;
    File::options()
        .access_mode(DELETE_AND_WRITE)
        .write(true)
        .create(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(path)
}

/// Looks at the mark of an open file, or puts it if `put`. Tells whether another one has it.
#[cfg(unix)]
fn mark(file: &File, put: bool) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    // Of the open file, and not of the process, so that the same one cannot have it twice.
    let action = if put {
        libc::F_OFD_SETLK
    } else {
        libc::F_OFD_GETLK
    };
    // SAFETY: zero is good for this structure, and the call only writes in it.
    let (done, mark) = unsafe {
        let mut mark: libc::flock = std::mem::zeroed();
        mark.l_type = libc::F_WRLCK as libc::c_short;
        let done = libc::fcntl(file.as_raw_fd(), action, &raw mut mark);
        (done, mark)
    };
    if done == 0 {
        return Ok(!put && mark.l_type != libc::F_UNLCK as libc::c_short);
    }
    match io::Error::last_os_error() {
        e if put && matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::EACCES)) => Ok(true),
        e => Err(e),
    }
}

/// Whether somebody has the mark at `path`.
#[cfg(unix)]
pub fn is_held(path: &Path) -> bool {
    File::open(path).is_ok_and(|file| mark(&file, false).unwrap_or(true))
}

/// Puts the mark at `path`, or fails if somebody has it.
#[cfg(unix)]
pub fn hold(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::MetadataExt;
    loop {
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        if mark(&file, true)? {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        // Whoever had it before may have deleted the file in the meantime.
        let is_there = std::fs::metadata(path).is_ok_and(|found| {
            file.metadata()
                .is_ok_and(|own| (own.dev(), own.ino()) == (found.dev(), found.ino()))
        });
        if is_there {
            return Ok(file);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_has_it() {
        let path = std::env::temp_dir().join(format!("silobox-mark-{}", std::process::id()));
        assert!(!is_held(&path));
        let mark = hold(&path).unwrap();
        assert!(hold(&path).is_err());
        assert!(is_held(&path));
        drop(mark);
        assert!(!is_held(&path));
        drop(hold(&path).unwrap());
        let _ = std::fs::remove_file(&path);
    }
}
