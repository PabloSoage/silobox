//! Sockets with a name, to talk to another silobox. What goes through each only goes one way:
//! towards who made it.

use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;

use rustix::io::{FdFlags, fcntl_setfd};

use crate::runtime;

fn path(name: &str) -> io::Result<PathBuf> {
    Ok(runtime()?.join(name))
}

/// Where others can come to write. Only the same user can.
pub struct Mailbox {
    listener: UnixListener,
    path: PathBuf,
}

impl Mailbox {
    /// Makes the socket `name`.
    pub fn new(name: &str) -> io::Result<Self> {
        let path = path(name)?;
        // One that was killed may have left it, and names are never of two at once.
        let _ = fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        Ok(Self { listener, path })
    }

    /// Waits for somebody to come, and returns where to read what they write.
    pub fn accept(&mut self) -> io::Result<File> {
        let (stream, _) = self.listener.accept()?;
        Ok(File::from(OwnedFd::from(stream)))
    }
}

impl Drop for Mailbox {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Opens the socket `name` of another silobox, to write.
pub fn write_to(name: &str) -> io::Result<File> {
    Ok(File::from(OwnedFd::from(UnixStream::connect(path(name)?)?)))
}

/// Cleans what a silobox that was killed may have left of the socket `name`.
pub fn forget(name: &str) {
    let _ = path(name).and_then(fs::remove_file);
}

/// Leaves a file open for the processes that this one starts from now on, and for as long as
/// this one lives.
pub fn hand_down(file: File) -> io::Result<()> {
    fcntl_setfd(file.as_fd(), FdFlags::empty())?;
    std::mem::forget(file);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    #[test]
    fn several_can_write() {
        let name = format!("test-{}", std::process::id());
        let mut mailbox = Mailbox::new(&name).unwrap();
        for text in ["one", "two"] {
            let mut to = write_to(&name).unwrap();
            to.write_all(text.as_bytes()).unwrap();
            drop(to);
            let mut read = String::new();
            mailbox.accept().unwrap().read_to_string(&mut read).unwrap();
            assert_eq!(read, text);
        }
        drop(mailbox);
        assert!(write_to(&name).is_err());
    }
}
