//! Pipes with a name, to talk to another silobox. What goes through each only goes one way:
//! towards who made it.

use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, SetHandleInformation,
};
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_INBOUND;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES,
};

fn path(name: &str) -> String {
    format!(r"\\.\pipe\silobox-{name}")
}

/// Where others can come to write. Only the same user and administrators can.
pub struct Mailbox {
    name: Vec<u16>,
    /// The one that the next to come will find.
    next: File,
}

impl Mailbox {
    /// Makes the pipe `name`.
    pub fn new(name: &str) -> io::Result<Self> {
        let name: Vec<u16> = path(name).encode_utf16().chain([0]).collect();
        let next = Self::make(&name)?;
        Ok(Self { name, next })
    }

    fn make(name: &[u16]) -> io::Result<File> {
        const BUFFER: u32 = 64 << 10;
        // SAFETY: the name ends with a zero, and without a descriptor Windows puts the usual one.
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_INBOUND,
                PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER,
                BUFFER,
                0,
                std::ptr::null(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just made, and nobody else has it.
        Ok(unsafe { File::from_raw_handle(handle) })
    }

    /// Waits for somebody to come, and returns where to read what they write.
    pub fn accept(&mut self) -> io::Result<File> {
        // SAFETY: the pipe is open, and without the structure the call waits.
        let ok = unsafe { ConnectNamedPipe(self.next.as_raw_handle(), std::ptr::null_mut()) };
        let error = io::Error::last_os_error();
        // Somebody came before, and may even have gone. What they wrote is still there.
        let came = [ERROR_PIPE_CONNECTED, ERROR_NO_DATA].map(|e| Some(e as i32));
        if ok == 0 && !came.contains(&error.raw_os_error()) {
            return Err(error);
        }
        let next = Self::make(&self.name)?;
        Ok(std::mem::replace(&mut self.next, next))
    }
}

/// Opens the pipe `name` of another silobox, to write.
pub fn write_to(name: &str) -> io::Result<File> {
    let path = path(name);
    for _ in 0..500 {
        match File::options().write(true).open(&path) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }
    File::options().write(true).open(&path)
}

/// Cleans what a silobox that was killed may have left of the pipe `name`: nothing, in Windows.
pub fn forget(_: &str) {}

/// Leaves a file open for the processes that this one starts from now on, and for as long as
/// this one lives.
pub fn hand_down(file: File) -> io::Result<()> {
    // SAFETY: the handle is open.
    let ok = unsafe {
        SetHandleInformation(
            file.into_raw_handle(),
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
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
