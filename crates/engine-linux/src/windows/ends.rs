//! Pipes, and handles for another process.

use std::fs::File;
use std::io::{Error, Result as Done};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// What the system calls something that is open.
pub use windows_sys::Win32::Foundation::HANDLE;

/// Something that is open.
pub trait Raw {
    /// How the system knows it.
    fn raw(&self) -> HANDLE;
}

impl<T: AsRawHandle> Raw for T {
    fn raw(&self) -> HANDLE {
        self.as_raw_handle()
    }
}

/// The two ends of a new pipe: to read and to write.
pub fn pipe() -> Done<(File, File)> {
    let (from, to) = std::io::pipe()?;
    Ok((
        File::from(OwnedHandle::from(from)),
        File::from(OwnedHandle::from(to)),
    ))
}

/// Gives a file to another process. Returns its number there.
pub fn give(process: HANDLE, file: &impl Raw) -> Done<usize> {
    let mut out = null_mut();
    // SAFETY: the handles are right, or it fails, and the pointer can be written.
    let done = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            file.raw(),
            process,
            &mut out,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if done == 0 {
        return Err(Error::last_os_error());
    }
    Ok(out as usize)
}

/// Takes a handle that the other half has given to this process.
pub fn take(handle: usize) -> File {
    // SAFETY: the guard gives each one once, and nobody else in this process knows it.
    unsafe { File::from_raw_handle(handle as HANDLE) }
}
