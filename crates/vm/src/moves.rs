//! Between files and the memory of a machine, without another copy.

use std::fs::File;
use std::io;

/// Moves something between a file and memory, that the machine can be using too, so it is never a slice.
pub type Move = unsafe fn(&File, *mut u8, usize, u64) -> io::Result<usize>;

#[cfg(target_os = "linux")]
pub unsafe fn read(file: &File, to: *mut u8, size: usize, at: u64) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    // SAFETY: who calls it says that there is place.
    match unsafe { libc::pread64(file.as_raw_fd(), to.cast(), size, at as i64) } {
        -1 => Err(io::Error::last_os_error()),
        done => Ok(done as usize),
    }
}

#[cfg(target_os = "linux")]
pub unsafe fn write(file: &File, from: *mut u8, size: usize, at: u64) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    // SAFETY: who calls it says that it can be read.
    match unsafe { libc::pwrite64(file.as_raw_fd(), from.cast(), size, at as i64) } {
        -1 => Err(io::Error::last_os_error()),
        done => Ok(done as usize),
    }
}

#[cfg(windows)]
fn place(at: u64) -> windows_sys::Win32::System::IO::OVERLAPPED {
    let mut place = windows_sys::Win32::System::IO::OVERLAPPED::default();
    place.Anonymous.Anonymous.Offset = at as u32;
    place.Anonymous.Anonymous.OffsetHigh = (at >> 32) as u32;
    place
}

#[cfg(windows)]
pub unsafe fn read(file: &File, to: *mut u8, size: usize, at: u64) -> io::Result<usize> {
    use std::os::windows::io::AsRawHandle;
    let (mut done, size) = (0, size.min(1 << 30) as u32);
    // SAFETY: who calls it says that there is place, and it has ended when it comes back, as the file is a usual one.
    let good = unsafe {
        windows_sys::Win32::Storage::FileSystem::ReadFile(
            file.as_raw_handle(),
            to,
            size,
            &mut done,
            &mut place(at),
        )
    };
    if good == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(done as usize)
}

#[cfg(windows)]
pub unsafe fn write(file: &File, from: *mut u8, size: usize, at: u64) -> io::Result<usize> {
    use std::os::windows::io::AsRawHandle;
    let (mut done, size) = (0, size.min(1 << 30) as u32);
    // SAFETY: the same, but it is read.
    let good = unsafe {
        windows_sys::Win32::Storage::FileSystem::WriteFile(
            file.as_raw_handle(),
            from,
            size,
            &mut done,
            &mut place(at),
        )
    };
    if good == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(done as usize)
}
