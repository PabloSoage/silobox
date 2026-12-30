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
        /// `ERROR_HANDLE_EOF`: it starts after its end.
        const NO_MORE: i32 = 38;
        let why = io::Error::last_os_error();
        return match why.raw_os_error() {
            Some(NO_MORE) => Ok(0),
            _ => Err(why),
        };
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

/// How much there is in the disk where something is, and how much is free.
#[cfg(target_os = "linux")]
pub fn space(path: &str) -> Option<(u64, u64)> {
    let path = std::ffi::CString::new(path).ok()?;
    // SAFETY: zeros are right for it, and the path is a text that lasts.
    unsafe {
        let mut all: libc::statvfs64 = std::mem::zeroed();
        let done = libc::statvfs64(path.as_ptr(), &mut all);
        (done == 0).then(|| (all.f_blocks * all.f_frsize, all.f_bavail * all.f_frsize))
    }
}

/// How much there is in the disk where something is, and how much is free.
#[cfg(windows)]
pub fn space(path: &str) -> Option<(u64, u64)> {
    let mut path = std::path::Path::new(path);
    if path.is_file() {
        path = path.parent()?;
    }
    let path: Vec<u16> = path.to_str()?.encode_utf16().chain([0]).collect();
    let (mut free, mut all) = (0, 0);
    // SAFETY: the path ends with a zero, and there is place for each number.
    let good = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            path.as_ptr(),
            &mut free,
            &mut all,
            std::ptr::null_mut(),
        )
    };
    (good != 0).then_some((all, free))
}
