//! Between files and the memory of a machine, that the machine can be using too, so it is never a slice.

use std::fs::File;
use std::io;

#[cfg(target_os = "linux")]
unsafe fn read(file: &File, to: *mut u8, size: usize, at: u64) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    // SAFETY: who calls it says that there is place.
    match unsafe { libc::pread64(file.as_raw_fd(), to.cast(), size, at as i64) } {
        -1 => Err(io::Error::last_os_error()),
        done => Ok(done as usize),
    }
}

#[cfg(target_os = "linux")]
unsafe fn write(file: &File, from: *mut u8, size: usize, at: u64) -> io::Result<usize> {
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
unsafe fn read(file: &File, to: *mut u8, size: usize, at: u64) -> io::Result<usize> {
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
unsafe fn write(file: &File, from: *mut u8, size: usize, at: u64) -> io::Result<usize> {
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

/// Whether something goes to a file or comes from it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Way {
    ToFile,
    FromFile,
}

/// Moves many pieces at once, that are one after another in the file. It says how much: less than all if the file ends before.
///
/// Memory comes in pieces as small as a page, and to ask the system for each one costs much more than one copy more.
pub fn carry(
    file: &File,
    pieces: impl Iterator<Item = (*mut u8, usize)>,
    start: u64,
    way: Way,
    room: &mut Vec<u8>,
) -> io::Result<usize> {
    /// From this size on, they go straight.
    const LARGE: usize = 128 << 10;
    /// The most that is copied at once.
    const MOST: usize = 1 << 20;
    // Those that are together are one.
    let mut all: Vec<(*mut u8, usize)> = Vec::new();
    for (at, size) in pieces {
        match all.last_mut() {
            Some(last) if last.0.wrapping_add(last.1) == at => last.1 += size,
            _ => all.push((at, size)),
        }
    }
    let mut done = 0;
    let one = |at: *mut u8, size: usize, done: &mut usize| -> io::Result<bool> {
        let mut here = 0;
        while here < size {
            let place = start.checked_add(*done as u64);
            let place = place.ok_or(io::ErrorKind::InvalidInput)?;
            // SAFETY: who calls it gives places that are good, and what is left of this one is.
            let now = unsafe {
                match way {
                    Way::ToFile => write(file, at.add(here), size - here, place)?,
                    Way::FromFile => read(file, at.add(here), size - here, place)?,
                }
            };
            if now == 0 {
                return Ok(false);
            }
            here += now;
            *done += now;
        }
        Ok(true)
    };
    let mut rest = &all[..];
    while let [first, ..] = rest {
        // As many small ones as fit.
        let mut size = 0;
        let small = rest.iter().take_while(|(_, now)| {
            size += now;
            *now < LARGE && size <= MOST
        });
        let count = small.count();
        if count < 2 {
            if !one(first.0, first.1, &mut done)? {
                break;
            }
            rest = &rest[1..];
            continue;
        }
        let (now, after) = rest.split_at(count);
        rest = after;
        let size = now.iter().map(|p| p.1).sum();
        if room.len() < size {
            room.resize(size, 0);
        }
        // SAFETY: the pieces are good, and all of them fit in the room.
        let copy = |room: *mut u8, most: usize| unsafe {
            let mut at = 0;
            for &(piece, size) in now {
                let size = size.min(most - at);
                match way {
                    Way::ToFile => std::ptr::copy(piece, room.add(at), size),
                    Way::FromFile => std::ptr::copy(room.add(at), piece, size),
                }
                at += size;
            }
        };
        if way == Way::ToFile {
            copy(room.as_mut_ptr(), size);
        }
        let before = done;
        let is_whole = one(room.as_mut_ptr(), size, &mut done)?;
        if way == Way::FromFile {
            copy(room.as_mut_ptr(), done - before);
        }
        if !is_whole {
            break;
        }
    }
    Ok(done)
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

/// Leaves zeros in some of a file, that take no place in the disk.
#[cfg(target_os = "linux")]
pub fn forget(file: &File, at: u64, size: u64) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let how = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
    // SAFETY: it only changes the file.
    match unsafe { libc::fallocate64(file.as_raw_fd(), how, at as i64, size as i64) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Leaves zeros in some of a file, that take no place in the disk if it is a sparse one.
#[cfg(windows)]
pub fn forget(file: &File, at: u64, size: u64) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{FILE_ZERO_DATA_INFORMATION, FSCTL_SET_ZERO_DATA};
    let what = FILE_ZERO_DATA_INFORMATION {
        FileOffset: at as i64,
        BeyondFinalZero: (at + size) as i64,
    };
    let (none, mut done) = (std::ptr::null_mut(), 0);
    // SAFETY: it reads that, of that size, and says nothing but how much it has said.
    let good = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_ZERO_DATA,
            (&raw const what).cast(),
            size_of_val(&what) as u32,
            none,
            0,
            &mut done,
            none.cast(),
        )
    };
    match good {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}
