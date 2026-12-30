//! A disk ("Block Device" in the specification of virtio), that is a file.

use std::fs::File;
use std::io;

use crate::pci::Device;
use crate::queue::{Chain, Piece};

const SECTOR: u64 = 512;
/// It says how many pieces fit in what is asked for at once.
const PIECES: u64 = 1 << 2;
const READ_ONLY: u64 = 1 << 5;
const FLUSH: u64 = 1 << 9;

/// What a disk of a machine is.
pub struct Disk {
    file: File,
    size: u64,
    read_only: bool,
    about: [u8; 64],
}

impl Disk {
    /// Its size is that of the file, without what is left of a sector.
    pub fn new(file: File, read_only: bool) -> io::Result<Self> {
        let size = file.metadata()?.len() / SECTOR * SECTOR;
        let mut about = [0; 64];
        about[..8].copy_from_slice(&(size / SECTOR).to_le_bytes());
        // Beside them go the head and how it went.
        about[12..16].copy_from_slice(&u32::from(crate::queue::SIZE - 2).to_le_bytes());
        Ok(Self {
            file,
            size,
            read_only,
            about,
        })
    }

    /// Reads or writes all the pieces from there on.
    fn all(&self, sector: u64, pieces: &[Piece], how: Move) -> io::Result<u32> {
        let mut at = sector
            .checked_mul(SECTOR)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let from = at;
        for piece in pieces {
            let end = at.checked_add(piece.size as u64);
            if end.is_none_or(|end| end > self.size) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let mut done = 0;
            while done < piece.size {
                // SAFETY: what is left of the piece, which is in the memory of the machine.
                let now = unsafe { how(&self.file, piece.at.add(done), piece.size - done, at)? };
                if now == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                done += now;
                at += now as u64;
            }
        }
        Ok((at - from) as u32)
    }
}

impl Device for Disk {
    fn kind(&self) -> u16 {
        2
    }

    fn class(&self) -> u32 {
        0x01_8000
    }

    fn features(&self) -> u64 {
        FLUSH | PIECES | if self.read_only { READ_ONLY } else { 0 }
    }

    fn queues(&self) -> usize {
        1
    }

    fn about(&self) -> &[u8] {
        &self.about
    }

    fn serve(&mut self, _: usize, chain: &Chain) -> Option<u32> {
        const BAD: u8 = 1;
        const UNKNOWN: u8 = 2;
        let Some(head) = chain.read::<16>() else {
            chain.last(BAD);
            return Some(1);
        };
        let what = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        let mut sector = [0; 8];
        sector.copy_from_slice(&head[8..]);
        let sector = u64::from_le_bytes(sector);
        // The last byte of what it wants is how it went, and the rest is for the data.
        let mut wanted = chain.wanted.clone();
        if let Some(last) = wanted.last_mut() {
            last.size = last.size.saturating_sub(1);
        }
        let done = match what {
            0 => self.all(sector, &wanted, read),
            1 if !self.read_only => {
                // The first piece is only the head for all that is known, but it does not have to be.
                let mut given = chain.given.clone();
                // SAFETY: it is at least of that size, as it has been read.
                given[0].at = unsafe { given[0].at.add(16) };
                given[0].size -= 16;
                self.all(sector, &given, write).map(|_| 0)
            }
            4 => self.file.sync_data().map(|()| 0),
            _ => {
                chain.last(UNKNOWN);
                return Some(1);
            }
        };
        chain.last(if done.is_ok() { 0 } else { BAD });
        Some(done.unwrap_or(0) + 1)
    }
}

/// Moves something between a file and memory, that the machine can be using too, so it is never a slice.
type Move = unsafe fn(&File, *mut u8, usize, u64) -> io::Result<usize>;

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
        return Err(io::Error::last_os_error());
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
