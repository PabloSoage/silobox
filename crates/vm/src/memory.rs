//! The memory of a machine, that is some of this program.

use crate::Error;
use crate::queue::Piece;

/// How much of it is taken at once.
#[cfg(windows)]
pub const PIECE: usize = 2 << 20;

/// Where the first part of it ends in the machine, whose devices are after that, and where the rest goes on.
pub const FIRST: u64 = 3 << 30;
pub const REST: u64 = 4 << 30;

pub struct Memory {
    base: *mut u8,
    size: usize,
    /// Which pieces of it this program can use already.
    #[cfg(windows)]
    there: Vec<std::sync::atomic::AtomicBool>,
}

/// Where in the memory, which is all together here, is what the machine sees at some place.
pub fn place(size: u64, at: u64) -> Option<u64> {
    let own = match at {
        0..FIRST => at,
        REST.. => at - REST + FIRST,
        _ => return None,
    };
    (own < size).then_some(own)
}

// SAFETY: it is only written through `write`, before the machine runs, and by the machine.
unsafe impl Send for Memory {}
// SAFETY: the same.
unsafe impl Sync for Memory {}

impl Memory {
    /// It is taken from the system as the machine uses it.
    pub fn new(size: usize) -> Result<Self, Error> {
        #[cfg(target_os = "linux")]
        // SAFETY: new memory, that nobody else has.
        let base = unsafe {
            let (how, kind) = (
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            );
            let base = libc::mmap(std::ptr::null_mut(), size, how, kind, -1, 0);
            if base == libc::MAP_FAILED {
                return Err(std::io::Error::last_os_error().into());
            }
            // In large pages if there are, that are given at once.
            libc::madvise(base, size, libc::MADV_HUGEPAGE);
            base
        };
        #[cfg(windows)]
        // SAFETY: the same.
        let base = unsafe {
            use windows_sys::Win32::System::Memory::{MEM_RESERVE, PAGE_READWRITE, VirtualAlloc};
            let base = VirtualAlloc(std::ptr::null(), size, MEM_RESERVE, PAGE_READWRITE);
            if base.is_null() {
                return Err(std::io::Error::last_os_error().into());
            }
            base
        };
        Ok(Self {
            base: base.cast(),
            size,
            #[cfg(windows)]
            there: (0..size.div_ceil(PIECE)).map(|_| false.into()).collect(),
        })
    }

    /// Has some of it be there. Windows counts against the others all that is asked for, even if it is never used, so it is
    /// only asked for by then.
    #[cfg(windows)]
    fn take(&self, from: usize, size: usize) -> Result<(), Error> {
        use std::sync::atomic::Ordering;
        for i in from / PIECE..(from + size).div_ceil(PIECE) {
            if !self.there[i].load(Ordering::Acquire) {
                take(self.base, self.size, i)?;
                self.there[i].store(true, Ordering::Release);
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    #[expect(clippy::unnecessary_wraps, reason = "in Windows it can fail")]
    fn take(&self, _: usize, _: usize) -> Result<(), Error> {
        Ok(())
    }

    pub fn base(&self) -> *mut u8 {
        self.base
    }

    pub fn size(&self) -> usize {
        self.size
    }

    /// A piece of it, if it is all inside.
    pub fn piece(&self, at: u64, size: usize) -> Result<Piece, Error> {
        let all = self.size as u64;
        let last = at.checked_add((size as u64).saturating_sub(1));
        let (from, last) = (place(all, at), last.and_then(|last| place(all, last)));
        // What is around the devices is not together for the machine.
        let (Some(from), Some(last)) = (from, last) else {
            return Err("it is out of the memory of the machine".into());
        };
        if last - from != (size as u64).saturating_sub(1) {
            return Err("it is out of the memory of the machine".into());
        }
        let from = usize::try_from(from)?;
        self.take(from, size)?;
        // SAFETY: it is inside, as has just been seen.
        let at = unsafe { self.base.add(from) };
        Ok(Piece { at, size })
    }

    /// Where a piece of it is.
    pub fn offset(&self, piece: &Piece) -> u64 {
        match piece.at as u64 - self.base as u64 {
            at @ 0..FIRST => at,
            at => at - FIRST + REST,
        }
    }

    /// What is there now. The machine can be changing it.
    pub fn get<T: Plain>(&self, at: u64) -> Result<T, Error> {
        let piece = self.piece(at, size_of::<T>())?;
        // SAFETY: it is inside, and any bytes are right for it.
        Ok(unsafe { piece.at.cast::<T>().read_volatile_unaligned() })
    }

    pub fn put<T: Plain>(&self, at: u64, value: T) -> Result<(), Error> {
        let piece = self.piece(at, size_of::<T>())?;
        // SAFETY: the same.
        unsafe { piece.at.cast::<T>().write_volatile_unaligned(value) };
        Ok(())
    }

    /// Before the machine runs.
    pub fn write(&self, at: usize, data: &[u8]) -> Result<(), Error> {
        let end = at.checked_add(data.len());
        if end.is_none_or(|end| end > self.size) {
            return Err("it does not fit in the memory of the machine".into());
        }
        self.take(at, data.len())?;
        // SAFETY: it is all inside, as has just been seen.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), self.base.add(at), data.len()) };
        Ok(())
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        // SAFETY: it was taken in `new`, and nobody else has it.
        unsafe {
            #[cfg(target_os = "linux")]
            libc::munmap(self.base.cast(), self.size);
            #[cfg(windows)]
            windows_sys::Win32::System::Memory::VirtualFree(
                self.base.cast(),
                0,
                windows_sys::Win32::System::Memory::MEM_RELEASE,
            );
        }
    }
}

/// Has a piece of the memory that starts at `base` be there. It can be asked for more than once.
#[cfg(windows)]
pub fn take(base: *mut u8, size: usize, which: usize) -> Result<(), Error> {
    use windows_sys::Win32::System::Memory::{MEM_COMMIT, PAGE_READWRITE, VirtualAlloc};
    let from = which * PIECE;
    // SAFETY: it is inside of what `new` got, and asking again for what is there changes nothing.
    let done = unsafe {
        let at = base.add(from).cast();
        VirtualAlloc(at, PIECE.min(size - from), MEM_COMMIT, PAGE_READWRITE)
    };
    if done.is_null() {
        let why = std::io::Error::last_os_error();
        return Err(format!("the computer has no more memory for the machine: {why}").into());
    }
    Ok(())
}

/// What any bytes are right for.
pub trait Plain: Copy {}
impl Plain for u8 {}
impl Plain for u16 {}
impl Plain for u32 {}
impl Plain for u64 {}
impl<const N: usize> Plain for [u8; N] {}

/// Those of the machine are aligned, as its specification asks for, but it could lie.
trait Volatile<T> {
    unsafe fn read_volatile_unaligned(self) -> T;
    unsafe fn write_volatile_unaligned(self, value: T);
}

impl<T: Copy> Volatile<T> for *mut T {
    unsafe fn read_volatile_unaligned(self) -> T {
        // SAFETY: who calls it says that it can be read.
        unsafe {
            if self.is_aligned() {
                self.read_volatile()
            } else {
                self.read_unaligned()
            }
        }
    }

    unsafe fn write_volatile_unaligned(self, value: T) {
        // SAFETY: who calls it says that it can be written.
        unsafe {
            if self.is_aligned() {
                self.write_volatile(value);
            } else {
                self.write_unaligned(value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_after_the_devices_is_together_here() {
        let size = 5 << 30;
        assert_eq!(place(size, FIRST - 1), Some(FIRST - 1));
        assert_eq!(place(size, FIRST), None);
        assert_eq!(place(size, REST - 1), None);
        assert_eq!(place(size, REST), Some(FIRST));
        assert_eq!(place(size, REST + (2 << 30)), None);
        assert_eq!(place(1 << 20, 1 << 20), None);
    }

    #[test]
    fn pieces_are_inside() {
        let memory = Memory::new(5 << 30).unwrap();
        memory.put(REST + 8, 7_u64).unwrap();
        let piece = memory.piece(REST + 8, 8).unwrap();
        assert_eq!(memory.offset(&piece), REST + 8);
        assert_eq!(memory.get::<u64>(REST + 8).unwrap(), 7);
        for (at, size) in [
            (FIRST - 8, 16),
            (FIRST - 8, (1 << 30) + 16),
            (REST - 8, 16),
            (REST + (2 << 30) - 8, 16),
            (u64::MAX - 4, 16),
            (0, usize::MAX),
        ] {
            assert!(memory.piece(at, size).is_err(), "{at:x} {size:x}");
        }
        assert!(memory.piece(FIRST - 8, 8).is_ok());
    }
}
