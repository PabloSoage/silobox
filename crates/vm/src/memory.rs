//! The memory of a machine, that is some of this program.

use crate::Error;
use crate::queue::Piece;

pub struct Memory {
    base: *mut u8,
    size: usize,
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
            use windows_sys::Win32::System::Memory::{
                MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
            };
            let kind = MEM_RESERVE | MEM_COMMIT;
            let base = VirtualAlloc(std::ptr::null(), size, kind, PAGE_READWRITE);
            if base.is_null() {
                return Err(std::io::Error::last_os_error().into());
            }
            base
        };
        Ok(Self {
            base: base.cast(),
            size,
        })
    }

    pub fn base(&self) -> *mut u8 {
        self.base
    }

    pub fn size(&self) -> usize {
        self.size
    }

    /// A piece of it, if it is all inside.
    pub fn piece(&self, at: u64, size: usize) -> Result<Piece, Error> {
        let from = usize::try_from(at)?;
        if from.checked_add(size).is_none_or(|end| end > self.size) {
            return Err("it is out of the memory of the machine".into());
        }
        // SAFETY: it is inside, as has just been seen.
        let at = unsafe { self.base.add(from) };
        Ok(Piece { at, size })
    }

    /// Where a piece of it is.
    pub fn offset(&self, piece: &Piece) -> u64 {
        piece.at as u64 - self.base as u64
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
