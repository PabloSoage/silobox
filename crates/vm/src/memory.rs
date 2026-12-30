//! The memory of a machine, that is some of this program.

use crate::Error;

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
