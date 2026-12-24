//! The contents of files. The large ones, and those that programs share as memory, are in whole
//! pages of a section, for them to be mapped and not copied.

use std::cell::Cell;
use std::ffi::c_void;
use std::io::Read;
use std::ops::Deref;
use std::rc::Rc;

use windows_sys::Win32::System::Memory::{MEM_COMMIT, PAGE_READWRITE, VirtualAlloc};

use crate::errno::Errno;
use crate::memory::PAGE;
use crate::shared;

/// Where every process has all the pages.
pub const STORE: usize = 0x3000_0000_0000;
/// How many bytes of addresses they have. Windows only gives memory for what is used.
pub const STORE_SIZE: usize = 256 << 30;
/// Files up to this size are not in pages of their own.
const SMALL: usize = 256 << 10;
/// Room for a file that programs have in memory: it cannot move while they do.
const ROOM: u64 = 16 << 20;

/// Which pages are free.
#[derive(Debug, Default)]
pub struct Store {
    next: u32,
    stamps: u64,
    /// By size, as powers of two: where they start, and how many already have memory.
    free: [Vec<(u32, u32)>; 27],
}

impl Store {
    fn stamp(&mut self) -> u64 {
        self.stamps += 1;
        self.stamps
    }
}

/// A piece of the store.
#[derive(Debug)]
pub struct Pages {
    start: u32,
    class: u8,
    /// How many have memory, and how many of them only have what the file put, or zeros.
    given: Cell<u32>,
    clean: Cell<u32>,
    size: Cell<u64>,
    /// Another number each time that the contents change.
    stamp: Cell<u64>,
    /// Whether some program has them in memory and expects to see the changes.
    pub mapped: Cell<bool>,
}

impl Pages {
    /// Room for `size` bytes, with nothing in it.
    pub fn new(size: u64) -> Result<Rc<Self>, Errno> {
        let count = size.div_ceil(PAGE).max(1).next_power_of_two();
        let class = count.ilog2() as usize;
        let store = shared::store();
        let list = store.free.get_mut(class).ok_or(Errno::NOSPC)?;
        let (start, given) = match list.pop() {
            Some(found) => found,
            None => {
                let start = store.next;
                let end = u64::from(start) + count;
                if end > STORE_SIZE as u64 / PAGE {
                    return Err(Errno::NOSPC);
                }
                store.next = end as u32;
                (start, 0)
            }
        };
        Ok(Rc::new(Self {
            start,
            class: class as u8,
            given: Cell::new(given),
            clean: Cell::new(0),
            size: Cell::new(0),
            stamp: Cell::new(store.stamp()),
            mapped: Cell::new(false),
        }))
    }

    /// What tells their contents from any others, if programs cannot change them on their own.
    pub fn stamp(&self) -> Option<u64> {
        (!self.mapped.get()).then(|| self.stamp.get())
    }

    /// Where they are in the section.
    pub fn offset(&self) -> u64 {
        u64::from(self.start) * PAGE
    }

    fn address(&self) -> *mut u8 {
        (STORE + self.offset() as usize) as *mut u8
    }

    /// How many bytes there are.
    pub fn size(&self) -> u64 {
        self.size.get()
    }

    /// How many bytes fit.
    pub fn room(&self) -> u64 {
        PAGE << self.class
    }

    /// Makes sure that the first `size` bytes have memory, with zeros where there was nothing.
    pub fn prepare(&self, size: u64) -> Result<(), Errno> {
        let wanted = size.div_ceil(PAGE);
        if wanted <= u64::from(self.clean.get()) {
            return Ok(());
        }
        if wanted > 1 << self.class {
            return Err(Errno::NOSPC);
        }
        let (wanted, given) = (wanted as u32, self.given.get());
        let at = |page: u32| self.address().wrapping_add(page as usize * PAGE as usize);
        let dirty = self.clean.get()..given.min(wanted);
        // SAFETY: all of it is in this piece, and has memory.
        unsafe {
            at(dirty.start).write_bytes(0, dirty.len() * PAGE as usize);
        }
        if wanted > given {
            // Some more, for files that grow little by little.
            let more = (given / 2).clamp(16, 4096);
            let end = wanted.max(given + more).min(1 << self.class);
            let size = (end - given) as usize * PAGE as usize;
            // SAFETY: inside the view that every process has.
            let given_by_windows = unsafe {
                VirtualAlloc(at(given).cast::<c_void>(), size, MEM_COMMIT, PAGE_READWRITE)
            };
            if given_by_windows.is_null() {
                return Err(Errno::NOSPC);
            }
            self.given.set(end);
            self.clean.set(end);
        } else {
            self.clean.set(wanted);
        }
        Ok(())
    }

    /// Pages with these bytes.
    pub fn with(bytes: &[u8]) -> Result<Rc<Self>, Errno> {
        let pages = Self::new(bytes.len() as u64)?;
        pages.set_size(bytes.len() as u64)?;
        pages.write(0, bytes);
        Ok(pages)
    }

    /// Room for `size` bytes, that may have anything at first, and where it is.
    pub fn scratch(size: u64) -> Result<(Rc<Self>, *mut u8), Errno> {
        let pages = Self::new(size)?;
        // For nothing to be cleaned.
        pages.clean.set(pages.given.get());
        pages.prepare(size)?;
        let address = pages.address();
        Ok((pages, address))
    }

    fn set_size(&self, size: u64) -> Result<(), Errno> {
        self.stamp.set(shared::store().stamp());
        let old = self.size.get();
        if size < old {
            let end = if self.mapped.get() {
                old
            } else {
                let end = size.next_multiple_of(PAGE);
                self.clean.set((end / PAGE) as u32);
                end.min(old)
            };
            // SAFETY: it had contents there.
            unsafe {
                self.address()
                    .add(size as usize)
                    .write_bytes(0, (end - size) as usize);
            }
        } else {
            self.prepare(size)?;
        }
        self.size.set(size);
        Ok(())
    }

    fn write(&self, at: u64, bytes: &[u8]) {
        debug_assert!(at + bytes.len() as u64 <= self.size.get());
        self.stamp.set(shared::store().stamp());
        // SAFETY: inside the contents, and nobody has a reference to them while they change.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                self.address().add(at as usize),
                bytes.len(),
            );
        }
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: they have memory up to there. Programs that share them may change them
        // meanwhile, as on Linux; nothing here depends on them staying the same.
        unsafe { std::slice::from_raw_parts(self.address(), self.size.get() as usize) }
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        shared::store().free[usize::from(self.class)].push((self.start, self.given.get()));
    }
}

/// The contents of a file.
#[derive(Debug)]
pub enum Data {
    /// A small one.
    Bytes(Vec<u8>),
    /// In whole pages.
    Pages(Rc<Pages>),
}

impl Default for Data {
    fn default() -> Self {
        Self::Bytes(Vec::new())
    }
}

impl From<Vec<u8>> for Data {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Bytes(bytes)
    }
}

impl Deref for Data {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::Pages(pages) => pages.bytes(),
        }
    }
}

impl Data {
    /// All that comes from `from`, which says how much it is.
    pub fn read(from: &mut impl Read, size: u64) -> std::io::Result<Self> {
        if size <= SMALL as u64 {
            let mut bytes = Vec::with_capacity(size as usize);
            from.read_to_end(&mut bytes)?;
            return Ok(Self::Bytes(bytes));
        }
        let full = |e: Errno| std::io::Error::other(format!("no room for a file: {e:?}"));
        let pages = Pages::new(size).map_err(full)?;
        pages.set_size(size).map_err(full)?;
        // SAFETY: just made, so nobody else has it, and it has memory for all of it.
        let buffer = unsafe { std::slice::from_raw_parts_mut(pages.address(), size as usize) };
        from.read_exact(buffer)?;
        Ok(Self::Pages(pages))
    }

    fn move_to_pages(&mut self, room: u64) -> Result<&Rc<Pages>, Errno> {
        let new = Pages::new(room.max(self.len() as u64))?;
        new.set_size(self.len() as u64)?;
        new.write(0, self);
        *self = Self::Pages(new);
        match self {
            Self::Pages(pages) => Ok(pages),
            Self::Bytes(_) => Err(Errno::IO),
        }
    }

    /// Changes the size. What is new are zeros.
    pub fn resize(&mut self, size: u64) -> Result<(), Errno> {
        match self {
            Self::Bytes(bytes) if size <= SMALL as u64 => {
                bytes.resize(size as usize, 0);
                return Ok(());
            }
            Self::Pages(pages) if size <= pages.room() => return pages.set_size(size),
            Self::Pages(pages) if pages.mapped.get() && Rc::strong_count(pages) > 1 => {
                return Err(Errno::NOSPC);
            }
            _ => {}
        }
        self.move_to_pages(size.saturating_mul(2).min(size.saturating_add(1 << 30)))?
            .set_size(size)
    }

    /// Writes from `at` on, and makes it larger if needed.
    pub fn write(&mut self, at: u64, bytes: &[u8]) -> Result<(), Errno> {
        let end = at + bytes.len() as u64;
        if end > self.len() as u64 {
            self.resize(end)?;
        }
        match self {
            Self::Bytes(all) => all[at as usize..end as usize].copy_from_slice(bytes),
            Self::Pages(pages) => pages.write(at, bytes),
        }
        Ok(())
    }

    /// The pages, for a program to have the first `size` bytes in its memory and share them.
    pub fn share(&mut self, size: u64) -> Result<Rc<Pages>, Errno> {
        let pages = match self {
            Self::Pages(pages) if pages.mapped.get() || size <= pages.room() => pages,
            _ => self.move_to_pages(size.max(ROOM))?,
        };
        pages.prepare(size)?;
        pages.mapped.set(true);
        Ok(pages.clone())
    }

    /// The pages, if it is in some, for a program to have a copy of its own.
    pub fn pages(&self) -> Option<&Rc<Pages>> {
        match self {
            Self::Bytes(_) => None,
            Self::Pages(pages) => Some(pages),
        }
    }
}
