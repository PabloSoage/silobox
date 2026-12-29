//! The contents of files. The large ones, and those that programs share as memory, are in whole
//! pages of a section, for them to be mapped and not copied.

use std::cell::Cell;
use std::ops::{Deref, Range};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::calls::MAP_FROM;
use crate::errno::Errno;
use crate::memory::PAGE;
use crate::shared;

pub use crate::shared::STORE;
/// How many bytes of addresses they have. Windows only gives memory for what is used.
pub const STORE_SIZE: usize = 256 << 30;
/// Where the pages of large files start, after [`STORE`]. There are as many as of the others, but
/// no program can have them in its memory: before that they are moved. Windows gives memory for them
/// much more quickly, because nobody can run them.
pub const LARGE_FROM: u64 = 1 << 39;
/// From this size on, one that grows is likely to go on growing.
const LARGE: u64 = 4 << 20;
/// Files up to this size are not in pages of their own.
pub const SMALL: usize = 256 << 10;
/// Room for a file that programs have in memory: it cannot move while they do.
const ROOM: u64 = 16 << 20;

/// The class of the pages that are in the file of an image, and never change.
const FIXED: u8 = u8::MAX;
/// The same for a file of a folder of Windows, that is only there while it is used.
const THERE: u8 = FIXED - 1;
/// Where those files start after [`STORE`], and where they end. Places are not used twice.
#[cfg_attr(unix, expect(dead_code, reason = "only for Windows"))]
pub const FILES: u64 = 1 << 41;
#[cfg_attr(unix, expect(dead_code, reason = "only for Windows"))]
const FILES_END: u64 = 1 << 44;

/// How many bytes this process has moved to and from large files for its program.
static MOVED: AtomicU64 = AtomicU64::new(0);

/// Takes note of some more.
pub fn has_moved(bytes: u64) {
    if bytes >= PAGE {
        MOVED.fetch_add(bytes, Ordering::Relaxed);
    }
}

/// Whether its last program has moved many. Starts again for the next one.
pub fn has_moved_much() -> bool {
    MOVED.swap(0, Ordering::Relaxed) >= 16 << 20
}

/// Which pages are free.
#[derive(Debug, Default)]
pub struct Store {
    /// The first ones that nobody has had: those for all, and those for large files.
    next: [u32; 2],
    stamps: u64,
    /// The next place for a file of Windows, and the places that nobody uses any more.
    #[cfg_attr(unix, expect(dead_code, reason = "only for Windows"))]
    place: u64,
    gone: Vec<u64>,
    /// How many pages have memory. They keep it when they are free.
    given: u64,
    /// By size, as powers of two: where they start, and how many already have memory.
    free: [[Vec<(u32, u32)>; 27]; 2],
}

impl Store {
    /// The memory that it has taken, in bytes.
    pub fn used(&self) -> u64 {
        self.given * PAGE
    }

    /// Whether most of the addresses have never been used.
    fn has_plenty(&self, is_large: bool) -> bool {
        u64::from(self.next[usize::from(is_large)]) < STORE_SIZE as u64 / PAGE / 4
    }

    /// The last number that has been given to some contents.
    pub fn last_stamp(&self) -> u64 {
        self.stamps
    }

    fn stamp(&mut self) -> u64 {
        self.stamps += 1;
        self.stamps
    }

    /// A place for a file of Windows of this size.
    #[cfg_attr(unix, expect(dead_code, reason = "only for Windows"))]
    pub fn place(&mut self, size: u64) -> Option<u64> {
        const STEP: u64 = 64 << 10;
        let start = self.place.max(FILES);
        let end = start.checked_add(size)?.next_multiple_of(STEP);
        (end <= FILES_END).then(|| {
            self.place = end;
            start
        })
    }

    /// The places that nobody uses since the last time.
    #[cfg_attr(unix, expect(dead_code, reason = "only for Windows"))]
    pub fn gone(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.gone)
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
        Self::among(size, false)
    }

    /// The same, but maybe among those that no program can have in its memory.
    fn among(size: u64, is_large: bool) -> Result<Rc<Self>, Errno> {
        let (which, first) = match is_large {
            true => (1, (LARGE_FROM / PAGE) as u32),
            false => (0, 0),
        };
        let count = size.div_ceil(PAGE).max(1).next_power_of_two();
        let class = count.ilog2() as usize;
        let store = shared::store();
        let list = store.free[which].get_mut(class).ok_or(Errno::NOSPC)?;
        let (start, given) = match list.pop() {
            Some(found) => found,
            None => {
                let start = store.next[which];
                let end = u64::from(start) + count;
                if end > STORE_SIZE as u64 / PAGE {
                    return Err(Errno::NOSPC);
                }
                store.next[which] = end as u32;
                (first + start, 0)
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

    /// Pages in the file of an image. Nothing if they do not start at a page.
    pub fn fixed(bytes: &'static [u8]) -> Option<Rc<Self>> {
        let offset = (bytes.as_ptr() as usize - STORE) as u64;
        offset.is_multiple_of(PAGE).then(|| {
            Rc::new(Self {
                start: (offset / PAGE) as u32,
                class: FIXED,
                given: Cell::new(0),
                clean: Cell::new(0),
                size: Cell::new(bytes.len() as u64),
                // No others have it. Their place is enough, also for other containers.
                stamp: Cell::new(0),
                mapped: Cell::new(false),
            })
        })
    }

    /// A file of Windows, that is in this place.
    #[cfg_attr(unix, expect(dead_code, reason = "only for Windows"))]
    pub fn there(place: u64, size: u64) -> Rc<Self> {
        Rc::new(Self {
            start: (place / PAGE) as u32,
            class: THERE,
            given: Cell::new(0),
            clean: Cell::new(0),
            size: Cell::new(size),
            stamp: Cell::new(shared::store().stamp()),
            mapped: Cell::new(false),
        })
    }

    /// Whether they are a file of Windows. Not all the processes have it.
    pub fn is_there(&self) -> bool {
        self.class == THERE
    }

    /// What tells their contents from any others, if programs cannot change them on their own.
    #[cfg_attr(
        target_os = "linux",
        allow(dead_code, reason = "the code of programs is not kept there")
    )]
    pub fn stamp(&self) -> Option<u64> {
        (!self.mapped.get()).then(|| self.stamp.get())
    }

    /// Where they are in the section.
    pub fn offset(&self) -> u64 {
        u64::from(self.start) * PAGE
    }

    /// Where they are, once this process has them in its memory.
    pub fn address(&self) -> *mut u8 {
        let start = self.offset() as usize;
        if !self.is_fixed() {
            shared::view_store(start..start + self.given.get() as usize * PAGE as usize);
        }
        (STORE + start) as *mut u8
    }

    /// How many bytes there are.
    pub fn size(&self) -> u64 {
        self.size.get()
    }

    /// Whether they are of the file of an image, or of Windows. They cannot be changed.
    pub fn is_fixed(&self) -> bool {
        self.class >= THERE
    }

    /// Whether no program can have them in its memory.
    fn is_large(&self) -> bool {
        !self.is_fixed() && self.offset() >= LARGE_FROM
    }

    /// How many bytes fit.
    pub fn room(&self) -> u64 {
        if self.is_fixed() {
            return self.size.get().next_multiple_of(PAGE);
        }
        PAGE << self.class
    }

    /// Makes sure that the first `size` bytes have memory, with zeros where there was nothing.
    pub fn prepare(&self, size: u64) -> Result<(), Errno> {
        self.prepare_but(size, 0..0)
    }

    /// The same, but some bytes may have anything, because they are going to be written now.
    fn prepare_but(&self, size: u64, but: Range<u64>) -> Result<(), Errno> {
        if self.is_fixed() {
            let fits = size <= self.room();
            return if fits { Ok(()) } else { Err(Errno::NOSPC) };
        }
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
        // Only whole pages are not cleaned.
        let but = (but.start.div_ceil(PAGE) as u32, (but.end / PAGE) as u32);
        let first = dirty.start..dirty.end.min(but.0.max(dirty.start));
        let last = first.end.max(but.1.min(dirty.end))..dirty.end;
        for dirty in [first, last] {
            // SAFETY: all of it is in this piece, and has memory.
            unsafe {
                at(dirty.start).write_bytes(0, dirty.len() * PAGE as usize);
            }
        }
        if wanted > given {
            // Some more, for files that grow little by little.
            let more = (given / 2).clamp(16, 4096);
            let end = wanted.max(given + more).min(1 << self.class);
            let size = (end - given) as usize * PAGE as usize;
            let start = self.offset() as usize + given as usize * PAGE as usize;
            if !shared::fill_store(start..start + size) {
                return Err(Errno::NOSPC);
            }
            shared::store().given += u64::from(end - given);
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
        pages.set_size_but(bytes.len() as u64, 0..bytes.len() as u64)?;
        pages.write(0, bytes);
        Ok(pages)
    }

    /// Room for `size` bytes, that may have anything at first, and where it is.
    #[cfg_attr(unix, expect(dead_code, reason = "only for Windows"))]
    pub fn scratch(size: u64) -> Result<(Rc<Self>, *mut u8), Errno> {
        let pages = Self::new(size)?;
        // For nothing to be cleaned.
        pages.clean.set(pages.given.get());
        pages.prepare(size)?;
        let address = pages.address();
        Ok((pages, address))
    }

    /// Changes the size. What is new are zeros, but some bytes may have anything, because they are
    /// going to be written now.
    fn set_size_but(&self, size: u64, but: Range<u64>) -> Result<(), Errno> {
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
            self.prepare_but(size, but)?;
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

    /// Writes where there is memory, even after the end of the contents.
    pub fn put(&self, at: u64, bytes: &[u8]) {
        let end = at + bytes.len() as u64;
        assert!(end <= u64::from(self.clean.get()) * PAGE && !self.is_fixed());
        // SAFETY: there is memory up to there, as in `write`.
        unsafe {
            let to = self.address().add(at as usize);
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), to, bytes.len());
        }
    }

    /// A number that programs may change at the same time.
    pub fn word(&self, at: u64) -> &AtomicU32 {
        assert!(at.is_multiple_of(4) && at + 4 <= u64::from(self.clean.get()) * PAGE);
        // SAFETY: aligned, with memory for as long as this has its pages, and always used so.
        unsafe { AtomicU32::from_ptr(self.address().add(at as usize).cast()) }
    }

    /// What they have.
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: they have memory up to there. Programs that share them may change them
        // meanwhile, as on Linux; nothing here depends on them staying the same.
        unsafe { std::slice::from_raw_parts(self.address(), self.size.get() as usize) }
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        if self.is_there() {
            shared::store().gone.push(self.offset());
        }
        if self.is_fixed() {
            return;
        }
        let free = &mut shared::store().free[usize::from(self.is_large())];
        free[usize::from(self.class)].push((self.start, self.given.get()));
    }
}

/// The contents of a file.
#[derive(Debug)]
pub enum Data {
    /// A small one.
    Bytes(Vec<u8>),
    /// In whole pages.
    Pages(Rc<Pages>),
    /// A small one in the file of an image: where, and its size.
    Fixed(usize, u32),
    /// In a folder of Windows, and not here yet. Only its size is known.
    Away(u64),
}

impl Data {
    /// The same contents, which are copied only if they are few.
    pub fn same(&self) -> Self {
        match self {
            Self::Bytes(bytes) => Self::Bytes(bytes.clone()),
            Self::Pages(pages) => Self::Pages(pages.clone()),
            &Self::Fixed(at, size) => Self::Fixed(at, size),
            &Self::Away(size) => Self::Away(size),
        }
    }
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
            // They have to be asked for before.
            Self::Away(_) => &[],
            // SAFETY: all the processes have the file there, and it does not change.
            Self::Fixed(at, size) => unsafe {
                std::slice::from_raw_parts(*at as *const u8, *size as usize)
            },
        }
    }
}

impl Data {
    /// Contents of this size that are not here yet.
    pub fn away(size: u64) -> Self {
        if size == 0 {
            Self::default()
        } else {
            Self::Away(size)
        }
    }

    /// Room for contents of this size, with zeros.
    pub fn blank(size: u64) -> Result<Self, Errno> {
        let mut new = Self::default();
        new.resize(size)?;
        Ok(new)
    }

    /// How many bytes there are, wherever they are.
    pub fn size(&self) -> u64 {
        match self {
            Self::Away(size) => *size,
            other => other.len() as u64,
        }
    }

    /// Contents that are in the file of an image, which never goes away.
    pub fn fixed(bytes: &'static [u8]) -> Self {
        let (at, size) = (bytes.as_ptr() as usize, bytes.len() as u64);
        let offset = (at - STORE) as u64;
        if size < MAP_FROM || !offset.is_multiple_of(PAGE) {
            return Self::Fixed(at, size as u32);
        }
        Pages::fixed(bytes).map_or(Self::Fixed(at, size as u32), Self::Pages)
    }

    /// The pages, whatever they are for.
    pub fn whole(&self) -> Option<&Rc<Pages>> {
        match self {
            Self::Pages(pages) => Some(pages),
            _ => None,
        }
    }

    /// The pages, if they are a file of Windows.
    pub fn there(&self) -> Option<&Rc<Pages>> {
        self.pages().filter(|p| p.is_there())
    }

    /// Whether they are in the file of an image.
    pub fn is_fixed(&self) -> bool {
        match self {
            Self::Bytes(_) | Self::Away(_) => false,
            Self::Pages(pages) => pages.is_fixed(),
            Self::Fixed(..) => true,
        }
    }

    /// Makes a copy of the first `size` bytes if they are of an image, for them to be changed.
    fn own(&mut self, size: u64) -> Result<(), Errno> {
        if self.is_fixed() {
            let bytes = &self[..self.len().min(size as usize)];
            *self = if bytes.len() <= SMALL {
                Self::Bytes(bytes.to_vec())
            } else {
                Self::Pages(Pages::with(bytes)?)
            };
        }
        Ok(())
    }

    fn move_to_pages(&mut self, room: u64, is_large: bool) -> Result<&Rc<Pages>, Errno> {
        let new = Pages::among(room.max(self.len() as u64), is_large)?;
        new.set_size_but(self.len() as u64, 0..self.len() as u64)?;
        new.write(0, self);
        *self = Self::Pages(new);
        match self {
            Self::Pages(pages) => Ok(pages),
            _ => Err(Errno::IO),
        }
    }

    /// How much room to take for one of this size that grows. Each time that it does not fit, all of
    /// it has to be copied, and it cannot be if programs share it. Only addresses are taken, and
    /// while there are many, it is better to take more.
    fn room_for(size: u64, is_large: bool) -> u64 {
        let times = if size >= LARGE && shared::store().has_plenty(is_large) {
            16
        } else {
            2
        };
        size.saturating_mul(times).min(size.saturating_add(1 << 30))
    }

    /// Changes the size. What is new are zeros.
    pub fn resize(&mut self, size: u64) -> Result<(), Errno> {
        self.resize_but(size, 0..0)
    }

    /// The same, but some bytes may have anything, because they are going to be written now.
    fn resize_but(&mut self, size: u64, but: Range<u64>) -> Result<(), Errno> {
        self.own(size)?;
        match self {
            Self::Bytes(bytes) if size <= SMALL as u64 => {
                bytes.resize(size as usize, 0);
                return Ok(());
            }
            Self::Pages(pages) if size <= pages.room() => return pages.set_size_but(size, but),
            Self::Pages(pages) if pages.mapped.get() && Rc::strong_count(pages) > 1 => {
                return Err(Errno::NOSPC);
            }
            Self::Away(_) => return Err(Errno::IO),
            _ => {}
        }
        // One that has been given a size at once may be for programs to share it, and a program is
        // to be run.
        let is_large = shared::HAS_LARGE
            && size >= LARGE
            && !but.is_empty()
            && !self.is_empty()
            && !self.starts_with(b"\x7fELF");
        self.move_to_pages(Self::room_for(size, is_large), is_large)?
            .set_size_but(size, but)
    }

    /// Writes from `at` on, and makes it larger if needed.
    pub fn write(&mut self, at: u64, bytes: &[u8]) -> Result<(), Errno> {
        self.own(u64::MAX)?;
        let end = at + bytes.len() as u64;
        if end > self.len() as u64 {
            self.resize_but(end, at..end)?;
        }
        match self {
            Self::Bytes(all) => all[at as usize..end as usize].copy_from_slice(bytes),
            Self::Pages(pages) => pages.write(at, bytes),
            Self::Fixed(..) | Self::Away(_) => return Err(Errno::IO),
        }
        Ok(())
    }

    /// The pages, for a program to have the first `size` bytes in its memory and share them.
    pub fn share(&mut self, size: u64) -> Result<Rc<Pages>, Errno> {
        self.own(u64::MAX)?;
        let pages = match self {
            Self::Pages(pages)
                if !pages.is_large() && (pages.mapped.get() || size <= pages.room()) =>
            {
                pages
            }
            Self::Pages(pages) if pages.is_large() => {
                let room = Self::room_for(size.max(pages.size()), false);
                self.move_to_pages(room, false)?
            }
            _ => self.move_to_pages(size.max(ROOM), false)?,
        };
        pages.prepare(size)?;
        pages.mapped.set(true);
        Ok(pages.clone())
    }

    /// Gets it ready for programs to have it in their memory.
    pub fn be_for_programs(&mut self) -> Result<(), Errno> {
        if let Self::Pages(pages) = self
            && pages.is_large()
        {
            let room = Self::room_for(pages.size(), false);
            self.move_to_pages(room, false)?;
        }
        Ok(())
    }

    /// The pages, if it is in some that programs can have in their memory: here, for one to have a
    /// copy of its own.
    pub fn pages(&self) -> Option<&Rc<Pages>> {
        match self {
            Self::Bytes(_) | Self::Fixed(..) | Self::Away(_) => None,
            Self::Pages(pages) => Some(pages).filter(|p| !p.is_large()),
        }
    }
}
