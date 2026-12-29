//! The memory of the program: which parts of its address space it has, and with what rights.
//!
//! What is of this engine is out of [`ALL`]. The code of programs is as it is in their files: Linux
//! itself tells of the calls that they make (see [`thread`](crate::thread)).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::ops::Range;
use std::rc::Rc;
use std::sync::Once;

use crate::data::Pages;
use crate::errno::Errno;
use crate::rewrite::Codes;
use crate::scatter::Scatter;
use crate::{patches, shared};

/// Size of a page.
pub const PAGE: u64 = 4 << 10;
/// What is kept under the first stack, for nothing else.
pub const UNDER_STACK: u64 = 64 << 10;
/// All that a program can have. It is lower than anything that Linux gives without being told where,
/// and than what the container [shares](crate::shared).
const ALL: Range<u64> = 64 << 10..0x3000_0000_0000;
/// Where what nobody has given a place to goes.
const HIGH: Range<u64> = 0x1000_0000_0000..0x1800_0000_0000;
/// Where files go.
const VIEWS: Range<u64> = 0x1800_0000_0000..0x1c00_0000_0000;
/// Where the addresses for programs end in Linux.
const TOP: u64 = (1 << 47) - PAGE;

/// Where something that a program wants really is.
pub fn real(address: u64) -> u64 {
    address
}

/// Where this process has what is at an address of the program: there.
pub fn there(address: u64) -> u64 {
    address
}

/// Whether an address is of the memory of the program.
pub fn is_there(address: u64) -> bool {
    is_guest(address)
}

/// Whether an address can be of a program.
pub fn is_guest(address: u64) -> bool {
    ALL.contains(&address)
}

/// What the program may do with a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(pub u32);

impl Rights {
    /// Nothing.
    pub const NONE: Self = Self(0);
    /// Read and write.
    pub const WRITE: Self = Self(3);
    /// Whether it may run what is there.
    pub fn executes(self) -> bool {
        self.0 & 4 != 0
    }

    /// What Linux calls them.
    fn there(self) -> i32 {
        (self.0 & 7).cast_signed()
    }
}

/// A piece of the memory.
#[derive(Clone)]
struct Region {
    end: u64,
    rights: Rights,
    /// What it has besides what the program put.
    kind: Contents,
    /// The pages that others can see too, and where in the store this piece of them is.
    shared: Option<(Option<Rc<Pages>>, u64)>,
}

impl Region {
    /// The part of it, which is at `start`, from `at` on.
    fn from(&self, start: u64, at: u64) -> Self {
        let mut new = self.clone();
        if let Some((_, offset)) = &mut new.shared {
            *offset += at - start;
        }
        new
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Contents {
    /// Zeros at first.
    Nothing,
    /// Part of a file.
    File,
    /// Pages that others can see.
    Shared,
}

/// What an instruction wanted to do at an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Run,
}

/// Which file is in a piece of memory.
#[derive(Debug, Clone, Copy)]
pub struct Mapped {
    /// Its place in the tree, and its number.
    pub id: usize,
    pub number: u64,
    /// Where in the file.
    pub offset: u64,
}

impl Mapped {
    /// The same file, from `more` bytes on.
    fn from(self, more: u64) -> Self {
        Self {
            offset: self.offset + more,
            ..self
        }
    }
}

/// How memory may change its place.
#[derive(Debug, Clone, Copy, Default)]
pub struct Move {
    /// Whether it may.
    pub may: bool,
    /// Where it has to go.
    pub to: Option<u64>,
    /// Whether the old place stays, without what it had.
    pub leaves: bool,
}

/// What a child still has to put in its memory: nothing, as its parent does it all.
pub struct Snapshot;

impl Snapshot {
    /// Nothing.
    #[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
    pub fn load(&self, _kept: Option<Kept>) -> Result<(), Errno> {
        Ok(())
    }
}

/// What is left of a program for the next: nothing here.
pub enum Kept {}

impl Kept {
    /// Never.
    pub fn new(_memory: &mut Memory) -> Option<Self> {
        None
    }

    /// There is none.
    pub fn shape(&self) -> u64 {
        match *self {}
    }

    /// There is none.
    pub fn clear(self) -> Result<(), Errno> {
        match self {}
    }
}

/// How the code of a program is not as it was, for whoever [looks at it](crate::trace).
#[derive(Clone, Default)]
pub struct Changed {
    /// Somebody was looking when the program started: so as little as possible changes, always in its
    /// place, and it is known.
    pub is_plain: bool,
    /// What there was at each address that has changed since then.
    pub changed: BTreeMap<u64, u8>,
    /// Where whoever looks has written: what this engine had there, and what they want.
    pub breaks: BTreeMap<u64, (u8, u8)>,
    /// Where there is a call that is now an exception.
    pub calls: BTreeSet<u64>,
}

impl Changed {
    fn forget(&mut self, range: &Range<u64>) {
        if self.is_plain || !self.breaks.is_empty() || !self.calls.is_empty() {
            self.changed.retain(|at, _| !range.contains(at));
            self.breaks.retain(|at, _| !range.contains(at));
            self.calls.retain(|at| !range.contains(at));
        }
    }
}

/// The address space.
#[derive(Clone)]
pub struct Memory {
    /// What there is in its code that is not of it.
    pub code: Changed,
    /// The shorter ways for its calls.
    pub added: patches::Added,
    /// By the address where they start. They do not overlap.
    regions: BTreeMap<u64, Region>,
    /// The files that are in memory, only to tell the program: where each starts and ends.
    files: BTreeMap<u64, (u64, Mapped)>,
    /// Start and current end of the heap that `brk` moves.
    heap: Range<u64>,
    stack: Range<u64>,
    /// The ones that have [`UNDER_STACK`] bytes more below: where each starts.
    with_room: BTreeSet<u64>,
    /// By how much they are not where they could be.
    apart: Scatter,
}

/// Whether code changes in the same way at two addresses.
pub fn is_same_kind(_a: u64, _b: u64) -> bool {
    true
}

/// Rounds up to whole pages.
pub fn pages(size: u64) -> Result<u64, Errno> {
    Ok(size.checked_add(PAGE - 1).ok_or(Errno::NOMEM)? & !(PAGE - 1))
}

/// To be told that the programs are of 32 bits, which never happens.
pub fn be_for_narrow() {}

/// Whether that was said.
pub fn is_for_narrow() -> bool {
    false
}

/// Nothing has to be reserved. Returns whether programs that cannot be moved have where to be.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the other systems have to reserve"
)]
pub fn reserve() -> Result<bool, String> {
    Ok(true)
}

fn good(ok: bool) -> Result<(), Errno> {
    static TOLD: Once = Once::new();
    if ok {
        return Ok(());
    }
    TOLD.call_once(|| {
        let error = std::io::Error::last_os_error();
        eprintln!("silobox: Linux does not give the memory: {error}");
    });
    Err(Errno::NOMEM)
}

/// Puts zeros, in the place of what there was.
fn fill(range: &Range<u64>, rights: Rights) -> Result<(), Errno> {
    let kind = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED | libc::MAP_NORESERVE;
    let (at, rights) = (range.start as *mut c_void, rights.there());
    // SAFETY: the addresses are of the program, which has given up what was there.
    good(unsafe { libc::mmap(at, length(range), rights, kind, -1, 0) } == at)
}

fn set_rights(range: &Range<u64>, rights: Rights) -> Result<(), Errno> {
    let (at, rights) = (range.start as *mut c_void, rights.there());
    // SAFETY: the addresses are of the program, and there is something there.
    good(unsafe { libc::mprotect(at, length(range), rights) } == 0)
}

/// Leaves nothing.
fn leave(range: &Range<u64>) -> Result<(), Errno> {
    // SAFETY: as in `fill`.
    good(unsafe { libc::munmap(range.start as *mut c_void, length(range)) } == 0)
}

/// Puts pages of the [store](crate::shared::STORE) at `to`. With `own`, what changes there is only for
/// this process.
fn view(place: u64, to: &Range<u64>, own: bool, rights: Rights) -> Result<(), Errno> {
    let (file, from) = shared::file_of(place).ok_or(Errno::NOMEM)?;
    let kind = if own {
        libc::MAP_PRIVATE | libc::MAP_NORESERVE
    } else {
        libc::MAP_SHARED
    };
    let (at, rights) = (to.start as *mut c_void, rights.there());
    let kind = kind | libc::MAP_FIXED;
    // SAFETY: as in `fill`.
    good(unsafe { libc::mmap(at, length(to), rights, kind, file, from) } == at)
}

fn length(range: &Range<u64>) -> usize {
    (range.end - range.start) as usize
}

fn is_in(range: &Range<u64>, all: &Range<u64>) -> bool {
    all.start <= range.start && range.end <= all.end
}

impl Memory {
    /// Nothing yet.
    pub fn new(_low: bool, _cards: bool) -> Self {
        Self {
            regions: BTreeMap::new(),
            files: BTreeMap::new(),
            // Everything else is given from the other end.
            heap: HIGH.start..HIGH.start,
            stack: 0..0,
            with_room: BTreeSet::new(),
            apart: Scatter::default(),
            code: Changed::default(),
            added: patches::Added::default(),
        }
    }

    /// To be told where a program that cannot be moved goes, which can be anywhere.
    pub fn be_low(&mut self, _range: &Range<u64>) {}

    /// The same for a child that runs in it.
    pub fn lend(&self) -> Self {
        self.clone()
    }

    /// Whether something may go at an address that is only a wish of the program.
    #[expect(clippy::unused_self, reason = "as in macOS")]
    pub fn suits(&self, _address: u64) -> bool {
        true
    }

    /// Where what nobody has given a place to goes, and where files go.
    const PLACES: [Range<u64>; 2] = [HIGH, VIEWS];

    /// Puts all somewhere else, for nobody to know where. Only when there is nothing yet.
    pub fn scatter(&mut self) -> Result<(), Errno> {
        self.apart = Scatter::new()?;
        let start = HIGH.start + self.apart.heap;
        self.heap = start..start;
        Ok(())
    }

    /// How far from its end the stack starts.
    pub fn stack_gap(&self) -> u64 {
        self.apart.stack
    }

    /// The free place of `size` bytes in one of [`Memory::PLACES`].
    fn find(&self, place: usize, size: u64) -> Result<u64, Errno> {
        let all = &Self::PLACES[place];
        let scattered = self.find_in(&self.apart.part(place, all), size);
        scattered.or_else(|_| self.find_in(all, size))
    }

    fn is_inside(range: &Range<u64>) -> bool {
        let is_good = range.start < range.end
            && range.start.is_multiple_of(PAGE)
            && range.end.is_multiple_of(PAGE);
        is_good && is_in(range, &ALL)
    }

    /// Whether an address is where programs are.
    #[expect(clippy::unused_self, reason = "as in macOS")]
    pub fn has(&self, address: u64) -> bool {
        is_guest(address)
    }

    /// Fails if the program does not have all of these addresses.
    pub fn is_all(&self, range: &Range<u64>) -> Result<u64, Errno> {
        let mut at = range.start;
        for (start, region) in self.overlapping(range) {
            if start > at {
                break;
            }
            at = region.end;
        }
        if at >= range.end {
            Ok(0)
        } else {
            Err(Errno::NOMEM)
        }
    }

    /// Takes these addresses: those that can be given always can.
    pub fn reach(&mut self, _range: &Range<u64>) {}

    /// Another with nothing.
    pub fn empty(&self) -> Self {
        Self::new(false, false)
    }

    /// The files of the computer that it has: none, as they are copied.
    pub fn files(&self) -> Vec<(u64, u64)> {
        Vec::new()
    }

    /// Whether it is worth keeping when its program ends: never.
    pub fn is_as_born(&self) -> bool {
        false
    }

    /// Whether the process has to be [watched](crate::deep).
    pub fn is_deep(&self) -> bool {
        false
    }

    /// Lets go of the pages of the files, for the rest to be done without the lock.
    pub fn forget_pages(&mut self) {
        for region in self.regions.values_mut() {
            region.shared = None;
        }
    }

    /// Takes everything back, also what others have left in this process.
    pub fn clear(&mut self) -> Result<(), Errno> {
        self.added.forget(&ALL);
        leave(&ALL)?;
        *self = self.empty();
        Ok(())
    }

    /// Its size, and how much of it may be used.
    pub fn size(&self) -> (u64, u64) {
        let mut out = (0, 0);
        for (start, region) in &self.regions {
            out.0 += region.end - start;
            if region.rights != Rights::NONE {
                out.1 += region.end - start;
            }
        }
        out
    }

    /// All that the program has: where, the bits of its rights, and what it is.
    pub fn regions(&self) -> impl Iterator<Item = (Range<u64>, u32, &'static str)> {
        self.regions.iter().map(|(&start, region)| {
            let note = if self.stack.contains(&start) {
                "[stack]"
            } else if start == self.heap.start && !self.heap.is_empty() {
                "[heap]"
            } else if region.kind == Contents::Shared {
                "shared"
            } else {
                ""
            };
            (start..region.end, region.rights.0, note)
        })
    }

    /// Says where the first stack is. There have to be [`UNDER_STACK`] bytes below, for nothing else.
    pub fn set_stack(&mut self, stack: Range<u64>) {
        self.stack = stack;
    }

    /// Somewhere for the stack of a thread, with [`UNDER_STACK`] bytes below, for nothing else.
    pub fn map_stack(
        &mut self,
        size: u64,
        rights: Rights,
        codes: &mut Codes,
    ) -> Result<u64, Errno> {
        let all = size.checked_add(UNDER_STACK).ok_or(Errno::NOMEM)?;
        let below = self.map(None, all, rights)?;
        let start = below + UNDER_STACK;
        self.protect(below..start, Rights::NONE, codes)?;
        self.with_room.insert(start);
        Ok(start)
    }

    /// Makes a stack tell when it overflows. Linux always does, in another stack.
    pub fn watch_stack(&mut self, _at: u64) {}

    /// Whether an address is in a page that tells that.
    pub fn is_under_stack(&self, _address: u64) -> bool {
        false
    }

    /// Where in the section of the files an address is, if it is in one that is shared.
    pub fn place(&self, address: u64) -> Option<u64> {
        let (start, region) = self.regions.range(..=address).next_back()?;
        let (_, offset) = region.shared.as_ref().filter(|_| address < region.end)?;
        Some(offset + address - start)
    }

    /// Takes back the pages of a file that start at an address.
    pub fn unmap_view(&mut self, at: u64) -> Result<(), Errno> {
        // What is shared may be in several pieces, one after another.
        let Some((pages, mut offset)) = self.regions.get(&at).and_then(|r| r.shared.clone()) else {
            return Err(Errno::INVAL);
        };
        let first = pages.as_ref().map(|p| p.offset());
        let mut end = at;
        while let Some(region) = self.regions.get(&end)
            && let Some((pages, from)) = &region.shared
            && *from == offset
            && pages.as_ref().map(|p| p.offset()) == first
        {
            offset += region.end - end;
            end = region.end;
        }
        self.unmap(at..end)
    }

    /// Addresses for `size` bytes, that the program cannot use yet, where files go.
    pub fn map_nothing(&mut self, size: u64) -> Result<u64, Errno> {
        let at = self.find(1, pages(size)?)?;
        self.map(Some(at), size, Rights::NONE)
    }

    /// Puts pages of a file in the memory of the program.
    pub fn map_file(
        &mut self,
        at: Option<u64>,
        size: u64,
        rights: Rights,
        (pages, offset): (&Rc<Pages>, u64),
        codes: &mut Codes,
    ) -> Result<u64, Errno> {
        let start = self.map_view(at, size, pages, offset, true)?;
        self.protect(start..start + self::pages(size)?, rights, codes)?;
        Ok(start)
    }

    /// Puts pages of a file in the memory of the program. With `own`, its changes are only for
    /// it, and whoever calls this has to say what the program can do.
    pub fn map_view(
        &mut self,
        at: Option<u64>,
        size: u64,
        pages: &Rc<Pages>,
        offset: u64,
        own: bool,
    ) -> Result<u64, Errno> {
        let size = self::pages(size)?;
        let start = match at {
            Some(at) => at,
            None => self.find(1, size)?,
        };
        let range = start..start.checked_add(size).ok_or(Errno::NOMEM)?;
        self.check(&range)?;
        let place = pages.offset() + offset;
        // The engine never needs more than what the program can have.
        let first = if own { Rights(1) } else { Rights::WRITE };
        view(place, &range, own, first)?;
        self.with_room.remove(&start);
        self.cut(&range);
        self.regions.insert(
            start,
            Region {
                end: range.end,
                rights: first,
                kind: if own {
                    Contents::File
                } else {
                    Contents::Shared
                },
                shared: (!own).then(|| (Some(pages.clone()), place)),
            },
        );
        Ok(start)
    }

    #[expect(clippy::unused_self, reason = "it reads better")]
    fn check(&self, range: &Range<u64>) -> Result<(), Errno> {
        if Self::is_inside(range) {
            Ok(())
        } else {
            Err(Errno::NOMEM)
        }
    }

    /// The free place of `size` bytes below 2 GB: there is none.
    #[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
    pub fn find_low(&self, _size: u64) -> Result<Option<u64>, Errno> {
        Ok(None)
    }

    /// The free place of `size` bytes nearest to the top of a range.
    fn find_in(&self, all: &Range<u64>, size: u64) -> Result<u64, Errno> {
        let mut top = all.end;
        for (&start, region) in self.regions.range(all.clone()).rev() {
            if top - region.end.min(top) >= size {
                break;
            }
            top = start;
        }
        top.checked_sub(size)
            .filter(|&start| start >= all.start)
            .ok_or(Errno::NOMEM)
    }

    fn overlapping(&self, range: &Range<u64>) -> impl Iterator<Item = (u64, &Region)> {
        let first = self
            .regions
            .range(..range.start)
            .next_back()
            .filter(|(_, r)| r.end > range.start);
        first
            .into_iter()
            .chain(self.regions.range(range.start..range.end.max(range.start)))
            .map(|(&start, region)| (start, region))
    }

    /// The parts of the regions that are in a range.
    fn parts_in(&self, range: &Range<u64>) -> Vec<(Range<u64>, Region)> {
        self.overlapping(range)
            .map(|(start, region)| {
                let part = start.max(range.start)..region.end.min(range.end);
                let region = region.from(start, part.start);
                (part, region)
            })
            .collect()
    }

    /// Takes `range` out of the regions, cutting those that are only partly in it.
    fn cut(&mut self, range: &Range<u64>) {
        self.added.forget(range);
        self.code.forget(range);
        let files: Vec<_> = self.files_in(range).map(|(part, _)| part).collect();
        for part in files {
            let Some((&start, &(end, file))) = self.files.range(..=part.start).next_back() else {
                continue;
            };
            self.files.remove(&start);
            if start < part.start {
                self.files.insert(start, (part.start, file));
            }
            if part.end < end {
                self.files
                    .insert(part.end, (end, file.from(part.end - start)));
            }
        }
        let found: Vec<_> = self.overlapping(range).map(|(start, _)| start).collect();
        for start in found {
            let Some(region) = self.regions.remove(&start) else {
                continue;
            };
            if region.end > range.end {
                let rest = region.from(start, range.end);
                self.regions.insert(range.end, rest);
            }
            if start < range.start {
                let end = range.start;
                self.regions.insert(start, Region { end, ..region });
            }
        }
    }

    /// Puts what a part of the memory is now, in the place of what it was.
    fn note(&mut self, part: &Range<u64>, region: Region) {
        self.cut_regions(part);
        let end = part.end;
        self.regions.insert(part.start, Region { end, ..region });
    }

    /// The same as [`Memory::cut`], but the files stay.
    fn cut_regions(&mut self, range: &Range<u64>) {
        let files = std::mem::take(&mut self.files);
        self.cut(range);
        self.files = files;
    }

    /// Gives the program zeroed memory: at `at`, in the place of what was there, or where there
    /// is room.
    pub fn map(&mut self, at: Option<u64>, size: u64, rights: Rights) -> Result<u64, Errno> {
        let size = pages(size)?;
        if size == 0 {
            return Err(Errno::INVAL);
        }
        let start = match at {
            Some(at) => at,
            None => self.find(0, size)?,
        };
        let range = start..start.checked_add(size).ok_or(Errno::NOMEM)?;
        self.check(&range)?;
        fill(&range, rights)?;
        self.with_room.remove(&start);
        self.cut(&range);
        self.regions.insert(
            start,
            Region {
                end: range.end,
                rights,
                kind: Contents::Nothing,
                shared: None,
            },
        );
        Ok(start)
    }

    /// The same for a lot of memory that the program does not expect to use whole. Linux only
    /// gives what is used.
    pub fn map_later(&mut self, at: Option<u64>, size: u64) -> Result<u64, Errno> {
        self.map(at, size, Rights::WRITE)
    }

    /// Memory for a program, which will have files in it.
    pub fn map_for_files(&mut self, size: u64, _is_first: bool) -> Result<u64, Errno> {
        let at = self.find(1, pages(size)?)?;
        self.map(Some(at), size, Rights::WRITE)
    }

    /// Whether what is at an address is code.
    pub fn is_code(&self, address: u64) -> bool {
        let place = address..address + 1;
        let mut found = self.overlapping(&place);
        found.any(|(_, r)| r.rights.executes())
    }

    /// To be told that somebody else has written: there is nothing to do.
    pub fn has_changed(&mut self, _range: &Range<u64>) {}

    /// Moves the end of the heap and returns it. If it cannot be there, it stays.
    pub fn brk(&mut self, end: u64) -> u64 {
        let Range { start, end: old } = self.heap;
        let (Ok(new_top), Ok(old_top)) = (pages(end), pages(old)) else {
            return old;
        };
        if end < start {
            return old;
        }
        let done = match new_top.cmp(&old_top) {
            std::cmp::Ordering::Equal => Ok(()),
            std::cmp::Ordering::Less => self.unmap(new_top..old_top),
            std::cmp::Ordering::Greater if !self.is_free(&(old_top..new_top)) => Err(Errno::NOMEM),
            std::cmp::Ordering::Greater => self
                .map(Some(old_top), new_top - old_top, Rights::WRITE)
                .map(drop),
        };
        if done.is_ok() {
            self.heap.end = end;
        }
        self.heap.end
    }

    /// Somewhere to leave things that a program of 32 bits cannot get to.
    pub fn map_apart(&mut self, size: u64) -> Result<u64, Errno> {
        let at = self.find(0, pages(size)?)?;
        self.map(Some(at), size, Rights::WRITE)
    }

    /// The one of a child, whose process already has all of it.
    pub fn for_child(&mut self) -> Self {
        self.clone()
    }

    /// Where the program is, for who looks at it: a thread is never told to be in a detour.
    #[expect(clippy::unused_self, reason = "as in Windows")]
    pub fn shown_place(&self, place: u64) -> u64 {
        place
    }

    /// Whether an address is in the code that this engine adds to the program.
    pub fn is_detour(&self, address: u64) -> bool {
        self.added.has(address)
    }

    /// Whether all of these addresses are of code that only this process has.
    pub fn is_own_code(&self, range: Range<u64>) -> bool {
        const RUNS: u32 = 5;
        let is_own = |r: &Region| {
            // What is of all is not to be changed.
            r.kind != Contents::Shared && r.rights.0 & 7 == RUNS
        };
        let mut all = self.overlapping(&range);
        self.is_all(&range).is_ok() && all.all(|(_, r)| is_own(r))
    }

    /// A page for code of this engine, not further than `far` from an address.
    pub fn map_code_near(&mut self, address: u64, far: u64) -> Result<u64, Errno> {
        let around = address.saturating_sub(far).max(ALL.start)..(address + far).min(ALL.end);
        let around = around.start.next_multiple_of(PAGE)..around.end & !(PAGE - 1);
        let at = self.find_in(&around, PAGE)?;
        self.map(Some(at), PAGE, Rights(5))
    }

    /// Changes some code, which has to be of [this process](Memory::is_own_code). Others may be running
    /// it.
    #[expect(clippy::unused_self, reason = "they are its addresses")]
    pub fn write_code(&mut self, at: u64, bytes: &[u8]) -> bool {
        let end = (at + bytes.len() as u64).next_multiple_of(PAGE);
        let pages = at & !(PAGE - 1)..end;
        if set_rights(&pages, Rights(7)).is_err() {
            return false;
        }
        // SAFETY: the pages are of the program, and can be written now.
        unsafe { patches::write(at, bytes) };
        set_rights(&pages, Rights(5)).is_ok()
    }

    /// Makes memory be zeros again, where it was so at first.
    pub fn renew(&mut self, range: Range<u64>) -> Result<(), Errno> {
        self.check(&range)?;
        for (part, region) in self.parts_in(&range) {
            if region.kind == Contents::Nothing {
                fill(&part, region.rights)?;
            }
        }
        Ok(())
    }

    /// Changes the size of a piece of memory, in its place or in another.
    pub fn resize(&mut self, at: u64, old: u64, new: u64, how: Move) -> Result<u64, Errno> {
        let (old, new) = (pages(old)?, pages(new)?);
        if !at.is_multiple_of(PAGE) || new == 0 || old == 0 || how.leaves && old != new {
            return Err(Errno::INVAL);
        }
        let range = at..at.checked_add(old).ok_or(Errno::FAULT)?;
        self.check(&range).map_err(|_| Errno::FAULT)?;
        // There is nothing here for the program: musl looks for it to know the size of the stack.
        if (self.stack.start.saturating_sub(UNDER_STACK)..self.stack.start).contains(&at) {
            return Err(Errno::FAULT);
        }
        let region = self.overlapping(&(at..at + 1)).next();
        let region = region.ok_or(Errno::FAULT)?.1.clone();
        if how.to.is_none() && !how.leaves {
            if new <= old {
                if new < old {
                    self.unmap(at + new..range.end)?;
                }
                return Ok(at);
            }
            if region.kind != Contents::Shared && self.is_free(&(range.end..at + new)) {
                self.map(Some(range.end), new - old, region.rights)?;
                return Ok(at);
            }
            if !how.may {
                return Err(Errno::NOMEM);
            }
        }
        if let Some(to) = how.to {
            let there = to..to.checked_add(new).ok_or(Errno::INVAL)?;
            if !to.is_multiple_of(PAGE) || there.start < range.end && range.start < there.end {
                return Err(Errno::INVAL);
            }
            self.check(&there)?;
        }
        let kept = range.start..range.start + old.min(new);
        let files: Vec<_> = self.files_in(&kept).collect();
        let to = if region.kind == Contents::Shared {
            self.move_shared(&kept, new, how.to)?
        } else {
            self.move_own(&kept, new, how.to)?
        };
        for (part, file) in files {
            let start = part.start - at + to;
            self.note_file(start..start + (part.end - part.start), file);
        }
        if !how.leaves {
            self.unmap(range)?;
        } else if region.kind == Contents::Nothing {
            self.renew(range)?;
        }
        Ok(to)
    }

    /// Puts in another place what others see too.
    fn move_shared(&mut self, from: &Range<u64>, new: u64, to: Option<u64>) -> Result<u64, Errno> {
        let parts = self.parts_in(from);
        let Some((Some(pages), offset)) = parts.first().and_then(|(_, r)| r.shared.clone()) else {
            return Err(Errno::NOMEM);
        };
        let whole = |(part, region): &(Range<u64>, Region)| {
            let shared = region.shared.as_ref();
            shared.is_some_and(|s| s.1 == offset + part.start - from.start)
        };
        let offset_in = offset - pages.offset();
        if !parts.iter().all(whole) || offset_in + new > pages.room() {
            return Err(Errno::NOMEM);
        }
        let to = self.map_view(to, new, &pages, offset_in, false)?;
        self.copy_rights(&parts, from.start, to..to + new)?;
        Ok(to)
    }

    /// Takes to another place what only this process has.
    fn move_own(&mut self, from: &Range<u64>, new: u64, to: Option<u64>) -> Result<u64, Errno> {
        let parts = self.parts_in(from);
        if parts.iter().any(|(_, r)| r.kind == Contents::Shared) {
            return Err(Errno::NOMEM);
        }
        let to = self.map(to, new, Rights::WRITE)?;
        for (part, _) in &parts {
            let how = libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED;
            let (at, there) = (part.start, part.start - from.start + to);
            // SAFETY: both are of the program, and nobody expects anything where it goes.
            let done = unsafe {
                let (at, there) = (at as *mut c_void, there as *mut c_void);
                libc::mremap(at, length(part), length(part), how, there) == there
            };
            good(done)?;
            // What is told to be there still is, with nothing.
            fill(part, Rights::NONE)?;
        }
        self.copy_rights(&parts, from.start, to..to + new)?;
        Ok(to)
    }

    /// Leaves in `to` the same that there was from `start` on. The last one goes up to its end.
    fn copy_rights(
        &mut self,
        parts: &[(Range<u64>, Region)],
        start: u64,
        to: Range<u64>,
    ) -> Result<(), Errno> {
        for (i, (part, region)) in parts.iter().enumerate() {
            let at = part.start - start + to.start;
            let end = match i + 1 == parts.len() {
                true => to.end,
                false => at + (part.end - part.start),
            };
            if region.rights != Rights::WRITE {
                set_rights(&(at..end), region.rights)?;
            }
            self.note(&(at..end), region.clone());
        }
        Ok(())
    }

    /// Takes note of the file that is in `range`, to tell it to the program.
    pub fn note_file(&mut self, range: Range<u64>, file: Mapped) {
        self.files.insert(range.start, (range.end, file));
    }

    /// The files in `range`, and where each is.
    pub fn files_in(&self, range: &Range<u64>) -> impl Iterator<Item = (Range<u64>, Mapped)> {
        let before = self.files.range(..range.start).next_back();
        let all = before.into_iter().chain(self.files.range(range.clone()));
        all.filter_map(|(&start, &(end, file))| {
            let part = start.max(range.start)..end.min(range.end);
            (part.start < part.end).then(|| (part.clone(), file.from(part.start - start)))
        })
    }

    /// Whether all of `range` is free.
    pub fn is_free(&self, range: &Range<u64>) -> bool {
        Self::is_inside(range) && self.overlapping(range).next().is_none()
    }

    /// The same as [`Memory::map`], with `contents` at its start. Code is made ready to run.
    pub fn map_with(
        &mut self,
        at: Option<u64>,
        size: u64,
        rights: Rights,
        contents: &[u8],
        codes: &mut Codes,
    ) -> Result<u64, Errno> {
        let start = self.map(at, size, Rights::WRITE)?;
        let count = contents.len().min(size as usize);
        // SAFETY: just given, writable, and at least of that size.
        unsafe {
            std::ptr::copy_nonoverlapping(contents.as_ptr(), start as *mut u8, count);
        }
        if let Some(region) = self.regions.get_mut(&start) {
            region.kind = Contents::File;
        }
        self.protect(start..start + pages(size)?, rights, codes)?;
        Ok(start)
    }

    /// What the program has at `address`.
    pub fn read(&self, address: u64, size: u64) -> Result<&[u8], Errno> {
        if size == 0 {
            return Ok(&[]);
        }
        if !self.allows(address, size, false) {
            return Err(Errno::FAULT);
        }
        // SAFETY: the program has it and may read it. Its other threads may change it meanwhile,
        // as on Linux; nothing here depends on it staying the same.
        Ok(unsafe { std::slice::from_raw_parts(address as *const u8, size as usize) })
    }

    /// The same, to write on it.
    pub fn write(&mut self, address: u64, size: u64) -> Result<&mut [u8], Errno> {
        if size == 0 {
            return Ok(&mut []);
        }
        if !self.allows(address, size, true) {
            return Err(Errno::FAULT);
        }
        // SAFETY: as in `read`, and the program may write it.
        Ok(unsafe { std::slice::from_raw_parts_mut(address as *mut u8, size as usize) })
    }

    /// Copies `bytes` to `address`.
    pub fn put(&mut self, address: u64, bytes: &[u8]) -> Result<(), Errno> {
        self.write(address, bytes.len() as u64)?
            .copy_from_slice(bytes);
        Ok(())
    }

    /// A number at `address`.
    pub fn number(&self, address: u64) -> Result<u64, Errno> {
        let bytes = self.read(address, 8)?;
        Ok(bytes
            .iter()
            .rev()
            .fold(0, |all, &byte| all << 8 | u64::from(byte)))
    }

    /// The text at `address`, up to its NUL.
    pub fn text(&self, address: u64) -> Result<String, Errno> {
        self.text_up_to(address, 4096).ok_or(Errno::NAMETOOLONG)?
    }

    /// The same, for the arguments of a program, which may be much longer.
    pub fn long_text(&self, address: u64) -> Result<String, Errno> {
        self.text_up_to(address, 128 << 10).ok_or(Errno::TOOBIG)?
    }

    fn text_up_to(&self, address: u64, most: usize) -> Option<Result<String, Errno>> {
        let mut out = Vec::new();
        let mut at = address;
        while out.len() < most {
            let part = match self.read(at, PAGE - at % PAGE) {
                Ok(part) => part,
                Err(error) => return Some(Err(error)),
            };
            if let Some(end) = part.iter().position(|&b| b == 0) {
                out.extend(&part[..end]);
                if out.len() >= most {
                    return None;
                }
                return Some(Ok(silobox_common::decode(&out)));
            }
            out.extend(part);
            at += part.len() as u64;
        }
        None
    }

    /// Takes memory back. What was not given is not a mistake.
    pub fn take_back(&mut self, range: Range<u64>) -> Result<(), Errno> {
        self.unmap(range)
    }

    /// The same, for whatever this engine wants.
    pub fn unmap(&mut self, mut range: Range<u64>) -> Result<(), Errno> {
        let is_page = |at: u64| at.is_multiple_of(PAGE);
        if range.is_empty() || range.end > TOP || !is_page(range.start) || !is_page(range.end) {
            return Err(Errno::INVAL);
        }
        if self.overlapping(&range).next().is_some() {
            if self.with_room.remove(&range.start) {
                range.start -= UNDER_STACK;
            }
            for (part, _) in self.parts_in(&range) {
                leave(&part)?;
            }
            self.cut(&range);
        }
        Ok(())
    }

    /// Changes the rights of memory, all of which has to be given already.
    pub fn protect(
        &mut self,
        range: Range<u64>,
        rights: Rights,
        _codes: &mut Codes,
    ) -> Result<(), Errno> {
        if range.is_empty() {
            return Ok(());
        }
        self.check(&range)?;
        self.is_all(&range)?;
        for (part, region) in self.parts_in(&range) {
            if region.rights == rights {
                continue;
            }
            set_rights(&part, rights)?;
            self.note(&part, Region { rights, ..region });
        }
        Ok(())
    }

    /// To be told that the program is of 32 bits, which are not run here yet.
    #[expect(clippy::unused_self, reason = "as in Windows")]
    pub fn be_narrow(&self, _has_short_stacks: bool) -> Result<[u64; 2], Errno> {
        Err(Errno::NOEXEC)
    }

    /// Nor is this for any other.
    pub fn start_heap(&mut self, _at: u64) {}

    /// To be told that the program reads the code that it has and does not run it: it is as in its file.
    pub fn reads_code(&mut self) {}

    /// To be told that the program has libraries of Windows, which never happens.
    pub fn has_libraries(&mut self) {}

    /// Whether the program has something at an address.
    pub fn is_given(&self, address: u64) -> bool {
        address < TOP && self.overlapping(&(address..address + 1)).next().is_some()
    }

    /// Lets the program do what it wanted at an address, if it is this engine who did not let it, which
    /// is never.
    #[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
    pub fn turn(&mut self, _address: u64, _how: Access, _from: u64) -> Result<bool, Errno> {
        Ok(false)
    }

    /// Whether the program has all of `size` bytes from `address`, to read or also to write.
    pub fn allows(&self, address: u64, size: u64, write: bool) -> bool {
        let Some(end) = address.checked_add(size) else {
            return false;
        };
        if end >= TOP {
            return false;
        }
        // It is almost always in only one.
        if let Some((_, region)) = self.regions.range(..=address).next_back()
            && end <= region.end
            && address < region.end
        {
            return region.rights.0 & 7 != 0 && (!write || region.rights.0 & 2 != 0);
        }
        let mut next = address;
        for (start, region) in self.overlapping(&(address..end.max(address + 1))) {
            // On this processor what can be written or run can also be read.
            if start > next || region.rights.0 & 7 == 0 || write && region.rights.0 & 2 == 0 {
                return false;
            }
            next = region.end;
        }
        size == 0 || next >= end
    }
}
