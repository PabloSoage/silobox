//! The memory of the program: which parts of its address space it has, and with what rights.
//!
//! macOS lets programs have what they want at any address over the ones of its own, as Linux does,
//! so nothing is reserved. What is of this engine is out of [`ALL`].

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::ops::Range;
use std::rc::Rc;
use std::sync::Once;

use crate::data::{Pages, STORE};
use crate::errno::Errno;
use crate::ports::{self, Right};
use crate::rewrite::{self, Codes, Image};
use crate::shared;

/// Size of a page.
pub const PAGE: u64 = 16 << 10;
/// What is kept under the first stack, for nothing else.
pub const UNDER_STACK: u64 = 64 << 10;
/// All that a program can have. macOS keeps what is below for itself, and for graphics cards.
const ALL: Range<u64> = 0x0100_0000_0000..0x2800_0000_0000;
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
    /// Read and run.
    const RUN: Self = Self(5);

    /// Whether it may run what is there.
    pub fn executes(self) -> bool {
        self.0 & 4 != 0
    }

    /// Whether it wants to write and to run, which macOS does not allow at once.
    fn is_both(self) -> bool {
        self.0 & 6 == 6
    }

    /// What macOS calls them. What can be written or run can also be read.
    fn there(self) -> i32 {
        match self.0 & 7 {
            0 => libc::PROT_NONE,
            1 => libc::PROT_READ,
            4 | 5 => libc::PROT_READ | libc::PROT_EXEC,
            _ => libc::PROT_READ | libc::PROT_WRITE,
        }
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
    /// Code of this engine.
    Detours,
    /// Pages that may be written and run, but for macOS only one of the two at a time: so what
    /// they have is looked at before it runs. See [`Memory::turn`].
    Either,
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
    pub fn load(&self) -> Result<(), Errno> {
        Ok(())
    }
}

/// The address space.
#[derive(Clone)]
pub struct Memory {
    /// By the address where they start. They do not overlap.
    regions: BTreeMap<u64, Region>,
    /// The files that are in memory, only to tell the program: where each starts and ends.
    files: BTreeMap<u64, (u64, Mapped)>,
    /// Start and current end of the heap that `brk` moves.
    heap: Range<u64>,
    stack: Range<u64>,
    /// The ones that have [`UNDER_STACK`] bytes more below: where each starts.
    with_room: BTreeSet<u64>,
    /// Where handlers of signals that do not say where to go back do it.
    way_back: u64,
}

/// Rounds up to whole pages.
pub fn pages(size: u64) -> Result<u64, Errno> {
    Ok(size.checked_add(PAGE - 1).ok_or(Errno::NOMEM)? & !(PAGE - 1))
}

/// Nothing has to be reserved. Returns whether programs that cannot be moved have where to be:
/// macOS does not give the first 4 GB to anybody.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the other systems have to reserve"
)]
pub fn reserve() -> Result<bool, String> {
    Ok(false)
}

fn good(ok: bool) -> Result<(), Errno> {
    static TOLD: Once = Once::new();
    if ok {
        return Ok(());
    }
    TOLD.call_once(|| {
        let error = std::io::Error::last_os_error();
        eprintln!("silobox: macOS does not give the memory: {error}");
    });
    Err(Errno::NOMEM)
}

/// Puts zeros, in the place of what there was.
fn fill(range: &Range<u64>, rights: Rights) -> Result<(), Errno> {
    let mut kind = libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED;
    if rights == Rights::NONE {
        kind |= libc::MAP_NORESERVE;
    }
    let at = range.start as *mut c_void;
    // SAFETY: the addresses are of the program, which has given up what was there.
    good(unsafe { libc::mmap(at, length(range), rights.there(), kind, -1, 0) } == at)
}

fn set_rights(range: &Range<u64>, rights: Rights) -> Result<(), Errno> {
    // SAFETY: the addresses are of the program, and there is something there.
    good(unsafe { libc::mprotect(range.start as *mut c_void, length(range), rights.there()) } == 0)
}

/// Leaves nothing.
fn leave(range: &Range<u64>) -> Result<(), Errno> {
    // SAFETY: as in `fill`.
    good(unsafe { libc::munmap(range.start as *mut c_void, length(range)) } == 0)
}

/// Puts at `to` the same pages that there are at `from`, or a copy that is only made of what
/// changes.
fn view(from: u64, to: &Range<u64>, copy: bool) -> Result<(), Errno> {
    view_in(ports::own(), from, to, copy)
}

/// The same, in the memory of a process.
pub fn view_in(process: Right, from: u64, to: &Range<u64>, copy: bool) -> Result<(), Errno> {
    /// `VM_FLAGS_FIXED`, over what there is: `VM_FLAGS_OVERWRITE`.
    const HERE: i32 = 0x4000;
    /// For the children, the same pages or a copy: `VM_INHERIT_SHARE` and `VM_INHERIT_COPY`.
    const SAME: u32 = 0;
    const COPY: u32 = 1;
    unsafe extern "C" {
        #[allow(clippy::too_many_arguments, reason = "it is of macOS")]
        fn mach_vm_remap(
            to_task: u32,
            to: *mut u64,
            size: u64,
            mask: u64,
            flags: i32,
            from_task: u32,
            from: u64,
            copy: i32,
            now: *mut i32,
            most: *mut i32,
            inherit: u32,
        ) -> i32;
    }
    let (mut at, mut now, mut most) = (to.start, 0, 0);
    // SAFETY: as in `fill`, and the pages are there.
    let result = unsafe {
        let inherit = if copy { COPY } else { SAME };
        mach_vm_remap(
            process,
            &mut at,
            to.end - to.start,
            0,
            HERE,
            ports::own(),
            from,
            copy.into(),
            &mut now,
            &mut most,
            inherit,
        )
    };
    match result {
        0 => Ok(()),
        _ => Err(Errno::NOMEM),
    }
}

/// Makes the processor see code that has just been written.
fn settle_code(range: &Range<u64>) {
    unsafe extern "C" {
        fn sys_icache_invalidate(start: *const c_void, size: usize);
    }
    // SAFETY: there is something there.
    unsafe { sys_icache_invalidate(range.start as *const c_void, length(range)) };
}

fn length(range: &Range<u64>) -> usize {
    (range.end - range.start) as usize
}

fn is_inside(range: &Range<u64>) -> bool {
    range.start < range.end
        && range.start.is_multiple_of(PAGE)
        && range.end.is_multiple_of(PAGE)
        && ALL.start <= range.start
        && range.end <= ALL.end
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
            way_back: 0,
        }
    }

    /// Whether an address is where programs are.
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

    /// The same for a child, in a process of macOS that has nothing. What only this one sees, it
    /// gets as a copy, that is only made of what changes.
    pub fn for_child(&self, process: Right) -> Result<Self, Errno> {
        let mut all = self.regions.iter().peekable();
        while let Some((&start, region)) = all.next() {
            let shared = region.kind == Contents::Shared;
            let mut end = region.end;
            // Each piece keeps its rights.
            while let Some((_, next)) =
                all.next_if(|&(&next, r)| next == end && (r.kind == Contents::Shared) == shared)
            {
                end = next.end;
            }
            view_in(process, start, &(start..end), !shared)?;
        }
        Ok(self.clone())
    }

    /// The files of macOS that it has: none, as they are copied.
    pub fn files(&self) -> Vec<(u64, u64)> {
        Vec::new()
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
            } else if start == HIGH.start && !self.heap.is_empty() {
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

    /// Makes a stack tell when it overflows. macOS always does, in another stack.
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
        let at = self.find_in(&VIEWS, pages(size)?)?;
        self.map(Some(at), size, Rights::NONE)
    }

    /// Puts pages of a file in the memory of the program, with code ready to run.
    pub fn map_file(
        &mut self,
        at: Option<u64>,
        size: u64,
        rights: Rights,
        (pages, offset): (&Rc<Pages>, u64),
        codes: &mut Codes,
    ) -> Result<u64, Errno> {
        let size = self::pages(size)?;
        let origin = match pages.stamp() {
            Some(stamp) if rights.executes() && !rights.is_both() => {
                (pages.offset() + offset, size as usize, stamp)
            }
            _ => {
                let start = self.map_view(at, size, pages, offset, true)?;
                self.protect(start..start + size, rights, codes)?;
                return Ok(start);
            }
        };
        let start = match at {
            Some(at) => at,
            None => self.find_in(&VIEWS, size)?,
        };
        // Some libraries have more tables than code. Those are as in the file.
        let code = codes.around(size);
        if code != (0..size) {
            for part in [0..code.start, code.end..size] {
                if !part.is_empty() {
                    let (at, size) = (start + part.start, part.end - part.start);
                    self.map_view(Some(at), size, pages, offset + part.start, true)?;
                    self.set_region(at, size, rights, Contents::File)?;
                }
            }
            if !code.is_empty() {
                codes.skip(code.start);
                let from = (pages, offset + code.start);
                let size = code.end - code.start;
                self.map_file(Some(start + code.start), size, rights, from, codes)?;
            }
            return Ok(start);
        }
        if self.map_image(start, size, rights, codes.images(&origin))? {
            return Ok(start);
        }
        // The first time: a copy, that is changed and kept.
        self.map_view(Some(start), size, pages, offset, true)?;
        let range = start..start + size;
        set_rights(&range, Rights::WRITE)?;
        // SAFETY: just put there, and it can be written.
        let code = unsafe { std::slice::from_raw_parts_mut(start as *mut u8, size as usize) };
        let mut detours = (start, Vec::new());
        if let Some(plan) =
            shared::privately(|| rewrite::plan(code, start, codes.parts(0), || codes.functions(0)))
        {
            let at = match self::pages(plan.room() as u64)? {
                0 => start,
                size => self.find_near(&range, size)?,
            };
            detours = (at, plan.apply(code, at).ok_or(Errno::NOEXEC)?);
        }
        codes.keep_image(origin, code, start, (detours.0, &detours.1))?;
        if self.map_image(start, size, rights, codes.images(&origin))? {
            // The pages are the same for all the processes, so once is enough.
            settle_code(&range);
            if !detours.1.is_empty() {
                settle_code(&(detours.0..detours.0 + detours.1.len() as u64));
            }
            Ok(start)
        } else {
            Err(Errno::NOMEM)
        }
    }

    fn map_image(
        &mut self,
        start: u64,
        size: u64,
        rights: Rights,
        images: Vec<Image>,
    ) -> Result<bool, Errno> {
        for image in images {
            let at = start.wrapping_add(image.distance);
            if let Some(detours) = &image.detours {
                let size = self::pages(detours.size())?;
                if !self.is_free(&(at..at.saturating_add(size))) {
                    continue;
                }
                self.map_view(Some(at), size, detours, 0, true)?;
                self.set_region(at, size, Rights::RUN, Contents::Detours)?;
            }
            self.map_view(Some(start), size, &image.code, 0, true)?;
            self.set_region(start, size, rights, Contents::File)?;
            image.use_at(start);
            return Ok(true);
        }
        Ok(false)
    }

    /// Changes what a region that has just been made is.
    fn set_region(
        &mut self,
        at: u64,
        size: u64,
        rights: Rights,
        kind: Contents,
    ) -> Result<(), Errno> {
        set_rights(&(at..at + size), rights)?;
        if let Some(region) = self.regions.get_mut(&at) {
            (region.rights, region.kind) = (rights, kind);
        }
        Ok(())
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
            None => self.find_in(&VIEWS, size)?,
        };
        let range = start..start.checked_add(size).ok_or(Errno::NOMEM)?;
        self.check(&range)?;
        let place = pages.offset() + offset;
        // The engine never needs more than what the program can have.
        let first = if own { Rights(1) } else { Rights::WRITE };
        let from = STORE as u64 + place;
        view(from, &range, own).and_then(|()| set_rights(&range, first))?;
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

    fn check(&self, range: &Range<u64>) -> Result<(), Errno> {
        if is_inside(range) {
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

    /// A free place of `size` bytes within reach of a jump from all of `code`.
    fn find_near(&self, code: &Range<u64>, size: u64) -> Result<u64, Errno> {
        const REACH: u64 = (128 << 20) - (1 << 16);
        let lowest = code.end.saturating_sub(REACH);
        let highest = code.start + REACH;
        let mut candidates = vec![code.end];
        for (&start, region) in self.regions.range(lowest..highest) {
            candidates.push(region.end);
            candidates.extend(start.checked_sub(size));
        }
        candidates.sort_by_key(|c| c.abs_diff(code.start));
        let is_good = |&at: &u64| {
            let range = at..at + size;
            at >= lowest && range.end <= highest && self.is_free(&range)
        };
        candidates.into_iter().find(is_good).ok_or(Errno::NOMEM)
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
            None => self.find_in(&HIGH, size)?,
        };
        let range = start..start.checked_add(size).ok_or(Errno::NOMEM)?;
        self.check(&range)?;
        let (kind, real) = match rights.is_both() {
            true => (Contents::Either, Rights::WRITE),
            false => (Contents::Nothing, rights),
        };
        fill(&range, real)?;
        self.with_room.remove(&start);
        self.cut(&range);
        self.regions.insert(
            start,
            Region {
                end: range.end,
                rights,
                kind,
                shared: None,
            },
        );
        Ok(start)
    }

    /// The same for a lot of memory that the program does not expect to use whole. macOS only
    /// gives what is used.
    pub fn map_later(&mut self, at: Option<u64>, size: u64) -> Result<u64, Errno> {
        self.map(at, size, Rights::WRITE)
    }

    /// Memory for a program, which will have files in it.
    pub fn map_for_files(&mut self, size: u64) -> Result<u64, Errno> {
        let at = self.find_in(&VIEWS, pages(size)?)?;
        self.map(Some(at), size, Rights::WRITE)
    }

    /// Whether an address is in the code that this engine adds to the program.
    pub fn is_detour(&self, address: u64) -> bool {
        self.overlapping(&(address..address + 1))
            .any(|(_, r)| r.kind == Contents::Detours)
    }

    /// Makes memory be zeros again, where it was so at first.
    pub fn renew(&mut self, range: Range<u64>) -> Result<(), Errno> {
        self.check(&range)?;
        for (part, region) in self.parts_in(&range) {
            match region.kind {
                Contents::Nothing => fill(&part, region.rights)?,
                Contents::Either => fill(&part, Rights::WRITE)?,
                _ => {}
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
        /// From here on it is quicker not to copy.
        const MANY: usize = 256 << 10;
        let parts = self.parts_in(from);
        // Code has jumps to what is near it, and what cannot be read may have something.
        let good =
            |r: &Region| r.rights.0 & 1 != 0 && !r.rights.executes() && r.kind != Contents::Shared;
        if !parts.iter().all(|(_, region)| good(region)) {
            return Err(Errno::NOMEM);
        }
        let to = self.map(to, new, Rights::WRITE)?;
        let there = to..to + (from.end - from.start);
        if length(from) >= MANY {
            view(from.start, &there, true)?;
            set_rights(&there, Rights::WRITE)?;
        } else {
            for (part, _) in &parts {
                let there = part.start - from.start + to;
                // SAFETY: the old one is there and can be read, and there is room in the new one.
                unsafe {
                    let (from, to) = (part.start as *const u8, there as *mut u8);
                    std::ptr::copy_nonoverlapping(from, to, length(part));
                }
            }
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
        is_inside(range) && self.overlapping(range).next().is_none()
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
        let range = address & !(PAGE - 1)..pages(address + size)?;
        for (start, region) in self.overlapping(&range) {
            if region.kind == Contents::Either {
                let part = start.max(range.start)..region.end.min(range.end);
                set_rights(&part, Rights::WRITE)?;
            }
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
        codes: &mut Codes,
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
            let is_shared = region.kind == Contents::Shared;
            let is_either = rights.is_both() && !is_shared;
            let is_new = !region.rights.executes()
                || matches!(region.kind, Contents::File | Contents::Either);
            let is_code = rights.executes() && is_new && !is_shared && !is_either;
            if is_code {
                set_rights(&part, Rights::WRITE)?;
                self.make_runnable(&part, part.start - range.start, codes)?;
            }
            let (kind, real) = match region.kind {
                _ if is_either => (Contents::Either, Rights::WRITE),
                Contents::Either => (Contents::Nothing, rights),
                kind => (kind, rights),
            };
            set_rights(&part, real)?;
            if is_code {
                settle_code(&part);
            }
            self.note(
                &part,
                Region {
                    rights,
                    kind,
                    ..region
                },
            );
        }
        Ok(())
    }

    /// To be told that the program has libraries of Windows, which never happens.
    pub fn has_libraries(&mut self) {}

    /// Whether the program has something at an address.
    pub fn is_given(&self, address: u64) -> bool {
        address < TOP && self.overlapping(&(address..address + 1)).next().is_some()
    }

    /// Lets the program do what it wanted at an address, if it is in pages that macOS only lets
    /// write or run. Returns whether it was that.
    pub fn turn(&mut self, address: u64, how: Access, _from: u64) -> Result<bool, Errno> {
        if address >= TOP {
            return Ok(false);
        }
        let page = address & !(PAGE - 1);
        let range = page..page + PAGE;
        let is_either = self
            .overlapping(&range)
            .any(|(_, r)| r.kind == Contents::Either);
        if !is_either {
            return Ok(false);
        }
        set_rights(&range, Rights::WRITE)?;
        if how != Access::Run {
            return Ok(true);
        }
        // SAFETY: there, and writable. Other threads may be writing, as with any code that is
        // changed while it can run.
        let code =
            unsafe { std::slice::from_raw_parts_mut(range.start as *mut u8, length(&range)) };
        let plan = shared::privately(|| rewrite::plan(code, range.start, None, Vec::new));
        if let Some(plan) = plan {
            let at = self.find_near(&range, pages(plan.room() as u64)?)?;
            let bytes = plan.apply(code, at).ok_or(Errno::NOEXEC)?;
            self.put_detours(at, &bytes)?;
        }
        set_rights(&range, Rights::RUN)?;
        settle_code(&range);
        Ok(true)
    }

    /// Changes the code in `range`, which is writable, so that its system calls come here.
    /// `after` is how far it is from the start of what `codes` knows the parts of.
    fn make_runnable(
        &mut self,
        range: &Range<u64>,
        after: u64,
        codes: &mut Codes,
    ) -> Result<(), Errno> {
        // SAFETY: writable, and no other thread runs it yet.
        let code = unsafe { std::slice::from_raw_parts_mut(range.start as *mut u8, length(range)) };
        let reused = codes.reuse(code, range.start, |at, bytes| {
            let Ok(size) = pages(bytes.len() as u64) else {
                return false;
            };
            self.is_free(&(at..at.saturating_add(size))) && self.put_detours(at, bytes).is_ok()
        });
        if reused {
            return Ok(());
        }
        let parts = codes.parts(after);
        let Some(plan) = shared::privately(|| {
            rewrite::plan(code, range.start, parts, || codes.functions(after))
        }) else {
            return Ok(());
        };
        let before = code.to_vec();
        let at = self.find_near(range, pages(plan.room() as u64)?)?;
        let bytes = plan.apply(code, at).ok_or(Errno::NOEXEC)?;
        self.put_detours(at, &bytes)?;
        codes.keep(before, code, range.start, at, &bytes);
        Ok(())
    }

    fn put_detours(&mut self, at: u64, bytes: &[u8]) -> Result<(), Errno> {
        let size = pages(bytes.len() as u64)?;
        self.map(Some(at), size, Rights::WRITE)?;
        self.put(at, bytes)?;
        self.set_region(at, size, Rights::RUN, Contents::Detours)?;
        settle_code(&(at..at + size));
        Ok(())
    }

    /// Where handlers of signals go back when the program does not say it: the two instructions
    /// that debuggers and exceptions of C++ look for. They cannot be run, as a real call there
    /// would be one of macOS: the [exception](crate::thread) is what tells.
    pub fn way_back(&mut self) -> Result<u64, Errno> {
        /// `mov x8, #139` and `svc #0`.
        const CODE: [u32; 2] = [0xd280_1168, 0xd400_0001];
        if self.way_back == 0 {
            let at = self.find_in(&VIEWS, PAGE)?;
            self.map(Some(at), PAGE, Rights::WRITE)?;
            self.put(at, &CODE.map(u32::to_le_bytes).concat())?;
            self.set_region(at, PAGE, Rights(1), Contents::File)?;
            self.way_back = at;
        }
        Ok(self.way_back)
    }

    /// Whether an address is that one.
    pub fn is_way_back(&self, address: u64) -> bool {
        self.way_back != 0 && self.way_back == address
    }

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

    /// Whether the program has all of `size` bytes from `address`, to read or also to write.
    pub fn allows(&self, address: u64, size: u64, write: bool) -> bool {
        let Some(end) = address.checked_add(size) else {
            return false;
        };
        if end >= TOP {
            return false;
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
