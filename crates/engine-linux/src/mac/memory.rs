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
use crate::low::{self, Change, Known};
pub use crate::low::{is_there, there};
use crate::ports::{self, Right};
use crate::rewrite::{self, Codes, Image};
use crate::scatter::Scatter;
use crate::shared;

/// Size of a page.
pub const PAGE: u64 = 16 << 10;
/// What is kept under the first stack, for nothing else.
pub const UNDER_STACK: u64 = 64 << 10;
/// All that a program can have. macOS keeps what is below for itself, and for graphics cards. Java
/// needs something under 1 TB.
const ALL: Range<u64> = 0x0080_0000_0000..0x2800_0000_0000;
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

    /// What macOS calls them, for what is at an address. What can be written or run can also be
    /// read.
    fn there(self, address: u64) -> i32 {
        match self.0 & 7 {
            4 | 5 if low::is_apart(address) => libc::PROT_READ,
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
    /// Nothing: the detours of a [copy](crate::low) are where it would run.
    Copies,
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

/// How the code of a program is not as it was, for whoever [looks at it](crate::trace).
#[derive(Clone, Default)]
pub struct Changed {
    /// Where whoever looks has written: what this engine had there, and what they want.
    pub breaks: BTreeMap<u64, (u32, u32)>,
    /// The pages where they have ever done it.
    touched: BTreeSet<u64>,
    /// The page where threads do only one instruction, if there is one.
    page: u64,
    /// The places in it that are being used, and where in the program each instruction is.
    steps: BTreeMap<u64, u64>,
}

impl Changed {
    /// Notes that somebody writes in the page of an address.
    pub fn touch(&mut self, at: u64) {
        self.touched.insert(at & !(PAGE - 1));
    }

    fn forget(&mut self, range: &Range<u64>) {
        if !self.touched.is_empty() {
            self.breaks.retain(|at, _| !range.contains(at));
            self.touched.retain(|at| !range.contains(at));
        }
        if range.contains(&self.page) {
            self.page = 0;
        }
    }
}

/// How the code that is at an address gets to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// It already can.
    Ready,
    /// It is made ready each time that it runs after somebody writes. See [`Memory::turn`].
    Either,
    /// A [copy](crate::low) does.
    Apart,
}

/// The bytes of each place for an instruction. It starts in the middle, for a thread not to be
/// [stopped](crate::thread) there, or at the start if it needs more.
const STEP: u64 = 64;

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
    /// By how much they are not where they could be.
    apart: Scatter,
    /// Where handlers of signals that do not say where to go back do it.
    way_back: u64,
    /// Whether the program is [below 4 GB](crate::low).
    low: bool,
    /// The pages of it that have already run.
    copies: BTreeMap<u64, Copied>,
    /// The pages with room for more detours, and how many instructions they have.
    rooms: BTreeMap<u64, usize>,
    pub code: Changed,
}

/// Whether code changes in the same way at two addresses.
pub fn is_same_kind(_a: u64, _b: u64) -> bool {
    true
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
/// To be told that the programs are of 32 bits, which never happens.
pub fn be_for_narrow() {}

/// Whether that was said.
pub fn is_for_narrow() -> bool {
    false
}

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
    let (at, rights) = (there(range.start) as *mut c_void, rights.there(range.start));
    // SAFETY: the addresses are of the program, which has given up what was there.
    good(unsafe { libc::mmap(at, length(range), rights, kind, -1, 0) } == at)
}

fn set_rights(range: &Range<u64>, rights: Rights) -> Result<(), Errno> {
    let (at, rights) = (there(range.start) as *mut c_void, rights.there(range.start));
    // SAFETY: the addresses are of the program, and there is something there.
    good(unsafe { libc::mprotect(at, length(range), rights) } == 0)
}

/// Leaves nothing.
fn leave(range: &Range<u64>) -> Result<(), Errno> {
    // SAFETY: as in `fill`.
    good(unsafe { libc::munmap(there(range.start) as *mut c_void, length(range)) } == 0)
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
    let (mut at, mut now, mut most) = (there(to.start), 0, 0);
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
            there(from),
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

fn is_in(range: &Range<u64>, all: &Range<u64>) -> bool {
    all.start <= range.start && range.end <= all.end
}

/// A page of the program that runs in [another place](crate::low).
#[derive(Clone)]
struct Copied {
    /// What it had, if it may change.
    before: Option<Box<[u32]>>,
    /// Whether it may have changed since then.
    is_old: bool,
    /// What tells it, for it to be [known](low::Known).
    key: Option<u64>,
}

const WORDS: usize = low::WORDS;

/// The instructions that are at an address, for `count` of them.
///
/// # Safety
/// They have to be there for as long as they are used, and nothing else can change them.
unsafe fn words<'a>(at: u64, count: usize) -> &'a mut [u32] {
    // SAFETY: as above.
    unsafe { std::slice::from_raw_parts_mut(at as *mut u32, count) }
}

/// The pages with code that are being changed. They cannot be run until this ends.
struct Opened(Vec<u64>);

impl Opened {
    fn open(&mut self, page: u64) -> Result<(), Errno> {
        if !self.0.contains(&page) {
            set_rights(&(page..page + PAGE), Rights::WRITE)?;
            self.0.push(page);
        }
        Ok(())
    }

    fn close(self) -> Result<(), Errno> {
        for page in self.0 {
            let range = page..page + PAGE;
            set_rights(&range, Rights::RUN)?;
            settle_code(&range);
        }
        Ok(())
    }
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
            way_back: 0,
            low: false,
            copies: BTreeMap::new(),
            rooms: BTreeMap::new(),
            code: Changed::default(),
        }
    }

    /// To be told where a program that cannot be moved goes, before anything else.
    pub fn be_low(&mut self, range: &Range<u64>) {
        if range.end <= low::END && self.regions.is_empty() {
            self.low = true;
            let start = low::HIGH.start + self.apart.heap;
            self.heap = start..start;
            low::set(true);
        }
    }

    /// The same for a child that runs in it, which does not have to look after the copies.
    pub fn lend(&self) -> Self {
        Self {
            copies: BTreeMap::new(),
            rooms: BTreeMap::new(),
            ..self.clone()
        }
    }

    /// Whether the program is there.
    pub fn is_low(&self) -> bool {
        self.low
    }

    /// Whether something may go at an address that is only a wish of the program. Go wants one for
    /// its memory that is below 4 GB sometimes, where everything is slower, and there it finds
    /// its stacks in another place.
    pub fn suits(&self, address: u64) -> bool {
        !self.low || address >= low::END
    }

    /// Where what nobody has given a place to goes, and where files go.
    fn places(&self) -> [Range<u64>; 2] {
        if self.low {
            [low::HIGH, low::FILES]
        } else {
            [HIGH, VIEWS]
        }
    }

    fn is_inside(&self, range: &Range<u64>) -> bool {
        /// Linux leaves nothing below.
        const LEAST: u64 = 64 << 10;
        let is_good = range.start < range.end
            && range.start.is_multiple_of(PAGE)
            && range.end.is_multiple_of(PAGE);
        is_good
            && if self.low {
                let all = [LEAST..low::END, low::HIGH, low::FILES];
                all.iter().any(|all| is_in(range, all))
            } else {
                is_in(range, &ALL)
            }
    }

    /// Whether an address is where programs are.
    pub fn has(&self, address: u64) -> bool {
        is_guest(address) || address < low::END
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
        // What runs in another place is copied again when it does.
        let all = self.regions.iter();
        let mut all = all.filter(|(_, r)| r.kind != Contents::Copies).peekable();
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
        let mut new = self.clone();
        new.regions.retain(|_, r| r.kind != Contents::Copies);
        new.rooms.retain(|&page, _| low::to_program(page) == page);
        new.copies.clear();
        new.code.steps.clear();
        Ok(new)
    }

    /// The files of macOS that it has: none, as they are copied.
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
        leave(&ALL)?;
        low::set(false);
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
        let all = self.regions.iter();
        let all = all.filter(|(_, r)| r.kind != Contents::Copies);
        all.map(|(&start, region)| {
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
        let at = self.find(1, pages(size)?)?;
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
            Some(stamp)
                if rights.executes() && !rights.is_both() && !at.is_some_and(low::is_apart) =>
            {
                // The code is not the same with these programs.
                let stamp = stamp | u64::from(self.low) << 63;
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
            None => self.find(1, size)?,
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
        if self.map_image(start, size, rights, codes.images(&origin, start))? {
            return Ok(start);
        }
        // The first time: a copy, that is changed and kept.
        self.map_view(Some(start), size, pages, offset, true)?;
        let range = start..start + size;
        set_rights(&range, Rights::WRITE)?;
        // SAFETY: just put there, and it can be written.
        let code = unsafe { std::slice::from_raw_parts_mut(start as *mut u8, size as usize) };
        let mut detours = (start, Vec::new());
        if let Some(plan) = shared::privately(|| {
            rewrite::plan(code, start, false, codes.parts(0), || codes.functions(0))
        }) {
            let at = match self::pages(plan.room() as u64)? {
                0 => start,
                size => self.find_near(&range, size)?,
            };
            detours = (at, plan.apply(code, at).ok_or(Errno::NOEXEC)?);
        }
        codes.keep_image(origin, code, start, (detours.0, &detours.1))?;
        if self.map_image(start, size, rights, codes.images(&origin, start))? {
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
            None => self.find(1, size)?,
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
        if self.is_inside(range) {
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

    /// The free place of `size` bytes in one of its [places](Self::places).
    fn find(&self, place: usize, size: u64) -> Result<u64, Errno> {
        let all = &self.places()[place];
        let scattered = self.find_in(&self.apart.part(place, all), size);
        scattered.or_else(|_| self.find_in(all, size))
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
        self.forget_copies(range, true);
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
        let copies = std::mem::take(&mut self.copies);
        let code = std::mem::take(&mut self.code);
        self.cut(range);
        (self.files, self.copies, self.code) = (files, copies, code);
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
    pub fn map_for_files(&mut self, size: u64, _is_first: bool) -> Result<u64, Errno> {
        let at = self.find(1, pages(size)?)?;
        self.map(Some(at), size, Rights::WRITE)
    }

    /// Whether what is at an address is code.
    pub fn is_code(&self, address: u64) -> bool {
        let place = address..address + 1;
        let mut found = self.overlapping(&place);
        found.any(|(_, r)| {
            r.rights.executes() && !matches!(r.kind, Contents::Detours | Contents::Copies)
        })
    }

    /// The same, and how it gets to run.
    pub fn code_at(&self, address: u64) -> Code {
        if self.low && (address < low::END || low::HIGH.contains(&address)) {
            return Code::Apart;
        }
        let place = address..address + 1;
        let mut found = self.overlapping(&place);
        match found.any(|(_, r)| r.kind == Contents::Either) {
            true => Code::Either,
            false => Code::Ready,
        }
    }

    /// To be told that somebody else has written: what it needs is already done.
    pub fn has_changed(&mut self, _range: &Range<u64>) {}

    /// Makes the page of an address be copied again before it runs, in the memory of a process where
    /// `close` does not let a page be used.
    pub fn outdate(
        &mut self,
        address: u64,
        close: impl Fn(u64) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let page = address & !(PAGE - 1);
        let Some(copied) = self.copies.get_mut(&page) else {
            return Ok(());
        };
        close(page | low::CODE)?;
        if copied.before.is_some() {
            copied.is_old = true;
        } else {
            self.copies.remove(&page);
        }
        Ok(())
    }

    /// Somewhere for a thread to do only the instruction that is at `from`, and then stop.
    pub fn put_step(&mut self, from: u64, word: u32) -> Result<u64, Errno> {
        if self.code.page == 0 {
            let at = self.find(1, PAGE)?;
            self.map(Some(at), PAGE, Rights::WRITE)?;
            self.set_region(at, PAGE, Rights::RUN, Contents::Detours)?;
            self.code.page = at;
            self.code.touch(at);
        }
        let page = self.code.page;
        let mut all = (1..PAGE / STEP).map(|i| page + i * STEP);
        let slot = all.find(|at| !self.code.steps.contains_key(at));
        let slot = slot.ok_or(Errno::NOMEM)?;
        let end = slot + STEP - 4;
        let access = low::access(word).filter(|_| self.low);
        let (at, code) = match access {
            Some((words, kind)) => (slot, low::end_access(words, kind, slot, end - 4)),
            None if self.low => (slot, low::end_detour(vec![word], slot, end)),
            None => {
                let at = slot + STEP / 2;
                (at, low::end_detour(vec![word], at, end))
            }
        };
        let mut code = code.ok_or(Errno::NOEXEC)?;
        code.resize(((end - 4 - at) / 4) as usize, rewrite::STOP);
        // Threads are not stopped where one of the first is.
        code.extend([low::MARK, rewrite::STOP]);
        let range = page..page + PAGE;
        set_rights(&range, Rights::WRITE)?;
        // SAFETY: the page is there and can be written, and no thread uses that part.
        unsafe {
            words(page, 1)[0] = low::MARK;
            words(at, code.len()).copy_from_slice(&code);
        }
        set_rights(&range, Rights::RUN)?;
        settle_code(&range);
        self.code.steps.insert(slot, from);
        Ok(at)
    }

    /// If a thread is in one of those places, gives it back and says where the instruction is in the
    /// program, and whether it has been done.
    pub fn take_step(&mut self, place: u64) -> Option<(u64, bool)> {
        let page = self.code.page;
        if page == 0 || place & !(PAGE - 1) != page {
            return None;
        }
        let slot = place & !(STEP - 1);
        let from = self.code.steps.remove(&slot)?;
        Some((from, place == slot + STEP - 4))
    }

    /// Where the program is, for who looks at it: a thread is never told to be in a detour.
    #[expect(clippy::unused_self, reason = "as in Windows")]
    pub fn shown_place(&self, place: u64) -> u64 {
        place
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
                Contents::Either => {
                    fill(&part, Rights::WRITE)?;
                    self.forget_copies(&part, false);
                }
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
                    let (from, to) = (self::there(part.start) as *const u8, there as *mut u8);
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
        self.is_inside(range) && self.overlapping(range).next().is_none()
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
            std::ptr::copy_nonoverlapping(contents.as_ptr(), there(start) as *mut u8, count);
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
        Ok(unsafe { std::slice::from_raw_parts(there(address) as *const u8, size as usize) })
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
        for (part, region) in self.parts_in(&range) {
            if region.kind == Contents::Either {
                set_rights(&part, Rights::WRITE)?;
                self.forget_copies(&part, false);
            }
        }
        // SAFETY: as in `read`, and the program may write it.
        Ok(unsafe { std::slice::from_raw_parts_mut(there(address) as *mut u8, size as usize) })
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
            let is_apart = low::is_apart(part.start);
            if is_apart {
                self.forget_copies(&part, false);
            }
            let is_code = rights.executes() && is_new && !is_shared && !is_either && !is_apart;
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

    /// To be told that the program is of 32 bits. These processors do not run them.
    #[expect(clippy::unused_self, reason = "as in Windows")]
    pub fn be_narrow(&self, _has_short_stacks: bool) -> Result<[u64; 2], Errno> {
        Err(Errno::NOEXEC)
    }

    /// Nor is this for any other.
    pub fn start_heap(&mut self, _at: u64) {}

    /// To be told that the program reads the code that it has and does not run it. The tools that do
    /// want addresses that macOS does not give, so for now it changes nothing.
    pub fn reads_code(&mut self) {}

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
        // Somebody was writing there, and it is already as it was.
        if how == Access::Run
            && self.code.touched.contains(&page)
            && self.code_at(page) == Code::Ready
            && self.overlapping(&range).any(|(_, r)| r.rights.executes())
        {
            return Ok(true);
        }
        let is_either = !low::is_apart(page)
            && self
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
        let plan = shared::privately(|| rewrite::plan(code, range.start, false, None, Vec::new));
        if let Some(plan) = plan {
            let at = self.find_near(&range, pages(plan.room() as u64)?)?;
            let bytes = plan.apply(code, at).ok_or(Errno::NOEXEC)?;
            self.put_detours(at, &bytes)?;
        }
        set_rights(&range, Rights::RUN)?;
        settle_code(&range);
        Ok(true)
    }

    /// Forgets what runs in the place of what the program has in `range`. If it is `gone`, there
    /// may be anything after.
    fn forget_copies(&mut self, range: &Range<u64>, gone: bool) {
        let pages: Vec<u64> = self.copies.range(range.clone()).map(|(&p, _)| p).collect();
        for page in pages {
            let real = low::to_real(page);
            // If it is not there, nothing can run it either.
            let _ = set_rights(&(real..real + PAGE), Rights::NONE);
            match self.copies.get_mut(&page) {
                Some(copied) if copied.before.is_some() && !gone => copied.is_old = true,
                _ => {
                    self.copies.remove(&page);
                }
            }
        }
    }

    /// Somewhere for the longest detour, within reach of the code at `place`, and the page.
    fn room(&mut self, place: u64, opened: &mut Opened) -> Result<(u64, u64), Errno> {
        /// How many pages are taken at once.
        const MANY: u64 = 16;
        let around = place.saturating_sub(low::REACH)..place + low::REACH;
        let mut near = self.rooms.range(around).map(|(&page, _)| page);
        let page = match near.next_back() {
            Some(page) => page,
            None => {
                let page = place & !(PAGE - 1);
                // The program cannot have what is where they would run.
                let program = low::to_program(page);
                let size = MANY * PAGE;
                let at = self.find_near(&(program..program + PAGE), size)?;
                self.map(Some(at), size, Rights::NONE)?;
                let first = if program == page {
                    at
                } else {
                    low::to_real(at)
                };
                let is_same = first == at;
                if let Some(region) = self.regions.get_mut(&at) {
                    (region.kind, region.rights) = match is_same {
                        true => (Contents::Detours, Rights::RUN),
                        false => (Contents::Copies, Rights::NONE),
                    };
                }
                fill(&(first..first + size), Rights::RUN)?;
                for i in 0..MANY {
                    self.rooms.insert(first + i * PAGE, 0);
                }
                first
            }
        };
        opened.open(page)?;
        let used = self.rooms.get_mut(&page).ok_or(Errno::NOMEM)?;
        if *used == 0 {
            // SAFETY: nothing is there yet, and it can be written.
            unsafe { words(page, 1)[0] = low::MARK };
            *used = 1;
        }
        Ok((page, page + *used as u64 * 4))
    }

    /// Leaves a detour where [`Memory::room`] has said.
    fn use_room(&mut self, page: u64, detour: &[u32]) {
        let Some(used) = self.rooms.get_mut(&page) else {
            return;
        };
        // SAFETY: it is open, there is room, and nothing goes there yet.
        unsafe { words(page + *used as u64 * 4, detour.len()) }.copy_from_slice(detour);
        *used += detour.len();
        if *used + low::LONGEST > WORDS {
            self.rooms.remove(&page);
        }
    }

    /// Makes the copy of a page of the program that runs.
    fn copy(&mut self, page: u64, may_change: bool, known: &mut Known) -> Result<(), Errno> {
        let (range, real) = (page..page + PAGE, low::to_real(page));
        let mut opened = Opened(Vec::new());
        if may_change {
            // From here on, macOS tells if somebody writes.
            set_rights(&range, Rights(1))?;
        }
        // SAFETY: it is there and can be read. If other threads were writing, they have not run it
        // yet.
        let now = shared::privately(|| unsafe { words(there(page), WORDS) }.to_vec());
        let before = self.copies.remove(&page).and_then(|c| c.before);
        let key = (page < low::END).then(|| Known::key(page, &now));
        let marks = key.and_then(|key| known.find(key));
        if let Some(key) = key
            && marks.is_none()
        {
            known.note(key, None);
        }
        let marks = marks.unwrap_or([0; _]);
        if before.is_none() {
            fill(&(real..real + PAGE), Rights::WRITE)?;
        } else {
            set_rights(&(real..real + PAGE), Rights::WRITE)?;
        }
        opened.0.push(real);
        // SAFETY: just given, and it cannot be run.
        let code = unsafe { words(real, WORDS) };
        let is_other = |i: usize| before.as_ref().is_none_or(|b| b.get(i) != now.get(i));
        let place = |i: usize| page + i as u64 * 4;
        for (i, &word) in now.iter().enumerate() {
            // Two may have been done at once.
            let next = now.get(i + 1).copied();
            let is_same = !is_other(i) && (low::stays(word) || !is_other(i + 1));
            let read = low::reads(word, place(i));
            // Most of them, and quickly.
            let access = match low::is_marked(&marks, i) {
                true => low::access(word),
                false => None,
            };
            let is_plain =
                access.is_none() && read.is_none() && low::stays(word) && !rewrite::changes(word);
            if is_plain && is_other(i) {
                code[i] = word;
            }
            if is_plain {
                continue;
            }
            if is_same && (read.is_none() || code[i] != word) {
                continue;
            }
            let (room, detour) = self.room(place(i) | low::CODE, &mut opened)?;
            if let Some((words, kind)) = access {
                let real = low::to_real(place(i));
                let words = low::end_access(words, kind, detour, real).ok_or(Errno::NOEXEC)?;
                self.use_room(room, &words);
                code[i] = low::jump(real, detour).ok_or(Errno::NOEXEC)?;
                continue;
            }
            let change = match rewrite::instead(word, i.checked_sub(1).map(|i| now[i])) {
                Some(words) => {
                    low::end_detour(words, detour, low::to_real(place(i)) + 4).map(Change::Detour)
                }
                None => low::change(word, next, place(i), detour, |from| {
                    let first = from.wrapping_sub(page) / 4;
                    let is_kept = |i: u64| {
                        if low::is_marked(&marks, i as usize) {
                            return false;
                        }
                        let word = now.get(i as usize);
                        word.is_some_and(|&w| low::stays(w) && !rewrite::changes(w))
                    };
                    first < WORDS as u64 && (first..first + 4).all(is_kept)
                }),
            };
            code[i] = match change.ok_or(Errno::NOEXEC)? {
                Change::Stay => word,
                Change::Word(word) => word,
                Change::Detour(words) => {
                    self.use_room(room, &words);
                    low::jump(low::to_real(place(i)), detour).ok_or(Errno::NOEXEC)?
                }
            };
        }
        opened.close()?;
        let before = may_change.then(|| match before {
            Some(mut before) => {
                before.copy_from_slice(&now);
                before
            }
            None => now[..].into(),
        });
        let is_old = false;
        self.copies.insert(
            page,
            Copied {
                before,
                is_old,
                key,
            },
        );
        Ok(())
    }

    /// Copies the pages after one that are known to run, so that macOS does not have to tell each
    /// of them.
    fn copy_after(&mut self, page: u64, known: &mut Known) -> Result<(), Errno> {
        const MOST: u64 = 16;
        for page in (1..=MOST).map(|i| page + i * PAGE) {
            let range = page..page + PAGE;
            let found = self.overlapping(&range).next();
            let is_code = found
                .is_some_and(|(at, r)| at <= page && range.end <= r.end && r.rights == Rights::RUN);
            if page >= low::END || self.copies.contains_key(&page) || !is_code {
                break;
            }
            // SAFETY: it is there, and can be read.
            let key = Known::key(page, unsafe { words(there(page), WORDS) });
            if known.find(key).is_none() {
                break;
            }
            self.copy(page, false, known)?;
        }
        Ok(())
    }

    /// Lets the program do what it wanted when there was an exception, with the registers of the
    /// processor, if it is of those [below 4 GB](crate::low) and it is for that. Returns whether
    /// it was.
    pub fn mend(
        &mut self,
        words: &mut [u64; 34],
        address: u64,
        how: Access,
        known: &mut Known,
    ) -> Result<bool, Errno> {
        use crate::frame::{PC, SP};
        if !self.low {
            return Ok(false);
        }
        let place = words[PC];
        let region = |this: &Self, address: u64| {
            let found = this.overlapping(&(address..address + 1)).next();
            found.map(|(_, r)| (r.kind, r.rights))
        };
        let page = |address: u64| address & !(PAGE - 1);
        if how == Access::Run {
            let program = low::to_program(place);
            let Some((kind, rights)) = region(self, program) else {
                return Ok(false);
            };
            if kind == Contents::Copies {
                // Somebody was changing it.
                return Ok(true);
            }
            if !rights.executes() {
                return Ok(false);
            }
            if low::is_apart(program) {
                let copied = self.copies.get(&page(program));
                if copied.is_none_or(|c| c.is_old) {
                    let may_change = rights.0 & 2 != 0
                        || program >= low::END
                        || self.code.touched.contains(&page(program));
                    self.copy(page(program), may_change, known)?;
                    self.copy_after(page(program), known)?;
                }
                words[PC] = low::to_real(program);
            }
            return Ok(true);
        }
        let program = low::from_there(address);
        let Some((kind, rights)) = region(self, program) else {
            return Ok(false);
        };
        let needs = if how == Access::Write { 2 } else { 7 };
        if rights.0 & needs == 0 {
            return Ok(false);
        }
        if address < low::END {
            return self.reach_low(words, SP, place, known);
        }
        if kind != Contents::Either || !low::is_apart(program) {
            return Ok(false);
        }
        let range = page(program)..page(program) + PAGE;
        set_rights(&range, Rights::WRITE)?;
        self.forget_copies(&range, false);
        Ok(true)
    }

    /// Makes the instruction at `place` read or write where the contents are.
    fn reach_low(
        &mut self,
        regs: &mut [u64; 34],
        sp: usize,
        place: u64,
        known: &mut Known,
    ) -> Result<bool, Errno> {
        // SAFETY: the thread was running it.
        let word = unsafe { words(place, 1)[0] };
        if low::is_jump(word) {
            // Another thread has done it.
            return Ok(true);
        }
        if low::is_in_stack(word) && regs[sp] < low::END {
            regs[sp] = there(regs[sp]);
            return Ok(true);
        }
        let Some((detour, kind)) = low::access(word) else {
            return Ok(false);
        };
        let mut opened = Opened(Vec::new());
        let (room, at) = self.room(place, &mut opened)?;
        let detour = low::end_access(detour, kind, at, place).ok_or(Errno::NOMEM)?;
        self.use_room(room, &detour);
        opened.open(place & !(PAGE - 1))?;
        // SAFETY: it is open.
        unsafe { words(place, 1)[0] = low::jump(place, at).ok_or(Errno::NOMEM)? };
        opened.close()?;
        let program = low::to_program(place);
        let copied = self.copies.get(&(program & !(PAGE - 1)));
        if let Some(key) = copied.and_then(|c| c.key) {
            known.note(key, Some((program % PAGE / 4) as usize));
        }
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
        let reused = !self.low
            && codes.reuse(code, range.start, |at, bytes| {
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
            rewrite::plan(code, range.start, false, parts, || codes.functions(after))
        }) else {
            return Ok(());
        };
        let before = code.to_vec();
        let at = self.find_near(range, pages(plan.room() as u64)?)?;
        let bytes = plan.apply(code, at).ok_or(Errno::NOEXEC)?;
        self.put_detours(at, &bytes)?;
        if !self.low {
            codes.keep(before, code, range.start, at, &bytes);
        }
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
            let at = self.find(1, PAGE)?;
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

    /// Puts all somewhere else, for nobody to know where. Only when there is nothing yet.
    pub fn scatter(&mut self) -> Result<(), Errno> {
        self.apart = Scatter::new()?;
        let start = self.places()[0].start + self.apart.heap;
        self.heap = start..start;
        Ok(())
    }

    /// How far from its end the stack starts.
    pub fn stack_gap(&self) -> u64 {
        self.apart.stack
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
        let address = low::from_there(address);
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
