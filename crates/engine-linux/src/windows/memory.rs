//! The memory of the program: which parts of its address space it has, and with what rights.
//!
//! It all comes from two ranges reserved at the start, where Windows gives and takes single
//! pages: a large one, and the low addresses that programs not made to be moved want.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::hash::{Hash, Hasher};
use std::ops::Range;
use std::ptr::{null, null_mut};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Once, OnceLock};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Diagnostics::Debug::{
    FlushInstructionCache, ReadProcessMemory, WriteProcessMemory,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_DECOMMIT, MEM_FREE, MEM_PRESERVE_PLACEHOLDER, MEM_RELEASE,
    MEM_REPLACE_PLACEHOLDER, MEM_RESERVE, MEM_RESERVE_PLACEHOLDER, MEMORY_BASIC_INFORMATION,
    MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile3, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY, UnmapViewOfFile2, VirtualAlloc, VirtualAlloc2, VirtualAllocEx, VirtualFree,
    VirtualFreeEx, VirtualProtectEx, VirtualQuery, VirtualQueryEx, VirtualUnlock,
};
use windows_sys::Win32::System::ProcessStatus::K32QueryWorkingSetEx;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::data::{FILES, Pages};
use crate::errno::Errno;
use crate::pe;
use crate::rewrite::{self, Codes, Image};
use crate::scatter::Scatter;
use crate::shared;

/// Size of a page.
pub const PAGE: u64 = 4096;
/// What is kept under the first stack: a page that tells that it has overflowed, and room for what
/// Windows writes then.
pub const UNDER_STACK: u64 = 64 << 10;
/// The large range. Always the same, for the processes of a container to agree. As in Linux, what
/// nobody has given a place to is high: SQL Server refuses to start if there is something below
/// `0x4000_0000_0000`, which it wants for itself.
const HIGH: Range<u64> = 0x4800_0000_0000..0x5800_0000_0000;
/// Where files go. Windows has it as holes, which are quick to fill and to leave.
const VIEWS: Range<u64> = 0x5800_0000_0000..0x5c00_0000_0000;
/// More places, only for those that ask for them. There are allocators that keep a mark in the bits
/// 42 to 44 of the addresses (tcmalloc), and the other ranges do not have all the marks.
const FAR: [Range<u64>; 3] = [
    0x0800_0000_0000..0x4000_0000_0000,
    0x4000_0000_0000..0x4800_0000_0000,
    0x5c00_0000_0000..0x6000_0000_0000,
];
/// Where programs that cannot be moved go, from the first address that Linux gives. Windows keeps a
/// page of its own at 0x7ffe0000.
const LOW: Range<u64> = 0x1_0000..0x7000_0000;
/// Where those that do not ask for a place in it begin. What is before is only for who wants it, as
/// valgrind for the programs that it runs.
const LOWEST: u64 = 0x40_0000;
/// The same in containers whose programs are all of 32 bits: what is before is of Windows, which has
/// the first thread there, and in a jail nobody can ask it for another place. Those programs start at
/// 0x8048000, or anywhere. What is lost is where Wine puts old programs of Windows that cannot be
/// moved.
const LOW_FOR_NARROW: Range<u64> = 0x400_0000..LOW.end;
static IS_FOR_NARROW: AtomicBool = AtomicBool::new(false);

/// To be told, first of all, that the programs of this container are of 32 bits.
pub fn be_for_narrow() {
    IS_FOR_NARROW.store(true, Ordering::Relaxed);
}

/// Whether that was said.
pub fn is_for_narrow() -> bool {
    IS_FOR_NARROW.load(Ordering::Relaxed)
}

fn low_range() -> Range<u64> {
    if is_for_narrow() { LOW_FOR_NARROW } else { LOW }
}

/// The part of it for those that do not say where.
fn low_for_all() -> Range<u64> {
    low_range().start.max(LOWEST)..low_range().end
}

/// What Windows keeps in every process: a page that tells the time and what it is, and nobody can
/// change. Libraries of Windows look there for it, so Wine wants a page of its own there.
const TOLD: Range<u64> = 0x7ffe_0000..0x7fff_0000;
/// Where that is instead, the end of [`LOW`], as the code that uses it is
/// [changed](rewrite::use_page_apart).
const TOLD_APART: Range<u64> = 0x6fff_0000..0x7000_0000;
/// Where programs of 32 bits have what makes their calls, always the same for their code to be used
/// again.
pub const DOOR: u64 = 0x6ffe_f000;
/// And before it, what tells the time to them.
pub const QUICK: u64 = DOOR - PAGE;

/// Where the contents of an address are, for this program.
pub fn there(address: u64) -> u64 {
    address
}

/// Whether there is a word at an address that can be read right now. When it says no, it may only
/// be that nobody has used it yet.
pub fn is_there(address: u64) -> bool {
    let mut word = 0_u32;
    // SAFETY: Windows looks at the address before it reads, and it writes four bytes here.
    unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            address as _,
            (&raw mut word).cast(),
            4,
            std::ptr::null_mut(),
        ) != 0
    }
}

/// Where something that a program wants in the page that Windows keeps is.
pub fn real(address: u64) -> u64 {
    match TOLD.contains(&address) {
        true => address - TOLD.start + TOLD_APART.start,
        false => address,
    }
}

/// Where Windows puts its own at random. Programs that want an address there have it if it is free,
/// as SQL Server does for the libraries of Windows that it has inside.
const BETWEEN: Range<u64> = 0x8000_0000..0x0800_0000_0000;
/// The same at the other end, where Windows has its libraries. Wine looks for room from the top
/// down.
const ABOVE: Range<u64> = 0x7000_0000_0000..0x7fff_ffff_0000;
/// The part of it that nobody can have. Windows puts 4 GiB of its own there in each process, never
/// in the same place, so what a program had there its children could seldom have. The libraries are
/// after it, in the same place for all.
const NEVER_SAME: Range<u64> = 0x7ff3_f000_0000..0x7ff6_0000_0000;
/// Where the libraries of graphics cards want addresses that are the same for the card. Windows may
/// have put something there, so only those containers have it.
const CARDS: Range<u64> = 0x1_0000_0000..0x42_0000_0000;
/// The part of it that the others have: SQL Server wants addresses there, and neither starts nor
/// says why if it does not get them.
const EARLY: Range<u64> = 0x1_0000_0000..0x21_0000_0000;

/// What there is of the last two, by whether the container has graphics cards.
fn early(cards: bool) -> Range<u64> {
    if cards { CARDS } else { EARLY }
}

/// Where the addresses for programs end in Linux.
const TOP: u64 = (1 << 47) - PAGE;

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

    /// What Windows calls them. `own` tells that the first change to a page makes a copy.
    fn windows(self, own: bool) -> u32 {
        match (self.0 & 2 != 0, self.executes()) {
            _ if self.0 & 7 == 0 => PAGE_NOACCESS,
            (true, false) if own => PAGE_WRITECOPY,
            (true, true) if own => PAGE_EXECUTE_WRITECOPY,
            (false, false) => PAGE_READONLY,
            (true, false) => PAGE_READWRITE,
            (false, true) => PAGE_EXECUTE_READ,
            (true, true) => PAGE_EXECUTE_READWRITE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Region {
    end: u64,
    rights: Rights,
    /// What it has besides what the program put.
    kind: Contents,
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
    /// Pages that may be written and run, but for Windows only one of the two at a time: so what
    /// they have is looked at before it runs. See [`Memory::turn`].
    Either,
    /// Zeros that the program may never use. Windows counts all that it gives, used or not, so it
    /// only gives what is used.
    Later,
}

/// What an instruction wanted to do at an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Run,
}

/// Pages of a file that are in the memory of a program.
#[derive(Clone)]
pub struct View {
    /// Only for them to stay.
    #[allow(dead_code, reason = "it is what keeps the pages")]
    pages: Option<Rc<Pages>>,
    /// Where in the section.
    offset: u64,
    /// Whether changes stay in this process.
    own: bool,
    /// Whether the program may have changed something.
    written: bool,
}

/// How a piece of the addresses is for Windows, which wants each call to stay in one of them.
#[derive(Clone)]
pub enum Kind {
    /// Memory only of this process.
    Private,
    /// Of a file.
    View(View),
    /// Nothing yet.
    Hole,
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
    /// All the ranges, without gaps: where each piece starts and ends.
    pieces: BTreeMap<u64, (u64, Kind)>,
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
    /// The pages that tell that a stack has overflowed.
    watched: BTreeSet<u64>,
    low: bool,
    /// The program is of 32 bits: all that it has is in [`LOW`].
    narrow: bool,
    cards: bool,
    /// What it has of [`BETWEEN`] and [`ABOVE`], besides [`early`].
    more: Vec<Range<u64>>,
    /// The program has libraries of Windows inside: it has asked for `gs`, which others do not
    /// use.
    libraries: bool,
    /// The program does not let the processor run the code that it has: it reads it, and makes its
    /// own from it. So that code has to be as in the file.
    reads_code: bool,
    /// What there is in its code that is not of it.
    pub code: Changed,
    /// Whether there is, or was, memory left for [later](Contents::Later).
    later: bool,
    /// Exceptions of this program do not fit in its stacks, though Windows could write them there.
    has_short_stacks: bool,
    /// What [`Memory::shape`] said when it was made. If it still says it when the program ends, there
    /// may be another one like it soon.
    pub born: Option<u64>,
    /// The last piece of it that was given, as asking Windows again is slower than most calls.
    now: Cell<(u64, u64)>,
}

/// Rounds up to whole pages.
pub fn pages(size: u64) -> Result<u64, Errno> {
    Ok(size.checked_add(PAGE - 1).ok_or(Errno::NOMEM)? & !(PAGE - 1))
}

/// Whether a program with libraries of Windows inside may have them there. Linux puts nothing in
/// those places on its own.
pub fn is_apart(address: u64) -> bool {
    !(HIGH.start..VIEWS.end).contains(&address)
}

/// Whether what may be at an address is only for those: programs that cannot move are elsewhere.
pub fn has_libraries(address: u64) -> bool {
    is_apart(address) && !low_range().contains(&address)
}

/// Whether code changes in the same way at two addresses.
pub fn is_same_kind(a: u64, b: u64) -> bool {
    is_apart(a) == is_apart(b) && has_libraries(a) == has_libraries(b)
}

fn windows(ok: bool) -> Result<(), Errno> {
    static TOLD: Once = Once::new();
    if ok {
        return Ok(());
    }
    // `ERROR_COMMITMENT_LIMIT`: unlike Linux, Windows does not promise memory that it does not have.
    // Many programs only say that they failed, or not even that.
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(1455) {
        TOLD.call_once(|| {
            eprintln!("silobox: no memory left, in the computer or in what -m gives");
        });
    } else if std::env::var_os("SILOBOX_TIMINGS").is_some() {
        eprintln!("silobox: Windows does not give memory: {error}");
    }
    // Windows only refuses for lack of memory: the ranges are ours.
    Err(Errno::NOMEM)
}

/// Reserves the ranges in this process. Returns whether the low one is there.
pub fn reserve() -> Result<bool, String> {
    let process = own_process();
    let large = take(process, &HIGH) && fill(process, &HIGH).is_ok() && take(process, &VIEWS);
    if large && FAR.iter().all(|range| take(process, range)) {
        // For programs of 32 bits it was [before](reserve_early).
        Ok(is_for_narrow() || take(process, &LOW))
    } else {
        Err("the addresses for the program are taken".into())
    }
}

/// Windows only gives addresses in pieces of this size.
const STEP: u64 = 64 << 10;

/// Takes what is free of a range in another process, and returns it.
fn take_free(process: HANDLE, range: &Range<u64>) -> Vec<Range<u64>> {
    if take(process, range) {
        return vec![range.clone()];
    }
    let mut out = Vec::new();
    let mut at = range.start;
    while at < range.end {
        let mut found = MEMORY_BASIC_INFORMATION::default();
        let size = size_of_val(&found);
        // SAFETY: the structure has the size it says.
        if unsafe { VirtualQueryEx(process, at as *const c_void, &mut found, size) } == 0 {
            break;
        }
        let end = (at + found.RegionSize as u64).min(range.end);
        let part = at.next_multiple_of(STEP)..end / STEP * STEP;
        if found.State == MEM_FREE && !part.is_empty() && take(process, &part) {
            out.push(part);
        }
        at = end;
    }
    out
}

/// Says what a child cannot have, for who looks for mistakes.
fn tell_lost(memory: &Memory, process: HANDLE, whole: &Range<u64>, lost: &Range<u64>) {
    eprintln!("a child cannot have {lost:x?} of {whole:x?}");
    for (at, region) in memory.overlapping(lost) {
        eprintln!("  here {at:x}..{:x} {:?}", region.end, region.rights.0);
    }
    for side in [own_process(), process] {
        let mut at = lost.start;
        while at < lost.end {
            let mut found = MEMORY_BASIC_INFORMATION::default();
            let size = size_of_val(&found);
            // SAFETY: the structure has the size it says.
            if unsafe { VirtualQueryEx(side, at as *const c_void, &mut found, size) } == 0 {
                break;
            }
            eprintln!(
                "  {at:x}+{:x} state {:x} type {:x} rights {:x} of {:x}",
                found.RegionSize,
                found.State,
                found.Type,
                found.Protect,
                found.AllocationBase as u64
            );
            at += found.RegionSize as u64;
        }
    }
}

fn take(process: HANDLE, range: &Range<u64>) -> bool {
    // SAFETY: only takes addresses that nobody has, or fails.
    !unsafe {
        VirtualAlloc2(
            process,
            range.start as *const c_void,
            length(range),
            MEM_RESERVE | MEM_RESERVE_PLACEHOLDER,
            PAGE_NOACCESS,
            null_mut(),
            0,
        )
    }
    .is_null()
}

/// Adds a range to others, as one with those that touch it: what is put there may be over several,
/// and a child has to be able to have it too.
fn add_touching(all: &mut Vec<Range<u64>>, mut new: Range<u64>) {
    all.retain(|old| {
        let touches = old.end == new.start || old.start == new.end;
        if touches {
            new = old.start.min(new.start)..old.end.max(new.end);
        }
        !touches
    });
    all.push(new);
}

/// Reserves in a process that has not started the addresses where Windows would put its own later,
/// with more of them for graphics cards, or for programs of 32 bits. Returns whether they were free.
pub fn reserve_early(process: HANDLE, cards: bool, narrow: bool) -> bool {
    take(process, &early(cards)) && (!narrow || take(process, &LOW_FOR_NARROW))
}

/// Something to do for a child to have the same memory.
pub enum Part {
    /// How a piece of the addresses has to be.
    Piece(Range<u64>, Kind),
    /// Memory to copy.
    Private {
        /// All of it.
        range: Range<u64>,
        /// Where its contents matter from. Before it, it only has to be there.
        from: u64,
        /// Those that have to be copied. The others are still as they were at first.
        used: Vec<Range<u64>>,
        /// What the program can do with it.
        rights: Rights,
    },
    /// Pages of a file, that are already there.
    View {
        /// All of them.
        range: Range<u64>,
        /// The same.
        rights: Rights,
        /// Whether changes stay in the process.
        own: bool,
        /// Those that have to be copied.
        changed: Vec<Range<u64>>,
    },
}

/// Writes in the memory of another process.
pub fn write_to(process: HANDLE, address: u64, bytes: &[u8]) -> Result<(), Errno> {
    // SAFETY: Windows checks both.
    windows(unsafe {
        WriteProcessMemory(
            process,
            address as *const c_void,
            bytes.as_ptr().cast(),
            bytes.len(),
            std::ptr::null_mut(),
        ) != 0
    })
}

/// The same where its program cannot write, as in its code.
pub fn force(process: HANDLE, address: u64, bytes: &[u8]) -> Result<(), Errno> {
    // Each page may have other rights.
    let here = bytes.len().min((PAGE - address % PAGE) as usize);
    if here < bytes.len() {
        force(process, address, &bytes[..here])?;
        return force(process, address + here as u64, &bytes[here..]);
    }
    let place = address as *const c_void;
    // First as for files, which have to stay as they are.
    for rights in [PAGE_EXECUTE_WRITECOPY, PAGE_EXECUTE_READWRITE] {
        let mut old = 0;
        // SAFETY: Windows checks the addresses, and the rights are put back.
        unsafe {
            if VirtualProtectEx(process, place, bytes.len(), rights, &mut old) == 0 {
                continue;
            }
            let done = write_to(process, address, bytes);
            VirtualProtectEx(process, place, bytes.len(), old, &mut old);
            FlushInstructionCache(process, place, bytes.len());
            return done;
        }
    }
    Err(Errno::IO)
}

/// Whether all of `range` can be written in another process.
pub fn is_writable(process: HANDLE, range: Range<u64>) -> bool {
    const WRITABLE: u32 =
        PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    let mut at = range.start;
    while at < range.end {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        let size = size_of_val(&info);
        // SAFETY: the structure can be written, and has that size.
        let done = unsafe { VirtualQueryEx(process, at as *const c_void, &mut info, size) };
        let is_guard = info.Protect & PAGE_GUARD != 0;
        if done == 0 || info.State != MEM_COMMIT || info.Protect & WRITABLE == 0 || is_guard {
            return false;
        }
        at = info.BaseAddress as u64 + info.RegionSize as u64;
    }
    true
}

/// What a child has to do to have the memory of its parent, and what it had.
pub struct Snapshot {
    /// What [`Memory::shape`] says of it.
    shape: Option<u64>,
    parts: Vec<Part>,
    /// All the contents, one after another.
    contents: Rc<Pages>,
}

impl Snapshot {
    /// The most that is worth copying twice.
    const MOST: u64 = 4 << 20;

    /// Takes one. `None` if it is too much, and has to be copied in the other way.
    pub fn new(parts: Vec<Part>, shape: Option<u64>) -> Result<Self, Vec<Part>> {
        let mut size = 0;
        for part in &parts {
            size += match part {
                // The child does not have those files yet.
                Part::Piece(_, Kind::View(v)) if v.offset >= FILES => return Err(parts),
                Part::Piece(..) => 0,
                Part::Private {
                    range,
                    rights: Rights::NONE,
                    ..
                } if has_memory(range) => return Err(parts),
                Part::Private {
                    rights: Rights::NONE,
                    ..
                } => 0,
                Part::Private { used, .. } => used.iter().map(|c| c.end - c.start).sum(),
                Part::View {
                    rights: Rights::NONE,
                    changed,
                    ..
                } if !changed.is_empty() => return Err(parts),
                Part::View { changed, .. } => changed.iter().map(|c| c.end - c.start).sum(),
            };
        }
        if size > Self::MOST {
            return Err(parts);
        }
        let Ok((contents, to)) = Pages::scratch(size) else {
            return Err(parts);
        };
        let mut at = to;
        for range in parts.iter().flat_map(Part::contents) {
            let bytes = bytes_at(&range);
            // SAFETY: there is room for all of them.
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), at, bytes.len());
                at = at.add(bytes.len());
            }
        }
        Ok(Self {
            shape,
            parts,
            contents,
        })
    }

    /// Puts it in this process, that has what is kept, or nothing.
    pub fn load(&self, kept: Option<Kept>) -> Result<(), Errno> {
        let kept = match kept {
            Some(kept) if self.shape != Some(kept.shape) => {
                kept.clear()?;
                None
            }
            other => other,
        };
        if let Some(kept) = &kept {
            kept.leave_only(&self.parts)?;
        }
        let has = |range: &Range<u64>| kept.as_ref().is_some_and(|k| k.has(range));
        let is_ready = |range: &Range<u64>, rights: Rights| {
            let mut views = kept.iter().flat_map(|k| &k.views);
            views.any(|(r, its)| r == range && *its == rights)
        };
        let me = own_process();
        let mut from = self.contents.address().cast_const();
        for part in &self.parts {
            match part {
                Part::Private { range, rights, .. } if *rights != Rights::NONE => {
                    if !has(range) {
                        commit(range, Rights::WRITE)?;
                    }
                }
                Part::Piece(..) if kept.is_some() => {}
                Part::Piece(..) => part.copy(me)?,
                Part::View { changed, own, .. } => {
                    for range in changed {
                        set_rights(range, Rights::WRITE, *own)?;
                    }
                }
                Part::Private { .. } => {}
            }
            for range in part.contents() {
                // SAFETY: the snapshot has them, one after another, and there is memory for them.
                unsafe {
                    std::ptr::copy_nonoverlapping(from, range.start as *mut u8, length(&range));
                    from = from.add(length(&range));
                }
            }
            match part {
                Part::Private { range, rights, .. }
                    if *rights != Rights::NONE && *rights != Rights::WRITE =>
                {
                    set_rights(range, *rights, false)?;
                }
                Part::View {
                    range,
                    rights,
                    own,
                    changed,
                } if !changed.is_empty() || !is_ready(range, *rights) => {
                    set_rights(range, *rights, *own)?;
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// The memory of a program that has ended, for a child of the same one that ran it: getting
/// addresses, pages and rights from Windows takes much longer than copying what is there.
pub struct Kept {
    memory: Memory,
    shape: u64,
    /// The memory that is only of the process. It can be written, and has only zeros.
    private: Vec<Range<u64>>,
    /// The pages of files, all as in the file, and what can be done with them.
    views: Vec<(Range<u64>, Rights)>,
}

impl Kept {
    /// The most that is worth filling with zeros.
    const MOST: u64 = 2 << 20;

    /// Takes the memory of a program that has ended. `None` if it is not worth keeping it, or there
    /// is something that has to go: then it stays there, but it may have lost its contents.
    pub fn new(memory: &mut Memory) -> Option<Self> {
        let shape = memory.shape()?;
        let empty = memory.empty();
        let mut kept = Self {
            shape,
            private: Vec::new(),
            views: Vec::new(),
            memory: std::mem::replace(memory, empty),
        };
        if kept.empty().is_ok() {
            return Some(kept);
        }
        *memory = kept.memory;
        None
    }
    fn empty(&mut self) -> Result<(), Errno> {
        let mut size = 0;
        for (&start, (end, kind)) in &self.memory.pieces {
            let piece = start..*end;
            if let Kind::View(view) = kind {
                // With what is in the file again.
                let is_new = view.own && view.written;
                if is_new {
                    leave(own_process(), &piece)?;
                    view.map(own_process(), &piece)?;
                }
                for (at, region) in self.memory.overlapping(&piece) {
                    let range = at.max(piece.start)..region.end.min(piece.end);
                    if !is_new {
                        self.views.push((range, region.rights));
                    }
                }
                continue;
            }
            if matches!(kind, Kind::Hole) {
                continue;
            }
            for (at, region) in self.memory.overlapping(&piece) {
                let range = at.max(piece.start)..region.end.min(piece.end);
                if region.rights == Rights::NONE {
                    // The room under a stack, or what the program has forbidden after using it.
                    if has_memory(&range) {
                        decommit(&range)?;
                    }
                    continue;
                }
                if region.rights != Rights::WRITE {
                    set_rights(&range, Rights::WRITE, false)?;
                }
                let mut used = Vec::new();
                add_written(&range, &mut used);
                for part in used {
                    size += part.end - part.start;
                    if size > Self::MOST {
                        return Err(Errno::NOMEM);
                    }
                    // SAFETY: memory of the program, which has ended, and it can be written.
                    unsafe { std::ptr::write_bytes(part.start as *mut u8, 0, length(&part)) };
                }
                match self.private.last_mut() {
                    Some(last) if last.end == range.start && last.start >= piece.start => {
                        last.end = range.end;
                    }
                    _ => self.private.push(range),
                }
            }
        }
        Ok(())
    }

    /// What tells which programs it is good for.
    pub fn shape(&self) -> u64 {
        self.shape
    }

    /// Whether there is memory in all of a range.
    fn has(&self, range: &Range<u64>) -> bool {
        self.private
            .iter()
            .any(|p| p.start <= range.start && range.end <= p.end)
    }

    /// Takes back what the next one does not have.
    fn leave_only(&self, parts: &[Part]) -> Result<(), Errno> {
        // Both in the order of their addresses in each piece, but the pieces may not be.
        let wanted = parts.iter().filter_map(|part| match part {
            Part::Private { range, rights, .. } if *rights != Rights::NONE => Some(range),
            _ => None,
        });
        for range in &self.private {
            let mut at = range.start;
            while at < range.end {
                let here = wanted.clone().find(|w| w.contains(&at));
                if let Some(here) = here {
                    at = here.end;
                    continue;
                }
                let next = wanted.clone().map(|w| w.start).filter(|&s| s > at).min();
                let end = next.unwrap_or(range.end).min(range.end);
                decommit(&(at..end))?;
                at = end;
            }
        }
        Ok(())
    }

    /// Takes everything back.
    pub fn clear(mut self) -> Result<(), Errno> {
        self.memory.clear()
    }
}

/// Whether there is memory in a range that the program cannot use now.
fn has_memory(range: &Range<u64>) -> bool {
    let mut at = range.start;
    while at < range.end {
        let mut found = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: the structure has the size it says.
        unsafe { VirtualQuery(at as *const c_void, &mut found, size_of_val(&found)) };
        if found.State == MEM_COMMIT || found.RegionSize == 0 {
            return true;
        }
        at += found.RegionSize as u64;
    }
    false
}

impl Part {
    /// What has to be copied.
    fn contents(&self) -> Vec<Range<u64>> {
        match self {
            Self::Private { rights, .. } if *rights == Rights::NONE => Vec::new(),
            Self::Private { used, .. } => used.clone(),
            Self::View { changed, .. } => changed.clone(),
            Self::Piece(..) => Vec::new(),
        }
    }

    /// Makes it at the same address of another process, where there is nothing.
    pub fn copy(&self, process: HANDLE) -> Result<(), Errno> {
        match self {
            Self::Piece(range, kind) => {
                // It fails if the hole has just this size, and then there is no need.
                let _ = split(process, range);
                match kind {
                    Kind::Private => fill(process, range),
                    Kind::View(view) => view.map(process, range),
                    Kind::Hole => Ok(()),
                }
            }
            Self::Private {
                range,
                from,
                rights: Rights::NONE,
                ..
            } => copy_hidden(range, *from, process),
            Self::Private {
                range,
                rights,
                used,
                ..
            } => copy_private(range, used, *rights, process),
            Self::View {
                range,
                rights,
                own,
                changed,
            } => {
                for part in changed {
                    if rights.0 & 1 == 0 {
                        set_rights(part, Rights(1), *own)?;
                    }
                    set_rights_in(process, part, Rights::WRITE, *own)?;
                    write_to(process, part.start, bytes_at(part))?;
                    if rights.0 & 1 == 0 {
                        set_rights(part, *rights, *own)?;
                    }
                }
                set_rights_in(process, range, *rights, *own)
            }
        }
    }
}

/// Whether Windows tells which pages were written, also if they are not in memory now.
fn tells_written() -> bool {
    static TELLS: OnceLock<bool> = OnceLock::new();
    *TELLS.get_or_init(|| {
        // SAFETY: one page only for this, that is written and taken out of what the process uses.
        unsafe {
            let kind = MEM_RESERVE | MEM_COMMIT;
            let page = VirtualAlloc(null(), PAGE as usize, kind, PAGE_READWRITE);
            if page.is_null() {
                return false;
            }
            page.cast::<u8>().write_volatile(1);
            VirtualUnlock(page, PAGE as usize);
            let mut state = [(page as u64, 0)];
            let good = ask_written(&mut state) && is_written(state[0].1);
            VirtualFree(page, 0, MEM_RELEASE);
            good
        }
    })
}

/// Asks Windows about some pages: the address of each and, after this, its state.
fn ask_written(pages: &mut [(u64, u64)]) -> bool {
    // SAFETY: each item is as `PSAPI_WORKING_SET_EX_INFORMATION`, and the size is right.
    unsafe {
        let size = size_of_val(pages) as u32;
        K32QueryWorkingSetEx(own_process(), pages.as_mut_ptr().cast(), size) != 0
    }
}

/// Whether a page is not as at first: zeros, or what is in the file.
fn is_written(state: u64) -> bool {
    const VALID: u64 = 1;
    const SHARED: u64 = 1 << 15;
    /// Where it is, if it is not at hand. Nowhere if nobody has used it.
    const PLACE: u64 = 3 << 22;
    state & SHARED == 0 && state & (VALID | PLACE) != 0
}

/// Adds the parts of `range`, which are whole pages, that are not as at first. A few of the others
/// may be there too.
fn add_written(range: &Range<u64>, out: &mut Vec<Range<u64>>) {
    /// It is not worth it for less, nor to leave out less.
    const LEAST: u64 = 16 * PAGE;
    const GAP: u64 = 4 * PAGE;
    if range.is_empty() {
        return;
    }
    if range.end - range.start < LEAST || !tells_written() {
        out.push(range.clone());
        return;
    }
    let mut pages = [(0, 0); 512];
    let mut at = range.start;
    let mut last: Option<Range<u64>> = None;
    while at < range.end {
        let count = ((range.end - at) / PAGE).min(pages.len() as u64);
        let pages = &mut pages[..count as usize];
        for (page, i) in pages.iter_mut().zip(0..) {
            *page = (at + i * PAGE, 0);
        }
        // Without an answer they count as written.
        let known = ask_written(pages);
        for &(page, _) in pages.iter().filter(|p| !known || is_written(p.1)) {
            match &mut last {
                Some(last) if page - last.end <= GAP => last.end = page + PAGE,
                _ => out.extend(last.replace(page..page + PAGE)),
            }
        }
        at += count * PAGE;
    }
    out.extend(last);
}

/// Copies memory of this process, and gives it the same rights.
fn copy_private(
    range: &Range<u64>,
    used: &[Range<u64>],
    rights: Rights,
    process: HANDLE,
) -> Result<(), Errno> {
    let start = range.start as *const c_void;
    let size = length(range);
    // SAFETY: the other one has the range reserved, as this one. The program of this one is
    // waiting, so its memory stays as it is.
    unsafe {
        windows(!VirtualAllocEx(process, start, size, MEM_COMMIT, PAGE_READWRITE).is_null())?;
    }
    for range in used {
        write_to(process, range.start, bytes_at(range))?;
    }
    if rights == Rights::WRITE {
        return Ok(());
    }
    set_rights_in(process, range, rights, false)
}

/// Copies what the program had and has now forbidden. Most often there is nothing.
fn copy_hidden(range: &Range<u64>, from: u64, process: HANDLE) -> Result<(), Errno> {
    let mut at = from;
    while at < range.end {
        let mut found = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: the structure has the size it says.
        let size = unsafe {
            VirtualQuery(
                at as *const c_void,
                &mut found,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        windows(size != 0)?;
        let end = (at + found.RegionSize as u64).min(range.end);
        if found.State == MEM_COMMIT {
            let range = at..end;
            set_rights(&range, Rights::WRITE, false)?;
            copy_private(&range, std::slice::from_ref(&range), Rights::NONE, process)?;
            set_rights(&range, Rights::NONE, false)?;
        }
        at = end;
    }
    Ok(())
}

impl View {
    /// The same for a part of it. `start` is where all of it is.
    fn part(&self, start: u64, part: &Range<u64>) -> Self {
        Self {
            offset: self.offset + part.start - start,
            ..self.clone()
        }
    }

    /// Puts it in a hole. If its changes are its own, it can only be read and run at first: Windows
    /// wants memory for all that could be changed. Otherwise all rights are given.
    fn map(&self, process: HANDLE, range: &Range<u64>) -> Result<(), Errno> {
        let rights = if self.own {
            PAGE_EXECUTE_READ
        } else {
            PAGE_EXECUTE_READWRITE
        };
        let (section, offset, left) = shared::section(self.offset).ok_or(Errno::NOMEM)?;
        // The last page of a file may not be whole, and Windows wants it said.
        let size = length(range).min(left as usize);
        // SAFETY: the hole is of this size, and only the program uses what is there.
        let view = unsafe {
            MapViewOfFile3(
                section,
                process,
                range.start as *const c_void,
                offset,
                size,
                MEM_REPLACE_PLACEHOLDER,
                rights,
                null_mut(),
                0,
            )
        };
        windows(!view.Value.is_null())
    }

    /// What in `range` may not be as in the file.
    fn changes(&self, range: &Range<u64>) -> Vec<Range<u64>> {
        if self.own && self.written {
            vec![range.clone()]
        } else {
            Vec::new()
        }
    }
}

fn own_process() -> HANDLE {
    // SAFETY: takes no arguments.
    unsafe { GetCurrentProcess() }
}

/// Makes a hole of a part of another, or of private memory.
fn split(process: HANDLE, range: &Range<u64>) -> Result<(), Errno> {
    // SAFETY: in our ranges, and what was there is not needed.
    windows(unsafe {
        VirtualFreeEx(
            process,
            range.start as *mut c_void,
            length(range),
            MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER,
        ) != 0
    })
}

/// Makes one hole of several.
fn join(range: &Range<u64>) -> Result<(), Errno> {
    // `MEM_COALESCE_PLACEHOLDERS`
    const JOIN: u32 = 1;
    // SAFETY: as in `split`.
    windows(unsafe {
        VirtualFree(
            range.start as *mut c_void,
            length(range),
            MEM_RELEASE | JOIN,
        ) != 0
    })
}

/// Makes private memory of a hole.
fn fill(process: HANDLE, range: &Range<u64>) -> Result<(), Errno> {
    // SAFETY: only takes holes, or fails.
    windows(
        !unsafe {
            VirtualAlloc2(
                process,
                range.start as *const c_void,
                length(range),
                MEM_RESERVE | MEM_REPLACE_PLACEHOLDER,
                PAGE_NOACCESS,
                null_mut(),
                0,
            )
        }
        .is_null(),
    )
}

/// Makes a hole of a view.
fn leave(process: HANDLE, range: &Range<u64>) -> Result<(), Errno> {
    let view = MEMORY_MAPPED_VIEW_ADDRESS {
        Value: range.start as *mut c_void,
    };
    // SAFETY: as in `split`.
    windows(unsafe { UnmapViewOfFile2(process, view, MEM_PRESERVE_PLACEHOLDER) != 0 })
}

/// The parts of private memory that Windows has given.
fn given(range: &Range<u64>) -> Vec<Range<u64>> {
    let mut out: Vec<Range<u64>> = Vec::new();
    let mut at = range.start;
    while at < range.end {
        let mut found = MEMORY_BASIC_INFORMATION::default();
        let size = size_of_val(&found);
        // SAFETY: the structure has the size it says.
        if unsafe { VirtualQuery(at as *const c_void, &mut found, size) } == 0 {
            break;
        }
        let end = (at + found.RegionSize as u64).min(range.end);
        if found.State == MEM_COMMIT {
            match out.last_mut() {
                Some(last) if last.end == at => last.end = end,
                _ => out.push(at..end),
            }
        }
        at = end;
    }
    out
}

/// Takes memory back, but not its addresses.
fn decommit(range: &Range<u64>) -> Result<(), Errno> {
    // SAFETY: the pages are in our ranges and the program has given them up.
    windows(unsafe { VirtualFree(range.start as *mut c_void, length(range), MEM_DECOMMIT) != 0 })
}

fn bytes_at(range: &Range<u64>) -> &'static [u8] {
    // SAFETY: the caller knows that they are there and can be read, and only uses them now.
    unsafe { std::slice::from_raw_parts(range.start as *const u8, length(range)) }
}

impl Memory {
    /// Nothing yet. `low` is what [`reserve`] said, and `cards` whether the container uses them.
    pub fn new(low: bool, cards: bool) -> Self {
        let mut pieces = BTreeMap::from([
            (HIGH.start, (HIGH.end, Kind::Private)),
            (VIEWS.start, (VIEWS.end, Kind::Hole)),
        ]);
        pieces.extend(FAR.map(|range| (range.start, (range.end, Kind::Hole))));
        if low {
            pieces.insert(low_range().start, (low_range().end, Kind::Hole));
        }
        let early = early(cards);
        pieces.insert(early.start, (early.end, Kind::Hole));
        Self {
            pieces,
            regions: BTreeMap::new(),
            files: BTreeMap::new(),
            // Everything else is given from the other end.
            heap: HIGH.start..HIGH.start,
            stack: 0..0,
            with_room: BTreeSet::new(),
            apart: Scatter::default(),
            watched: BTreeSet::new(),
            low,
            narrow: false,
            cards,
            more: Vec::new(),
            libraries: false,
            reads_code: false,
            code: Changed::default(),
            later: false,
            has_short_stacks: false,
            born: None,
            now: Cell::default(),
        }
    }

    /// Whether an address is where programs are.
    pub fn has(&self, address: u64) -> bool {
        let piece = self.pieces.range(..=address).next_back();
        piece.is_some_and(|p| address < p.1.0)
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

    /// Takes these addresses, if they are not of the program yet and Windows has nothing there.
    /// If it is not possible, whoever asks for them will know when it uses them.
    pub fn reach(&mut self, range: &Range<u64>) {
        let inside = |all: &Range<u64>| all.start <= range.start && range.end <= all.end;
        if range.is_empty() || ![BETWEEN, ABOVE].iter().any(inside) {
            return;
        }
        let range = range.start / STEP * STEP..range.end.next_multiple_of(STEP);
        let mut at = range.start;
        let mut gaps = Vec::new();
        for (piece, _) in self.pieces_in(&range) {
            gaps.push(at..piece.start);
            at = piece.end;
        }
        gaps.push(at..range.end);
        let sides = gaps.iter().flat_map(|gap| {
            let before = gap.start..gap.end.min(NEVER_SAME.start);
            [before, gap.start.max(NEVER_SAME.end)..gap.end]
        });
        for gap in sides {
            if !gap.is_empty() && take(own_process(), &gap) {
                self.pieces.insert(gap.start, (gap.end, Kind::Hole));
                add_touching(&mut self.more, gap);
            }
        }
    }

    /// Another with nothing, for the same process of Windows.
    pub fn empty(&self) -> Self {
        Self::new(self.low, self.cards)
    }

    /// Lets go of the pages of the files, for the rest to be done without the lock: who counts
    /// how many have them is not ready for two threads at once.
    pub fn forget_pages(&mut self) {
        for (_, kind) in self.pieces.values_mut() {
            if let Kind::View(view) = kind {
                view.pages = None;
            }
        }
    }

    /// Takes everything back.
    pub fn clear(&mut self) -> Result<(), Errno> {
        // Most often the range of the private memory is whole, and stays so.
        let whole = self
            .pieces
            .get(&HIGH.start)
            .is_some_and(|p| p.0 == HIGH.end);
        if whole {
            for (&start, region) in self.regions.range(HIGH) {
                decommit(&(start..region.end))?;
            }
        } else {
            self.make_hole(&HIGH)?;
            fill(own_process(), &HIGH)?;
        }
        let far = FAR.map(|range| (range, true));
        let others = [
            (VIEWS, true),
            (low_range(), self.low),
            (early(self.cards), true),
        ];
        for (range, there) in others.into_iter().chain(far) {
            if there {
                self.make_hole(&range)?;
            }
        }
        for range in std::mem::take(&mut self.more) {
            self.make_hole(&range)?;
            // SAFETY: the hole is all of it, and nobody has it any more.
            unsafe { VirtualFree(range.start as *mut c_void, 0, MEM_RELEASE) };
        }
        *self = Self::new(self.low, self.cards);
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

    /// Makes the stack where `at` is tell when it overflows. Windows writes every exception where
    /// the stack of the thread is, and ends the process if it cannot. So some room under the
    /// stack, where the program has nothing, is opened for it, and before it goes a page that
    /// Windows opens as it tells that it was used.
    ///
    /// Only for threads that have another stack to be told in, and in their own process.
    pub fn watch_stack(&mut self, at: u64) {
        let Some((mut start, _)) = self.overlapping(&(at..at + 1)).next() else {
            return;
        };
        // Down to where the program cannot write.
        let writes = |r: &Region| r.rights.0 & Rights::WRITE.0 == Rights::WRITE.0;
        while let Some((&before, region)) = self.regions.range(..start).next_back()
            && region.end == start
            && writes(region)
        {
            start = before;
        }
        let below = start.saturating_sub(UNDER_STACK)..start;
        let mut free = below.start;
        for (from, region) in self.overlapping(&below) {
            if from > free || region.rights != Rights::NONE {
                return;
            }
            free = region.end;
        }
        // In one piece of private memory.
        let is_private = |(_, piece): (&u64, &(u64, Kind))| {
            matches!(piece.1, Kind::Private) && piece.0 >= below.end
        };
        let piece = self.pieces.range(..=below.start).next_back();
        if free < below.end || !piece.is_some_and(is_private) {
            return;
        }
        let guard = below.end - PAGE;
        let mut old = 0;
        // SAFETY: it is memory of the program where it has nothing. If it fails, the process ends
        // when its stack overflows, as without all this.
        unsafe {
            let size = UNDER_STACK as usize;
            if !VirtualAlloc(below.start as *const _, size, MEM_COMMIT, PAGE_READWRITE).is_null() {
                let how = PAGE_READWRITE | PAGE_GUARD;
                let place = guard as *const c_void;
                VirtualProtectEx(own_process(), place, PAGE as usize, how, &mut old);
                self.watched.insert(guard);
            }
        }
    }

    /// Whether all that there is in a range is the room under a stack, where the program has nothing.
    fn is_only_room(&self, range: &Range<u64>) -> bool {
        let is_under = |stack: u64| range.end <= stack && range.start >= stack - UNDER_STACK;
        // The first stack, those of threads, and those that tell when they overflow.
        (self.stack.start != 0 && is_under(self.stack.start))
            || self.with_room.contains(&range.end) && is_under(range.end)
            || self.watched.contains(&(range.end - PAGE)) && is_under(range.end)
    }

    /// Makes it as that of another program, that has a snapshot. This process has what is kept, or
    /// else what this one had.
    pub fn become_as(
        &mut self,
        other: &Self,
        snapshot: &Snapshot,
        kept: Option<Kept>,
    ) -> Result<(), Errno> {
        let mut old = std::mem::replace(self, other.clone());
        let kept = kept.or_else(|| {
            let is_same = old.shape() == snapshot.shape;
            is_same.then(|| Kept::new(&mut old)).flatten()
        });
        if kept.is_none() {
            old.clear()?;
        }
        snapshot.load(kept)
    }

    /// The same for a child, that is born now, without stacks that tell when they overflow.
    pub fn for_new(mut self, shape: Option<u64>) -> Self {
        self.born = shape;
        self.watched.clear();
        self
    }

    /// Whether an address is in a page that tells that a stack has overflowed.
    pub fn is_under_stack(&self, address: u64) -> bool {
        self.watched.contains(&(address & !(PAGE - 1)))
    }

    /// How it will be for a child, in a process that has nothing yet: takes there the addresses
    /// besides the ones that all have. Windows may have put something of its own among them, and
    /// then the child does not have those, as if they had never been given. That is only possible
    /// if they were reserved and no more, as Wine does with all that is free.
    pub fn for_child(&self, process: HANDLE) -> Result<Self, Errno> {
        let mut new = self.clone();
        new.more.clear();
        for range in &self.more {
            let taken = take_free(process, range);
            let mut at = range.start;
            for part in taken.iter().chain([&(range.end..range.end)]) {
                let lost = at..part.start;
                new.lose(&lost).inspect_err(|_| {
                    if *crate::calls::MEMORY {
                        tell_lost(self, process, range, &lost);
                    }
                })?;
                at = part.end;
            }
            new.more.extend(taken);
        }
        Ok(new)
    }

    /// Forgets addresses that are not in the process.
    fn lose(&mut self, range: &Range<u64>) -> Result<(), Errno> {
        if range.is_empty() {
            return Ok(());
        }
        let is_used = self
            .overlapping(range)
            .any(|(_, region)| region.rights != Rights::NONE);
        if is_used {
            return Err(Errno::NOMEM);
        }
        for (piece, kind) in self.pieces_in(range) {
            let part = piece.start.max(range.start)..piece.end.min(range.end);
            if matches!(kind, Kind::View(_)) || matches!(kind, Kind::Private) && has_memory(&part) {
                return Err(Errno::NOMEM);
            }
            self.pieces.remove(&piece.start);
            for side in [piece.start..part.start, part.end..piece.end] {
                if !side.is_empty() {
                    self.pieces.insert(side.start, (side.end, kind.clone()));
                }
            }
        }
        self.cut(range);
        Ok(())
    }

    /// Something that is the same for two programs only if they have the same pieces. `None` if it
    /// has something that is better not to keep when its program ends.
    pub fn shape(&self) -> Option<u64> {
        let is_odd = |r: &Region| matches!(r.kind, Contents::Later | Contents::Either);
        let is_whole = self
            .pieces
            .get(&HIGH.start)
            .is_some_and(|p| p.0 == HIGH.end);
        if !is_whole || !self.more.is_empty() || self.is_deep() || self.regions.values().any(is_odd)
        {
            return None;
        }
        let mut hasher = std::hash::DefaultHasher::new();
        for (start, (end, kind)) in &self.pieces {
            match kind {
                Kind::Hole => continue,
                Kind::Private => (start, end).hash(&mut hasher),
                // Windows would not let go of the file.
                Kind::View(view) if view.offset >= FILES => return None,
                Kind::View(view) => (start, end, view.offset, view.own).hash(&mut hasher),
            }
        }
        Some(hasher.finish())
    }

    /// Whether it has the same pieces as when it was made.
    pub fn is_as_born(&self) -> bool {
        self.born.is_some() && self.shape() == self.born
    }

    /// Whether it has addresses that a new process of Windows does not have ready.
    pub fn has_more(&self) -> bool {
        !self.more.is_empty()
    }

    /// What a child needs. What is under `stack`, where the program is in its stack, does not
    /// matter, and is most of it.
    pub fn parts(&self, stack: u64) -> Vec<Part> {
        let used = stack.saturating_sub(128) & !(PAGE - 1);
        let mut parts = Vec::new();
        for (&start, (end, kind)) in &self.pieces {
            let range = start..*end;
            let private = matches!(kind, Kind::Private);
            // The child has private memory in the first range, and one hole in the others.
            if !matches!(kind, Kind::Hole) && !(private && HIGH.contains(&start)) {
                parts.push(Part::Piece(range.clone(), kind.clone()));
            }
            let view = match kind {
                Kind::Hole => continue,
                Kind::Private => None,
                Kind::View(view) => Some(view),
            };
            for (at, region) in self.overlapping(&range) {
                let range = at.max(range.start)..region.end.min(range.end);
                if region.kind == Contents::Later && region.rights != Rights::NONE {
                    parts.extend(given(&range).into_iter().map(|range| Part::Private {
                        from: range.start,
                        range,
                        used: Vec::new(),
                        rights: region.rights,
                    }));
                    continue;
                }
                let rights = match region.kind {
                    Contents::Either => Rights::WRITE,
                    _ => region.rights,
                };
                if private && rights == Rights::NONE && self.is_only_room(&range) {
                    continue;
                }
                if private {
                    let in_stack = self.stack.contains(&stack) && range.contains(&used);
                    let from = if in_stack { used } else { range.start };
                    if let Some(Part::Private {
                        range: last,
                        rights: same,
                        ..
                    }) = parts.last_mut()
                        && last.end == range.start
                        && last.start >= start
                        && *same == rights
                        && !in_stack
                    {
                        // One call to Windows is quicker than two.
                        last.end = range.end;
                        continue;
                    }
                    parts.push(Part::Private {
                        range,
                        from,
                        used: Vec::new(),
                        rights,
                    });
                } else if let Some(view) = view {
                    parts.push(Part::View {
                        changed: view.changes(&range),
                        range,
                        rights,
                        own: view.own,
                    });
                }
            }
        }
        for part in &mut parts {
            match part {
                Part::Private { rights, .. } if *rights == Rights::NONE => {}
                Part::Private {
                    range, from, used, ..
                } => add_written(&(*from..range.end), used),
                Part::View { changed, .. } => {
                    for range in std::mem::take(changed) {
                        add_written(&range, changed);
                    }
                }
                Part::Piece(..) => {}
            }
        }
        parts
    }

    /// Where in the section of the files an address is, if it is in one that is shared.
    pub fn place(&self, address: u64) -> Option<u64> {
        let (start, (end, kind)) = self.pieces.range(..=address).next_back()?;
        match kind {
            Kind::View(view) if !view.own && address < *end => Some(view.offset + address - start),
            _ => None,
        }
    }

    /// Takes back the pages of a file that start at an address.
    pub fn unmap_view(&mut self, at: u64) -> Result<(), Errno> {
        match self.pieces.get(&at) {
            Some(&(end, Kind::View(_))) => self.unmap(at..end),
            _ => Err(Errno::INVAL),
        }
    }

    fn pieces_in(&self, range: &Range<u64>) -> Vec<(Range<u64>, Kind)> {
        let first = self.pieces.range(..=range.start).next_back();
        let from = first.map_or(range.start, |f| *f.0);
        self.pieces
            .range(from..range.end)
            .filter(|(_, p)| p.0 > range.start)
            .map(|(&start, (end, kind))| (start..*end, kind.clone()))
            .collect()
    }

    /// Makes `range` be one hole, whatever there was. What was around it stays.
    fn make_hole(&mut self, range: &Range<u64>) -> Result<(), Errno> {
        let me = own_process();
        let found = self.pieces_in(range);
        let count = found.len();
        for (piece, kind) in found {
            let part = piece.start.max(range.start)..piece.end.min(range.end);
            let whole = part == piece;
            let sides = [piece.start..part.start, part.end..piece.end];
            self.pieces.remove(&piece.start);
            match &kind {
                Kind::Hole if whole => {}
                Kind::Hole | Kind::Private => split(me, &part)?,
                Kind::View(view) => {
                    // Windows only takes away all of it, so the sides have to be put again.
                    let mut saved = Vec::new();
                    for side in sides.iter().filter(|s| !s.is_empty()) {
                        let mut written = Vec::new();
                        for changed in view.changes(side) {
                            add_written(&changed, &mut written);
                        }
                        for part in written {
                            set_rights(&part, Rights(1), view.own)?;
                            let bytes = bytes_at(&part).to_vec();
                            saved.push((part, bytes));
                        }
                    }
                    leave(me, &piece)?;
                    if !whole {
                        split(me, &part)?;
                    }
                    for side in sides.iter().filter(|s| !s.is_empty()) {
                        view.part(piece.start, side).map(me, side)?;
                    }
                    for (part, bytes) in saved {
                        set_rights(&part, Rights::WRITE, view.own)?;
                        write_to(me, part.start, &bytes)?;
                    }
                    for side in sides.iter().filter(|s| !s.is_empty()) {
                        for (at, region) in self.overlapping(side) {
                            let part = at.max(side.start)..region.end.min(side.end);
                            set_rights(&part, region.rights, view.own)?;
                        }
                    }
                }
            }
            for side in sides.into_iter().filter(|s| !s.is_empty()) {
                let kind = match &kind {
                    Kind::View(view) => Kind::View(view.part(piece.start, &side)),
                    other => other.clone(),
                };
                self.pieces.insert(side.start, (side.end, kind));
            }
        }
        if count > 1 {
            join(range)?;
        }
        self.pieces.insert(range.start, (range.end, Kind::Hole));
        Ok(())
    }

    /// The files of Windows that it has: their places and sizes.
    pub fn files(&self) -> Vec<(u64, u64)> {
        let views = self.pieces.values().filter_map(|(_, kind)| match kind {
            Kind::View(view) => view.pages.as_ref().filter(|p| p.is_there()),
            _ => None,
        });
        let mut all: Vec<_> = views.map(|p| (p.offset(), p.size())).collect();
        all.sort_unstable();
        all.dedup();
        all
    }

    /// Addresses for `size` bytes, that the program cannot use yet, where files go.
    pub fn map_nothing(&mut self, size: u64) -> Result<u64, Errno> {
        let at = self.find_scattered(1, &VIEWS, pages(size)?)?;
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
            Some(stamp) if rights.executes() && !self.reads_code && !self.code.is_plain => {
                (pages.offset() + offset, size as usize, stamp)
            }
            _ => {
                let start = self.map_view(at, size, pages, offset, true)?;
                if rights == Rights::NONE {
                    self.set_rights(&(start..start + size), rights)?;
                }
                self.protect(start..start + size, rights, codes)?;
                return Ok(start);
            }
        };
        let start = match at {
            Some(at) => at,
            None => self.find_scattered(1, &VIEWS, size)?,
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
        self.check(&range)?;
        self.set_rights(&range, Rights(7))?;
        // SAFETY: just put there, and all rights are given.
        let code = unsafe { std::slice::from_raw_parts_mut(start as *mut u8, size as usize) };
        let mut detours = (start, Vec::new());
        if let Some(plan) = shared::privately(|| {
            rewrite::plan(code, start, self.narrow, codes.parts(0), || {
                codes.functions(0)
            })
        }) {
            let at = match self::pages(plan.room() as u64)? {
                0 => start,
                size => self.find_near(&range, size)?,
            };
            detours = (at, plan.apply(code, at).ok_or(Errno::NOEXEC)?);
        }
        codes.keep_image(origin, code, start, (detours.0, &detours.1))?;
        if self.map_image(start, size, rights, codes.images(&origin, start))? {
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
                self.set_region(at, size, Rights(5), Contents::Detours)?;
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
        self.set_rights(&(at..at + size), rights)?;
        if let Some(region) = self.regions.get_mut(&at) {
            (region.rights, region.kind) = (rights, kind);
        }
        Ok(())
    }

    /// Takes back what a program had in `range`, and leaves it ready to be used again.
    fn empty_range(&mut self, range: &Range<u64>) -> Result<(), Errno> {
        for (piece, kind) in self.pieces_in(range) {
            let part = piece.start.max(range.start)..piece.end.min(range.end);
            let is_high = HIGH.contains(&part.start);
            match kind {
                Kind::Hole => {}
                Kind::Private if is_high => {
                    for (start, region) in self.overlapping(&part).collect::<Vec<_>>() {
                        decommit(&(start.max(part.start)..region.end.min(part.end)))?;
                    }
                }
                _ => {
                    self.make_hole(&part)?;
                    if is_high {
                        fill(own_process(), &part)?;
                        self.pieces.insert(part.start, (part.end, Kind::Private));
                    } else {
                        self.join_holes(part.start)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Joins the hole at an address with the ones next to it.
    fn join_holes(&mut self, at: u64) -> Result<(), Errno> {
        let Some(&(old_end, _)) = self.pieces.get(&at) else {
            return Ok(());
        };
        let (mut start, mut end) = (at, old_end);
        if let Some((&before, (before_end, Kind::Hole))) = self.pieces.range(..at).next_back()
            && *before_end == at
        {
            start = before;
        }
        if let Some(&(after, Kind::Hole)) = self.pieces.get(&end) {
            self.pieces.remove(&end);
            end = after;
        }
        if (start, end) != (at, old_end) {
            self.pieces.remove(&at);
            self.pieces.insert(start, (end, Kind::Hole));
            join(&(start..end))?;
        }
        Ok(())
    }

    /// Makes all of `range`, where there is nothing, be memory of this process.
    fn fill_holes(&mut self, range: &Range<u64>) -> Result<(), Errno> {
        for (piece, kind) in self.pieces_in(range) {
            if matches!(kind, Kind::Hole) {
                let part = piece.start.max(range.start)..piece.end.min(range.end);
                self.make_hole(&part)?;
                fill(own_process(), &part)?;
                self.pieces.insert(part.start, (part.end, Kind::Private));
            }
        }
        Ok(())
    }

    /// Puts pages of a file in the memory of the program. With `own`, its changes are only for
    /// it.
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
            None => self.find_scattered(1, &VIEWS, size)?,
        };
        let range = start..start.checked_add(size).ok_or(Errno::NOMEM)?;
        self.check(&range)?;
        self.unmap(range.clone())?;
        self.make_hole(&range)?;
        let view = View {
            pages: Some(pages.clone()),
            offset: pages.offset() + offset,
            own,
            written: false,
        };
        if view.map(own_process(), &range).is_err() {
            self.empty_range(&range)?;
            return Err(Errno::NOMEM);
        }
        let kind = if own {
            Contents::File
        } else {
            Contents::Shared
        };
        self.pieces.insert(start, (range.end, Kind::View(view)));
        self.regions.insert(
            start,
            Region {
                end: range.end,
                // As `View::map` leaves it. If they are its own, whoever calls this has to say.
                rights: if own { Rights::NONE } else { Rights(7) },
                kind,
            },
        );
        Ok(start)
    }

    fn check(&self, range: &Range<u64>) -> Result<(), Errno> {
        let inside = |all: &Range<u64>| all.start <= range.start && range.end <= all.end;
        let ok = range.start < range.end
            && range.start.is_multiple_of(PAGE)
            && range.end.is_multiple_of(PAGE)
            && (inside(&(HIGH.start..VIEWS.end))
                || FAR.iter().any(inside)
                || self.low && inside(&low_range())
                || inside(&early(self.cards))
                || !self.more.is_empty() && self.is_whole(range));
        if ok { Ok(()) } else { Err(Errno::NOMEM) }
    }

    /// Whether there is no gap in a range.
    fn is_whole(&self, range: &Range<u64>) -> bool {
        let mut at = range.start;
        for (piece, _) in self.pieces_in(range) {
            if piece.start > at {
                return false;
            }
            at = piece.end;
        }
        at >= range.end
    }

    /// The free place of `size` bytes nearest to the top of the large range.
    fn find(&self, size: u64) -> Result<u64, Errno> {
        self.find_scattered(0, &HIGH, size)
    }

    /// The free place of `size` bytes in a range, first where this program has things.
    fn find_scattered(&self, which: usize, all: &Range<u64>, size: u64) -> Result<u64, Errno> {
        let scattered = self.find_in(&self.apart.part(which, all), size);
        scattered.or_else(|_| self.find_in(all, size))
    }

    /// The same below 2 GB; `None` if Windows has not left those addresses to the program.
    pub fn find_low(&self, size: u64) -> Result<Option<u64>, Errno> {
        let size = pages(size)?;
        let all = low_for_all().start..TOLD_APART.start;
        self.low.then(|| self.find_only_in(&all, size)).transpose()
    }

    fn find_in(&self, all: &Range<u64>, size: u64) -> Result<u64, Errno> {
        match self.narrow {
            true => self.find_only_in(&(low_for_all().start..QUICK), size),
            false => self.find_only_in(all, size),
        }
    }

    /// The same, also if a program of 32 bits cannot get there.
    fn find_only_in(&self, all: &Range<u64>, size: u64) -> Result<u64, Errno> {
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
    fn find_near(&mut self, code: &Range<u64>, size: u64) -> Result<u64, Errno> {
        const REACH: u64 = i32::MAX as u64 - (1 << 20);
        if self.narrow {
            // All is within reach, and the heap needs what follows the program.
            return self.find(size);
        }
        let lowest = code.end.saturating_sub(REACH);
        let highest = code.start + REACH;
        let mut candidates = vec![code.end];
        for (&start, region) in self.regions.range(lowest..highest) {
            candidates.push(region.end);
            candidates.extend(start.checked_sub(size));
        }
        candidates.sort_by_key(|c| c.abs_diff(code.start));
        if FAR[0].contains(&code.start) {
            // Whoever has code there believes that all of it is its own, and goes on putting
            // things near without asking.
            candidates.extend([
                lowest.next_multiple_of(PAGE),
                (highest - size) & !(PAGE - 1),
            ]);
            candidates.reverse();
        }
        let is_good = |memory: &Self, at: u64| {
            let range = at..at + size;
            at >= lowest
                && range.end <= highest
                && memory.check(&range).is_ok()
                && memory.overlapping(&range).next().is_none()
        };
        let all = [BETWEEN, ABOVE];
        if let Some(all) = all.iter().find(|r| r.contains(&code.start)) {
            // The same here, where most is of nobody yet. SQL Server puts each of its processes at
            // the start of 2 GB, so the end of them is the best.
            const STEP: usize = 1 << 20;
            let top = (code.start + 1).next_multiple_of(1 << 31).min(highest);
            let top = (top - size) & !(STEP as u64 - 1);
            for at in (lowest.max(all.start)..=top).rev().step_by(STEP) {
                self.reach(&(at..at + size));
                if is_good(self, at) {
                    return Ok(at);
                }
            }
        }
        let mut candidates = candidates.into_iter();
        candidates.find(|&at| is_good(self, at)).ok_or(Errno::NOMEM)
    }

    fn overlapping(&self, range: &Range<u64>) -> impl Iterator<Item = (u64, Region)> {
        let first = self
            .regions
            .range(..range.start)
            .next_back()
            .filter(|(_, r)| r.end > range.start);
        first
            .into_iter()
            .chain(self.regions.range(range.clone()))
            .map(|(&start, &region)| (start, region))
    }

    /// Takes `range` out of the regions, cutting those that are only partly in it.
    fn cut(&mut self, range: &Range<u64>) {
        self.now.take();
        self.watched.retain(|page| !range.contains(page));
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
        let found: Vec<_> = self.overlapping(range).collect();
        for (start, region) in found {
            self.regions.remove(&start);
            if start < range.start {
                let end = range.start;
                self.regions.insert(start, Region { end, ..region });
            }
            if region.end > range.end {
                self.regions.insert(range.end, region);
            }
        }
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
            None => self.find(size)?,
        };
        let range = start..start.checked_add(size).ok_or(Errno::NOMEM)?;
        self.check(&range)?;
        self.unmap(range.clone())?;
        self.fill_holes(&range)?;
        let (kind, real) = match self.is_either(start, rights) {
            true => (Contents::Either, Rights::WRITE),
            false => (Contents::Nothing, rights),
        };
        if rights != Rights::NONE {
            self.commit(&range, real, true)?;
        }
        self.regions.insert(
            start,
            Region {
                end: range.end,
                rights,
                kind,
            },
        );
        Ok(start)
    }

    /// The same for a lot of memory that the program does not expect to use whole. Whoever calls
    /// it has asked for its exceptions to be [watched](crate::deep), as stacks may be there too.
    pub fn map_later(&mut self, at: Option<u64>, size: u64) -> Result<u64, Errno> {
        // The cards of graphics use the memory without asking.
        if self.cards {
            return self.map(at, size, Rights::WRITE);
        }
        let start = self.map(at, size, Rights::NONE)?;
        if let Some(region) = self.regions.get_mut(&start) {
            (region.rights, region.kind) = (Rights::WRITE, Contents::Later);
        }
        self.later = true;
        Ok(start)
    }

    /// Whether the process has to be [watched](crate::deep).
    pub fn is_deep(&self) -> bool {
        self.later || self.libraries || self.has_short_stacks
    }

    /// Makes sure that there is memory in `range`, if it was left for later.
    fn use_now(&self, range: &Range<u64>) -> Result<(), Errno> {
        /// How much is given at once.
        const STEP: u64 = 16 << 20;
        let (first, last) = self.now.get();
        if first <= range.start && range.end <= last {
            return Ok(());
        }
        for (start, region) in self.overlapping(range) {
            if region.kind == Contents::Later {
                let from = (range.start & !(STEP - 1)).max(start);
                let end = range.end.next_multiple_of(STEP).min(region.end);
                self.commit(&(from..end), region.rights, false)?;
                self.now.set((from, end));
            }
        }
        Ok(())
    }

    /// To be told where a program that cannot be moved goes, which has been left for it.
    pub fn be_low(&mut self, _range: &Range<u64>) {}

    /// Whether something may go at an address that is only a wish of the program.
    pub fn suits(&self, _address: u64) -> bool {
        true
    }

    /// The same for a child that runs in it.
    pub fn lend(&self) -> Self {
        self.clone()
    }

    /// Memory for a program, or for what loads it, which will have files in it.
    pub fn map_for_files(&mut self, size: u64, is_first: bool) -> Result<u64, Errno> {
        let size = pages(size)?;
        // One of 32 bits goes first, for the heap to have the room that follows.
        let first = low_for_all().start..low_for_all().start.saturating_add(size);
        let at = match self.narrow && is_first && self.is_free(&first) {
            true => first.start,
            false => self.find_scattered(1, &VIEWS, size)?,
        };
        self.map(Some(at), size, Rights::WRITE)
    }

    /// To be told, before anything else, that the program is of 32 bits. Returns where it can call, and
    /// where it has the functions that need no call.
    pub fn be_narrow(&mut self, has_short_stacks: bool) -> Result<[u64; 2], Errno> {
        if !self.low {
            return Err(Errno::NOEXEC);
        }
        self.narrow = true;
        self.has_short_stacks = has_short_stacks;
        let mut all = crate::vdso::narrow().to_vec();
        all.resize(PAGE as usize, 0);
        all.extend(crate::thread::door());
        self.put_detours(QUICK, 2 * PAGE, &all)?;
        Ok([DOOR, QUICK])
    }

    /// Makes the heap of a program of 32 bits start here.
    pub fn start_heap(&mut self, at: u64) {
        self.heap = at..at;
    }

    /// Somewhere to leave things that a program of 32 bits cannot get to.
    pub fn map_apart(&mut self, size: u64) -> Result<u64, Errno> {
        let at = self.find_only_in(&HIGH, pages(size)?)?;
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
        for (start, region) in self.overlapping(&range).collect::<Vec<_>>() {
            let part = start.max(range.start)..region.end.min(range.end);
            let is_later = region.kind == Contents::Later;
            if !is_later && (region.kind != Contents::Nothing || region.rights == Rights::NONE) {
                continue;
            }
            for (piece, _) in self.pieces_in(&part) {
                decommit(&(piece.start.max(part.start)..piece.end.min(part.end)))?;
            }
            if is_later {
                self.now.take();
                continue;
            }
            self.commit(&part, region.rights, true)?;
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
        let region = self
            .overlapping(&(at..at + 1))
            .next()
            .ok_or(Errno::FAULT)?
            .1;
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
            self.use_now(&kept)?;
            self.move_own(&kept, new, how.to)?
        };
        for (part, file) in files {
            let start = part.start - at + to;
            self.note_file(start..start + (part.end - part.start), file);
        }
        if !how.leaves {
            self.unmap(range)?;
        } else if matches!(region.kind, Contents::Nothing | Contents::Later) {
            self.renew(range)?;
        }
        Ok(to)
    }

    /// Puts in another place what others see too.
    fn move_shared(&mut self, from: &Range<u64>, new: u64, to: Option<u64>) -> Result<u64, Errno> {
        let (piece, kind) = self.pieces_in(from).swap_remove(0);
        let Kind::View(View {
            pages: Some(pages),
            offset,
            ..
        }) = kind
        else {
            return Err(Errno::NOMEM);
        };
        let offset = offset - pages.offset() + (from.start - piece.start);
        if piece.end < from.end || offset + new > pages.room() {
            return Err(Errno::NOMEM);
        }
        let parts: Vec<_> = self.overlapping(from).collect();
        let to = self.map_view(to, new, &pages, offset, false)?;
        for (i, (start, region)) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            let end = if last { from.start + new } else { region.end };
            let part = (*start).max(from.start) - from.start + to..end - from.start + to;
            self.set_rights(&part, region.rights)?;
            self.cut(&part);
            let end = part.end;
            self.regions.insert(part.start, Region { end, ..*region });
        }
        Ok(to)
    }

    /// Copies to another place what only this process has.
    fn move_own(&mut self, from: &Range<u64>, new: u64, to: Option<u64>) -> Result<u64, Errno> {
        let parts: Vec<_> = self.overlapping(from).collect();
        // Code has jumps to what is near it, and what cannot be read may have something.
        let good =
            |r: &Region| r.rights.0 & 1 != 0 && !r.rights.executes() && r.kind != Contents::Shared;
        if !parts.iter().all(|(_, region)| good(region)) {
            return Err(Errno::NOMEM);
        }
        let to = self.map(to, new, Rights::WRITE)?;
        let all = to..to + new;
        for (i, (start, region)) in parts.iter().enumerate() {
            let start = (*start).max(from.start);
            let there = start - from.start + to;
            let end = region.end.min(from.end);
            // SAFETY: the old one is there and can be read, and there is room in the new one.
            unsafe {
                let size = (end - start) as usize;
                std::ptr::copy_nonoverlapping(start as *const u8, there as *mut u8, size);
            }
            let last = i + 1 == parts.len();
            let part = there..if last { all.end } else { there + (end - start) };
            if region.rights != Rights::WRITE {
                self.set_rights(&part, region.rights)?;
            }
            self.cut(&part);
            let end = part.end;
            self.regions.insert(part.start, Region { end, ..*region });
        }
        Ok(to)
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
        self.check(range).is_ok() && self.overlapping(range).next().is_none()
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
        if self.later {
            self.use_now(&(address..address + size))?;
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
        if self.later {
            self.use_now(&(address..address + size))?;
        }
        if is_apart(address) {
            let end = pages(address + size)?;
            let range = address & !(PAGE - 1)..end;
            let either = self.overlapping(&range);
            let either: Vec<_> = either.filter(|r| r.1.kind == Contents::Either).collect();
            for (start, region) in either {
                let part = start.max(range.start)..region.end.min(range.end);
                self.set_rights(&part, Rights::WRITE)?;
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

    /// The same as [`Self::unmap`], for a program, which cannot take away what this engine has put
    /// there: its calls go through it. Some, as valgrind, take away all the code that is not theirs.
    pub fn take_back(&mut self, range: Range<u64>) -> Result<(), Errno> {
        let ours: Vec<_> = self
            .overlapping(&range)
            .filter(|(_, r)| r.kind == Contents::Detours)
            .map(|(start, r)| start..r.end)
            .collect();
        let mut at = range.start;
        for one in ours {
            if at < one.start {
                self.unmap(at..one.start)?;
            }
            at = one.end;
        }
        match at < range.end || range.is_empty() {
            true => self.unmap(at..range.end),
            false => Ok(()),
        }
    }

    /// Takes memory back. What was not given is not a mistake.
    pub fn unmap(&mut self, mut range: Range<u64>) -> Result<(), Errno> {
        self.code.forget(&range);
        let is_page = |at: u64| at.is_multiple_of(PAGE);
        if range.is_empty() || range.end > TOP || !is_page(range.start) || !is_page(range.end) {
            return Err(Errno::INVAL);
        }
        if self.overlapping(&range).next().is_some() {
            if self.with_room.remove(&range.start) {
                range.start -= UNDER_STACK;
            }
            self.empty_range(&range)?;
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
        let found: Vec<_> = self.overlapping(&range).collect();
        let mut next = range.start;
        for (start, region) in &found {
            if *start > next {
                return Err(Errno::NOMEM);
            }
            next = region.end;
        }
        if next < range.end {
            return Err(Errno::NOMEM);
        }
        for (start, mut region) in found {
            let part = start.max(range.start)..region.end.min(range.end);
            if region.rights == rights {
                continue;
            }
            if region.kind == Contents::Later {
                if !rights.executes() {
                    for given in given(&part) {
                        set_rights(&given, rights, false)?;
                    }
                    self.cut(&part);
                    let end = part.end;
                    let new = Region {
                        end,
                        rights,
                        ..region
                    };
                    self.regions.insert(part.start, new);
                    continue;
                }
                region.kind = Contents::Nothing;
            }
            // The libraries of Windows change their own code. Programs of Linux that make theirs
            // have nothing in it that matters here.
            let is_shared = region.kind == Contents::Shared;
            let is_either = self.is_either(start, rights) && !is_shared;
            let is_new = !region.rights.executes()
                || matches!(region.kind, Contents::File | Contents::Either);
            let is_code = rights.executes() && is_new && !is_shared && !is_either;
            // Memory never used until now may have no pages behind it.
            self.commit(&part, Rights::WRITE, is_code)?;
            if is_code {
                self.make_runnable(&part, part.start - range.start, codes)?;
            }
            let (kind, real) = match region.kind {
                _ if is_either => (Contents::Either, Rights::WRITE),
                Contents::Either => (Contents::Nothing, rights),
                kind => (kind, rights),
            };
            self.set_rights(&part, real)?;
            self.cut(&part);
            self.regions.insert(
                part.start,
                Region {
                    end: part.end,
                    rights,
                    kind,
                },
            );
        }
        Ok(())
    }

    /// To be told that the program has libraries of Windows.
    pub fn has_libraries(&mut self) {
        self.libraries = true;
    }

    /// To be told that the program reads the code that it has from now on, and does not run it.
    pub fn reads_code(&mut self) {
        self.reads_code = true;
    }

    /// Whether memory with these rights has to be [`Contents::Either`].
    fn is_either(&self, start: u64, rights: Rights) -> bool {
        self.libraries && rights.0 & 6 == 6 && is_apart(start)
    }

    /// Whether the program has something at an address.
    pub fn is_given(&self, address: u64) -> bool {
        address < TOP && self.overlapping(&(address..address + 1)).next().is_some()
    }

    /// Lets the program do what it wanted at an address, if it is in pages that Windows only lets
    /// write or run. `from` is the instruction that wanted it. Returns whether it was that.
    pub fn turn(&mut self, address: u64, how: Access, from: u64) -> Result<bool, Errno> {
        let runs = how == Access::Run;
        if address >= TOP {
            return Ok(false);
        }
        let page = address & !(PAGE - 1);
        let found = self.overlapping(&(page..page + PAGE)).next();
        if let Some((_, region)) = found
            && region.kind == Contents::Later
        {
            let needed = match how {
                Access::Read => 7,
                Access::Write => 2,
                Access::Run => 4,
            };
            if region.rights.0 & needed == 0 {
                return Ok(false);
            }
            self.use_now(&(page..page + PAGE))?;
            return Ok(true);
        }
        let Some((start, region)) = found.filter(|(_, r)| r.kind == Contents::Either) else {
            // Another thread was changing it, which Windows does in several steps and Linux in
            // one. It had the lock, so now it is done.
            return Ok(can(page, how));
        };
        if !runs {
            // One that writes in its own page needs both. It has already been looked at.
            let rights = match (page..page + PAGE).contains(&from) {
                true => Rights(7),
                false => Rights::WRITE,
            };
            self.set_rights(&(page..page + PAGE), rights)?;
            return Ok(true);
        }
        // An instruction may be in two pages.
        let first = page.saturating_sub(PAGE).max(start);
        let range = first..(page + 2 * PAGE).min(region.end);
        self.set_rights(&range, Rights::WRITE)?;
        // SAFETY: committed and writable. Other threads may be writing, as with any code that is
        // changed while it can run.
        let code =
            unsafe { std::slice::from_raw_parts_mut(range.start as *mut u8, length(&range)) };
        rewrite::use_page_apart(code);
        let plan = shared::privately(|| {
            let parts = rewrite::fixed_places(code);
            rewrite::plan(code, range.start, false, Some(parts), Vec::new)
        });
        if let Some(plan) = plan {
            let at = match pages(plan.room() as u64)? {
                0 => 0,
                size => self.find_near(&range, size)?,
            };
            let bytes = plan.apply(code, at).ok_or(Errno::NOEXEC)?;
            if !bytes.is_empty() {
                self.put_detours(at, pages(bytes.len() as u64)?, &bytes)?;
            }
        }
        self.set_rights(&range, Rights(5))?;
        // SAFETY: only takes addresses.
        unsafe {
            FlushInstructionCache(
                GetCurrentProcess(),
                range.start as *const c_void,
                length(&range),
            );
        }
        Ok(true)
    }

    /// Makes sure that there is memory in `range`, all of which is of the program. Files are
    /// always there, and with `files` they get the rights too.
    fn commit(&self, range: &Range<u64>, rights: Rights, files: bool) -> Result<(), Errno> {
        for (piece, kind) in self.pieces_in(range) {
            let part = piece.start.max(range.start)..piece.end.min(range.end);
            match kind {
                Kind::Private => commit(&part, rights)?,
                Kind::View(view) if files => set_rights(&part, rights, view.own)?,
                Kind::View(_) => {}
                Kind::Hole => return Err(Errno::NOMEM),
            }
        }
        Ok(())
    }

    /// Changes the rights of memory that is there.
    fn set_rights(&mut self, range: &Range<u64>, rights: Rights) -> Result<(), Errno> {
        for (piece, kind) in self.pieces_in(range) {
            let part = piece.start.max(range.start)..piece.end.min(range.end);
            let own = matches!(&kind, Kind::View(view) if view.own);
            set_rights(&part, rights, own)?;
            if rights.0 & 2 != 0
                && let Some((_, Kind::View(view))) = self.pieces.get_mut(&piece.start)
            {
                view.written = true;
            }
        }
        Ok(())
    }

    /// Changes the code in `range`, which is writable, so that its system calls come here.
    /// `after` is how far it is from the start of what `codes` knows the parts of.
    fn make_runnable(
        &mut self,
        range: &Range<u64>,
        after: u64,
        codes: &mut Codes,
    ) -> Result<(), Errno> {
        if self.reads_code {
            return Ok(());
        }
        // SAFETY: committed and writable, and no other thread knows about it yet.
        let code = unsafe { std::slice::from_raw_parts_mut(range.start as *mut u8, length(range)) };
        if self.code.is_plain {
            return self.make_plain(range, code, codes.parts(after));
        }
        let reused = codes.reuse(code, range.start, |at, bytes| {
            let Ok(size) = pages(bytes.len() as u64) else {
                return false;
            };
            self.is_free(&(at..at.saturating_add(size)))
                && self.put_detours(at, size, bytes).is_ok()
        });
        if reused {
            self.note_changes(range);
            return Ok(());
        }
        let before = code.to_vec();
        if has_libraries(range.start) && rewrite::use_page_apart(code) {
            self.note_changes(range);
        }
        let parts = codes.parts(after).or_else(|| self.library_parts(range));
        let Some(plan) = shared::privately(|| {
            rewrite::plan(code, range.start, self.narrow, parts, || {
                codes.functions(after)
            })
        }) else {
            codes.keep(before, code, range.start, range.start, &[]);
            return Ok(());
        };
        let at = match pages(plan.room() as u64)? {
            0 => range.start,
            size => self.find_near(range, size)?,
        };
        let bytes = plan.apply(code, at).ok_or(Errno::NOEXEC)?;
        // Half of the room is usually too much, but the end has to be the same when reused.
        if !bytes.is_empty() {
            self.put_detours(at, pages(bytes.len() as u64)?, &bytes)?;
        }
        codes.keep(before, code, range.start, at, &bytes);
        self.note_changes(range);
        Ok(())
    }

    /// The same when somebody looks at the program.
    fn make_plain(
        &mut self,
        range: &Range<u64>,
        code: &mut [u8],
        parts: Option<Vec<Range<usize>>>,
    ) -> Result<(), Errno> {
        let before = shared::privately(|| code.to_vec());
        let plan = shared::privately(|| {
            rewrite::plan(code, range.start, self.narrow, parts, Vec::new).map(rewrite::Plan::plain)
        });
        if let Some(plan) = plan {
            let at = match pages(plan.room() as u64)? {
                0 => range.start,
                size => self.find_near(range, size)?,
            };
            let bytes = plan.apply(code, at).ok_or(Errno::NOEXEC)?;
            if !bytes.is_empty() {
                self.put_detours(at, pages(bytes.len() as u64)?, &bytes)?;
            }
        }
        for ((at, &old), &new) in (range.start..).zip(&before).zip(&*code) {
            if old != new {
                self.code.changed.insert(at, old);
            }
        }
        self.note_changes(range);
        Ok(())
    }

    /// Whether what is at an address is code.
    pub fn is_code(&self, address: u64) -> bool {
        let place = address..address + 1;
        self.overlapping(&place)
            .any(|(_, r)| r.rights.executes() && !matches!(r.kind, Contents::Detours))
    }

    /// Where the program is, for who looks at it. In a detour, that is where it goes back to, less
    /// what it still has to do there.
    pub fn shown_place(&self, place: u64) -> u64 {
        /// The most that is read of one.
        const MOST: u64 = 160;
        if !self.is_detour(place) {
            return place;
        }
        let size = MOST.min(PAGE - place % PAGE);
        let Ok(code) = self.read(place, size) else {
            return place;
        };
        let way = rewrite::way_out(code, place, |at| self.is_detour(at));
        way.map_or(place, |(to, left)| to - left)
    }

    /// To be told that somebody else has written in `range`.
    pub fn has_changed(&mut self, range: &Range<u64>) {
        self.note_changes(range);
    }

    /// Where there is code in `range`, from its start, if it is of a library of Windows. Those who
    /// load them may let all of it run.
    fn library_parts(&self, range: &Range<u64>) -> Option<Vec<Range<usize>>> {
        /// Where a library may start, and how large it may be.
        const STEP: usize = 64 << 10;
        const LARGEST: u64 = 1 << 30;
        // Linux does not put them where the rest is.
        if !is_apart(range.start) {
            return None;
        }
        let mut lowest = range.start;
        let before = self.regions.range(..=range.start).rev();
        for (&start, region) in before {
            if region.end < lowest || range.start - start > LARGEST {
                break;
            }
            lowest = start;
        }
        let top = range.start & !(STEP as u64 - 1);
        for base in (lowest.next_multiple_of(STEP as u64)..=top)
            .rev()
            .step_by(STEP)
        {
            let header = base..base + pe::HEADER as u64;
            let can_read = |(_, r): (u64, Region)| r.rights.0 & 1 != 0;
            if !self.overlapping(&header).all(can_read) || !self.is_whole(&header) {
                continue;
            }
            if let Some((size, parts)) = pe::code(bytes_at(&header), |at| {
                self.number(base + at).ok().map(|n| n as u32)
            }) {
                let from = |at: u64| (base + at).clamp(range.start, range.end) - range.start;
                let parts = parts
                    .iter()
                    .map(|p| from(p.start) as usize..from(p.end) as usize);
                let mut places = Vec::new();
                for part in parts.filter(|p| !p.is_empty()) {
                    let at = range.start + part.start as u64..range.start + part.end as u64;
                    // All of it has just been got ready to change it.
                    let found = rewrite::fixed_places(bytes_at(&at)).into_iter();
                    places.extend(found.map(|p| p.start + part.start..p.end + part.start));
                }
                return (base + size > range.start).then_some(places);
            }
        }
        None
    }

    /// Notes that what is in a view may not be as in the file.
    fn note_changes(&mut self, range: &Range<u64>) {
        for (piece, _) in self.pieces_in(range) {
            if let Some((_, Kind::View(view))) = self.pieces.get_mut(&piece.start) {
                view.written = true;
            }
        }
    }

    fn put_detours(&mut self, at: u64, size: u64, bytes: &[u8]) -> Result<(), Errno> {
        self.map(Some(at), size, Rights::WRITE)?;
        self.put(at, bytes)?;
        self.set_rights(&(at..at + size), Rights(5))?;
        if let Some(region) = self.regions.get_mut(&at) {
            region.rights = Rights(5);
            region.kind = Contents::Detours;
        }
        // SAFETY: only takes addresses.
        unsafe {
            FlushInstructionCache(GetCurrentProcess(), at as *const c_void, size as usize);
        }
        Ok(())
    }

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
        if self.cards && is_lent(&(address..end), write) {
            return true;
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

/// Whether it is memory that the driver of a card has given to the program, which is where Windows
/// has wanted: outside all that this engine gives.
fn is_lent(range: &Range<u64>, write: bool) -> bool {
    /// Where Windows puts things when nobody says where.
    const BY_WINDOWS: Range<u64> = 0x42_0000_0000..0x4000_0000_0000;
    const HIGHEST: Range<u64> = 0x7000_0000_0000..0x8000_0000_0000;
    let inside = |all: &Range<u64>| all.start <= range.start && range.end <= all.end;
    if !inside(&BY_WINDOWS) && !inside(&HIGHEST) {
        return false;
    }
    let mut at = range.start;
    while at < range.end {
        let mut found = MEMORY_BASIC_INFORMATION::default();
        let size = size_of_val(&found);
        // SAFETY: `found` can be written, and any address can be asked about.
        if unsafe { VirtualQuery(at as *const c_void, &mut found, size) } == 0 {
            return false;
        }
        // How it is kept in the cache is said apart.
        let rights = found.Protect & 0xff;
        let good = found.State == MEM_COMMIT
            && found.Protect & PAGE_GUARD == 0
            && (rights == PAGE_READWRITE || rights == PAGE_READONLY && !write);
        if !good {
            return false;
        }
        at = found.BaseAddress as u64 + found.RegionSize as u64;
    }
    true
}

/// Whether Windows lets the program do that in a page.
fn can(page: u64, how: Access) -> bool {
    const WRITE: u32 =
        PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    const RUN: u32 = PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    const READ: u32 = PAGE_READONLY | PAGE_EXECUTE_READ | WRITE;
    let mut found = MEMORY_BASIC_INFORMATION::default();
    let size = size_of_val(&found);
    // SAFETY: `found` can be written, and any address can be asked about.
    let done = unsafe { VirtualQuery(page as *const c_void, &mut found, size) };
    let needed = match how {
        Access::Read => READ,
        Access::Write => WRITE,
        Access::Run => RUN,
    };
    done != 0
        && found.State == MEM_COMMIT
        && found.Protect & PAGE_GUARD == 0
        && found.Protect & needed != 0
}

fn length(range: &Range<u64>) -> usize {
    (range.end - range.start) as usize
}

fn commit(range: &Range<u64>, rights: Rights) -> Result<(), Errno> {
    // SAFETY: in our ranges. Pages that had contents keep them.
    windows(
        !unsafe {
            VirtualAlloc(
                range.start as *const c_void,
                length(range),
                MEM_COMMIT,
                rights.windows(false),
            )
        }
        .is_null(),
    )
}

fn set_rights(range: &Range<u64>, rights: Rights, own: bool) -> Result<(), Errno> {
    set_rights_in(own_process(), range, rights, own)
}

/// Changes a byte of the code that this thread was running, which goes on being so meanwhile for
/// others. No other process sees it. Returns whether it could.
pub fn change_code(at: u64, value: u8) -> bool {
    // First as for files, which have to stay as they are.
    [PAGE_EXECUTE_WRITECOPY, PAGE_EXECUTE_READWRITE]
        .into_iter()
        .any(|rights| {
            let mut old = 0;
            let place = at as *const c_void;
            // SAFETY: the page is there, as its code was running, and it can still be run. A byte
            // is written at once.
            unsafe {
                if VirtualProtectEx(own_process(), place, 1, rights, &mut old) == 0 {
                    return false;
                }
                (*(at as *const std::sync::atomic::AtomicU8))
                    .store(value, std::sync::atomic::Ordering::SeqCst);
                VirtualProtectEx(own_process(), place, 1, old, &mut old);
                FlushInstructionCache(GetCurrentProcess(), place, 1);
            }
            true
        })
}

fn set_rights_in(
    process: HANDLE,
    range: &Range<u64>,
    rights: Rights,
    own: bool,
) -> Result<(), Errno> {
    let mut old = 0;
    // SAFETY: in our ranges and committed.
    windows(unsafe {
        VirtualProtectEx(
            process,
            range.start as *const c_void,
            length(range),
            rights.windows(own),
            &mut old,
        ) != 0
    })
}
