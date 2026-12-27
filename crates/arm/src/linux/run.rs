//! Keeps the code that is made, and goes in and out of it.

use core::arch::{asm, naked_asm};
use core::cell::UnsafeCell;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

use linux_raw_sys::general::*;

use crate::emit::{self, End, MOST, Piece, Stubs, TABLE_BITS};
use crate::floats::{Apart, UNITS};
use crate::raw::{self, Lock};
use crate::state::{State, place, why};

/// How many instructions there may be in all.
const ROOM: usize = 1 << 24;
/// How many pieces.
const PIECES: usize = 1 << 17;
/// How many places the index of all the pieces has.
const INDEX: usize = PIECES * 2;
/// How many instructions of the program, in all the pieces.
const STEPS: usize = 1 << 21;
/// How many threads there may be at once.
pub const THREADS: usize = 4096;
/// How many instructions each one has for itself, to end the one that a signal stopped.
const OWN: usize = 96;
/// Where those are.
const OWN_FIRST: usize = 64;
/// Where the pieces start.
const FIRST: usize = OWN_FIRST + THREADS * OWN;
/// The most that a piece may need.
const LARGEST: usize = MOST * OWN;
/// How many pages the program can see.
const PAGES: usize = 1 << 20;

/// What is known of a piece, to find where the program is from where its code is.
#[derive(Clone, Copy)]
#[repr(C)]
struct Known {
    /// Where it starts in the program, with the bit of Thumb.
    start: u32,
    /// Where its code starts and ends, in instructions.
    code: u32,
    end: u32,
    /// Where the code of its last instruction ends.
    tail: u32,
    /// Its first step, and how many it has.
    first: u32,
    count: u32,
    /// Whether its code is still right.
    is_good: u32,
    /// Another one in the same page of the program, and one more than its number, or zero. The second
    /// is for the page where it ends, if it is not the same.
    next: [u32; 2],
    /// Which floats are apart, and between which two places of its code.
    apart: Apart,
    is_apart: [u16; 2],
}

/// An instruction of the program in a piece.
#[derive(Clone, Copy)]
#[repr(C)]
struct Step {
    /// Where its code starts, from that of the piece.
    code: u16,
    /// Its size.
    size: u8,
    /// What was left of the last `it`.
    block: u8,
    /// How it ends.
    end: End,
}

/// All the code that is made, until there is no room. Then there is another one, and this one goes
/// when nobody uses it.
#[repr(C, align(4096))]
pub struct Cache {
    code: UnsafeCell<[u32; ROOM]>,
    table: [AtomicU64; 1 << TABLE_BITS],
    /// The start of each piece and one more than its number, or zero.
    index: [AtomicU64; INDEX],
    known: UnsafeCell<[Known; PIECES]>,
    steps: UnsafeCell<[Step; STEPS]>,
    /// The last piece of each page of the program, and one more than its number, or zero.
    pages: [AtomicU32; PAGES],
    size: AtomicU32,
    pieces: AtomicU32,
    steps_size: AtomicU32,
    /// How many threads use it.
    users: AtomicU32,
    stubs: UnsafeCell<Stubs>,
    /// Whether its code is for numbers that are not rounded in the usual way.
    is_strict: AtomicU32,
}

/// Those that are still used, for both ways to round. The first one is the last that was made.
static CACHES: [[AtomicPtr<Cache>; 16]; 2] =
    [const { [const { AtomicPtr::new(null_mut()) }; 16] }; 2];
/// For all that changes one.
pub static LOCK: Lock = Lock::new();
/// The places of threads that are used.
static SLOTS: [AtomicU64; THREADS / 64] = [const { AtomicU64::new(0) }; THREADS / 64];

/// A free place for a thread.
pub fn take_slot() -> Option<u32> {
    for (i, some) in SLOTS.iter().enumerate() {
        let mut now = some.load(Ordering::Relaxed);
        while now != u64::MAX {
            let bit = now.trailing_ones();
            match some.compare_exchange(now, now | 1 << bit, Ordering::Acquire, Ordering::Relaxed) {
                Ok(_) => return Some(i as u32 * 64 + bit),
                Err(other) => now = other,
            }
        }
    }
    None
}

/// Leaves it.
pub fn leave_slot(slot: u32) {
    SLOTS[slot as usize / 64].fetch_and(!(1 << (slot % 64)), Ordering::Release);
}

/// Makes the processor see instructions that have just been written.
fn publish(from: *const u32, count: usize) {
    const LINE: usize = 16;
    let (start, end) = (from as usize & !(LINE - 1), from as usize + count * 4);
    // SAFETY: only of memory that has just been written. The line of a processor is not shorter.
    unsafe {
        for at in (start..end).step_by(LINE) {
            asm!("dc cvau, {}", in(reg) at, options(nostack, preserves_flags));
        }
        asm!("dsb ish", options(nostack, preserves_flags));
        for at in (start..end).step_by(LINE) {
            asm!("ic ivau, {}", in(reg) at, options(nostack, preserves_flags));
        }
        asm!("dsb ish", "isb", options(nostack, preserves_flags));
    }
}

/// The piece that is being made, that is too large to be made again for each one.
struct Work(UnsafeCell<Piece>);

// SAFETY: only who has the lock uses it.
unsafe impl Sync for Work {}

static WORK: Work = Work(UnsafeCell::new(Piece::EMPTY));

/// Where the index starts to look for an address. Those that are near go together, for them to be in
/// few pages of memory.
fn hash(start: u32) -> usize {
    const NEAR: u32 = 9;
    let at = start >> 1;
    let page = (at >> NEAR).wrapping_mul(0x9e37_79b1) >> 14 << NEAR;
    (page | at & ((1 << NEAR) - 1)) as usize & (INDEX - 1)
}

/// `b` and `bl` from one instruction to another.
fn branch(calls: bool, from: usize, to: usize) -> u32 {
    let code = if calls { 0x9400_0000 } else { 0x1400_0000 };
    code | to.wrapping_sub(from) as u32 & 0x3ff_ffff
}

impl Cache {
    /// Another one, empty.
    fn make(is_strict: bool) -> &'static Self {
        let size = size_of::<Self>() as u64;
        let how = PROT_READ | PROT_WRITE | PROT_EXEC;
        let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
        // Far from what the program can see, which is what the kernel does without a hint. All
        // zeros is a good one.
        // SAFETY: it is new memory.
        let at = unsafe { raw::ask(__NR_mmap, [0, size, how.into(), flags.into(), u64::MAX, 0]) };
        if at < 1 << 32 {
            raw::fail("no memory for the code");
        }
        // SAFETY: the memory is as large as that, and never moves.
        let new = unsafe { &*(at as *const Self) };
        new.is_strict.store(is_strict.into(), Ordering::Relaxed);
        new.start();
        new
    }

    /// Writes the code that is the same for all.
    fn start(&self) {
        // The one that finds is the first, so an empty place of the table goes there.
        let reasons = [
            why::FIND,
            why::LINK,
            why::SYSTEM,
            why::SLOW,
            why::TRAP,
            why::SIGNAL,
            why::STALE,
        ];
        const EACH: usize = 4;
        const FAR: usize = 48;
        // SAFETY: nobody else has this one yet.
        let code = unsafe { &mut *self.code.get() };
        for (i, reason) in reasons.into_iter().enumerate() {
            // mov w15, reason; ldr x18 is not to be used: the address goes through x19
            code[i * EACH] = 0x5280_0000 | reason << 5 | 15;
            code[i * EACH + 1] = 0x5800_0000 | ((FAR - i * EACH - 1) as u32) << 5 | 19;
            code[i * EACH + 2] = 0xd61f_0000 | 19 << 5;
        }
        let out = leave as *const () as u64;
        code[FAR] = out as u32;
        code[FAR + 1] = (out >> 32) as u32;
        let stub = |reason: u32| reason * EACH as u32;
        // SAFETY: as above.
        unsafe {
            *self.stubs.get() = Stubs {
                link: stub(why::LINK),
                find: stub(why::FIND),
                system: stub(why::SYSTEM),
                slow: stub(why::SLOW),
                trap: stub(why::TRAP),
                stale: stub(why::STALE),
            };
        }
        publish(code.as_ptr(), OWN_FIRST);
        self.size.store(FIRST as u32, Ordering::Release);
    }

    fn base(&self) -> *mut u32 {
        self.code.get().cast()
    }

    fn known(&self) -> &[Known] {
        let count = self.pieces.load(Ordering::Acquire) as usize;
        // SAFETY: those before the count do not change, but for one word that others only read.
        unsafe { core::slice::from_raw_parts(self.known.get().cast(), count) }
    }

    fn steps(&self, known: &Known) -> &[Step] {
        // SAFETY: they were written before the piece, and do not change.
        unsafe {
            let first = self.steps.get().cast::<Step>().add(known.first as usize);
            core::slice::from_raw_parts(first, known.count as usize)
        }
    }

    /// Where the code of an address is, in instructions, if it is here.
    fn look(&self, start: u32) -> Option<u32> {
        let mut at = hash(start);
        loop {
            let place = self.index[at].load(Ordering::Acquire);
            if place == 0 {
                return None;
            }
            if place as u32 == start {
                let known = &self.known()[(place >> 32) as usize - 1];
                return (known.is_good != 0).then_some(known.code);
            }
            at = (at + 1) & (INDEX - 1);
        }
    }

    /// The same for one that starts in the middle of an `it`, that only its page knows. The lock has
    /// to be taken.
    fn look_in_block(&self, start: u32, block: u8) -> Option<u32> {
        let page = start >> 12;
        let mut at = self.pages[page as usize].load(Ordering::Relaxed);
        while at != 0 {
            let known = &self.known()[at as usize - 1];
            let is_it = known.start == start && known.is_good != 0;
            if is_it && self.steps(known)[0].block == block {
                return Some(known.code);
            }
            at = known.next[usize::from(known.start >> 12 != page)];
        }
        None
    }

    fn is_strict(&self) -> bool {
        self.is_strict.load(Ordering::Relaxed) != 0
    }

    fn has_room(&self) -> bool {
        (self.size.load(Ordering::Relaxed) as usize) < ROOM - LARGEST
            && (self.pieces.load(Ordering::Relaxed) as usize) < PIECES - 1
            && (self.steps_size.load(Ordering::Relaxed) as usize) < STEPS - MOST
    }

    /// Makes the code of an address. The lock has to be taken, and there has to be room.
    fn make_piece(&self, start: u32, block: u8) -> Option<u32> {
        let fetch = |at: u32| raw::peek(at);
        #[cfg(feature = "counts")]
        let _time = crate::counts::Time::new();
        // SAFETY: only who has the lock uses it.
        let piece = unsafe { &mut *WORK.0.get() };
        emit::read(piece, start, block, &fetch);
        if piece.count == 0 {
            return None;
        }
        let first = self.size.load(Ordering::Relaxed);
        // SAFETY: what is after the size is of who has the lock.
        let code =
            unsafe { core::slice::from_raw_parts_mut(self.base().add(first as usize), LARGEST) };
        // SAFETY: they do not change once it has started.
        let stubs = unsafe { *self.stubs.get() };
        if !emit::write(piece, code, first, stubs, start, self.is_strict(), &fetch) {
            raw::fail("a piece of code is too large");
        }
        publish(code.as_ptr(), piece.size);
        self.keep(piece, start, first, block);
        Some(first)
    }

    fn keep(&self, piece: &Piece, start: u32, code: u32, block: u8) {
        let first = self.steps_size.load(Ordering::Relaxed);
        let number = self.pieces.load(Ordering::Relaxed);
        for i in 0..piece.count {
            let step = Step {
                code: piece.starts[i],
                size: piece.all[i].size,
                block: piece.blocks[i],
                end: piece.ends[i],
            };
            // SAFETY: there is room, and nobody looks at them before the count changes.
            unsafe {
                let to = self.steps.get().cast::<Step>();
                to.add(first as usize + i).write(step);
            }
        }
        let last = &piece.all[piece.count - 1];
        let pages = [start, last.at + u32::from(last.size) - 1].map(|at| (at >> 12) as usize);
        let is_two = pages[0] != pages[1];
        let before = pages.map(|page| self.pages[page].load(Ordering::Relaxed));
        let known = Known {
            start,
            code,
            end: code + piece.size as u32,
            tail: code + u32::from(piece.starts[piece.count]),
            first,
            count: piece.count as u32,
            is_good: 1,
            next: [before[0], if is_two { before[1] } else { 0 }],
            apart: piece.apart,
            is_apart: piece.is_apart,
        };
        // SAFETY: the same.
        unsafe {
            let to = self.known.get().cast::<Known>();
            to.add(number as usize).write(known);
        }
        self.steps_size
            .store(first + piece.count as u32, Ordering::Relaxed);
        self.size.store(known.end, Ordering::Relaxed);
        self.pieces.store(number + 1, Ordering::Release);
        for page in pages {
            self.pages[page].store(number + 1, Ordering::Relaxed);
        }
        // Code never goes to the middle of an `it` alone: only signals leave a program there.
        if block == 0 {
            let mut at = hash(start);
            // If there was one, it is no longer right.
            while !matches!(self.index[at].load(Ordering::Relaxed), 0)
                && self.index[at].load(Ordering::Relaxed) as u32 != start
            {
                at = (at + 1) & (INDEX - 1);
            }
            let place = u64::from(number + 1) << 32 | u64::from(start);
            self.index[at].store(place, Ordering::Release);
        }
    }

    /// The piece that has some code, from its number.
    fn piece_of(&self, code: u32) -> Option<&Known> {
        let all = self.known();
        let after = all.partition_point(|known| known.code <= code);
        all[..after].last().filter(|known| code < known.end)
    }

    /// Which one a piece is.
    fn number_of(&self, known: &Known) -> u32 {
        let far = core::ptr::from_ref(known).addr() - self.known.get().addr();
        (far / size_of::<Known>()) as u32
    }

    /// Writes an instruction that others may be about to run.
    fn patch(&self, at: usize, instruction: u32) {
        // SAFETY: it is a whole word, and the processor sees the one of before or this one.
        unsafe {
            let place = self.base().add(at);
            AtomicU32::from_ptr(place).store(instruction, Ordering::Release);
            publish(place, 1);
        }
    }

    fn forget(&self, from: u32, end: u64) {
        for page in from >> 12..=((end - 1) >> 12) as u32 {
            self.forget_page(page, from, end);
        }
    }

    /// The pieces of a page that have something between two addresses.
    fn forget_page(&self, page: u32, from: u32, end: u64) {
        let head = &self.pages[page as usize];
        let mut kept = None;
        let mut at = head.load(Ordering::Relaxed);
        while at != 0 {
            let number = at as usize - 1;
            // SAFETY: only who has the lock writes these two, and they are words.
            let piece = unsafe { self.known.get().cast::<Known>().add(number) };
            let known = &self.known()[number];
            let steps = self.steps(known);
            let size: u32 = steps.iter().map(|s| u32::from(s.size)).sum();
            let start = known.start & !1;
            let which = usize::from(start >> 12 != page);
            let next = known.next[which];
            let is_in = u64::from(start) < end && start + size > from;
            if known.is_good != 0 && !is_in {
                kept = Some((piece, which));
                at = next;
                continue;
            }
            if known.is_good != 0 {
                self.forget_piece(piece, known);
            }
            // The one before goes to the next.
            match kept {
                // SAFETY: as above.
                Some((piece, which)) => unsafe {
                    (&raw mut (*piece).next[which]).write_volatile(next);
                },
                None => head.store(next, Ordering::Relaxed),
            }
            at = next;
        }
    }

    fn forget_piece(&self, piece: *mut Known, known: &Known) {
        // SAFETY: they do not change once it has started.
        let stale = unsafe { (*self.stubs.get()).stale } as usize;
        // SAFETY: only who has the lock writes it, and it is a word.
        unsafe { (&raw mut (*piece).is_good).write_volatile(0) };
        let code = known.code as usize;
        self.patch(code, branch(true, code, stale));
        let place = &self.table[near_place(known.start)];
        if place.load(Ordering::Relaxed) as u32 == known.start {
            place.store(0, Ordering::Relaxed);
        }
    }
}

/// Forgets the code that was made from some memory, as it has changed.
pub fn forget(from: u32, size: u32) {
    if size == 0 {
        return;
    }
    let _lock = LOCK.take();
    for cache in CACHES.iter().flatten() {
        // SAFETY: those that are there are good while the lock is taken.
        if let Some(cache) = unsafe { cache.load(Ordering::Acquire).as_ref() } {
            cache.forget(from, u64::from(from) + u64::from(size));
        }
    }
}

/// The one that a thread uses.
fn cache_of(state: &State) -> &'static Cache {
    // SAFETY: while the thread counts, nobody takes it away.
    unsafe { &*(state.code as *const Cache) }
}

/// Whether the program wants its numbers rounded in a way that is not the usual one.
fn wants_strict(state: &State) -> bool {
    state.control >> 22 & 3 != 0
}

/// Makes a thread use the last one. The lock has to be taken.
fn join(state: &mut State) {
    let is_strict = wants_strict(state);
    let caches = &CACHES[usize::from(is_strict)];
    let last = caches[0].load(Ordering::Acquire);
    // SAFETY: as above.
    let is_good = unsafe { last.as_ref() }.is_some_and(Cache::has_room);
    if !is_good {
        let new = Cache::make(is_strict);
        for i in (1..caches.len()).rev() {
            let before = caches[i - 1].load(Ordering::Relaxed);
            if i == caches.len() - 1 && !caches[i].load(Ordering::Relaxed).is_null() {
                raw::fail("too many threads do not go on");
            }
            caches[i].store(before, Ordering::Release);
        }
        caches[0].store(core::ptr::from_ref(new).cast_mut(), Ordering::Release);
    }
    let last = caches[0].load(Ordering::Relaxed);
    if state.code == last as u64 {
        return;
    }
    leave_cache(state);
    // SAFETY: as above.
    let cache = unsafe { &*last };
    cache.users.fetch_add(1, Ordering::Relaxed);
    state.code = last as u64;
    state.table = cache.table.as_ptr() as u64;
}

/// The thread no longer uses the one that it does. The lock has to be taken.
pub fn leave_cache(state: &mut State) {
    if state.code == 0 {
        return;
    }
    let old = cache_of(state);
    let is_last = old.users.fetch_sub(1, Ordering::AcqRel) == 1;
    let caches = &CACHES[usize::from(old.is_strict())];
    let place = caches
        .iter()
        .position(|c| c.load(Ordering::Relaxed) as u64 == state.code);
    if let (true, Some(place @ 1..)) = (is_last, place) {
        for i in place..caches.len() {
            let next = caches.get(i + 1).map(|c| c.load(Ordering::Relaxed));
            caches[i].store(next.unwrap_or(null_mut()), Ordering::Release);
        }
        // SAFETY: nobody has it.
        unsafe {
            raw::ask(
                __NR_munmap,
                [state.code, size_of::<Cache>() as u64, 0, 0, 0, 0],
            );
        }
    }
    state.code = 0;
}

/// Another thread that starts with the state of this one.
pub fn share(state: &State) {
    if state.code != 0 {
        cache_of(state).users.fetch_add(1, Ordering::Relaxed);
    }
}

/// The code for where the program is, made if there was none. `None` if there is no memory there.
pub fn code_for(state: &mut State) -> Option<*const u32> {
    let start = state.regs[15];
    // It stays there until the code starts: a signal may stop it before.
    let block = state.block as u8;
    if state.code != 0 && block == 0 {
        let cache = cache_of(state);
        if cache.is_strict() == wants_strict(state)
            && let Some(code) = cache.look(start)
        {
            return Some(keep_near(cache, start, code));
        }
    }
    let _lock = LOCK.take();
    join(state);
    let cache = cache_of(state);
    // Another thread may have made it meanwhile.
    let old = match block {
        0 => cache.look(start),
        _ => cache.look_in_block(start, block),
    };
    let code = match old {
        Some(code) => code,
        None => cache.make_piece(start, block)?,
    };
    if block != 0 {
        // SAFETY: it is inside.
        return Some(unsafe { cache.base().add(code as usize) });
    }
    Some(keep_near(cache, start, code))
}

/// Where the code looks for an address.
fn near_place(start: u32) -> usize {
    (start >> 1) as usize & ((1 << TABLE_BITS) - 1)
}

/// Puts a piece where the code finds it alone.
fn keep_near(cache: &Cache, start: u32, code: u32) -> *const u32 {
    let place = &cache.table[near_place(start)];
    place.store(
        u64::from(code * 4) << 32 | u64::from(start),
        Ordering::Release,
    );
    // SAFETY: it is inside.
    unsafe { cache.base().add(code as usize) }
}

/// The address of the program that goes after a call to the stub that links.
pub fn link_of(state: &State) -> u32 {
    // SAFETY: the code leaves it there, and does not change.
    unsafe { (state.from as *const u32).read() }
}

/// Where a piece that is no longer right starts in the program.
pub fn stale_of(state: &State) -> u32 {
    let cache = cache_of(state);
    let at = (state.from - state.code) / 4 - 1;
    cache.piece_of(at as u32).map_or(0, |known| known.start)
}

/// Makes the call that stopped go to some code from now on, if both are together.
pub fn join_call(state: &State, code: *const u32) {
    let _lock = LOCK.take();
    let cache = cache_of(state);
    let inside = |at: u64| {
        let far = at.wrapping_sub(state.code) / 4;
        (far < ROOM as u64).then_some(far as usize)
    };
    let (Some(from), Some(to)) = (inside(state.from - 4), inside(code as u64)) else {
        return;
    };
    // It may be wrong already: then it goes to where it would be made again.
    cache.patch(from, branch(false, from, to));
}

/// What was left of the last `it` after the instruction that a thread had to end.
pub fn block_after(state: &State) -> u32 {
    let own = OWN_FIRST + state.slot as usize * OWN;
    // SAFETY: only this thread writes there.
    unsafe { cache_of(state).base().add(own + OWN - 1).read() >> 8 }
}

/// Where a signal found the code.
pub enum Found {
    /// Between two instructions of the program: where, and what is left of the last `it`.
    Between(u32, u8),
    /// In one that cannot be left so. Goes on in another place, that will stop after it.
    Inside(u64),
    /// It is not code of the program.
    Outside,
}

/// Looks at where a thread was stopped: `pc`, and what [`A`](crate::emit) has. If it is for a
/// mistake of that instruction, `is_fault`, it says which one. `put_back` is called if some floats of
/// the program are apart then.
pub fn found(
    state: &State,
    pc: u64,
    target: u32,
    is_fault: bool,
    put_back: &mut dyn FnMut(&Apart),
) -> Found {
    let far = pc.wrapping_sub(state.code) / 4;
    if state.code == 0 || far >= ROOM as u64 {
        return Found::Outside;
    }
    let cache = cache_of(state);
    let far = far as usize;
    if (OWN_FIRST..FIRST).contains(&far) {
        // The end of one that another signal stopped. Its mistake will come again.
        let own = OWN_FIRST + state.slot as usize * OWN;
        // SAFETY: only this thread writes there.
        let [at, block] = unsafe { cache.base().add(own + OWN - 2).cast::<[u32; 2]>().read() };
        // SAFETY: the same.
        let number = unsafe { cache.base().add(own + OWN - 3).read() };
        if !is_fault {
            return Found::Outside;
        }
        if number != 0 {
            put_back(&cache.known()[number as usize - 1].apart);
        }
        return Found::Between(at, block as u8);
    }
    let Some(known) = cache.piece_of(far as u32) else {
        return Found::Outside;
    };
    let steps = cache.steps(known);
    let inside = far - known.code as usize;
    let word = |at: usize| {
        // SAFETY: it is in the piece.
        unsafe { cache.base().add(known.code as usize + at).read_volatile() }
    };
    let at_step = |n: usize| {
        let size: u32 = steps[..n].iter().map(|s| u32::from(s.size)).sum();
        (known.start + size, steps.get(n).map_or(0, |s| s.block))
    };
    let whole = (known.tail - known.code) as usize;
    if inside >= whole {
        // After the last one, where each jump goes with its address. Some put floats back before.
        let mut place = inside;
        while word(place) >> 26 & 0x1f != 5 {
            place += 1;
        }
        if place != inside {
            put_back(&known.apart);
        }
        return Found::Between(word(place + 1), 0);
    }
    let [from, to] = known.is_apart.map(usize::from);
    let is_apart = (from..to).contains(&inside);
    // The last one that starts before: the others that start there have no code.
    let after = steps.partition_point(|s| usize::from(s.code) <= inside);
    let first = usize::from(steps[after - 1].code);
    let own_step = after - 1;
    let end = steps.get(after).map_or(whole, |s| usize::from(s.code));
    let step = steps[own_step];
    let (at, block) = at_step(own_step);
    if !is_fault && inside == first {
        if is_apart {
            put_back(&known.apart);
        }
        return Found::Between(at, block);
    }
    // While floats go to where they are apart, or back, nothing of the instruction is done.
    let starts = own_step == usize::from(known.apart.first) && inside <= from;
    let stops = own_step == usize::from(known.apart.end) && inside <= to;
    if !is_fault && known.apart.count != 0 && (starts || stops) {
        if is_apart {
            put_back(&known.apart);
        }
        return Found::Between(at, block);
    }
    let boundary = Found::Between(at, block);
    if is_fault || step.end == End::Again {
        if is_apart {
            put_back(&known.apart);
        }
        return boundary;
    }
    let leaves = step.end.leaves();
    let goes = leaves > 0;
    if goes && inside >= end - leaves {
        return Found::Between(target, 0);
    }
    let until = end - leaves;
    let (next, next_block) = at_step(after);
    // SAFETY: each thread has its own, and is not in it.
    let own = unsafe {
        let own = OWN_FIRST + state.slot as usize * OWN;
        core::slice::from_raw_parts_mut(cache.base().add(own), OWN)
    };
    let count = until - first;
    if count > OWN - 8 - UNITS {
        raw::fail("an instruction is too long");
    }
    for (i, place) in own[..count].iter_mut().enumerate() {
        *place = word(first + i);
    }
    let mut size = count;
    let ends_apart = known.apart.has(own_step);
    if ends_apart {
        for (i, unit) in known.apart.units().iter().enumerate() {
            own[size] = emit::back(unit, i);
            size += 1;
        }
    }
    if !goes {
        // mov w16, next
        own[size] = 0x5280_0000 | (next & 0xffff) << 5 | 16;
        own[size + 1] = 0x72a0_0000 | (next >> 16) << 5 | 16;
        size += 2;
    }
    let here = OWN_FIRST + state.slot as usize * OWN + size;
    own[size] = branch(false, here, why::SIGNAL as usize * 4);
    size += 1;
    own[OWN - 3] = if ends_apart {
        cache.number_of(known) + 1
    } else {
        0
    };
    own[OWN - 2] = at;
    own[OWN - 1] = u32::from(block) | u32::from(if goes { 0 } else { next_block }) << 8;
    publish(own.as_ptr(), size);
    Found::Inside(own.as_ptr() as u64 + (inside - first) as u64 * 4)
}

/// Goes to code, and comes back when it stops: then the state has all that the program sees.
///
/// # Safety
///
/// The code has to be one of [`code_for`], for this state.
#[unsafe(naked)]
pub unsafe extern "C" fn enter(state: *mut State, code: *const u32) {
    naked_asm!(
        "stp x29, x30, [sp, #-160]!",
        "stp x19, x20, [sp, #16]",
        "stp x21, x22, [sp, #32]",
        "stp x23, x24, [sp, #48]",
        "stp x25, x26, [sp, #64]",
        "stp x27, x28, [sp, #80]",
        "stp d8, d9, [sp, #96]",
        "stp d10, d11, [sp, #112]",
        "stp d12, d13, [sp, #128]",
        "stp d14, d15, [sp, #144]",
        "mov x28, x0",
        "mov x17, x1",
        "mov x2, sp",
        "str x2, [x28, #{stack}]",
        "ldr x26, [x28, #{code}]",
        "ldr x27, [x28, #{table}]",
        "add x3, x28, #{vectors}",
        "ldp q0, q1, [x3]",
        "ldp q2, q3, [x3, #32]",
        "ldp q4, q5, [x3, #64]",
        "ldp q6, q7, [x3, #96]",
        "ldp q8, q9, [x3, #128]",
        "ldp q10, q11, [x3, #160]",
        "ldp q12, q13, [x3, #192]",
        "ldp q14, q15, [x3, #224]",
        "ldr w2, [x28, #{flags}]",
        "msr nzcv, x2",
        "ldp w0, w1, [x28]",
        "ldp w2, w3, [x28, #8]",
        "ldp w4, w5, [x28, #16]",
        "ldp w6, w7, [x28, #24]",
        "ldp w8, w9, [x28, #32]",
        "ldp w10, w11, [x28, #40]",
        "ldp w12, w13, [x28, #48]",
        "ldr w14, [x28, #56]",
        "ldr w16, [x28, #60]",
        // If a signal comes from here to the jump, it goes on from here again.
        ".globl silobox_arm_check",
        "silobox_arm_check:",
        "ldr w15, [x28, #{waits}]",
        "cbnz w15, 2f",
        "br x17",
        ".globl silobox_arm_checked",
        "silobox_arm_checked:",
        "2:",
        "mov w15, #{signal}",
        "b {leave}",
        stack = const place::STACK,
        code = const place::CODE,
        table = const place::TABLE,
        vectors = const place::VECTORS,
        flags = const place::FLAGS,
        waits = const place::WAITS,
        signal = const why::SIGNAL,
        leave = sym leave,
    )
}

/// Where all the code goes when it stops.
///
/// # Safety
///
/// Only that code can go there, with its registers as it has them.
#[unsafe(naked)]
pub unsafe extern "C" fn leave() {
    naked_asm!(
        "stp w0, w1, [x28]",
        "stp w2, w3, [x28, #8]",
        "stp w4, w5, [x28, #16]",
        "stp w6, w7, [x28, #24]",
        "stp w8, w9, [x28, #32]",
        "stp w10, w11, [x28, #40]",
        "stp w12, w13, [x28, #48]",
        "stp w14, w16, [x28, #56]",
        "str w15, [x28, #{reason}]",
        "str w17, [x28, #{extra}]",
        "str x30, [x28, #{from}]",
        "mrs x15, nzcv",
        "str w15, [x28, #{flags}]",
        "add x3, x28, #{vectors}",
        "stp q0, q1, [x3]",
        "stp q2, q3, [x3, #32]",
        "stp q4, q5, [x3, #64]",
        "stp q6, q7, [x3, #96]",
        "stp q8, q9, [x3, #128]",
        "stp q10, q11, [x3, #160]",
        "stp q12, q13, [x3, #192]",
        "stp q14, q15, [x3, #224]",
        "ldr x2, [x28, #{stack}]",
        "mov sp, x2",
        "ldp x19, x20, [sp, #16]",
        "ldp x21, x22, [sp, #32]",
        "ldp x23, x24, [sp, #48]",
        "ldp x25, x26, [sp, #64]",
        "ldp x27, x28, [sp, #80]",
        "ldp d8, d9, [sp, #96]",
        "ldp d10, d11, [sp, #112]",
        "ldp d12, d13, [sp, #128]",
        "ldp d14, d15, [sp, #144]",
        "ldp x29, x30, [sp], #160",
        "ret",
        reason = const place::REASON,
        extra = const place::EXTRA,
        from = const place::FROM,
        flags = const place::FLAGS,
        vectors = const place::VECTORS,
        stack = const place::STACK,
    )
}

unsafe extern "C" {
    /// The first instruction of [`enter`] that a signal may stop.
    #[link_name = "silobox_arm_check"]
    static CHECK: u8;
    /// The end of those.
    #[link_name = "silobox_arm_checked"]
    static CHECKED: u8;
}

/// Where a thread has to go on if it was stopped just before it went to the code.
pub fn check_again(pc: u64) -> Option<u64> {
    let (first, end) = ((&raw const CHECK) as u64, (&raw const CHECKED) as u64);
    (first..end).contains(&pc).then_some(first)
}

/// What was left of the last `it` before the instruction that stopped.
pub fn block_before(state: &State) -> u8 {
    let cache = cache_of(state);
    let at = ((state.from - state.code) / 4 - 1) as u32;
    let Some(known) = cache.piece_of(at) else {
        return 0;
    };
    let steps = cache.steps(known);
    let inside = (at - known.code) as usize;
    let after = steps.partition_point(|s| usize::from(s.code) <= inside);
    steps[after - 1].block
}
