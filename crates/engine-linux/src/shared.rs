//! Memory that all the processes of a container see at the same address, with the state of the
//! container in it: what on Linux would be inside the kernel.
//!
//! While a thread has the lock, everything it allocates goes there, so the state can use the
//! collections of the standard library. Nothing allocated without the lock may be put in it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::audit::Left;
use crate::data::Store;
use crate::kernel::Kernel;
use crate::packets::Taps;

#[cfg_attr(windows, path = "windows/ground.rs")]
#[cfg_attr(target_os = "macos", path = "mac/ground.rs")]
#[cfg_attr(target_os = "linux", path = "linux/ground.rs")]
mod ground;

pub use ground::*;
use ground::{BASE, Ground};

const SIZE: usize = 4 << 30;
/// Memory is taken from the system in pieces of this size at least.
const STEP: usize = 1 << 20;
/// Most processes of Windows in a container. The first is the one that starts the others.
pub const SLOTS: usize = 1024;
/// Most threads that can wait at once. The first events are the ones of the slots.
pub const EVENTS: usize = 4096;

/// The slot of the process that makes the others, after the one of the supervisor.
#[cfg(target_os = "linux")]
pub const MOTHER: usize = 1;

/// The lock, when nobody can have it again.
const BROKEN: u32 = 3;

#[repr(C)]
struct Shared {
    /// 0 free, 1 taken, 2 taken and somebody waits, 3 for ever: the state is broken.
    lock: AtomicU32,
    /// The process that has it, once it has said so. 0 if none.
    owner: AtomicU32,
    /// Nothing, for those who wait for the lock not to be in the way of what follows.
    _apart: [u32; 30],
    /// What the system needs.
    ground: Ground,
    /// Whether the thread of each event waits.
    asleep: [AtomicBool; EVENTS],
    /// Where memory never used starts, and the part of it that Windows has given.
    next: usize,
    given: usize,
    /// First free block of each size.
    free: [usize; 256],
    store: Store,
    taps: Taps,
    left: Left,
    /// What went wrong in the engine.
    message: [u8; 256],
    kernel: Option<Kernel>,
}

/// The allocator of every program that uses this engine: the one of the system, but for what is
/// done with the lock.
struct Allocator;

#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

thread_local! {
    static LOCKED: Cell<bool> = const { Cell::new(false) };
    /// What is allocated is only for this process, even with the lock.
    static PRIVATE: Cell<bool> = const { Cell::new(false) };
}
/// Whether this process is the supervisor.
static FIRST: AtomicBool = AtomicBool::new(false);
static READY: AtomicBool = AtomicBool::new(false);

fn shared() -> *mut Shared {
    BASE as *mut Shared
}

fn locked() -> bool {
    LOCKED.try_with(Cell::get).unwrap_or(false)
}

/// Whether what is allocated now goes to the memory of all.
fn shares() -> bool {
    locked() && !PRIVATE.try_with(Cell::get).unwrap_or(false)
}

/// Whether this process is the supervisor.
pub fn is_first() -> bool {
    FIRST.load(Ordering::Relaxed)
}

/// Does something that needs much memory only for a while, or for this process alone. Nothing
/// that it returns may be put in the state of the container.
pub fn privately<T>(f: impl FnOnce() -> T) -> T {
    let before = PRIVATE.replace(true);
    let result = f();
    PRIVATE.set(before);
    result
}

fn is_shared(address: *mut u8) -> bool {
    (BASE..BASE + SIZE).contains(&(address as usize))
}

/// The size that a block really gets, and its place in the list of sizes: four between each power
/// of two and the next.
fn class(layout: Layout) -> (usize, usize) {
    let mut size = layout.size().max(16);
    if layout.align() > 16 {
        size = size.max(layout.align()).next_power_of_two();
    }
    let top = size.next_power_of_two();
    let base = top / 2;
    let step = if top <= 64 { base } else { base / 4 };
    let steps = (size - base).div_ceil(step);
    (base + steps * step, base.ilog2() as usize * 4 + steps - 1)
}

unsafe fn take(layout: Layout) -> *mut u8 {
    let (size, class) = class(layout);
    // SAFETY: the caller has the lock.
    let all = unsafe { &mut *shared() };
    if class >= all.free.len() {
        return null_mut();
    }
    let block = all.free[class];
    if block != 0 {
        // SAFETY: free blocks have the address of the next one at their start.
        all.free[class] = unsafe { (block as *const usize).read() };
        return block as *mut u8;
    }
    let align = if size.is_power_of_two() {
        size.min(4096)
    } else {
        16
    };
    let start = all.next.next_multiple_of(align);
    let end = start + size;
    if end > BASE + SIZE {
        return null_mut();
    }
    if end > all.given {
        let new = (end - all.given).next_multiple_of(STEP);
        let new = new.min(BASE + SIZE - all.given);
        if !ground::commit(all.given, new) {
            return null_mut();
        }
        all.given += new;
    }
    all.next = end;
    start as *mut u8
}

unsafe fn give_back(block: *mut u8, layout: Layout) {
    let (_, class) = class(layout);
    // SAFETY: the caller has the lock, and the block has room for an address.
    unsafe {
        let all = &mut *shared();
        block.cast::<usize>().write(all.free[class]);
        all.free[class] = block as usize;
    }
}

// SAFETY: blocks do not overlap, and are as large and aligned as asked: `class` gives the same
// for the same layout.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: what the caller promises, and `locked` says that this thread has the lock.
        unsafe {
            if shares() {
                take(layout)
            } else {
                System.alloc(layout)
            }
        }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: as in `alloc`; the block says where it came from.
        unsafe {
            if !is_shared(block) {
                System.dealloc(block, layout);
            } else if locked() {
                give_back(block, layout);
            } else {
                let _inside = Inside::if_several();
                lock();
                give_back(block, layout);
                unlock();
            }
        }
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: as above.
        unsafe {
            if !shares() && !is_shared(block) {
                return System.realloc(block, layout, size);
            }
            let new = Layout::from_size_align_unchecked(size, layout.align());
            if is_shared(block) && class(new) == class(layout) {
                return block;
            }
            let to = self.alloc(new);
            if !to.is_null() {
                std::ptr::copy_nonoverlapping(block, to, size.min(layout.size()));
                self.dealloc(block, layout);
            }
            to
        }
    }
}

/// The number of this process. It is asked for in every call of the programs, and Linux is only asked once.
fn own_number() -> u32 {
    #[cfg(target_os = "linux")]
    {
        match NUMBER.load(Ordering::Relaxed) {
            0 => {
                let number = std::process::id();
                NUMBER.store(number, Ordering::Relaxed);
                number
            }
            number => number,
        }
    }
    #[cfg(not(target_os = "linux"))]
    std::process::id()
}

/// What [`own_number`] gives. 0 if it is not known yet.
#[cfg(target_os = "linux")]
static NUMBER: AtomicU32 = AtomicU32::new(0);

fn lock() {
    /// Milliseconds. The one that was woken may have been ended before it could take the lock,
    /// and then nobody would wake the others.
    const LONGEST: u32 = 10;
    // SAFETY: the memory is there since `READY`, and lasts as long as the process.
    let state = unsafe { &(*shared()).lock };
    // SAFETY: as above.
    let owner = unsafe { &(*shared()).owner };
    let me = own_number();
    for _ in 0..2000 {
        // Only looking first, as trying to take it takes the memory away from who has it.
        let is_free = state.load(Ordering::Relaxed) == 0;
        let take = || state.compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed);
        if is_free && take().is_ok() {
            owner.store(me, Ordering::Relaxed);
            return;
        }
        std::hint::spin_loop();
    }
    let (mut times, mut nobody) = (0, 0);
    loop {
        match state.swap(2, Ordering::Acquire) {
            0 => {
                owner.store(me, Ordering::Relaxed);
                return;
            }
            BROKEN => give_up(),
            _ => {}
        }
        if !ground::wait_for_lock(state, LONGEST) {
            times += 1;
            let has = owner.load(Ordering::Relaxed);
            // Between taking it and saying so there is only an instant: who had it died there.
            nobody = if has == 0 { nobody + 1 } else { 0 };
            let gone = times % 100 == 0 && has != 0 && is_over(has);
            if nobody > 300 || gone && owner.load(Ordering::Relaxed) == has {
                tell("a process ended while it changed the state");
                give_up();
            }
        }
    }
}

/// Leaves written what went wrong.
pub fn tell(what: &str) {
    // SAFETY: only text, and nobody goes on after it.
    let place = unsafe { &mut (*shared()).message };
    for (to, from) in place.iter_mut().zip(what.bytes()) {
        *to = from;
    }
}

/// What [`tell`] has left.
pub fn told() -> String {
    // SAFETY: only text.
    let message = String::from_utf8_lossy(unsafe { &(*shared()).message });
    message.trim_end_matches('\0').to_owned()
}

/// Ends this process, and in turn the others, as nobody can use the state any more.
fn give_up() -> ! {
    // SAFETY: as in `lock`.
    unsafe {
        (*shared()).lock.store(BROKEN, Ordering::Release);
        ground::tell_lock(&(*shared()).lock);
        // Only the supervisor has where to tell it.
        if FIRST.load(Ordering::Relaxed) {
            eprintln!("silobox: a mistake in the engine: {}", told());
        }
    }
    std::process::exit(70);
}

/// To be called when something goes wrong in this engine. If it was changing the state, the
/// container ends, instead of waiting for ever.
pub fn mistake(what: &str) {
    if locked() {
        LOCKED.set(false);
        tell(what);
        give_up();
    }
}

/// Sees whether what is done with the lock ends well.
struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        if std::thread::panicking() {
            mistake("panic");
        }
    }
}

fn unlock() {
    // SAFETY: as in `lock`.
    unsafe {
        (*shared()).owner.store(0, Ordering::Relaxed);
        if (*shared()).lock.swap(0, Ordering::Release) == 2 {
            ground::tell_lock(&(*shared()).lock);
        }
    }
}

/// How many threads of this process want the lock or have it, if there are several.
static INSIDE: AtomicU32 = AtomicU32::new(0);
/// Whether this process is about to end, and only one of its threads can go on.
static OVER: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// Whether this is that thread.
    static LAST: Cell<bool> = const { Cell::new(false) };
}

/// Waits until no other thread of this process has the lock, and none will ask for it any more:
/// the process is going to end, and with one of them in the middle nobody would have it again.
/// Only comes back in the first thread that asks for it.
pub fn be_the_last() {
    if OVER.swap(true, Ordering::SeqCst) {
        stay();
    }
    LAST.set(true);
    while INSIDE.load(Ordering::SeqCst) != 0 {
        std::thread::yield_now();
    }
}

/// To be called in a process that has just been made as a copy of another one, that may have had the
/// lock: this one does not have it, and has only this thread.
#[cfg(target_os = "linux")]
pub fn be_alone() {
    NUMBER.store(0, Ordering::Relaxed);
    LOCKED.set(false);
    PRIVATE.set(false);
    LAST.set(false);
    INSIDE.store(0, Ordering::SeqCst);
    OVER.store(false, Ordering::SeqCst);
}

/// Waits for the process to end.
fn stay() -> ! {
    loop {
        std::thread::park();
    }
}

/// Notes that a thread goes for the lock, for as long as this value is there.
struct Inside;

impl Inside {
    /// Only with several threads can one end the process while another has the lock.
    fn if_several() -> Option<Self> {
        crate::processes::has_several().then(Self::new)
    }

    fn new() -> Self {
        INSIDE.fetch_add(1, Ordering::SeqCst);
        let inside = Self;
        if OVER.load(Ordering::SeqCst) && !LAST.get() {
            drop(inside);
            stay();
        }
        inside
    }
}

impl Drop for Inside {
    fn drop(&mut self) {
        INSIDE.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Does something with the state of the container, while nobody else does.
pub fn kernel<T>(f: impl FnOnce(&mut Kernel) -> T) -> T {
    if locked() || !READY.load(Ordering::Acquire) {
        // A mistake in this engine. Going on would break the state of all the processes.
        std::process::abort();
    }
    let _inside = Inside::if_several();
    lock();
    LOCKED.set(true);
    let guard = Guard;
    // SAFETY: this thread has the lock.
    let result = match unsafe { &mut (*shared()).kernel } {
        Some(kernel) => f(kernel),
        None => std::process::abort(),
    };
    drop(guard);
    LOCKED.set(false);
    unlock();
    result
}

/// Whether the thread of an event waits. Only to tell it.
pub fn asleep(slot: usize) -> &'static AtomicBool {
    // SAFETY: the memory lasts as long as the process, and this part is only changed as atomics.
    unsafe { &(*shared()).asleep[slot] }
}

/// The pages of the files that are free. Only with the lock.
pub fn store() -> &'static mut Store {
    if !locked() {
        std::process::abort();
    }
    // SAFETY: this thread has the lock, and nobody keeps it.
    unsafe { &mut (*shared()).store }
}

/// Those who look at the packets. Only with the lock.
pub fn taps() -> &'static mut Taps {
    if !locked() {
        std::process::abort();
    }
    // SAFETY: as in `store`.
    unsafe { &mut (*shared()).taps }
}

/// What is left for those who look at what the container does. Only with the lock.
pub fn left() -> &'static mut Left {
    if !locked() {
        std::process::abort();
    }
    // SAFETY: as in `store`.
    unsafe { &mut (*shared()).left }
}

/// Makes the state of a new container, where the system has just given the first [`STEP`] bytes.
///
/// # Safety
///
/// Nobody else may have that memory yet.
unsafe fn begin(ground: Ground) {
    FIRST.store(true, Ordering::Relaxed);
    // SAFETY: what the caller promises.
    unsafe {
        shared().write(Shared {
            lock: AtomicU32::new(0),
            owner: AtomicU32::new(0),
            _apart: [0; 30],
            ground,
            asleep: [const { AtomicBool::new(false) }; EVENTS],
            next: BASE + size_of::<Shared>(),
            given: BASE + STEP,
            free: [0; 256],
            store: Store::default(),
            taps: Taps::default(),
            left: Left::default(),
            message: [0; 256],
            kernel: Some(Kernel::default()),
        });
    }
    READY.store(true, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_are_large_and_aligned_enough() {
        for size in (0..5000).chain([65_537, 1 << 20, (1 << 20) + 1]) {
            let (real, place) = class(Layout::from_size_align(size, 8).unwrap());
            assert!(real >= size && real % 16 == 0 && place < 256, "{size}");
            let same = class(Layout::from_size_align(real, 8).unwrap());
            assert_eq!(same, (real, place), "{size}");
        }
        let (real, _) = class(Layout::from_size_align(100, 64).unwrap());
        assert_eq!(real, 128);
    }
}
