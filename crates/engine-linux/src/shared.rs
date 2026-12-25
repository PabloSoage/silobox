//! Memory that all the processes of a container see at the same address, with the state of the
//! container in it: what on Linux would be inside the kernel.
//!
//! While a thread has the lock, everything it allocates goes there, so the state can use the
//! collections of the standard library. Nothing allocated without the lock may be put in it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::ops::Range;
use std::os::windows::io::AsRawHandle;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, ERROR_ACCESS_DENIED, GetLastError, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, SetHandleInformation, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::IO::{CreateIoCompletionPort, PostQueuedCompletionStatus};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_ALL_ACCESS, FILE_MAP_READ, MEM_COMMIT, MEMORY_MAPPED_VIEW_ADDRESS,
    MapViewOfFileEx, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_READWRITE, SEC_RESERVE,
    UnmapViewOfFile, VirtualAlloc,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetProcessId, OpenProcess, PROCESS_SYNCHRONIZE, SetEvent,
    WaitForSingleObject,
};

use crate::data::{FILES, STORE, STORE_SIZE, Store};
use crate::kernel::Kernel;
use crate::packets::Taps;

const BASE: usize = 0x6000_0000_0000;
const SIZE: usize = 4 << 30;
/// Memory is taken from Windows in pieces of this size at least.
const STEP: usize = 1 << 20;
/// Most processes of Windows in a container. The first is the one that starts the others.
pub const SLOTS: usize = 1024;
/// Most threads that can wait at once. The first events are the ones of the slots.
pub const EVENTS: usize = 4096;

/// Most layers of an image.
const LAYERS: usize = 256;
/// Where they start, after [`STORE`].
const FIRST_LAYER: usize = 1 << 40;

/// The lock, when nobody can have it again.
const BROKEN: u32 = 3;

#[repr(C)]
struct Shared {
    /// 0 free, 1 taken, 2 taken and somebody waits, 3 for ever: the state is broken.
    lock: AtomicU32,
    /// The process that has it, once it has said so. 0 if none.
    owner: AtomicU32,
    /// The values of the handles are the same in all the processes, which inherit them.
    lock_event: HANDLE,
    /// Where the supervisor waits for its connections.
    port: HANDLE,
    /// The section of the files.
    pages: HANDLE,
    events: [HANDLE; EVENTS],
    /// Whether the thread of each event waits.
    asleep: [AtomicBool; EVENTS],
    /// Where memory never used starts, and the part of it that Windows has given.
    next: usize,
    given: usize,
    /// First free block of each size.
    free: [usize; 256],
    store: Store,
    taps: Taps,
    /// What went wrong in the engine.
    message: [u8; 256],
    /// The layers of the image: their sections, where they are after [`STORE`] and their size.
    layers: [(HANDLE, usize, usize); LAYERS],
    layers_used: usize,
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
        // SAFETY: inside the view, in the part not yet given.
        let ok =
            unsafe { VirtualAlloc(all.given as *const c_void, new, MEM_COMMIT, PAGE_READWRITE) };
        if ok.is_null() {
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

fn lock() {
    /// Milliseconds. The one that was woken may have been ended before it could take the lock,
    /// and then nobody would wake the others.
    const LONGEST: u32 = 10;
    // SAFETY: the memory is there since `READY`, and lasts as long as the process.
    let (state, event) = unsafe { (&(*shared()).lock, (*shared()).lock_event) };
    // SAFETY: as above.
    let owner = unsafe { &(*shared()).owner };
    let me = std::process::id();
    for _ in 0..2000 {
        let free = state.compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed);
        if free.is_ok() {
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
        // SAFETY: the handle is never closed.
        if unsafe { WaitForSingleObject(event, LONGEST) } == WAIT_TIMEOUT {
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

/// The processes that run programs, by their number, for the supervisor. Windows does not let it
/// open them, so it has them from who starts them.
static PROGRAMS: Mutex<BTreeMap<u32, usize>> = Mutex::new(BTreeMap::new());

fn programs() -> MutexGuard<'static, BTreeMap<u32, usize>> {
    PROGRAMS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Takes note of a process that has started, for the supervisor. Without the lock.
pub fn add_process(handle: HANDLE) {
    // SAFETY: the caller has it open.
    programs().insert(unsafe { GetProcessId(handle) }, handle as usize);
}

/// Forgets it, before its handle is closed.
pub fn forget_process(handle: HANDLE) {
    programs().retain(|_, h| *h != handle as usize);
}

/// Opens another process of the container. Nothing if it cannot be.
pub fn open_process(process: u32, rights: u32) -> HANDLE {
    let programs = programs();
    let Some(&handle) = programs.get(&process) else {
        // SAFETY: takes no pointers.
        return unsafe { OpenProcess(rights, 0, process) };
    };
    let mut out = null_mut();
    // SAFETY: while it is in the list it is not closed, and the pointer can be written.
    unsafe {
        let me = GetCurrentProcess();
        DuplicateHandle(me, handle as HANDLE, me, &mut out, rights, 0, 0);
    }
    out
}

/// Whether a process has ended.
fn is_over(process: u32) -> bool {
    if is_first() && process != std::process::id() && !programs().contains_key(&process) {
        return true;
    }
    // SAFETY: the handle is closed here, if there is one.
    unsafe {
        let handle = open_process(process, PROCESS_SYNCHRONIZE);
        if handle.is_null() {
            // The supervisor does not let the others open it.
            return GetLastError() != ERROR_ACCESS_DENIED;
        }
        let over = WaitForSingleObject(handle, 0) != WAIT_TIMEOUT;
        CloseHandle(handle);
        over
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
        SetEvent((*shared()).lock_event);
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
            SetEvent((*shared()).lock_event);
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

/// Waits for the process to end.
fn stay() -> ! {
    loop {
        std::thread::park();
    }
}

/// Notes that a thread goes for the lock, for as long as this value is there.
struct Inside;

impl Inside {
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
    let _inside = crate::processes::has_several().then(Inside::new);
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

/// Where the supervisor waits for its connections.
pub fn port() -> HANDLE {
    // SAFETY: it does not change after `start`.
    unsafe { (&raw const (*shared()).port).read() }
}

/// Makes the supervisor look at its connections.
pub fn post() {
    // SAFETY: the handle is never closed.
    unsafe { PostQueuedCompletionStatus(port(), 0, 0, null()) };
}

/// An event, for a thread to stop waiting.
pub fn event(slot: usize) -> HANDLE {
    // SAFETY: they do not change after `start`.
    unsafe { (&raw const (*shared()).events[slot]).read() }
}

/// Whether the thread of an event waits. Only to tell it.
pub fn asleep(slot: usize) -> &'static AtomicBool {
    // SAFETY: the memory lasts as long as the process, and this part is only changed as atomics.
    unsafe { &(*shared()).asleep[slot] }
}

/// Wakes the thread of an event.
pub fn wake(slot: usize) {
    // SAFETY: the handle is never closed.
    unsafe { SetEvent(event(slot)) };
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

/// The section of the files.
pub fn pages() -> HANDLE {
    // SAFETY: it does not change after `start`.
    unsafe { (&raw const (*shared()).pages).read() }
}

/// The section where something is after [`STORE`], its place there, and how much there is from it.
pub fn section(offset: u64) -> Option<(HANDLE, u64, u64)> {
    let at = offset as usize;
    if at < STORE_SIZE {
        return Some((pages(), offset, (STORE_SIZE - at) as u64));
    }
    if offset >= FILES {
        let all = files();
        let found = all.iter().find(|f| (f.0..f.0 + f.1).contains(&offset))?;
        let from = offset - found.0;
        return Some((found.2 as HANDLE, from, found.1 - from));
    }
    let layer = layers().iter().find(|l| (l.1..l.1 + l.2).contains(&at))?;
    let from = at - layer.1;
    Some((layer.0, from as u64, (layer.2 - from) as u64))
}

/// The files of Windows that this process has: where after [`STORE`], their size and their section.
static HERE: Mutex<Vec<(u64, u64, usize)>> = Mutex::new(Vec::new());

/// Only with the lock: a thread that is stopped for a copy of its process may not have this.
fn files() -> MutexGuard<'static, Vec<(u64, u64, usize)>> {
    HERE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether this process has the file of Windows that is in this place.
pub fn has_file(place: u64) -> bool {
    files().iter().any(|f| f.0 == place)
}

/// Puts a file of Windows in its place, in this process.
pub fn take_file(place: u64, size: u64, section: HANDLE) -> Result<(), String> {
    let mut all = files();
    if all.iter().any(|f| f.0 == place) {
        return Ok(());
    }
    map(
        section,
        STORE + place as usize,
        (0, size as usize),
        FILE_MAP_READ,
    )?;
    privately(|| all.push((place, size, section as usize)));
    Ok(())
}

/// Takes a file of Windows out of this process, and returns its section.
pub fn leave_file(place: u64) -> Option<HANDLE> {
    let mut all = files();
    let i = all.iter().position(|f| f.0 == place)?;
    let section = all.swap_remove(i).2 as HANDLE;
    let view = MEMORY_MAPPED_VIEW_ADDRESS {
        Value: (STORE + place as usize) as *mut c_void,
    };
    // SAFETY: `take_file` put it there, and nobody uses it any more.
    unsafe { UnmapViewOfFile(view) };
    Some(section)
}

/// The section of a file, as large as it is now.
pub fn section_of(file: &std::fs::File) -> Option<HANDLE> {
    // SAFETY: the file is open, and whoever gets the section closes it.
    let section = unsafe {
        CreateFileMappingW(
            file.as_raw_handle(),
            null(),
            PAGE_EXECUTE_READ,
            0,
            0,
            null(),
        )
    };
    (!section.is_null()).then_some(section)
}

fn layers() -> &'static [(HANDLE, usize, usize)] {
    // SAFETY: they only change before there are other processes and threads.
    unsafe {
        let all = shared();
        &(&(*all).layers)[..(*all).layers_used]
    }
}

/// Makes a section of a file for the processes of a container, with its size.
pub fn section_for_all(file: &std::fs::File) -> std::io::Result<(usize, usize)> {
    let size = file.metadata()?.len() as usize;
    // SAFETY: the structure is right, and the file is open.
    let section = unsafe {
        let handle = file.as_raw_handle();
        CreateFileMappingW(handle, &inherited(), PAGE_EXECUTE_READ, 0, 0, null())
    };
    if section.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    Ok((section as usize, size))
}

/// Puts a file in the memory of all the processes, for ever, and returns its contents. Only
/// before there are any.
pub fn add_section((section, size): (usize, usize)) -> Result<&'static [u8], String> {
    let at = layers()
        .last()
        .map_or(FIRST_LAYER, |l| (l.1 + l.2).next_multiple_of(1 << 30));
    let section = section as HANDLE;
    // SAFETY: the handle is never closed, and nobody else uses the list.
    unsafe {
        let all = &mut *shared();
        if all.layers_used == LAYERS {
            return Err("too many layers".into());
        }
        map(section, STORE + at, (0, size), FILE_MAP_READ)?;
        all.layers[all.layers_used] = (section, at, size);
        all.layers_used += 1;
        Ok(std::slice::from_raw_parts((STORE + at) as *const u8, size))
    }
}

/// The store is put in memory in pieces of this size, when they are needed. Windows counts, for
/// each view and as if it was used, all the memory that its tables could take.
const PIECE: usize = 1 << 30;
/// Those that this process has: a bit for each.
static PIECES: [AtomicU64; STORE_SIZE / PIECE / 64] =
    [const { AtomicU64::new(0) }; STORE_SIZE / PIECE / 64];

/// Makes sure that this process has these bytes of the store. Not all may have memory.
pub fn view_store(bytes: Range<usize>) {
    for piece in bytes.start / PIECE..bytes.end.div_ceil(PIECE) {
        let (bits, bit) = (&PIECES[piece / 64], 1 << (piece % 64));
        if bits.load(Ordering::Acquire) & bit != 0 {
            continue;
        }
        let at = piece * PIECE;
        let done = map(pages(), STORE + at, (at, PIECE), FILE_MAP_ALL_ACCESS);
        if done.is_ok() {
            bits.fetch_or(bit, Ordering::Release);
            continue;
        }
        // Another thread may be doing the same.
        for _ in 0..1000 {
            if bits.load(Ordering::Acquire) & bit != 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        if bits.load(Ordering::Acquire) & bit == 0 {
            mistake("no room for the files");
            std::process::abort();
        }
    }
}

/// Gives memory to these bytes of the store.
pub fn fill_store(bytes: Range<usize>) -> bool {
    view_store(bytes.clone());
    let mut start = bytes.start;
    while start < bytes.end {
        // Windows does not do it across two views.
        let end = bytes.end.min((start / PIECE + 1) * PIECE);
        let at = (STORE + start) as *const c_void;
        // SAFETY: inside a view that this process has.
        if unsafe { VirtualAlloc(at, end - start, MEM_COMMIT, PAGE_READWRITE) }.is_null() {
            return false;
        }
        start = end;
    }
    true
}

/// Puts a part of a section in memory: from where in it, and how much.
fn map(
    section: HANDLE,
    base: usize,
    (from, size): (usize, usize),
    access: u32,
) -> Result<(), String> {
    let (high, low) = ((from >> 32) as u32, from as u32);
    // SAFETY: at an address that nobody has, or it fails.
    let view = unsafe { MapViewOfFileEx(section, access, high, low, size, base as *const c_void) };
    if view.Value as usize == base {
        Ok(())
    } else {
        Err(format!(
            "the memory of the container cannot be mapped: {}",
            std::io::Error::last_os_error()
        ))
    }
}

/// For a handle that the other processes get.
fn inherited() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    }
}

/// What the processes of a container share. The handles have the same numbers in all of them,
/// which inherit them.
#[derive(Debug, Serialize, Deserialize)]
pub struct Handles {
    /// The memory with the state.
    pub section: usize,
    pages: usize,
    port: usize,
    lock_event: usize,
    events: Vec<usize>,
}

impl Handles {
    /// For a new container. This process does not put that memory in its own.
    pub fn new() -> Result<Self, String> {
        let inherit = inherited();
        let failed = || std::io::Error::last_os_error().to_string();
        let make = || {
            // SAFETY: the structure is right and there is no name.
            let event = unsafe { CreateEventW(&inherit, 0, 0, null()) };
            (!event.is_null())
                .then_some(event as usize)
                .ok_or_else(failed)
        };
        let sized = |size: usize, rights| {
            // SAFETY: as above.
            let section = unsafe {
                CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    &inherit,
                    rights | SEC_RESERVE,
                    (size >> 32) as u32,
                    size as u32,
                    null(),
                )
            };
            (!section.is_null())
                .then_some(section as usize)
                .ok_or_else(failed)
        };
        // SAFETY: takes no other handles, and this one is only made to be inherited.
        let port = unsafe {
            let port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1);
            if port.is_null()
                || SetHandleInformation(port, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) == 0
            {
                return Err(failed());
            }
            port as usize
        };
        Ok(Self {
            section: sized(SIZE, PAGE_READWRITE)?,
            pages: sized(STORE_SIZE, PAGE_EXECUTE_READWRITE)?,
            port,
            lock_event: make()?,
            events: (0..EVENTS).map(|_| make()).collect::<Result<_, _>>()?,
        })
    }

    /// All of them.
    pub fn all(&self) -> Vec<HANDLE> {
        let some = [self.section, self.pages, self.port, self.lock_event];
        let all = some.iter().chain(&self.events);
        all.map(|&h| h as HANDLE).collect()
    }
}

/// Makes the state of a new container, in the first of its processes.
pub fn start(handles: &Handles) -> Result<(), String> {
    map(
        handles.section as HANDLE,
        BASE,
        (0, SIZE),
        FILE_MAP_ALL_ACCESS,
    )?;
    FIRST.store(true, Ordering::Relaxed);
    let mut events = [null_mut(); EVENTS];
    for (to, &from) in events.iter_mut().zip(&handles.events) {
        *to = from as HANDLE;
    }
    // SAFETY: nobody else has the memory yet.
    unsafe {
        if VirtualAlloc(BASE as *const c_void, STEP, MEM_COMMIT, PAGE_READWRITE).is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        shared().write(Shared {
            lock: AtomicU32::new(0),
            owner: AtomicU32::new(0),
            lock_event: handles.lock_event as HANDLE,
            port: handles.port as HANDLE,
            pages: handles.pages as HANDLE,
            events,
            asleep: [const { AtomicBool::new(false) }; EVENTS],
            next: BASE + size_of::<Shared>(),
            given: BASE + STEP,
            free: [0; 256],
            store: Store::default(),
            taps: Taps::default(),
            message: [0; 256],
            layers: [(null_mut(), 0, 0); LAYERS],
            layers_used: 0,
            kernel: Some(Kernel::default()),
        });
    }
    READY.store(true, Ordering::Release);
    Ok(())
}

/// Joins the container that made `section`.
pub fn join(section: HANDLE) -> Result<(), String> {
    map(section, BASE, (0, SIZE), FILE_MAP_ALL_ACCESS)?;
    for &(section, at, size) in layers() {
        map(section, STORE + at, (0, size), FILE_MAP_READ)?;
    }
    READY.store(true, Ordering::Release);
    Ok(())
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
