//! What [`shared`](super) takes from Windows: sections that all the processes of a container map,
//! events to wait for, and each other's processes.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::OpenOptions;
use std::ops::Range;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, ERROR_ACCESS_DENIED, GetLastError, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, OBJ_INHERIT, SetHandleInformation, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::IO::{CreateIoCompletionPort, PostQueuedCompletionStatus};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_ALL_ACCESS, FILE_MAP_READ, MEM_COMMIT, MEMORY_MAPPED_VIEW_ADDRESS,
    MapViewOfFileEx, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_READWRITE, SEC_RESERVE,
    SECTION_ALL_ACCESS, UnmapViewOfFile, VirtualAlloc,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetProcessId, OpenProcess, PROCESS_SYNCHRONIZE, SetEvent,
    WaitForSingleObject,
};

use super::{EVENTS, READY, SIZE, STEP, begin, is_first, mistake, privately, shared};
use crate::data::{FILES, LARGE_FROM, STORE_SIZE};
use crate::day::Note;
use crate::kernel::SUPERVISOR;

/// Where the state is.
pub const BASE: usize = 0x6000_0000_0000;
/// Where every process has all the pages of the files.
pub const STORE: usize = 0x6800_0000_0000;
/// Most layers of an image.
const LAYERS: usize = 256;
/// Where they start, after [`STORE`].
const FIRST_LAYER: usize = 1 << 40;

/// What the state has of Windows. The values of the handles are the same in all the processes,
/// which inherit them.
pub struct Ground {
    lock_event: HANDLE,
    /// Where the supervisor waits for its connections.
    port: HANDLE,
    /// The sections of the files: for all of them, and for those that are large.
    pages: [HANDLE; 2],
    events: [HANDLE; EVENTS],
    /// How each of them is: [`QUIET`], [`TOLD`] or [`SLEEPS`]. Windows only has to know of an event
    /// if its thread is asleep.
    states: [AtomicU32; EVENTS],
    /// The layers of the image: their sections, where they are after [`STORE`] and their size.
    layers: [(HANDLE, usize, usize); LAYERS],
    layers_used: usize,
    /// The time of day.
    day: Note,
}

fn ground() -> *mut Ground {
    // SAFETY: only calculates an address.
    unsafe { &raw mut (*shared()).ground }
}

/// What the container has noted of the time of day. In a process that is of none, nothing.
pub fn day() -> Option<&'static Note> {
    // SAFETY: it is there from then on, and what changes in it are atomics.
    READY
        .load(Ordering::Acquire)
        .then(|| unsafe { &(*ground()).day })
}

/// Gives memory to a part of the state.
pub fn commit(at: usize, size: usize) -> bool {
    // SAFETY: inside the view, in the part not yet given.
    let given = unsafe { VirtualAlloc(at as *const c_void, size, MEM_COMMIT, PAGE_READWRITE) };
    !given.is_null()
}

/// Waits for the lock to change, for some milliseconds at most. `false` if it did not.
pub fn wait_for_lock(_lock: &AtomicU32, longest: u32) -> bool {
    // SAFETY: the handle is never closed.
    unsafe { WaitForSingleObject((*ground()).lock_event, longest) != WAIT_TIMEOUT }
}

/// Wakes one of those that wait for the lock.
pub fn tell_lock(_lock: &AtomicU32) {
    // SAFETY: as above.
    unsafe { SetEvent((*ground()).lock_event) };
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
pub fn is_over(process: u32) -> bool {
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

/// Where the supervisor waits for its connections.
pub fn port() -> HANDLE {
    // SAFETY: it does not change after `start`.
    unsafe { (&raw const (*ground()).port).read() }
}

/// Makes the supervisor look at its connections.
pub fn post() {
    // SAFETY: the handle is never closed.
    unsafe { PostQueuedCompletionStatus(port(), 0, 0, null()) };
}

/// An event, for a thread to stop waiting.
pub fn event(slot: usize) -> HANDLE {
    // SAFETY: they do not change after `start`.
    unsafe { (&raw const (*ground()).events[slot]).read() }
}

/// Nobody has told it anything, and its thread does something else.
const QUIET: u32 = 0;
/// Its thread has to look again.
const TOLD: u32 = 1;
/// Its thread is asleep, or about to be.
const SLEEPS: u32 = 2;

fn state(slot: usize) -> &'static AtomicU32 {
    // SAFETY: the memory lasts as long as the process, and this part is only changed as atomics.
    unsafe { &(*ground()).states[slot] }
}

/// Wakes the thread of an event.
pub fn wake(slot: usize) {
    // Several may wait for that one, if there are no more events.
    let is_shared = slot == SUPERVISOR;
    if state(slot).swap(TOLD, Ordering::SeqCst) == SLEEPS || is_shared {
        // SAFETY: the handle is never closed.
        unsafe { SetEvent(event(slot)) };
    }
}

/// Whether somebody has told something to this thread, which then is over.
pub fn is_told(slot: usize) -> bool {
    state(slot).load(Ordering::Relaxed) == TOLD && state(slot).swap(QUIET, Ordering::SeqCst) == TOLD
}

/// To be called before waiting for the handle of an event. `false` if there is no need to.
pub fn falls_asleep(slot: usize) -> bool {
    let state = state(slot);
    let before = state.compare_exchange(QUIET, SLEEPS, Ordering::SeqCst, Ordering::SeqCst);
    if before == Err(TOLD) {
        state.swap(QUIET, Ordering::SeqCst);
        return false;
    }
    true
}

/// The opposite. If it was told at the last moment, its handle may still say so the next time, and
/// the thread will look once more than needed.
pub fn is_awake(slot: usize) {
    state(slot).swap(QUIET, Ordering::SeqCst);
}

/// Whether large files have a section of their own.
pub const HAS_LARGE: bool = true;

/// The sections of the files.
fn pages() -> [HANDLE; 2] {
    // SAFETY: it does not change after `start`.
    unsafe { (&raw const (*ground()).pages).read() }
}

/// The section where something is after [`STORE`], its place there, and how much there is from it.
pub fn section(offset: u64) -> Option<(HANDLE, u64, u64)> {
    let at = offset as usize;
    if at < STORE_SIZE {
        return Some((pages()[0], offset, (STORE_SIZE - at) as u64));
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
        let all = ground();
        &(&(*all).layers)[..(*all).layers_used]
    }
}

/// Makes a section of a file for the processes of a container, with its size.
pub fn section_for_all(path: &Path) -> std::io::Result<(usize, usize)> {
    const READ_AND_RUN: u32 = 0xa000_0000;
    let file = OpenOptions::new().access_mode(READ_AND_RUN).open(path)?;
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

/// Puts a file in the memory of this process alone, for ever, and returns its contents.
pub fn look_at((section, size): (usize, usize)) -> Result<&'static [u8], String> {
    if size == 0 {
        return Ok(&[]);
    }
    // SAFETY: Windows chooses where, or it fails. Nobody changes the file nor takes it away.
    unsafe {
        let view = MapViewOfFileEx(section as HANDLE, FILE_MAP_READ, 0, 0, size, null());
        if view.Value.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(std::slice::from_raw_parts(view.Value.cast(), size))
    }
}

/// Lets go of a section that this process does not need any more.
pub fn close_section((section, _): (usize, usize)) {
    // SAFETY: whoever calls this made it, and nobody else has it.
    unsafe { CloseHandle(section as HANDLE) };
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
        let all = &mut *ground();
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
static PIECES: [[AtomicU64; STORE_SIZE / PIECE / 64]; 2] =
    [const { [const { AtomicU64::new(0) }; STORE_SIZE / PIECE / 64] }; 2];

/// Makes sure that this process has these bytes of the store. Not all may have memory.
pub fn view_store(bytes: Range<usize>) {
    let (which, first) = match bytes.start as u64 >= LARGE_FROM {
        true => (1, LARGE_FROM as usize),
        false => (0, 0),
    };
    for piece in (bytes.start - first) / PIECE..(bytes.end - first).div_ceil(PIECE) {
        let (bits, bit) = (&PIECES[which][piece / 64], 1 << (piece % 64));
        if bits.load(Ordering::Acquire) & bit != 0 {
            continue;
        }
        let at = piece * PIECE;
        let base = STORE + first + at;
        let done = map(pages()[which], base, (at, PIECE), FILE_MAP_ALL_ACCESS);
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
    pages: [usize; 2],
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
        // Older versions of Windows do not know the first way.
        let large = in_large_pages(STORE_SIZE);
        Ok(Self {
            section: sized(SIZE, PAGE_READWRITE)?,
            pages: [
                sized(STORE_SIZE, PAGE_EXECUTE_READWRITE)?,
                large.map_or_else(|| sized(STORE_SIZE, PAGE_READWRITE), Ok)?,
            ],
            port,
            lock_event: make()?,
            events: (0..EVENTS).map(|_| make()).collect::<Result<_, _>>()?,
        })
    }

    /// All of them.
    pub fn all(&self) -> Vec<HANDLE> {
        let [pages, large] = self.pages;
        let some = [self.section, pages, large, self.port, self.lock_event];
        let all = some.iter().chain(&self.events);
        all.map(|&h| h as HANDLE).collect()
    }
}

windows_link::link!("ntdll.dll" "system" fn NtCreateSection(out: *mut HANDLE, access: u32, attributes: *const OBJECT_ATTRIBUTES, size: *const i64, rights: u32, how: u32, file: HANDLE) -> i32);

/// A section whose memory Windows gives 64 KB at a time, if it can: to write a large file for the
/// first time takes a third. It needs no rights, unlike with those of 2 MB, but `CreateFileMapping`
/// does not take it. If programs could be run from there, it would take four times longer instead.
fn in_large_pages(size: usize) -> Option<usize> {
    const SEC_64K_PAGES: u32 = 0x8_0000;
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        // It is for the other processes too.
        Attributes: OBJ_INHERIT,
        ..Default::default()
    };
    let mut section = null_mut();
    // SAFETY: the structure is right, and there is no file.
    let status = unsafe {
        NtCreateSection(
            &mut section,
            SECTION_ALL_ACCESS,
            &attributes,
            &(size as i64),
            PAGE_READWRITE,
            SEC_RESERVE | SEC_64K_PAGES,
            null_mut(),
        )
    };
    (status == 0).then_some(section as usize)
}

/// Makes the state of a new container, in the first of its processes.
pub fn start(handles: &Handles) -> Result<(), String> {
    map(
        handles.section as HANDLE,
        BASE,
        (0, SIZE),
        FILE_MAP_ALL_ACCESS,
    )?;
    let mut events = [null_mut(); EVENTS];
    for (to, &from) in events.iter_mut().zip(&handles.events) {
        *to = from as HANDLE;
    }
    // SAFETY: nobody else has the memory yet.
    unsafe {
        if VirtualAlloc(BASE as *const c_void, STEP, MEM_COMMIT, PAGE_READWRITE).is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        begin(Ground {
            lock_event: handles.lock_event as HANDLE,
            port: handles.port as HANDLE,
            pages: handles.pages.map(|h| h as HANDLE),
            events,
            states: [const { AtomicU32::new(QUIET) }; EVENTS],
            layers: [(null_mut(), 0, 0); LAYERS],
            layers_used: 0,
            day: Note::new(),
        });
    }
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
