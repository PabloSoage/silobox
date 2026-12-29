//! What [`shared`](super) takes from Linux: memory in files without a name, that the processes of a
//! container have from their start, and words to wait on.

use std::cell::Cell;
use std::ffi::c_void;
use std::ops::Range;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::{EVENTS, READY, SIZE, begin, shared};
use crate::data::STORE_SIZE;
use crate::wire::{self, HANDLE};

/// Where the state is. Linux puts what nobody has given a place to well above, and programs are below.
pub const BASE: usize = 0x3000_0000_0000;
/// Where every process has all the pages of the files.
pub const STORE: usize = 0x3400_0000_0000;
/// Where the layers start, after [`STORE`].
const FIRST_LAYER: usize = 1 << 40;
/// The most layers, with the files of what is known of their code.
const LAYERS: usize = 1024;

/// What the state has of Linux.
pub struct Ground {
    events: [AtomicU32; EVENTS],
    /// The threads that have to stop calculating, by their events.
    stops: [AtomicBool; EVENTS],
    /// The file of the pages of all the files, and the pipe of [`post`].
    store: i32,
    port: i32,
    /// The files of the layers, where each is after [`STORE`], and its size.
    layers: [(i32, usize, usize); LAYERS],
    count: usize,
    /// Where the next one goes.
    next_layer: usize,
}

fn ground() -> &'static Ground {
    // SAFETY: it is there from `start` on, and what changes later are atomics.
    unsafe { &(*shared()).ground }
}

const WAIT: i32 = 0;
const WAKE: i32 = 1;

/// Waits for a word to have another value, for some time at most. It may also come back for no
/// reason. `false` if the time is over.
fn wait_word(word: &AtomicU32, value: u32, longest: Option<Duration>) -> bool {
    let time = longest.map(|t| libc::timespec {
        tv_sec: t.as_secs().try_into().unwrap_or(i64::MAX),
        tv_nsec: t.subsec_nanos().into(),
    });
    let time = time.as_ref().map_or(std::ptr::null(), std::ptr::from_ref);
    // SAFETY: the word and the time are there while this waits.
    let done = unsafe { libc::syscall(libc::SYS_futex, word.as_ptr(), WAIT, value, time) };
    done == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ETIMEDOUT)
}

fn wake_word(word: &AtomicU32) {
    // SAFETY: only takes the address.
    unsafe { libc::syscall(libc::SYS_futex, word.as_ptr(), WAKE, 1) };
}

/// Gives memory to a part of the state. All of it is there since the start.
pub fn commit(_at: usize, _size: usize) -> bool {
    true
}

/// Waits for the lock to change, for some milliseconds at most. `false` if it did not.
pub fn wait_for_lock(lock: &AtomicU32, longest: u32) -> bool {
    wait_word(lock, 2, Some(Duration::from_millis(longest.into())))
}

/// Wakes one of those that wait for the lock.
pub fn tell_lock(lock: &AtomicU32) {
    wake_word(lock);
}

/// Whether a process has ended, also if nobody has waited for it yet.
pub fn is_over(process: u32) -> bool {
    // SAFETY: takes numbers, and there is one structure. The new file is only of this.
    unsafe {
        let file = libc::syscall(libc::SYS_pidfd_open, process, 0) as i32;
        if file < 0 {
            return std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        }
        let mut wait = libc::pollfd {
            fd: file,
            events: libc::POLLIN,
            revents: 0,
        };
        let ended = libc::poll(&mut wait, 1, 0) > 0;
        libc::close(file);
        ended
    }
}

/// Whether a process does not run because somebody has stopped it.
pub fn is_stopped(process: u32) -> bool {
    let text = std::fs::read_to_string(format!("/proc/{process}/stat")).unwrap_or_default();
    // Its name may have anything.
    let rest = text.rsplit_once(") ").map_or("", |t| t.1);
    rest.is_empty() || rest.starts_with(['T', 't', 'Z'])
}

/// The end of the pipe that makes the supervisor look at its connections, for it to wait there.
static PORT: AtomicI32 = AtomicI32::new(-1);

/// Where the supervisor waits for that.
pub fn port() -> i32 {
    PORT.load(Ordering::Relaxed)
}

/// Makes the supervisor look at its connections.
pub fn post() {
    // SAFETY: a byte that is there. If it is full, there is something to look at already.
    unsafe { libc::write(ground().port, [1_u8].as_ptr().cast(), 1) };
}

/// Wakes the thread of an event.
pub fn wake(slot: usize) {
    let event = &ground().events[slot];
    if event.swap(1, Ordering::SeqCst) == 0 {
        wake_word(event);
    }
}

/// For how long a thread looks before it sleeps, if the last time it was soon. It takes Linux longer to
/// wake a thread than those who talk to each other take to answer.
const LOOKS: Duration = Duration::from_micros(50);
/// What is soon.
const SOON: Duration = Duration::from_micros(200);

thread_local! {
    static WAS_SOON: Cell<bool> = const { Cell::new(false) };
}

/// Waits for an event, for some time at most. It may come back before for no reason.
pub fn wait_event(slot: usize, longest: Option<Duration>) {
    let event = &ground().events[slot];
    if event.swap(0, Ordering::SeqCst) != 0 {
        return;
    }
    let start = Instant::now();
    if WAS_SOON.get() {
        let looks = longest.map_or(LOOKS, |l| l.min(LOOKS));
        while start.elapsed() < looks {
            for _ in 0..32 {
                if event.load(Ordering::Relaxed) != 0 && event.swap(0, Ordering::SeqCst) != 0 {
                    return;
                }
                std::hint::spin_loop();
            }
        }
    }
    wait_word(event, 0, longest);
    event.swap(0, Ordering::SeqCst);
    WAS_SOON.set(start.elapsed() < SOON);
}

/// Whether the thread of an event has to stop calculating.
pub fn stops(slot: usize) -> &'static AtomicBool {
    &ground().stops[slot]
}

/// Puts a part of a file at an address, for ever.
fn map(file: i32, at: usize, size: usize, writes: bool) -> Result<(), String> {
    let rights = libc::PROT_READ | if writes { libc::PROT_WRITE } else { 0 };
    let kind = libc::MAP_SHARED | libc::MAP_FIXED_NOREPLACE | libc::MAP_NORESERVE;
    // SAFETY: only where there is nothing, or it fails.
    let there = unsafe { libc::mmap(at as *mut c_void, size, rights, kind, file, 0) };
    match there as usize == at {
        true => Ok(()),
        false => Err(failed()),
    }
}

/// Puts in this process what all share, before running programs.
pub fn join(section: HANDLE) -> Result<(), String> {
    map(section as i32, BASE, SIZE, true)?;
    let ground = ground();
    map(ground.store, STORE, STORE_SIZE, true)?;
    for &(file, at, size) in &ground.layers[..ground.count] {
        map(file, STORE + at, size, false)?;
    }
    READY.store(true, Ordering::Release);
    Ok(())
}

/// The file where a place after [`STORE`] is, and where in it.
pub fn file_of(place: u64) -> Option<(i32, i64)> {
    let ground = ground();
    if place < STORE_SIZE as u64 {
        return Some((ground.store, place.cast_signed()));
    }
    let all = &ground.layers[..ground.count];
    // They are one after another.
    let found = all.partition_point(|&(_, at, _)| at as u64 <= place);
    let &(file, at, size) = all.get(found.checked_sub(1)?)?;
    let from = place - at as u64;
    (from < size.next_multiple_of(4096) as u64).then_some((file, from.cast_signed()))
}

/// Whether this process has a file of the computer: all are copied instead.
pub fn has_file(_place: u64) -> bool {
    true
}

/// Makes a section of a file for the processes of a container, with its size.
pub fn section_for_all(path: &Path) -> std::io::Result<(usize, usize)> {
    let file = std::fs::File::open(path)?;
    let size = file.metadata()?.len() as usize;
    Ok((file.into_raw_fd() as usize, size))
}

/// Puts a file in the memory of this process alone, for ever, and returns its contents.
pub fn look_at((section, size): (usize, usize)) -> Result<&'static [u8], String> {
    if size == 0 {
        return Ok(&[]);
    }
    let (rights, kind) = (libc::PROT_READ, libc::MAP_PRIVATE);
    // SAFETY: the system chooses where, or it fails. Nobody changes the file nor takes it away.
    unsafe {
        let there = libc::mmap(std::ptr::null_mut(), size, rights, kind, section as i32, 0);
        if there == libc::MAP_FAILED {
            return Err(failed());
        }
        Ok(std::slice::from_raw_parts(there.cast(), size))
    }
}

/// Lets go of a section that this process does not need any more.
pub fn close_section((section, _): (usize, usize)) {
    // SAFETY: whoever calls this made it, and nobody else has it.
    drop(unsafe { std::fs::File::from_raw_fd(section as i32) });
}

/// Puts a file in the memory of all the processes, for ever, and returns its contents. Only
/// before there are any.
pub fn add_section((section, size): (usize, usize)) -> Result<&'static [u8], String> {
    if size == 0 {
        return Ok(&[]);
    }
    // SAFETY: nobody else uses it yet.
    let ground = unsafe { &mut (*shared()).ground };
    let at = ground.next_layer;
    let place = ground.layers.get_mut(ground.count);
    *place.ok_or("the image has too many layers")? = (section as i32, at, size);
    map(section as i32, STORE + at, size, false)?;
    ground.count += 1;
    ground.next_layer = (at + size).next_multiple_of(1 << 30);
    // SAFETY: just put there, and nothing changes the file.
    Ok(unsafe { std::slice::from_raw_parts((STORE + at) as *const u8, size) })
}

fn failed() -> String {
    let error = std::io::Error::last_os_error();
    format!("the memory of the container cannot be mapped: {error}")
}

/// Makes sure that this process has these bytes of the store. All of them have it all.
pub fn view_store(_bytes: Range<usize>) {}

/// Whether large files are apart. Here there would be nothing to win.
pub const HAS_LARGE: bool = false;

/// Gives memory to these bytes of the store.
pub fn fill_store(_bytes: Range<usize>) -> bool {
    true
}

/// What the processes of a container share from their start.
#[derive(Debug, Serialize, Deserialize)]
pub struct Handles {
    /// The state.
    pub section: usize,
    /// The pages of all the files.
    store: usize,
    /// The pipe that makes the supervisor look at its connections: where it waits, and where the
    /// programs write.
    port: [usize; 2],
}

/// Memory with that size at most, that takes nothing until it is used.
fn memory(size: usize) -> std::io::Result<OwnedFd> {
    // SAFETY: the name is a text, and the new file is only of this.
    unsafe {
        let file = libc::memfd_create(c"silobox".as_ptr(), libc::MFD_CLOEXEC);
        if file < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let file = OwnedFd::from_raw_fd(file);
        match libc::ftruncate(file.as_raw_fd(), size as i64) {
            0 => Ok(file),
            _ => Err(std::io::Error::last_os_error()),
        }
    }
}

impl Handles {
    /// For a new container.
    pub fn new() -> Result<Self, String> {
        let bad = |e| format!("the memory of the container cannot be made: {e}");
        let (from, to) = wire::pipe().map_err(bad)?;
        for end in [&from, &to] {
            // SAFETY: only changes how they are used.
            unsafe { libc::fcntl(end.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        }
        Ok(Self {
            section: memory(SIZE).map_err(bad)?.into_raw_fd() as usize,
            store: memory(STORE_SIZE).map_err(bad)?.into_raw_fd() as usize,
            port: [from.into_raw_fd() as usize, to.into_raw_fd() as usize],
        })
    }

    /// All of them.
    pub fn all(&self) -> Vec<HANDLE> {
        vec![self.section, self.store, self.port[0], self.port[1]]
    }
}

/// Makes the state of a new container, in the first of its processes.
pub fn start(handles: &Handles) -> Result<(), String> {
    map(handles.section as i32, BASE, SIZE, true)?;
    map(handles.store as i32, STORE, STORE_SIZE, true)?;
    PORT.store(handles.port[0] as i32, Ordering::Relaxed);
    // SAFETY: nobody else has the memory yet.
    unsafe {
        begin(Ground {
            events: [const { AtomicU32::new(0) }; EVENTS],
            stops: [const { AtomicBool::new(false) }; EVENTS],
            store: handles.store as i32,
            port: handles.port[1] as i32,
            layers: [(-1, 0, 0); LAYERS],
            count: 0,
            next_layer: FIRST_LAYER,
        });
    }
    Ok(())
}
