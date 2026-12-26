//! What [`shared`](super) takes from macOS: memory that the first of the processes of a container
//! gives to the others, and words to wait on.

use std::ffi::c_void;
use std::ops::Range;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::{EVENTS, READY, SIZE, begin, shared};
use crate::data::STORE_SIZE;
use crate::ports::{self, Right};
use crate::wire::{self, HANDLE};

/// Where the state is. macOS puts nothing of its own from there up to what `malloc` uses for what
/// is small.
pub const BASE: usize = 0x3000_0000_0000;
/// Where every process has all the pages of the files.
pub const STORE: usize = 0x3400_0000_0000;
/// Where they start, after [`STORE`].
const FIRST_LAYER: usize = 1 << 40;

/// What the state has of macOS.
pub struct Ground {
    events: [AtomicU32; EVENTS],
    /// The threads that have to stop calculating, by their events.
    stops: [AtomicBool; EVENTS],
    /// Where the next layer goes, after [`STORE`].
    next_layer: usize,
}

fn ground() -> &'static Ground {
    // SAFETY: it is there from `start` on, and what changes later are atomics.
    unsafe { &(*shared()).ground }
}

unsafe extern "C" {
    fn __ulock_wait2(kind: u32, at: *const c_void, value: u64, time: u64, value2: u64) -> i32;
    fn __ulock_wake(kind: u32, at: *const c_void, value: u64) -> i32;
    fn mach_make_memory_entry_64(
        task: Right,
        size: *mut u64,
        at: u64,
        rights: i32,
        entry: *mut Right,
        parent: Right,
    ) -> i32;
    #[allow(clippy::too_many_arguments, reason = "it is of macOS")]
    fn mach_vm_map(
        task: Right,
        at: *mut u64,
        size: u64,
        mask: u64,
        flags: i32,
        entry: Right,
        offset: u64,
        copy: i32,
        rights: i32,
        most: i32,
        inherit: u32,
    ) -> i32;
}

/// `UL_COMPARE_AND_WAIT_SHARED`, and not to touch `errno`.
const WORD: u32 = 3 | 0x0100_0000;

/// Waits for a word to have another value, for some nanoseconds at most, or for ever with 0. It may
/// also come back for no reason. `false` if the time is over.
fn wait_word(word: &AtomicU32, value: u32, time: u64) -> bool {
    // SAFETY: the word is there while this waits.
    let done = unsafe { __ulock_wait2(WORD, word.as_ptr().cast(), value.into(), time, 0) };
    done != -libc::ETIMEDOUT
}

fn wake_word(word: &AtomicU32) {
    // SAFETY: only takes the address.
    unsafe { __ulock_wake(WORD, word.as_ptr().cast(), 0) };
}

/// Gives memory to a part of the state. All of it is there since the start.
pub fn commit(_at: usize, _size: usize) -> bool {
    true
}

/// Waits for the lock to change, for some milliseconds at most. `false` if it did not.
pub fn wait_for_lock(lock: &AtomicU32, longest: u32) -> bool {
    wait_word(lock, 2, u64::from(longest) * 1_000_000)
}

/// Wakes one of those that wait for the lock.
pub fn tell_lock(lock: &AtomicU32) {
    wake_word(lock);
}

/// Whether a process has ended.
pub fn is_over(process: u32) -> bool {
    // SAFETY: zeros are right for a structure of numbers, and it says how much room there is.
    unsafe {
        let mut facts: libc::proc_bsdshortinfo = std::mem::zeroed();
        let size = size_of_val(&facts) as i32;
        let to = (&raw mut facts).cast();
        let what = libc::PROC_PIDT_SHORTBSDINFO;
        // It does not find the ones that have ended, also if nobody has waited for them yet.
        libc::proc_pidinfo(process.cast_signed(), what, 0, to, size) <= 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }
}

/// The ends of the pipe that makes the supervisor look at its connections.
static PORT: [AtomicI32; 2] = [const { AtomicI32::new(-1) }; 2];

/// Where the supervisor waits for that.
pub fn port() -> i32 {
    PORT[0].load(Ordering::Relaxed)
}

/// What the programs keep open: the other end.
pub fn port_to() -> i32 {
    PORT[1].load(Ordering::Relaxed)
}

/// Closes all that this process has open, but for that and where to tell mistakes: the programs
/// have nothing of the supervisor.
fn leave_files() {
    // SAFETY: takes no pointers. Nothing here uses them any more.
    unsafe {
        let most = libc::getdtablesize();
        for file in (3..most).filter(|&f| f != port_to()) {
            libc::close(file);
        }
    }
}

/// Makes the supervisor look at its connections.
pub fn post() {
    // SAFETY: a byte that is there. If it is full, there is something to look at already.
    unsafe { libc::write(port_to(), [1_u8].as_ptr().cast(), 1) };
}

/// Wakes the thread of an event.
pub fn wake(slot: usize) {
    let event = &ground().events[slot];
    if event.swap(1, Ordering::SeqCst) == 0 {
        wake_word(event);
    }
}

/// Waits for an event, for some time at most. It may come back before for no reason.
pub fn wait_event(slot: usize, longest: Option<Duration>) {
    let event = &ground().events[slot];
    if event.swap(0, Ordering::SeqCst) != 0 {
        return;
    }
    // 0 is for ever.
    let time = longest.map_or(0, |t| u64::try_from(t.as_nanos()).unwrap_or(0).max(1));
    wait_word(event, 0, time);
    event.store(0, Ordering::SeqCst);
}

/// Whether the thread of an event has to stop calculating.
pub fn stops(slot: usize) -> &'static AtomicBool {
    &ground().stops[slot]
}

/// Lets the other processes have some memory of this one, at the same addresses.
fn offer(at: usize, size: usize, rights: i32) -> Result<(), String> {
    /// `MAP_MEM_VM_SHARE`: whatever it is made of.
    const ALL_OF_IT: i32 = 0x40_0000;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let size = size.next_multiple_of(crate::memory::PAGE as usize) as u64;
    let (mut found, mut entry) = (size, 0);
    // SAFETY: the memory is there, and there is room for what it tells.
    let result = unsafe {
        let me = ports::own();
        mach_make_memory_entry_64(me, &mut found, at as u64, rights | ALL_OF_IT, &mut entry, 0)
    };
    if result != 0 || found < size {
        return Err(format!("macOS does not share the memory: {result}"));
    }
    // In the tests there is nobody to give it to.
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    ports::keep(number, entry, [at as u64, size | rights as u64]);
    ports::drop_right(entry);
    Ok(())
}

/// Puts in this process what the first one has offered, before running programs.
pub fn join(port: HANDLE) -> Result<(), String> {
    /// `VM_FLAGS_FIXED` and `VM_FLAGS_OVERWRITE`
    const HERE: i32 = 0x4000;
    /// `VM_INHERIT_NONE`
    const FOR_NOBODY: u32 = 2;
    PORT[1].store(port as i32, Ordering::Relaxed);
    leave_files();
    for number in 0.. {
        let Some((entry, [at, size])) = ports::ask(number) else {
            if number == 0 {
                return Err("the memory of the container is not there".into());
            }
            break;
        };
        let (rights, mut to) = ((size & 7) as i32, at);
        let size = size & !7;
        // SAFETY: nobody has those addresses here, as nobody had them there.
        let result = unsafe {
            let me = ports::own();
            let same = 0;
            mach_vm_map(
                me, &mut to, size, 0, HERE, entry, 0, same, rights, rights, FOR_NOBODY,
            )
        };
        ports::drop_right(entry);
        if result != 0 {
            return Err(format!(
                "the memory of the container cannot be mapped: {result}"
            ));
        }
    }
    // For the others to be able to put things in it.
    READY.store(true, Ordering::Release);
    Ok(())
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

/// Puts a file in the memory of all the processes, for ever, and returns its contents. Only
/// before there are any.
pub fn add_section((section, size): (usize, usize)) -> Result<&'static [u8], String> {
    // SAFETY: whoever gave it does not use it any more.
    let file = unsafe { std::fs::File::from_raw_fd(section as i32) };
    // SAFETY: nobody else uses it yet.
    let next = unsafe { &mut (*shared()).ground.next_layer };
    let at = STORE + *next;
    *next = (*next + size).next_multiple_of(1 << 30);
    if size == 0 {
        return Ok(&[]);
    }
    let rights = libc::PROT_READ;
    let kind = libc::MAP_PRIVATE | libc::MAP_FIXED;
    // SAFETY: at addresses that nobody has, and nothing changes the file.
    unsafe {
        let there = libc::mmap(at as *mut c_void, size, rights, kind, file.as_raw_fd(), 0);
        if there == libc::MAP_FAILED {
            return Err(failed());
        }
        offer(at, size, rights)?;
        Ok(std::slice::from_raw_parts(at as *const u8, size))
    }
}

fn failed() -> String {
    let error = std::io::Error::last_os_error();
    format!("the memory of the container cannot be mapped: {error}")
}

/// Makes sure that this process has these bytes of the store. All of them have it all.
pub fn view_store(_bytes: Range<usize>) {}

/// Gives memory to these bytes of the store.
pub fn fill_store(_bytes: Range<usize>) -> bool {
    true
}

/// What the processes of a container share from their start: a pipe that makes the supervisor look
/// at its connections. The memory comes in [another way](ports).
#[derive(Debug, Serialize, Deserialize)]
pub struct Handles {
    /// Where the programs write.
    pub section: usize,
    /// Where the supervisor waits.
    port: usize,
}

impl Handles {
    /// For a new container.
    pub fn new() -> Result<Self, String> {
        let (from, to) = wire::pipe().map_err(|e| format!("no pipe can be made: {e}"))?;
        Ok(Self {
            section: to.into_raw_fd() as usize,
            port: from.into_raw_fd() as usize,
        })
    }

    /// All of them.
    pub fn all(&self) -> Vec<HANDLE> {
        vec![self.section, self.port]
    }
}

/// Memory that the processes of the container will share.
fn share(at: usize, size: usize) -> Result<(), String> {
    let rights = libc::PROT_READ | libc::PROT_WRITE;
    let kind = libc::MAP_SHARED | libc::MAP_ANON | libc::MAP_FIXED;
    // SAFETY: at addresses that nobody has.
    let there = unsafe { libc::mmap(at as *mut c_void, size, rights, kind, -1, 0) };
    if there == libc::MAP_FAILED {
        return Err(failed());
    }
    offer(at, size, rights)
}

/// Makes the state of a new container, in the first of its processes.
pub fn start(handles: &Handles) -> Result<(), String> {
    share(BASE, SIZE)?;
    share(STORE, STORE_SIZE)?;
    for (end, place) in [handles.port, handles.section].into_iter().zip(&PORT) {
        let end = end as i32;
        // SAFETY: only changes how they are used.
        unsafe {
            libc::fcntl(end, libc::F_SETFL, libc::O_NONBLOCK);
            libc::fcntl(end, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        place.store(end, Ordering::Relaxed);
    }
    // SAFETY: nobody else has the memory yet.
    unsafe {
        begin(Ground {
            events: [const { AtomicU32::new(0) }; EVENTS],
            stops: [const { AtomicBool::new(false) }; EVENTS],
            next_layer: FIRST_LAYER,
        });
    }
    Ok(())
}
