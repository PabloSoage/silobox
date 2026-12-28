//! With the counters of Linux: it writes in some memory where each thread is, so many times per second
//! of the time that it uses, and nobody stops.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use silobox_profile::{Counter, Registers};

use super::{Looker, STACK, Sample, list_time};

/// What Linux wants to know of a counter, as it was in 4.1.
#[repr(C)]
#[derive(Debug, Default)]
struct Wanted {
    kind: u32,
    size: u32,
    which: u64,
    rate: u64,
    sample: u64,
    read: u64,
    flags: u64,
    wake: u32,
    stop: u32,
    more: [u64; 2],
    branches: u64,
    registers: u64,
    stack: u32,
    clock: i32,
    registers_inside: u64,
    mark: u32,
    deepest: u16,
    rest: u16,
}

const SOFTWARE: u32 = 1;
/// The time that the thread runs.
const TASK_CLOCK: u64 = 1;

// What each sample has, in the order in which Linux writes it.
const PLACE: u64 = 1;
const TIME: u64 = 1 << 2;
const REGISTERS: u64 = 1 << 12;
const USER_STACK: u64 = 1 << 13;

// The flags.
const NOT_KERNEL: u64 = 1 << 5;
const NOT_VIRTUAL: u64 = 1 << 6;
const IS_RATE: u64 = 1 << 10;
const OWN_CLOCK: u64 = 1 << 25;

/// Which registers: the frame, the stack, where it is, and in ARM where it goes back to. In the order
/// of Linux.
#[cfg(target_arch = "x86_64")]
const WHICH: u64 = 1 << 6 | 1 << 7 | 1 << 8;
#[cfg(target_arch = "aarch64")]
const WHICH: u64 = 1 << 29 | 1 << 30 | 1 << 31 | 1 << 32;
const COUNT: usize = WHICH.count_ones() as usize;

/// The memory where the samples of a thread go, in pages: a power of two, besides the first one. In
/// total there cannot be more than half a megabyte for each processor.
const PAGES: usize = 64;
/// How often samples are taken from there.
const PAUSE: Duration = Duration::from_millis(5);

fn open(thread: i32, rate: u32, kernel: bool) -> io::Result<OwnedFd> {
    let not = if kernel { 0 } else { NOT_KERNEL };
    let wanted = Wanted {
        kind: SOFTWARE,
        size: size_of::<Wanted>() as u32,
        which: TASK_CLOCK,
        rate: rate.into(),
        sample: PLACE | TIME | REGISTERS | USER_STACK,
        flags: not | NOT_VIRTUAL | IS_RATE | OWN_CLOCK,
        registers: WHICH,
        stack: STACK as u32,
        clock: libc::CLOCK_MONOTONIC,
        ..Wanted::default()
    };
    ask(&wanted, thread)
}

fn ask(wanted: &Wanted, thread: i32) -> io::Result<OwnedFd> {
    const CLOSE: libc::c_ulong = 8;
    // SAFETY: the structure says its size, and lives while Linux reads it. What comes is new.
    unsafe {
        let wanted = std::ptr::from_ref(wanted);
        let made = libc::syscall(libc::SYS_perf_event_open, wanted, thread, -1, -1, CLOSE);
        if made < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(made as i32))
    }
}
/// What the processor counts, with its number for Linux.
const COUNTERS: [(u64, Counter); 6] = [
    (0, Counter::Cycles),
    (1, Counter::Instructions),
    (2, Counter::CacheUses),
    (3, Counter::CacheMisses),
    (4, Counter::Branches),
    (5, Counter::BranchMisses),
];

/// The counters of a thread, as many as there are.
fn counters(thread: i32, kernel: bool) -> Vec<(Counter, File)> {
    const HARDWARE: u32 = 0;
    /// For how long it was wanted, and for how long it was there, as there may not be for all.
    const TIMES: u64 = 3;
    let not = if kernel { 0 } else { NOT_KERNEL };
    let all = COUNTERS.iter().filter_map(|&(which, counter)| {
        let wanted = Wanted {
            kind: HARDWARE,
            size: size_of::<Wanted>() as u32,
            which,
            read: TIMES,
            flags: not | NOT_VIRTUAL,
            ..Wanted::default()
        };
        Some((counter, ask(&wanted, thread).ok()?.into()))
    });
    all.collect()
}

/// Notes what they have. Returns whether some had to take turns.
fn count(it: &mut Looker, all: Vec<(Counter, File)>) -> bool {
    let mut shared = false;
    for (counter, mut file) in all {
        let mut bytes = [0; 24];
        if file.read(&mut bytes).is_ok_and(|n| n == bytes.len()) {
            let word = |i: usize| {
                bytes[i * 8..]
                    .first_chunk()
                    .map_or(0, |b| u64::from_ne_bytes(*b))
            };
            let (value, wanted, had) = (word(0), word(1), word(2));
            shared |= had < wanted;
            if had > 0 {
                let value = value as f64 * wanted as f64 / had as f64;
                it.collector.add_counter(counter, value as u64);
            }
        }
    }
    shared
}

/// Whether Linux lets this be used, and if so whether also for what it does itself for the program.
pub fn may(process: i32) -> io::Result<bool> {
    open(process, 1, true)
        .map(|_| true)
        .or_else(|_| open(process, 1, false).map(|_| false))
}

/// The memory where the samples of a thread go.
struct Ring {
    start: *mut u8,
    size: usize,
    _counter: File,
}

impl Ring {
    fn new(counter: OwnedFd) -> io::Result<Self> {
        // SAFETY: takes a number.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let mut pages = (PAGES * 4096 / page).max(1);
        loop {
            let size = (pages + 1) * page;
            // SAFETY: new memory, that nobody else has, and only this one takes away.
            let start = unsafe {
                libc::mmap(
                    null_mut(),
                    size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    counter.as_raw_fd(),
                    0,
                )
            };
            if start != libc::MAP_FAILED {
                return Ok(Self {
                    start: start.cast(),
                    size,
                    _counter: counter.into(),
                });
            }
            // One sample has to fit.
            pages /= 2;
            if pages * page < STACK * 2 {
                return Err(io::Error::last_os_error());
            }
        }
    }

    fn number(&self, at: usize) -> &AtomicU64 {
        // SAFETY: that is in the first page, where Linux keeps these numbers, and they are aligned.
        unsafe { AtomicU64::from_ptr(self.start.add(at).cast()) }
    }

    /// Gives each thing that Linux has written, with its kind, and leaves room for more.
    fn take(&self, buffer: &mut Vec<u8>, mut to: impl FnMut(u32, &[u8])) {
        const HEAD: usize = 1024;
        const TAIL: usize = 1032;
        const START: usize = 1040;
        let head = self.number(HEAD).load(Ordering::Acquire);
        let mut tail = self.number(TAIL).load(Ordering::Relaxed);
        // Linux before 4.1 does not tell it.
        let start = match self.number(START).load(Ordering::Relaxed) as usize {
            0 => 4096,
            start => start,
        };
        let room = self.size - start;
        let copy = |from: u64, to: &mut [u8]| {
            let from = from as usize % room;
            let first = to.len().min(room - from);
            // SAFETY: Linux does not write there until the tail moves, and it does not go out.
            unsafe {
                let start = self.start.add(start);
                std::ptr::copy_nonoverlapping(start.add(from), to.as_mut_ptr(), first);
                std::ptr::copy_nonoverlapping(start, to.as_mut_ptr().add(first), to.len() - first);
            }
        };
        while tail + 8 <= head {
            let mut about = [0; 8];
            copy(tail, &mut about);
            let kind = u32::from_ne_bytes([about[0], about[1], about[2], about[3]]);
            let size = usize::from(u16::from_ne_bytes([about[6], about[7]]));
            if size < 8 || size > room {
                break;
            }
            buffer.resize(size - 8, 0);
            copy(tail + 8, buffer);
            to(kind, buffer);
            tail += size as u64;
        }
        self.number(TAIL).store(tail, Ordering::Release);
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        // SAFETY: nobody else has it.
        unsafe { libc::munmap(self.start.cast(), self.size) };
    }
}

/// A sample as Linux writes it.
fn read<'a>(bytes: &'a [u8], began: u64) -> Option<Sample<'a>> {
    let word = |i: usize| Some(u64::from_ne_bytes(*bytes.get(i * 8..)?.first_chunk()?));
    /// The first address of Linux itself.
    const KERNEL: u64 = 1 << 63;
    let (at, time, kind) = (word(0)?, word(1)?, word(2)?);
    if kind == 0 {
        // It is something of Linux, and not of a program.
        return None;
    }
    let mut own = [0; COUNT];
    for (i, one) in own.iter_mut().enumerate() {
        *one = word(3 + i)?;
    }
    #[cfg(target_arch = "x86_64")]
    let [frame, stack, place] = own;
    #[cfg(target_arch = "x86_64")]
    let link = 0;
    #[cfg(target_arch = "aarch64")]
    let [frame, link, stack, place] = own;
    let size = word(3 + COUNT)? as usize;
    let start = (4 + COUNT) * 8;
    let copied = bytes.get(start..start.checked_add(size)?)?;
    // How much of it is right goes after it.
    let good = if size == 0 {
        0
    } else {
        word(4 + COUNT + size / 8)? as usize
    };
    Some(Sample {
        registers: Registers {
            at: place,
            stack,
            frame,
            link,
        },
        stack: &copied[..good.min(size)],
        inside: (at >= KERNEL).then_some("[system call]"),
        moment: time.saturating_sub(began) / 1000,
    })
}

fn clock() -> u64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the structure can be written.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

/// Looks for as long as `goes_on` says so.
pub fn look(it: &mut Looker, rate: u32, kernel: bool, goes_on: impl Fn() -> bool) {
    const SAMPLE: u32 = 9;
    const LOST: u32 = 2;
    let mut rings: BTreeMap<i32, Ring> = BTreeMap::new();
    let (mut counted, mut shared) = (BTreeMap::new(), false);
    let mut buffer = Vec::new();
    let (began, every) = (clock(), list_time());
    let mut listed = None::<Instant>;
    let (mut lost, mut refused) = (0, false);
    let mut is_last = false;
    if !kernel {
        it.collector.note(
            "Linux only tells here what programs do themselves, and not what it does for them",
        );
    }
    while !is_last {
        is_last = !goes_on();
        let mut gone = Vec::new();
        if listed.is_none_or(|t| t.elapsed() >= every) {
            listed = Some(Instant::now());
            it.list(
                |thread| {
                    counted.insert(thread, counters(thread, kernel));
                    let ring = open(thread, rate, kernel).and_then(Ring::new);
                    refused |= ring
                        .as_ref()
                        .is_err_and(|e| e.raw_os_error() != Some(libc::ESRCH));
                    // It is known all the same, for the time that it uses.
                    ring.map(|ring| rings.insert(thread, ring)).is_ok() || refused
                },
                |thread| gone.push(thread),
            );
        }
        for (&thread, ring) in &rings {
            ring.take(&mut buffer, |kind, bytes| match kind {
                SAMPLE => {
                    if let Some(sample) = read(bytes, began) {
                        it.take(thread, &sample);
                    }
                }
                LOST => {
                    let count = bytes.get(8..).and_then(|b| b.first_chunk());
                    lost += count.map_or(0, |c| u64::from_ne_bytes(*c));
                }
                _ => {}
            });
        }
        for thread in gone {
            rings.remove(&thread);
            let own = counted.remove(&thread).unwrap_or_default();
            shared |= count(it, own);
        }
        if !is_last {
            std::thread::sleep(PAUSE);
        }
    }
    for own in counted.into_values() {
        shared |= count(it, own);
    }
    if shared {
        it.collector
            .note("the processor cannot count everything at once, so its counters are estimates");
    }
    if it.is_many(lost, rate) {
        it.collector
            .note(&format!("{lost} samples were lost: a lower -r is needed"));
    }
    if refused {
        it.collector
            .note("Linux did not have memory for the samples of all the threads");
    }
}
