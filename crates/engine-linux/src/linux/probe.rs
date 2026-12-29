//! Looks at the threads of the container from outside. Linux tells their registers to
//! nobody that has no right to look at the process, so each leaves a sample when it is asked to, and
//! what is seen here is where it was the time before.

use std::cell::{Cell, RefCell};
use std::ops::Range;

use silobox_profile::{Registers, call_name};

use super::View;
use crate::kernel::{Process, Slot, Thread};
use crate::processes::body::Other;
use crate::thread::{self, Sample};

/// Where a thread is.
#[derive(Clone, PartialEq, Eq)]
pub struct Known {
    process: u32,
    handle: usize,
    block: u64,
}

impl Known {
    pub fn of(slot: &Slot, _process: &Process, thread: &Thread) -> Self {
        Self {
            process: slot.process,
            handle: thread.handle,
            block: thread.block,
        }
    }
}

/// How fast what [`Probe::used`] counts goes: it is time.
pub struct Clock;

impl Clock {
    pub fn start() -> Self {
        Self
    }

    /// So much, in microseconds.
    #[expect(clippy::unused_self, reason = "as in Windows")]
    pub fn micros(&self, used: u64) -> u64 {
        used
    }
}

/// Where the code that tells the time to programs is: it is of Linux.
pub fn clock_code() -> Option<Range<u64>> {
    None
}

/// The most of a stack that is taken.
const MOST: usize = 64 << 10;

/// A thread that is looked at.
pub struct Probe {
    process: Other,
    known: Known,
    /// What the process had used when the thread was last asked.
    asked: Cell<u64>,
    /// The last sample that was seen with its stack, and what it had used then.
    seen: Cell<Option<Sample>>,
    stack: RefCell<Vec<u8>>,
    last: Cell<Option<u64>>,
    used: Cell<u64>,
}

/// What has no pointers nor holes, for its bytes to be written from outside.
fn read(process: &Other, block: u64) -> Option<Sample> {
    let mut words = [0_u64; size_of::<Sample>() / 8];
    let mut bytes = [0; size_of::<Sample>()];
    process.read(thread::sample_of(block), &mut bytes).ok()?;
    for (word, bytes) in words.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*bytes);
    }
    let [first, used, at, stack, frame, called, size] = words;
    Some(Sample {
        count: first as u32,
        is_inside: (first >> 32) as u32,
        used,
        at,
        stack,
        frame,
        called,
        size,
    })
}

impl Probe {
    pub fn open(known: &Known) -> Option<Self> {
        let process = Other::new(Some((0, known.process))).ok()?;
        (known.block != 0).then(|| Self {
            process,
            known: known.clone(),
            asked: Cell::new(0),
            seen: Cell::new(None),
            stack: RefCell::default(),
            last: Cell::new(None),
            used: Cell::new(0),
        })
    }

    /// The time that the thread has run since the first sample, in microseconds. Asks for the next one.
    pub fn used(&self) -> u64 {
        /// What it takes to leave the samples is not of the program.
        const LITTLE: u64 = 50;
        if self.take() {
            let used = self.seen.get().map_or(0, |s| s.used);
            let more = used.saturating_sub(self.last.replace(Some(used)).unwrap_or(used));
            if more > LITTLE / 2 {
                self.used.set(self.used.get() + more);
            }
        }
        let all = crate::usage::of_process(self.known.process)
            .all()
            .as_micros() as u64;
        if all.saturating_sub(self.asked.get()) > LITTLE {
            self.asked.set(all);
            thread::ask_to_look(self.known.process, self.known.handle);
        }
        self.used.get()
    }

    /// Takes the last sample, if it is another one.
    fn take(&self) -> bool {
        let Some(sample) = read(&self.process, self.known.block) else {
            return false;
        };
        if sample.count % 2 != 0 || self.seen.get().map_or(0, |s| s.count) == sample.count {
            return false;
        }
        let mut stack = self.stack.borrow_mut();
        stack.resize((sample.size as usize).min(MOST), 0);
        let from = thread::sample_of(self.known.block) + size_of::<Sample>() as u64;
        if self.process.read(from, &mut stack).is_err() {
            stack.clear();
        }
        // If it was leaving another one, this is of neither.
        let after = read(&self.process, self.known.block);
        let is_whole = after.is_some_and(|a| a.count == sample.count);
        if is_whole {
            self.seen.set(Some(sample));
        }
        is_whole
    }

    /// Where the thread was in the last sample, and its stack.
    pub fn look(&self, stack: &mut [u8], _room: impl Fn(u64) -> u64) -> Option<View> {
        let sample = self.seen.get()?;
        let copied = self.stack.borrow();
        let size = stack.len().min(copied.len());
        stack[..size].copy_from_slice(&copied[..size]);
        Some(View {
            registers: Registers {
                at: sample.at,
                stack: sample.stack,
                frame: sample.frame,
                link: 0,
            },
            size,
            inside: (sample.is_inside != 0).then(|| call_name(sample.called)),
        })
    }

    /// Where the program would be if this engine had not moved some of its instructions: there.
    #[expect(clippy::unused_self, reason = "as in Windows")]
    pub fn real(&self, at: u64, _is_ours: impl Fn(u64) -> bool) -> u64 {
        at
    }
}

/// The same for the process that asks.
pub fn real_here(at: u64, _is_ours: impl Fn(u64) -> bool) -> u64 {
    at
}
