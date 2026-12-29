//! Looks at the threads of the container from outside. Only their registers at the last call are seen:
//! Linux tells the others to nobody that has no right to look at the process.

use std::ops::Range;

use silobox_profile::{Registers, call_name};

use super::View;
use crate::kernel::{Process, Slot, Thread};
use crate::processes::body::Other;
use crate::thread;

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

/// A thread that is looked at.
pub struct Probe {
    process: Other,
    known: Known,
}

impl Probe {
    pub fn open(known: &Known) -> Option<Self> {
        let process = Other::new(Some((0, known.process))).ok()?;
        (known.block != 0).then(|| Self {
            process,
            known: known.clone(),
        })
    }

    /// The time that the thread has run, in microseconds.
    pub fn used(&self) -> u64 {
        crate::usage::of_other(self.known.handle).as_micros() as u64
    }

    fn word(&self, at: u64) -> u64 {
        let mut word = [0; 8];
        let _ = self.process.read(at, &mut word);
        u64::from_le_bytes(word)
    }

    /// Sees where the thread is and copies its stack. `room` tells how much there is from an address of
    /// the program on.
    pub fn look(&self, stack: &mut [u8], room: impl Fn(u64) -> u64) -> Option<View> {
        let [at, end, frame, number] = thread::places().map(|p| self.word(self.known.block + p as u64));
        let most = stack.len().min(room(end) as usize);
        let is_read = self.process.read(end, &mut stack[..most]).is_ok();
        Some(View {
            registers: Registers {
                at,
                stack: end,
                frame,
                link: 0,
            },
            size: if is_read { most } else { 0 },
            inside: Some(call_name(number)),
        })
    }

    /// Where the program would be if this engine had not moved some of its instructions: there.
    #[expect(clippy::unused_self, reason = "as in Windows")]
    pub fn real(&self, at: u64, _is_ours: impl Fn(u64) -> bool) -> u64 {
        at
    }
}
