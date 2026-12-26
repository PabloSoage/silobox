//! The processes and the threads of macOS that run those of Linux.

use std::time::Instant;

use super::{LENT, MANY};
use std::sync::atomic::Ordering;

use crate::errno::Errno;
use crate::futex;
use crate::kernel::{End, Job, Kernel, Process, Thread};
use crate::memory::{Memory, Snapshot};
use crate::shared::{self, kernel};
use crate::thread::{self, Block, Registers};
use crate::worker;

/// Takes back what this thread had of macOS: nothing.
pub fn close() {}

/// Makes another thread of this process use only some processors. macOS chooses them itself.
pub fn keep_to(_thread: usize, _which: u64) {}

/// The same for this one.
pub fn use_processors(_which: Option<u64>) {}

/// Makes a thread look at its signals, if it is where it can be stopped, which only it knows.
pub fn interrupt((_, process): (usize, u32), known: &Thread, _may: impl Fn(u64) -> bool) -> bool {
    thread::interrupt(process, known.event)
}

/// A process whose memory is read or written: only this one, as macOS wants more rights for
/// others.
pub struct Other;

impl Other {
    /// The one in a slot, or this one.
    pub fn new(which: Option<(usize, u32)>) -> Result<Self, Errno> {
        which.map_or(Ok(Self), |_| Err(Errno::PERM))
    }

    /// Reads what is at an address, which has to be of its program.
    pub fn read(&self, at: u64, bytes: &mut [u8]) -> Result<(), Errno> {
        // SAFETY: whoever calls this knows that the program has it.
        unsafe { std::ptr::copy(at as *const u8, bytes.as_mut_ptr(), bytes.len()) };
        Ok(())
    }

    /// Writes at an address, which has to be of its program.
    pub fn write(&self, at: u64, bytes: &[u8]) -> Result<(), Errno> {
        // SAFETY: as in `read`.
        unsafe { std::ptr::copy(bytes.as_ptr(), at as *mut u8, bytes.len()) };
        Ok(())
    }
}

/// How the others call this thread.
pub fn handle() -> usize {
    thread::port() as usize
}

/// Waits for an event, or until the time comes.
pub fn sleep_until(event: usize, until: Option<Instant>) {
    let left = until.map(|u| u.saturating_duration_since(Instant::now()));
    if left.is_none_or(|l| !l.is_zero()) {
        shared::wait_event(event, left);
    }
}

/// Stops the other threads of this process. They cannot change what is shared any more, so what
/// they do does not matter.
pub fn stop_others(_process: &mut Process) -> Vec<usize> {
    Vec::new()
}

/// Ends this process of macOS, when it had several threads. Needs [`shared::be_the_last`] before.
pub fn vanish() -> ! {
    worker::end()
}

/// What a child needs to start.
pub struct Made {
    /// Its slot.
    pub slot: usize,
    /// Its memory.
    pub memory: Memory,
    /// What it still has to put there: nothing.
    pub snapshot: Option<Box<Snapshot>>,
}

/// Gets ready for a child, with the memory of this process.
pub fn make(_block: &Block) -> Result<Made, Errno> {
    let slot = super::take_worker()?;
    let memory = kernel(|k| super::me(k, |p| p.memory.clone()));
    Ok(Made {
        slot,
        memory,
        snapshot: None,
    })
}

fn fork() -> i32 {
    // SAFETY: the child only goes on with what is of this thread, and what could be in the middle
    // of a change in others is held.
    unsafe { libc::fork() }
}

/// Makes the child start, and tells whether this is the child.
pub fn go(
    slot: usize,
    child: u32,
    (registers, _): (&Registers, u64),
    _memory: Option<Box<Snapshot>>,
    number: Option<u64>,
) -> bool {
    let several = super::has_several();
    // What other threads may be changing now.
    let held = several.then(futex::hold);
    let process = if several {
        shared::fork_with(|k| {
            // It may have changed since the child got it.
            let memory = super::me(k, |p| p.memory.clone());
            if let Some(new) = k.processes.get_mut(&child) {
                new.memory = memory;
            }
            fork()
        })
    } else {
        fork()
    };
    if process == 0 {
        MANY.store(false, Ordering::Relaxed);
        shared::be_child();
        if let Some(held) = held {
            held.forget();
        }
        LENT.with_borrow_mut(Vec::clear);
        super::set_slot(slot);
        super::set_current(child);
        thread::be_child();
        worker::be_first();
        let me = std::process::id();
        kernel(|k| {
            take_slot(k, slot, child, me);
            if let Some(new) = k.processes.get_mut(&child) {
                new.usage.begin();
                if let Some(place) = number {
                    let _ = new.memory.put(place, &child.to_le_bytes());
                }
            }
        });
        if !super::begin(0, registers.stack()) {
            worker::end();
        }
        return true;
    }
    drop(held);
    kernel(|k| {
        if process > 0 {
            take_slot(k, slot, child, process.cast_unsigned());
        } else {
            k.slots[slot].taken = false;
            k.idle.push(slot);
            k.end(child, End::Signal(9));
        }
    });
    false
}

/// Notes which process of macOS runs one of Linux, if it is still there.
pub fn take_slot(k: &mut Kernel, slot: usize, number: u32, process: u32) {
    let there = k.processes.get(&number);
    if there.is_some_and(|p| p.slot == slot && p.ended.is_none()) {
        k.slots[slot].process = process;
    }
}

/// Makes another process of macOS run a program as this process of Linux, and tells whether this
/// is that one, which here never is: a small one makes it, quicker than this one could.
pub fn run_there(
    slot: usize,
    number: u32,
    path: &str,
    arguments: &[String],
    environment: &[String],
) -> bool {
    kernel(|k| {
        let job = Job::Exec {
            path: path.to_owned(),
            arguments: arguments.to_vec(),
            environment: environment.to_vec(),
        };
        k.slots[slot].job = Some((number, job));
    });
    set_off(slot);
    false
}

/// Makes sure that somebody takes care of the exceptions of this process, which is not needed.
pub fn be_watched() {}

/// Ends a process of macOS, and waits for it: until it is over, it could still take the lock, and
/// nobody would have it again. With the lock.
pub fn end(_slot: usize, process: u32) -> bool {
    if process == 0 {
        return false;
    }
    // SAFETY: takes no pointers.
    unsafe { libc::kill(process.cast_signed(), libc::SIGKILL) };
    while !shared::is_over(process) {
        std::thread::yield_now();
    }
    true
}

/// Makes somebody see what there is to do in a slot.
pub fn set_off(_slot: usize) {
    shared::wake(worker::MAKER);
}
