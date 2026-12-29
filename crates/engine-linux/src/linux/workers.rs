//! The processes of Linux that run the programs of a container. The guard starts the first one, and
//! all the others are copies that it makes of itself, or that programs make when they have a child.

use std::time::{Duration, Instant};

use crate::kernel::{End, Kernel, Slot};
use crate::shared::{self, MOTHER, kernel};
use crate::wire::{self, Want};

/// The processes of the system of a container.
pub struct Workers {
    /// They are stopped where they were.
    pub paused: bool,
    has_mother: bool,
    /// When it was last seen whether they were there.
    looked: Option<Instant>,
}

/// Those that there are, with their slots.
fn all(k: &Kernel) -> Vec<(usize, u32)> {
    let all = k.slots.iter().enumerate();
    let all = all.map(|(slot, s)| (slot, s.process));
    shared::privately(|| all.filter(|s| s.0 >= MOTHER && s.1 != 0).collect())
}

fn send(process: u32, signal: i32) -> bool {
    // SAFETY: takes no pointers.
    unsafe { libc::kill(process.cast_signed(), signal) == 0 }
}

impl Workers {
    /// None yet.
    pub fn new() -> Self {
        Self {
            paused: false,
            has_mother: false,
            looked: None,
        }
    }

    /// Takes note of the ones that have ended.
    pub fn look_after(&mut self) -> Result<(), String> {
        const OFTEN: Duration = Duration::from_millis(20);
        if !self.has_mother {
            let started: Result<usize, _> = wire::ask(&Want::Worker(MOTHER));
            started.map_err(|_| "a process to run programs cannot be started")?;
            self.has_mother = true;
        }
        if self.looked.is_some_and(|l| l.elapsed() < OFTEN) {
            return Ok(());
        }
        self.looked = Some(Instant::now());
        for (slot, process) in kernel(|k| all(k)) {
            if send(process, 0) && (slot != MOTHER || !shared::is_over(process)) {
                continue;
            }
            if slot == MOTHER {
                return Err("the process that makes the others has ended".into());
            }
            self.forget(slot, process);
        }
        Ok(())
    }

    /// Lets go of one that has ended.
    #[expect(clippy::unused_self, reason = "it is one of them")]
    fn forget(&self, slot: usize, process: u32) {
        let lost = kernel(|k| {
            // By itself, and there may be another by now.
            if k.slots[slot].process != process {
                return Vec::new();
            }
            let events = std::mem::take(&mut k.slots[slot].events);
            k.events.extend(events);
            k.slots[slot] = Slot::default();
            k.idle.retain(|&s| s != slot);
            k.leave_unborn(slot);
            let lost = k.processes.iter();
            let lost = lost.filter(|(_, p)| p.slot == slot && p.ended.is_none());
            shared::privately(|| lost.map(|(&number, _)| number).collect())
        });
        for number in lost {
            let told = shared::told();
            // If it said nothing, Linux ended it, as there was no more memory for the container.
            let signal = if told.is_empty() { 9 } else { 11 };
            if signal != 9 {
                eprintln!("silobox: process {number} was lost {told}");
            }
            kernel(|k| {
                k.end(number, End::Signal(signal));
                let events = std::mem::take(&mut k.slots[slot].events);
                k.events.extend(events);
            });
        }
    }

    /// Stops the programs where they are, or lets them go on.
    pub fn pause(&mut self, paused: bool) {
        if paused != self.paused {
            let signal = if paused { libc::SIGSTOP } else { libc::SIGCONT };
            // With the lock, none of them is in the middle of a change, or has it itself.
            kernel(|k| {
                for (_, process) in all(k) {
                    send(process, signal);
                }
            });
            self.paused = paused;
        }
    }

    /// Ends all the processes, and closes what they had open.
    pub fn end(&mut self) {
        kernel(|k| {
            // With the lock, none of them is in the middle of a change, nor makes another.
            let all = all(k);
            for &(_, process) in &all {
                send(process, libc::SIGKILL);
            }
            // Until they are over they could still take the lock, and end with it.
            for &(_, process) in &all {
                while !shared::is_over(process) {
                    std::thread::yield_now();
                }
            }
            for &(slot, _) in &all {
                k.leave_unborn(slot);
            }
            for number in k.processes.keys().copied().collect::<Vec<_>>() {
                k.end(number, End::Signal(9));
            }
        });
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        for (_, process) in kernel(|k| all(k)) {
            send(process, libc::SIGKILL);
        }
    }
}
