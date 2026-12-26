//! The processes of macOS that run the programs of a container.

use crate::kernel::{End, Key, Slot};
use crate::shared::{self, kernel};
use crate::worker::{self, MAKER};

/// The processes of macOS of a container.
pub struct Workers {
    /// The one that makes others, or why there is none.
    maker: Result<u32, String>,
    /// They are stopped where they were.
    pub paused: bool,
}

impl Workers {
    /// None yet, but the one that makes the others. Before this one has more threads.
    pub fn new() -> Self {
        // The first is of the supervisor.
        kernel(|k| k.idle = (1..MAKER).rev().collect());
        Self {
            maker: worker::start_maker(),
            paused: false,
        }
    }

    /// Takes note of those that have ended without saying it.
    pub fn look_after(&mut self) -> Result<(), String> {
        let maker = self.maker.clone()?;
        if shared::is_over(maker) {
            return Err("the process that makes the others has ended".into());
        }
        let gone: Vec<_> = processes()
            .into_iter()
            .filter(|&(_, process)| shared::is_over(process))
            .collect();
        for (slot, process) in gone {
            let lost = kernel(|k| {
                // It may be another by now.
                if k.slots[slot].process != process {
                    return Vec::new();
                }
                k.slots[slot] = Slot::default();
                k.idle.push(slot);
                k.wake(&[Key::Worker]);
                let lost = k.processes.iter();
                let lost = lost.filter(|(_, p)| p.slot == slot && p.ended.is_none());
                let lost = lost.map(|(&number, _)| number);
                shared::privately(|| lost.collect::<Vec<_>>())
            });
            for number in lost {
                eprintln!("silobox: process {number} was lost {}", shared::told());
                kernel(|k| k.end(number, End::Signal(11)));
            }
        }
        Ok(())
    }

    /// Stops the programs where they are, or lets them go on.
    pub fn pause(&mut self, paused: bool) {
        if paused != self.paused {
            let signal = if paused { libc::SIGSTOP } else { libc::SIGCONT };
            // With the lock, none of them is in the middle of a change, or has it itself.
            kernel(|k| {
                for process in k.slots.iter().map(|s| s.process).filter(|&p| p != 0) {
                    send(process, signal);
                }
            });
            self.paused = paused;
        }
    }

    /// Ends all the processes, and closes what they had open.
    pub fn end(&mut self) {
        kernel(|k| {
            // With the lock, none of them is in the middle of a change.
            let all = k.slots.iter().map(|s| s.process).filter(|&p| p != 0);
            let all: Vec<_> = all.chain(self.maker.clone().ok()).collect();
            end_all(&all);
            for number in k.processes.keys().copied().collect::<Vec<_>>() {
                k.end(number, End::Signal(9));
            }
        });
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        let all = processes().into_iter().map(|p| p.1);
        end_all(&all.chain(self.maker.clone().ok()).collect::<Vec<_>>());
    }
}

/// The slots that are used, and the process of each.
fn processes() -> Vec<(usize, u32)> {
    kernel(|k| {
        let all = k.slots.iter().map(|s| s.process).enumerate();
        shared::privately(|| all.filter(|p| p.1 != 0).collect())
    })
}

fn send(process: u32, signal: i32) {
    // SAFETY: takes no pointers.
    unsafe { libc::kill(process.cast_signed(), signal) };
}

/// Ends some processes, and waits for them: until they are over they could still take the lock, and
/// end with it.
fn end_all(all: &[u32]) {
    for &process in all {
        send(process, libc::SIGKILL);
    }
    for &process in all {
        while !shared::is_over(process) {
            std::thread::yield_now();
        }
    }
}
