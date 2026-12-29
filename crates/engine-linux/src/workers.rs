//! The processes of the system that run the programs of a container.

use crate::jail::Prisoner;
use crate::kernel::{End, SPARE, Slot};
use crate::shared::{self, SLOTS, kernel};

/// The processes of the system of a container.
pub struct Workers {
    children: Vec<Option<Prisoner>>,
    /// They are stopped where they were.
    pub paused: bool,
}

impl Workers {
    /// Starts as many as needed for some to be waiting, and takes note of those that have ended.
    pub fn look_after(&mut self) -> Result<(), String> {
        for (slot, child) in self.children.iter_mut().enumerate() {
            let Some(status) = child.as_ref().and_then(Prisoner::status) else {
                continue;
            };
            if let Some(child) = child.take() {
                child.forget();
            }
            if kernel(|k| k.slots[slot].process) == 0 {
                return Err(format!(
                    "a process to run programs ended with code {status:#x}"
                ));
            }
            // Those that end by themselves have found a mistake in this engine.
            let lost = kernel(|k| {
                let events = std::mem::take(&mut k.slots[slot].events);
                k.events.extend(events);
                k.slots[slot] = Slot::default();
                k.idle.retain(|&s| s != slot);
                k.leave_unborn(slot);
                k.processes
                    .iter()
                    .filter(|(_, p)| p.slot == slot && p.ended.is_none())
                    .map(|(&number, _)| number)
                    .collect::<Vec<_>>()
            });
            for number in lost {
                eprintln!(
                    "silobox: process {number} was lost ({status:#x}) {}",
                    shared::told()
                );
                kernel(|k| {
                    k.end(number, End::Signal(11));
                    let events = std::mem::take(&mut k.slots[slot].events);
                    k.events.extend(events);
                });
            }
        }
        loop {
            let enough = kernel(|k| k.idle.len() + k.starting >= SPARE);
            let free = (1..SLOTS).find(|&s| self.children[s].is_none());
            let (false, Some(slot)) = (enough, free) else {
                return Ok(());
            };
            let child =
                Prisoner::ask(slot).map_err(|_| "a process to run programs cannot be started")?;
            self.children[slot] = Some(child);
            kernel(|k| k.starting += 1);
        }
    }
}

impl Workers {
    /// None yet.
    pub fn new() -> Self {
        Self {
            children: (0..SLOTS).map(|_| None).collect(),
            paused: false,
        }
    }

    /// Stops the programs where they are, or lets them go on.
    pub fn pause(&mut self, paused: bool) {
        if paused != self.paused {
            // With the lock, none of them is in the middle of a change, or has it itself.
            kernel(|_| {
                for child in self.children.iter().flatten() {
                    child.pause(paused);
                }
            });
            self.paused = paused;
        }
    }

    /// Ends all the processes, and closes what they had open.
    pub fn end(&mut self) {
        kernel(|k| {
            // With the lock, none of them is in the middle of a change.
            for child in self.children.iter().flatten() {
                child.kill();
            }
            // Until they are over they could still take the lock, and end with it.
            for child in self.children.iter().flatten() {
                child.wait();
            }
            for number in k.processes.keys().copied().collect::<Vec<_>>() {
                k.end(number, End::Signal(9));
            }
        });
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        for child in self.children.iter().flatten() {
            child.kill();
        }
        for child in self.children.iter().flatten() {
            child.wait();
        }
    }
}
