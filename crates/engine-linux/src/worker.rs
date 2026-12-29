//! A process that runs programs: one after another, as the system takes long to make them.

use std::time::{Duration, Instant};

use crate::errno::Errno;
use crate::kernel::{End, Job, Kernel, Key, SUPERVISOR};
use crate::memory::Kept;
#[cfg(target_os = "macos")]
use crate::ports;
use crate::shared::kernel;
use crate::wire::HANDLE;
use crate::{again, folders, inner, jail, memory, processes, rewrite, shared, thread};
#[cfg(windows)]
use crate::{gpu, vulkan};

const CANNOT_CLEAR: &str = "the memory of a program cannot be taken back";
/// How long what is left of a program waits for another.
const KEEP: Duration = Duration::from_millis(50);

/// Runs programs of the container that started this process, until it is ended. The arguments
/// are the ones after [`WORKER`].
pub fn worker(arguments: &[String]) -> Result<(), String> {
    let number = |i: usize| {
        let argument = arguments.get(i).and_then(|a| a.parse::<usize>().ok());
        argument.ok_or("wrong arguments")
    };
    // First of all, for all of them to get the same.
    thread::take_slots()?;
    if arguments.first().is_some_and(|a| a == inner::NAME) {
        return inner::run(number(1)?);
    }
    if arguments.first().is_some_and(|a| a == again::NAME) {
        return again::run(number(1)?);
    }
    let (section, slot) = (number(0)? as HANDLE, number(1)?);
    thread::prepare()?;
    if thread::are_low() {
        memory::be_for_narrow();
    }
    memory::reserve()?;
    shared::join(section)?;
    processes::set_slot(slot);
    let process = std::process::id();
    #[cfg(target_os = "macos")]
    ports::keep(
        ports::PROCESSES + slot as u64,
        ports::own(),
        [process.into(), 0],
    );
    if kernel(|k| k.thread_slots) != thread::slot_numbers() {
        return Err("two processes have not started in the same way".into());
    }
    #[cfg(windows)]
    if kernel(|k| k.graphics) {
        gpu::functions();
        if kernel(|k| !k.vulkan.is_empty()) {
            vulkan::prepare();
        }
    }
    jail::lock_programs()?;
    kernel(|k| {
        k.starting = k.starting.saturating_sub(1);
        k.slots[slot].process = process;
    });
    // What is left of the last program, that is given back if nobody wants it soon.
    let mut kept: Option<Kept> = None;
    let mut until = None;
    loop {
        let (job, has_to_clear) = kernel(|k| {
            let job = k.slots[slot].job.take();
            if job.is_some() {
                k.slots[slot].taken = false;
            } else if !k.slots[slot].taken && !k.idle.contains(&slot) {
                k.idle.push(slot);
                k.wake(&[Key::Worker]);
                shared::wake(SUPERVISOR);
            }
            (job, k.slots[slot].has_to_clear)
        });
        let is_late = until.is_some_and(|until| until <= Instant::now());
        let starts = matches!(job, Some((_, Job::Exec { .. })));
        if starts || job.is_none() && (has_to_clear || is_late) {
            until = None;
            if let Some(kept) = kept.take() {
                kept.clear().map_err(|_| CANNOT_CLEAR)?;
            }
            kernel(|k| (k.slots[slot].kept, k.slots[slot].has_to_clear) = (None, false));
        }
        let Some((number, job)) = job else {
            if !has_to_clear {
                processes::sleep_until(slot, until);
            }
            continue;
        };
        let mut shape = None;
        processes::set_current(number);
        kernel(|k| {
            if let Some(process) = k.processes.get_mut(&number) {
                process.usage.begin();
            }
        });
        match job {
            Job::Exec {
                path,
                arguments,
                environment,
            } => match processes::exec(&path, &arguments, &environment) {
                Ok(registers) => thread::run(registers, [0; 2])?,
                Err(error) => {
                    let (code, why) = match error {
                        Errno::NOENT => (127, "not found".to_owned()),
                        Errno::ACCES => (126, "it cannot be run".to_owned()),
                        other => (126, format!("{other:?}")),
                    };
                    kernel(|k| {
                        let text = format!("silobox: {path}: {why}\n");
                        let process = k.processes.get_mut(&number);
                        let wakes = process.map(|p| {
                            let _ = p.files.write(&mut k.tree, 2, text.as_bytes(), None);
                            std::mem::take(&mut p.files.wakes)
                        });
                        k.wake(&wakes.unwrap_or_default());
                        k.end(number, End::Code(code));
                    });
                }
            },
            Job::Go {
                registers,
                pointers,
                traps,
                memory,
                number: place,
            } => {
                if let Some(snapshot) = memory {
                    shape = snapshot.shape();
                    let loaded = snapshot.load(kept.take());
                    // What it has is shared.
                    kernel(|_| drop(snapshot));
                    loaded.map_err(|_| "no memory for a new process")?;
                    let process =
                        |k: &mut Kernel| k.processes.get(&number).map(|p| p.memory.is_deep());
                    if kernel(process) == Some(true) {
                        processes::be_watched();
                    }
                }
                let files = kernel(|k| {
                    let process = k.processes.get(&number);
                    shared::privately(|| process.map(|p| p.memory.files()))
                });
                for (place, size) in files.unwrap_or_default() {
                    let _ = folders::settle(|k| k.tree.take_file(place, size));
                }
                if let Some(place) = place {
                    kernel(|k| {
                        let process = k.processes.get_mut(&number);
                        process.map(|p| p.memory.put(place, &number.to_le_bytes()))
                    });
                }
                rewrite::set_traps(&traps);
                thread::run((*registers).clone(), pointers)?;
            }
        }
        processes::wait_for_threads();
        // Whoever waits for the process already knows. Now this one gets ready for the next.
        let left = kernel(|k| {
            let mut memory = k.slots[slot].left.take();
            if let Some(memory) = &mut memory {
                memory.forget_pages();
            }
            memory
        });
        if let Some(memory) = left {
            // One that is as when it began: its parent may well make another.
            let mut memory = match memory.shape() {
                Some(its) if shape == Some(its) => Kept::new(memory).map(|new| kept = Some(new)),
                _ => Err(memory),
            };
            if let Err(memory) = &mut memory {
                memory.clear().map_err(|_| CANNOT_CLEAR)?;
            }
        }
        until = kept.is_some().then(|| Instant::now() + KEEP);
        kernel(|k| k.slots[slot].kept = kept.as_ref().map(Kept::shape));
        rewrite::set_traps(&[]);
    }
}
