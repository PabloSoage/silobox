//! A process that runs programs: one after another, as the system takes long to make them.

use crate::errno::Errno;
use crate::kernel::{End, Job, Kernel, Key, SUPERVISOR};
#[cfg(target_os = "macos")]
use crate::ports;
use crate::shared::kernel;
use crate::wire::HANDLE;
use crate::{folders, inner, jail, memory, processes, rewrite, shared, thread};
#[cfg(windows)]
use crate::{gpu, vulkan};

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
    let (section, slot) = (number(0)? as HANDLE, number(1)?);
    thread::prepare()?;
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
    loop {
        let job = kernel(|k| {
            let job = k.slots[slot].job.take();
            if job.is_some() {
                k.slots[slot].taken = false;
            } else if !k.slots[slot].taken && !k.idle.contains(&slot) {
                k.idle.push(slot);
                k.wake(&[Key::Worker]);
                shared::wake(SUPERVISOR);
            }
            job
        });
        let Some((number, job)) = job else {
            processes::sleep_until(slot, None);
            continue;
        };
        processes::set_current(number);
        #[cfg(target_os = "macos")]
        let begin = std::time::Instant::now();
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
                Ok(registers) => thread::run(registers, 0)?,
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
                pointer,
                traps,
                memory,
                number: place,
            } => {
                if let Some(snapshot) = memory {
                    let loaded = snapshot.load();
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
                thread::run((*registers).clone(), pointer)?;
            }
        }
        processes::wait_for_threads();
        #[cfg(target_os = "macos")]
        if *crate::calls::FAULTS {
            let all = crate::memory::TMP.each_ref();
            let all = all.map(|a| a.swap(0, std::sync::atomic::Ordering::Relaxed));
            eprintln!("TMP {number}: {all:?} in {:?}", begin.elapsed());
        }
        // Whoever waits for the process already knows. Now this one gets ready for the next.
        let left = kernel(|k| {
            let mut memory = k.slots[slot].left.take();
            if let Some(memory) = &mut memory {
                memory.forget_pages();
            }
            memory
        });
        if let Some(mut memory) = left {
            memory
                .clear()
                .map_err(|_| "the memory of a program cannot be taken back")?;
        }
        rewrite::set_traps(&[]);
    }
}
