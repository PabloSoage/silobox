//! The processes that run programs. One, small and made at the start, makes those that begin with a
//! program; the others are made by their parents, as in Linux.

use std::cell::Cell;

use crate::errno::Errno;
use crate::kernel::{End, Job, Key};
use crate::processes::{self, take_slot};
use crate::shared::{self, SLOTS, kernel};
use crate::{inner, jail, thread};

/// The event of the one that makes others.
pub const MAKER: usize = SLOTS - 1;

thread_local! {
    /// Whether the process ends if this thread does.
    static FIRST: Cell<bool> = const { Cell::new(false) };
}

/// Does what the first argument after [`WORKER`](crate::WORKER) says.
pub fn worker(arguments: &[String]) -> Result<(), String> {
    match arguments {
        [name, number] if name == inner::NAME => {
            inner::run(number.parse().map_err(|_| "wrong arguments")?)
        }
        _ => Err("wrong arguments".into()),
    }
}

/// Notes that this is the first thread of its process.
pub fn be_first() {
    FIRST.set(true);
}

/// Starts the process that makes the others, and returns its number. Before this one has more
/// threads.
pub fn start_maker() -> Result<u32, String> {
    // SAFETY: there are no other threads.
    match unsafe { libc::fork() } {
        -1 => Err(format!(
            "a process cannot be made: {}",
            std::io::Error::last_os_error()
        )),
        0 => {
            shared::be_child();
            shared::leave_files();
            if let Err(error) = jail::lock_programs() {
                eprintln!("silobox: {error}");
                exit(70);
            }
            make_others()
        }
        number => Ok(number.cast_unsigned()),
    }
}

fn make_others() -> ! {
    loop {
        // Without the lock, as it is not of the container.
        let mut jobs = Vec::with_capacity(SLOTS);
        kernel(|k| {
            let all = k.slots.iter().enumerate();
            jobs.extend(all.filter_map(|(i, s)| Some((i, s.job.as_ref()?.0))));
        });
        for &(slot, number) in &jobs {
            // SAFETY: there are no other threads.
            let process = unsafe { libc::fork() };
            if process == 0 {
                shared::be_child();
                run(slot);
            }
            kernel(|k| {
                if process > 0 {
                    take_slot(k, slot, number, process.cast_unsigned());
                } else {
                    k.slots[slot].job = None;
                    k.slots[slot].taken = false;
                    k.idle.push(slot);
                    k.end(number, End::Signal(9));
                }
            });
            // Until it takes its job, it would be made again.
            while process > 0 && kernel(|k| k.slots[slot].job.is_some()) {
                if shared::is_over(process.cast_unsigned()) {
                    kernel(|k| k.slots[slot].job = None);
                }
                std::thread::yield_now();
            }
        }
        processes::pause_for(MAKER, None);
    }
}

/// Runs the program of a slot, and ends.
fn run(slot: usize) -> ! {
    be_first();
    processes::set_slot(slot);
    let me = std::process::id();
    let job = kernel(|k| {
        let job = k.slots[slot].job.take();
        if let Some((number, _)) = &job {
            take_slot(k, slot, *number, me);
        }
        job
    });
    let Some((number, job)) = job else { end() };
    processes::set_current(number);
    kernel(|k| {
        if let Some(process) = k.processes.get_mut(&number) {
            process.usage.begin();
        }
    });
    if let Job::Exec {
        path,
        arguments,
        environment,
    } = &job
    {
        match processes::exec(path, arguments, environment) {
            Ok(registers) => {
                kernel(|_| drop(job));
                if let Err(error) = thread::run(registers, 0) {
                    eprintln!("silobox: {error}");
                }
            }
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
        }
    }
    end()
}

/// What a thread does when the program that it ran has ended.
pub fn over() {
    if !processes::has_several() {
        end();
    }
    if FIRST.get() {
        // The last of the others ends the process.
        processes::wait_for_threads();
    }
}

/// Leaves the slot of this process for another, and ends.
pub fn end() -> ! {
    let slot = processes::slot();
    kernel(|k| {
        let place = &mut k.slots[slot];
        place.process = 0;
        place.taken = false;
        drop(place.left.take());
        k.idle.push(slot);
        k.wake(&[Key::Worker]);
    });
    exit(0)
}

fn exit(code: i32) -> ! {
    // SAFETY: nothing of this process has to be done before.
    unsafe { libc::_exit(code) }
}
