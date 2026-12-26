//! Runs Linux programs in Windows processes, serving their system calls.
//!
//! The program's code runs directly on the processor. [`rewrite`] changes its `syscall`
//! instructions for jumps to [`thread`], which hands them to [`calls`]. What on Linux is inside
//! the kernel is in memory that all the processes of the container [share](shared).
//!
//! Making a process in Windows is slow, so there are always some waiting: a `fork` copies its
//! memory to one of them. When a program ends, its process waits for another.
//!
//! Two more look after them: the [guard], which is the process that uses this crate and has the
//! rights of the user, and the [inner] one, which works with what is shared and has none.

mod aio;
#[cfg_attr(windows, path = "windows/bridge.rs")]
#[cfg_attr(target_os = "macos", path = "mac/bridge.rs")]
mod bridge;
mod calls;
mod changes;
mod counters;
mod data;
#[cfg_attr(windows, path = "windows/deep.rs")]
#[cfg_attr(target_os = "macos", path = "mac/deep.rs")]
mod deep;
#[cfg_attr(windows, path = "windows/disk.rs")]
#[cfg_attr(target_os = "macos", path = "mac/disk.rs")]
mod disk;
mod echo;
mod elf;
mod errno;
mod files;
mod filters;
mod folders;
mod futex;
#[cfg_attr(windows, path = "windows/gpu.rs")]
#[cfg_attr(target_os = "macos", path = "mac/gpu.rs")]
mod gpu;
mod guard;
mod host;
mod inner;
mod ipc;
#[cfg_attr(windows, path = "windows/jail.rs")]
#[cfg_attr(target_os = "macos", path = "mac/jail.rs")]
mod jail;
mod kernel;
#[cfg_attr(windows, path = "windows/limits.rs")]
#[cfg_attr(target_os = "macos", path = "mac/limits.rs")]
mod limits;
mod links;
mod locks;
#[cfg_attr(windows, path = "windows/memory.rs")]
#[cfg_attr(target_os = "macos", path = "mac/memory.rs")]
mod memory;
mod more;
mod net;
mod notify;
mod pack;
mod packets;
#[cfg_attr(windows, path = "windows/pe.rs")]
#[cfg_attr(target_os = "macos", path = "mac/pe.rs")]
mod pe;
mod pipe;
mod poll;
mod proc;
mod processes;
mod queues;
#[cfg_attr(windows, path = "windows/rewrite.rs")]
#[cfg_attr(target_os = "macos", path = "mac/rewrite.rs")]
mod rewrite;
#[cfg_attr(windows, path = "windows/screen.rs")]
#[cfg_attr(target_os = "macos", path = "mac/screen.rs")]
mod screen;
mod shared;
mod signals;
mod terminal;
#[cfg_attr(windows, path = "windows/thread.rs")]
#[cfg_attr(target_os = "macos", path = "mac/thread.rs")]
mod thread;
mod timers;
mod tree;
#[cfg_attr(windows, path = "windows/usage.rs")]
#[cfg_attr(target_os = "macos", path = "mac/usage.rs")]
mod usage;
mod users;
#[cfg_attr(windows, path = "windows/vulkan.rs")]
#[cfg_attr(target_os = "macos", path = "mac/vulkan.rs")]
mod vulkan;
mod wire;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Threading::{GetCurrentProcessId, INFINITE, WaitForSingleObject};

pub use guard::{
    Setup, Started, capture, copy_changes, exec, pause, processes, resize, run, set_hosts,
    share_volumes, signal, stop, usage,
};
pub use silobox_common::{
    Change, Extra, Folder, Image, ImageKind, Layer, ProcessInfo, Program, Streams, Tag, Usage,
    discard, limit, pack, rights, unpack,
};

use crate::errno::Errno;
use crate::kernel::{End, Job, Kernel, Key, SUPERVISOR};
use crate::shared::kernel;

/// What a system call answers: a number, or an error.
type Answer = Result<u64, Errno>;

/// First argument of the processes that run programs. Who uses this engine has to call
/// [`worker`] with the others when it gets it.
pub const WORKER: &str = "linux-worker";

/// To be called first of all by any program that uses this crate, before it uses the network or
/// loads anything.
pub fn prepare() -> Result<(), String> {
    thread::take_slots()
}

/// Runs programs of the container that started this process, until it is ended. The arguments
/// are the ones after [`WORKER`].
pub fn worker(arguments: &[String]) -> Result<(), String> {
    let number = |i: usize| {
        let argument = arguments.get(i).and_then(|a| a.parse::<usize>().ok());
        argument.ok_or("wrong arguments")
    };
    if arguments.first().is_some_and(|a| a == inner::NAME) {
        return inner::run(number(1)?);
    }
    let (section, slot) = (number(0)? as HANDLE, number(1)?);
    thread::prepare()?;
    memory::reserve()?;
    shared::join(section)?;
    processes::set_slot(slot);
    // SAFETY: takes no arguments.
    let process = unsafe { GetCurrentProcessId() };
    if kernel(|k| k.thread_slots) != thread::slot_numbers() {
        return Err("Windows has not started two processes in the same way".into());
    }
    if kernel(|k| k.graphics) {
        gpu::functions();
        if kernel(|k| !k.vulkan.is_empty()) {
            vulkan::prepare();
        }
    }
    jail::lock()?;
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
            // SAFETY: the handle is never closed.
            unsafe { WaitForSingleObject(shared::event(slot), INFINITE) };
            continue;
        };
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
