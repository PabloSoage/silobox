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
mod bridge;
mod calls;
mod changes;
mod counters;
mod data;
mod deep;
mod disk;
mod echo;
mod elf;
mod errno;
mod files;
mod filters;
mod folders;
mod futex;
mod gpu;
mod guard;
mod host;
mod image;
mod inner;
mod ipc;
mod jail;
mod kernel;
mod limits;
mod links;
mod locks;
mod memory;
mod more;
mod net;
mod notify;
mod pack;
mod packets;
mod pe;
mod pipe;
mod poll;
mod proc;
mod processes;
mod queues;
mod rewrite;
mod shared;
mod signals;
mod terminal;
mod text;
mod thread;
mod timers;
mod tree;
mod usage;
mod users;
mod vulkan;
mod wire;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Threading::{GetCurrentProcessId, INFINITE, WaitForSingleObject};

pub use folders::Folder;
pub use guard::{
    Setup, Started, Streams, capture, copy_changes, exec, pause, processes, resize, run, set_hosts,
    share_volumes, signal, stop, usage,
};
pub use image::{Change, Image, Kind as ImageKind, Layer, Tag, unpack};
pub use pack::pack;

use crate::errno::Errno;
use crate::kernel::{End, Job, Kernel, Key, SUPERVISOR};
use crate::shared::kernel;

/// What a system call answers: a number, or an error.
type Answer = Result<u64, Errno>;

/// First argument of the processes that run programs. Who uses this engine has to call
/// [`worker`] with the others when it gets it.
pub const WORKER: &str = "linux-worker";

/// What to run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Program {
    /// Its name or path, and its arguments.
    pub arguments: Vec<String>,
    /// `NAME=value` pairs.
    pub environment: Vec<String>,
    /// Who runs it: `USER` or `USER:GROUP`, by name or by number. Nothing for root.
    pub user: String,
    /// Where it starts. Nothing for the root. For the first one, it is made if needed.
    pub directory: String,
    /// Addresses of this computer, and the ports of the container where they lead.
    pub ports: Vec<(SocketAddr, u16)>,
    /// The same for packets.
    pub packets: Vec<(SocketAddr, u16)>,
    /// Whether it cannot reach anything outside.
    pub alone: bool,
    /// Its address, 172.30.0.N, if other containers can come to it.
    pub address: Option<Ipv4Addr>,
    /// The most memory that its programs may have, in bytes.
    pub memory: Option<u64>,
    /// The most processor time that they may use, in hundredths of a percent of the whole computer.
    pub processor: Option<u32>,
    /// Columns and rows of its terminal, if it has one.
    pub terminal: Option<(u16, u16)>,
    /// Directories that start empty and that anybody can write in, as those of `tmpfs`.
    pub empty: Vec<String>,
    /// Where to leave what it has changed in the files, for [`Setup::add_changes`].
    pub save: Option<PathBuf>,
    /// Whether it can use the graphics cards.
    pub graphics: bool,
    /// Only these ones, as `nvidia-smi` numbers them. Nothing for all.
    pub cards: Vec<u32>,
    /// Folders and files of Windows that it uses.
    pub folders: Vec<Folder>,
}

/// What a container has used.
#[derive(Debug, Clone, Copy, Default)]
pub struct Usage {
    /// Time since it started.
    pub uptime: Duration,
    /// Time of all the processors.
    pub processor: Duration,
    /// Memory, in bytes: of its programs, and of the files that it has changed.
    pub memory: u64,
}

/// A program that runs in a container.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Its number.
    pub number: u32,
    /// The number of the one that started it.
    pub parent: u32,
    /// The number of its user.
    pub user: u32,
    /// The time of the processors that it has used.
    pub time: Duration,
    /// What it was started with.
    pub arguments: Vec<String>,
}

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
