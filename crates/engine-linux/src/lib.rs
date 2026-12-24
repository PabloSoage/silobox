//! Runs Linux programs in Windows processes, serving their system calls.
//!
//! The program's code runs directly on the processor. [`rewrite`] changes its `syscall`
//! instructions for jumps to [`thread`], which hands them to [`calls`]. What on Linux is inside
//! the kernel is in memory that all the processes of the container [share](shared).
//!
//! Making a process in Windows is slow, so there are always some waiting: a `fork` copies its
//! memory to one of them. When a program ends, its process waits for another.

mod bridge;
mod calls;
mod data;
mod elf;
mod errno;
mod files;
mod futex;
mod ipc;
mod kernel;
mod locks;
mod memory;
mod more;
mod net;
mod pack;
mod pipe;
mod poll;
mod proc;
mod processes;
mod rewrite;
mod shared;
mod signals;
mod thread;
mod tree;
mod users;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::windows::io::AsRawHandle;
use std::process::{Child, Command, Stdio};
use std::ptr::null;
use std::rc::Rc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{FIXED_INFO_W2KSP1, GetNetworkParams};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcessId, INFINITE, WaitForSingleObject};

pub use pack::{Setup, pack};
pub use users::User;

use crate::errno::Errno;
use crate::files::Files;
use crate::kernel::{End, Job, Key, Process, SPARE, SUPERVISOR, Slot, Thread};
use crate::memory::Memory;
use crate::proc::Info;
use crate::shared::{EVENTS, SLOTS, kernel};
use crate::signals::Signals;
use crate::tree::Tree;

/// What a system call answers: a number, or an error.
type Answer = Result<u64, Errno>;

/// First argument of the processes that run programs. Who uses this engine has to call
/// [`worker`] with the others when it gets it.
pub const WORKER: &str = "linux-worker";

/// What to run.
#[derive(Debug, Clone, Default)]
pub struct Program {
    /// Path of the program in the tree.
    pub path: String,
    /// Its arguments, from its own name on.
    pub arguments: Vec<String>,
    /// `NAME=value` pairs.
    pub environment: Vec<String>,
    /// Who runs it.
    pub user: User,
    /// Where it starts. Nothing for the root.
    pub directory: String,
    /// Addresses of this computer, and the ports of the container where they lead.
    pub ports: Vec<(SocketAddr, u16)>,
}

/// Puts the files that say how to use the network and who the container is.
pub(crate) fn add_host_files(tree: &mut Tree, name: &str) -> Result<(), String> {
    let mut servers = String::new();
    for server in name_servers() {
        servers += &format!("nameserver {server}\n");
    }
    let hosts = format!(
        "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n{}\t{name}\n",
        net::OWN
    );
    for (file, contents) in [
        ("resolv.conf", servers),
        ("hosts", hosts),
        ("hostname", format!("{name}\n")),
    ] {
        tree.put_file("etc", file, contents.as_bytes())?;
    }
    Ok(())
}

/// The servers of names that this computer uses.
fn name_servers() -> Vec<String> {
    let mut size = 0;
    // SAFETY: the first call only tells the size, and the second has it. The list is inside.
    unsafe {
        GetNetworkParams(std::ptr::null_mut(), &mut size);
        let mut buffer = vec![0_u64; (size as usize).div_ceil(8).max(1)];
        let info = buffer.as_mut_ptr().cast::<FIXED_INFO_W2KSP1>();
        if GetNetworkParams(info, &mut size) != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut next = &raw const (*info).DnsServerList;
        while let Some(server) = next.as_ref() {
            let text = server.IpAddress.String.iter().take_while(|&&c| c != 0);
            let text: String = text.map(|&c| c as u8 as char).collect();
            if !text.is_empty() {
                out.push(text);
            }
            next = server.Next;
        }
        out
    }
}

/// The processes of Windows of a container.
struct Workers {
    section: HANDLE,
    /// Ends them all when this process ends, however it does.
    job: HANDLE,
    children: Vec<Option<Child>>,
}

impl Workers {
    /// Starts as many as needed for some to be waiting, and takes note of those that have ended.
    fn look_after(&mut self) -> Result<(), String> {
        for (slot, child) in self.children.iter_mut().enumerate() {
            let Some(status) = child.as_mut().and_then(|c| c.try_wait().ok().flatten()) else {
                continue;
            };
            *child = None;
            if kernel(|k| k.slots[slot].process) == 0 {
                return Err(format!("a process to run programs ended with {status}"));
            }
            // Those that end by themselves have found a mistake in this engine.
            let lost = kernel(|k| {
                k.slots[slot] = Slot::default();
                k.idle.retain(|&s| s != slot);
                k.processes
                    .iter()
                    .filter(|(_, p)| p.slot == slot && p.ended.is_none())
                    .map(|(&number, _)| number)
                    .collect::<Vec<_>>()
            });
            for number in lost {
                eprintln!("silobox: process {number} was lost ({status})");
                kernel(|k| k.end(number, End::Signal(11)));
            }
        }
        loop {
            let enough = kernel(|k| k.idle.len() + k.starting >= SPARE);
            let free = (1..SLOTS).find(|&s| self.children[s].is_none());
            let (false, Some(slot)) = (enough, free) else {
                return Ok(());
            };
            let me = std::env::current_exe().map_err(|e| e.to_string())?;
            let child = Command::new(me)
                .arg(WORKER)
                .arg((self.section as usize).to_string())
                .arg(slot.to_string())
                .stdin(Stdio::inherit())
                .spawn()
                .map_err(|e| format!("a process cannot be started: {e}"))?;
            // SAFETY: both handles are valid.
            unsafe { AssignProcessToJobObject(self.job, child.as_raw_handle()) };
            self.children[slot] = Some(child);
            kernel(|k| k.starting += 1);
        }
    }
}

/// A job whose processes end when nobody has it open, which is only this process.
fn job() -> Result<HANDLE, String> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: the structure is the one of this class, and says its size.
    unsafe {
        let job = CreateJobObjectW(null(), null());
        let size = size_of_val(&limits) as u32;
        let class = JobObjectExtendedLimitInformation;
        if job.is_null()
            || SetInformationJobObject(job, class, (&raw const limits).cast(), size) == 0
        {
            return Err(format!(
                "a job cannot be made: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(job)
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        for child in self.children.iter_mut().flatten() {
            let _ = child.kill();
        }
        for child in self.children.iter_mut().flatten() {
            let _ = child.wait();
        }
    }
}

/// Runs a program and the ones that it starts, and returns its exit code. `fill` puts the files.
/// Only once per process.
pub fn run(
    fill: impl FnOnce(&mut Setup) -> Result<(), String>,
    program: &Program,
) -> Result<i32, String> {
    thread::prepare()?;
    let low = memory::reserve()?;
    let section = shared::create()?;
    kernel(|k| {
        k.slots.resize_with(SLOTS, Slot::default);
        k.thread_slots = thread::slot_numbers();
        k.events = (SLOTS..EVENTS).collect();
        fill(&mut Setup(k))
    })?;
    let mut workers = Workers {
        section,
        job: job()?,
        children: (0..SLOTS).map(|_| None).collect(),
    };
    std::thread::spawn(bridge::run);
    for &(at, port) in &program.ports {
        bridge::publish(at, port).map_err(|e| format!("cannot listen at {at}: {e}"))?;
    }
    // The first process takes the first that is ready.
    let mut started = false;
    loop {
        workers.look_after()?;
        let ended = kernel(|k| {
            if !started && let Some(slot) = k.take_idle() {
                started = true;
                let number = k.number();
                let mut files = Files::new();
                if let Ok(id) = k.tree.find(files.current, &program.directory, true) {
                    files.current = id;
                }
                let first = Process {
                    memory: Memory::new(low),
                    files,
                    signals: Signals::default(),
                    // Made here, for its memory to be the one that all see.
                    user: User {
                        groups: Rc::new(program.user.groups.to_vec()),
                        ..program.user
                    },
                    info: Rc::new(Info {
                        started: proc::ticks(),
                        ..Info::default()
                    }),
                    parent: 0,
                    group: 1,
                    session: 1,
                    slot,
                    threads: BTreeMap::from([(
                        number,
                        Thread {
                            event: slot,
                            ..Thread::default()
                        },
                    )]),
                    alarm: None,
                    ended: None,
                    borrowed: false,
                };
                k.processes.insert(number, first);
                let job = Job::Exec {
                    path: program.path.clone(),
                    arguments: program.arguments.clone(),
                    environment: program.environment.clone(),
                };
                k.slots[slot].job = Some((number, job));
                shared::wake(slot);
            }
            k.processes.get(&1).and_then(|p| p.ended)
        });
        if let Some(end) = ended {
            drop(workers);
            pack::save_codes();
            return Ok(match end {
                End::Code(code) => i32::from(code),
                End::Signal(signal) => 128 + signal as i32,
            });
        }
        let mut time = Duration::from_millis(50);
        if let Some(next) = processes::alarms() {
            time = time.min(next.saturating_duration_since(Instant::now()));
        }
        if processes::interrupt() {
            time = time.min(Duration::from_millis(1));
        }
        // From time to time, to see those that ended without saying.
        // SAFETY: the handle is never closed.
        unsafe { WaitForSingleObject(shared::event(SUPERVISOR), time.as_millis() as u32) };
    }
}

/// Runs programs of the container that started this process, until it is ended. The arguments
/// are the ones after [`WORKER`].
pub fn worker(arguments: &[String]) -> Result<(), String> {
    let number = |i: usize| {
        let argument = arguments.get(i).and_then(|a| a.parse::<usize>().ok());
        argument.ok_or("wrong arguments")
    };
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
        match job {
            Job::Exec {
                path,
                arguments,
                environment,
            } => match processes::exec(&path, &arguments, &environment) {
                Ok(registers) => thread::run(registers, 0)?,
                Err(error) => {
                    eprintln!("silobox: {path}: {error:?}");
                    let code = if error == Errno::NOENT { 127 } else { 126 };
                    kernel(|k| k.end(number, End::Code(code)));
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
