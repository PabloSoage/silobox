//! Runs Linux programs in Windows processes, serving their system calls.
//!
//! The program's code runs directly on the processor. [`rewrite`] changes its `syscall`
//! instructions for jumps to [`thread`], which hands them to [`calls`]. What on Linux is inside
//! the kernel is in memory that all the processes of the container [share](shared).
//!
//! Making a process in Windows is slow, so there are always some waiting: a `fork` copies its
//! memory to one of them. When a program ends, its process waits for another.

mod aio;
mod bridge;
mod calls;
mod changes;
mod data;
mod disk;
mod echo;
mod elf;
mod errno;
mod files;
mod folders;
mod futex;
mod gpu;
mod host;
mod image;
mod ipc;
mod jail;
mod kernel;
mod links;
mod locks;
mod memory;
mod more;
mod net;
mod notify;
mod pack;
mod packets;
mod pipe;
mod poll;
mod proc;
mod processes;
mod rewrite;
mod shared;
mod signals;
mod terminal;
mod thread;
mod timers;
mod tree;
mod usage;
mod users;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::ptr::null;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{FIXED_INFO_W2KSP1, GetNetworkParams};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation,
    JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcessId, INFINITE, WaitForSingleObject};

pub use folders::Folder;
pub use host::{Started, Streams, signal, stop};
pub use image::{Image, Kind as ImageKind, Layer, Tag, unpack};
pub use pack::{Setup, pack};

use crate::errno::Errno;
use crate::jail::{Jail, Prisoner};
use crate::kernel::{End, Job, Key, SPARE, SUPERVISOR, Slot};
use crate::shared::{EVENTS, SLOTS, kernel};
use crate::tree::{Kind, Node, Tree};

/// What a system call answers: a number, or an error.
type Answer = Result<u64, Errno>;

/// First argument of the processes that run programs. Who uses this engine has to call
/// [`worker`] with the others when it gets it.
pub const WORKER: &str = "linux-worker";

/// What to run.
#[derive(Debug, Clone, Default)]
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
    /// Where to leave what it has changed in the files, for [`Setup::add_changes`].
    pub save: Option<PathBuf>,
    /// Whether it can use the graphics cards.
    pub graphics: bool,
    /// Only these ones, as `nvidia-smi` numbers them. Nothing for all.
    pub cards: Vec<u32>,
    /// Folders and files of Windows that it uses.
    pub folders: Vec<Folder>,
}

/// Puts the files that say how to use the network and who the container is.
pub(crate) fn add_host_files(
    tree: &mut Tree,
    own: Ipv4Addr,
    name: &str,
    more: &[(String, String)],
) -> Result<(), String> {
    let mut servers = String::new();
    for server in name_servers() {
        servers += &format!("nameserver {server}\n");
    }
    for (file, contents) in [
        ("resolv.conf", servers),
        ("hosts", hosts(own, name, more)),
        ("hostname", format!("{name}\n")),
    ] {
        tree.put_file("etc", file, contents.as_bytes())?;
    }
    Ok(())
}

/// The text of `/etc/hosts`.
fn hosts(own: Ipv4Addr, name: &str, more: &[(String, String)]) -> String {
    let mut hosts = format!(
        "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n{own}\t{name}\n{}\t\
         host.docker.internal\n",
        net::HOST
    );
    for (name, address) in more {
        hosts += &format!("{address}\t{name}\n");
    }
    hosts
}

/// Writes `/etc/hosts` again: the name of the container, and the ones that it has to know with
/// their addresses.
pub fn set_hosts(name: &str, more: &[(String, String)]) -> Result<(), String> {
    LOW.get().ok_or("there is no container")?;
    kernel(|k| {
        let text = hosts(k.net.own(), name, more);
        k.tree.put_file("etc", "hosts", text.as_bytes())
    })
}

/// Says what the container may use where Linux says it, as many programs look there to know how
/// much to take.
fn add_limits(tree: &mut Tree, program: &Program) -> Result<(), Errno> {
    let directory = tree.make_path("sys/fs/cgroup")?;
    let memory = program.memory.map_or("max".into(), |m| m.to_string());
    let processor = program.processor.map_or("max 100000".into(), |rate| {
        let all = std::thread::available_parallelism().map_or(1, |n| n.get()) as u64;
        // The rate is not that exact.
        let part = (u64::from(rate) * all * 10).next_multiple_of(500) / 1000 * 1000;
        format!("{} 100000", part.max(1000))
    });
    for (name, text) in [
        ("cgroup.controllers", "cpu memory".to_owned()),
        ("memory.max", memory),
        ("memory.high", "max".into()),
        ("memory.swap.max", "0".into()),
        ("cpu.max", processor),
        ("pids.max", "max".into()),
    ] {
        let node = Node::new(Kind::File((text + "\n").into_bytes().into()), 0o444);
        tree.add(directory, name, node)?;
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
    jail: Jail,
    children: Vec<Option<Prisoner>>,
}

impl Workers {
    /// Starts as many as needed for some to be waiting, and takes note of those that have ended.
    fn look_after(&mut self) -> Result<(), String> {
        for (slot, child) in self.children.iter_mut().enumerate() {
            let Some(status) = child.as_ref().and_then(Prisoner::status) else {
                continue;
            };
            *child = None;
            if kernel(|k| k.slots[slot].process) == 0 {
                return Err(format!(
                    "a process to run programs ended with code {status:#x}"
                ));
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
                eprintln!("silobox: process {number} was lost ({status:#x})");
                kernel(|k| k.end(number, End::Signal(11)));
            }
        }
        loop {
            let enough = kernel(|k| k.idle.len() + k.starting >= SPARE);
            let free = (1..SLOTS).find(|&s| self.children[s].is_none());
            let (false, Some(slot)) = (enough, free) else {
                return Ok(());
            };
            let section = (self.section as usize).to_string();
            let child = self.jail.start(&[WORKER, &section, &slot.to_string()])?;
            self.children[slot] = Some(child);
            kernel(|k| k.starting += 1);
        }
    }
}

/// A job whose processes end when nobody has it open, which is only this process.
fn job(program: &Program) -> Result<HANDLE, String> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if let Some(memory) = program.memory {
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        limits.JobMemoryLimit = memory as usize;
    }
    let mut rate = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
        ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
        ..Default::default()
    };
    rate.Anonymous.CpuRate = program.processor.unwrap_or(10_000);
    // SAFETY: the structure is the one of this class, and says its size.
    unsafe {
        let job = CreateJobObjectW(null(), null());
        let size = size_of_val(&limits) as u32;
        let class = JobObjectExtendedLimitInformation;
        if job.is_null()
            || SetInformationJobObject(job, class, (&raw const limits).cast(), size) == 0
            || program.processor.is_some()
                && SetInformationJobObject(
                    job,
                    JobObjectCpuRateControlInformation,
                    (&raw const rate).cast(),
                    size_of_val(&rate) as u32,
                ) == 0
        {
            return Err(format!(
                "a job cannot be made: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(job)
    }
}

impl Workers {
    /// Ends all the processes, and closes what they had open.
    fn end(&mut self) {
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

/// The job of the workers, and when the container started.
static JOB: OnceLock<(usize, Instant)> = OnceLock::new();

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

/// The class of [`JobMemory`], which windows-sys does not name.
const JOB_MEMORY: i32 = 28;

/// `JOBOBJECT_MEMORY_USAGE_INFORMATION`: the memory of a job, now and at most.
#[derive(Default)]
#[repr(C)]
struct JobMemory {
    now: u64,
    most: u64,
}

/// What the container that this process runs has used.
pub fn usage() -> Usage {
    let Some(&(job, started)) = JOB.get() else {
        return Usage::default();
    };
    let mut times = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
    let mut memory = JobMemory::default();
    // SAFETY: the job is never closed, and each structure is the one of its class.
    unsafe {
        QueryInformationJobObject(
            job as HANDLE,
            JobObjectBasicAccountingInformation,
            (&raw mut times).cast(),
            size_of_val(&times) as u32,
            std::ptr::null_mut(),
        );
        QueryInformationJobObject(
            job as HANDLE,
            JOB_MEMORY,
            (&raw mut memory).cast(),
            size_of_val(&memory) as u32,
            std::ptr::null_mut(),
        );
    }
    let time = times.TotalUserTime + times.TotalKernelTime;
    Usage {
        uptime: started.elapsed(),
        processor: Duration::from_nanos(time.cast_unsigned() * 100),
        memory: memory.now + kernel(|_| shared::store().used()),
    }
}

/// Gives each packet that comes to the container or goes from it to `to`, from the header of the
/// network on and with its time, until it says that it is enough.
pub fn capture(to: impl FnMut(Duration, &[u8]) -> bool) {
    host::capture(to);
}

/// To be called first of all by any program that uses this crate, before it uses the network or
/// loads anything.
pub fn prepare() -> Result<(), String> {
    thread::take_slots()
}

/// Runs a program and the ones that it starts, and returns its exit code. `fill` puts the files.
/// `started` is called when it has started: from then on, [`exec`] and [`signal`] can be used.
/// Only once per process.
pub fn run(
    fill: impl FnOnce(&mut Setup) -> Result<(), String>,
    program: &Program,
    streams: Streams,
    started: impl FnOnce(&Started),
) -> Result<i32, String> {
    thread::prepare()?;
    let low = memory::reserve()?;
    let section = shared::create()?;
    kernel(|k| {
        k.slots.resize_with(SLOTS, Slot::default);
        k.thread_slots = thread::slot_numbers();
        k.events = (SLOTS..EVENTS).collect();
        k.net.alone = program.alone;
        k.net.address = program.address;
        shared::taps().own = Some(k.net.own());
        k.graphics = program.graphics;
        k.cards.clone_from(&program.cards);
        fill(&mut Setup(k))?;
        if program.graphics {
            gpu::install(&mut k.tree)?;
        }
        add_limits(&mut k.tree, program).map_err(|e| format!("/sys cannot be made: {e:?}"))
    })?;
    let mut folders = program.folders.clone();
    if program.graphics {
        folders.extend(gpu::folders()?);
    }
    folders::mount(&folders)?;
    let job = job(program)?;
    let mut workers = Workers {
        section,
        job,
        jail: Jail::new(job, shared::handles(section), program.graphics)?,
        children: (0..SLOTS).map(|_| None).collect(),
    };
    let _ = JOB.set((workers.job as usize, Instant::now()));
    std::thread::spawn(bridge::run);
    for &(at, port) in &program.ports {
        bridge::publish(at, port).map_err(|e| cannot(at, &e))?;
    }
    for &(at, port) in &program.packets {
        bridge::publish_packets(at, port).map_err(|e| cannot(at, &e))?;
    }
    LOW.set(low).map_err(|_| "only once per process")?;
    workers.look_after()?;
    while kernel(|k| k.idle.is_empty()) {
        // SAFETY: the handle is never closed.
        unsafe { WaitForSingleObject(shared::event(SUPERVISOR), 10) };
        // Fails if they cannot start.
        workers.look_after()?;
    }
    let first = exec(program, streams)?;
    started(&first);
    loop {
        workers.look_after()?;
        let end = kernel(|k| {
            if k.net.look_at_open() {
                k.wake(&[Key::Bridge(0)]);
            }
            k.asked.get(&1).copied().flatten()
        });
        if let Some(end) = end {
            workers.end();
            first.finish();
            folders::finish();
            pack::save_codes();
            if let Some(path) = &program.save {
                changes::save(path).map_err(|e| format!("{}: {e}", path.display()))?;
            }
            return Ok(end.code());
        }
        let mut until = Instant::now() + Duration::from_millis(50);
        if let Some(next) = timers::look() {
            until = until.min(next);
        }
        if processes::interrupt() {
            until = until.min(Instant::now() + Duration::from_millis(1));
        }
        // From time to time, to see those that ended without saying.
        processes::pause_for(SUPERVISOR, Some(until));
    }
}

/// Why a port cannot be published.
fn cannot(at: SocketAddr, error: &std::io::Error) -> String {
    let why = match error.raw_os_error() {
        Some(10013) => {
            "Windows keeps it for itself, or a program wants it only for it; \
             `netsh int ip show excludedportrange tcp` tells the first"
        }
        Some(10048) => "another program has it",
        _ => return format!("cannot listen at {at}: {error}"),
    };
    format!("cannot listen at {at}: {why}")
}

/// The memory of the first addresses that programs may use.
static LOW: OnceLock<bool> = OnceLock::new();

/// Starts another program in the container that this process runs.
pub fn exec(program: &Program, streams: Streams) -> Result<Started, String> {
    let low = *LOW.get().ok_or("there is no container")?;
    host::launch(program, streams, low)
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
    if kernel(|k| k.graphics) {
        gpu::functions();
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
