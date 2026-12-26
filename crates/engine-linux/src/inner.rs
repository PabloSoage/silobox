//! The half of the supervisor that works with the memory of the container: its network, its
//! folders, its timers and its processes.
//!
//! A program that found a mistake in this engine could write in that memory, and with it make
//! this process do what it wanted. So it has no more rights than the programs, but for the
//! network, and has to [ask](crate::wire) the [guard](crate::guard) for the rest.

use std::fs::File;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Threading::WaitForSingleObject;

use crate::errno::Errno;
use crate::host::{self, Streams};
use crate::jail::{self, Prisoner};
use crate::kernel::{End, Key, SPARE, SUPERVISOR, Slot};
use crate::shared::{self, EVENTS, SLOTS, kernel};
use crate::tree::{Kind, Node, Tree};
use crate::wire::{self, Command, Order, Reply, Start, Want};
use crate::{
    Program, bridge, changes, folders, gpu, memory, net, pack, processes, thread, timers, vulkan,
};

/// Its first argument.
pub const NAME: &str = "inner";

/// Whether the memory of the first addresses is there for the programs.
static LOW: OnceLock<bool> = OnceLock::new();

/// Does all until the container ends. The argument is where the orders come from.
pub fn run(orders: usize) -> Result<(), String> {
    let mut orders = wire::take(orders);
    let start: Start = wire::receive_all(&mut orders).map_err(|e| e.to_string())?;
    let mut answers = wire::take(start.answer);
    let last = match contain(start, orders, &mut answers) {
        Ok(code) => Reply::Ended(code),
        Err(error) => Reply::Failed(error),
    };
    wire::send(&mut answers, &last).map_err(|e| e.to_string())
}

fn contain(start: Start, orders: File, answers: &mut File) -> Result<i32, String> {
    let program = &start.program;
    wire::start(start.line);
    thread::prepare()?;
    let low = memory::reserve()?;
    shared::start(&start.handles)?;
    kernel(|k| {
        k.slots.resize_with(SLOTS, Slot::default);
        k.thread_slots = thread::slot_numbers();
        k.events = (SLOTS..EVENTS).collect();
        k.net.alone = program.alone;
        k.net.address = program.address;
        shared::taps().own = Some(k.net.own());
        k.graphics = program.graphics;
        k.cards.clone_from(&program.cards);
        pack::fill(k, start.steps)?;
        if program.graphics {
            let drivers = vulkan::drivers();
            vulkan::install(&mut k.tree, &drivers).map_err(|e| format!("Vulkan: {e:?}"))?;
            let drivers = drivers.iter().map(|d| d.to_string_lossy().into_owned());
            k.vulkan = drivers.collect();
            if !gpu::install(&mut k.tree)? && k.vulkan.is_empty() {
                return Err(
                    "there is no driver of a graphics card that Linux programs can use".into(),
                );
            }
        }
        for path in &program.empty {
            let made = k.tree.make_empty(path);
            made.map_err(|e| format!("{path} cannot be made: {e:?}"))?;
        }
        add_limits(&mut k.tree, program).map_err(|e| format!("/sys cannot be made: {e:?}"))
    })?;
    let _ = changes::EMPTY.set(program.empty.clone());
    LOW.set(low).map_err(|_| "only once per process")?;
    // Windows gets each kind of network ready the first time, and could not later.
    for at in ["127.0.0.1:0", "[::1]:0"] {
        let _ = std::net::TcpListener::bind(at);
        let _ = std::net::UdpSocket::bind(at);
    }
    for &(at, port) in &program.ports {
        bridge::publish(at, port).map_err(|e| cannot(at, &e))?;
    }
    for &(at, port) in &program.packets {
        bridge::publish_packets(at, port).map_err(|e| cannot(at, &e))?;
    }
    jail::lock()?;

    folders::mount(&program.folders)?;
    std::thread::spawn(bridge::run);
    let mut workers = Workers {
        children: (0..SLOTS).map(|_| None).collect(),
        paused: false,
    };
    workers.look_after()?;
    while kernel(|k| k.idle.is_empty()) {
        // SAFETY: the handle is never closed.
        unsafe { WaitForSingleObject(shared::event(SUPERVISOR), 10) };
        // Fails if they cannot start.
        workers.look_after()?;
    }
    let first = host::launch(program, streams(start.streams), low)?;
    std::thread::spawn(move || obey(orders));
    let _ = wire::send(answers, &Reply::Started(first.number));
    loop {
        workers.look_after()?;
        workers.look_at_pause();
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
            if program.save.is_some() {
                changes::save(false).map_err(|e| format!("the changes cannot be kept: {e}"))?;
            }
            return Ok(end.code());
        }
        let mut until = Instant::now() + Duration::from_millis(50);
        if let Some(next) = timers::look() {
            until = until.min(next);
        }
        if !workers.paused && processes::interrupt() {
            until = until.min(Instant::now() + Duration::from_millis(1));
        }
        for slot in kernel(|k| std::mem::take(&mut k.to_watch)) {
            if let Err(error) = wire::ask::<()>(&Want::Exceptions(slot)) {
                eprintln!("silobox: some exceptions may end a program: {error:?}");
            }
            kernel(|k| k.slots[slot].watched = true);
        }
        // From time to time, to see those that ended without saying.
        processes::pause_for(SUPERVISOR, Some(until));
    }
}

fn streams([input, output, errors]: [usize; 3]) -> Streams {
    Streams {
        input: (input != 0).then(|| wire::take(input)),
        output: wire::take(output),
        errors: wire::take(errors),
    }
}

/// Whether the programs are to be stopped, and who waits for it to be done.
static PAUSE: Mutex<Option<(bool, Option<File>)>> = Mutex::new(None);

/// Does what the guard says, for as long as it is there.
fn obey(mut orders: File) {
    while let Ok(Command { order, answer }) = wire::receive_all(&mut orders) {
        let mut answers = (answer != 0).then(|| wire::take(answer));
        let mut reply = |what: &Reply| {
            if let Some(answers) = &mut answers {
                let _ = wire::send(answers, what);
            }
        };
        match order {
            Order::Exec(program, ends) => {
                if let Some(answers) = answers {
                    std::thread::spawn(move || exec(&program, streams(ends), answers));
                }
            }
            Order::Capture => {
                if let Some(answers) = answers {
                    std::thread::spawn(move || capture(answers));
                }
            }
            Order::Share => {
                std::thread::spawn(move || {
                    folders::share();
                    if let Some(mut answers) = answers {
                        let _ = wire::send(&mut answers, &Reply::Done);
                    }
                });
            }
            Order::Pause(paused) => {
                *PAUSE.lock().unwrap_or_else(PoisonError::into_inner) = Some((paused, answers));
            }
            Order::Stop(signal) => host::stop(signal),
            Order::Signal(number, signal) => host::signal(number, signal),
            Order::Resize(number, size) => host::resize(number, size),
            Order::Used => reply(&Reply::Used(kernel(|_| shared::store().used()))),
            Order::Processes => reply(&Reply::Processes(kernel(|k| {
                let all = k.processes.iter().filter(|(_, p)| p.ended.is_none());
                shared::privately(|| all.map(|(&n, p)| processes::tell(n, p)).collect())
            }))),
            Order::Copy => {
                if let Some(mut answers) = answers {
                    std::thread::spawn(move || {
                        let done = changes::save(true).map_err(|e| e.to_string());
                        let reply = done.map_or_else(Reply::Failed, |()| Reply::Done);
                        let _ = wire::send(&mut answers, &reply);
                    });
                }
            }
            Order::Hosts(name, more) => {
                let done = kernel(|k| {
                    let text = hosts(k.net.own(), &name, &more);
                    k.tree.put_file("etc", "hosts", text.as_bytes())
                });
                reply(&done.map_or_else(Reply::Failed, |()| Reply::Done));
            }
        }
    }
}

fn exec(program: &Program, streams: Streams, mut answers: File) {
    let low = LOW.get().copied().unwrap_or_default();
    let last = match host::launch(program, streams, low) {
        Ok(started) => {
            let _ = wire::send(&mut answers, &Reply::Started(started.number));
            Reply::Ended(started.wait())
        }
        Err(error) => Reply::Failed(error),
    };
    let _ = wire::send(&mut answers, &last);
}

fn capture(answers: File) {
    let mut answers = answers;
    host::capture(|bytes| wire::send_bytes(&mut answers, bytes).is_ok());
}

/// Puts the files that say how to use the network and who the container is.
pub fn add_host_files(
    tree: &mut Tree,
    own: Ipv4Addr,
    name: &str,
    more: &[(String, String)],
    servers: &[String],
) -> Result<(), String> {
    let servers: String = servers
        .iter()
        .map(|s| format!("nameserver {s}\n"))
        .collect();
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

/// The processes of Windows of a container.
struct Workers {
    children: Vec<Option<Prisoner>>,
    /// They are stopped where they were.
    paused: bool,
}

impl Workers {
    /// Starts as many as needed for some to be waiting, and takes note of those that have ended.
    fn look_after(&mut self) -> Result<(), String> {
        for (slot, child) in self.children.iter_mut().enumerate() {
            let Some(status) = child.as_ref().and_then(Prisoner::status) else {
                continue;
            };
            if let Some(child) = child.take() {
                shared::forget_process(child.handle());
            }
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
                eprintln!(
                    "silobox: process {number} was lost ({status:#x}) {}",
                    shared::told()
                );
                kernel(|k| k.end(number, End::Signal(11)));
            }
        }
        loop {
            let enough = kernel(|k| k.idle.len() + k.starting >= SPARE);
            let free = (1..SLOTS).find(|&s| self.children[s].is_none());
            let (false, Some(slot)) = (enough, free) else {
                return Ok(());
            };
            let child = wire::ask_file(&Want::Worker(slot))
                .map_err(|_| "a process to run programs cannot be started")?;
            let child = Prisoner::given(child);
            shared::add_process(child.handle());
            self.children[slot] = Some(child);
            kernel(|k| k.starting += 1);
        }
    }
}

impl Workers {
    /// Stops the programs where they are, or lets them go on, if somebody has asked for it.
    fn look_at_pause(&mut self) {
        let asked = PAUSE.lock().unwrap_or_else(PoisonError::into_inner).take();
        let Some((paused, answers)) = asked else {
            return;
        };
        if paused != self.paused {
            // With the lock, none of them is in the middle of a change, or has it itself.
            kernel(|_| {
                for child in self.children.iter().flatten() {
                    child.pause(paused);
                }
            });
            self.paused = paused;
        }
        if let Some(mut answers) = answers {
            let _ = wire::send(&mut answers, &Reply::Done);
        }
    }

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
