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

use crate::errno::Errno;
use crate::host::{self, Streams};
use crate::jail;
use crate::kernel::{Key, SUPERVISOR, Slot};
use crate::shared::{self, EVENTS, SLOTS, kernel};
use crate::tree::{Kind, Node, Tree};
use crate::wire::{self, Command, Order, Reply, Save, Start, Want};
use crate::{
    Near, Program, audit, bridge, changes, folders, gpu, memory, names, net, pack, plug, processes,
    sampler, serial, thread, timers, vulkan, wires,
};

#[cfg_attr(not(target_os = "linux"), path = "workers.rs")]
#[cfg_attr(target_os = "linux", path = "linux/workers.rs")]
mod workers;

use workers::Workers;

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
    if program.narrow {
        memory::be_for_narrow();
    }
    let low = memory::reserve()?;
    shared::start(&start.handles)?;
    let mut canary = [0; 8];
    // The first one is zero, as in Linux: texts that are too long stop there.
    if !crate::facts::random(&mut canary[1..]) {
        return Err("there are no random numbers".into());
    }
    let canary = u64::from_le_bytes(canary);
    if start.audit != 0 {
        audit::start(wire::take(start.audit));
    }
    kernel(|k| {
        k.slots.resize_with(SLOTS, Slot::default);
        k.thread_slots = thread::slot_numbers();
        k.canary = canary;
        k.events = (SLOTS..EVENTS).collect();
        k.net.alone = program.alone;
        k.net.no_host = program.extra.no_host;
        k.net.way = program.extra.way()?;
        k.net.proxy_at = program.extra.proxy_at;
        k.net.same = program.extra.same_network;
        crate::net::SAME.store(k.net.same, std::sync::atomic::Ordering::Relaxed);
        k.net.is_narrow = program.extra.sandbox;
        k.net.has_devices = !program.usb.is_empty();
        k.net.inside = program.inside;
        k.net.near = program.near.as_deref().map(ends);
        k.net.address = program.address;
        k.processors = chosen(&program.extra.processors)?;
        k.reaps = program.extra.first;
        k.is_tight = program.extra.sandbox;
        k.tree.shared_size = program.extra.shared;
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
        let extra = &program.extra;
        if ![&extra.names, &extra.search, &extra.looks]
            .iter()
            .all(|l| l.is_empty())
        {
            let all = if extra.names.is_empty() {
                &k.net.servers
            } else {
                &extra.names
            };
            let text: String = all.iter().map(|n| format!("nameserver {n}\n")).collect();
            let text = extra.resolver(&text);
            k.tree.put_file("etc", "resolv.conf", text.as_bytes())?;
        }
        for (name, value) in &program.extra.settings {
            k.tree
                .put_setting(name, value)
                .map_err(|e| format!("{name}: {e:?}"))?;
        }
        for path in &program.empty {
            if k.tree.is_open_place(path) != Ok(true) {
                return Err(folders::closed(path));
            }
            let made = k.tree.make_empty(path);
            made.map_err(|e| format!("{path} cannot be made: {e:?}"))?;
        }
        plug::set(k, program.usb.clone());
        for (number, (from, to)) in (0..).zip(serial::ports_of(program)) {
            let made = k.tree.add_port(number, &from, &to);
            made.map_err(|e| format!("{to} cannot be made: {e:?}"))?;
        }
        add_limits(&mut k.tree, program).map_err(|e| format!("/sys cannot be made: {e:?}"))
    })?;
    // Before there are more threads.
    let mut workers = Workers::new();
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
    if kernel(|k| k.net.way.is_used()) {
        names::start().map_err(|e| format!("the names cannot be answered: {e}"))?;
    }
    jail::lock()?;

    folders::mount(&program.folders)?;
    kernel(|k| {
        k.most = program.extra.processes;
        if program.extra.read_only {
            k.tree.close(&program.empty);
        }
    });
    std::thread::spawn(bridge::run);
    let only_read = program.extra.usb_only_read;
    std::thread::spawn(move || plug::run(only_read));
    std::thread::spawn(wires::run);
    workers.look_after()?;
    while kernel(|k| k.idle.is_empty()) {
        processes::sleep_until(SUPERVISOR, Some(Instant::now() + Duration::from_millis(10)));
        // Fails if they cannot start.
        workers.look_after()?;
    }
    if let Some(rate) = program.profile {
        sampler::start_first(rate);
    }
    let first = host::launch(program, streams(start.streams), low)?;
    std::thread::spawn(move || obey(orders));
    let _ = wire::send(answers, &Reply::Started(first.number));
    if program.save.is_some() && !program.extra.read_only {
        std::thread::spawn(changes::follow);
    }
    #[cfg(unix)]
    crate::limits::look_after(program);
    loop {
        workers.look_after()?;
        look_at_pause(&mut workers);
        let end = kernel(|k| {
            if k.net.look_at_open() {
                k.wake(&[Key::Bridge(0)]);
            }
            k.asked.get(&1).copied().flatten()
        });
        if let Some(end) = end {
            workers.end();
            sampler::SESSION.finish();
            first.finish();
            folders::finish();
            pack::save_codes();
            if program.save.is_some() {
                changes::save(Save::All).map_err(|e| format!("the changes cannot be kept: {e}"))?;
            }
            audit::finish();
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
            Order::Exec(program, ends, tool) => {
                if let Some(answers) = answers {
                    let streams = streams(ends);
                    std::thread::spawn(move || exec(*program, tool, streams, answers));
                }
            }
            Order::Capture => {
                if let Some(answers) = answers {
                    std::thread::spawn(move || capture(answers));
                }
            }
            Order::Profile(rate, time) => {
                if let Some(answers) = answers {
                    let time = time.map(Duration::from_micros);
                    std::thread::spawn(move || sampler::answer(rate, time, answers));
                }
            }
            Order::EndProfile => sampler::SESSION.stop(),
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
            Order::Usb(all) => kernel(|k| {
                // A copy in the memory of all.
                plug::set(k, all.clone());
            }),
            Order::Used => reply(&Reply::Used(kernel(|_| shared::store().used()))),
            Order::Processes => reply(&Reply::Processes(kernel(|k| {
                let all = k.processes.iter().filter(|(_, p)| p.ended.is_none());
                shared::privately(|| all.map(|(&n, p)| processes::tell(n, p)).collect())
            }))),
            Order::Copy => {
                if let Some(mut answers) = answers {
                    std::thread::spawn(move || {
                        let done = changes::save(Save::Copy).map_err(|e| e.to_string());
                        let reply = done.map_or_else(Reply::Failed, |()| Reply::Done);
                        let _ = wire::send(&mut answers, &reply);
                    });
                }
            }
            Order::Near(near) => {
                kernel(|k| {
                    let wake = k.net.set_near(near.as_deref().map(ends));
                    k.wake(wake.as_slice());
                });
                reply(&Reply::Done);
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

fn exec(mut program: Program, tool: Option<Vec<u8>>, streams: Streams, mut answers: File) {
    /// Where what the image does not have is, in `dev`, that is never of an image.
    const TOOL: &str = "silobox-tool";
    let low = LOW.get().copied().unwrap_or_default();
    let put = tool.map_or(Ok(()), |tool| {
        if let Some(name) = program.arguments.first_mut() {
            *name = format!("/dev/{TOOL}");
        }
        kernel(|k| k.tree.put_program("dev", TOOL, &tool))
    });
    let last = match put.and_then(|()| host::launch(&program, streams, low)) {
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

/// The ends of the addresses of other containers, which is where they differ.
fn ends(near: &[Near]) -> Vec<u8> {
    near.iter().map(|(ip, _)| ip.octets()[3]).collect()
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

/// A bit for each of these processors. Nothing if they are not said, or Linux already keeps to them.
fn chosen(which: &[u32]) -> Result<Option<u64>, String> {
    if which.is_empty() || cfg!(target_os = "linux") {
        return Ok(None);
    }
    let bits = which.iter().filter_map(|n| 1_u64.checked_shl(*n));
    let bits = bits.fold(0, |a, b| a | b) & crate::processes::all_processors();
    if bits == 0 {
        return Err("this computer does not have the processors of --cpuset-cpus".into());
    }
    Ok(Some(bits))
}

/// Says what the container may use where Linux says it, as many programs look there to know how
/// much to take.
fn add_limits(tree: &mut Tree, program: &Program) -> Result<(), Errno> {
    let directory = tree.make_path("sys/fs/cgroup")?;
    let memory = program.memory.map_or("max".into(), |m| m.to_string());
    let processor = program.processor.map_or("max 100000".into(), |rate| {
        let all = crate::proc::processors() as u64;
        // The rate is not that exact.
        let part = (u64::from(rate) * all * 10).next_multiple_of(500) / 1000 * 1000;
        format!("{} 100000", part.max(1000))
    });
    let swap = match (program.memory, program.extra.swap) {
        // The other systems do not give it any.
        _ if !cfg!(target_os = "linux") => "0".into(),
        (None, _) | (_, Some(u64::MAX)) => "max".into(),
        (Some(memory), swap) => swap.unwrap_or(memory).to_string(),
    };
    let processes = program.extra.processes;
    let processes = processes.map_or("max".into(), |p| p.to_string());
    for (name, text) in [
        ("cgroup.controllers", "cpu memory".to_owned()),
        ("memory.max", memory),
        ("memory.high", "max".into()),
        ("memory.swap.max", swap),
        ("cpu.max", processor),
        ("pids.max", processes),
    ] {
        let node = Node::new(Kind::File((text + "\n").into_bytes().into()), 0o444);
        tree.add(directory, name, node)?;
    }
    Ok(())
}

/// Stops the programs where they are, or lets them go on, if somebody has asked for it.
fn look_at_pause(workers: &mut Workers) {
    let asked = PAUSE.lock().unwrap_or_else(PoisonError::into_inner).take();
    let Some((paused, answers)) = asked else {
        return;
    };
    #[cfg(unix)]
    crate::limits::PAUSED.store(paused, std::sync::atomic::Ordering::SeqCst);
    workers.pause(paused);
    if let Some(mut answers) = answers {
        let _ = wire::send(&mut answers, &Reply::Done);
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
