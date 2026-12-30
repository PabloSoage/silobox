//! Looks after the container of this process: starts its programs, carries what they read and write,
//! and knows what they use.

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use silobox_common::{
    FILES, Mine, Near, ProcessInfo, Program, Streams, Usage, UsbDevice, UsbNews, WORK,
};
use silobox_profile::{Profile, Session};

use crate::groups::Group;
use crate::wire::{Order, Plug, Reply, Start, receive, send};
use crate::{WORKER, fpga, gpu, inside, near, net, plain, sampler, sys, way};

/// The files of a container, before it starts.
#[derive(Default)]
pub struct Setup {
    /// From the one of the base on.
    layers: Vec<PathBuf>,
    changes: Option<PathBuf>,
    name: String,
    hosts: Vec<(String, String)>,
    /// The ones that are only for this time.
    own: Vec<PathBuf>,
}

impl Setup {
    /// The files in a tar, over the ones there are.
    pub fn add_tar(&mut self, tar: impl Read) -> io::Result<()> {
        let folder = silobox_common::private_folder()?;
        self.own.push(folder.clone());
        let path = folder.join("layer");
        silobox_common::pack(tar, &path)?;
        self.layers.push(path);
        Ok(())
    }

    /// The files in a pack, over the ones there are.
    pub fn add_layer(&mut self, path: &Path) -> Result<(), String> {
        if !path.join(FILES).is_dir() {
            return Err(format!("{} is not a layer", path.display()));
        }
        self.layers.push(path.to_owned());
        Ok(())
    }

    /// What this same container had changed when it ended, over all its layers. It goes on in
    /// there: from now on it is what [`Program::save`] says.
    pub fn add_changes(&mut self, path: &Path) -> Result<(), String> {
        self.changes = Some(path.to_owned());
        Ok(())
    }

    /// Who it is. `hosts` are more names, with their addresses.
    pub fn add_system(&mut self, name: &str, hosts: &[(String, String)]) -> Result<(), String> {
        name.clone_into(&mut self.name);
        self.hosts = hosts.to_vec();
        Ok(())
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        for path in &self.own {
            let _ = silobox_common::discard(path);
        }
    }
}

/// The container of this process.
struct Running {
    /// The number of its first process, and the process.
    first: i32,
    process: OwnedFd,
    group: Option<Group>,
    since: Instant,
    /// The terminals of its programs, by their number.
    terminals: Mutex<HashMap<u32, OwnedFd>>,
    /// The programs that were started from outside.
    programs: Mutex<HashMap<u32, OwnedFd>>,
    changes: PathBuf,
    made: Vec<String>,
    address: Ipv4Addr,
    /// Whether it is in the network of a card, and has no others.
    is_outside: bool,
    /// Its cables to other containers.
    cables: Mutex<net::Cables>,
    /// Whether its image is for 32 bits.
    narrow: bool,
    /// Whether it is for x86, and this processor is not.
    intel: bool,
    /// Which graphics cards it has, if any.
    cards: Option<Vec<u32>>,
    /// The files of its devices of USB, and what Linux told of them.
    usb: Mutex<(BTreeSet<String>, Vec<UsbNews>)>,
    /// What it was started with, if it has no namespaces.
    plain: Option<Start>,
}

static RUNNING: OnceLock<Running> = OnceLock::new();

fn running() -> Result<&'static Running, String> {
    RUNNING
        .get()
        .ok_or_else(|| "there is no container".to_owned())
}

fn hold<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The number for others of the first program.
const FIRST: u32 = 1;

/// Copies until there is no more, or nobody wants it.
fn copy(from: &mut impl Read, to: &mut impl Write) {
    let mut buffer = vec![0; 64 << 10];
    loop {
        match from.read(&mut buffer) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // A terminal ends with an error.
            Ok(0) | Err(_) => return,
            Ok(size) => {
                let done = to.write_all(&buffer[..size]).and_then(|()| to.flush());
                if done.is_err() {
                    return;
                }
            }
        }
    }
}

/// What carries the input and output of a program, before it is known where to.
struct Carriers {
    streams: Streams,
    /// Our ends of its pipes, if it has no terminal.
    input: Option<PipeWriter>,
    output: Option<(PipeReader, PipeReader)>,
}

impl Carriers {
    /// Makes the pipes, and gives their other ends to the process that is going to start.
    fn new(streams: Streams, terminal: bool, process: &mut Command) -> io::Result<Self> {
        let mut out = Self {
            streams,
            input: None,
            output: None,
        };
        process.stdin(Stdio::null());
        if terminal {
            process.stdout(Stdio::null()).stderr(Stdio::inherit());
            return Ok(out);
        }
        if out.streams.input.is_some() {
            let (theirs, ours) = io::pipe()?;
            process.stdin(theirs);
            out.input = Some(ours);
        }
        let (output, theirs) = io::pipe()?;
        process.stdout(theirs);
        let (errors, theirs) = io::pipe()?;
        process.stderr(theirs);
        out.output = Some((output, errors));
        Ok(out)
    }

    /// Starts to carry. Returns the ones to wait for.
    fn start(self, terminal: Option<&OwnedFd>) -> io::Result<Vec<JoinHandle<()>>> {
        let Streams {
            input,
            mut output,
            mut errors,
        } = self.streams;
        if let Some(terminal) = terminal {
            let mut from = File::from(terminal.try_clone()?);
            let mut to = File::from(terminal.try_clone()?);
            if let Some(mut input) = input {
                thread::spawn(move || {
                    copy(&mut input, &mut to);
                    // What tells a program that there is no more, in a terminal.
                    let _ = to.write_all(&[4]);
                });
            }
            return Ok(vec![thread::spawn(move || copy(&mut from, &mut output))]);
        }
        if let (Some(mut input), Some(mut to)) = (input, self.input) {
            // Nobody waits for this one: it may be reading something that never ends.
            thread::spawn(move || copy(&mut input, &mut to));
        }
        let Some((mut from, mut from_errors)) = self.output else {
            return Ok(Vec::new());
        };
        Ok(vec![
            thread::spawn(move || copy(&mut from, &mut output)),
            thread::spawn(move || copy(&mut from_errors, &mut errors)),
        ])
    }
}

/// A process that is about to be a program.
struct Coming {
    line: UnixStream,
    number: i32,
    /// What it has already said, as it can be faster than who tells its number.
    said: Option<(Reply, Option<OwnedFd>)>,
    carriers: Carriers,
}

/// How a program could not start: a matter of the engine, or of the program, with its code.
enum Problem {
    Ours(String),
    Its(i32),
}

impl From<String> for Problem {
    fn from(why: String) -> Self {
        Self::Ours(why)
    }
}

/// What runs the programs of a container, if they are for ARM of 32 bits and the processor does not.
/// Or what is not of the image, if it is to run that.
fn translator(order: &Order) -> Result<Option<OwnedFd>, String> {
    let program = match order {
        Order::Start(start) if start.guest.is_none() => &start.program,
        Order::Join(_, program) => program,
        Order::Start(start) if start.program.intel => {
            return Err(
                "programs for x86 need namespaces to be translated, and there are none here".into(),
            );
        }
        // There it is what loads them that knows.
        Order::Start(_) | Order::Enter(_) | Order::Plug(_) => return Ok(None),
    };
    if let Some(tool) = &program.tool {
        let bad = |e: io::Error| format!("{}: {e}", tool.display());
        return sys::sealed(tool).map(Some).map_err(bad);
    }
    if program.intel {
        let path = plain::intel_translator()?;
        let bad = |e: io::Error| format!("{}: {e}", path.display());
        return sys::sealed(&path).map(Some).map_err(bad);
    }
    // To try it, or to measure it, where there is no need of it.
    let is_asked = std::env::var_os("SILOBOX_TRANSLATE").is_some();
    let is_native = !cfg!(target_arch = "aarch64") || !is_asked && sys::runs_narrow();
    if !program.narrow || is_native {
        return Ok(None);
    }
    let path = plain::translator()?;
    let bad = |e: io::Error| format!("{}: {e}", path.display());
    sys::sealed(&path).map(Some).map_err(bad)
}

impl Coming {
    /// Starts one, up to where it can be found.
    fn new(order: &Order, terminal: bool, streams: Streams) -> Result<Self, String> {
        static PROGRAM: OnceLock<OwnedFd> = OnceLock::new();
        let bad = |e: io::Error| format!("the program cannot be started: {e}");
        let program = match PROGRAM.get() {
            Some(program) => program,
            None => {
                // Android only starts what came in the application.
                let made = if plain::is_on() {
                    std::env::current_exe()
                        .and_then(File::open)
                        .map(OwnedFd::from)
                } else {
                    sys::sealed(Path::new("/proc/self/exe"))
                };
                let made = made.map_err(bad)?;
                PROGRAM.get_or_init(|| made)
            }
        };
        let translator = translator(order)?;
        let (line, theirs) = UnixStream::pair().map_err(bad)?;
        let path = format!("/proc/self/fd/{}", program.as_raw_fd());
        let mut process = Command::new(path);
        process
            .arg0("silobox")
            .args([WORKER, inside::NAME])
            .env_clear()
            .current_dir("/");
        if plain::is_on() {
            process.env(plain::ASKED, "1");
        }
        let carriers = Carriers::new(streams, terminal, &mut process).map_err(bad)?;
        let number = theirs.as_raw_fd();
        // SAFETY: only copies a file to where the other one looks for it, with calls that are
        // good between `fork` and `exec`.
        unsafe {
            process.pre_exec(move || {
                if number == inside::LINE {
                    sys::check(libc::fcntl(number, libc::F_SETFD, 0))?;
                } else {
                    sys::check(libc::dup2(number, inside::LINE))?;
                }
                Ok(())
            });
        }
        let mut child = process.spawn().map_err(bad)?;
        // With it go our copies of its ends of the pipes.
        drop(process);
        drop(theirs);
        send(&line, order, translator.as_ref()).map_err(bad)?;
        let mut said = None;
        let number = loop {
            match receive::<Reply>(&line) {
                Ok(Some((Reply::Process(number), _))) => break Ok(number),
                Ok(Some(other)) => said = Some(other),
                Ok(None) => {
                    break Err(match said.take() {
                        Some((Reply::Failed(why, _), _)) => why,
                        _ => "the program cannot be started".into(),
                    });
                }
                Err(e) => break Err(bad(e)),
            }
        };
        let _ = child.wait();
        Ok(Self {
            line,
            number: number?,
            said,
            carriers,
        })
    }

    /// Waits until it is ready, which is with its terminal if it has one.
    fn ready(&mut self) -> Result<(Vec<String>, Option<OwnedFd>), String> {
        let said = match self.said.take() {
            None => receive::<Reply>(&self.line).map_err(|e| e.to_string())?,
            said => said,
        };
        match said {
            Some((Reply::Ready(made), terminal)) => Ok((made, terminal)),
            Some((Reply::Failed(why, _), _)) => Err(why),
            _ => Err("the container has ended before it started".into()),
        }
    }

    /// Lets it be the program.
    fn go(mut self, terminal: Option<&OwnedFd>) -> Result<Vec<JoinHandle<()>>, Problem> {
        let bad = |e: io::Error| e.to_string();
        send(&self.line, &(), None).map_err(bad)?;
        // It closes the line when it is the program.
        let mut said = receive::<Reply>(&self.line).map_err(bad)?;
        #[cfg(target_arch = "x86_64")]
        if let Some((Reply::Sockets(tight), Some(asks))) = said {
            crate::sockets::serve(asks, self.number, tight).map_err(bad)?;
            said = receive::<Reply>(&self.line).map_err(bad)?;
        }
        if let Some((Reply::Warden(roots, most), Some(asks))) = said {
            if let Some(end) = terminal {
                crate::warden::has_terminal(end);
            }
            crate::warden::serve(asks, roots, most).map_err(bad)?;
            said = receive::<Reply>(&self.line).map_err(bad)?;
        }
        match said {
            None => Ok(self.carriers.start(terminal).map_err(bad)?),
            Some((Reply::Failed(why, Some(code)), _)) => {
                let text = format!("silobox: {why}\n");
                let _ = self.carriers.streams.errors.write_all(text.as_bytes());
                Err(Problem::Its(code))
            }
            Some((Reply::Failed(why, None), _)) => Err(Problem::Ours(why)),
            _ => Err(Problem::Ours("the program cannot be started".into())),
        }
    }

    /// Ends it, as it is not going to be anything.
    fn give_up(number: i32) {
        // SAFETY: takes numbers. It is a child that nobody has waited for.
        unsafe { libc::kill(number, libc::SIGKILL) };
        let _ = sys::wait_for(number);
    }
}

/// A program that has been started in the container.
pub struct Started {
    /// Its number.
    pub number: u32,
    /// If the other engine has it.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    other: Option<engine::Started>,
    /// Its process, or how it ended if it never was the program.
    process: Result<i32, i32>,
    carriers: Vec<JoinHandle<()>>,
}

impl Started {
    /// Waits for it to end and for all its output to be out.
    pub fn wait(self) -> i32 {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if let Some(other) = self.other {
            return other.wait();
        }
        let code = match self.process {
            Ok(process) => sys::wait_for(process).unwrap_or(128 + 9),
            Err(code) => code,
        };
        if let Ok(running) = running() {
            hold(&running.programs).remove(&self.number);
        }
        if self.number == FIRST && running().is_ok_and(|r| r.plain.is_some()) {
            // Any of them can still have its output.
            end_all();
        }
        for carrier in self.carriers {
            let _ = carrier.join();
        }
        if let Ok(running) = running() {
            hold(&running.terminals).remove(&self.number);
        }
        code
    }

    /// What changes the size of its terminal, to be used from anywhere.
    pub fn resizer(&self) -> impl Fn((u16, u16)) + Send + use<> {
        let number = self.number;
        move |size| resize(number, size)
    }
}

/// Starts another program in the container that this process runs.
pub fn exec(program: &Program, streams: Streams) -> Result<Started, String> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return engine::exec(program, streams).map(|other| Started {
            number: other.number,
            other: Some(other),
            process: Ok(0),
            carriers: Vec::new(),
        });
    }
    let running = running()?;
    let mut program = program.clone();
    if let Some(cards) = &running.cards {
        program.cards.clone_from(cards);
        gpu::tell(&mut program);
    }
    let order = match &running.plain {
        None => {
            program.narrow = running.narrow;
            program.intel = running.intel;
            Order::Join(running.first, Box::new(program.clone()))
        }
        Some(start) => {
            let mut start = start.clone();
            let all = std::mem::replace(&mut start.program, program.clone());
            start.program.folders = all.folders;
            start.program.empty = all.empty;
            start.program.ports = all.ports;
            start.program.packets = all.packets;
            start.program.alone = all.alone;
            start.program.address = all.address;
            start.program.extra.same_network = all.extra.same_network;
            Order::Enter(Box::new(start))
        }
    };
    let mut coming = Coming::new(&order, program.terminal.is_some(), streams)?;
    let process = coming.number;
    let number = process as u32;
    let start = || {
        if let Some(group) = &running.group {
            group.add(process).map_err(|e| e.to_string())?;
        }
        let (_, terminal) = coming.ready()?;
        let handle = sys::open_process(process).map_err(|e| e.to_string())?;
        hold(&running.programs).insert(number, handle);
        let carriers = coming.go(terminal.as_ref());
        if let (Ok(_), Some(terminal)) = (&carriers, terminal) {
            hold(&running.terminals).insert(number, terminal);
        }
        carriers
    };
    match start() {
        Ok(carriers) => Ok(Started {
            number,
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            other: None,
            process: Ok(process),
            carriers,
        }),
        Err(problem) => {
            Coming::give_up(process);
            hold(&running.programs).remove(&number);
            match problem {
                Problem::Ours(why) => Err(why),
                Problem::Its(code) => Ok(Started {
                    number,
                    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                    other: None,
                    process: Err(code),
                    carriers: Vec::new(),
                }),
            }
        }
    }
}

/// Whether a program does something of its own with a signal.
fn handles(process: i32, signal: u32) -> bool {
    let text = fs::read_to_string(format!("/proc/{process}/status")).unwrap_or_default();
    // The same call in the programs of 32 bits, before and after 2038 was thought of.
    const OLD: [&str; 2] = ["177", "421"];
    // While a thread waits for signals, as `tini` does, Linux tells that they are not blocked.
    let waits = || {
        let threads = fs::read_dir(format!("/proc/{process}/task")).into_iter();
        threads.flatten().flatten().any(|thread| {
            let call = fs::read_to_string(thread.path().join("syscall")).unwrap_or_default();
            let call = call.split(' ').next().unwrap_or_default();
            call == libc::SYS_rt_sigtimedwait.to_string() || OLD.contains(&call)
        })
    };
    // Or it can be blocked, to read it from a file.
    ["SigCgt:", "SigBlk:"].iter().any(|name| {
        let line = text.lines().find_map(|l| l.strip_prefix(name));
        let set = line.and_then(|l| u64::from_str_radix(l.trim(), 16).ok());
        set.unwrap_or(0) >> (signal - 1) & 1 == 1
    }) || waits()
}

/// Asks the program of the container to end with a signal. Without a handler for it, Linux would
/// do nothing, as it is the first process of its own, and there would be nothing to wait for: it
/// ends now.
pub fn stop(signal: u32) {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return engine::stop(signal);
    }
    if let Ok(running) = running() {
        let signal = if (1..=64).contains(&signal) && handles(running.first, signal) {
            signal
        } else {
            9
        };
        let _ = sys::send_signal(&running.process, signal);
    }
}

/// Sends a signal to a program that was started from outside.
pub fn signal(number: u32, signal: u32) {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return engine::signal(number, signal);
    }
    let Ok(running) = running() else { return };
    if number == FIRST {
        let _ = sys::send_signal(&running.process, signal);
    } else if let Some(process) = hold(&running.programs).get(&number) {
        let _ = sys::send_signal(process, signal);
    }
}

/// The lists of users and groups of the image, with who runs the container in them.
fn own_users(mine: &Mine, roots: &[PathBuf]) -> [(&'static str, String); 2] {
    let read = |name: &str| {
        let how = rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK;
        let found = roots.iter().find_map(|root| {
            let folder = crate::files::open(root).ok()?;
            silobox_common::open_in(&folder, Path::new(name), how).ok()
        });
        let file = found.map(fs::File::from);
        let file = file.filter(|f| f.metadata().is_ok_and(|m| m.is_file()));
        let mut text = String::new();
        if let Some(file) = file {
            let _ = io::Read::take(file, silobox_common::MOST).read_to_string(&mut text);
        }
        text
    };
    let Mine {
        user,
        group,
        name,
        home,
    } = mine;
    let with = |file: &str, number: u32, line: String| {
        // Whoever had its name or its number would be found first.
        let number = number.to_string();
        let text = read(file);
        let others = text.lines().filter(|l| {
            let mut parts = l.split(':');
            parts.next() != Some(name) && parts.nth(1) != Some(&number)
        });
        others
            .chain([&*line])
            .fold(String::new(), |all, l| all + l + "\n")
    };
    [
        (
            "passwd",
            with(
                "etc/passwd",
                *user,
                format!("{name}:x:{user}:{group}::{home}:/bin/sh"),
            ),
        ),
        (
            "group",
            with("etc/group", *group, format!("{name}:x:{group}:")),
        ),
    ]
}

/// The text of `/etc/hosts`.
fn hosts(own: Ipv4Addr, is_outside: bool, name: &str, more: &[(String, String)]) -> String {
    let mut hosts =
        format!("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n{own}\t{name}\n");
    // In the network of a card nobody finds this computer through that card.
    if !is_outside {
        hosts += &format!("{}\thost.docker.internal\n", net::HOST);
    }
    for (name, address) in more {
        hosts += &format!("{address}\t{name}\n");
    }
    if plain::is_on() {
        return plain::hosts(&hosts);
    }
    hosts
}

/// Where the files that are only of a container are, beside the ones that it changes.
fn own_files(changes: &Path) -> PathBuf {
    changes.join("own")
}

/// Writes `/etc/hosts` again: the name of the container, and the ones that it has to know with
/// their addresses.
pub fn set_hosts(name: &str, more: &[(String, String)]) -> Result<(), String> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return engine::set_hosts(name, more);
    }
    let running = running()?;
    let text = hosts(running.address, running.is_outside, name, more);
    // The same file, which is the one that the container has, and never without the first names.
    let path = own_files(&running.changes).join("hosts");
    let write = || {
        let mut file = File::options().write(true).open(path)?;
        file.write_all(text.as_bytes())?;
        file.set_len(text.len() as u64)
    };
    write().map_err(|e: io::Error| e.to_string())
}

/// The networks where the container is from now on, and the others that are in them.
pub fn set_networks(networks: &[String], near: Option<&[Near]>) -> Result<(), String> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return engine::set_networks(networks, near);
    }
    let running = running()?;
    if running.plain.is_some() || running.is_outside {
        return Ok(());
    }
    let near = near.unwrap_or_default();
    hold(&running.cables)
        .set(running.first, running.address, networks, near)
        .map_err(|e| format!("the network of the container: {e}"))
}

fn all_of(all: &[UsbDevice]) -> (BTreeSet<String>, Vec<UsbNews>) {
    let nodes = all.iter().flat_map(|d| d.nodes.clone()).collect();
    (nodes, all.iter().flat_map(UsbDevice::news).collect())
}

/// The devices of USB that the container has from now on, and no others.
pub fn set_usb(all: Vec<UsbDevice>) -> Result<(), String> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return engine::set_usb(all);
    }
    let running = running()?;
    if running.plain.is_some() {
        // It sees the ones of the computer, but in Android.
        let own = running.changes.join("own");
        if crate::usb::places(&own).next().is_some() {
            return crate::usb::put(&own, &all).map_err(|e| e.to_string());
        }
        return Ok(());
    }
    let mut known = hold(&running.usb);
    let now = all_of(&all);
    let old = std::mem::replace(&mut *known, now);
    // Programs take the drivers away from a device, and then only some of its files go.
    let is_told = |all: &[UsbNews], one: &UsbNews| all.iter().any(|n| n.path == one.path);
    let gone = old.1.iter().rev().filter(|n| !is_told(&known.1, n));
    let come = known.1.iter().filter(|n| !is_told(&old.1, n));
    let plug = Plug {
        first: running.first,
        put: known.0.difference(&old.0).cloned().collect(),
        take: old.0.difference(&known.0).cloned().collect(),
        news: gone
            .map(|n| (false, n.clone()))
            .chain(come.map(|n| (true, n.clone())))
            .collect(),
    };
    if plug.put.is_empty() && plug.take.is_empty() && plug.news.is_empty() {
        return Ok(());
    }
    let nobody = Streams {
        input: None,
        output: Box::new(io::sink()),
        errors: Box::new(io::sink()),
    };
    let order = Order::Plug(Box::new(plug));
    Coming::new(&order, false, nobody)?.ready().map(drop)
}

/// Tells the container that another one is going to use its volumes. Here all of them have the
/// same files, and there is nothing to do.
pub fn share_volumes() -> Result<(), String> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return engine::share_volumes();
    }
    Ok(())
}

/// Stops all the programs of the container where they are, or lets them go on.
pub fn pause(paused: bool) -> Result<(), String> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return engine::pause(paused);
    }
    let running = running()?;
    if let Some(group) = &running.group {
        return group.freeze(paused).map_err(|e| e.to_string());
    }
    let signal = if paused { libc::SIGSTOP } else { libc::SIGCONT };
    for (process, _) in members(running)? {
        // SAFETY: takes numbers.
        unsafe { libc::kill(process, signal) };
    }
    Ok(())
}

/// Changes the size of the terminal of a program that was started from outside: its columns and
/// its rows.
pub fn resize(number: u32, size: (u16, u16)) {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return engine::resize(number, size);
    }
    let Ok(running) = running() else { return };
    if let Some(terminal) = hold(&running.terminals).get(&number) {
        let size = libc::winsize {
            ws_row: size.1,
            ws_col: size.0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: the structure is the one of this call.
        unsafe { libc::ioctl(terminal.as_raw_fd(), libc::TIOCSWINSZ, &size) };
    }
}

/// The processes of the container, by the numbers that they have here, with what Linux says of
/// each.
fn members(running: &Running) -> Result<Vec<(i32, String)>, String> {
    if running.plain.is_some() {
        return Ok(below());
    }
    let bad = |e: io::Error| format!("the programs of the container: {e}");
    let space = |process: i32| fs::read_link(format!("/proc/{process}/ns/pid"));
    let own = space(running.first).map_err(bad)?;
    let mut all = Vec::new();
    for entry in fs::read_dir("/proc").map_err(bad)?.flatten() {
        let Some(number) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        // Those of others cannot even be looked at.
        if space(number).is_ok_and(|s| s == own)
            && let Ok(status) = fs::read_to_string(format!("/proc/{number}/status"))
        {
            all.push((number, status));
        }
    }
    Ok(all)
}

/// All that comes from this process, with what Linux says of each. Those that lose the one that
/// started them come to this one.
pub fn below() -> Vec<(i32, String)> {
    let all = fs::read_dir("/proc").into_iter().flatten().flatten();
    let all: HashMap<i32, (i32, String)> = all
        .filter_map(|entry| {
            let number = entry.file_name().to_str()?.parse().ok()?;
            let status = fs::read_to_string(format!("/proc/{number}/status")).ok()?;
            let above = status.lines().find_map(|l| l.strip_prefix("PPid:"))?;
            Some((number, (above.trim().parse().ok()?, status)))
        })
        .collect();
    let own = std::process::id() as i32;
    let is_below = |mut number: i32| {
        while let Some((above, _)) = all.get(&number) {
            if *above == own {
                return true;
            }
            number = *above;
        }
        false
    };
    let found = all
        .iter()
        .filter(|(n, (_, status))| is_below(**n) && !status.contains("\nState:\tZ"));
    found.map(|(n, (_, status))| (*n, status.clone())).collect()
}

/// Ends all that a container without namespaces has left, as its own would do.
fn end_all() {
    for _ in 0..100 {
        let left = below();
        if left.is_empty() {
            return;
        }
        for (process, _) in left {
            // SAFETY: takes numbers.
            unsafe { libc::kill(process, libc::SIGKILL) };
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// The time of the processors that a process has used.
fn time_of(process: i32) -> Duration {
    let text = fs::read_to_string(format!("/proc/{process}/stat")).unwrap_or_default();
    // Its name goes in brackets, and can have anything.
    let rest = text.rsplit_once(')').map_or("", |t| t.1);
    let numbers = rest.split_whitespace().skip(11).take(2);
    let ticks: u64 = numbers.filter_map(|n| n.parse::<u64>().ok()).sum();
    // SAFETY: takes a number.
    let second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    Duration::from_millis(ticks * 1000 / second)
}

/// The programs that run in the container.
pub fn processes() -> Result<Vec<ProcessInfo>, String> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return engine::processes();
    }
    let all = members(running()?)?;
    let field = |status: &str, name: &str| -> Vec<u32> {
        let line = status.lines().find_map(|l| l.strip_prefix(name));
        let numbers = line.unwrap_or_default().split_whitespace();
        numbers.filter_map(|n| n.parse().ok()).collect()
    };
    // The last one is the one that it has inside.
    let number = |status: &str| field(status, "NSpid:").last().copied().unwrap_or(0);
    let numbers: HashMap<_, _> = all
        .iter()
        .map(|(process, status)| (*process as u32, number(status)))
        .collect();
    let mut out: Vec<_> = all
        .iter()
        .map(|(process, status)| {
            let above = field(status, "PPid:").first().copied().unwrap_or(0);
            let line = fs::read(format!("/proc/{process}/cmdline")).unwrap_or_default();
            let line = line.strip_suffix(&[0]).unwrap_or(&line);
            let arguments = line.split(|b| *b == 0);
            ProcessInfo {
                number: number(status),
                parent: numbers.get(&above).copied().unwrap_or(0),
                user: field(status, "Uid:").first().copied().unwrap_or(0),
                time: time_of(*process),
                arguments: arguments
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect(),
            }
        })
        .collect();
    out.sort_by_key(|p| p.number);
    Ok(out)
}

/// Writes a pack at `path` with what the container has changed until now in its files.
pub fn copy_changes(path: &Path) -> Result<(), String> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return crate::isolated::copy_changes(path);
    }
    let running = running()?;
    // For what is copied to be of one moment. If somebody else had it so, it stays.
    let group = running.group.as_ref().filter(|g| g.freeze(true).is_ok());
    let done = silobox_common::copy(&running.changes, path, &running.made);
    if let Some(group) = group {
        let _ = group.freeze(false);
    }
    done.map_err(|e| e.to_string())
}

/// Gives each packet that comes to the container or goes from it to `to`, from the header of the
/// network on and with its time, until it says that it is enough.
pub fn capture(to: impl FnMut(Duration, &[u8]) -> bool) {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return engine::capture(to);
    }
    if let Ok(running) = running() {
        let _ = net::capture(running.first, to);
    }
}

/// Takes so many samples per second of what the programs of the container do, for that time, or until
/// somebody [says](end_profile) that it is enough, or it ends. Without a rate, tells what has been seen
/// since the start of one with [`Program::profile`].
pub fn profile(rate: Option<u32>, time: Option<Duration>) -> Result<Profile, String> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return engine::profile(rate, time);
    }
    running()?;
    let mut out = Err(String::new());
    sampler::SESSION.take(rate, time, look, |made| out = made);
    out
}

/// Takes no more samples: [`profile`] tells what it has.
pub fn end_profile() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return engine::end_profile();
    }
    sampler::SESSION.stop();
}

fn look(rate: u32, time: Option<Duration>, session: &Session) -> Result<Profile, String> {
    let running = running()?;
    let roots = running.plain.as_ref().map(|start| {
        let mut roots = start.layers.clone();
        roots.push(start.changes.clone());
        roots
    });
    sampler::look(running.first, roots, rate, time, session)
}

/// What the container that this process runs has used.
pub fn usage() -> Usage {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::isolated::is_on() {
        return crate::isolated::usage();
    }
    let Ok(running) = running() else {
        return Usage::default();
    };
    let uptime = running.since.elapsed();
    let known = running.group.as_ref().and_then(|g| g.usage().ok());
    let (processor, memory) = known.unwrap_or_else(|| {
        let all = members(running).unwrap_or_default();
        let memory = all.iter().map(|(_, status)| {
            let line = status.lines().find_map(|l| l.strip_prefix("RssAnon:"));
            let size = line.and_then(|l| l.split_whitespace().next()?.parse::<u64>().ok());
            size.unwrap_or(0) * 1024
        });
        (all.iter().map(|(p, _)| time_of(*p)).sum(), memory.sum())
    });
    Usage {
        uptime,
        processor,
        memory,
    }
}

/// Gets ready the folder where a container leaves what it changes, going on from the last time.
fn open_changes(last: Option<&Path>, path: &Path) -> io::Result<()> {
    if let Some(last) = last.filter(|last| *last != path) {
        if path.exists() {
            silobox_common::discard(path)?;
        }
        fs::rename(last, path)?;
    }
    fs::create_dir_all(path)?;
    // Of a time that did not end well.
    let work = path.join(WORK);
    if work.exists() {
        fs::remove_dir_all(work)?;
    }
    silobox_common::reopen(path)
}

/// Takes away what was only there for something to be mounted on it, if nobody has used it.
fn clean(changes: &Path, made: &[String]) {
    let Ok(root) = File::open(changes.join(FILES)).map(OwnedFd::from) else {
        return;
    };
    for path in made.iter().rev() {
        let (above, name) = path.rsplit_once('/').unwrap_or((".", path));
        let encoded = |text: &str| sys::text(&*silobox_common::encode(text));
        let (Ok(above), Ok(name)) = (encoded(above), encoded(name)) else {
            continue;
        };
        // What the container has changed can lead anywhere, but not out of it.
        let Ok(above) = sys::open_in(&root, &above, libc::O_RDONLY | libc::O_DIRECTORY) else {
            continue;
        };
        let how = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        let Ok(found) = sys::open_at(above.as_raw_fd(), &name, how, 0) else {
            continue;
        };
        let Ok(found) = File::from(found).metadata() else {
            continue;
        };
        let how = match (found.is_dir(), found.len()) {
            (true, _) => libc::AT_REMOVEDIR,
            (false, 0) => 0,
            _ => continue,
        };
        // SAFETY: the text ends in NUL. A folder that has something stays.
        unsafe { libc::unlinkat(above.as_raw_fd(), name.as_ptr(), how) };
    }
}

/// The same as [`run`] with the other engine.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run_isolated(
    setup: &Setup,
    program: &Program,
    streams: Streams,
    started: impl FnOnce(&Started),
) -> Result<i32, String> {
    if cfg!(not(target_env = "musl")) {
        let why = "only the silobox that needs no libraries of the system can isolate the kernel";
        return Err(format!("{why}: build it for x86_64-unknown-linux-musl"));
    }
    if program.narrow {
        return Err("the kernel cannot be isolated from programs of 32 bits".into());
    }
    let files = crate::isolated::Files {
        layers: &setup.layers,
        changes: setup.changes.as_deref(),
        name: &setup.name,
        hosts: &setup.hosts,
    };
    crate::isolated::run(&files, program, streams, |first| {
        started(&Started {
            number: first.number,
            other: None,
            process: Ok(0),
            carriers: Vec::new(),
        });
    })
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn run_isolated(
    _: &Setup,
    _: &Program,
    _: Streams,
    _: impl FnOnce(&Started),
) -> Result<i32, String> {
    Err("the kernel can only be isolated in Linux with an x86-64 processor".into())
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
    let bad = |e: io::Error| format!("the files of the container: {e}");
    let mut setup = Setup::default();
    fill(&mut setup)?;
    if program.extra.isolated {
        return run_isolated(&setup, program, streams, started);
    }
    let mut program = program.clone();
    let changes = match &program.save {
        Some(path) => path.clone(),
        None => {
            let folder = silobox_common::private_folder().map_err(bad)?;
            setup.own.push(folder.clone());
            folder.join("changes")
        }
    };
    open_changes(setup.changes.as_deref(), &changes).map_err(bad)?;
    let mut graphics = if program.graphics {
        gpu::files(&mut program)?
    } else {
        Vec::new()
    };
    graphics.extend(fpga::files(&mut program, &setup.layers));
    let address = match program.address {
        _ if program.alone || program.extra.same_network => Ipv4Addr::LOCALHOST,
        Some(address) => address,
        None => net::NOBODY,
    };
    let own = own_files(&changes);
    fs::create_dir_all(&own).map_err(bad)?;
    let mut mounts = Vec::new();
    for (name, text) in [
        (
            "hosts",
            hosts(address, program.lan.is_some(), &setup.name, &setup.hosts),
        ),
        ("hostname", format!("{}\n", setup.name)),
        ("resolv.conf", program.extra.resolver(&net::names(&program))),
    ] {
        fs::write(own.join(name), text).map_err(bad)?;
        mounts.push((own.join(name), format!("etc/{name}")));
    }
    // What can only read its image needs little of Linux, and there it can be closed.
    let is_bare = plain::can_close(&program);
    let is_plain = plain::is_on() && !is_bare;
    if is_bare && !program.alone {
        program.extra.same_network = true;
    }
    if plain::is_on() && program.inside {
        let why = "without namespaces nothing closes an internal network; see silobox doctor";
        return Err(why.to_owned());
    }
    if is_plain && plain::is_old_alone() {
        eprintln!(
            "silobox: this Linux is too old to close this container; with --read-only it can. See silobox doctor"
        );
    }
    if is_plain && program.extra.read_only && !program.extra.sandbox {
        let why =
            "without namespaces only --sandbox closes the files, or root alone; see silobox doctor";
        return Err(why.to_owned());
    }
    let mut used = None;
    let mut whole = || {
        let (files, held) = near::nearest(plain::together(&setup.layers)?);
        used = held;
        Ok::<_, String>(vec![files])
    };
    let layers = if is_plain {
        // Those that lose the one that started them come here.
        sys::process_control(libc::PR_SET_CHILD_SUBREAPER, 1).map_err(|e| e.to_string())?;
        whole()?
    } else if is_bare {
        whole()?
    } else {
        setup.layers.iter().rev().cloned().collect()
    };
    if let Some(mine) = &program.extra.mine {
        let is_whole = is_plain || is_bare;
        let root = |l: &PathBuf| if is_whole { l.clone() } else { l.join(FILES) };
        let roots: Vec<_> = layers.iter().map(root).collect();
        for (name, text) in own_users(mine, &roots) {
            fs::write(own.join(name), text).map_err(bad)?;
            mounts.push((own.join(name), format!("etc/{name}")));
        }
    }
    let near = is_plain.then(|| way::start_near(&program)).transpose();
    let near = near.map_err(|e| format!("the proxy: {e}"))?.flatten();
    let (_relay, led) = near.unzip();
    let start = Start {
        program: program.clone(),
        led,
        name: setup.name.clone(),
        guest: is_plain.then(plain::guest).transpose()?,
        bare: is_bare,
        layers,
        changes: changes.clone(),
        own: mounts,
        graphics,
    };
    if is_bare && program.extra.is_led() {
        let why = "--proxy and --dns-rule need a network of the container, and here it has the one of the computer";
        return Err(why.to_owned());
    }
    let plain = is_plain.then(|| start.clone());
    let order = Order::Start(Box::new(start));
    let mut coming = Coming::new(&order, program.terminal.is_some(), streams)?;
    let first = coming.number;
    let folder = changes.parent().unwrap_or(&changes);
    let unit = format!("{}-{}", std::process::id(), setup.name);
    let start = || {
        // While it mounts its files, it gets its network and its group.
        let (group, network) = thread::scope(|scope| {
            if is_plain || is_bare {
                plain::share_ports(&program);
                let group = Group::new(first, &unit, &program);
                return (
                    group,
                    Ok(Ok((net::Connection::none(), net::Cables::default()))),
                );
            }
            let network = scope.spawn(|| net::connect(first, &program, folder));
            let group = Group::new(first, &unit, &program);
            (group, network.join())
        });
        // First what the container itself says, as without it nothing else goes well.
        let (made, terminal) = coming.ready()?;
        let (network, cables) = network.map_err(|_| "a thread has ended".to_owned())??;
        let limited = program.memory.is_some()
            || program.processor.is_some()
            || program.extra.processes.is_some();
        let group = match group {
            Err(why) if limited && !is_plain && !is_bare => return Err(Problem::Ours(why)),
            Err(why) if limited => {
                eprintln!("silobox: nothing limits what this container uses: {why}");
                None
            }
            group => group.ok(),
        };
        let running = Running {
            first,
            process: sys::open_process(first).map_err(|e| e.to_string())?,
            group,
            since: Instant::now(),
            terminals: Mutex::default(),
            programs: Mutex::default(),
            changes: changes.clone(),
            made,
            address,
            is_outside: program.lan.is_some(),
            cables: Mutex::new(cables),
            cards: program.graphics.then(|| program.cards.clone()),
            narrow: program.narrow,
            intel: program.intel,
            usb: Mutex::new(all_of(&program.usb)),
            plain,
        };
        let copy = terminal.as_ref().map(OwnedFd::try_clone).transpose();
        if let Some(copy) = copy.map_err(|e| e.to_string())? {
            hold(&running.terminals).insert(FIRST, copy);
        }
        RUNNING
            .set(running)
            .map_err(|_| "only once per process".to_owned())?;
        if let Some(rate) = program.profile {
            sampler::SESSION.begin_first(rate, look);
        }
        Ok((coming.go(terminal.as_ref())?, network))
    };
    let result = start();
    let code = match result {
        Ok((carriers, network)) => {
            let first = Started {
                number: FIRST,
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                other: None,
                process: Ok(first),
                carriers,
            };
            started(&first);
            let code = first.wait();
            sampler::SESSION.finish();
            drop(network);
            Ok(code)
        }
        Err(problem) => {
            Coming::give_up(first);
            match problem {
                Problem::Ours(why) => Err(why),
                Problem::Its(code) => {
                    // For whoever waits for it to start.
                    started(&Started {
                        number: FIRST,
                        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                        other: None,
                        process: Err(code),
                        carriers: Vec::new(),
                    });
                    Ok(code)
                }
            }
        }
    };
    if let Ok(running) = running() {
        clean(&changes, &running.made);
        if running.group.as_ref().is_some_and(Group::was_full) {
            eprintln!("silobox: the container used more memory than it could");
        }
    }
    let _ = fs::remove_dir_all(changes.join(WORK));
    drop(used);
    code
}
