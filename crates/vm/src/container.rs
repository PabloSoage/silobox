//! A container in a machine of its own. The machine only has the kernel and `silobox-machine`, that runs it as silobox does
//! on Linux, and what they say is in [`silobox_common::machine`].

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::Duration;

use silobox_common::machine::{CHANGES, News, ORDERS, Order, Start, port};
use silobox_common::{ProcessInfo, Program, Streams, Usage};

use crate::{Network, Plan, Sockets};

/// What a machine for a container is made of.
pub struct Files<'a> {
    /// The kernel, as an ELF that is not compressed.
    pub kernel: Vec<u8>,
    /// Its first program.
    pub first: Vec<u8>,
    /// The layers of the image, from the one of the base on, each one in a file.
    pub layers: Vec<PathBuf>,
    /// What the container had changed, in a file too.
    pub changes: Option<&'a Path>,
    /// Its name.
    pub name: &'a str,
    /// Other names, with their addresses.
    pub hosts: &'a [(String, String)],
    /// A folder where to have what it changes while it runs.
    pub scratch: PathBuf,
    /// Who knows the names for this computer.
    pub names: Vec<SocketAddr>,
}

/// The address of a machine if it has not been given another, and that of this computer for it.
const OWN: Ipv4Addr = Ipv4Addr::new(172, 30, 0, 2);
const GATE: Ipv4Addr = Ipv4Addr::new(172, 30, 0, 1);

/// The memory of a machine if nothing is said, in bytes. It is only taken as it is used.
const MEMORY: u64 = 4 << 30;
/// The most that it can have.
const MOST_MEMORY: u64 = 1 << 40;
/// The most processors that its kernel knows.
const MOST_PROCESSORS: usize = 64;

#[derive(Default)]
struct State {
    /// Whether each program could start, and how it ended.
    started: HashMap<u32, Result<(), String>>,
    ended: HashMap<u32, i32>,
    /// Answers, by the number of the question.
    answers: HashMap<u32, News>,
    /// It does not say anything any more.
    over: bool,
}

/// The machine of this process.
struct Machine {
    sockets: Sockets,
    orders: Mutex<Box<dyn Write + Send>>,
    state: Mutex<State>,
    changed: Condvar,
    next: AtomicU32,
}

static MACHINE: OnceLock<Arc<Machine>> = OnceLock::new();

/// Whether the container of this process is one of these.
pub fn is_on() -> bool {
    MACHINE.get().is_some()
}

fn machine() -> Result<&'static Arc<Machine>, String> {
    MACHINE
        .get()
        .ok_or_else(|| "there is no container".to_owned())
}

impl Machine {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn order(&self, order: &Order) -> Result<(), String> {
        let mut line = serde_json::to_vec(order).map_err(|e| e.to_string())?;
        line.push(b'\n');
        let mut orders = self.orders.lock().unwrap_or_else(PoisonError::into_inner);
        orders.write_all(&line).map_err(|e| e.to_string())
    }

    /// Waits until the state has something, or there is no more to wait for.
    fn wait<T>(&self, mut find: impl FnMut(&mut State) -> Option<T>) -> Option<T> {
        let mut state = self.lock();
        loop {
            let found = find(&mut state);
            if found.is_some() || state.over {
                return found;
            }
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn ask(&self, order: impl FnOnce(u32) -> Order) -> Result<News, String> {
        let number = self.next.fetch_add(1, Ordering::Relaxed);
        self.order(&order(number))?;
        let answer = self.wait(|state| state.answers.remove(&number));
        answer.ok_or_else(|| "the machine has ended".into())
    }

    /// Hears what the machine says until it ends.
    fn hear(&self, from: impl Read) {
        for line in BufReader::new(from).lines() {
            let Some(news) = line.ok().and_then(|l| serde_json::from_str(&l).ok()) else {
                break;
            };
            let mut state = self.lock();
            match news {
                News::Started(number, how) => {
                    state.started.insert(number, how);
                }
                News::Ended(number, code) => {
                    state.ended.insert(number, code);
                }
                News::Processes(question, _)
                | News::Usage(question, ..)
                | News::Done(question, _) => {
                    state.answers.insert(question, news);
                }
            }
            drop(state);
            self.changed.notify_all();
        }
        self.over();
    }

    fn over(&self) {
        self.lock().over = true;
        self.changed.notify_all();
    }

    /// Takes the input and output of a program there and back, from before it starts.
    fn carry(self: &Arc<Self>, number: u32, terminal: bool, streams: Streams) -> Vec<Carrier> {
        (0..3).for_each(|which| self.sockets.open(port(number, which)));
        let machine = self.clone();
        // It is not waited for: who writes may never end.
        thread::spawn(move || {
            let to = machine.sockets.accept(port(number, 0));
            if let (Ok(mut to), Some(mut from)) = (to, streams.input) {
                copy(&mut from, &mut to);
                to.end_writing();
                // Closed by the machine, when the program ends.
                let _ = io::copy(&mut to, &mut io::sink());
            }
        });
        let ways = [(1, streams.output), (2, streams.errors)];
        let ways = ways.into_iter().take(if terminal { 1 } else { 2 });
        ways.map(|(which, mut to)| {
            let machine = self.clone();
            thread::spawn(move || {
                if let Ok(mut from) = machine.sockets.accept(port(number, which)) {
                    copy(&mut from, &mut to);
                }
            })
        })
        .collect()
    }
}

type Carrier = thread::JoinHandle<()>;

/// Copies until there is no more, or nobody wants it. What comes goes out at once.
fn copy(from: &mut impl Read, to: &mut impl Write) {
    let mut buffer = vec![0; 256 << 10];
    loop {
        match from.read(&mut buffer) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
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

/// A program of the container.
pub struct Started {
    number: u32,
    carriers: Vec<Carrier>,
}

impl Started {
    /// Its number, only for here.
    pub fn number(&self) -> u32 {
        self.number
    }

    /// Waits for it to end and for all its output to be out.
    pub fn wait(self) -> i32 {
        let Ok(machine) = machine() else { return 137 };
        let code = machine.wait(|state| state.ended.remove(&self.number));
        for carrier in self.carriers {
            let _ = carrier.join();
        }
        code.unwrap_or(137)
    }

    /// What changes the size of its terminal, to be used from anywhere.
    pub fn resizer(&self) -> impl Fn((u16, u16)) + Send + use<> {
        let number = self.number;
        move |size| resize(number, size)
    }
}

/// Its first files, as Linux wants them (`Documentation/driver-api/early-userspace/buffer-format.rst`).
fn first_files(first: &[u8]) -> Vec<u8> {
    let mut all = Vec::with_capacity(first.len() + 1024);
    let mut add = |name: &str, mode: u32, device: (u32, u32), data: &[u8]| {
        all.extend(b"070701");
        let fields = [
            1,
            mode,
            0,
            0,
            1,
            0,
            data.len() as u32,
            0,
            0,
            device.0,
            device.1,
            name.len() as u32 + 1,
            0,
        ];
        for field in fields {
            all.extend(format!("{field:08X}").bytes());
        }
        all.extend(name.bytes());
        all.push(0);
        all.resize(all.len().next_multiple_of(4), 0);
        all.extend(data);
        all.resize(all.len().next_multiple_of(4), 0);
    };
    add("dev", 0o040_755, (0, 0), &[]);
    add("dev/console", 0o020_600, (5, 1), &[]);
    add("init", 0o100_755, (0, 0), first);
    add("TRAILER!!!", 0, (0, 0), &[]);
    all
}

/// What the machine says of itself: what is of silobox is told, and the last of the rest is kept in case it goes wrong.
#[derive(Clone, Default)]
struct Console(Arc<Mutex<Vec<u8>>>);

impl Write for Console {
    fn write(&mut self, from: &[u8]) -> io::Result<usize> {
        const KEPT: usize = 16 << 10;
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for &byte in from {
            if byte == b'\n' {
                let start = all.iter().rposition(|b| *b == b'\n').map_or(0, |at| at + 1);
                let line = String::from_utf8_lossy(&all[start..]).into_owned();
                if let Some((_, what)) = line.split_once("silobox: ") {
                    eprintln!("silobox: {}", what.trim_end());
                }
            }
            all.push(byte);
        }
        if all.len() > 2 * KEPT {
            let gone = all.len() - KEPT;
            all.drain(..gone);
        }
        Ok(from.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Console {
    fn last(&self) -> String {
        let all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let text = String::from_utf8_lossy(&all);
        let lines: Vec<_> = text.lines().map(str::trim_end).collect();
        lines[lines.len().saturating_sub(12)..].join("\n")
    }
}

/// How many processors it has: those that it is let use.
fn processors(program: &Program) -> u32 {
    let all = thread::available_parallelism().map_or(1, |n| n.get());
    let some = match (program.extra.processors.len(), program.processor) {
        (0, None) => all,
        // In hundredths of a percent of the computer.
        (0, Some(part)) => (all * part as usize).div_ceil(10_000),
        (some, _) => some,
    };
    some.clamp(1, all.min(MOST_PROCESSORS)) as u32
}

/// Runs a program and the ones that it starts, and returns its exit code. What it changes is left where the program says, in
/// a file.
pub fn run(
    files: Files,
    program: &Program,
    streams: Streams,
    started: impl FnOnce(&Started),
) -> Result<i32, String> {
    let sockets = Sockets::default();
    sockets.open(ORDERS);
    sockets.open(CHANGES);
    let console = Console::default();
    let memory = program.memory.unwrap_or(MEMORY);
    let plan = Plan {
        first_files: first_files(&files.first),
        kernel: files.kernel,
        arguments: match program.extra.unmitigated {
            false => "quiet loglevel=3 rcupdate.rcu_expedited=1".into(),
            true => "quiet loglevel=3 rcupdate.rcu_expedited=1 mitigations=off".into(),
        },
        // The kernel and the first program need some too.
        memory: (memory + (64 << 20)).clamp(128 << 20, MOST_MEMORY) as usize,
        processors: processors(program),
        disks: Vec::new(),
        scratch: Some(files.scratch),
        layers: files.layers,
        folders: program.folders.clone(),
        network: (!program.alone).then(|| Network {
            own: program.address.unwrap_or(OWN),
            gate: GATE,
            reaches_host: !program.extra.no_host,
            names: files.names,
            ports: program.ports.clone(),
            packets: program.packets.clone(),
        }),
        sockets: sockets.clone(),
    };
    let (said, ending) = (console.clone(), sockets.clone());
    let runner = thread::spawn(move || {
        let done = crate::run(plan, console).map_err(|e| e.to_string());
        ending.end();
        done
    });
    let lost = |runner: thread::JoinHandle<Result<(), String>>| match runner.join() {
        Ok(Err(why)) => format!("the machine: {why}"),
        _ => format!("the machine has ended:\n{}", said.last()),
    };
    let Ok(orders) = sockets.accept(ORDERS) else {
        return Err(lost(runner));
    };
    let orders = Arc::new(orders);
    let new = Machine {
        sockets,
        orders: Mutex::new(Box::new(Shared(orders.clone()))),
        state: Mutex::default(),
        changed: Condvar::new(),
        next: AtomicU32::new(2),
    };
    if MACHINE.set(Arc::new(new)).is_err() {
        return Err("there is already a container".into());
    }
    let machine = machine()?;
    thread::spawn(|| {
        let Ok(machine) = self::machine() else { return };
        machine.hear(Shared(orders));
    });
    let mut own = program.clone();
    // Those are of the computer, and mean nothing there.
    own.save = None;
    own.memory = None;
    own.processor = None;
    own.extra.processors.clear();
    own.extra.isolated = false;
    own.address = (!program.alone).then(|| program.address.unwrap_or(OWN));
    // That of the machine is only for it.
    own.extra.same_network = !program.alone;
    own.ports.clear();
    own.packets.clear();
    let before = files.changes.map(File::open).transpose();
    let before = before.map_err(|e| format!("what it had changed: {e}"))?;
    if let Some(mut before) = before {
        machine.sockets.open(port(0, 0));
        thread::spawn(move || {
            let Ok(machine) = self::machine() else { return };
            if let Ok(mut to) = machine.sockets.accept(port(0, 0)) {
                copy(&mut before, &mut to);
            }
        });
    }
    let first = Started {
        number: 1,
        carriers: machine.carry(1, program.terminal.is_some(), streams),
    };
    machine.order(&Order::Start(Box::new(Start {
        program: own,
        name: files.name.to_owned(),
        hosts: files.hosts.to_vec(),
        goes_on: files.changes.is_some(),
        gate: GATE,
    })))?;
    let how = machine.wait(|state| state.started.remove(&1));
    let Some(how) = how else {
        return Err(lost(runner));
    };
    how?;
    started(&first);
    let code = first.wait();
    if machine.lock().over {
        return Err(lost(runner));
    }
    if let Some(save) = &program.save {
        copy_changes(save)?;
    }
    machine.order(&Order::End)?;
    let _ = runner.join();
    Ok(code)
}

/// The socket of the orders, for who writes and for who reads.
struct Shared(Arc<crate::Socket>);

impl Read for Shared {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(to)
    }
}

impl Write for Shared {
    fn write(&mut self, from: &[u8]) -> io::Result<usize> {
        (&*self.0).write(from)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Starts another program in the container.
pub fn exec(program: &Program, streams: Streams) -> Result<Started, String> {
    let machine = machine()?;
    let number = machine.next.fetch_add(1, Ordering::Relaxed);
    let carriers = machine.carry(number, program.terminal.is_some(), streams);
    machine.order(&Order::Exec(number, Box::new(program.clone())))?;
    let how = machine.wait(|state| state.started.remove(&number));
    how.ok_or("the machine has ended")??;
    Ok(Started { number, carriers })
}

fn tell(order: &Order) {
    if let Ok(machine) = machine() {
        let _ = machine.order(order);
    }
}

/// Sends a signal to a program.
pub fn signal(number: u32, signal: u32) {
    tell(&Order::Signal(number, signal));
}

/// Asks the first one to end.
pub fn stop(signal: u32) {
    tell(&Order::Stop(signal));
}

/// The columns and rows of the terminal of one.
pub fn resize(number: u32, size: (u16, u16)) {
    tell(&Order::Resize(number, size));
}

/// Stops all of them, or lets them go on.
pub fn pause(paused: bool) -> Result<(), String> {
    machine()?.order(&Order::Pause(paused))
}

/// Changes the names that it knows.
pub fn set_hosts(name: &str, hosts: &[(String, String)]) -> Result<(), String> {
    machine()?.order(&Order::Hosts(name.to_owned(), hosts.to_vec()))
}

/// The programs that there are now.
pub fn processes() -> Result<Vec<ProcessInfo>, String> {
    match machine()?.ask(Order::Processes)? {
        News::Processes(_, all) => all,
        _ => Err("another answer".into()),
    }
}

/// What the container has used.
pub fn usage() -> Usage {
    match machine().and_then(|m| m.ask(Order::Usage)) {
        Ok(News::Usage(_, up, processor, memory)) => Usage {
            uptime: Duration::from_micros(up),
            processor: Duration::from_micros(processor),
            memory,
        },
        _ => Usage::default(),
    }
}

/// Leaves at `path`, in one file, what the container has changed until now. Half of it is never seen there.
pub fn copy_changes(path: &Path) -> Result<(), String> {
    let machine = machine()?;
    // Only one at once, so that the number that comes is its own.
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    let partial = path.with_extension("partial");
    let to = partial.clone();
    let taker = thread::spawn(move || -> io::Result<()> {
        let machine = self::machine().map_err(io::Error::other)?;
        let mut from = machine.sockets.accept(CHANGES)?;
        from.read_exact(&mut [0; 4])?;
        let mut file = File::create(&to)?;
        io::copy(&mut from, &mut file)?;
        from.end_writing();
        Ok(())
    });
    match machine.ask(Order::Changes)? {
        News::Done(_, done) => done?,
        _ => return Err("another answer".into()),
    }
    let taken = taker.join().map_err(|_| "a thread was lost")?;
    taken
        .and_then(|()| std::fs::rename(&partial, path))
        .map_err(|e| format!("what it has changed: {e}"))
}
