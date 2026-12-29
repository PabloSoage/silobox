//! What the supervisor does for the programs of the container from outside: carries what they
//! read and write, starts others, and sends signals to them.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::rc::Rc;
use std::thread::JoinHandle;

use crate::errno::Errno;
use crate::files::{Files, READ_WRITE, WRITE_ONLY, What};
use crate::folders::settle;
use crate::kernel::{End, Job, Kernel, Key, Process, Thread};
use crate::memory::Memory;
use crate::packets::Tap;
use crate::pipe::{Common, LARGE, Pipe, common, key};
use crate::proc::{self, Info};
use crate::shared::{self, kernel};
use crate::signals::{RESIZED, Signals};
use crate::terminal::{Size, Terminal};
use crate::tree::{Id, Kind, ROOT, Tree};
use crate::users::User;
use crate::{Program, processes};

/// What tells Mesa which of its drivers to use, and that windows do not need what only drivers of
/// Linux can give to a server of X.
const OPENGL: [&str; 3] = [
    "GALLIUM_DRIVER=zink",
    "MESA_LOADER_DRIVER_OVERRIDE=zink",
    "LIBGL_KOPPER_DRI2=1",
];
/// If a program has any of these, it has already chosen.
const CHOSEN: [&str; 3] = [
    "GALLIUM_DRIVER=",
    "MESA_LOADER_DRIVER_OVERRIDE=",
    "LIBGL_ALWAYS_SOFTWARE=",
];

/// Where the input of a program comes from, and where its output goes. The [guard](crate::guard)
/// has the other ends.
pub struct Streams {
    /// Its input. Without one, it is empty.
    pub input: Option<File>,
    /// Its output, and with a terminal also its errors.
    pub output: File,
    /// Its errors.
    pub errors: File,
}

/// The most bytes of packets that wait for who captures them.
const CAPTURED: usize = 16 << 20;

/// The end that the supervisor has of something that a program has open.
pub enum Far {
    /// Of a pipe.
    Pipe(Common<Pipe>),
    /// Of a terminal.
    Terminal(Common<Terminal>),
    /// Of what goes through the network.
    Tap(Common<Tap>),
}

/// What the supervisor has open, by number.
#[derive(Default)]
pub struct Ends {
    all: BTreeMap<u32, Far>,
    /// The ones of the terminals, by the number of the program that got each.
    terminals: BTreeMap<u32, u32>,
    last: u32,
}

impl Ends {
    fn add(&mut self, end: Far) -> u32 {
        self.last += 1;
        self.all.insert(self.last, end);
        self.last
    }
}

/// A program that has been started from outside.
pub struct Started {
    /// Its number.
    pub number: u32,
    terminal: Option<u32>,
    /// Those that carry its output.
    carriers: Vec<JoinHandle<()>>,
}

/// A thread of the supervisor that waits for things of the container.
pub struct Watch(usize);

impl Watch {
    /// With an event of its own.
    pub fn new() -> Self {
        Self(kernel(|k| k.events.pop()).unwrap_or(crate::kernel::SUPERVISOR))
    }

    /// Tries something until it does not have to wait.
    pub fn until<T>(&self, mut f: impl FnMut(&mut Kernel) -> Result<T, Vec<Key>>) -> T {
        loop {
            let done = kernel(|k| {
                k.watchers.retain(|w| w.0 != self.0);
                match f(k) {
                    Ok(value) => Some(value),
                    Err(keys) => {
                        k.watchers.push((self.0, keys));
                        None
                    }
                }
            });
            if let Some(value) = done {
                return value;
            }
            processes::sleep_until(self.0, None);
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        kernel(|k| k.events.push(self.0));
    }
}

/// Starts a program from outside. The first is the one of the container.
pub fn launch(program: &Program, streams: Streams, low: bool) -> Result<Started, String> {
    // What is in the folders of Windows has to be here, as the lock cannot wait for it.
    let _ = settle(|k| look_up(&k.tree, program));
    let watch = Watch::new();
    let (number, ends, terminal) = watch.until(|k| match k.take_idle(None) {
        Some(slot) => Ok(start(k, slot, program, low).inspect_err(|_| {
            k.slots[slot].taken = false;
            k.idle.push(slot);
        })),
        None => Err(vec![Key::Worker]),
    })?;
    let mut carriers = Vec::new();
    let mut outputs = vec![(ends[1], streams.output)];
    if terminal.is_none() {
        outputs.push((ends[2], streams.errors));
    }
    for (end, to) in outputs {
        carriers.push(std::thread::spawn(move || carry_out(end, to)));
    }
    let input = ends[0];
    match streams.input {
        // Not waited for: it may be reading for ever.
        Some(from) => drop(std::thread::spawn(move || carry_in(from, input))),
        None if terminal.is_none() => kernel(|k| close(k, input)),
        None => {}
    }
    Ok(Started {
        number,
        terminal,
        carriers,
    })
}

type Parts = (u32, [u32; 3], Option<u32>);

fn start(k: &mut Kernel, slot: usize, program: &Program, low: bool) -> Result<Parts, String> {
    let failed = |e: Errno| format!("cannot start: {e:?}");
    let is_first = k.last == 0;
    let (account, directory) = k.tree.with_all_rights(|tree| -> Result<_, String> {
        let mut account = tree.account(&program.user)?;
        for group in &program.extra.groups {
            let number = match group.parse() {
                Ok(number) => number,
                Err(_) => tree.account(&format!("0:{group}"))?.user.1,
            };
            if !account.groups.contains(&number) {
                account.groups.push(number);
            }
        }
        let directory = match tree.find(ROOT, &program.directory, true) {
            _ if program.directory.is_empty() => ROOT,
            Err(Errno::NOENT) if is_first => tree.make_path(&program.directory).map_err(failed)?,
            other => other.map_err(|e| format!("{}: {e:?}", program.directory))?,
        };
        Ok((account, directory))
    })?;
    let number = k.number();
    let mut files = Files::new();
    files.place = (number, number);
    for &(kind, now, most) in &program.extra.limits {
        if let Some(limit) = files.limits.get_mut(kind as usize) {
            *limit = [now, most];
        }
    }
    let mut terminal = None;
    let ends = if let Some(size) = program.terminal {
        let t = k.tree.add_terminal(false).map_err(failed)?;
        {
            let mut t = t.borrow_mut();
            t.resize(size);
            t.own(number, number);
        }
        files
            .add(What::Terminal(t.clone()), READ_WRITE, 0)
            .map_err(failed)?;
        files.copy_to(&mut k.tree, 0, 1, false).map_err(failed)?;
        files.copy_to(&mut k.tree, 0, 2, false).map_err(failed)?;
        if number == 1 {
            k.tree.add_console(t.borrow().number).map_err(failed)?;
        }
        let end = k.ends.add(Far::Terminal(t));
        k.ends.terminals.insert(number, end);
        terminal = Some(end);
        [end; 3]
    } else {
        let pipes = [0; 3].map(|_| common(Pipe::new(LARGE, false)));
        for (i, pipe) in pipes.iter().enumerate() {
            let what = match i {
                0 => What::Reader(pipe.clone()),
                _ => What::Writer(pipe.clone()),
            };
            files
                .add(what, if i == 0 { 0 } else { WRITE_ONLY }, 0)
                .map_err(failed)?;
        }
        pipes[0].borrow_mut().host_writes = true;
        pipes.map(|pipe| k.ends.add(Far::Pipe(pipe)))
    };
    files.current = directory;
    let process = Process {
        last: None,
        first: 0,
        memory: Memory::new(low, k.graphics),
        files,
        signals: Signals::default(),
        // Made here, for its memory to be the one that all see.
        user: User::new(account.user, account.groups, program.extra.rights()),
        info: Rc::new(Info {
            started: proc::ticks(),
            ..Info::default()
        }),
        parent: 0,
        group: number,
        session: number,
        slot,
        threads: BTreeMap::from([(
            number,
            Thread {
                event: slot,
                rules: crate::filters::Rules::new(program.extra.settled),
                processors: k.processors,
                ..Thread::default()
            },
        )]),
        usage: crate::usage::Usage::default(),
        timers: crate::timers::Timers::default(),
        ended: None,
        stopped: None,
        news: None,
        handle: None,
        told_first: None,
        is_left: false,
        borrowed: false,
    };
    k.processes.insert(number, process);
    k.asked.insert(number, None);
    let mut environment = program.environment.clone();
    if !environment.iter().any(|v| v.starts_with("HOME=")) {
        environment.push(format!("HOME={}", account.home));
    }
    // The OpenGL of Mesa can work on Vulkan, but only looks for it if somebody tells it.
    let has_chosen = |v: &String| CHOSEN.iter().any(|name| v.starts_with(name));
    if !k.vulkan.is_empty() && !environment.iter().any(has_chosen) {
        environment.extend(OPENGL.map(str::to_owned));
    }
    let name = program.arguments.first().cloned().unwrap_or_default();
    let job = Job::Exec {
        path: find_program(&k.tree, directory, &name, &environment).unwrap_or(name),
        arguments: program.arguments.clone(),
        environment,
    };
    k.slots[slot].job = Some((number, job));
    processes::set_off(slot);
    Ok((number, ends, terminal))
}

/// Looks for all that is needed to start a program.
fn look_up(tree: &Tree, program: &Program) -> Result<(), Errno> {
    let asks = || {
        let asks = tree.asked.borrow().is_some();
        if asks { Err(Errno::HOST) } else { Ok(()) }
    };
    tree.asked.borrow_mut().take();
    let _ = tree.account(&program.user);
    asks()?;
    let directory = tree.find(ROOT, &program.directory, true).unwrap_or(ROOT);
    asks()?;
    if let Some(name) = program.arguments.first() {
        find_program(tree, directory, name, &program.environment);
    }
    asks()
}

/// Looks for a program as shells do.
fn find_program(tree: &Tree, from: Id, name: &str, environment: &[String]) -> Option<String> {
    if name.contains('/') {
        return None;
    }
    let path = environment.iter().find_map(|v| v.strip_prefix("PATH="))?;
    path.split(':').find_map(|directory| {
        let path = format!("{directory}/{name}");
        let node = tree.node(tree.find(from, &path, true).ok()?);
        (matches!(node.kind, Kind::File(_)) && node.mode & 0o111 != 0).then_some(path)
    })
}

/// Asks the program of the container to end with a signal. Without a handler for it, Linux would
/// do nothing, and there would be nothing to wait for: it ends now.
pub fn stop(signal: u32) {
    kernel(|k| {
        let handled = |p: &Process| p.signals.sets().1 & 1 << (signal - 1) != 0;
        if signal != 9 && k.processes.get(&1).is_some_and(handled) {
            processes::signal(k, 1, None, signal);
        } else {
            k.end(1, End::Signal(signal));
        }
    });
}

impl Started {
    /// Waits for it to end and for all its output to be out.
    pub fn wait(self) -> i32 {
        let number = self.number;
        let watch = Watch::new();
        let end = watch.until(|k| match k.asked.get(&number) {
            Some(Some(end)) => {
                let end = *end;
                k.asked.remove(&number);
                Ok(end)
            }
            Some(None) => Err(vec![Key::Child(0)]),
            None => Ok(End::Signal(9)),
        });
        self.finish();
        end.code()
    }

    /// Waits only for the output.
    pub fn finish(self) {
        for carrier in self.carriers {
            let _ = carrier.join();
        }
        if let Some(end) = self.terminal {
            kernel(|k| {
                k.ends.terminals.remove(&self.number);
                close(k, end);
            });
        }
    }
}

/// Changes the size of the terminal of a program that was started from outside.
pub fn resize(number: u32, size: Size) {
    kernel(|k| {
        let end = k.ends.terminals.get(&number);
        let group = match end.and_then(|e| k.ends.all.get(e)) {
            Some(Far::Terminal(t)) if t.borrow_mut().resize(size) => t.borrow().group(),
            _ => return,
        };
        processes::signal_group(k, group, RESIZED);
    });
}

/// Sends a signal to a program that was started from outside.
pub fn signal(number: u32, signal: u32) {
    kernel(|k| processes::signal(k, number, None, signal));
}

/// Takes what programs write to where it goes, until nobody can write any more.
fn carry_out(end: u32, mut to: File) {
    let watch = Watch::new();
    let mut buffer = vec![0; LARGE];
    loop {
        let size = watch.until(|k| {
            let (answer, key) = match k.ends.all.get(&end) {
                Some(Far::Pipe(pipe)) => {
                    let taken = pipe.borrow_mut().take(&mut buffer, false);
                    (taken.map(|t| t.size), key(pipe))
                }
                Some(Far::Terminal(t)) => {
                    let taken = t.borrow_mut().watch(&mut buffer);
                    (taken.map(|n| n as usize), key(t))
                }
                Some(Far::Tap(_)) | None => return Ok(0),
            };
            match answer {
                Ok(size) => {
                    k.wake(&[key]);
                    Ok(size)
                }
                Err(Errno::WAIT) => Err(vec![key]),
                Err(_) => Ok(0),
            }
        });
        if size == 0 {
            break;
        }
        // If nobody wants it any more, the program finds out as on Linux: with a broken pipe.
        if to
            .write_all(&buffer[..size])
            .and_then(|()| to.flush())
            .is_err()
        {
            break;
        }
    }
    kernel(|k| {
        if let Some(Far::Pipe(_)) = k.ends.all.get(&end) {
            close(k, end);
        }
    });
}

/// Takes to a program what comes from outside.
fn carry_in(mut from: File, end: u32) {
    let watch = Watch::new();
    let mut buffer = vec![0; 16 << 10];
    while let Ok(size @ 1..) = from.read(&mut buffer) {
        let mut rest = &buffer[..size];
        while !rest.is_empty() {
            // As much as a terminal takes at once.
            let part = &rest[..rest.len().min(1024)];
            let given = watch.until(|k| {
                let (key, signals) = match k.ends.all.get(&end) {
                    Some(Far::Pipe(pipe)) => {
                        let from = crate::pipe::Address::None;
                        let given = pipe.borrow_mut().give(part, from, Vec::new());
                        match given {
                            Ok(()) => (key(pipe), None),
                            Err(Errno::WAIT) => return Err(vec![key(pipe)]),
                            Err(_) => return Ok(false),
                        }
                    }
                    Some(Far::Terminal(t)) => {
                        let mut terminal = t.borrow_mut();
                        if !terminal.can_press() {
                            return Err(vec![key(t)]);
                        }
                        let signals = terminal.press(part);
                        (key(t), Some((terminal.group(), signals)))
                    }
                    Some(Far::Tap(_)) | None => return Ok(false),
                };
                k.wake(&[key]);
                if let Some((group, signals)) = signals {
                    for signal in signals {
                        processes::signal_group(k, group, signal);
                    }
                }
                Ok(true)
            });
            if !given {
                return;
            }
            rest = &rest[part.len()..];
        }
    }
    kernel(|k| {
        if let Some(Far::Pipe(_)) = k.ends.all.get(&end) {
            close(k, end);
        }
    });
}

/// Gives what goes through the network to `to`, each packet after the microseconds of its time,
/// until it does not want more.
pub fn capture(mut to: impl FnMut(&[u8]) -> bool) {
    let watch = Watch::new();
    let mut buffer = vec![0; 8 + (1 << 16)];
    let end = kernel(|k| {
        let pipe = common(Pipe::new(CAPTURED, true));
        let mut tap = Tap::new(pipe, true, 3);
        // Not what it says to itself.
        tap.interface = 2;
        tap.timed = true;
        let tap = common(tap);
        shared::taps().add(&tap);
        k.ends.add(Far::Tap(tap))
    });
    // One with nothing but its time says that it has begun.
    if to(&[0; 8]) {
        loop {
            let size = watch.until(|k| {
                let Some(Far::Tap(tap)) = k.ends.all.get(&end) else {
                    return Ok(0);
                };
                let output = tap.borrow().output();
                let taken = output.borrow_mut().take(&mut buffer, false);
                match taken {
                    Ok(taken) => Ok(taken.size),
                    Err(_) => Err(vec![key(&output)]),
                }
            });
            if size < 8 || !to(&buffer[..size]) {
                break;
            }
        }
    }
    kernel(|k| drop(k.ends.all.remove(&end)));
}

/// Closes an end of the supervisor.
fn close(k: &mut Kernel, end: u32) {
    let (key, group) = match k.ends.all.remove(&end) {
        Some(Far::Pipe(pipe)) => {
            let mut p = pipe.borrow_mut();
            // Only this one could write in the input, or read from the others.
            if p.host_writes {
                p.writers -= 1;
            } else {
                p.readers -= 1;
            }
            p.changes += 1;
            p.freed += 1;
            drop(p);
            (key(&pipe), None)
        }
        Some(Far::Terminal(t)) => (key(&t), k.tree.close_terminal(&t)),
        Some(Far::Tap(_)) | None => return,
    };
    k.wake(&[key]);
    if let Some(group) = group {
        processes::signal_group(k, group, crate::terminal::GONE);
    }
}
