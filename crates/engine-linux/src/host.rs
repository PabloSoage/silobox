//! What the supervisor does for the programs of the container from outside: carries what they
//! read and write, starts others, and sends signals to them.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::rc::Rc;
use std::thread::JoinHandle;

use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};

use crate::errno::Errno;
use crate::files::{Files, READ_WRITE, WRITE_ONLY, What};
use crate::kernel::{End, Job, Kernel, Key, Process, Thread};
use crate::memory::Memory;
use crate::pipe::{Common, LARGE, Pipe, common, key};
use crate::proc::{self, Info};
use crate::shared::{self, kernel};
use crate::signals::{RESIZED, Signals};
use crate::terminal::{Size, Terminal};
use crate::users::User;
use crate::{Program, processes};

/// Where the input of a program comes from, and where its output goes.
pub struct Streams {
    /// Its input. Without one, it is empty.
    pub input: Option<Box<dyn Read + Send>>,
    /// Its output, and with a terminal also its errors.
    pub output: Box<dyn Write + Send>,
    /// Its errors.
    pub errors: Box<dyn Write + Send>,
}

impl Streams {
    /// The ones of this process.
    pub fn own() -> Self {
        Self {
            input: Some(Box::new(std::io::stdin())),
            output: Box::new(std::io::stdout()),
            errors: Box::new(std::io::stderr()),
        }
    }
}

/// The end that the supervisor has of something that a program has open.
pub enum Far {
    /// Of a pipe.
    Pipe(Common<Pipe>),
    /// Of a terminal.
    Terminal(Common<Terminal>),
}

/// What the supervisor has open, by number.
#[derive(Default)]
pub struct Ends {
    all: BTreeMap<u32, Far>,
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
struct Watch(usize);

impl Watch {
    fn new() -> Self {
        Self(kernel(|k| k.events.pop()).unwrap_or(crate::kernel::SUPERVISOR))
    }

    /// Tries something until it does not have to wait.
    fn until<T>(&self, mut f: impl FnMut(&mut Kernel) -> Result<T, Vec<Key>>) -> T {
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
            // SAFETY: the handle is never closed.
            unsafe { WaitForSingleObject(shared::event(self.0), INFINITE) };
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
    let watch = Watch::new();
    let started = watch.until(|k| match k.take_idle() {
        Some(slot) => Ok(start(k, slot, program, low)),
        None => Err(vec![Key::Worker]),
    });
    let (number, ends, terminal) = started.map_err(|e| format!("cannot start: {e:?}"))?;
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

fn start(k: &mut Kernel, slot: usize, program: &Program, low: bool) -> Result<Parts, Errno> {
    let number = k.number();
    let mut files = Files::new();
    files.place = (number, number);
    let mut terminal = None;
    let ends = if let Some(size) = program.terminal {
        let t = k.tree.add_terminal(false)?;
        {
            let mut t = t.borrow_mut();
            t.resize(size);
            t.own(number, number);
        }
        files.add(What::Terminal(t.clone()), READ_WRITE, 0)?;
        files.copy_to(&mut k.tree, 0, 1, false)?;
        files.copy_to(&mut k.tree, 0, 2, false)?;
        if number == 1 {
            k.tree.add_console(t.borrow().number)?;
        }
        let end = k.ends.add(Far::Terminal(t));
        terminal = Some(end);
        [end; 3]
    } else {
        let pipes = [0; 3].map(|_| common(Pipe::new(LARGE, false)));
        for (i, pipe) in pipes.iter().enumerate() {
            let what = match i {
                0 => What::Reader(pipe.clone()),
                _ => What::Writer(pipe.clone()),
            };
            files.add(what, if i == 0 { 0 } else { WRITE_ONLY }, 0)?;
        }
        pipes[0].borrow_mut().host_writes = true;
        pipes.map(|pipe| k.ends.add(Far::Pipe(pipe)))
    };
    if let Ok(id) = k.tree.find(files.current, &program.directory, true) {
        files.current = id;
    }
    let process = Process {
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
        group: number,
        session: number,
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
        stopped: None,
        news: None,
        borrowed: false,
    };
    k.processes.insert(number, process);
    k.asked.insert(number, None);
    let job = Job::Exec {
        path: program.path.clone(),
        arguments: program.arguments.clone(),
        environment: program.environment.clone(),
    };
    k.slots[slot].job = Some((number, job));
    shared::wake(slot);
    Ok((number, ends, terminal))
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
            kernel(|k| close(k, end));
        }
    }

    /// What changes the size of its terminal, to be used from anywhere.
    pub fn resizer(&self) -> impl Fn(Size) + Send + use<> {
        let end = self.terminal;
        move |size| {
            kernel(|k| {
                let group = match end.and_then(|e| k.ends.all.get(&e)) {
                    Some(Far::Terminal(t)) if t.borrow_mut().resize(size) => t.borrow().group(),
                    _ => 0,
                };
                processes::signal_group(k, group, RESIZED);
            });
        }
    }
}

/// Sends a signal to a program that was started from outside.
pub fn signal(number: u32, signal: u32) {
    kernel(|k| processes::signal(k, number, None, signal));
}

/// Takes what programs write to where it goes, until nobody can write any more.
fn carry_out(end: u32, mut to: Box<dyn Write + Send>) {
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
                None => return Ok(0),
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
fn carry_in(mut from: Box<dyn Read + Send>, end: u32) {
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
                    None => return Ok(false),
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
            drop(p);
            (key(&pipe), None)
        }
        Some(Far::Terminal(t)) => (key(&t), k.tree.close_terminal(&t)),
        None => return,
    };
    k.wake(&[key]);
    if let Some(group) = group {
        processes::signal_group(k, group, crate::terminal::GONE);
    }
}
