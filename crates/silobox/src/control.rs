//! Talks to the silobox that looks after a Linux container: only that one can start more
//! programs in it, or tell how much it uses.
//!
//! Who asks writes a line of JSON in the pipe of the container, and then pieces. The answer comes
//! through another pipe, made by who asks, also in pieces: a letter, a length and the bytes.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use silobox_engine_linux::{Extra, ProcessInfo, Program, Streams, Usage};
use silobox_engine_windows::{Keys, Terminal, interrupted};
use silobox_host::{Mailbox, write_to};
use silobox_profile::Profile;

use crate::Failure;
use crate::attach::{Output, raw};
use crate::container::new_id;
use crate::log;
use crate::machine;

/// What can be asked.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Question {
    /// To run a program.
    Exec {
        /// The name of the pipe for the answer.
        answer: String,
        program: Box<Command>,
    },
    /// What the container uses.
    Usage { answer: String },
    /// To have its volumes in the disk, as another container is going to use them.
    Share { answer: String },
    /// The packets that go through its network.
    Capture { answer: String },
    /// Where its programs spend their time: how many samples per second, and for how many
    /// microseconds.
    Profile {
        answer: String,
        rate: u32,
        time: u64,
    },
    /// The programs that run in it.
    Processes { answer: String },
    /// To write what it has changed in a file.
    Changes {
        answer: String,
        path: std::path::PathBuf,
    },
    /// To look at the names of its group again, as there is a new one.
    Names { answer: String },
    /// To send a signal to its program.
    Signal { answer: String, signal: u32 },
    /// To stop its programs where they are, or to let them go on.
    Pause { answer: String, paused: bool },
    /// What its program writes from now on, or `whole`, since it started. And to write to it.
    Attach { answer: String, whole: bool },
}

/// A program to run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Command {
    /// Its name and its arguments.
    pub arguments: Vec<String>,
    /// `NAME=value` pairs.
    pub environment: Vec<String>,
    /// Who runs it.
    pub user: String,
    /// Where it starts.
    pub directory: String,
    /// Whether it gets what is written here.
    pub interactive: bool,
    /// Whether nobody waits for it.
    #[serde(default)]
    pub behind: bool,
    /// Columns and rows of its terminal.
    pub terminal: Option<(u16, u16)>,
    /// A program of this computer that goes in, and that gets the arguments.
    #[serde(default)]
    pub tool: Option<PathBuf>,
    /// What the container has apart from the usual.
    #[serde(default)]
    pub extra: Extra,
}

/// What programs need to be shown in the screen of the container that this process has. It
/// is another one each time that it starts.
pub static SCREEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Adds what is for the screen. What the program has been told is worth more.
pub fn add_screen(environment: &mut Vec<String>, screen: &[String]) {
    for pair in screen {
        let name = pair.split_once('=').map_or("", |p| p.0);
        let is_there = |v: &String| v.split_once('=').is_some_and(|p| p.0 == name);
        if !environment.iter().any(is_there) {
            environment.push(pair.clone());
        }
    }
}

impl Command {
    /// As the engine wants it.
    pub fn program(&self) -> Program {
        let mut environment = self.environment.clone();
        add_screen(
            &mut environment,
            &SCREEN.lock().unwrap_or_else(PoisonError::into_inner),
        );
        Program {
            arguments: self.arguments.clone(),
            environment,
            user: self.user.clone(),
            directory: self.directory.clone(),
            terminal: self.terminal,
            tool: self.tool.clone(),
            extra: self.extra.clone(),
            ..Program::default()
        }
    }
}

// What pieces are.
const INPUT: u8 = b'i';
const OUTPUT: u8 = b'o';
const ERRORS: u8 = b'e';
const SIZE: u8 = b's';
const SIGNAL: u8 = b'k';
/// Whoever is attached wants to leave.
const LEAVE: u8 = b'l';
/// How it ended. After it there is nothing else. If it does not tell, the container goes on.
const END: u8 = b'x';
/// It could not be done, and why.
const FAILED: u8 = b'f';
/// The most bytes of a piece.
const PIECE: usize = 1 << 20;

fn send(to: &mut impl Write, kind: u8, bytes: &[u8]) -> io::Result<()> {
    let mut piece = Vec::with_capacity(bytes.len() + 5);
    piece.push(kind);
    piece.extend((bytes.len() as u32).to_le_bytes());
    piece.extend(bytes);
    to.write_all(&piece)
}

fn receive(from: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0; 5];
    from.read_exact(&mut head)?;
    let size = u32::from_le_bytes([head[1], head[2], head[3], head[4]]);
    let mut bytes = vec![0; (size as usize).min(1 << 20)];
    from.read_exact(&mut bytes)?;
    Ok((head[0], bytes))
}

/// A pipe where several threads write pieces.
#[derive(Clone)]
struct Sender(Arc<Mutex<File>>);

impl Sender {
    fn send(&self, kind: u8, bytes: &[u8]) -> io::Result<()> {
        let mut file = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        send(&mut *file, kind, bytes)
    }
}

struct Pieces(Sender, u8);

impl Write for Pieces {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.send(self.1, bytes)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What comes from another thread.
struct Received(mpsc::Receiver<Vec<u8>>, Vec<u8>);

impl Read for Received {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        while self.1.is_empty() {
            match self.0.recv() {
                Ok(bytes) => self.1 = bytes,
                Err(_) => return Ok(0),
            }
        }
        let size = buffer.len().min(self.1.len());
        buffer[..size].copy_from_slice(&self.1[..size]);
        self.1.drain(..size);
        Ok(size)
    }
}

/// Whether the programs of the container that this process looks after are stopped.
static PAUSED: AtomicBool = AtomicBool::new(false);

/// Whether the programs of the container that this process looks after are stopped.
pub fn is_paused() -> bool {
    PAUSED.load(Ordering::Relaxed)
}

/// Stops them, or lets them go on.
pub fn pause_here(paused: bool) -> Result<(), String> {
    machine::pause(paused)?;
    PAUSED.store(paused, Ordering::Relaxed);
    Ok(())
}

/// How many times somebody has asked for the names to be looked at, and up to which it is done.
static NAMES: (Mutex<(u64, u64)>, Condvar) = (Mutex::new((0, 0)), Condvar::new());

/// Asks for the names to be looked at. Returns the number of the request.
pub fn ask_for_names() -> u64 {
    let mut state = NAMES.0.lock().unwrap_or_else(PoisonError::into_inner);
    state.0 += 1;
    NAMES.1.notify_all();
    state.0
}

/// Waits for a request about the names, but not more than `time`, and returns it.
pub fn wait_for_names(time: Duration) -> Option<u64> {
    let state = NAMES.0.lock().unwrap_or_else(PoisonError::into_inner);
    let (state, _) = NAMES
        .1
        .wait_timeout_while(state, time, |s| s.0 == s.1)
        .unwrap_or_else(PoisonError::into_inner);
    (state.0 != state.1).then_some(state.0)
}

/// Says that the requests until this one are done.
pub fn names_are_done(request: u64) {
    let mut state = NAMES.0.lock().unwrap_or_else(PoisonError::into_inner);
    state.1 = request;
    NAMES.1.notify_all();
}

/// Who sees what the program of this container writes, besides where it goes.
static ATTACHED: Mutex<Vec<Sender>> = Mutex::new(Vec::new());
/// How many they are.
static COUNT: AtomicUsize = AtomicUsize::new(0);
/// Its log, and when this process started to write in it.
static LOG: OnceLock<(PathBuf, u64)> = OnceLock::new();
/// Where they write to it.
static INPUT_OF_ALL: OnceLock<mpsc::SyncSender<Vec<u8>>> = OnceLock::new();
/// How it ended.
static ENDED: OnceLock<i32> = OnceLock::new();

fn attached() -> MutexGuard<'static, Vec<Sender>> {
    ATTACHED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Where the program of the container writes, and those who are attached see it.
struct Shown {
    to: Box<dyn Write + Send>,
    kind: u8,
    /// It is the log, from which those who come later start.
    is_log: bool,
}

impl Write for Shown {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if !self.is_log {
            // Whoever has it may take one of them and not the other, so without the lock.
            self.to.write_all(bytes)?;
            if COUNT.load(Ordering::Relaxed) == 0 {
                return Ok(bytes.len());
            }
        }
        let mut all = attached();
        if self.is_log {
            self.to.write_all(bytes)?;
        }
        all.retain(|to| to.send(self.kind, bytes).is_ok());
        COUNT.store(all.len(), Ordering::Relaxed);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.to.flush()
    }
}

/// Tells those who are attached that the program has ended.
pub fn ended(code: i32) {
    let mut all = attached();
    let _ = ENDED.set(code);
    for to in all.drain(..) {
        let _ = to.send(END, &code.to_le_bytes());
    }
}

/// Lets somebody see what the program of the container writes, and write to it.
fn attach_here(to: Sender, whole: bool, mut from: impl Read) -> Result<(), Failure> {
    {
        let mut all = attached();
        // To say that it is there.
        to.send(OUTPUT, &[])?;
        if whole && let Some((path, since)) = LOG.get() {
            let part = log::Part {
                last: None,
                since: *since,
            };
            let mut pieces = [OUTPUT, ERRORS].map(|kind| Pieces(to.clone(), kind));
            let [output, errors] = &mut pieces;
            log::print(path, part, false, output, errors, || false)?;
        }
        if let Some(code) = ENDED.get() {
            return Ok(to.send(END, &code.to_le_bytes())?);
        }
        all.push(to.clone());
        COUNT.store(all.len(), Ordering::Relaxed);
    }
    while let Ok((kind, bytes)) = receive(&mut from) {
        match (kind, &bytes[..]) {
            // The program goes on, and others may write to it later.
            (INPUT, []) => {}
            (INPUT, _) => {
                if let Some(input) = INPUT_OF_ALL.get() {
                    let _ = input.send(bytes);
                }
            }
            (SIZE, &[a, b, c, d]) => {
                let size = (u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d]));
                machine::resize(1, size);
            }
            (SIGNAL, &[signal]) => machine::signal(1, signal.into()),
            (LEAVE, _) => return Ok(to.send(END, &[])?),
            _ => {}
        }
    }
    Ok(())
}

/// Answers whoever asks about the container `id`, until this process ends.
pub fn listen(id: &str) -> io::Result<()> {
    let mut mailbox = Mailbox::new(id)?;
    thread::spawn(move || {
        while let Ok(from) = mailbox.accept() {
            thread::spawn(move || {
                // Who asked will see that there is no answer.
                let _ = answer(from);
            });
        }
    });
    Ok(())
}

fn answer(from: File) -> Result<(), Failure> {
    let mut from = BufReader::new(from);
    let mut line = String::new();
    from.read_line(&mut line)?;
    match serde_json::from_str(&line)? {
        Question::Usage { answer } => {
            let usage = machine::usage();
            let numbers = [usage.uptime, usage.processor].map(|t| t.as_nanos() as u64);
            let numbers = [numbers[0], numbers[1], usage.memory];
            let bytes = numbers.map(u64::to_le_bytes).concat();
            send(&mut write_to(&answer)?, END, &bytes)?;
        }
        Question::Share { answer } => {
            let mut to = write_to(&answer)?;
            let done = machine::share_volumes().is_ok();
            send(&mut to, if done { END } else { FAILED }, &[])?;
        }
        Question::Names { answer } => {
            let request = ask_for_names();
            let state = NAMES.0.lock().unwrap_or_else(PoisonError::into_inner);
            let limit = Duration::from_secs(2);
            let state = NAMES.1.wait_timeout_while(state, limit, |s| s.1 < request);
            drop(state);
            send(&mut write_to(&answer)?, END, &[])?;
        }
        Question::Signal { answer, signal } => {
            machine::signal(1, signal);
            send(&mut write_to(&answer)?, END, &[])?;
        }
        Question::Pause { answer, paused } => {
            let mut to = write_to(&answer)?;
            match pause_here(paused) {
                Ok(()) => send(&mut to, END, &[])?,
                Err(error) => send(&mut to, FAILED, error.as_bytes())?,
            }
        }
        Question::Attach { answer, whole } => {
            let to = Sender(Arc::new(Mutex::new(write_to(&answer)?)));
            attach_here(to, whole, from)?;
        }
        Question::Processes { answer } => {
            let all = machine::processes().unwrap_or_default();
            send(&mut write_to(&answer)?, END, &serde_json::to_vec(&all)?)?;
        }
        Question::Changes { answer, path } => {
            let mut to = write_to(&answer)?;
            match machine::copy_changes(&path) {
                Ok(()) => send(&mut to, END, &[])?,
                Err(error) => send(&mut to, FAILED, error.as_bytes())?,
            }
        }
        Question::Capture { answer } => {
            let mut to = write_to(&answer)?;
            if machine::is_on() {
                let why = b"the packets of a container with --isolation vm cannot be seen yet";
                send(&mut to, FAILED, why)?;
                return Ok(());
            }
            // To say that it has started.
            send(&mut to, OUTPUT, &[])?;
            silobox_engine_linux::capture(|time, packet| {
                let time = (time.as_micros() as u64).to_le_bytes();
                send(&mut to, OUTPUT, &[&time, packet].concat()).is_ok()
            });
        }
        Question::Profile { answer, rate, time } => {
            let mut to = write_to(&answer)?;
            if machine::is_on() {
                let why = b"what a container with --isolation vm does cannot be measured yet";
                send(&mut to, FAILED, why)?;
                return Ok(());
            }
            let over = Arc::new(AtomicBool::new(false));
            thread::spawn({
                let over = over.clone();
                move || {
                    // It says so, or it is not there any more.
                    let _ = receive(&mut from);
                    if !over.load(Ordering::SeqCst) {
                        silobox_engine_linux::end_profile();
                    }
                }
            });
            let made = silobox_engine_linux::profile(Some(rate), Some(Duration::from_micros(time)));
            over.store(true, Ordering::SeqCst);
            match made {
                Ok(profile) => {
                    for piece in profile.bytes().chunks(PIECE) {
                        send(&mut to, OUTPUT, piece)?;
                    }
                    send(&mut to, END, &[])?;
                }
                Err(error) => send(&mut to, FAILED, error.as_bytes())?,
            }
        }
        Question::Exec { answer, program } => {
            let to = Sender(Arc::new(Mutex::new(write_to(&answer)?)));
            if is_paused() {
                to.send(FAILED, b"the container is paused; unpause it first")?;
                return Ok(());
            }
            let (input, received) = mpsc::sync_channel(4);
            let streams = Streams {
                input: program
                    .interactive
                    .then(|| Box::new(Received(received, Vec::new())) as Box<dyn Read + Send>),
                output: Box::new(Pieces(to.clone(), OUTPUT)),
                errors: Box::new(Pieces(to.clone(), ERRORS)),
            };
            let streams = if program.behind {
                Streams {
                    input: None,
                    output: Box::new(io::sink()),
                    errors: Box::new(io::sink()),
                }
            } else {
                streams
            };
            let started = match machine::exec(&program.program(), streams) {
                Ok(started) => started,
                Err(error) => {
                    to.send(FAILED, error.as_bytes())?;
                    return Ok(());
                }
            };
            if program.behind {
                to.send(END, &0_i32.to_le_bytes())?;
                drop((to, from));
                started.wait();
                return Ok(());
            }
            let number = started.number();
            let resize = move |size| machine::resize(number, size);
            thread::spawn(move || {
                let mut input = Some(input);
                while let Ok((kind, bytes)) = receive(&mut from) {
                    match (kind, &bytes[..]) {
                        (INPUT, []) => input = None,
                        (INPUT, _) => {
                            if let Some(input) = &input {
                                // The program may have closed its input.
                                let _ = input.send(bytes);
                            }
                        }
                        (SIZE, &[a, b, c, d]) => {
                            resize((u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d])));
                        }
                        (SIGNAL, &[signal]) => {
                            machine::signal(number, signal.into());
                        }
                        _ => {}
                    }
                }
                // Who asked has gone. As when a terminal is closed.
                machine::signal(number, 1);
            });
            let code = started.wait();
            to.send(END, &code.to_le_bytes())?;
        }
    }
    Ok(())
}

/// The other side of a question.
fn ask(id: &str, question: &Question, answer: &str) -> Result<(File, Mailbox), Failure> {
    let mailbox = Mailbox::new(answer)?;
    let mut to = write_to(id).map_err(|_| "the container is not running")?;
    let mut line = serde_json::to_vec(question)?;
    line.push(b'\n');
    to.write_all(&line)?;
    Ok((to, mailbox))
}

/// Asks what a container uses.
pub fn usage(id: &str) -> Result<Usage, Failure> {
    let answer = new_id();
    let question = Question::Usage {
        answer: answer.clone(),
    };
    let (_to, mut mailbox) = ask(id, &question, &answer)?;
    let (_, bytes) = receive(&mut mailbox.accept()?)?;
    let mut words = bytes.as_chunks().0.iter().map(|b| u64::from_le_bytes(*b));
    let mut next = || words.next().unwrap_or(0);
    Ok(Usage {
        uptime: Duration::from_nanos(next()),
        processor: Duration::from_nanos(next()),
        memory: next(),
    })
}

/// Tells a container that its volumes are not only for it from now on, and waits until what it has
/// done is in them. Returns whether it has answered.
pub fn share_volumes(id: &str) -> bool {
    let answer = new_id();
    let question = Question::Share {
        answer: answer.clone(),
    };
    let Ok((_to, mut mailbox)) = ask(id, &question, &answer) else {
        return false;
    };
    let answer = mailbox.accept().and_then(|mut from| receive(&mut from));
    answer.is_ok_and(|(kind, _)| kind == END)
}

/// Tells a container that there is a new name in its group, and waits until its programs can use
/// it. If it is still starting, it sees it by itself.
pub fn tell_names(id: &str) {
    let answer = new_id();
    let question = Question::Names {
        answer: answer.clone(),
    };
    if let Ok((_to, mut mailbox)) = ask(id, &question, &answer) {
        let _ = mailbox.accept().and_then(|mut from| receive(&mut from));
    }
}

/// Sends a signal to the program of a container.
pub fn signal(id: &str, signal: u32) -> Result<(), Failure> {
    let answer = new_id();
    let question = Question::Signal {
        answer: answer.clone(),
        signal,
    };
    let (_to, mut mailbox) = ask(id, &question, &answer)?;
    receive(&mut mailbox.accept()?)?;
    Ok(())
}

/// Stops all the programs of a container where they are, or lets them go on.
pub fn pause(id: &str, paused: bool) -> Result<(), Failure> {
    let answer = new_id();
    let question = Question::Pause {
        answer: answer.clone(),
        paused,
    };
    let (_to, mut mailbox) = ask(id, &question, &answer)?;
    match receive(&mut mailbox.accept()?)? {
        (END, _) => Ok(()),
        (_, why) => Err(String::from_utf8_lossy(&why).into_owned().into()),
    }
}

/// The programs that run in a container.
pub fn processes(id: &str) -> Result<Vec<ProcessInfo>, Failure> {
    let answer = new_id();
    let question = Question::Processes {
        answer: answer.clone(),
    };
    let (_to, mut mailbox) = ask(id, &question, &answer)?;
    let (_, bytes) = receive(&mut mailbox.accept()?)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Writes what a container has changed until now in its files.
pub fn changes(id: &str, path: &std::path::Path) -> Result<(), Failure> {
    let answer = new_id();
    let question = Question::Changes {
        answer: answer.clone(),
        path: path.into(),
    };
    let (_to, mut mailbox) = ask(id, &question, &answer)?;
    match receive(&mut mailbox.accept()?)? {
        (END, _) => Ok(()),
        (_, why) => Err(String::from_utf8_lossy(&why).into_owned().into()),
    }
}

/// Something seen in the network: when, and the packet from the header of the network on.
pub type Packet = (Duration, Vec<u8>);

/// Gets the packets of a container, until it ends or nobody takes them.
pub fn capture(id: &str) -> Result<mpsc::Receiver<Packet>, Failure> {
    let answer = new_id();
    let question = Question::Capture {
        answer: answer.clone(),
    };
    let (to, mut mailbox) = ask(id, &question, &answer)?;
    let mut from = BufReader::with_capacity(256 << 10, mailbox.accept()?);
    receive(&mut from)?;
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _to = to;
        while let Ok((_, bytes)) = receive(&mut from) {
            let Some((time, packet)) = bytes.split_first_chunk() else {
                return;
            };
            let time = Duration::from_micros(u64::from_le_bytes(*time));
            if sender.send((time, packet.to_vec())).is_err() {
                return;
            }
        }
    });
    Ok(receiver)
}

/// Finds out where the programs of a container spend their time, for that time or until Ctrl+C.
pub fn profile(id: &str, rate: u32, time: Duration) -> Result<Profile, Failure> {
    let answer = new_id();
    let question = Question::Profile {
        answer: answer.clone(),
        rate,
        time: time.as_micros() as u64,
    };
    let (mut to, mut mailbox) = ask(id, &question, &answer)?;
    let mut from = BufReader::with_capacity(256 << 10, mailbox.accept()?);
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut all = Vec::new();
        let made = loop {
            match receive(&mut from) {
                Ok((OUTPUT, piece)) => all.extend(piece),
                Ok((END, _)) => break Ok(all),
                Ok((_, why)) => break Err(String::from_utf8_lossy(&why).into_owned()),
                Err(_) => break Err("the container has ended".into()),
            }
        };
        let _ = sender.send(made);
    });
    let mut told = false;
    loop {
        if interrupted() && !told {
            told = true;
            let _ = send(&mut to, LEAVE, &[]);
        }
        match receiver.recv_timeout(Duration::from_millis(50)) {
            Ok(made) => return Ok(Profile::read(&made?)?),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

/// Runs a program in a container, with the input and output of this process. Returns its code.
pub fn exec(id: &str, program: Command) -> Result<i32, Failure> {
    let _terminal = program
        .terminal
        .is_some()
        .then(Terminal::take)
        .transpose()?;
    let (keys, interactive) = (program.terminal.is_some(), program.interactive);
    let answer = new_id();
    let program = Box::new(program);
    let question = Question::Exec {
        answer: answer.clone(),
        program,
    };
    let ends = ask(id, &question, &answer)?;
    let code = converse(ends, keys, interactive, Manner::Owner)?;
    Ok(code.unwrap_or_default())
}

/// Sees what the program of a container writes, `whole` if from its start, and with `input`
/// writes to it, as a terminal if `keys`. With `signals`, Ctrl+C goes to it. Returns its code, or
/// nothing if it goes on by itself.
pub fn attach(
    id: &str,
    whole: bool,
    input: bool,
    keys: bool,
    signals: bool,
) -> Result<Option<i32>, Failure> {
    let _terminal = keys.then(Terminal::take).transpose()?;
    let answer = new_id();
    let question = Question::Attach {
        answer: answer.clone(),
        whole,
    };
    let ends = ask(id, &question, &answer)?;
    converse(ends, keys, input, Manner::Guest(signals))
}

/// What whoever talks with a program is to it.
#[derive(Clone, Copy, PartialEq)]
enum Manner {
    /// It is only for them, and ends with them.
    Owner,
    /// It goes on when they leave. Tells whether Ctrl+C is for it.
    Guest(bool),
}

/// Takes Ctrl+P and Ctrl+Q out of what is typed. Tells whether they came, one after the other.
/// `held` tells whether there is a Ctrl+P that has not been given yet.
fn leaves(typed: &mut Vec<u8>, held: &mut bool) -> bool {
    const CONTROL_P: u8 = 0x10;
    const CONTROL_Q: u8 = 0x11;
    for byte in std::mem::take(typed) {
        if std::mem::take(held) {
            if byte == CONTROL_Q {
                return true;
            }
            typed.push(CONTROL_P);
        }
        if byte == CONTROL_P {
            *held = true;
        } else {
            typed.push(byte);
        }
    }
    false
}

/// Carries the input and output of this process to and from a program. Returns its code, or
/// nothing if they have left it.
fn converse(
    (to, mut mailbox): (File, Mailbox),
    keys: bool,
    interactive: bool,
    manner: Manner,
) -> Result<Option<i32>, Failure> {
    let mut from = BufReader::with_capacity(256 << 10, mailbox.accept()?);
    let to = Sender(Arc::new(Mutex::new(to)));
    if interactive {
        let to = to.clone();
        thread::spawn(move || {
            let mut input: Box<dyn Read> = if keys {
                Box::new(Keys::default())
            } else {
                Box::new(io::stdin())
            };
            let mut buffer = vec![0; 16 << 10];
            let mut held = false;
            while let Ok(size @ 1..) = input.read(&mut buffer) {
                let mut typed = buffer[..size].to_vec();
                if keys && manner != Manner::Owner && leaves(&mut typed, &mut held) {
                    let _ = to.send(LEAVE, &[]);
                    return;
                }
                // Nothing at all would say that there is no more.
                if !typed.is_empty() && to.send(INPUT, &typed).is_err() {
                    return;
                }
            }
            let _ = to.send(INPUT, &[]);
        });
    }
    thread::spawn(move || {
        // The program was given that of its own terminal, and not that of a guest.
        let mut size = Terminal::size().filter(|_| manner == Manner::Owner);
        let mut asked = 0;
        loop {
            if interrupted() {
                asked += 1;
                // First it is asked, and if it goes on for two seconds, it is ended, or left.
                let _ = match (asked, manner) {
                    (1, Manner::Owner | Manner::Guest(true)) => to.send(SIGNAL, &[2]),
                    (20, Manner::Owner) => to.send(SIGNAL, &[9]),
                    (1 | 20, Manner::Guest(_)) => to.send(LEAVE, &[]),
                    _ => Ok(()),
                };
            } else if keys && Terminal::size() != size {
                size = Terminal::size();
                if let Some([rows, columns]) = size {
                    let _ = to.send(SIZE, &[columns, rows].map(u16::to_le_bytes).concat());
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    let (mut output, mut errors) = (raw(false)?, raw(true)?);
    loop {
        let (kind, bytes) = receive(&mut from).map_err(|_| "the container has ended")?;
        match kind {
            OUTPUT => output.write_all(&bytes)?,
            ERRORS => errors.write_all(&bytes)?,
            FAILED => return Err(String::from_utf8_lossy(&bytes).into_owned().into()),
            _ => {
                return Ok(bytes.first_chunk().map(|b| i32::from_le_bytes(*b)));
            }
        }
    }
}

/// Where the output of the program of a container goes, and where its input comes from.
pub fn streams(output: &Output, interactive: bool, keys: bool) -> Result<Streams, Failure> {
    if let Output::Log(log) = output {
        let _ = LOG.set((log.path().to_owned(), log::milliseconds()));
    }
    let input: Option<Box<dyn Read + Send>> = match (interactive, keys) {
        // Those who attach to it write in it.
        (true, _) if matches!(output, Output::Log(_)) => {
            let (sender, received) = mpsc::sync_channel(4);
            let _ = INPUT_OF_ALL.set(sender);
            Some(Box::new(Received(received, Vec::new())))
        }
        (false, _) => None,
        (true, true) => Some(Box::new(Keys::default())),
        (true, false) => Some(Box::new(io::stdin())),
    };
    let shown = |errors: bool| -> io::Result<_> {
        Ok(Box::new(Shown {
            to: output.writer(errors)?,
            kind: if errors { ERRORS } else { OUTPUT },
            is_log: matches!(output, Output::Log(_)),
        }))
    };
    Ok(Streams {
        input,
        output: shown(false)?,
        errors: shown(true)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_keys_leave() {
        let mut held = false;
        let mut typed = b"a\x10b\x10".to_vec();
        assert!(!leaves(&mut typed, &mut held));
        assert_eq!(typed, b"a\x10b");
        typed = b"\x10".to_vec();
        assert!(!leaves(&mut typed, &mut held));
        assert_eq!(typed, b"\x10");
        assert!(leaves(&mut b"\x11".to_vec(), &mut held));
    }

    #[test]
    fn pieces_arrive_as_they_were_sent() {
        let mut pipe = Vec::new();
        send(&mut pipe, OUTPUT, b"hello").unwrap();
        send(&mut pipe, END, &[]).unwrap();
        let mut from = &pipe[..];
        assert_eq!(receive(&mut from).unwrap(), (OUTPUT, b"hello".to_vec()));
        assert_eq!(receive(&mut from).unwrap(), (END, Vec::new()));
        assert!(receive(&mut from).is_err());
    }
}
