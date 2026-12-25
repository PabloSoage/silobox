//! Talks to the silobox that looks after a Linux container: only that one can start more
//! programs in it, or tell how much it uses.
//!
//! Who asks writes a line of JSON in the pipe of the container, and then pieces. The answer comes
//! through another pipe, made by who asks, also in pieces: a letter, a length and the bytes.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use silobox_engine_linux::{ProcessInfo, Program, Streams, Usage};
use silobox_engine_windows::{Keys, Terminal, interrupted};
use silobox_host::{Mailbox, write_to};

use crate::Failure;
use crate::attach::{Output, raw};
use crate::container::new_id;

/// What can be asked.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Question {
    /// To run a program.
    Exec {
        /// The name of the pipe for the answer.
        answer: String,
        program: Command,
    },
    /// What the container uses.
    Usage { answer: String },
    /// To have its volumes in the disk, as another container is going to use them.
    Share { answer: String },
    /// The packets that go through its network.
    Capture { answer: String },
    /// The programs that run in it.
    Processes { answer: String },
    /// To write what it has changed in a file.
    Changes {
        answer: String,
        path: std::path::PathBuf,
    },
    /// To send a signal to its program.
    Signal { answer: String, signal: u32 },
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
    /// Columns and rows of its terminal.
    pub terminal: Option<(u16, u16)>,
}

impl Command {
    /// As the engine wants it.
    pub fn program(&self) -> Program {
        Program {
            arguments: self.arguments.clone(),
            environment: self.environment.clone(),
            user: self.user.clone(),
            directory: self.directory.clone(),
            terminal: self.terminal,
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
/// How it ended. After it there is nothing else.
const END: u8 = b'x';
/// It could not be done, and why.
const FAILED: u8 = b'f';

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
            let usage = silobox_engine_linux::usage();
            let numbers = [usage.uptime, usage.processor].map(|t| t.as_nanos() as u64);
            let numbers = [numbers[0], numbers[1], usage.memory];
            let bytes = numbers.map(u64::to_le_bytes).concat();
            send(&mut write_to(&answer)?, END, &bytes)?;
        }
        Question::Share { answer } => {
            let mut to = write_to(&answer)?;
            let done = silobox_engine_linux::share_volumes().is_ok();
            send(&mut to, if done { END } else { FAILED }, &[])?;
        }
        Question::Signal { answer, signal } => {
            silobox_engine_linux::signal(1, signal);
            send(&mut write_to(&answer)?, END, &[])?;
        }
        Question::Processes { answer } => {
            let all = silobox_engine_linux::processes().unwrap_or_default();
            send(&mut write_to(&answer)?, END, &serde_json::to_vec(&all)?)?;
        }
        Question::Changes { answer, path } => {
            let mut to = write_to(&answer)?;
            match silobox_engine_linux::copy_changes(&path) {
                Ok(()) => send(&mut to, END, &[])?,
                Err(error) => send(&mut to, FAILED, error.as_bytes())?,
            }
        }
        Question::Capture { answer } => {
            let mut to = write_to(&answer)?;
            // To say that it has started.
            send(&mut to, OUTPUT, &[])?;
            silobox_engine_linux::capture(|time, packet| {
                let time = (time.as_micros() as u64).to_le_bytes();
                send(&mut to, OUTPUT, &[&time, packet].concat()).is_ok()
            });
        }
        Question::Exec { answer, program } => {
            let to = Sender(Arc::new(Mutex::new(write_to(&answer)?)));
            let (input, received) = mpsc::sync_channel(4);
            let streams = Streams {
                input: program
                    .interactive
                    .then(|| Box::new(Received(received, Vec::new())) as Box<dyn Read + Send>),
                output: Box::new(Pieces(to.clone(), OUTPUT)),
                errors: Box::new(Pieces(to.clone(), ERRORS)),
            };
            let started = match silobox_engine_linux::exec(&program.program(), streams) {
                Ok(started) => started,
                Err(error) => {
                    to.send(FAILED, error.as_bytes())?;
                    return Ok(());
                }
            };
            let number = started.number;
            let resize = started.resizer();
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
                            silobox_engine_linux::signal(number, signal.into());
                        }
                        _ => {}
                    }
                }
                // Who asked has gone. As when a terminal is closed.
                silobox_engine_linux::signal(number, 1);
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

/// Runs a program in a container, with the input and output of this process. Returns its code.
pub fn exec(id: &str, program: Command) -> Result<i32, Failure> {
    let _terminal = program
        .terminal
        .is_some()
        .then(Terminal::take)
        .transpose()?;
    let (keys, interactive) = (program.terminal.is_some(), program.interactive);
    let answer = new_id();
    let question = Question::Exec {
        answer: answer.clone(),
        program,
    };
    let (to, mut mailbox) = ask(id, &question, &answer)?;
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
            while let Ok(size @ 1..) = input.read(&mut buffer) {
                if to.send(INPUT, &buffer[..size]).is_err() {
                    return;
                }
            }
            let _ = to.send(INPUT, &[]);
        });
    }
    thread::spawn(move || {
        let mut size = Terminal::size();
        let mut asked = 0;
        loop {
            thread::sleep(Duration::from_millis(100));
            if interrupted() {
                asked += 1;
                // First it is asked, and if it goes on for two seconds, it is ended.
                let signal = match asked {
                    1 => 2,
                    20 => 9,
                    _ => continue,
                };
                let _ = to.send(SIGNAL, &[signal]);
            } else if keys && Terminal::size() != size {
                size = Terminal::size();
                if let Some([rows, columns]) = size {
                    let _ = to.send(SIZE, &[columns, rows].map(u16::to_le_bytes).concat());
                }
            }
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
                let code = bytes.first_chunk().map_or(0, |b| i32::from_le_bytes(*b));
                return Ok(code);
            }
        }
    }
}

/// Where the output of the program of a container goes, and where its input comes from.
pub fn streams(output: &Output, interactive: bool, keys: bool) -> Result<Streams, Failure> {
    /// What nobody writes in, but somebody could.
    struct Quiet;
    impl Read for Quiet {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            loop {
                thread::park();
            }
        }
    }
    let input: Option<Box<dyn Read + Send>> = match (interactive, keys) {
        (true, _) if matches!(output, Output::Log(_)) => Some(Box::new(Quiet)),
        (false, _) => None,
        (true, true) => Some(Box::new(Keys::default())),
        (true, false) => Some(Box::new(io::stdin())),
    };
    Ok(Streams {
        input,
        output: output.writer(false)?,
        errors: output.writer(true)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
