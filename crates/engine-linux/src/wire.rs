//! What the two halves of the supervisor say to each other, through pipes: the
//! [guard](crate::guard), which has the rights of the user and does not see the memory of the
//! container, and the [inner](crate::inner) one, which sees it and has no rights.
//!
//! The inner one asks through lines, a pair of pipes each, one question at a time in each. The
//! guard gives orders through another pipe, each with a pipe of its own for the answers.

use std::fs::File;
use std::io::{ErrorKind, Read, Result as Done, Write};
use std::net::Ipv4Addr;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use silobox_common::Notes;

use crate::codes::Spot;
use crate::disk::{Owner, What};
use crate::errno::Errno;
use crate::shared;
use crate::{Near, Program, UsbDevice};

#[cfg_attr(windows, path = "windows/ends.rs")]
#[cfg_attr(unix, path = "unix/ends.rs")]
mod ends;

pub use ends::*;

/// The largest piece that the inner one can send.
pub const FROM_INNER: usize = 4 << 20;
const LARGEST: usize = 1 << 30;

/// What the inner one asks. Handles go as numbers, already of the process that gets them.
#[derive(Debug, Serialize, Deserialize)]
pub enum Want {
    /// Another line.
    Line,
    /// A process to run programs.
    Worker(usize),
    /// To take care of the exceptions of one of those: see [`crate::deep`].
    Exceptions(usize),
    /// What there is in a directory.
    List(String),
    /// How something is.
    Look(String),
    /// Something new.
    Make(String, What, Owner),
    /// A new file, to change it.
    New(String, Owner),
    /// That something is not there. Tells whether it is a directory.
    Remove(String, bool),
    Rename(String, String),
    /// Another name for a file.
    Name(String, String),
    /// A file, to read it.
    Read(String),
    /// A file, to have it in memory.
    Map(String),
    /// A file, to change it.
    Change(String),
    /// To change a directory: whose it is and its time.
    ChangeOther(String, u32, Option<Owner>, Option<i64>),
    /// To leave something with these extended attributes.
    Note(String, Notes),
    /// To be told what changes under a directory. The line is only for that from then on.
    Watch(String),
    /// To ask a device of USB for things, in a line only for that: where it is plugged, and its
    /// number.
    #[cfg(target_os = "macos")]
    Device(String, u8),
    /// To open a device of USB: where it is plugged, its number, the interface, and which of its
    /// collections of reports.
    #[cfg(windows)]
    Usb(String, u8, u8, usize),
    /// To open a serial port with this name.
    Port(String),
    /// An echo of the network: to whom, for how many hops, and what to say.
    Echo(Ipv4Addr, u8, Vec<u8>),
    /// To leave for others the code of a layer, by its number, that is in these places. Whether they
    /// are all that there is.
    Codes(usize, Vec<Spot>, bool),
    /// A file for what is known of the code of a layer, by its number.
    Known(usize),
    /// It is written, or it could not be.
    KnownDone(usize, bool),
    /// A file for what the container has changed.
    Changes(Save),
    /// It is written.
    ChangesDone(Save),
}

/// What is saved of what a container has changed.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Save {
    /// All of it, to go on from there.
    All,
    /// What is different from the last time that all was saved.
    More,
    /// All of it, for somebody who has asked.
    Copy,
}

/// The answer to an echo.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Echoed {
    /// As Windows tells it.
    pub status: u32,
    pub from: [u8; 4],
    pub hops: u8,
}

/// What the guard tells the inner one to do.
#[derive(Debug, Serialize, Deserialize)]
pub enum Order {
    /// To run a program, with these streams: input, output and errors. Zero for none. The last is the
    /// program itself, if the image does not have it.
    Exec(Box<Program>, [usize; 3], Option<Vec<u8>>),
    /// To ask the container to end with a signal.
    Stop(u32),
    /// To send a signal to a program.
    Signal(u32, u32),
    /// To change the size of the terminal of a program.
    Resize(u32, (u16, u16)),
    /// To write `/etc/hosts` again.
    Hosts(String, Vec<(String, String)>),
    /// That these are the other containers of its networks from now on.
    Near(Option<Vec<Near>>),
    /// That these are the devices of USB from now on.
    Usb(Vec<UsbDevice>),
    /// To tell how much memory its files take.
    Used,
    /// To tell its processes.
    Processes,
    /// To write a copy of what it has changed.
    Copy,
    /// That another container is going to use its volumes.
    Share,
    /// To give the packets of its network.
    Capture,
    /// To take so many samples per second of what its programs do, for so many microseconds if that is
    /// said. Without a rate, to tell what has been seen since the start.
    Profile(u32, Option<u64>),
    /// To take no more.
    EndProfile,
    /// To stop all its programs where they are, or to let them go on.
    Pause(bool),
}

/// An order, and the pipe for its answers. Zero for none.
#[derive(Debug, Serialize, Deserialize)]
pub struct Command {
    pub order: Order,
    pub answer: usize,
}

/// What the inner one answers to an order.
#[derive(Debug, Serialize, Deserialize)]
pub enum Reply {
    /// A program has started, with this number.
    Started(u32),
    /// It has ended.
    Ended(i32),
    Used(u64),
    Processes(Vec<crate::ProcessInfo>),
    Done,
    Failed(String),
}

/// A file with a layer or with code, as a section: its handle and its size.
pub type Section = (usize, usize);

/// What to put in the files of a container.
#[derive(Debug, Serialize, Deserialize)]
pub enum Step {
    /// A layer, the code that there already is for it, and what others know of it.
    Layer(Section, Vec<Section>, Vec<Section>),
    /// What the container had changed.
    Changes(Section),
    /// What every container has: its name, other names with their addresses, and the servers of
    /// names.
    System(String, Vec<(String, String)>, Vec<String>),
}

/// All that the inner one needs to start.
#[derive(Debug, Serialize, Deserialize)]
pub struct Start {
    pub handles: shared::Handles,
    pub program: Program,
    pub steps: Vec<Step>,
    pub line: (usize, usize),
    pub streams: [usize; 3],
    pub answer: usize,
    /// Where to tell what the container does. Zero for nowhere.
    pub audit: usize,
}

/// Sends a piece.
pub fn send_bytes(to: &mut impl Write, bytes: &[u8]) -> Done<()> {
    let mut piece = Vec::with_capacity(bytes.len() + 4);
    piece.extend((bytes.len() as u32).to_le_bytes());
    piece.extend(bytes);
    to.write_all(&piece)
}

/// Gets a piece of at most this size.
pub fn receive_bytes(from: &mut impl Read, most: usize) -> Done<Vec<u8>> {
    let mut size = [0; 4];
    from.read_exact(&mut size)?;
    let size = u32::from_le_bytes(size) as usize;
    if size > most {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; size];
    from.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub fn send(to: &mut impl Write, what: &impl Serialize) -> Done<()> {
    send_bytes(to, &serde_json::to_vec(what)?)
}

pub fn receive<T: DeserializeOwned>(from: &mut impl Read, most: usize) -> Done<T> {
    Ok(serde_json::from_slice(&receive_bytes(from, most)?)?)
}

/// The same, from who can be trusted.
pub fn receive_all<T: DeserializeOwned>(from: &mut impl Read) -> Done<T> {
    receive(from, LARGEST)
}

/// Looks for a while whether there is something in a pipe, if the last time it was soon: those who ask
/// for one thing after another do not have to be woken each time.
#[cfg(target_os = "linux")]
pub fn look(from: &File) {
    use std::cell::Cell;
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};
    /// For how long. It is about what waking a thread takes.
    const LOOKS: Duration = Duration::from_micros(60);
    /// How many times to look again, every so many, after it was not soon.
    const AGAIN: u32 = 16;
    thread_local! {
        static LATE: Cell<u32> = const { Cell::new(0) };
    }
    if !LATE.get().is_multiple_of(AGAIN) {
        LATE.set(LATE.get() + 1);
        return;
    }
    let mut one = libc::pollfd {
        fd: from.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let start = Instant::now();
    while start.elapsed() < LOOKS {
        // SAFETY: only one, which is there.
        if unsafe { libc::poll(&mut one, 1, 0) } != 0 {
            LATE.set(0);
            return;
        }
        std::hint::spin_loop();
    }
    LATE.set(1);
}

/// Two pipes: where to ask, and where the answers come from.
struct Line {
    to: File,
    from: File,
}

impl Line {
    fn new((from, to): (usize, usize)) -> Self {
        Self {
            to: take(to),
            from: take(from),
        }
    }

    fn ask<T: DeserializeOwned>(&mut self, want: &Want) -> Done<T> {
        send(&mut self.to, want)?;
        #[cfg(target_os = "linux")]
        look(&self.from);
        receive_all(&mut self.from)
    }
}

/// The first line, which is only to ask for others, and those that nobody is using.
static LINES: OnceLock<(Mutex<Line>, Mutex<Vec<Line>>)> = OnceLock::new();

fn hold<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// From now on this process asks the guard.
pub fn start(line: (usize, usize)) {
    let _ = LINES.set((Mutex::new(Line::new(line)), Mutex::default()));
}

/// Whether this process has to ask the guard for what it cannot do.
pub fn asks() -> bool {
    LINES.get().is_some()
}

fn free_line() -> Result<Line, Errno> {
    let (first, free) = LINES.get().ok_or(Errno::IO)?;
    if let Some(line) = hold(free).pop() {
        return Ok(line);
    }
    let ends: Result<_, Errno> = hold(first).ask(&Want::Line)?;
    Ok(Line::new(ends?))
}

/// Asks the guard for something.
pub fn ask<T: DeserializeOwned>(want: &Want) -> Result<T, Errno> {
    // Also with the lock: nothing of this is for the others.
    shared::privately(|| {
        let mut line = free_line()?;
        let answer: Result<T, Errno> = line.ask(want)?;
        if let Some((_, free)) = LINES.get() {
            hold(free).push(line);
        }
        answer
    })
}

/// Asks the guard for a file.
pub fn ask_file(want: &Want) -> Result<File, Errno> {
    ask(want).map(take)
}

/// Gives `f` all that comes after a question.
pub fn follow<T: DeserializeOwned>(want: &Want, mut f: impl FnMut(T)) {
    let Ok(mut line) = free_line() else {
        return;
    };
    if send(&mut line.to, want).is_err() {
        return;
    }
    while let Ok(what) = receive_all(&mut line.from) {
        f(what);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_sent_arrives() {
        let (mut from, mut to) = pipe().unwrap();
        send(&mut to, &Want::Remove("a".into(), true)).unwrap();
        send(&mut to, &Err::<u32, _>(Errno::NOENT)).unwrap();
        let first: Want = receive(&mut from, 100).unwrap();
        assert!(matches!(first, Want::Remove(path, true) if path == "a"));
        let second: Result<u32, Errno> = receive(&mut from, 100).unwrap();
        assert_eq!(second, Err(Errno::NOENT));
        send_bytes(&mut to, &[0; 200]).unwrap();
        assert!(receive_bytes(&mut from, 100).is_err());
    }
}
