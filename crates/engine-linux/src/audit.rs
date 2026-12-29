//! What is told to whoever [looks](silobox_audit) at what the container does.
//!
//! What goes to the network and to devices is told by the [inner](crate::inner) half, and the files
//! of the computer by the [guard](crate::guard). Programs cannot touch either of them. What only the
//! processes of the programs know goes through the state of the container, where one that attacks
//! silobox on purpose could change it.
//!
//! Nothing gets lost: who is too fast waits.

use std::collections::HashSet;
use std::fs::File;
use std::hash::{BuildHasher, RandomState};
use std::net::SocketAddr;
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{LazyLock, Mutex, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use silobox_audit::{Log, Record, Use, is_scrambled, pack, unpack};

use crate::caller::{self, Called, Finder};
use crate::net::{Work, parse};
use crate::pipe::Address;
use crate::shared::{self, kernel};
use crate::wire::Want;
use crate::{Program, processes, wire};

/// How many things may wait to be sent to the guard.
const WAITING: usize = 4096;
/// How many bytes programs may leave before they have to wait.
const MOST: usize = 4 << 20;
/// How often what they leave is taken.
const PAUSE: Duration = Duration::from_millis(5);

/// What programs leave. In the state of the container.
#[derive(Debug, Default)]
pub struct Left {
    /// Whether somebody wants it.
    pub wanted: bool,
    list: Vec<Vec<u8>>,
    /// Who made some calls.
    called: Vec<Called>,
    size: usize,
}

/// Whether somebody looks, as this process knows.
static ON: AtomicBool = AtomicBool::new(false);
/// Whether nothing else is to come.
static OVER: AtomicBool = AtomicBool::new(false);
/// Where the inner half sends it.
static OUT: OnceLock<SyncSender<Vec<u8>>> = OnceLock::new();
static CARRIERS: Mutex<Vec<JoinHandle<()>>> = Mutex::new(Vec::new());

/// In microseconds since 1970.
pub fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |t| t.as_micros() as u64)
}

/// A path of this computer, for people to read.
pub fn shown(path: &str) -> String {
    // Those of other computers have another start.
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    let rest = path.strip_prefix(r"\\?\").or(path.strip_prefix(r"\??\"));
    rest.unwrap_or(path).to_owned()
}

/// Whether somebody looks at the container.
#[inline]
pub fn is_on() -> bool {
    ON.load(Ordering::Relaxed)
}

/// To be called by each process of the container when it starts.
pub fn join() {
    ON.store(kernel(|_| shared::left().wanted), Ordering::Relaxed);
}

/// Begins to tell, from the inner half, before there is any program.
pub fn start(mut to: File) {
    let (sender, all) = sync_channel::<Vec<u8>>(WAITING);
    if OUT.set(sender).is_err() {
        return;
    }
    kernel(|_| shared::left().wanted = true);
    join();
    let send = std::thread::spawn(move || {
        // Nothing says that it is over.
        while let Ok(one) = all.recv()
            && !one.is_empty()
        {
            if wire::send_bytes(&mut to, &one).is_err() {
                break;
            }
        }
    });
    let gather = std::thread::spawn(|| {
        let mut finder = Finder::new();
        loop {
            let is_over = OVER.load(Ordering::SeqCst);
            if !take(&mut finder) && is_over {
                break;
            }
            std::thread::sleep(PAUSE);
        }
    });
    let mut carriers = CARRIERS.lock().unwrap_or_else(PoisonError::into_inner);
    carriers.extend([gather, send]);
}

/// Sends what programs have left. Returns whether there was something.
fn take(finder: &mut Finder) -> bool {
    let (all, called) = kernel(|_| {
        let left = shared::left();
        left.size = 0;
        let mut called = std::mem::take(&mut left.called);
        // From the last one on.
        called.reverse();
        let all = std::mem::take(&mut left.list);
        // A copy that is not in the memory of all.
        let all = shared::privately(|| all.clone());
        (all, called)
    });
    let any = !all.is_empty() || !called.is_empty();
    if let Some(out) = OUT.get() {
        // In order, as a process may be another program after a call.
        let time = |one: &[u8]| one.first_chunk().map_or(0, |t| u64::from_le_bytes(*t));
        let mut all = all.into_iter().peekable();
        // The list was made there, and has to end there.
        let mut called = std::mem::ManuallyDrop::new(called);
        while let Some(one) = kernel(|_| called.pop()) {
            let (when, record) = finder.find(one);
            while let Some(before) = all.next_if(|one| time(one) <= when) {
                drop(out.send(before));
            }
            drop(out.send(pack(when, &record, &[])));
        }
        all.for_each(|one| drop(out.send(one)));
        kernel(|_| drop(std::mem::ManuallyDrop::into_inner(called)));
    }
    any
}

/// Sends all that is left, and waits until the guard has it.
pub fn finish() {
    let Some(out) = OUT.get() else { return };
    OVER.store(true, Ordering::SeqCst);
    let mut carriers = CARRIERS.lock().unwrap_or_else(PoisonError::into_inner);
    for (place, carrier) in carriers.drain(..).enumerate() {
        if place == 1 {
            let _ = out.send(Vec::new());
        }
        let _ = carrier.join();
    }
}

/// Tells something, from the inner half.
pub fn tell(record: &Record, bytes: &[u8]) {
    if let Some(out) = OUT.get() {
        // This may have the lock, and nothing of this is for the others.
        shared::privately(|| drop(out.send(pack(now(), record, bytes))));
    }
}

/// What the guard writes.
pub struct Book {
    log: Mutex<Option<Log>>,
    /// The files whose start has been looked at.
    looked: Mutex<HashSet<String>>,
}

impl Book {
    pub fn new(program: &Program, path: &Path) -> Result<Self, String> {
        let bad = |e| format!("{}: {e}", path.display());
        let start = silobox_audit::Start {
            name: program.title.clone(),
            command: program.arguments.clone(),
            own: program.address.map(Into::into),
            host: Some(crate::net::HOST.into()),
        };
        Ok(Self {
            log: Mutex::new(Some(Log::create(path, &start).map_err(bad)?)),
            looked: Mutex::default(),
        })
    }

    fn write(&self, time: u64, record: Record, bytes: &[u8]) {
        let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
        let done = log.as_mut().map(|log| log.take(time, record, bytes));
        if let Some(Err(error)) = done {
            // What follows would not be seen.
            eprintln!("silobox: the audit cannot be written, so the container ends: {error}");
            *log = None;
            drop(log);
            crate::guard::cut();
        }
    }

    /// Writes all that the other half tells.
    pub fn follow(&self, from: File) {
        let mut from = std::io::BufReader::with_capacity(256 << 10, from);
        while let Ok(one) = wire::receive_bytes(&mut from, 1 << 30) {
            if let Some((time, record, bytes)) = unpack(&one) {
                self.write(time, record, bytes);
            }
        }
    }

    /// Notes what the other half wants of the files of this computer, before it gets it. `refused`
    /// tells if it is not going to.
    pub fn wants(&self, want: &Want, refused: impl Fn(&str, bool) -> bool) {
        let (how, path) = match want {
            Want::List(path) => (Use::List, path),
            Want::Read(path) | Want::Map(path) => (Use::Read, path),
            Want::Change(path) => (Use::Change, path),
            Want::Make(path, ..) | Want::New(path, _) => (Use::Make, path),
            Want::Remove(path, _) => (Use::Remove, path),
            Want::Rename(old, new) | Want::Name(old, new) => {
                let is_name = matches!(want, Want::Name(..));
                if !is_name && !refused(old, true) && !refused(new, true) {
                    self.look(old);
                    let record = Record::Renamed(shown(old), shown(new));
                    return self.write(now(), record, &[]);
                }
                (Use::Rename, old)
            }
            _ => return,
        };
        let refused = refused(path, !matches!(how, Use::List | Use::Read));
        if !refused && matches!(how, Use::Read | Use::Change | Use::Remove) {
            self.look(path);
        }
        self.write(now(), Record::File(how, shown(path), refused), &[]);
    }

    /// Finds out whether what a file has now can be read, the first time that it is used.
    fn look(&self, path: &str) {
        let mut looked = self.looked.lock().unwrap_or_else(PoisonError::into_inner);
        if looked.len() > 100_000 || !looked.insert(path.to_owned()) {
            return;
        }
        drop(looked);
        let start = crate::disk::read(path, 0, 1 << 16).map(|(bytes, _)| bytes);
        if start.is_ok_and(|bytes| bytes.len() >= 512 && !is_scrambled(&bytes)) {
            self.write(now(), Record::Readable(shown(path)), &[]);
        }
    }

    /// Writes what is only known at the end.
    pub fn finish(&self, how: &str) {
        let log = self
            .log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(Err(error)) = log.map(|log| log.finish(how)) {
            eprintln!("silobox: the audit cannot be written: {error}");
        }
    }
}

/// Tells about a connection with the outside that the bridge is going to begin, or that has come.
/// `from` finds who began the last ones.
pub fn opens(id: u32, work: &Work, from: impl FnOnce(usize) -> Option<SocketAddr>) {
    if OUT.get().is_none() {
        return;
    }
    let (with, packets, comes) = match work {
        Work::Connect(to) => (Some(*to), false, false),
        Work::Packets(..) | Work::Near(_) => (None, true, false),
        Work::Accepted(socket) => (from(*socket), false, true),
        Work::Listen(_) | Work::Here(_) | Work::Echo(_) | Work::Cut => return,
    };
    let record = Record::Opens {
        id,
        with,
        packets,
        comes,
    };
    tell(&record, &[]);
}

/// Tells that somebody has answered.
pub fn meets(id: u32) {
    if OUT.get().is_some() {
        tell(&Record::Meets(id), &[]);
    }
}

/// Tells what goes through one of them.
pub fn moves(id: u32, out: bool, with: Option<SocketAddr>, bytes: &[u8]) {
    if OUT.get().is_some() {
        tell(&Record::Moves { id, out, with }, bytes);
    }
}

/// Tells that one is over, or that it could not be.
pub fn closes(id: u32, failed: bool) {
    if OUT.get().is_some() {
        tell(&Record::Closes { id, failed }, &[]);
    }
}

/// Leaves something to be told, from the process of a program.
fn leave(record: &Record) {
    leave_bytes(record, &[]);
}

fn leave_bytes(record: &Record, bytes: &[u8]) {
    /// The process that has said which program it has. One that is born from another may have its memory.
    static SAID: AtomicU32 = AtomicU32::new(0);
    let me = processes::current();
    if SAID.swap(me, Ordering::Relaxed) != me {
        leave(&Record::Is(me, program()));
    }
    let one = pack(now(), record, bytes);
    let is_full = kernel(|_| {
        let left = shared::left();
        left.size += one.len();
        left.list.push(one.clone());
        left.size > MOST
    });
    wait_if(is_full);
}

/// The path of the program of this process.
fn program() -> String {
    let path = kernel(|k| {
        let path = &k.processes.get(&processes::current())?.info.path;
        shared::privately(|| Some(path.as_str().to_owned()))
    });
    path.unwrap_or_default()
}

/// What this process has already told: a number for each thing. There may be another one with the
/// same, but nobody can choose it, as the numbers are others in each process.
static TOLD: LazyLock<Mutex<(RandomState, HashSet<u64>)>> = LazyLock::new(Mutex::default);
/// The most of those.
const TELLS: usize = 4000;

/// Whether something has not been told by this process.
fn is_new(what: impl std::hash::Hash) -> bool {
    let mut told = TOLD.lock().unwrap_or_else(PoisonError::into_inner);
    let number = told.0.hash_one(what);
    told.1.len() < TELLS && told.1.insert(number)
}

/// Leaves who has made a call.
fn leave_caller(what: &str, from: [u64; 4]) {
    if !is_new((what, from[0])) {
        return;
    }
    let program = Record::Is(processes::current(), program());
    leave(&program);
    let time = now();
    let is_full = kernel(|k| {
        let Some(one) = Called::of(k, what, from, time) else {
            return false;
        };
        let left = shared::left();
        left.size += one.size();
        left.called.push(one);
        left.size > MOST
    });
    wait_if(is_full);
    leave_code(&(from[0]..from[0] + 1));
}

/// Leaves the code that is there, if the program has written it. Nobody else has it.
fn leave_code(wanted: &Range<u64>) {
    let code = kernel(|k| {
        let code = caller::written(k, wanted)?;
        shared::privately(|| Some(code.clone()))
    });
    if let Some(code) = code
        && is_new(&code)
    {
        leave_bytes(&Record::Code(processes::current(), wanted.start), &code);
    }
}

fn wait_if(is_full: bool) {
    if is_full {
        // What it does next would not fit.
        while kernel(|_| shared::left().size > MOST) {
            std::thread::sleep(PAUSE);
        }
    }
}

/// Tells that this process is another program.
pub fn runs(path: &str, arguments: &[String]) {
    leave(&Record::Runs(
        processes::current(),
        path.to_owned(),
        arguments.to_vec(),
    ));
}

/// Looks at a call before it is served, if nothing would be left of the program after it.
pub fn before(number: u64, a: &[u64; 6], from: [u64; 4]) {
    if matches!(number, 59 | 322)
        && let Some(path) = path_of(number, a)
    {
        leave_caller(&format!("run {path}"), from);
    }
}

/// Looks at a call that has been served: whether it was not let, or shows that the program wants to
/// know if somebody looks at it.
#[inline(never)]
pub fn served(number: u64, a: &[u64; 6], error: Option<i32>, from: [u64; 4]) {
    let refused = matches!(error, Some(1 | 13 | 30 | 101));
    let name = name(number).map_or_else(|| format!("call {number}"), str::to_owned);
    // After running another program, that memory is of the new one.
    let has_path = error.is_some() || !matches!(number, 59 | 322);
    let path = has_path.then(|| path_of(number, a)).flatten();
    let me = processes::current();
    if refused {
        let what = match (&path, whom(number, a)) {
            (Some(path), _) => format!("{name} {path}"),
            (_, Some(whom)) => format!("{name} {whom}"),
            _ => name,
        };
        leave_caller(&what, from);
        leave(&Record::Refused(me, what, error.unwrap_or(0)));
    } else if let Some(what) = matters(number, a, path.as_deref()) {
        leave_caller(&what, from);
    }
    // mmap, mprotect: what is written can be run.
    if error.is_none() && number == 10 && a[2] & 4 != 0 {
        leave_code(&(a[0]..a[0].saturating_add(a[1])));
    }
    let seconds = |at: u64| {
        kernel(|k| {
            let process = k.processes.get(&me)?;
            process.memory.number(at).ok()
        })
    };
    let why = match number {
        // ptrace(PTRACE_TRACEME)
        101 if a[0] == 0 => Some("asks to be debugged, which fails if it already is".to_owned()),
        // prctl(PR_SET_DUMPABLE, 0)
        157 if a[0] == 4 && a[1] == 0 => Some("hides from debuggers".into()),
        35 | 230 => {
            let time = seconds(if number == 35 { a[0] } else { a[2] }).unwrap_or(0);
            // As a time of the clock it is not known how long it is.
            let is_long = (60..1 << 30).contains(&time);
            is_long.then(|| format!("sleeps for {time} seconds"))
        }
        _ => path.and_then(|p| gives_away(&p).map(|why| format!("{why} ({p})"))),
    };
    if let Some(why) = why {
        leave_caller(&why, from);
        leave(&Record::Watches(me, why));
    }
}

/// What a call that was let does, if it is with something out of the container.
fn matters(number: u64, a: &[u64; 6], path: Option<&str>) -> Option<String> {
    /// The letter of the orders for devices of USB, and the ones for their reports.
    const USB: (u64, u64) = (0x55, 0x48);
    if number == 16 {
        let kind = a[1] >> 8 & 0xff;
        let is_usb = kind == USB.0 || kind == USB.1;
        return is_usb.then(|| format!("order 0x{:x} to a device", a[1] & 0xffff_ffff));
    }
    let name = name(number)?;
    if let Some(whom) = whom(number, a) {
        let stays = whom.starts_with("127.") || whom.starts_with("[::1]");
        return (!stays).then(|| format!("{name} {whom}"));
    }
    let path = path?;
    let devices = [
        "/dev/bus/usb/",
        "/dev/hidraw",
        "/dev/ttyUSB",
        "/dev/ttyACM",
        "/dev/ttyS",
    ];
    let is_out = devices.iter().any(|d| path.starts_with(d)) || is_of_host(path);
    is_out.then(|| format!("{name} {path}"))
}

/// Whether a path is in a folder of this computer. It may not be there any more, and then where it was
/// tells it.
fn is_of_host(path: &str) -> bool {
    let me = processes::current();
    kernel(|k| {
        let Some(process) = k.processes.get(&me) else {
            return false;
        };
        let from = process.files.current;
        let above = path.rsplit_once('/').map_or(".", |p| p.0);
        [path, above].into_iter().any(|path| {
            let found = k.tree.find(from, path, true);
            found.is_ok_and(|id| k.tree.node(id).host.is_some())
        })
    })
}

/// What a program wants to know when it looks at some files.
fn gives_away(path: &str) -> Option<&'static str> {
    let starts = |all: &[&str]| all.iter().any(|s| path.starts_with(s));
    if starts(&[
        "/.dockerenv",
        "/run/.containerenv",
        "/proc/1/",
        "/run/systemd/container",
    ]) {
        return Some("looks whether it is in a container");
    }
    if starts(&[
        "/sys/class/dmi/",
        "/sys/devices/virtual/dmi/",
        "/sys/hypervisor",
        "/proc/xen",
        "/sys/firmware/dmi",
    ]) {
        return Some("looks whether it is in a virtual machine");
    }
    starts(&[
        "/proc/sys/kernel/yama",
        "/proc/kallsyms",
        "/sys/kernel/debug",
        "/sys/kernel/tracing",
    ])
    .then_some("looks whether somebody traces it")
}

/// The path that a call takes. The program may have changed it since, so it is only a hint.
fn path_of(number: u64, a: &[u64; 6]) -> Option<String> {
    let at = match number {
        2 | 4 | 6 | 21 | 59 | 80 | 82..=90 | 92 | 94 | 132 | 133 | 161 => a[0],
        257 | 258..=269 | 280 | 316 | 322 | 332 | 437 | 439 => a[1],
        _ => return None,
    };
    let me = processes::current();
    let copy = |k: &mut crate::kernel::Kernel| {
        let text = k.processes.get(&me)?.memory.text(at).ok()?;
        shared::privately(|| Some(text.as_str().to_owned()))
    };
    kernel(copy)
}

/// Whom a call wants to talk to in the network, and for which name it asks there.
fn whom(number: u64, a: &[u64; 6]) -> Option<String> {
    let (at, size, bytes) = match number {
        42 => (a[1], a[2], None),
        44 if a[4] != 0 => (a[4], a[5], Some((a[1], a[2].min(512)))),
        _ => return None,
    };
    let me = processes::current();
    let read = |at: u64, size: u64| {
        kernel(|k| {
            let process = k.processes.get(&me)?;
            let bytes = process.memory.read(at, size).ok()?;
            shared::privately(|| Some(bytes.to_vec()))
        })
    };
    let Address::Net(to) = parse(&read(at, size.min(128))?).ok()? else {
        return None;
    };
    let name = bytes.filter(|_| to.port() == 53);
    let name = name.and_then(|(at, size)| silobox_audit::name_asked(&read(at, size)?));
    Some(name.map_or_else(
        || to.to_string(),
        |name| format!("{to}, for the address of {name}"),
    ))
}

/// What Linux calls a call that is often not let.
fn name(number: u64) -> Option<&'static str> {
    Some(match number {
        2 | 257 | 437 => "open",
        4 | 6 | 262 | 332 => "look at",
        10 => "mprotect",
        16 => "ioctl",
        21 | 269 | 439 => "access",
        41 => "socket",
        42 => "connect",
        44 | 46 | 307 => "send",
        49 => "bind",
        59 | 322 => "run",
        62 | 200 | 234 | 424 => "signal another process",
        80 => "go to",
        82 | 264 | 316 => "rename",
        83 | 258 => "make the folder",
        84 | 87 | 263 => "delete",
        86 | 88 | 265 | 266 => "make a link",
        89 | 267 => "read the link",
        90 | 91 | 268 | 452 => "change the rights of",
        92..=94 | 260 => "change the owner of",
        101 => "debug another process (ptrace)",
        105 | 106 | 113 | 114 | 117 | 119 => "be another user",
        133 | 259 => "make a device",
        155 | 161 => "change its root",
        165 | 166 | 428..=432 | 442 => "mount",
        169 => "restart the computer",
        175 | 176 | 313 => "load a driver",
        246 | 320 => "load another kernel",
        272 | 308 => "make or enter namespaces",
        298 => "measure with the processor (perf)",
        310 | 311 => "touch the memory of another process",
        321 => "load a program in the kernel (bpf)",
        _ => return None,
    })
}
