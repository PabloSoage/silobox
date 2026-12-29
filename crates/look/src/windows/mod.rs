//! Programs of Windows, looked at with what the kernel tells to an administrator.

mod left;
mod names;
mod net;
mod pe;
mod registry;
mod watcher;

use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use silobox_audit::{Kind, Level, Log, Record, Start};
use silobox_engine_windows::{
    Capture, Event, Monitor, Rights, Source, Trace, end_left, end_process, start_here,
};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

use crate::ports::{Ports, TCP, UDP};
use crate::{Error, Look};
use names::Names;
use watcher::{Watcher, of};

/// How long it is listened after all has ended, as what the kernel tells comes a bit later.
const AFTER: Duration = Duration::from_millis(1500);

/// All that several threads write in.
struct All {
    watcher: Watcher,
    ports: Ports,
    log: Log,
    /// Why nothing else can be written, if so.
    failed: Option<String>,
}

type Shared = Arc<Mutex<All>>;

fn lock(all: &Shared) -> MutexGuard<'_, All> {
    all.lock().unwrap_or_else(PoisonError::into_inner)
}

/// In microseconds since 1970.
fn now() -> u64 {
    let time = SystemTime::now().duration_since(UNIX_EPOCH);
    time.map_or(0, |time| time.as_micros() as u64)
}

impl All {
    fn note(&mut self, time: u64, record: Record, bytes: &[u8]) {
        if let Err(e) = self.log.take(time, record, bytes)
            && self.failed.is_none()
        {
            self.failed = Some(e.to_string());
        }
    }

    fn event(&mut self, event: &Event) {
        if event.source == of::NETWORK {
            let process = event.number("PID").unwrap_or(0) as u32;
            let is_own = self.watcher.is_own(process);
            net::told(&mut self.ports, event, is_own);
        } else {
            self.watcher.take(event);
        }
        self.write();
    }

    fn write(&mut self) {
        for (time, record, bytes) in self.watcher.said() {
            self.note(time, record, &bytes);
        }
    }

    fn packets(&mut self, all: bool) {
        for (time, goes, bytes) in self.ports.ready(all) {
            self.note(time, Record::Packet(goes), &bytes);
        }
    }

    fn tell(&mut self, level: Level, kind: Kind, about: String, what: String) {
        self.note(now(), Record::Told(level, kind, 0, about, what), &[]);
    }
}

fn source(id: u128, which: u64, with_calls: bool) -> Source {
    Source {
        id,
        which,
        with_calls,
        at_first: false,
    }
}

/// What tells of programs, and what of the kernel.
fn sources() -> (Vec<Source>, Vec<Source>) {
    let most = vec![
        source(of::PROCESS, 0x50, false),
        source(of::FILE, 0x1ff0, true),
        source(of::NETWORK, 0x30, false),
        source(of::REGISTRY, 0x7700, true),
        source(of::DISK, 0, false),
        source(of::CALLS, 0, true),
        source(of::DNS, 0, false),
        source(of::STORPORT, 0, false),
        source(of::DISKS, 0, false),
        source(of::WEBIO, 0, false),
        source(of::WININET, 0, false),
        source(of::RADIO, 0, false),
        // The headers, all the data, and what there is already. Without asking for it, no data comes.
        Source {
            at_first: true,
            ..source(of::UCX, 0x8140, false)
        },
        Source {
            at_first: true,
            ..source(of::HUB, 0x4000_0000_8011, false)
        },
    ];
    // What each handle was, and each program with its command.
    let kernel = vec![source(of::OBJECTS, 2, false), source(of::STARTS, 1, false)];
    (most, kernel)
}

/// The programs that run now.
fn programs() -> HashMap<u32, String> {
    let mut all = HashMap::new();
    // SAFETY: takes numbers.
    let list = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if list == INVALID_HANDLE_VALUE {
        return all;
    }
    // SAFETY: just opened, and nobody else has it.
    let list = unsafe { OwnedHandle::from_raw_handle(list) };
    let mut one = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: the list is open, and the entry has the size that it says.
    let mut more = unsafe { Process32FirstW(list.as_raw_handle(), &mut one) };
    while more != 0 {
        let name = one.szExeFile;
        let end = name
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(name.len());
        let name = String::from_utf16_lossy(&name[..end]);
        all.insert(one.th32ProcessID, format!(r"…\{name}"));
        // SAFETY: as above.
        more = unsafe { Process32NextW(list.as_raw_handle(), &mut one) };
    }
    all
}

/// How a file starts, without getting in the way of who uses it.
fn head(path: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    // Reading, writing and deleting are left to others.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(7)
        .open(path);
    if let Ok(file) = file {
        let _ = file.take(1 << 16).read_to_end(&mut bytes);
    }
    bytes
}

/// Whether a program has windows and not a terminal.
fn has_windows(path: &str) -> bool {
    let bytes = head(path);
    let at = bytes
        .get(0x3c..0x40)
        .and_then(|b| Some(u32::from_le_bytes(*b.first_chunk()?)));
    let at = at.unwrap_or(0) as usize;
    let is_program = bytes.get(at..at + 4) == Some(b"PE\0\0");
    is_program && bytes.get(at + 24 + 68..at + 24 + 70) == Some(&[2, 0])
}

/// Whether a port is now of the program.
fn whose(watcher: &Watcher, protocol: u8, port: u16) -> Option<bool> {
    let has_owner = matches!(protocol, TCP | UDP);
    let owner = has_owner.then(|| net::owner(protocol, port)).flatten()?;
    Some(watcher.is_own(owner))
}

/// Listens to all that goes through the cards.
fn monitor(all: &Shared) -> Option<Monitor> {
    let all = Arc::clone(all);
    let told = move |packet: &[u8]| {
        let All { ports, watcher, .. } = &mut *lock(&all);
        if !ports.stays(packet) {
            ports.packet(now(), packet, |protocol, port| {
                whose(watcher, protocol, port)
            });
        }
    };
    Monitor::start(told).ok()
}

/// Listens to each address of the computer until told to stop, maybe only to what does not leave it.
/// Gives those that it could not.
fn listen(
    all: &Shared,
    only_inside: bool,
    addresses: &[IpAddr],
    stop: &Arc<AtomicBool>,
) -> (Vec<JoinHandle<()>>, Vec<IpAddr>) {
    let mut threads = Vec::new();
    let mut deaf = Vec::new();
    for &address in addresses {
        let Ok(capture) = Capture::start(address) else {
            deaf.push(address);
            continue;
        };
        let (all, stop) = (Arc::clone(all), Arc::clone(stop));
        threads.push(std::thread::spawn(move || {
            let mut room = vec![0; 1 << 16];
            while !stop.load(Ordering::Relaxed) {
                match capture.next(&mut room) {
                    Ok(Some(packet)) => {
                        let All { ports, watcher, .. } = &mut *lock(&all);
                        if !only_inside || ports.stays(packet) {
                            ports.packet(now(), packet, |protocol, port| {
                                whose(watcher, protocol, port)
                            });
                        }
                    }
                    Ok(None) => {}
                    // It may be a card that is not there any more.
                    Err(_) => break,
                }
            }
        }));
    }
    (threads, deaf)
}

/// Starts a program and tells what it does, until it and those that it started have ended, or `stop`
/// says so. Gives how it ended.
pub fn run(look: &Look, stop: impl Fn() -> bool) -> Result<u32, Error> {
    let error = |what: &str, e: &dyn std::fmt::Display| Error(format!("{what}: {e}"));
    // SAFETY: takes nothing.
    if unsafe { IsUserAnAdmin() } == 0 {
        let why = "Windows tells what programs do only to an administrator: open the terminal as one. \
                   The program will not get those rights without --elevated";
        return Err(Error(why.into()));
    }
    let start = Start {
        name: look.program.clone(),
        command: vec![look.command.clone()],
        ..Start::default()
    };
    let file = look.file.display().to_string();
    let log = Log::create(&look.file, &start).map_err(|e| error(&file, &e))?;
    let before = left::read();
    let addresses = net::addresses();
    let all = Arc::new(Mutex::new(All {
        watcher: Watcher::new(Names::read(), programs()),
        ports: Ports::new(addresses.clone()),
        log,
        failed: None,
    }));
    let (most, kernel) = sources();
    let mut traces = Vec::new();
    let running = programs();
    end_left(|id| running.contains_key(&id));
    for (which, sources, of_kernel) in [(1, most, false), (2, kernel, true)] {
        let all = Arc::clone(&all);
        let told = move |event: &Event| lock(&all).event(event);
        let trace = Trace::start(which, &sources, of_kernel, told);
        traces.push(trace.map_err(|e| error("what Windows tells of programs", &e))?);
    }
    let over = Arc::new(AtomicBool::new(false));
    let monitor = monitor(&all);
    let (threads, deaf) = listen(&all, monitor.is_some(), &addresses, &over);
    if monitor.is_none() {
        let what =
            "what comes from the network may not be seen, as the firewall of Windows hides it";
        lock(&all).note(now(), Record::Blind(what.into()), &[]);
    }
    if !deaf.is_empty() {
        let list: Vec<_> = deaf.iter().map(ToString::to_string).collect();
        let what = format!("the packets of {} cannot be seen", list.join(", "));
        lock(&all).note(now(), Record::Blind(what), &[]);
    }

    let rights = match (look.is_closed, look.is_elevated) {
        (true, _) => Rights::Closed,
        (_, true) => Rights::Same,
        _ => Rights::User,
    };
    let ready = |id| lock(&all).watcher.follow(id);
    let running = start_here(
        &look.command,
        rights,
        has_windows(&look.program),
        &[],
        ready,
    );
    let running = match running {
        Ok(running) => running,
        Err(e) => {
            over.store(true, Ordering::Relaxed);
            return Err(error(&look.program, &e));
        }
    };

    let mut code = None;
    let mut ended: Option<Instant> = None;
    let mut looked = Instant::now();
    let mut is_stopped = false;
    let mut is_blinded = false;
    loop {
        if !is_blinded && traces.iter().any(Trace::is_over) {
            is_blinded = true;
            let what = "somebody has ended what looks at it: what it does from here on is not told";
            lock(&all).tell(Level::Danger, Kind::Watched, String::new(), what.into());
        }
        if code.is_none() {
            code = running.wait(Duration::from_millis(100));
        } else {
            std::thread::sleep(Duration::from_millis(100));
        }
        let mut alive: Vec<u32> = {
            let mut all = lock(&all);
            all.packets(false);
            all.watcher.alive().collect()
        };
        // Nothing may have told that one ended.
        if looked.elapsed() > Duration::from_secs(2) || ended.is_some() {
            looked = Instant::now();
            let now = programs();
            alive.retain(|id| now.contains_key(id));
        }
        if stop() && !is_stopped {
            is_stopped = true;
            alive.iter().for_each(|id| end_process(*id));
            running.kill();
        }
        if code.is_some() && (alive.is_empty() || is_stopped) {
            if ended.get_or_insert_with(Instant::now).elapsed() > AFTER {
                break;
            }
        } else {
            ended = None;
        }
    }

    let lost: u32 = traces.into_iter().map(Trace::finish).sum();
    let packets = monitor.map_or(0, Monitor::finish);
    over.store(true, Ordering::Relaxed);
    for thread in threads {
        let _ = thread.join();
    }
    let all =
        Arc::into_inner(all).map(|all| all.into_inner().unwrap_or_else(PoisonError::into_inner));
    let mut all = all.ok_or_else(|| Error("something still writes in the file".into()))?;
    all.watcher.finish(now(), head);
    all.write();
    all.packets(true);
    for (with, out, back) in all.ports.unseen() {
        let what =
            format!("talks with it: {out} bytes sent and {back} got, that could not be seen");
        all.tell(Level::Note, Kind::Network, with.to_string(), what);
    }
    for (level, about, what) in left::compare(&before, &left::read()) {
        all.tell(level, Kind::Left, about, what);
    }
    if lost > 0 {
        let what = format!("Windows did not have time to tell {lost} things");
        all.note(now(), Record::Blind(what), &[]);
    }
    if packets > 0 {
        let what = format!("{packets} packets of the computer were lost");
        all.note(now(), Record::Blind(what), &[]);
    }
    let code = code.unwrap_or(1);
    let how = if is_stopped {
        "stopped".into()
    } else {
        format!("it ended with {code}")
    };
    if let Some(e) = all.failed {
        return Err(error(&file, &e));
    }
    all.log.finish(&how).map_err(|e| error(&file, &e))?;
    Ok(code)
}
