//! Programs of Linux, looked at with what the kernel tells to root.

mod btf;
mod buses;
mod code;
mod group;
mod jail;
mod left;
mod names;
mod net;
mod perf;
mod plain;
mod probes;
mod start;
mod watcher;

use std::collections::HashSet;
use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use silobox_audit::{Kind, Level, Log, Record, Start};

use crate::ports::Ports;
use crate::{Error, Look};
use buses::{Radio, Usb};
use group::Group;
use perf::{Listener, Whom};
use plain::Plain;
use probes::Probes;
use start::User;
use watcher::Watcher;

/// How often what has come is read.
const PAUSE: Duration = Duration::from_millis(20);
/// With more than this in one round, there is no pause.
const MANY: usize = 500;
/// How long it is listened after all has ended, for what is still on its way.
const AFTER: Duration = Duration::from_millis(500);

/// How much of what the kernel tells can wait to be read.
const MEMORY: usize = 256 << 20;
/// The same for one that has gone out of the group, and how many of those there can be.
const LITTLE: usize = 16 << 20;
const MOST_STRAYS: usize = 16;

/// In microseconds since 1970.
fn now() -> u64 {
    let time = SystemTime::now().duration_since(UNIX_EPOCH);
    time.map_or(0, |time| time.as_micros() as u64)
}

/// How a file starts. Only of files, as reading others could wait for ever.
fn head(path: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    if std::fs::metadata(path).is_ok_and(|about| about.is_file())
        && let Ok(file) = std::fs::File::open(path)
    {
        let _ = file.take(1 << 16).read_to_end(&mut bytes);
    }
    bytes
}

/// All that is listened to, and where it is written.
struct All {
    listener: Listener,
    packets: Option<net::Packets>,
    usb: Usb,
    radio: Radio,
    plain: Option<Plain>,
    ports: Ports,
    watcher: Watcher,
    log: Log,
    /// What has to be added to the clock of the kernel, in microseconds.
    since: u64,
}

type Said = Vec<(u64, Record, Vec<u8>)>;

impl All {
    /// Takes all that has come.
    /// Tells how much of it there was from the kernel.
    fn round(&mut self, is_last: bool) -> std::io::Result<usize> {
        let mut said = Said::new();
        let all = self.listener.next(is_last);
        let count = all.len();
        for moment in all {
            let time = self.since + moment.time / 1000;
            self.watcher.take(time, moment, &mut self.ports);
        }
        self.watcher.look(now());
        let new = std::mem::take(&mut self.watcher.loaded);
        if let Some(plain) = &mut self.plain {
            new.iter().for_each(|path| plain.look(path));
            for one in plain.said() {
                let record = Record::Plain(one.process, one.conversation, one.goes);
                said.push((now(), record, one.bytes));
            }
        }
        for (time, device, is_block) in std::mem::take(&mut self.watcher.opened) {
            if let Some(why) = self.usb.opened(device, is_block, &mut said, time) {
                said.push((time, Record::Blind(why.into()), Vec::new()));
            }
        }
        if let Some(packets) = &mut self.packets {
            while let Some(packet) = packets.next() {
                if let Some(packet) = packet {
                    // Who has a port is told by the kernel when it is used.
                    self.ports.packet(now(), packet, |_, _| None);
                }
            }
        }
        self.usb.ready(is_last, &mut said);
        self.radio.ready(now(), &mut said);
        for (time, goes, bytes) in self.ports.ready(is_last) {
            said.push((time, Record::Packet(goes), bytes));
        }
        for (time, record, bytes) in self.watcher.said().into_iter().chain(said) {
            self.log.take(time, record, &bytes)?;
        }
        Ok(count)
    }

    /// A process that is not any more where it was put, as services can ask for: it is listened by itself.
    fn follow(&mut self, process: u32) -> std::io::Result<()> {
        let threads = std::fs::read_dir(format!("/proc/{process}/task"));
        let threads = threads.into_iter().flatten().flatten();
        let threads = threads.filter_map(|t| t.file_name().to_str()?.parse().ok());
        let done = threads
            .map(|id| self.listener.listen(Whom::Thread(id), LITTLE))
            .collect::<std::io::Result<Vec<()>>>();
        let what = match done {
            Ok(_) => "one of its programs asked to be put apart: a moment of it may be missing",
            Err(_) => "one of its programs was put apart, and cannot be seen any more",
        };
        self.note(Record::Blind(what.into()))
    }

    fn note(&mut self, record: Record) -> std::io::Result<()> {
        self.log.take(now(), record, &[])
    }

    /// Tells what is only known in the end.
    fn finish(&mut self) -> std::io::Result<()> {
        self.watcher.finish(now(), head);
        self.round(true)?;
        for (with, out, back) in self.ports.unseen() {
            let what = match (out, back) {
                (0, 0) => "talks with it, and no packet could be seen".to_owned(),
                _ => format!("{out} bytes sent and {back} got, that could not be seen"),
            };
            let about = with.to_string();
            self.note(Record::Told(Level::Note, Kind::Network, 0, about, what))?;
        }
        if self.listener.lost > 0 {
            let what = format!(
                "Linux did not have room to tell {} things",
                self.listener.lost
            );
            self.note(Record::Blind(what))?;
        }
        let cut = self.plain.as_ref().map_or(0, |plain| plain.cut);
        if cut > 0 {
            let what = format!("{cut} bytes that it said encrypted were too many at once");
            self.note(Record::Blind(what))?;
        }
        let lost = self.plain.as_ref().map_or(0, Plain::lost);
        if lost > 0 {
            let what = format!("{lost} pieces of what it said encrypted could not be read");
            self.note(Record::Blind(what))?;
        }
        let lost = self.packets.as_ref().map_or(0, net::Packets::lost);
        if lost > 0 {
            self.note(Record::Blind(format!(
                "{lost} packets of the computer were lost"
            )))?;
        }
        Ok(())
    }
}

/// Whether a process is still there, and not only waiting for somebody to know how it ended.
fn is_alive(process: u32) -> bool {
    let about = std::fs::read_to_string(format!("/proc/{process}/stat")).unwrap_or_default();
    let state = about.rsplit_once(") ").map_or("", |(_, rest)| rest);
    !state.is_empty() && !state.starts_with(['Z', 'X'])
}

fn end(process: u32) {
    // SAFETY: takes numbers.
    unsafe { libc::kill(process as libc::pid_t, libc::SIGKILL) };
}

/// Each probe has a file for each processor.
fn allow_files() {
    // SAFETY: the structure outlives the calls. If it cannot be, opening them tells it.
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
        limit.rlim_cur = limit.rlim_max;
        libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
    }
}

/// Starts a program and tells what it does, until it and those that it started have ended, or `stop`
/// says so. Gives how it ended.
pub fn run(look: &Look, stop: impl Fn() -> bool) -> Result<u32, Error> {
    let error = |what: &str, e: &dyn std::fmt::Display| Error(format!("{what}: {e}"));
    // SAFETY: takes nothing.
    if unsafe { libc::geteuid() } != 0 {
        let why = "Linux tells what programs do only to root: run it with sudo. The program will not \
                   get those rights without --elevated";
        return Err(Error(why.into()));
    }
    let user = match look.is_elevated {
        true => User::same(),
        false => User::before().ok_or_else(|| {
            let why = "it is root who asks, so it is not known which user the program should be: use \
                       sudo as that user, or --elevated if it has to be root";
            Error(why.into())
        })?,
    };
    let mut command = vec![look.program.clone()];
    command.extend_from_slice(&look.arguments);
    let start = Start {
        name: look.program.clone(),
        command,
        ..Start::default()
    };
    let file = look.file.display().to_string();
    let (probes, wanted) = Probes::put().map_err(Error)?;
    let log = Log::create(&look.file, &start).map_err(|e| error(&file, &e))?;
    let before = left::read(&user.home);
    let program = Path::new(&look.program);
    // The files that are opened from here on are not for the program.
    let closed = look.is_closed.then_some(&look.devices[..]);
    let waiting = start::start(program, &look.arguments, &user, closed);
    let waiting = waiting.map_err(|e| error(&look.program, &e))?;
    allow_files();
    let process = waiting.process;
    let mut listener = Listener::new(wanted);
    let group = Group::new().and_then(|group| {
        listener.listen(Whom::Group(&group.open()?), MEMORY)?;
        Ok(group)
    });
    let group = group.map_err(|e| error("what Linux tells of programs", &e))?;
    let mut plain = match look.is_open {
        true => {
            let plain = group.open().and_then(|group| Plain::new(&group));
            Some(plain.map_err(|e| error("--open-tls", &e))?)
        }
        false => None,
    };
    if let Some(plain) = &mut plain {
        plain.look(program);
    }
    let packets = net::Packets::listen();
    let clocks = now().saturating_sub(perf::clock(libc::CLOCK_MONOTONIC) / 1000);
    let mut all = All {
        listener,
        packets: packets.ok(),
        usb: Usb::listen(),
        radio: Radio::listen(),
        plain,
        ports: Ports::new(net::addresses()),
        watcher: Watcher::new(process),
        log,
        since: clocks,
    };
    let written = |e: std::io::Error| error(&file, &e);
    if all.packets.is_none() {
        let what = "the packets of the network cannot be seen";
        all.note(Record::Blind(what.into())).map_err(written)?;
    }
    for what in &probes.missing {
        let what = format!("this Linux does not tell {what}");
        all.note(Record::Blind(what)).map_err(written)?;
    }
    group
        .take(process)
        .map_err(|e| error("the group of the program", &e))?;
    let mut child = waiting.go().map_err(|e| error(&look.program, &e))?;

    let mut code = None;
    let mut ended: Option<Instant> = None;
    let mut is_stopped = false;
    let mut strays = HashSet::new();
    loop {
        // With so many there may be no room for the next ones.
        while all.round(false).map_err(written)? > MANY && !stop() {}
        std::thread::sleep(PAUSE);
        if code.is_none() {
            code = child.try_wait().map_err(|e| error(&look.program, &e))?;
        }
        let mut alive: Vec<u32> = all.watcher.alive().collect();
        // Nothing may have told that one ended.
        alive.retain(|id| is_alive(*id));
        for &id in &alive {
            if !strays.contains(&id) && strays.len() < MOST_STRAYS && group.is_out(id) {
                strays.insert(id);
                all.follow(id).map_err(written)?;
            }
        }
        if stop() || is_stopped {
            is_stopped = true;
            alive.iter().for_each(|id| end(*id));
        }
        if code.is_some() && alive.is_empty() {
            if ended.get_or_insert_with(Instant::now).elapsed() > AFTER {
                break;
            }
        } else {
            ended = None;
        }
    }
    all.finish().map_err(written)?;
    for (level, about, what) in left::compare(&before, &left::read(&user.home)) {
        let told = Record::Told(level, Kind::Left, 0, about, what);
        all.note(told).map_err(written)?;
    }
    // As terminals tell it.
    let code = code.map_or(1, |c| {
        c.code().unwrap_or_else(|| 128 + c.signal().unwrap_or(0))
    });
    let how = match is_stopped {
        true => "stopped".into(),
        false => format!("it ended with {code}"),
    };
    all.log.finish(&how).map_err(written)?;
    Ok(code as u32)
}
