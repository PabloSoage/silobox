//! Understands what the kernel tells of a program, and of those that it starts.
//!
//! Nothing is asked to the program nor changed: at most its memory is read, and once it has ended the files
//! that it wrote.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use silobox_audit::Level::{Care, Danger, Note};
use silobox_audit::linux as known;
use silobox_audit::windows::{is_known, is_spoiled};
use silobox_audit::{Kind, Level, Record, Use};

use super::code::{self, Code};
use super::names::{Names, title};
use super::perf::{Event, Moment, Place, Told};
use super::plain::Plain;
use super::probes::WORDS;
use crate::ports::{ICMP, ICMP6, Ports, TCP, UDP};

/// The most things of each kind that are remembered.
const MOST: usize = 200_000;
/// The most files that are looked at in the end.
const LOOKED_AT: usize = 20_000;
/// The most different places of the program that are told.
const CALLERS: usize = 2_000;

/// What a file is, as `stat` tells it.
const KIND: i64 = 0xf000;
const FOLDER: i64 = 0x4000;
const LETTERS: i64 = 0x2000;
const BLOCKS: i64 = 0x6000;
const PLAIN: i64 = 0x8000;

/// Something that happened, with who did it.
struct Now<'a> {
    time: u64,
    process: u32,
    thread: u32,
    event: &'a Event,
}

/// What is known of the program, and what is told of it.
pub struct Watcher {
    /// The processes of the program, and those of them that go on.
    own: HashSet<u32>,
    alive: HashSet<u32>,
    names: Names,
    /// In which folder each process is.
    folders: HashMap<u32, PathBuf>,
    /// Files by where the kernel has them, for each process that opened them.
    files: HashMap<u64, String>,
    /// What each thread has asked to open.
    asked: HashMap<u32, (String, bool)>,
    /// Devices that it has opened, by their number and whether they are of blocks: their path.
    devices: HashMap<(u32, bool), String>,
    /// Those that were opened since the last time, with when.
    pub opened: Vec<(u64, u32, bool)>,
    /// Files with code that may encrypt, or that are other programs, since the last time.
    pub loaded: Vec<PathBuf>,
    /// What the program has written.
    written: HashSet<String>,
    /// What the program has made.
    made: HashSet<String>,
    /// Those that can write code in their memory, and what was seen of it.
    writers: HashSet<u32>,
    codes: HashMap<(u32, u64), usize>,
    code: Code,
    callers: HashSet<(u32, String)>,
    said: Vec<(u64, Record, Vec<u8>)>,
}

impl Watcher {
    pub fn new(process: u32) -> Self {
        Self {
            own: HashSet::from([process]),
            alive: HashSet::from([process]),
            names: Names::of(process),
            folders: std::env::current_dir()
                .map(|here| (process, here))
                .into_iter()
                .collect(),
            files: HashMap::new(),
            asked: HashMap::new(),
            devices: HashMap::new(),
            opened: Vec::new(),
            loaded: Vec::new(),
            written: HashSet::new(),
            made: HashSet::new(),
            writers: HashSet::new(),
            codes: HashMap::new(),
            code: Code::default(),
            callers: HashSet::new(),
            said: Vec::new(),
        }
    }

    /// Those that go on.
    pub fn alive(&self) -> impl Iterator<Item = u32> {
        self.alive.iter().copied()
    }

    /// What there is to tell since the last time.
    pub fn said(&mut self) -> Vec<(u64, Record, Vec<u8>)> {
        std::mem::take(&mut self.said)
    }

    fn say(&mut self, now: &Now, record: Record) {
        self.said.push((now.time, record, Vec::new()));
    }

    /// A path that a process has asked for, from the start of all.
    fn whole(&self, process: u32, path: &str) -> String {
        if path.starts_with('/') || path.is_empty() {
            return path.into();
        }
        let now = || std::fs::read_link(format!("/proc/{process}/cwd")).ok();
        let here = self.folders.get(&process).cloned().or_else(now);
        let here = here.unwrap_or_else(|| "…".into());
        here.join(path.trim_start_matches("./"))
            .display()
            .to_string()
    }

    /// Something that is already understood, with who asked for it if it matters.
    fn tell(&mut self, now: &Now, level: Level, kind: Kind, about: &str, what: &str) {
        let told = Record::Told(level, kind, now.process, about.into(), what.into());
        self.say(now, told);
        if level > Note {
            let start = what.split(':').next().unwrap_or(what);
            self.caller(now, &format!("{start} {about}"));
        }
    }

    /// Which functions were running, the first time that a program does something.
    fn caller(&mut self, now: &Now, what: &str) {
        let Some(place) = &now.event.place else {
            return;
        };
        self.placed_at(now, what, place);
    }

    fn placed_at(&mut self, now: &Now, what: &str, place: &Place) {
        if self.callers.len() < CALLERS && self.callers.insert((now.process, what.to_owned())) {
            let frames = self.code.frames(now.process, place);
            if !frames.is_empty() {
                self.say(now, Record::Calls(now.process, what.into(), frames));
            }
        }
    }

    /// Takes something that the kernel tells. The time is in microseconds since 1970.
    pub fn take(&mut self, time: u64, moment: Moment, ports: &mut Ports) {
        let process = moment.process;
        // Only those of the program are listened to.
        if self.own.insert(process) {
            self.alive.insert(process);
        }
        match moment.told {
            Told::Born { from } => {
                self.alive.insert(process);
                self.code.born(process, from);
                if let Some(here) = self.folders.get(&from).cloned() {
                    self.folders.insert(process, here);
                }
                if self.writers.contains(&from) {
                    self.writers.insert(process);
                }
            }
            Told::Ends => {
                self.alive.remove(&process);
                self.code.forget(process);
                self.writers.remove(&process);
                self.folders.remove(&process);
            }
            Told::Becomes => {
                self.code.forget(process);
                self.writers.remove(&process);
            }
            Told::Has(at, size, offset, path) => {
                if Plain::is_likely(&path) {
                    self.loaded.push(path.clone().into());
                }
                self.code.add(process, (at, size, offset), path);
            }
            Told::Event(event) => {
                let now = Now {
                    time,
                    process,
                    thread: moment.thread,
                    event: &event,
                };
                self.event(&now, ports);
            }
        }
    }

    fn event(&mut self, now: &Now, ports: &mut Ports) {
        let event = now.event;
        let number = |name| event.number(name);
        match event.name {
            "runs" => self.runs(now),
            "opens" => self.opens(now),
            "asks" => {
                let path = event.text("path").unwrap_or_default();
                if let Some(how) = known::watching(&path) {
                    self.say(now, Record::Watches(now.process, how.into()));
                }
                if path.starts_with('/') {
                    self.names.learn(&path);
                }
                // O_WRONLY, O_RDWR, O_CREAT and O_TRUNC.
                let is_to_change = number("flags") & 0o1103 != 0;
                self.asked.insert(now.thread, (path, is_to_change));
            }
            // Of the rest, that it is not there says little.
            "asked" if matches!(number("result"), -1 | -13 | -30) => {
                let (path, is_to_change) = self.asked.remove(&now.thread).unwrap_or_default();
                let path = self.whole(now.process, &path);
                let how = if is_to_change { Use::Change } else { Use::Read };
                self.say(now, Record::File(how, path, true));
            }
            "asked" => {}
            "fills" | "writes" => self.writes(now),
            "goes" => match self.names.path(event, "n") {
                Some(path) if !path.starts_with('…') => {
                    self.folders.insert(now.process, path.into());
                }
                // It will be asked when it matters.
                _ => _ = self.folders.remove(&now.process),
            },
            "deletes" => {
                if let Some(path) = self.names.path(event, "n") {
                    self.removes(now, path);
                }
            }
            "empties" => self.about_a_name(now, "deletes the folder"),
            "cuts" => {
                let Some(path) = self.names.path(event, "n") else {
                    return;
                };
                if !self.made.contains(&path) {
                    self.keep(now, &path);
                    let what = match number("size") {
                        0 => "takes away all that it had",
                        _ => "changes its size",
                    };
                    self.tell(now, Note, Kind::File, &path, what);
                }
            }
            "renames" => self.renames(now),
            "links" => self.about_a_name(now, "is another name of a file"),
            "points" => {
                let to = event.text("to").unwrap_or_default();
                self.about_a_name(now, &format!("leads now to {to}"));
            }
            "changes" => {
                // Those that give the rights of whom it belongs to.
                let what = match number("new") & 0xe00 {
                    mode if mode & 0xc00 == 0 => return,
                    _ => "whoever runs it gets the rights of its owner",
                };
                if let Some(path) = self.names.path(event, "n") {
                    self.tell(now, Care, Kind::File, &path, what);
                }
            }
            "orders" => self.orders(now),
            "connects" => {
                if let Some((own, other)) = ends(event) {
                    ports.told((TCP, own), true, Some(other), None);
                    self.caller(now, &format!("connects with {other}"));
                }
            }
            "listens" => {
                let own = number("own") as u16;
                ports.told((TCP, own), true, None, None);
                let about = format!("port {own}");
                self.tell(
                    now,
                    Care,
                    Kind::Network,
                    &about,
                    "waits for others to connect",
                );
            }
            "accepts" => {
                if let Some((own, other)) = ends(event) {
                    ports.told((TCP, own), true, Some(other), None);
                    let about = other.to_string();
                    let what = format!("has connected with it, at port {own}");
                    self.tell(now, Note, Kind::Network, &about, &what);
                }
            }
            "sends" | "sends6" => {
                let other = address(event.bytes("whom")).or_else(|| Some(ends(event)?.1));
                ports.told((UDP, number("own") as u16), true, other, None);
            }
            "pings" => ports.told((ICMP, number("own") as u16), true, None, None),
            "pings6" => ports.told((ICMP6, number("own") as u16), true, None, None),
            "crafts" | "crafts6" => {
                let what = "sends packets that it has made by hand";
                self.tell(now, Care, Kind::Network, "", what);
            }
            "frames" => {
                let what = "sends packets right to a card, by hand";
                self.tell(now, Care, Kind::Network, "", what);
            }
            "sniffs" => {
                let what = "listens to all the packets of the computer";
                self.tell(now, Danger, Kind::Network, "", what);
            }
            "speaks" => {
                let path = event.text("path").or_else(|| {
                    // Of those without a file, the name starts with a zero.
                    Some(format!("@{}", event.text("hidden")?))
                });
                let path = path.unwrap_or_default();
                // All programs ask whether there is somebody that knows the names of users.
                if path.ends_with("/nscd/socket") {
                    return;
                }
                let (level, what) = known::spoken(&path);
                self.tell(now, level, Kind::Process, &path, what);
            }
            "enters" | "kills" => self.touches(now),
            "codes" => {
                let (start, end) = (number("start") as u64, number("end") as u64);
                self.keeps_code(now.time, now.process, start..end);
                self.caller(now, "makes code that can run");
            }
            "makes" => {
                self.writers.insert(now.process);
                self.caller(now, "asks for memory to write code and run it");
            }
            "loads" => {
                let name = event.text("name").unwrap_or_default();
                let what = "puts it in the kernel, that can do anything";
                self.tell(now, Danger, Kind::Device, &name, what);
            }
            "programs" => {
                let what = "puts a program in the kernel (BPF)";
                self.tell(now, Care, Kind::Device, "", what);
            }
            "mounts" => {
                let what = event.text("what").unwrap_or_default();
                let kind = event.text("type").unwrap_or_default();
                let about = if what.is_empty() { &kind } else { &what };
                self.tell(now, Care, Kind::Device, about, "mounts it");
            }
            "refused" => self.refused(now),
            _ => {}
        }
    }

    fn runs(&mut self, now: &Now) {
        let path = now.event.text("path").unwrap_or_default();
        let path = self.whole(now.process, &path);
        let count = now.event.number("count").clamp(0, 1 << 20) as usize;
        let words =
            (0..count.min(WORDS)).map(|i| now.event.text(&format!("w{i}")).unwrap_or_default());
        let mut words: Vec<_> = words.collect();
        if count > WORDS {
            words.push("…".into());
        }
        self.loaded.push(path.clone().into());
        self.say(now, Record::Is(now.process, path.clone()));
        self.say(now, Record::Runs(now.process, path, words));
    }

    fn opens(&mut self, now: &Now) {
        const WRITE: i64 = 2;
        const RUN: i64 = 0x20;
        const NEW: i64 = 0x10_0000;
        let event = now.event;
        let Some(mut path) = self.names.path(event, "n") else {
            return;
        };
        // One that is too deep was just asked for by its name.
        if path.starts_with('…')
            && let Some((asked, _)) = self.asked.get(&now.thread)
        {
            let asked = self.whole(now.process, asked);
            if asked.rsplit('/').next() == path.rsplit('/').next() {
                self.names.learn(&asked);
                path = asked;
            }
        }
        if self.files.len() >= MOST {
            self.files.clear();
        }
        self.files.insert(event.number("file") as u64, path.clone());
        let mode = event.number("mode");
        match event.number("kind") & KIND {
            FOLDER if !is_usual(&path) => self.say(now, Record::File(Use::List, path, false)),
            kind @ (LETTERS | BLOCKS) => {
                let number = event.number("device") as u32;
                let is_block = kind == BLOCKS;
                self.opened.push((now.time, number, is_block));
                self.devices.insert((number, is_block), path.clone());
                if let Some((level, what)) = known::device(&path) {
                    let name = title(number, is_block, &path);
                    self.tell(now, level, Kind::Device, &name, what);
                }
            }
            PLAIN if mode & RUN != 0 => {}
            PLAIN if mode & NEW != 0 => {
                self.say(now, Record::File(Use::Make, path.clone(), false));
                self.placed(now, &path);
                self.made.insert(path.clone());
                self.is_written(path);
            }
            PLAIN => {
                if let Some(what) = known::secret(&path) {
                    self.tell(now, Danger, Kind::File, &path, &format!("reads {what}"));
                } else if mode & WRITE == 0 && !is_usual(&path) {
                    self.say(now, Record::File(Use::Read, path.clone(), false));
                }
                if mode & WRITE != 0 {
                    if !path.starts_with("/proc/") || path.starts_with("/proc/sys") {
                        self.say(now, Record::File(Use::Change, path.clone(), false));
                    }
                    self.placed(now, &path);
                }
                self.keep(now, &path);
                if mode & WRITE != 0 {
                    self.is_written(path);
                }
            }
            _ => {}
        }
    }

    fn is_written(&mut self, path: String) {
        let is_other = path.starts_with("/proc/") || path.starts_with("/sys/");
        if self.written.len() < LOOKED_AT && !is_other {
            self.written.insert(path);
        }
    }

    fn writes(&mut self, now: &Now) {
        let event = now.event;
        let size = event.number("count") as u64;
        let kind = event.number("kind") & KIND;
        if kind == PLAIN {
            if let Some(path) = self.files.get(&(event.number("file") as u64)) {
                let record = Record::Wrote(path.clone(), size, false);
                self.say(now, record);
            }
            return;
        }
        let (number, is_block) = (event.number("device") as u32, kind == BLOCKS);
        let path = self.device(number, is_block);
        if is_block {
            let name = title(number, true, &path);
            let what = "writes right in it, and not in its files";
            self.tell(now, Danger, Kind::Device, &name, what);
        } else if path.starts_with("/dev/tty") {
            let mut bytes = event.all("data");
            bytes.truncate(size as usize);
            self.said
                .push((now.time, Record::Serial(path, true), bytes));
        } else if known::device(&path).is_some() {
            let name = title(number, false, &path);
            self.tell(now, Note, Kind::Device, &name, "writes in it");
        }
    }

    /// The path of a device, even if it was open before.
    fn device(&self, number: u32, is_block: bool) -> String {
        if let Some(path) = self.devices.get(&(number, is_block)) {
            return path.clone();
        }
        let kind = if is_block { "block" } else { "char" };
        let (major, minor) = super::names::both(number);
        let link = std::fs::read_link(format!("/sys/dev/{kind}/{major}:{minor}"));
        let name = link
            .ok()
            .and_then(|l| Some(l.file_name()?.to_str()?.to_owned()));
        name.map_or_else(
            || format!("device {major}:{minor}"),
            |name| format!("/dev/{name}"),
        )
    }

    fn orders(&mut self, now: &Now) {
        let event = now.event;
        let (code, data) = (event.number("code") as u32, event.all("data"));
        // The new form of SG_IO starts with a Q, and has the order in another place.
        let inside = match (code, data.first()) {
            (0x2285, Some(b'Q')) => event.all("new"),
            (0x2285, _) => event.all("in"),
            _ => Vec::new(),
        };
        let with = known::With {
            data: &data,
            inside: &inside,
        };
        if let Some((level, what)) = known::control(code, &with) {
            let is_block = event.number("kind") & KIND == BLOCKS;
            let number = event.number("device") as u32;
            let name = title(number, is_block, &self.device(number, is_block));
            self.tell(now, level, Kind::Device, &name, &what);
        }
    }

    /// A file that was there is touched: it is one that people could read.
    fn keep(&mut self, now: &Now, path: &str) {
        if is_known(path) && !self.made.contains(path) {
            self.say(now, Record::Readable(path.into()));
        }
    }

    fn removes(&mut self, now: &Now, path: String) {
        self.written.remove(&path);
        if self.made.remove(&path) {
            self.tell(now, Note, Kind::File, &path, "deletes what it had made");
        } else {
            self.keep(now, &path);
            self.caller(now, &format!("deletes {path}"));
            self.say(now, Record::File(Use::Remove, path, false));
        }
    }

    fn renames(&mut self, now: &Now) {
        let from = self.names.path(now.event, "n");
        let (Some(from), Some(to)) = (from, self.names.path(now.event, "t")) else {
            return;
        };
        self.keep(now, &from);
        // What it had made takes the place of another one, as many programs do to change a file.
        if !self.made.contains(&to) && Path::new(&to).exists() {
            self.keep(now, &to);
        }
        if self.written.remove(&from) {
            self.written.insert(to.clone());
        }
        if self.made.remove(&from) {
            self.made.insert(to.clone());
        }
        for path in self.files.values_mut().filter(|path| **path == from) {
            path.clone_from(&to);
        }
        self.placed(now, &to);
        self.say(now, Record::Renamed(from, to));
    }

    /// Something of which only its name is told.
    fn about_a_name(&mut self, now: &Now, what: &str) {
        if let Some(path) = self.names.path(now.event, "n") {
            self.placed(now, &path);
            self.tell(now, Note, Kind::File, &path, what);
        }
    }

    /// Whether changing this file does something more.
    fn placed(&mut self, now: &Now, path: &str) {
        let of_kernel = path.starts_with("/proc/sys")
            || path.starts_with("/sys/") && !path.starts_with("/sys/fs/cgroup/");
        let is_setting = || of_kernel.then_some((Care, "it is a setting of the kernel"));
        if let Some((level, what)) = known::placed(path).or_else(is_setting) {
            let what = format!("changes it: {what}");
            self.tell(now, level, Kind::File, path, &what);
        }
    }

    /// Another program.
    fn touches(&mut self, now: &Now) {
        let whom = now.event.number("whom") as u32;
        let how = now.event.number("how");
        if self.own.contains(&whom) {
            return;
        }
        let name = now.event.text("name");
        let name = name.unwrap_or_else(|| format!("process {whom}"));
        if now.event.name == "kills" {
            let what = format!("sends it the signal {how}");
            self.tell(now, Care, Kind::Process, &name, &what);
        } else if how & 2 != 0 {
            // PTRACE_MODE_ATTACH. To look at what all may see it is another one.
            let what = "tries to read its memory and put code in it";
            self.tell(now, Danger, Kind::Process, &name, what);
        }
    }

    fn refused(&mut self, now: &Now) {
        let number = now.event.number("id") as u64;
        let name = silobox_profile::call_name(number);
        let what = match name.trim_matches(['[', ']']) {
            // It is told with its path.
            "open" | "openat" | "openat2" => return,
            "ptrace" | "process_vm_readv" | "process_vm_writev" => "debug another program",
            "init_module" | "finit_module" => "load a driver",
            "kexec_load" | "kexec_file_load" => "load another kernel",
            "bpf" => "load a program in the kernel",
            "mknod" | "mknodat" => "make a device",
            "mount" | "move_mount" | "fsopen" | "open_tree" => "mount something",
            "reboot" => "restart the computer",
            "kill" | "tkill" | "tgkill" => "send a signal to another program",
            other => other,
        };
        let error = now.event.number("ret").unsigned_abs() as i32;
        self.say(now, Record::Refused(now.process, what.into(), error));
    }

    /// Something that can run and is of no file, if it is not the same as the last time.
    fn keeps_code(&mut self, time: u64, process: u32, range: std::ops::Range<u64>) {
        let start = range.start;
        if self.codes.len() >= MOST {
            return;
        }
        if let Some(bytes) = code::read(process, range) {
            // Compilers add to what there was.
            let old = self.codes.entry((process, start)).or_default();
            if bytes.len() > *old + *old / 2 {
                *old = bytes.len();
                self.said.push((time, Record::Code(process, start), bytes));
            }
        }
    }

    /// Looks at the memory of those that can write code in it.
    pub fn look(&mut self, time: u64) {
        for process in self.writers.clone() {
            for range in code::writable(process) {
                self.keeps_code(time, process, range);
            }
        }
    }

    /// All has ended: looks at what it has written. `head` gives how a file starts.
    pub fn finish(&mut self, time: u64, head: impl Fn(&str) -> Vec<u8>) {
        for path in std::mem::take(&mut self.written) {
            if is_spoiled(&path, &head(&path)) {
                self.said
                    .push((time, Record::Wrote(path, 0, true), Vec::new()));
            }
        }
    }
}

/// Whether it is of those that all programs look at.
fn is_usual(path: &str) -> bool {
    [
        "/usr/",
        "/lib",
        "/bin",
        "/sbin",
        "/etc/",
        "/proc/",
        "/sys/",
        "/dev/",
        "/var/cache/",
    ]
    .iter()
    .any(|start| path.starts_with(start))
        || matches!(path, "/" | "/usr" | "/etc" | "/proc" | "/sys" | "/dev")
}

/// The port of a socket, and the other end.
fn ends(event: &Event) -> Option<(u16, SocketAddr)> {
    let port = u16::from_be(event.number("port") as u16);
    let ip = match event.number("family") as i32 {
        libc::AF_INET => Ipv4Addr::from((event.number("to") as u32).to_ne_bytes()).into(),
        libc::AF_INET6 => Ipv6Addr::from(*event.bytes("to6").first_chunk::<16>()?).to_canonical(),
        _ => return None,
    };
    Some((event.number("own") as u16, SocketAddr::new(ip, port)))
}

/// An address as programs give it.
fn address(bytes: &[u8]) -> Option<SocketAddr> {
    let port = u16::from_be_bytes(*bytes.get(2..)?.first_chunk()?);
    let ip = match i32::from(u16::from_ne_bytes(*bytes.first_chunk()?)) {
        libc::AF_INET => Ipv4Addr::from(*bytes.get(4..)?.first_chunk()?).into(),
        libc::AF_INET6 => Ipv6Addr::from(*bytes.get(8..)?.first_chunk()?).to_canonical(),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_understood() {
        let mut four = [0_u8; 32];
        four[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        four[2..8].copy_from_slice(&[0, 53, 9, 8, 7, 6]);
        assert_eq!(address(&four), "9.8.7.6:53".parse().ok());
        assert_eq!(address(&[0; 32]), None);
    }

    #[test]
    fn a_path_is_told_whole() {
        let here = std::env::current_dir().unwrap();
        let mut it = Watcher::new(7);
        assert_eq!(it.whole(7, "./a"), here.join("a").display().to_string());
        it.folders.insert(7, "/c".into());
        assert_eq!(
            (it.whole(7, "/b"), it.whole(7, "d/e")),
            ("/b".into(), "/c/d/e".into())
        );
        assert!(is_usual("/usr/lib/a") && !is_usual("/home/a"));
    }
}
