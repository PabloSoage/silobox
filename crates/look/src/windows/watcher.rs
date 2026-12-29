//! Understands what the kernel tells of a program, and of those that it starts.
//!
//! Nothing is asked to the program nor changed: at most, once a program has ended, the files that it
//! wrote are read.

mod usb;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use silobox_audit::Level::{Care, Danger, Note};
use silobox_audit::windows as known;
use silobox_audit::{Kind, Level, Record, Use};
use silobox_engine_windows::Event;

use super::names::Names;
use super::pe::Modules;
use super::registry::Key;

/// Who tells what is understood here.
pub mod of {
    /// `Microsoft-Windows-Kernel-Process`.
    pub const PROCESS: u128 = 0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716;
    /// `Microsoft-Windows-Kernel-File`.
    pub const FILE: u128 = 0xedd08927_9cc4_4e65_b970_c2560fb5c289;
    /// `Microsoft-Windows-Kernel-Network`.
    pub const NETWORK: u128 = 0x7dd42a49_5329_4832_8dfd_43d979153a88;
    /// `Microsoft-Windows-Kernel-Registry`.
    pub const REGISTRY: u128 = 0x70eb4f03_c1de_4f73_a051_33d13d5413bd;
    /// `Microsoft-Windows-Kernel-Disk`.
    pub const DISK: u128 = 0xc7bde69a_e1e0_4177_b6ef_283ad1525271;
    /// `Microsoft-Windows-Kernel-Audit-API-Calls`.
    pub const CALLS: u128 = 0xe02a841c_75a3_4fa7_afc8_ae09cf9b7f23;
    /// `Microsoft-Windows-DNS-Client`.
    pub const DNS: u128 = 0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d;
    /// `Microsoft-Windows-Disk`, that tells the orders to a disk and which one it is.
    pub const DISKS: u128 = 0x6b4db0bc_9a3d_467d_81b9_a84c6f2f3d40;
    /// `Microsoft-Windows-StorPort`.
    pub const STORPORT: u128 = 0xc4636a1e_7986_4646_bf10_7bc3b4a76e8e;
    /// `Microsoft-Windows-WebIO`, that WinHTTP uses.
    pub const WEBIO: u128 = 0x50b3e73c_9370_461d_bb9f_26f32d68887d;
    /// `Microsoft-Windows-WinINet`.
    pub const WININET: u128 = 0x43d1a55c_76d6_4f7e_995c_64c711e5cafe;
    /// `Microsoft-Windows-USB-UCX`.
    pub const UCX: u128 = 0x36da592d_e43a_4e28_af6f_4bc57c5a11e8;
    /// `Microsoft-Windows-BTH-BTHPORT`.
    pub const RADIO: u128 = 0x8a1f9517_3a8c_4a9e_a018_4f17a200f277;
    /// `Microsoft-Windows-USB-USBHUB3`.
    pub const HUB: u128 = 0xac52ad17_cc01_4f85_8df5_4dce4333c99b;
    /// `SystemObjectProviderGuid`, and as whom it speaks.
    pub const OBJECTS: u128 = 0xfebd7460_3d1d_47eb_af49_c9eeb1e146f2;
    pub const HANDLES: u32 = 0x89497f50;
    /// `SystemProcessProviderGuid`, and as whom it speaks.
    pub const STARTS: u128 = 0x151f55dc_467d_471f_83b5_5f889d46ff66;
    pub const STARTED: u32 = 0x3d6fa8d0;
}

/// The most things of each kind that are remembered.
const MOST: usize = 200_000;
/// The most files that are looked at in the end.
const LOOKED_AT: usize = 20_000;
/// The most different places of the program that are told.
const CALLERS: usize = 2_000;

/// A file, or something else that is opened as one.
#[derive(Default, Clone)]
struct Open {
    path: String,
    /// Whether it goes away once closed.
    is_brief: bool,
    has_read: bool,
    written: u64,
}

/// What is known of the program, and what is told of it.
pub struct Watcher {
    pub names: Names,
    /// The processes of the program, and those of them that go on.
    own: HashSet<u32>,
    alive: HashSet<u32>,
    /// What each process of the computer is.
    programs: HashMap<u32, String>,
    /// Those of which it is not known yet with what they were started.
    unsaid: HashSet<u32>,
    commands: HashMap<u32, String>,
    files: HashMap<u64, Open>,
    /// Files by what the disk knows them by.
    places: HashMap<u64, String>,
    /// What is being opened, by its request.
    opening: HashMap<u64, u64>,
    keys: HashMap<u64, String>,
    /// What the program has written, and whether it was there before.
    pub written: HashMap<String, bool>,
    /// What the program has made.
    made: HashSet<String>,
    modules: Modules,
    callers: HashSet<(u32, String)>,
    usb: usb::Usb,
    said: Vec<(u64, Record, Vec<u8>)>,
}

/// In microseconds since 1970, from tenths of them since 1601.
fn moment(time: u64) -> u64 {
    (time / 10).saturating_sub(11_644_473_600_000_000)
}

impl Watcher {
    pub fn new(names: Names, programs: HashMap<u32, String>) -> Self {
        Self {
            names,
            own: HashSet::new(),
            alive: HashSet::new(),
            programs,
            unsaid: HashSet::new(),
            commands: HashMap::new(),
            files: HashMap::new(),
            places: HashMap::new(),
            opening: HashMap::new(),
            keys: HashMap::new(),
            written: HashMap::new(),
            made: HashSet::new(),
            modules: Modules::default(),
            callers: HashSet::new(),
            usb: usb::Usb::default(),
            said: Vec::new(),
        }
    }

    /// The first process, which is not running yet.
    pub fn follow(&mut self, process: u32) {
        self.own.insert(process);
        self.alive.insert(process);
    }

    /// Whether a process is one of those of the program.
    pub fn is_own(&self, process: u32) -> bool {
        self.own.contains(&process)
    }

    /// Those that go on.
    pub fn alive(&self) -> impl Iterator<Item = u32> {
        self.alive.iter().copied()
    }

    /// What there is to tell since the last time.
    pub fn said(&mut self) -> Vec<(u64, Record, Vec<u8>)> {
        std::mem::take(&mut self.said)
    }

    fn say(&mut self, event: &Event, record: Record) {
        self.said.push((moment(event.time), record, Vec::new()));
    }

    /// Something that is already understood, with who asked for it if it matters.
    fn tell(&mut self, event: &Event, level: Level, kind: Kind, about: &str, what: &str) {
        let told = Record::Told(level, kind, event.process, about.into(), what.into());
        self.say(event, told);
        if level > Note {
            let start = what.split(':').next().unwrap_or(what);
            self.caller(event, &format!("{start} {about}"));
        }
    }

    /// Which functions were running, the first time that a program does something.
    fn caller(&mut self, event: &Event, what: &str) {
        let is_known = |calls: &[u64]| calls.iter().any(|call| call >> 63 == 0);
        if self.callers.len() >= CALLERS || !is_known(&event.calls) {
            return;
        }
        if self.callers.insert((event.process, what.to_owned())) {
            let frames = self.modules.frames(event.process, &event.calls);
            if !frames.is_empty() {
                self.say(event, Record::Calls(event.process, what.into(), frames));
            }
        }
    }

    /// Takes all that is told.
    pub fn take(&mut self, event: &Event) {
        match event.source {
            of::PROCESS => self.process(event),
            // The devices of USB and what goes with them are of the whole computer.
            of::HUB => self.usb.device(event),
            of::RADIO => self.radio(event),
            of::UCX => {
                let is_own = self.is_own(event.process);
                let time = moment(event.time);
                self.usb.take(event, is_own, time, &mut self.said);
            }
            source if (source >> 96) as u32 == of::STARTED => self.started(event),
            _ if !self.is_own(event.process) => {
                // What is written through memory gets to the disk later, by the hand of the system.
                if event.source == of::FILE && event.id == 16 && event.process == 4 {
                    self.written_late(event);
                }
            }
            of::FILE => self.file(event),
            of::REGISTRY => self.registry(event),
            of::DISK => self.disk(event),
            of::STORPORT | of::DISKS => self.order(event),
            of::CALLS => self.call(event),
            of::DNS => self.name(event),
            of::WEBIO | of::WININET => self.web(event),
            source if (source >> 96) as u32 == of::HANDLES => self.handle(event),
            _ => {}
        }
    }

    /// A packet of Bluetooth, which goes in the name of the system, whoever asks for it.
    fn radio(&mut self, event: &Event) {
        if event.id != 402 {
            return;
        }
        // The kinds of Windows: orders, answers, data that comes and that goes, and voice.
        let (goes, kind) = match event.number("BIP_Type") {
            Some(1) => (true, 1),
            Some(2) => (false, 4),
            Some(3) => (false, 2),
            Some(4) => (true, 2),
            Some(5) => (false, 3),
            _ => return,
        };
        let mut packet = vec![kind];
        packet.extend(event.bytes("BIP_Data").unwrap_or_default());
        let time = moment(event.time);
        self.said.push((time, Record::Radio(goes), packet));
    }

    fn process(&mut self, event: &Event) {
        let number = |name| event.number(name).unwrap_or(0) as u32;
        let id = number("ProcessID");
        match event.id {
            1 => {
                let path = self.names.file(event.text("ImageName").unwrap_or_default());
                // Who asks for it may not be who has it for a child.
                let is_first = self.alive.contains(&id);
                let is_child = self.is_own(event.process) || self.is_own(number("ParentProcessID"));
                self.programs.insert(id, path.clone());
                if !is_first && !is_child {
                    // Another one with the number of one that ended.
                    self.own.remove(&id);
                    return;
                }
                self.follow(id);
                self.say(event, Record::Is(id, path));
                self.unsaid.insert(id);
                self.runs(event, id);
            }
            2 => {
                self.alive.remove(&id);
            }
            5 if self.is_own(id) => {
                let at = event.number("ImageBase").unwrap_or(0);
                let size = event.number("ImageSize").unwrap_or(0);
                let path = self.names.file(event.text("ImageName").unwrap_or_default());
                self.modules.add(id, at, size, path);
            }
            _ => {}
        }
    }

    /// The same in the words of the kernel, which has what it was started with.
    fn started(&mut self, event: &Event) {
        let id = event.number("ProcessId").unwrap_or(0) as u32;
        if event.kind == 1
            && let Some(command) = event.text("CommandLine")
        {
            if self.commands.len() < MOST {
                self.commands.insert(id, command.to_owned());
            }
            self.runs(event, id);
        }
    }

    /// Tells that a program runs, once all of it is known.
    fn runs(&mut self, event: &Event, id: u32) {
        if self.unsaid.contains(&id)
            && let Some(command) = self.commands.remove(&id)
        {
            self.unsaid.remove(&id);
            let path = self.programs.get(&id).cloned().unwrap_or_default();
            self.say(event, Record::Runs(id, path, vec![command]));
        }
    }

    fn file(&mut self, event: &Event) {
        let object = event.number("FileObject").unwrap_or(0);
        let request = event.number("Irp").unwrap_or(0);
        if let Some(key) = event.number("FileKey")
            && let Some(open) = self.files.get(&object)
            && self.places.len() < MOST
        {
            self.places.insert(key, open.path.clone());
        }
        match event.id {
            12 | 30 => {
                let path = self.names.file(event.text("FileName").unwrap_or_default());
                let options = event.number("CreateOptions").unwrap_or(0);
                // FILE_DELETE_ON_CLOSE.
                let is_brief = options & 0x1000 != 0;
                if self.files.len() >= MOST {
                    self.files.clear();
                    self.opening.clear();
                }
                let is_known = event.id == 30;
                let open = self.files.entry(object).or_default();
                if open.path != path || !is_known {
                    *open = Open {
                        path: path.clone(),
                        is_brief,
                        ..Open::default()
                    };
                }
                self.opening.insert(request, object);
                self.opens(event, &path);
            }
            24 => {
                let Some(object) = self.opening.remove(&request) else {
                    return;
                };
                // STATUS_ACCESS_DENIED.
                if event.number("Status") == Some(0xc000_0022)
                    && let Some(open) = self.files.remove(&object)
                    && is_plain(&open.path)
                {
                    self.say(event, Record::File(Use::Read, open.path, true));
                    return;
                }
                if event.number("Status").unwrap_or(0) >> 31 == 0 {
                    self.is_open(event, object, event.number("ExtraInformation").unwrap_or(0));
                }
            }
            15 => self.reads(event, object),
            16 => {
                let size = event.number("IOSize").unwrap_or(0);
                if let Some(open) = self.files.get_mut(&object) {
                    let is_first = open.written == 0;
                    open.written += size;
                    let open = open.clone();
                    self.writes(event, &open, size, is_first);
                }
            }
            20 => {
                if let Some(open) = self.files.get(&object)
                    && is_plain(&open.path)
                    && !is_of_windows(&open.path)
                {
                    let record = Record::File(Use::List, open.path.clone(), false);
                    self.say(event, record);
                }
            }
            13 => {
                if let Some(open) = self.files.get_mut(&object)
                    && std::mem::take(&mut open.is_brief)
                {
                    let path = open.path.clone();
                    self.removes(event, path);
                }
            }
            14 => {
                self.files.remove(&object);
            }
            26 => {
                let path = self.names.file(event.text("FilePath").unwrap_or_default());
                if let Some(open) = self.files.get_mut(&object) {
                    open.is_brief = false;
                }
                self.removes(event, path);
            }
            27 => {
                let to = self.names.file(event.text("FilePath").unwrap_or_default());
                let from = self
                    .files
                    .get_mut(&object)
                    .map(|open| std::mem::replace(&mut open.path, to.clone()));
                let Some(from) = from.filter(|from| *from != to) else {
                    return;
                };
                self.keep(event, &from);
                if let Some(old) = self.written.remove(&from) {
                    self.written.insert(to.clone(), old);
                }
                if self.made.remove(&from) {
                    self.made.insert(to.clone());
                }
                self.placed(event, &to);
                self.say(event, Record::Renamed(from, to));
            }
            28 => {
                let to = self.names.file(event.text("FilePath").unwrap_or_default());
                self.placed(event, &to);
                self.tell(event, Note, Kind::File, &to, "is another name of a file");
            }
            _ => {}
        }
    }

    /// Something is open: only now it is told whether it was there before.
    fn is_open(&mut self, event: &Event, object: u64, how: u64) {
        const REPLACED: u64 = 0;
        const MADE: u64 = 2;
        const EMPTIED: u64 = 3;
        let Some(open) = self.files.get_mut(&object) else {
            return;
        };
        let path = open.path.clone();
        if !is_plain(&path) {
            return;
        }
        match how {
            MADE => {
                self.say(event, Record::File(Use::Make, path.clone(), false));
                self.made.insert(path.clone());
                self.placed(event, &path);
            }
            // Something with a request that is not of opening has a 0 too, but it is not known here.
            REPLACED | EMPTIED if !self.made.contains(&path) => {
                self.keep(event, &path);
                self.placed(event, &path);
                self.tell(event, Note, Kind::File, &path, "takes away all that it had");
            }
            _ => {}
        }
    }

    /// Something was opened that may not be a file, or that tells what it is after.
    fn opens(&mut self, event: &Event, path: &str) {
        if let Some(how) = known::watching(path) {
            self.say(event, Record::Watches(event.process, how.into()));
        }
        if !is_plain(path) {
            self.device(event, path);
        }
    }

    fn device(&mut self, event: &Event, path: &str) {
        let small = path.to_lowercase();
        if let Some(letter) = self.names.drive(path).map(str::to_owned) {
            let what = "opens the whole drive, and not only its files";
            // Asking how big it is needs it open too, so by itself it says little.
            self.tell(event, Note, Kind::Device, &letter, what);
        } else if small.contains(r"\physicalmemory") {
            let what = "opens the memory of the whole computer";
            self.tell(event, Danger, Kind::Device, path, what);
        } else if let Some(name) = self.names.device(path).map(str::to_owned) {
            self.tell(event, Note, Kind::Device, &name, "opens it");
        } else if !known::is_usual(&small) {
            self.tell(event, Note, Kind::Device, path, "opens it");
        }
    }

    fn reads(&mut self, event: &Event, object: u64) {
        let Some(open) = self.files.get_mut(&object) else {
            return;
        };
        if std::mem::replace(&mut open.has_read, true) {
            return;
        }
        let path = open.path.clone();
        if !is_plain(&path) {
            return;
        }
        if let Some(what) = known::secret(&path) {
            self.tell(event, Danger, Kind::File, &path, &format!("reads {what}"));
        } else if !is_of_windows(&path) {
            self.say(event, Record::File(Use::Read, path.clone(), false));
            self.keep(event, &path);
        }
    }

    /// A file that was there is touched: it is one that people could read.
    fn keep(&mut self, event: &Event, path: &str) {
        if known::is_known(path) && !self.made.contains(path) {
            self.say(event, Record::Readable(path.into()));
        }
    }

    fn writes(&mut self, event: &Event, open: &Open, size: u64, is_first: bool) {
        if !is_plain(&open.path) {
            if is_disk(&self.names, &open.path) {
                self.over(event, &open.path.clone());
            }
            return;
        }
        if is_first {
            self.keep(event, &open.path);
            self.placed(event, &open.path);
            if self.written.len() < LOOKED_AT {
                let is_old = !self.made.contains(&open.path);
                self.written.insert(open.path.clone(), is_old);
            }
        }
        let record = Record::Wrote(open.path.clone(), size, false);
        self.say(event, record);
    }

    fn written_late(&mut self, event: &Event) {
        let key = event.number("FileKey").unwrap_or(0);
        let Some(path) = self.places.get(&key).cloned() else {
            return;
        };
        if !is_plain(&path) || is_of_windows(&path) || self.written.contains_key(&path) {
            return;
        }
        // It may be another one who does it, so only what the program has made is told to be its own.
        if self.made.contains(&path) {
            let size = event.number("IOSize").unwrap_or(0);
            self.written.insert(path.clone(), false);
            self.say(event, Record::Wrote(path, size, false));
        }
    }

    fn removes(&mut self, event: &Event, path: String) {
        self.written.remove(&path);
        if self.made.remove(&path) {
            let what = "deletes what it had made";
            self.tell(event, Note, Kind::File, &path, what);
        } else {
            self.keep(event, &path);
            self.caller(event, &format!("deletes {path}"));
            self.say(event, Record::File(Use::Remove, path, false));
        }
    }

    /// Whether changing this file does something more.
    fn placed(&mut self, event: &Event, path: &str) {
        if let Some((level, what)) = known::placed(path) {
            self.tell(
                event,
                level,
                Kind::File,
                path,
                &format!("changes it: {what}"),
            );
        }
    }

    /// Something is written in a disk without its files.
    fn over(&mut self, event: &Event, path: &str) {
        let name = self.names.device(path).or(self.names.drive(path));
        let name = name.unwrap_or(path).to_owned();
        let what = "writes right in it, and not in its files";
        self.tell(event, Danger, Kind::Device, &name, what);
    }

    fn registry(&mut self, event: &Event) {
        let object = event.number("KeyObject").unwrap_or(0);
        let is_done = event.number("Status").unwrap_or(0) == 0;
        let value = || match event.text("ValueName").unwrap_or_default() {
            "" => "(Default)".to_owned(),
            name => name.to_owned(),
        };
        match event.id {
            1 | 2 => {
                let last = event.text("RelativeName").unwrap_or_default();
                let base = event.number("BaseObject").unwrap_or(0);
                let path = match self.keys.get(&base) {
                    _ if last.to_lowercase().starts_with(r"\registry") => self.names.key(last),
                    Some(base) if last.is_empty() => base.clone(),
                    Some(base) => format!(r"{base}\{last}"),
                    None => format!(r"…\{last}"),
                };
                if let Some(how) = known::watching(&path) {
                    self.say(event, Record::Watches(event.process, how.into()));
                }
                // STATUS_ACCESS_DENIED, when it is to change something.
                if event.id == 1 && event.number("Status") == Some(0xc000_0022) {
                    // The libraries of Windows themselves ask for more than they need.
                    let level = known::setting(&path).0;
                    self.tell(event, level, Kind::Refused, &path, "make a key");
                }
                if !is_done {
                    return;
                }
                if self.keys.len() >= MOST {
                    self.keys.clear();
                }
                self.keys.insert(object, path.clone());
                // REG_CREATED_NEW_KEY.
                if event.id == 1 && event.number("Disposition") == Some(1) {
                    self.tell(event, Note, Kind::Registry, &path, "makes the key");
                }
            }
            3 | 5 | 6 if is_done => {
                let key = match self.keys.get(&object) {
                    Some(key) => key.clone(),
                    None => format!(r"…\{}", event.text("KeyName").unwrap_or_default()),
                };
                let path = if event.id == 3 {
                    key.clone()
                } else {
                    format!(r"{key}\{}", value())
                };
                let (level, meaning) = known::setting(&path);
                let mut what = match event.id {
                    3 => "deletes the key",
                    5 => "changes it",
                    _ => "deletes it",
                }
                .to_owned();
                if level > Note {
                    if event.id == 5
                        && let Some(text) = Key::open(&key).and_then(|key| key.value(&value()))
                    {
                        what += &format!(" to {text}");
                    }
                    what += &format!(": {meaning}");
                }
                self.tell(event, level, Kind::Registry, &path, &what);
            }
            _ => {}
        }
    }

    fn disk(&mut self, event: &Event) {
        let object = event.number("FileObject").unwrap_or(0);
        let own = self.files.get(&object).map(|open| &open.path);
        let Some(path) = own.or_else(|| self.places.get(&object)).cloned() else {
            return;
        };
        if event.id == 11 && is_disk(&self.names, &path) {
            self.over(event, &path);
        }
    }

    /// An order for a disk, or for its controller.
    fn order(&mut self, event: &Event) {
        let found = match event.id {
            // IRP_MJ_DEVICE_CONTROL.
            212 if event.number("MajorFunction") == Some(0xe) => {
                known::control(event.number("Parameter").unwrap_or(0) as u32)
            }
            202 | 203 if event.source == of::STORPORT => {
                known::order(event.number("Command").unwrap_or(0) as u8)
            }
            _ => None,
        };
        if let Some((level, what)) = found {
            // Not always is it told which one, but it has to be open.
            let number = event.number("DeviceNumber");
            let part = number.map(|n| format!(r"\harddisk{n}\"));
            let mut open: Vec<_> = self.files.values().map(|open| open.path.clone()).collect();
            open.retain(|path| {
                let is_it = |part: &String| path.to_lowercase().contains(part.as_str());
                is_disk(&self.names, path) && part.as_ref().is_none_or(is_it)
            });
            open.sort();
            open.dedup();
            let name = |path: &String| self.names.device(path).unwrap_or(path).to_owned();
            let names: Vec<_> = open.iter().map(name).collect();
            let about = if names.is_empty() {
                number.map_or("a disk".into(), |n| format!("disk {n}"))
            } else {
                names.join(" or ")
            };
            self.tell(event, level, Kind::Device, &about, what);
        }
    }

    /// It opens other programs.
    fn call(&mut self, event: &Event) {
        let target = event.number("TargetProcessId").unwrap_or(0) as u32;
        if !matches!(event.id, 5 | 6) || self.is_own(target) || target == std::process::id() {
            return;
        }
        let name = self.programs.get(&target).cloned();
        let name = name.unwrap_or_else(|| format!("process {target}"));
        let access = event.number("DesiredAccess").unwrap_or(0) as u32;
        let is_lsass = name.to_lowercase().ends_with(r"\lsass.exe");
        let (level, what) = match (event.id, access) {
            // PROCESS_CREATE_THREAD and PROCESS_VM_WRITE.
            (5, a) if a & 0x22 != 0 => (Danger, "can put code in it"),
            // THREAD_SET_CONTEXT.
            (6, a) if a & 0x10 != 0 => (Danger, "can change what it runs"),
            // PROCESS_VM_READ.
            (5, a) if a & 0x10 != 0 && is_lsass => (Danger, "can read the passwords in its memory"),
            (5, a) if a & 0x10 != 0 => (Care, "can read its memory"),
            // PROCESS_TERMINATE.
            (5, a) if a & 1 != 0 => (Care, "can end it"),
            _ => return,
        };
        if event.number("ReturnCode").unwrap_or(0) == 0 {
            self.tell(event, level, Kind::Process, &name, what);
        } else {
            let about = format!("open {name}");
            self.tell(
                event,
                Care,
                Kind::Refused,
                &about,
                &format!("so that it {what}"),
            );
        }
    }

    fn name(&mut self, event: &Event) {
        if event.id != 3008 {
            return;
        }
        let name = event.text("QueryName").unwrap_or_default().to_owned();
        let kind = event.number("QueryType").unwrap_or(0) as u16;
        let all = event.text("QueryResults").unwrap_or_default().split(';');
        let all: Vec<IpAddr> = all.filter_map(|one| one.trim().parse().ok()).collect();
        self.say(event, Record::Asked(name, kind, all));
    }

    /// What it asks to the web, before anything is encrypted.
    fn web(&mut self, event: &Event) {
        let asks = match (event.source, event.id) {
            (of::WEBIO, 17) => {
                let get = |name| event.text(name).unwrap_or_default();
                Some((get("Method").to_owned(), get("URI").to_owned()))
            }
            (of::WININET, 210) => event.text("Headers").and_then(|headers| {
                let mut lines = headers.lines();
                let (method, path) = lines.next()?.split_once(' ')?;
                let path = path.split(' ').next()?;
                let is_host = |l: &&str| l.to_lowercase().starts_with("host:");
                let host = lines.find(is_host).map_or("", |l| l[5..].trim());
                Some((method.to_owned(), format!("{host}{path}")))
            }),
            _ => None,
        };
        if let Some((method, url)) = asks {
            self.tell(
                event,
                Note,
                Kind::Network,
                &url,
                &format!("asks the web: {method}"),
            );
        }
    }

    /// Something is closed: only then the name is told of what is not a file.
    fn handle(&mut self, event: &Event) {
        let name = event.text("ObjectName").unwrap_or_default();
        let small = name.to_lowercase();
        let is_other = small == r"\device\physicalmemory";
        if event.kind == 33 && (is_other || small.starts_with(r"\device\")) {
            let path = self.names.file(name);
            if !is_plain(&path) {
                self.device(event, &path);
            }
        }
    }

    /// All has ended: tells what was waiting. `head` gives how a file starts.
    pub fn finish(&mut self, time: u64, head: impl Fn(&str) -> Vec<u8>) {
        for id in std::mem::take(&mut self.unsaid) {
            let path = self.programs.get(&id).cloned().unwrap_or_default();
            self.said
                .push((time, Record::Runs(id, path, Vec::new()), Vec::new()));
        }
        self.usb.finish(time, &mut self.said);
        for (path, _) in std::mem::take(&mut self.written) {
            if known::is_spoiled(&path, &head(&path)) {
                self.said
                    .push((time, Record::Wrote(path, 0, true), Vec::new()));
            }
        }
    }
}

/// Whether it is a file, and not a device.
fn is_plain(path: &str) -> bool {
    matches!(path.as_bytes(), [_, b':', b'\\', ..]) || path.starts_with(r"\\")
}

/// Whether it is a disk or a whole drive.
fn is_disk(names: &Names, path: &str) -> bool {
    names.drive(path).is_some() || path.to_lowercase().starts_with(r"\device\harddisk")
}

/// Whether it is one of the files that all programs read.
fn is_of_windows(path: &str) -> bool {
    path.get(1..)
        .is_some_and(|rest| rest.to_lowercase().starts_with(r":\windows\"))
}

#[cfg(test)]
mod tests;
