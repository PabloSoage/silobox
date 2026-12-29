//! The two files where all is written.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufWriter, Result, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use silobox_profile::Frame;

use crate::flows::Flows;
use crate::pcap::Pcap;
use crate::plain::Side;
use crate::radio::Radio;
use crate::usb::Devices;
use crate::{Event, Kind, Level, Record, Use, names, plain};

/// How many different things of each kind are written apart. A program could make them up for ever,
/// to fill the disk or to hide something of another kind.
const DIFFERENT: usize = 20_000;
/// The most bytes and files of the code that programs write: those that translate others write a lot.
const CODE: usize = 64 << 20;
const CODES: usize = 500;
/// The most bytes that are kept of what was read before it was encrypted.
const PLAIN: usize = 512 << 20;
/// How often what has come is left in the files, for others to read it.
const PAUSE: Duration = Duration::from_millis(500);

/// What is known from the start.
#[derive(Debug, Clone, Default)]
pub struct Start {
    /// What the container is called, and its image.
    pub name: String,
    /// What it runs.
    pub command: Vec<String>,
    /// Its address, and the one that it calls this computer by.
    pub own: Option<IpAddr>,
    /// See above.
    pub host: Option<IpAddr>,
}

/// Something to tell, before it is known whether it was already told.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Said {
    pub level: Level,
    pub kind: Kind,
    pub who: String,
    pub about: String,
    pub what: String,
    pub calls: Vec<Frame>,
}

impl Said {
    pub fn new(level: Level, kind: Kind, about: &str, what: impl Into<String>) -> Self {
        Self {
            level,
            kind,
            who: String::new(),
            about: plain(about),
            what: plain(&what.into()),
            calls: Vec::new(),
        }
    }
}

/// How many times, and how many bytes, since it was written.
type More = (u64, u64);

/// Where things are written once they are understood.
pub struct Out {
    events: BufWriter<File>,
    pub packets: Pcap,
    /// In microseconds since 1970.
    start: u64,
    pub now: u64,
    seen: HashMap<Said, More>,
    /// How many of each kind, without those that may do harm and with them.
    counts: HashMap<(Kind, bool), usize>,
    too_many: More,
}

impl Out {
    /// Writes it the first time, and then counts it until the end.
    pub fn say(&mut self, said: Said, bytes: u64) -> Result<()> {
        // What may do harm is always told.
        let which = (said.kind, said.level == Level::Danger);
        let count = self.counts.entry(which).or_default();
        match self.seen.entry(said) {
            Entry::Occupied(mut one) => {
                let more = one.get_mut();
                *more = (more.0 + 1, more.1 + bytes);
                Ok(())
            }
            Entry::Vacant(one) if *count < DIFFERENT => {
                *count += 1;
                let said = one.key().clone();
                one.insert((0, 0));
                self.write(said, (1, bytes))
            }
            Entry::Vacant(_) => {
                self.too_many = (self.too_many.0 + 1, self.too_many.1 + bytes);
                Ok(())
            }
        }
    }

    fn write(&mut self, said: Said, (times, bytes): More) -> Result<()> {
        let event = Event {
            at: self.now.saturating_sub(self.start) as f64 / 1e6,
            level: said.level,
            kind: said.kind,
            who: said.who,
            about: said.about,
            what: said.what,
            calls: said.calls,
            times,
            bytes,
        };
        serde_json::to_writer(&mut self.events, &event)?;
        self.events.write_all(b"\n")
    }
}

/// Where the packets go, for a file of events.
pub fn packets_of(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".pcapng");
    name.into()
}

/// Where the code that programs write goes, for a file of events.
pub fn code_of(path: &Path) -> PathBuf {
    beside(path, ".code")
}

/// Makes a folder that only its owner can look into, as there may be passwords in it.
fn private(path: &Path) -> Result<()> {
    let mut how = std::fs::DirBuilder::new();
    how.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut how, 0o700);
    how.create(path)
}

fn beside(path: &Path, end: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(end);
    name.into()
}

/// Something that is said in both senses, of which it is known what it was before it was encrypted.
struct Open {
    sides: [Side; 2],
    /// Where each one is written.
    files: [Option<File>; 2],
    number: usize,
}

/// What a container does, as it is written.
pub struct Log {
    out: Out,
    flows: Flows,
    devices: Devices,
    radio: Radio,
    programs: HashMap<u32, String>,
    /// The files whose contents were not random.
    readable: HashSet<String>,
    /// How many of them have been deleted, and how many files with random contents are new.
    lost: u64,
    scrambled: u64,
    /// The folder for the code that programs write, and how many bytes and files it has.
    code: (PathBuf, usize, usize),
    /// What was read before it was encrypted, by its process and which connection; its folder, and how many bytes
    open: HashMap<(u32, u64), Open>,
    /// and conversations it has.
    plain: (PathBuf, usize, usize),
    flushed: Instant,
}

impl Log {
    /// Makes the files.
    pub fn create(path: &Path, start: &Start) -> Result<Self> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_or(0, |t| t.as_micros() as u64);
        let mut out = Out {
            events: BufWriter::new(File::create(path)?),
            packets: Pcap::create(&packets_of(path))?,
            start: now,
            now,
            seen: HashMap::new(),
            counts: HashMap::new(),
            too_many: (0, 0),
        };
        let first = Said::new(
            Level::Note,
            Kind::Start,
            &start.name,
            start.command.join(" "),
        );
        out.write(first, (1, 0))?;
        out.events.flush()?;
        out.packets.flush()?;
        Ok(Self {
            out,
            flows: Flows::new(start.own, start.host),
            devices: Devices::default(),
            radio: Radio::default(),
            programs: HashMap::new(),
            readable: HashSet::new(),
            lost: 0,
            scrambled: 0,
            code: (code_of(path), 0, 0),
            open: HashMap::new(),
            plain: (beside(path, ".plain"), 0, 0),
            flushed: Instant::now(),
        })
    }

    /// Notes something that happened at a time, in microseconds since 1970.
    pub fn take(&mut self, time: u64, record: Record, bytes: &[u8]) -> Result<()> {
        // What comes from several places may not be in order.
        self.out.now = self.out.now.max(time);
        let out = &mut self.out;
        match record {
            Record::Opens {
                id,
                with,
                packets,
                comes,
            } => {
                self.flows.open(out, id, with, packets, comes)?;
            }
            Record::Moves {
                id,
                out: goes,
                with,
            } => self.flows.moves(out, id, goes, with, bytes)?,
            Record::Meets(id) => self.flows.meet(out, id)?,
            Record::Closes { id, failed } => self.flows.close(out, id, failed)?,
            Record::Packet(goes) => self.flows.whole(out, goes, bytes)?,
            Record::Asked(name, kind, addresses) => {
                self.flows.name(&name, &addresses);
                let said = names::Asked {
                    kind,
                    ..names::Asked::default()
                };
                out.say(
                    Said::new(Level::Note, Kind::Network, &name, asked(&said)),
                    0,
                )?;
            }
            Record::Told(level, kind, process, about, what) => {
                let mut said = Said::new(level, kind, &about, what);
                if let Some(program) = self.programs.get(&process) {
                    said.who.clone_from(program);
                }
                out.say(said, bytes.len() as u64)?;
            }
            Record::Ping(to) => self.flows.ping(out, to)?,
            Record::Device(number, device) => self.devices.come(out, number, *device)?,
            Record::Asks(device, id, what) => self.devices.asks(out, device, id, what, bytes)?,
            Record::Stopped(device) => self.devices.stopped(out, device)?,
            Record::Answers(id, status, size) => {
                self.devices.answers(out, id, status, size, bytes)?
            }
            Record::Report(device, interface) => {
                self.devices.report(out, device, interface, bytes)?;
            }
            Record::Radio(goes) => self.radio.take(out, goes, bytes)?,
            Record::Serial(name, goes) => {
                let what = if goes { "sends" } else { "receives" };
                let level = if goes { Level::Care } else { Level::Note };
                out.say(
                    Said::new(level, Kind::Serial, &name, what),
                    bytes.len() as u64,
                )?;
            }
            Record::File(how, path, refused) => {
                let (level, what) = match how {
                    Use::Read => (Level::Note, "reads"),
                    Use::List => (Level::Note, "looks at what is in"),
                    Use::Change => (Level::Note, "opens to change it"),
                    Use::Make => (Level::Note, "makes"),
                    Use::Remove => (Level::Care, "deletes"),
                    Use::Rename => (Level::Note, "gives another name"),
                };
                let said = match refused {
                    false => Said::new(level, Kind::File, &path, what),
                    true => Said::new(Level::Care, Kind::Refused, &path, what),
                };
                out.say(said, 0)?;
                if how == Use::Remove && !refused && self.readable.remove(&path) {
                    self.lost += 1;
                }
            }
            Record::Readable(path) => {
                if self.readable.len() < DIFFERENT {
                    self.readable.insert(path);
                }
            }
            Record::Watches(process, how) => {
                let mut said = Said::new(Level::Care, Kind::Watched, "", how);
                if let Some(program) = self.programs.get(&process) {
                    said.who.clone_from(program);
                }
                out.say(said, 0)?;
            }
            Record::Renamed(from, to) => {
                let what = format!("is now called {to}");
                out.say(Said::new(Level::Note, Kind::File, &from, what), 0)?;
                if self.readable.remove(&from) {
                    self.readable.insert(to);
                }
            }
            Record::Wrote(path, size, scrambled) => {
                out.say(Said::new(Level::Note, Kind::File, &path, "writes"), size)?;
                if scrambled && !self.readable.contains(&path) {
                    self.scrambled += 1;
                } else if scrambled {
                    let what = "what was there could be read, and what it writes looks encrypted";
                    out.say(Said::new(Level::Danger, Kind::File, &path, what), 0)?;
                }
            }
            Record::Runs(process, path, arguments) => {
                let what = arguments.join(" ");
                out.say(Said::new(Level::Note, Kind::Program, &path, what), 0)?;
                if self.programs.len() < DIFFERENT {
                    self.programs.insert(process, plain(&path));
                }
            }
            Record::Is(process, path) => {
                if self.programs.len() < DIFFERENT {
                    self.programs.insert(process, plain(&path));
                }
            }
            Record::Refused(process, call, error) => {
                // Few programs need any of these, or a way out that they do not have.
                let is_odd = [
                    "load ",
                    "debug ",
                    "touch ",
                    "make a device",
                    "mount",
                    "restart",
                    "connect",
                    "send",
                ]
                .iter()
                .any(|s| call.starts_with(s));
                let level = if is_odd { Level::Care } else { Level::Note };
                let mut said = Said::new(level, Kind::Refused, &call, reason(error));
                if let Some(program) = self.programs.get(&process) {
                    said.who.clone_from(program);
                }
                out.say(said, 0)?;
            }
            Record::Calls(process, what, frames) => {
                let mut said = Said::new(Level::Note, Kind::Caller, &what, "");
                if let Some(program) = self.programs.get(&process) {
                    said.who.clone_from(program);
                }
                said.calls = frames;
                out.say(said, 0)?;
            }
            Record::Code(process, at) => {
                let program = self.programs.get(&process).cloned().unwrap_or_default();
                let mut what = "code that it has written, which is in no file".to_owned();
                if self.code.1 < CODE && self.code.2 < CODES {
                    self.code.1 += bytes.len();
                    self.code.2 += 1;
                    std::fs::create_dir_all(&self.code.0)?;
                    let name = format!("{process}-{at:x}-{}.bin", self.code.2);
                    std::fs::write(self.code.0.join(&name), bytes)?;
                    what = format!("{what}: it is in {name}, from 0x{at:x} on");
                }
                let mut said = Said::new(Level::Note, Kind::Program, &program, what);
                said.who = program;
                out.say(said, bytes.len() as u64)?;
            }
            Record::Plain(process, id, goes) => self.plain(process, id, goes, bytes)?,
            Record::Blind(what) => out.say(Said::new(Level::Care, Kind::Blind, "", what), 0)?,
        }
        if self.flushed.elapsed() > PAUSE {
            self.flush()?;
        }
        Ok(())
    }

    /// What could be read before it was encrypted, or after.
    fn plain(&mut self, process: u32, id: u64, goes: bool, bytes: &[u8]) -> Result<()> {
        // It is over: another one may have the same place in memory.
        if bytes.is_empty() {
            self.open.remove(&(process, id));
            return Ok(());
        }
        if self.plain.2 >= DIFFERENT && !self.open.contains_key(&(process, id)) {
            return Ok(());
        }
        let count = &mut self.plain.2;
        let one = self.open.entry((process, id)).or_insert_with(|| {
            *count += 1;
            Open {
                sides: Default::default(),
                files: [None, None],
                number: *count,
            }
        });
        let who = self.programs.get(&process).cloned().unwrap_or_default();
        let name = format!("{}-{}.bin", one.number, if goes { "sends" } else { "gets" });
        let side = usize::from(!goes);
        if one.files[side].is_none() {
            private(&self.plain.0)?;
            one.files[side] = Some(File::create(self.plain.0.join(&name))?);
        }
        if self.plain.1 >= PLAIN {
            let what = "what it says encrypted is not kept any more: it is too much";
            let said = Said::new(Level::Care, Kind::Blind, "", what);
            self.out.say(said, 0)?;
        } else if let Some(file) = &mut one.files[side] {
            self.plain.1 += bytes.len();
            file.write_all(bytes)?;
        }
        let about = format!("conversation {}, encrypted", one.number);
        let what = match goes {
            true => format!("sends what is in {name}"),
            false => format!("gets what is in {name}"),
        };
        let asked = one.sides[side].take(bytes);
        for (what, host) in asked.into_iter().filter(|_| goes) {
            let what = format!("asks {what} (read before it was encrypted)");
            let mut said = Said::new(Level::Note, Kind::Network, &host, what);
            said.who.clone_from(&who);
            self.out.say(said, 0)?;
        }
        let mut said = Said::new(Level::Note, Kind::Network, &about, what);
        said.who = who;
        self.out.say(said, bytes.len() as u64)
    }

    fn flush(&mut self) -> Result<()> {
        self.flushed = Instant::now();
        self.out.events.flush()?;
        self.out.packets.flush()
    }

    /// Writes what was left for the end: how it has ended, and how many times each thing.
    pub fn finish(mut self, how: &str) -> Result<()> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_or(0, |t| t.as_micros() as u64);
        self.out.now = self.out.now.max(now);
        self.flows.finish(&mut self.out)?;
        if self.lost.min(self.scrambled) >= 3 {
            let what = format!(
                "{} files that could be read are deleted, and {} new ones look encrypted or compressed",
                self.lost, self.scrambled
            );
            let said = Said::new(Level::Danger, Kind::File, "", what);
            self.out.say(said, 0)?;
        }
        let mut more: Vec<_> = std::mem::take(&mut self.out.seen).into_iter().collect();
        more.retain(|(_, m)| m.0 > 0);
        more.sort_by(|(a, _), (b, _)| {
            (a.kind, &a.about, &a.what).cmp(&(b.kind, &b.about, &b.what))
        });
        for (said, count) in more {
            self.out.write(said, count)?;
        }
        if self.out.too_many.0 > 0 {
            let what = "too many different things: these were only counted";
            let said = Said::new(Level::Care, Kind::Blind, "", what);
            self.out.write(said, self.out.too_many)?;
        }
        let end = Said::new(Level::Note, Kind::End, "", how);
        self.out.write(end, (1, 0))?;
        self.flush()
    }
}

/// What an error of Linux means.
fn reason(error: i32) -> String {
    match error {
        1 => "not permitted".into(),
        13 => "no rights".into(),
        30 => "only to be read".into(),
        101 => "it has no way there".into(),
        other => format!("error {other}"),
    }
}

/// What a question for a name says.
pub fn asked(name: &names::Asked) -> String {
    format!("asks for its address ({})", names::kind(name.kind))
}

#[cfg(test)]
pub mod tests {
    use silobox_common::{UsbDevice, UsbPart, UsbReports, UsbWay};

    use super::*;
    use crate::{Asks, report};

    /// Writes what `f` tells, and returns the report and the bytes of the packets.
    fn audit(name: &str, f: impl FnOnce(&mut dyn FnMut(Record, &[u8]))) -> (String, Vec<u8>) {
        let name = format!("silobox-audit-{name}-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let start = Start {
            name: "box".into(),
            command: vec!["it".into()],
            own: "172.30.0.9".parse().ok(),
            host: "172.30.0.1".parse().ok(),
        };
        let mut log = Log::create(&path, &start).unwrap();
        let mut time = log.out.start;
        f(&mut |record, bytes| {
            time += 1000;
            log.take(time, record, bytes).unwrap();
        });
        log.finish("It ended").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let packets = std::fs::read(packets_of(&path)).unwrap();
        std::fs::remove_file(packets_of(&path)).unwrap();
        std::fs::remove_file(path).unwrap();
        (report(&text, true).unwrap(), packets)
    }

    /// A device with an interface of this class, with an end to read and another to write.
    pub fn device(class: [u8; 3], vendor: u16) -> Box<UsbDevice> {
        let mut descriptors = vec![18, 1, 0, 2, 0, 0, 0, 64];
        descriptors.extend(vendor.to_le_bytes());
        descriptors.extend([0x67, 0x55, 0, 1, 1, 2, 3, 1]);
        descriptors.extend([9, 2, 32, 0, 1, 1, 0, 0x80, 50]);
        descriptors.extend([9, 4, 0, 0, 2, class[0], class[1], class[2], 0]);
        descriptors.extend([7, 5, 0x81, 2, 0, 2, 0, 7, 5, 0x02, 2, 0, 2, 0]);
        Box::new(UsbDevice {
            bus: 1,
            address: 5,
            descriptors,
            configuration: 1,
            texts: [Some("Some".into()), Some("Stick".into()), None],
            ..UsbDevice::default()
        })
    }

    fn has(report: &str, mark: &str, what: &str) -> bool {
        report
            .lines()
            .any(|l| l.starts_with(mark) && l.contains(what))
    }

    #[test]
    fn a_disk_of_usb_that_gets_another_firmware() {
        let wrap = |order: &[u8]| {
            let mut out = b"USBC\x01\0\0\0\0\0\0\0\0\0".to_vec();
            out.push(order.len() as u8);
            out.extend(order);
            out.resize(31, 0);
            out
        };
        let (report, packets) = audit("disk", |tell| {
            tell(Record::Device(1, device([8, 6, 0x50], 0x0781)), &[]);
            for (id, order) in [
                (1, &[0x12, 0, 0, 0, 36, 0][..]),
                (2, &[0x28, 0, 0, 0, 0, 9, 0, 0, 1, 0]),
                (3, &[0x3b, 5, 0, 0, 0, 0, 0, 2, 0, 0]),
            ] {
                tell(Record::Asks(1, id, Asks::Pipe(2)), &wrap(order));
                tell(Record::Answers(id, 0, 31), &[]);
            }
            tell(Record::Asks(1, 4, Asks::Pipe(0x81)), &[0; 13]);
            tell(Record::Answers(4, 0, 13), b"USBS\x03\0\0\0\0\0\0\0\0");
        });
        assert!(
            has(&report, "!!", "Some Stick 0781:5567: changes its firmware"),
            "{report}"
        );
        assert!(has(&report, "  ", "reads blocks") && has(&report, "  ", "asks what it is"));
        let is_there = |what: &[u8]| packets.windows(what.len()).any(|w| w == what);
        assert!(is_there(b"USBC") && is_there(b"USBS"));
    }

    #[test]
    fn a_security_key_that_is_erased_and_a_keyboard() {
        let with_reports = |usages: &[u8]| {
            let mut device = device([3, 0, 0], 0x1050);
            let reports = UsbReports {
                path: String::new(),
                sizes: [65, 65, 0],
                numbers: Default::default(),
                descriptor: usages.to_vec(),
                is_free: true,
            };
            device.parts = vec![UsbPart {
                first: 0,
                count: 1,
                driver: "hid".into(),
                way: UsbWay::Reports(vec![reports]),
            }];
            device
        };
        let (report, _) = audit("key", |tell| {
            tell(Record::Device(1, with_reports(&[0x06, 0xd0, 0xf1])), &[]);
            let erase = [&[0, 1, 2, 3, 4, 0x90, 0, 1, 7][..], &[0; 56]].concat();
            tell(Record::Asks(1, 1, Asks::Tell(0)), &erase);
            tell(Record::Answers(1, 0, 65), &[]);
            tell(Record::Device(2, with_reports(&[5, 1, 9, 6])), &[]);
            tell(Record::Report(2, 0), &[0, 0, 4, 0, 0, 0, 0, 0]);
        });
        assert!(has(&report, "!!", "erases the key"), "{report}");
        assert!(
            has(&report, "!!", "reads what is typed in it 8 B"),
            "{report}"
        );
    }

    #[test]
    fn what_is_done_with_bluetooth() {
        let (report, packets) = audit("radio", |tell| {
            // It looks for devices, one is connected, and some of its values are read and changed.
            tell(
                Record::Radio(true),
                &[1, 0x01, 4, 5, 0x33, 0x8b, 0x9e, 8, 0],
            );
            let mut met = vec![4, 0x3e, 19, 1, 0, 0x40, 0, 0, 0, 6, 5, 4, 3, 2, 0xa1];
            met.extend([0; 7]);
            tell(Record::Radio(false), &met);
            tell(
                Record::Radio(true),
                &[2, 0x40, 0, 7, 0, 3, 0, 4, 0, 0x0a, 0x2a, 0],
            );
            tell(
                Record::Radio(true),
                &[2, 0x40, 0, 8, 0, 4, 0, 4, 0, 0x52, 0x2c, 0, 1],
            );
            // Another one that was there before has a channel for a serial port.
            let ask = [2, 0x0b, 0x20, 12, 0, 8, 0, 1, 0, 2, 1, 4, 0, 3, 0, 0x50, 0];
            tell(Record::Radio(true), &ask);
            let good = [
                2, 0x0b, 0x20, 16, 0, 12, 0, 1, 0, 3, 1, 8, 0, 0x60, 0, 0x50, 0, 0, 0, 0, 0,
            ];
            tell(Record::Radio(false), &good);
            tell(
                Record::Radio(true),
                &[2, 0x0b, 0x20, 5, 0, 1, 0, 0x60, 0, 9],
            );
            tell(Record::Radio(true), &[1, 0x01, 0xfc, 0]);
            // Nothing that is cut makes it fail.
            for size in 0..good.len() {
                tell(Record::Radio(false), &good[..size]);
                tell(Record::Radio(false), &met[..size]);
            }
        });
        for (mark, what) in [
            ("! ", "looks for devices around"),
            ("! ", "a1:02:03:04:05:06: is connected"),
            ("  ", "a1:02:03:04:05:06: its value 0x002a is read"),
            ("! ", "a1:02:03:04:05:06: its value 0x002c is changed"),
            ("! ", "a channel is opened: a serial port"),
            ("! ", "sends to it: a serial port"),
            ("!!", "sends an order of its maker"),
        ] {
            assert!(has(&report, mark, what), "{what}: {report}");
        }
        assert!(packets.windows(4).any(|w| w == [0x52, 0x2c, 0, 1]));
    }

    #[test]
    fn whom_it_talks_to() {
        let (report, packets) = audit("network", |tell| {
            let with = "8.8.8.8:53".parse().ok();
            let packet = |out| Record::Moves { id: 1, out, with };
            tell(
                Record::Opens {
                    id: 1,
                    with: None,
                    packets: true,
                    comes: false,
                },
                &[],
            );
            tell(packet(true), &names::tests::dns("tracker.example", None));
            tell(
                packet(false),
                &names::tests::dns("tracker.example", Some([9, 9, 9, 9])),
            );
            let with = "9.9.9.9:443".parse().ok();
            tell(
                Record::Opens {
                    id: 2,
                    with,
                    packets: false,
                    comes: false,
                },
                &[],
            );
            let hello = names::tests::hello_to("tracker.example");
            // In two parts, as it may come.
            for part in hello.chunks(20) {
                tell(
                    Record::Moves {
                        id: 2,
                        out: true,
                        with: None,
                    },
                    part,
                );
            }
            tell(
                Record::Closes {
                    id: 2,
                    failed: false,
                },
                &[],
            );
            let with = "192.168.1.1:80".parse().ok();
            tell(
                Record::Opens {
                    id: 3,
                    with,
                    packets: false,
                    comes: false,
                },
                &[],
            );
            tell(
                Record::Closes {
                    id: 3,
                    failed: true,
                },
                &[],
            );
            tell(Record::Ping("1.1.1.1".parse().unwrap()), &[]);
        });
        for (mark, what) in [
            ("  ", "tracker.example: asks for its address (A)"),
            (
                "  ",
                "9.9.9.9:443 (tracker.example): says that it is for tracker.example",
            ),
            ("! ", "192.168.1.1:80, in your network: wants to connect"),
            ("! ", "192.168.1.1:80, in your network: gets no answer"),
            ("  ", "1.1.1.1: asks if it is there"),
        ] {
            assert!(has(&report, mark, what), "{what}\n{report}");
        }
        assert!(packets.len() > 500);
    }

    #[test]
    fn whole_packets_are_joined_again() {
        const SYN: u8 = 2;
        const ACK: u8 = 16;
        let packet = |goes: bool, number: u32, flags: u8, bytes: &[u8]| {
            let mut all = vec![0; 40];
            (all[0], all[9], all[32], all[33]) = (0x45, 6, 0x50, flags);
            all[3] = 40 + bytes.len() as u8;
            let (own, other) = (([192, 0, 2, 1], 5000_u16), ([198, 51, 100, 7], 80_u16));
            let (from, to) = if goes { (own, other) } else { (other, own) };
            all[12..16].copy_from_slice(&from.0);
            all[16..20].copy_from_slice(&to.0);
            all[20..22].copy_from_slice(&from.1.to_be_bytes());
            all[22..24].copy_from_slice(&to.1.to_be_bytes());
            all[24..28].copy_from_slice(&number.to_be_bytes());
            all.extend(bytes);
            all
        };
        let (report, packets) = audit("whole", |tell| {
            tell(
                Record::Asked(
                    "far.example".into(),
                    1,
                    vec!["198.51.100.7".parse().unwrap()],
                ),
                &[],
            );
            // It comes twice, as nobody answers at first.
            tell(Record::Packet(true), &packet(true, 9, SYN, &[]));
            tell(Record::Packet(true), &packet(true, 9, SYN, &[]));
            tell(Record::Packet(false), &packet(false, 70, SYN | ACK, &[]));
            let asks = b"GET /a HTTP/1.1\r\nHost: far.example\r\n\r\n";
            for _ in 0..2 {
                tell(Record::Packet(true), &packet(true, 10, ACK, asks));
            }
            tell(Record::Packet(false), &packet(false, 71, ACK, b"12345"));
            // Broken ones say nothing.
            for size in 0..40 {
                tell(Record::Packet(true), &packet(true, 500, ACK, b"x")[..size]);
            }
        });
        let line = |what: &str| {
            let found = report.lines().find(|l| l.contains(what));
            found
                .unwrap_or_else(|| panic!("no {what} in {report}"))
                .to_owned()
        };
        assert!(line("GET").contains("far.example"));
        assert!(!report.contains("nobody"), "{report}");
        assert!(packets.windows(5).any(|w| w == b"12345"));
    }

    #[test]
    fn files_that_are_encrypted() {
        let (report, _) = audit("files", |tell| {
            tell(Record::Readable("a".into()), &[]);
            tell(Record::Wrote("a".into(), 9000, true), &[]);
            // This one was already so.
            tell(Record::Wrote("b".into(), 9000, true), &[]);
            for name in ["c", "d", "e"] {
                tell(Record::Readable(name.into()), &[]);
                tell(Record::Wrote(format!("{name}.x"), 9000, true), &[]);
                tell(Record::File(Use::Remove, name.into(), false), &[]);
            }
        });
        assert!(
            has(&report, "!!", "a: what was there could be read"),
            "{report}"
        );
        assert!(!has(&report, "!!", "b: "), "{report}");
        assert!(
            has(
                &report,
                "!!",
                "3 files that could be read are deleted, and 4 new"
            ),
            "{report}"
        );
    }

    #[test]
    fn who_makes_up_things_does_not_fill_the_disk() {
        let (report, _) = audit("many", |tell| {
            for i in 0..DIFFERENT + 501 {
                tell(Record::File(Use::Read, i.to_string(), false), &[]);
            }
            tell(Record::File(Use::Read, "0".into(), false), &[]);
            tell(Record::Readable("z".into()), &[]);
            tell(Record::Wrote("z".into(), 1, true), &[]);
        });
        // The start and the last write take a place too.
        assert!(
            report.contains("(502 times)"),
            "{}",
            &report[report.len() - 400..]
        );
        assert!(has(&report, "!!", "z: what was there"));
    }

    #[test]
    fn a_page_runs_nothing() {
        let line = |kind: &str, about: &str| {
            format!(
                "{{\"at\":0,\"level\":\"danger\",\"kind\":\"{kind}\",\"about\":\"{about}\",\"what\":\"x\",\"times\":1}}\n"
            )
        };
        let text = line("start", "<script>") + &line("file", "<img onerror=a>");
        let page = crate::page(&text).unwrap();
        assert!(!page.contains("<script>") && !page.contains("<img") && page.contains("&lt;img"));
        assert!(crate::page("hello").is_err() && crate::report("", false).is_err());
    }
}
