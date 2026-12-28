//! Devices of USB as Linux has them: `/dev/bus/usb`, what `/sys` tells of them, and
//! `/dev/hidraw` for those with reports.
//!
//! Programs ask here for what they want of a device, and the [supervisor](crate::plug) asks the
//! system for it. What is asked for is called a transfer, as in USB.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::{Rc, Weak};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use silobox_common::{UsbDevice, UsbReports, UsbWay};

use crate::Answer;
use crate::calls::{Call, Structure};
use crate::errno::Errno;
use crate::files::{Files, NO_WAIT, What};
use crate::kernel::Key;
use crate::pipe::{Common, common, key};
use crate::poll::{CLOSED, ERROR, IN, OUT, Ready, Waits};
use crate::processes;
use crate::tree::{Device, Id, Kind, Node, ROOT, Tree};

/// The most that programs may have asked for at once, in bytes.
const MOST: usize = 256 << 20;
/// The reports that wait for somebody to read them, as in Linux.
const MOST_REPORTS: usize = 64;
/// The most parts of a transfer with a time for each one.
const MOST_PACKETS: u32 = 128;
/// Where the device goes in the tree of Linux.
const HOME: &str = "sys/devices/silobox";

/// How a transfer has gone, when it has not gone well.
pub const STOPPED: i32 = -2;
/// The device does not take it.
pub const REFUSED: i32 = -32;
/// It could not be sent.
pub const FAILED: i32 = -71;
/// More than what was asked for.
pub const TOO_MUCH: i32 = -75;
/// The device is not there.
pub const GONE: i32 = -108;
/// Somebody else has it.
pub const TAKEN: i32 = -16;

/// What the supervisor has to do with a device.
#[derive(Debug)]
pub enum Work {
    /// To ask it for something.
    Go(Transfer),
    /// To forget what was asked for.
    Stop(u64),
    /// To read its reports from now on: which interface.
    Listen(u8),
    /// To leave it: nobody has it open.
    Leave,
    /// It is new.
    Come,
    /// It is not there any more.
    End,
}

/// Something that is asked to a device.
#[derive(Debug)]
pub struct Transfer {
    /// What tells it from the others.
    pub id: u64,
    /// The interface that it is for, if it is for any.
    pub interface: Option<u8>,
    /// What to do.
    pub what: Do,
    /// What to send, or room for the answer.
    pub bytes: Vec<u8>,
    /// The sizes of its parts, if each one has its time.
    pub packets: Vec<u32>,
}

/// What a transfer does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Do {
    /// Asks the whole device, or an interface: these bytes go before.
    Control([u8; 8]),
    /// Moves bytes through this end, and says whether they need something empty after them.
    Pipe(u8, bool),
    /// The same, at its time.
    Stream(u8),
    /// Has the interface, with nobody else having it.
    Hold,
    /// Changes the form of the interface.
    Form(u8),
    /// Makes an end work again.
    Clear(u8),
    /// Makes all of them work again.
    Reset,
    /// Sends a report to a collection of the interface.
    Tell(usize),
    /// Asks for one that is kept, or for the last one: the collection, and which kind.
    Get(usize, usize),
    /// Changes one that is kept.
    Set(usize, usize),
}

/// How a transfer has ended.
#[derive(Debug, Default)]
pub struct Done {
    /// Zero, or an error of Linux as a negative number.
    pub status: i32,
    /// The bytes that it had, with the answer.
    pub bytes: Vec<u8>,
    /// How many have been moved.
    pub size: usize,
    /// The same for each of its parts, and how each has gone.
    pub packets: Vec<(u32, i32)>,
}

impl Done {
    fn with(bytes: Vec<u8>) -> Self {
        Self {
            size: bytes.len(),
            bytes,
            ..Self::default()
        }
    }

    fn failed(status: i32) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }
}

/// What a program wrote to ask for a transfer without waiting: `usbdevfs_urb`.
#[derive(Debug, Clone, Copy)]
struct Request {
    /// Where it is.
    at: u64,
    /// Where the answer goes, and how much of it fits.
    to: u64,
    room: usize,
    /// Whether it is of a program of 32 bits.
    is_narrow: bool,
}

/// Where the parts of `usbdevfs_urb` are.
#[derive(Debug)]
struct Form {
    /// The place of what goes or comes, of how much, and of how many parts it has.
    to: usize,
    size: usize,
    count: usize,
    /// The place of how much has gone or come, and of how many parts were wrong.
    moved: u64,
    wrong: u64,
    /// The size of all but the parts.
    whole: u64,
}

static WIDE: Form = Form {
    to: 16,
    size: 24,
    count: 36,
    moved: 28,
    wrong: 40,
    whole: 56,
};

/// The one of programs of 32 bits.
static NARROW: Form = Form {
    to: 12,
    size: 16,
    count: 28,
    moved: 20,
    wrong: 32,
    whole: 44,
};

fn form(is_narrow: bool) -> &'static Form {
    if is_narrow { &NARROW } else { &WIDE }
}

/// An address that a program wrote with the others of its structure.
fn address(bytes: &[u8], at: usize, is_narrow: bool) -> u64 {
    match is_narrow {
        true => word(bytes, at).into(),
        false => long(bytes, at),
    }
}

/// Who waits for a transfer.
#[derive(Debug)]
struct Going {
    device: u32,
    /// The one that asked, if it did not wait.
    opened: Weak<RefCell<Opened>>,
    request: Option<Request>,
    /// The thread that waits, if it does.
    thread: u32,
    is_in: bool,
    /// How much it takes of what programs may ask for.
    size: usize,
    /// Reports have a number before that programs do not see.
    skip: usize,
}

/// A device that some program has open.
#[derive(Debug)]
pub struct Opened {
    device: u32,
    /// The name of the device.
    pub node: Id,
    /// What tells it from the others.
    id: u64,
    /// What it has asked for, and where each was written.
    going: Vec<(u64, u64)>,
    done: VecDeque<(Request, bool, Done)>,
    gone: bool,
    changes: u64,
}

impl Opened {
    /// Whether there is something to take, which for Linux is that it can be written.
    pub fn ready(&self) -> Ready {
        let mut events = if self.done.is_empty() { 0 } else { OUT };
        if self.gone {
            events |= ERROR | CLOSED;
        }
        Ready {
            events,
            changes: self.changes,
        }
    }
}

/// The reports of a device, that some program has open: `/dev/hidraw`.
#[derive(Debug)]
pub struct Reader {
    device: u32,
    interface: u8,
    /// The name of the device.
    pub node: Id,
    arrived: VecDeque<Vec<u8>>,
    gone: bool,
    changes: u64,
}

impl Reader {
    /// Whether there is something to read.
    pub fn ready(&self) -> Ready {
        let some = if self.arrived.is_empty() { 0 } else { IN };
        Ready {
            events: some | OUT | if self.gone { ERROR | CLOSED } else { 0 },
            changes: self.changes,
        }
    }

    /// Takes the oldest report.
    pub fn read(&mut self, buffer: &mut [u8]) -> Answer {
        match self.arrived.pop_front() {
            Some(report) => {
                let size = report.len().min(buffer.len());
                buffer[..size].copy_from_slice(&report[..size]);
                Ok(size as u64)
            }
            None if self.gone => Err(Errno::IO),
            None => Err(Errno::WAIT),
        }
    }
}

/// The reports that come from an interface.
#[derive(Debug, Default)]
struct Reports {
    /// Transfers that wait for one.
    waiting: VecDeque<u64>,
    /// Those that nobody has asked for yet.
    kept: VecDeque<Vec<u8>>,
    readers: Vec<Weak<RefCell<Reader>>>,
    listens: bool,
}

#[derive(Debug, Default)]
struct Plugged {
    device: UsbDevice,
    /// Who has each interface, and the form that it has.
    holders: BTreeMap<u8, u64>,
    forms: BTreeMap<u8, u8>,
    reports: BTreeMap<u8, Reports>,
    /// Which of `/dev/hidraw` is each interface.
    numbers: BTreeMap<u8, u32>,
    /// Its serial ports.
    serials: Vec<Device>,
    /// What has been put in the files.
    names: Names,
    /// How many have it open, and the ones that ask it for transfers.
    opened: usize,
    openers: Vec<Weak<RefCell<Opened>>>,
}

/// What a device has in the files.
#[derive(Debug, Default)]
struct Names {
    /// What goes away with it.
    paths: Vec<String>,
    /// Each part that Linux tells about: where it is, of which kind, and what it tells.
    told: Vec<(String, &'static str, String)>,
}

/// Something that comes or goes, for the programs that want to know.
#[derive(Debug)]
pub struct News {
    comes: bool,
    path: String,
    kind: &'static str,
    text: String,
    number: u64,
}

impl News {
    /// What Linux itself says of it, and what udev does.
    pub fn messages(&self) -> [Vec<u8>; 2] {
        let action = if self.comes { "add" } else { "remove" };
        let path = self.path.strip_prefix("sys").unwrap_or(&self.path);
        let head = format!("ACTION={action}\0DEVPATH={path}\0SUBSYSTEM={}\0", self.kind);
        let end = format!("SEQNUM={}\0", self.number);
        let text = self.text.trim_end().replace('\n', "\0") + "\0";
        let first = format!("{action}@{path}\0{head}{text}{end}").into_bytes();
        let text = text.replace("DEVNAME=", "DEVNAME=/dev/");
        let body = format!("{head}{text}USEC_INITIALIZED={}\0{end}", self.number);
        // Its own numbers go as in the network, and the sizes do not.
        let mut second = b"libudev\0".to_vec();
        second.extend(0xfeed_cafe_u32.to_be_bytes());
        for number in [40, 40, body.len() as u32, 0, 0, 0, 0] {
            second.extend(number.to_le_bytes());
        }
        second.extend(body.into_bytes());
        [first, second]
    }
}

/// The devices of the container.
#[derive(Debug, Default)]
pub struct Usb {
    plugged: BTreeMap<u32, Plugged>,
    going: BTreeMap<u64, Going>,
    /// What each thread waits for, how it has ended and the most that it waits.
    asked: BTreeMap<u32, (u64, Option<Done>, Option<Instant>)>,
    /// What the supervisor has to do, and with which device.
    pub work: VecDeque<(u32, Work)>,
    /// All that is in `going`, in bytes.
    size: usize,
    last: u64,
    last_device: u32,
    /// Who wants to be told what comes and goes.
    pub news: Vec<News>,
}

fn is_in(end: u8) -> bool {
    end & 0x80 != 0
}

/// What has to be done with a transfer.
enum Route {
    /// Nothing: this is the answer.
    Now(Done),
    /// The supervisor does it. The number is what is not to be shown of the answer.
    Go(Option<u8>, Do, Vec<u8>, usize),
    /// To wait for the next report of an interface.
    Next(u8),
}

/// Whether programs can have an interface.
fn is_free(device: &UsbDevice, interface: u8) -> bool {
    let part = device.part_of(interface);
    match part.map(|p| &device.parts[p].way) {
        Some(UsbWay::Whole(_)) => true,
        Some(UsbWay::Reports(all)) => all.iter().any(|r| r.is_free),
        _ => false,
    }
}

/// What Linux would call the driver of an interface that nobody else can have.
fn driver_of(device: &UsbDevice, interface: u8) -> Option<&str> {
    if is_free(device, interface) {
        return None;
    }
    let name = device.parts[device.part_of(interface)?].driver.as_str();
    Some(match name.to_ascii_lowercase().as_str() {
        "" => return None,
        "usbstor" => "usb-storage",
        "uaspstor" => "uas",
        "usbvideo" => "uvcvideo",
        "usbaudio" | "usbaudio2" => "snd-usb-audio",
        "hidusb" => "usbhid",
        "usbser" => "cdc_acm",
        "ftdibus" | "ftser2k" => "ftdi_sio",
        "silabser" => "cp210x",
        "bthusb" => "btusb",
        "winusb" => "usbfs",
        // Only a name, whatever the driver is called.
        _ if name.contains(['/', '\0']) => return None,
        _ => name,
    })
}

impl Plugged {
    /// The interface of an end, and its kind: 1 has a time, 2 is for much, 3 for a little.
    fn end(&self, end: u8) -> Option<(u8, u8)> {
        let mut now = None;
        for descriptor in self.device.current() {
            match *descriptor {
                [_, 4, interface, form, ..] => {
                    let is_it = self.forms.get(&interface).copied().unwrap_or(0) == form;
                    now = is_it.then_some(interface);
                }
                [_, 5, one, how, ..] if one == end => {
                    if let Some(interface) = now {
                        return Some((interface, how & 3));
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn way(&self, interface: u8) -> Option<&UsbWay> {
        let part = self.device.part_of(interface)?;
        Some(&self.device.parts[part].way)
    }

    fn collections(&self, interface: u8) -> &[UsbReports] {
        match self.way(interface) {
            Some(UsbWay::Reports(all)) => all,
            _ => &[],
        }
    }

    fn is_free(&self, interface: u8) -> bool {
        is_free(&self.device, interface)
    }

    /// All that the interface says that is in its reports.
    fn described(&self, interface: u8) -> Vec<u8> {
        let all = self.collections(interface).iter();
        all.flat_map(|r| r.descriptor.iter().copied()).collect()
    }

    /// A report as Windows and macOS want it: with its number, and as long as it can be.
    fn report(&self, interface: u8, kind: usize, bytes: &[u8]) -> Result<(usize, Vec<u8>), Errno> {
        let number = *bytes.first().ok_or(Errno::INVAL)?;
        let place = self.collections(interface).iter().position(|r| {
            let numbers = &r.numbers[kind];
            r.sizes[kind] > 1 && (numbers.contains(&number) || numbers.is_empty() && number == 0)
        });
        let place = place.ok_or(Errno::PIPE)?;
        let size = usize::from(self.collections(interface)[place].sizes[kind]);
        let mut bytes = bytes.to_vec();
        bytes.resize(size, 0);
        Ok((place, bytes))
    }

    fn has_numbers(&self, interface: u8, kind: usize) -> bool {
        let mut all = self.collections(interface).iter();
        all.any(|r| !r.numbers[kind].is_empty())
    }

    /// Where a question for the device goes. `holder` is who asks.
    fn control(&self, holder: u64, setup: [u8; 8], bytes: &[u8]) -> Result<Route, Errno> {
        let [how, what, low, high, index, ..] = setup;
        let size = usize::from(u16::from_le_bytes([setup[6], setup[7]]));
        let known = |bytes: &[u8]| {
            let size = size.min(bytes.len());
            Ok(Route::Now(Done::with(bytes[..size].to_vec())))
        };
        let nothing = || Ok(Route::Now(Done::with(Vec::new())));
        // What is known does not need to be asked, and can be told even if somebody else has it.
        match (how, what, high) {
            (0x80, 6, 1) => return known(self.device.descriptors.get(..18).unwrap_or_default()),
            (0x80, 6, 2) => {
                let all = self.device.configurations();
                return match all.get(usize::from(low)) {
                    Some(one) => known(one),
                    None => Ok(Route::Now(Done::failed(REFUSED))),
                };
            }
            (0x80, 6, 3) if low == 0 && self.device.texts.iter().any(Option::is_some) => {
                return known(&[4, 3, 9, 4]);
            }
            (0x80, 6, 3) => {
                let places = [14, 15, 16].map(|at| self.device.descriptors.get(at).copied());
                let place = places.iter().position(|p| *p == Some(low) && low != 0);
                if let Some(text) = place.and_then(|p| self.device.texts[p].as_ref()) {
                    let mut out: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
                    out.truncate(252);
                    out.splice(..0, [out.len() as u8 + 2, 3]);
                    return known(&out);
                }
            }
            (0x80, 8, _) => return known(&[self.device.configuration]),
            (0, 9, _) if low == self.device.configuration => return nothing(),
            (0x81, 10, _) => {
                return known(&[self.forms.get(&index).copied().unwrap_or(0)]);
            }
            _ => {}
        }
        let interface = match how & 0x1f {
            1 => Some(index),
            2 => Some(self.end(index).ok_or(Errno::NOENT)?.0),
            _ => None,
        };
        let Some(interface) = interface else {
            // Any of those that can be used knows how to ask, and better one that is his.
            let all = self.device.interfaces();
            let all = all.iter().map(|i| i[2]);
            let mut whole: Vec<_> = all
                .filter(|&i| matches!(self.way(i), Some(UsbWay::Whole(_))))
                .collect();
            whole.sort_by_key(|i| self.holders.get(i) != Some(&holder));
            return match whole.first() {
                Some(&first) => Ok(Route::Go(
                    Some(first),
                    Do::Control(setup),
                    bytes.to_vec(),
                    0,
                )),
                None if (how, what) == (0x80, 0) => known(&[0, 0]),
                None => Ok(Route::Now(Done::failed(REFUSED))),
            };
        };
        if !self.is_free(interface) {
            return Err(Errno::BUSY);
        }
        if self.collections(interface).is_empty() {
            let what = Do::Control(setup);
            return Ok(Route::Go(Some(interface), what, bytes.to_vec(), 0));
        }
        // What the driver of the system does by itself for those with reports.
        match (how, what) {
            (0x81, 6) if high == 0x22 => known(&self.described(interface)),
            (0x81, 6) if high == 0x21 => {
                let mut now = None;
                for one in self.device.current() {
                    match *one {
                        [_, 4, i, ..] => now = Some(i),
                        [_, 0x21, ..] if now == Some(interface) => return known(one),
                        _ => {}
                    }
                }
                Ok(Route::Now(Done::failed(REFUSED)))
            }
            (0x21, 10 | 11) => nothing(),
            (0xa1, 2) => known(&[0]),
            (0xa1, 3) => known(&[1]),
            // GET_REPORT, SET_REPORT
            (0xa1, 1) | (0x21, 9) if (1..=3).contains(&high) => {
                let kind = usize::from(high) - 1;
                // Without a number, what goes in the wire does not have it.
                let skip = usize::from(low == 0);
                let mut whole = vec![0; skip];
                whole.extend(bytes);
                if whole.is_empty() {
                    whole.push(low);
                }
                whole[0] = low;
                let (place, whole) = self.report(interface, kind, &whole)?;
                let what = match what {
                    1 => Do::Get(place, kind),
                    _ if kind == 1 => Do::Tell(place),
                    _ => Do::Set(place, kind),
                };
                Ok(Route::Go(Some(interface), what, whole, skip))
            }
            _ => Ok(Route::Now(Done::failed(REFUSED))),
        }
    }

    /// Where bytes for an end of the device go.
    fn pipe(&self, end: u8, empty_after: bool, bytes: Vec<u8>) -> Result<Route, Errno> {
        let (interface, _) = self.end(end).ok_or(Errno::NOENT)?;
        if !self.is_free(interface) {
            return Err(Errno::BUSY);
        }
        if self.collections(interface).is_empty() {
            return Ok(Route::Go(
                Some(interface),
                Do::Pipe(end, empty_after),
                bytes,
                0,
            ));
        }
        if is_in(end) {
            return Ok(Route::Next(interface));
        }
        let skip = usize::from(!self.has_numbers(interface, 1));
        let whole = [&[0][..skip], &bytes].concat();
        let (place, whole) = self.report(interface, 1, &whole)?;
        Ok(Route::Go(Some(interface), Do::Tell(place), whole, skip))
    }
}

impl Usb {
    /// Notes something for the programs that want to know what comes and goes.
    fn tell(&mut self, comes: bool, mut told: Vec<(String, &'static str, String)>) {
        if !comes {
            told.reverse();
        }
        for (path, kind, text) in told {
            self.last += 1;
            self.news.push(News {
                comes,
                path,
                kind,
                text,
                number: self.last,
            });
        }
    }

    fn plugged(&self, device: u32) -> Result<&Plugged, Errno> {
        self.plugged.get(&device).ok_or(Errno::NODEV)
    }

    /// Leaves something for the supervisor.
    fn leave(&mut self, device: u32, work: Work, wakes: &mut Vec<Key>) {
        self.work.push_back((device, work));
        wakes.push(Key::Usb);
    }

    /// Starts a transfer. Returns its number, or how it has ended if that is known already.
    #[allow(clippy::too_many_arguments, reason = "all of it is what a transfer is")]
    fn go(
        &mut self,
        device: u32,
        route: Route,
        packets: Vec<u32>,
        room: usize,
        is_in: bool,
        who: (Weak<RefCell<Opened>>, Option<Request>),
        wakes: &mut Vec<Key>,
    ) -> Result<Result<u64, Done>, Errno> {
        let size = match &route {
            Route::Now(_) => 0,
            Route::Go(_, _, bytes, _) => bytes.len(),
            Route::Next(_) => room,
        };
        if self.size + size > MOST {
            return Err(Errno::NOMEM);
        }
        let mut skip = 0;
        self.last += 1;
        let id = self.last;
        let work = match route {
            Route::Now(done) => return Ok(Err(done)),
            Route::Go(interface, what, bytes, unseen) => {
                skip = unseen;
                Some(Work::Go(Transfer {
                    id,
                    interface,
                    what,
                    bytes,
                    packets,
                }))
            }
            Route::Next(interface) => {
                let plugged = self.plugged.get_mut(&device).ok_or(Errno::NODEV)?;
                let reports = plugged.reports.entry(interface).or_default();
                if let Some(mut report) = reports.kept.pop_front() {
                    report.truncate(room);
                    return Ok(Err(Done::with(report)));
                }
                reports.waiting.push_back(id);
                let listened = std::mem::replace(&mut reports.listens, true);
                (!listened).then_some(Work::Listen(interface))
            }
        };
        self.size += size;
        let going = Going {
            device,
            opened: who.0,
            request: who.1,
            thread: processes::thread(),
            is_in,
            size,
            skip,
        };
        self.going.insert(id, going);
        if let Some(work) = work {
            self.leave(device, work, wakes);
        }
        Ok(Ok(id))
    }

    /// Notes how a transfer has ended. Returns whom to wake.
    pub fn end(&mut self, id: u64, mut done: Done) -> Option<Key> {
        let going = self.going.remove(&id)?;
        self.size -= going.size;
        if going.skip > 0 {
            let skip = going.skip.min(done.bytes.len());
            done.bytes.drain(..skip);
            done.size = done.size.saturating_sub(skip);
        }
        let Some(request) = going.request else {
            let asked = self.asked.get_mut(&going.thread).filter(|a| a.0 == id)?;
            asked.1 = Some(done);
            return Some(Key::Transfer(going.thread));
        };
        let opened = going.opened.upgrade()?;
        let mut o = opened.borrow_mut();
        o.going.retain(|g| g.0 != id);
        o.done.push_back((request, going.is_in, done));
        o.changes += 1;
        Some(key(&opened))
    }

    /// Forgets a transfer that waits for a report, or tells the supervisor to.
    fn stop(&mut self, id: u64, wakes: &mut Vec<Key>) {
        let Some(device) = self.going.get(&id).map(|g| g.device) else {
            return;
        };
        let mut waited = false;
        if let Some(plugged) = self.plugged.get_mut(&device) {
            for reports in plugged.reports.values_mut() {
                let before = reports.waiting.len();
                reports.waiting.retain(|w| *w != id);
                waited |= reports.waiting.len() < before;
            }
        }
        if waited {
            wakes.extend(self.end(id, Done::failed(STOPPED)));
        } else {
            self.leave(device, Work::Stop(id), wakes);
        }
    }

    /// A thread does not wait any more for what it had asked.
    pub fn gives_up(&mut self, thread: u32) -> Vec<Key> {
        let mut wakes = Vec::new();
        if let Some((id, None, _)) = self.asked.remove(&thread) {
            self.stop(id, &mut wakes);
        }
        wakes
    }

    /// Has a report from a collection of an interface. Returns whom to wake.
    pub fn arrived(&mut self, device: u32, interface: u8, place: usize, report: &[u8]) -> Vec<Key> {
        let mut wakes = Vec::new();
        let Some(plugged) = self.plugged.get_mut(&device) else {
            return wakes;
        };
        let numbers = plugged.collections(interface).get(place);
        let has_number = numbers.is_some_and(|r| !r.numbers[0].is_empty());
        let report = report.get(usize::from(!has_number)..).unwrap_or_default();
        let reports = plugged.reports.entry(interface).or_default();
        reports.readers.retain(|r| r.strong_count() > 0);
        for reader in reports.readers.iter().filter_map(Weak::upgrade) {
            let mut r = reader.borrow_mut();
            if r.arrived.len() >= MOST_REPORTS {
                r.arrived.pop_front();
            }
            r.arrived.push_back(report.to_vec());
            r.changes += 1;
            wakes.push(key(&reader));
        }
        if let Some(id) = reports.waiting.pop_front() {
            let mut done = Done::with(report.to_vec());
            let room = self.going.get(&id).map_or(0, |g| g.size);
            if done.size > room {
                done.bytes.truncate(room);
                (done.size, done.status) = (room, TOO_MUCH);
            }
            wakes.extend(self.end(id, done));
        } else if !plugged.holders.is_empty() {
            if reports.kept.len() >= MOST_REPORTS {
                reports.kept.pop_front();
            }
            reports.kept.push_back(report.to_vec());
        }
        wakes
    }

    /// What to open for an interface.
    pub fn device(&self, number: u32) -> Option<&UsbDevice> {
        self.plugged.get(&number).map(|p| &p.device)
    }

    /// The device with these numbers in Linux.
    fn at(&self, bus: u8, address: u8) -> Option<u32> {
        let mut all = self.plugged.iter();
        let is_it = |d: &UsbDevice| (d.bus, d.address) == (bus, address);
        all.find(|(_, p)| is_it(&p.device)).map(|(n, _)| *n)
    }

    /// All that a device says of itself.
    pub fn described(&self, opened: &Opened) -> Result<&[u8], Errno> {
        Ok(&self.plugged(opened.device)?.device.descriptors)
    }

    fn closed(&mut self, device: u32, wakes: &mut Vec<Key>) {
        if let Some(plugged) = self.plugged.get_mut(&device) {
            plugged.opened -= 1;
            if plugged.opened == 0 {
                plugged.forms.clear();
                plugged.reports.clear();
                self.leave(device, Work::Leave, wakes);
            }
        }
    }

    /// Nobody has it open any more.
    pub fn close(&mut self, opened: &Opened, wakes: &mut Vec<Key>) {
        for &(id, _) in &opened.going {
            // Nobody is there to take it.
            self.stop(id, wakes);
        }
        if let Some(plugged) = self.plugged.get_mut(&opened.device) {
            plugged.holders.retain(|_, holder| *holder != opened.id);
        }
        self.closed(opened.device, wakes);
    }

    /// The same for the reports.
    pub fn close_reader(&mut self, reader: &Reader, wakes: &mut Vec<Key>) {
        self.closed(reader.device, wakes);
    }
}

impl Files {
    /// Opens a device of USB, or the reports of one.
    pub fn open_usb(
        &mut self,
        tree: &mut Tree,
        node: Id,
        device: Device,
        flags: u32,
    ) -> Result<u64, Errno> {
        let usb = &mut tree.usb;
        let how = flags & (3 | NO_WAIT);
        usb.last += 1;
        let id = usb.last;
        if let Device::Usb(bus, address) = device {
            let number = usb.at(bus, address).ok_or(Errno::NODEV)?;
            let opened = common(Opened {
                device: number,
                node,
                id,
                going: Vec::new(),
                done: VecDeque::new(),
                gone: false,
                changes: 0,
            });
            let weak = Rc::downgrade(&opened);
            let given = self.add(What::Usb(opened), how, flags)?;
            if let Some(plugged) = usb.plugged.get_mut(&number) {
                plugged.opened += 1;
                plugged.openers.retain(|o| o.strong_count() > 0);
                plugged.openers.push(weak);
            }
            return Ok(given);
        }
        let mut all = usb.plugged.iter_mut();
        let found = all.find_map(|(number, plugged)| {
            let mut numbers = plugged.numbers.iter();
            let (interface, _) = numbers.find(|(_, n)| Device::Reports(**n) == device)?;
            Some((*number, *interface, plugged))
        });
        let (number, interface, plugged) = found.ok_or(Errno::NODEV)?;
        let reader = common(Reader {
            device: number,
            interface,
            node,
            arrived: VecDeque::new(),
            gone: false,
            changes: 0,
        });
        let weak = Rc::downgrade(&reader);
        let given = self.add(What::Reports(reader), how, flags)?;
        plugged.opened += 1;
        let reports = plugged.reports.entry(interface).or_default();
        reports.readers.push(weak);
        if !std::mem::replace(&mut reports.listens, true) {
            usb.leave(number, Work::Listen(interface), &mut self.wakes);
        }
        Ok(given)
    }
}

fn word(bytes: &[u8], at: usize) -> u32 {
    let part = bytes.get(at..at + 4).and_then(|b| b.first_chunk());
    part.map_or(0, |b| u32::from_le_bytes(*b))
}

fn long(bytes: &[u8], at: usize) -> u64 {
    u64::from(word(bytes, at)) | u64::from(word(bytes, at + 4)) << 32
}

/// An error of a transfer, as calls that wait tell it.
fn as_error(status: i32) -> Errno {
    match status {
        GONE => Errno::NODEV,
        other => Errno(-other),
    }
}

impl Call<'_> {
    /// Asks a device for something and waits for it. The same call is tried again until it is
    /// there, and by then it only looks for the answer.
    fn ask_usb(
        &mut self,
        device: u32,
        time: Option<Duration>,
        make: impl FnOnce(&mut Self) -> Result<(Route, usize, bool), Errno>,
    ) -> Result<Done, Errno> {
        let thread = processes::thread();
        if !self.tree.usb.asked.contains_key(&thread) {
            let (route, room, is_in) = make(self)?;
            let who = (Weak::new(), None);
            let wakes = &mut self.files.wakes;
            let usb = &mut self.tree.usb;
            let id = match usb.go(device, route, Vec::new(), room, is_in, who, wakes)? {
                Ok(id) => id,
                Err(done) => return settle(done),
            };
            let until = time.map(|t| Instant::now() + t);
            usb.asked.insert(thread, (id, None, until));
        }
        let (_, done, until) = self.tree.usb.asked.get_mut(&thread).ok_or(Errno::IO)?;
        if let Some(done) = done.take() {
            self.tree.usb.asked.remove(&thread);
            return settle(done);
        }
        if until.is_some_and(|until| until <= Instant::now()) {
            self.files.wakes.extend(self.tree.usb.gives_up(thread));
            return Err(Errno::TIMEDOUT);
        }
        self.files.waits.until = *until;
        self.files.waits.keys.push(Key::Transfer(thread));
        Err(Errno::WAIT)
    }

    /// `ioctl` on `/dev/bus/usb`.
    pub fn control_usb(&mut self, opened: &Common<Opened>, request: u32, at: u64) -> Answer {
        /// What this can do: any size at once, something empty at the end, and to give what was
        /// asked for even if the device is not there any more.
        const CAN: u32 = 1 | 4 | 0x10;
        let (device, holder) = (opened.borrow().device, opened.borrow().id);
        // What has already come is good even without the device.
        match request {
            // USBDEVFS_REAPURB, USBDEVFS_REAPURBNDELAY
            0x4008_550c | 0x4008_550d | 0x4004_550c | 0x4004_550d => {
                let is_narrow = request >> 16 == 0x4004;
                return self.take_done(opened, request & 1 != 0, at, is_narrow);
            }
            // USBDEVFS_GET_CAPABILITIES
            0x8004_551a => return self.put(at, &CAN.to_le_bytes()),
            _ if opened.borrow().gone => return Err(Errno::NODEV),
            _ => {}
        }
        let number = |call: &Self| Ok::<_, Errno>(word(call.memory.read(at, 4)?, 0));
        match request {
            // USBDEVFS_SUBMITURB. All that has an address is shorter with 32 bits.
            0x8038_550a => self.start_request(opened, at, false),
            0x802c_550a => self.start_request(opened, at, true),
            // USBDEVFS_DISCARDURB
            0x550b => {
                let going = opened.borrow().going.iter().find(|g| g.1 == at).copied();
                let (id, _) = going.ok_or(Errno::INVAL)?;
                self.tree.usb.stop(id, &mut self.files.wakes);
                Ok(0)
            }
            // USBDEVFS_CONTROL
            0xc018_5500 | 0xc010_5500 => {
                let is_narrow = request >> 16 == 0xc010;
                let asked = self
                    .memory
                    .read(at, if is_narrow { 16 } else { 24 })?
                    .to_vec();
                let mut setup = [0; 8];
                setup.copy_from_slice(&asked[..8]);
                let size = u64::from(u16::from_le_bytes([setup[6], setup[7]]));
                let to = address(&asked, if is_narrow { 12 } else { 16 }, is_narrow);
                let is_in = is_in(setup[0]);
                let done = self.ask_usb(device, time_of(word(&asked, 8)), |call| {
                    let bytes = match is_in {
                        true => vec![0; size as usize],
                        false => call.memory.read(to, size)?.to_vec(),
                    };
                    let plugged = call.tree.usb.plugged(device)?;
                    Ok((
                        plugged.control(holder, setup, &bytes)?,
                        size as usize,
                        is_in,
                    ))
                })?;
                self.give_done(is_in, to, size, &done)
            }
            // USBDEVFS_BULK
            0xc018_5502 | 0xc010_5502 => {
                let is_narrow = request >> 16 == 0xc010;
                let asked = self
                    .memory
                    .read(at, if is_narrow { 16 } else { 24 })?
                    .to_vec();
                let (end, size) = (word(&asked, 0) as u8, u64::from(word(&asked, 4)));
                let to = address(&asked, if is_narrow { 12 } else { 16 }, is_narrow);
                if size as usize > MOST {
                    return Err(Errno::INVAL);
                }
                let is_in = is_in(end);
                let done = self.ask_usb(device, time_of(word(&asked, 8)), |call| {
                    let bytes = match is_in {
                        true => vec![0; size as usize],
                        false => call.memory.read(to, size)?.to_vec(),
                    };
                    let plugged = call.tree.usb.plugged(device)?;
                    Ok((plugged.pipe(end, false, bytes)?, size as usize, is_in))
                })?;
                self.give_done(is_in, to, size, &done)
            }
            // USBDEVFS_CLAIMINTERFACE
            0x8004_550f => {
                let interface = number(self)?;
                self.hold(device, holder, interface)
            }
            // USBDEVFS_DISCONNECT_CLAIM: nothing can take the driver of the system away.
            0x8108_551b => {
                let interface = number(self)?;
                self.hold(device, holder, interface)
            }
            // USBDEVFS_RELEASEINTERFACE
            0x8004_5510 => {
                let interface = number(self)? as u8;
                let plugged = self.tree.usb.plugged.get_mut(&device).ok_or(Errno::NODEV)?;
                match plugged.holders.get(&interface) {
                    Some(own) if *own == holder => {
                        plugged.holders.remove(&interface);
                        Ok(0)
                    }
                    _ => Err(Errno::INVAL),
                }
            }
            // USBDEVFS_SETINTERFACE
            0x8008_5504 => {
                let asked = self.memory.read(at, 8)?;
                let (interface, form) = (word(asked, 0) as u8, word(asked, 4) as u8);
                self.ask_usb(device, None, |call| {
                    let plugged = call.tree.usb.plugged(device)?;
                    if plugged.holders.get(&interface) != Some(&holder) {
                        return Err(Errno::INVAL);
                    }
                    let current = plugged.device.current();
                    let is_there = |d: &&&[u8]| matches!(***d, [_, 4, i, f, ..] if (i, f) == (interface, form));
                    if current.iter().find(is_there).is_none() {
                        return Err(Errno::INVAL);
                    }
                    let route = match plugged.collections(interface).is_empty() {
                        true => Route::Go(Some(interface), Do::Form(form), Vec::new(), 0),
                        false => Route::Now(Done::default()),
                    };
                    Ok((route, 0, false))
                })?;
                if let Some(plugged) = self.tree.usb.plugged.get_mut(&device) {
                    plugged.forms.insert(interface, form);
                }
                Ok(0)
            }
            // USBDEVFS_SETCONFIGURATION: the system has already chosen one.
            0x8004_5505 => {
                let wanted = number(self)?;
                let plugged = self.tree.usb.plugged(device)?;
                let mut all = plugged.device.configurations().into_iter();
                if wanted == u32::from(plugged.device.configuration) {
                    Ok(0)
                } else if all.any(|c| c.get(5).copied().map(u32::from) == Some(wanted)) {
                    Err(Errno::BUSY)
                } else {
                    Err(Errno::INVAL)
                }
            }
            // USBDEVFS_CLEAR_HALT, USBDEVFS_RESETEP
            0x8004_5515 | 0x8004_5503 => {
                let end = number(self)? as u8;
                self.ask_usb(device, None, |call| {
                    let plugged = call.tree.usb.plugged(device)?;
                    let (interface, _) = plugged.end(end).ok_or(Errno::NOENT)?;
                    let route = match plugged.collections(interface).is_empty() {
                        true => Route::Go(Some(interface), Do::Clear(end), Vec::new(), 0),
                        false => Route::Now(Done::default()),
                    };
                    Ok((route, 0, false))
                })?;
                Ok(0)
            }
            // USBDEVFS_RESET
            0x5514 => {
                self.ask_usb(device, None, |_| {
                    Ok((Route::Go(None, Do::Reset, Vec::new(), 0), 0, false))
                })?;
                Ok(0)
            }
            // USBDEVFS_GETDRIVER
            0x4104_5508 => {
                let interface = number(self)? as u8;
                let plugged = self.tree.usb.plugged(device)?;
                let own = plugged.holders.contains_key(&interface).then_some("usbfs");
                let name = own
                    .or(driver_of(&plugged.device, interface))
                    .ok_or(Errno::NODATA)?;
                let mut out = name.as_bytes().to_vec();
                out.truncate(255);
                out.resize(256, 0);
                self.put(at + 4, &out)
            }
            // USBDEVFS_CONNECTINFO
            0x4008_5511 => {
                let found = &self.tree.usb.plugged(device)?.device;
                let out = Structure::default().u32(found.address.into());
                let out = out.u32(u32::from(found.speed == 1));
                self.put(at, &out.0)
            }
            // USBDEVFS_GET_SPEED
            0x551f => Ok(self.tree.usb.plugged(device)?.device.speed.into()),
            // USBDEVFS_IOCTL, to take the driver of an interface away or to put it back
            0xc010_5512 | 0xc00c_5512 => {
                let asked = self.memory.read(at, 8)?;
                let (interface, what) = (word(asked, 0) as u8, word(asked, 4));
                let plugged = self.tree.usb.plugged(device)?;
                match (what, driver_of(&plugged.device, interface)) {
                    // USBDEVFS_DISCONNECT
                    (0x5516, Some(_)) => Err(Errno::BUSY),
                    (0x5516, None) => Err(Errno::NODATA),
                    // USBDEVFS_CONNECT
                    (0x5517, _) => Ok(1),
                    _ => Err(Errno::NOTTY),
                }
            }
            // USBDEVFS_DROP_PRIVILEGES, USBDEVFS_DISCSIGNAL
            0x4004_551e | 0x8010_550e | 0x8008_550e => Ok(0),
            _ => Err(Errno::NOTTY),
        }
    }

    fn hold(&mut self, device: u32, holder: u64, interface: u32) -> Answer {
        let interface = u8::try_from(interface).map_err(|_| Errno::INVAL)?;
        let plugged = self.tree.usb.plugged(device)?;
        match plugged.holders.get(&interface) {
            Some(own) if *own == holder => return Ok(0),
            Some(_) => return Err(Errno::BUSY),
            None if plugged.way(interface).is_none() => return Err(Errno::NOENT),
            None if !plugged.is_free(interface) => return Err(Errno::BUSY),
            None => {}
        }
        self.ask_usb(device, None, |_| {
            Ok((
                Route::Go(Some(interface), Do::Hold, Vec::new(), 0),
                0,
                false,
            ))
        })?;
        let plugged = self.tree.usb.plugged.get_mut(&device).ok_or(Errno::NODEV)?;
        plugged.holders.insert(interface, holder);
        Ok(0)
    }

    /// Gives the answer of a transfer to who has waited for it.
    fn give_done(&mut self, is_in: bool, to: u64, room: u64, done: &Done) -> Answer {
        if is_in {
            let size = done.size.min(done.bytes.len()).min(room as usize);
            self.memory.put(to, &done.bytes[..size])?;
            return Ok(size as u64);
        }
        Ok((done.size as u64).min(room))
    }

    /// `USBDEVFS_SUBMITURB`: starts a transfer without waiting for it.
    fn start_request(&mut self, opened: &Common<Opened>, at: u64, is_narrow: bool) -> Answer {
        let form = form(is_narrow);
        let (device, holder) = (opened.borrow().device, opened.borrow().id);
        let asked = self.memory.read(at, form.whole)?.to_vec();
        let (kind, end, flags) = (asked[0], asked[1], word(&asked, 8));
        let to = address(&asked, form.to, is_narrow);
        let size = word(&asked, form.size) as usize;
        if size > MOST {
            return Err(Errno::INVAL);
        }
        let mut packets = Vec::new();
        let plugged = self.tree.usb.plugged(device)?;
        let (route, to, room, is_in) = match kind {
            2 => {
                let setup = self.memory.read(to, 8)?;
                let setup: [u8; 8] = *setup.first_chunk().ok_or(Errno::INVAL)?;
                let much = usize::from(u16::from_le_bytes([setup[6], setup[7]]));
                if size < 8 + much {
                    return Err(Errno::INVAL);
                }
                let is_in = is_in(setup[0]);
                let bytes = match is_in {
                    true => vec![0; much],
                    false => self.memory.read(to + 8, much as u64)?.to_vec(),
                };
                let route = plugged.control(holder, setup, &bytes)?;
                (route, to + 8, much, is_in)
            }
            // With a time for each part.
            0 => {
                let count = word(&asked, form.count);
                if count == 0 || count > MOST_PACKETS {
                    return Err(Errno::INVAL);
                }
                let list = self.memory.read(at + form.whole, u64::from(count) * 12)?;
                packets.extend((0..count as usize).map(|i| word(list, i * 12)));
                let whole = packets.iter().map(|p| *p as usize).sum();
                if whole > MOST {
                    return Err(Errno::INVAL);
                }
                let (interface, how) = plugged.end(end).ok_or(Errno::NOENT)?;
                if how != 1 {
                    return Err(Errno::INVAL);
                }
                if !plugged.is_free(interface) {
                    return Err(Errno::BUSY);
                }
                let bytes = match is_in(end) {
                    true => vec![0; whole],
                    false => self.memory.read(to, whole as u64)?.to_vec(),
                };
                let route = Route::Go(Some(interface), Do::Stream(end), bytes, 0);
                (route, to, whole, is_in(end))
            }
            1 | 3 => {
                const EMPTY_AFTER: u32 = 0x40;
                let bytes = match is_in(end) {
                    true => vec![0; size],
                    false => self.memory.read(to, size as u64)?.to_vec(),
                };
                let route = plugged.pipe(end, flags & EMPTY_AFTER != 0, bytes)?;
                (route, to, size, is_in(end))
            }
            _ => return Err(Errno::INVAL),
        };
        let request = Request {
            at,
            to,
            room,
            is_narrow,
        };
        let who = (Rc::downgrade(opened), Some(request));
        let wakes = &mut self.files.wakes;
        let started = self
            .tree
            .usb
            .go(device, route, packets, room, is_in, who, wakes)?;
        let mut o = opened.borrow_mut();
        match started {
            Ok(id) => o.going.push((id, at)),
            Err(done) => {
                o.done.push_back((request, is_in, done));
                o.changes += 1;
                self.files.wakes.push(key(opened));
            }
        }
        Ok(0)
    }

    /// `USBDEVFS_REAPURB`: takes the first transfer that has ended.
    fn take_done(
        &mut self,
        opened: &Common<Opened>,
        at_once: bool,
        at: u64,
        is_narrow: bool,
    ) -> Answer {
        let taken = opened.borrow_mut().done.pop_front();
        let Some((request, is_in, done)) = taken else {
            if opened.borrow().gone {
                return Err(Errno::NODEV);
            }
            if at_once {
                return Err(Errno::AGAIN);
            }
            self.files.waits.keys.push(key(opened));
            return Err(Errno::WAIT);
        };
        let size = done.size.min(done.bytes.len()).min(request.room);
        if is_in && !done.packets.is_empty() {
            // Each part where it was going to be.
            let whole = done.bytes.len().min(request.room);
            self.memory.put(request.to, &done.bytes[..whole])?;
        } else if is_in {
            self.memory.put(request.to, &done.bytes[..size])?;
        }
        let moved = if is_in {
            size
        } else {
            done.size.min(request.room)
        };
        let form = form(request.is_narrow);
        let wrong = done.packets.iter().filter(|p| p.1 != 0).count();
        self.memory
            .put(request.at + 4, &done.status.to_le_bytes())?;
        self.memory
            .put(request.at + form.moved, &(moved as u32).to_le_bytes())?;
        self.memory
            .put(request.at + form.wrong, &(wrong as u32).to_le_bytes())?;
        for (i, (size, status)) in done.packets.iter().enumerate() {
            let both = [size.to_le_bytes(), status.to_le_bytes()].concat();
            self.memory
                .put(request.at + form.whole + i as u64 * 12 + 4, &both)?;
        }
        let size = if is_narrow { 4 } else { 8 };
        self.put(at, &request.at.to_le_bytes()[..size])
    }

    /// Writes a report, with its number first.
    pub fn write_report(&mut self, reader: &Common<Reader>, from: u64, size: u64) -> Answer {
        let (device, interface) = (reader.borrow().device, reader.borrow().interface);
        if size > 16384 {
            return Err(Errno::INVAL);
        }
        self.ask_usb(device, None, |call| {
            let bytes = call.memory.read(from, size)?.to_vec();
            let plugged = call.tree.usb.plugged(device)?;
            let (place, bytes) = plugged.report(interface, 1, &bytes)?;
            Ok((
                Route::Go(Some(interface), Do::Tell(place), bytes, 0),
                0,
                false,
            ))
        })?;
        Ok(size)
    }

    /// `ioctl` on `/dev/hidraw`.
    pub fn control_reports(&mut self, reader: &Common<Reader>, request: u32, at: u64) -> Answer {
        let (device, interface) = (reader.borrow().device, reader.borrow().interface);
        if reader.borrow().gone {
            return Err(Errno::NODEV);
        }
        let size = u64::from(request >> 16 & 0x3fff);
        let plugged = self.tree.usb.plugged(device)?;
        let text = |text: &str| {
            let mut out = text.as_bytes().to_vec();
            out.truncate((size as usize).saturating_sub(1));
            out.push(0);
            out
        };
        match request & 0xffff {
            // HIDIOCGRDESCSIZE
            0x4801 => {
                let size = plugged.described(interface).len() as u32;
                self.put(at, &size.to_le_bytes())
            }
            // HIDIOCGRDESC
            0x4802 => {
                let wanted = word(self.memory.read(at, 4)?, 0) as usize;
                let mut out = plugged.described(interface);
                out.truncate(wanted.min(4096));
                self.put(at + 4, &out)
            }
            // HIDIOCGRAWINFO: the bus is USB.
            0x4803 => {
                let found = &plugged.device;
                let out = Structure::default().u32(3);
                let out = out.u16(found.vendor()).u16(found.product());
                self.put(at, &out.0)
            }
            // HIDIOCGRAWNAME, HIDIOCGRAWPHYS, HIDIOCGRAWUNIQ
            0x4804 | 0x4805 | 0x4808 => {
                let out = match request & 0xff {
                    4 => text(&plugged.device.title()),
                    5 => text(&format!("usb-{}/input{interface}", plugged.device.place())),
                    _ => text(plugged.device.texts[2].as_deref().unwrap_or_default()),
                };
                self.put(at, &out)?;
                Ok(out.len() as u64)
            }
            // HIDIOCSFEATURE, HIDIOCGFEATURE, HIDIOCSINPUT, HIDIOCGINPUT, HIDIOCSOUTPUT, HIDIOCGOUTPUT
            what @ (0x4806 | 0x4807 | 0x4809..=0x480c) => {
                let (kind, asks) = match what & 0xff {
                    6 => (2, false),
                    7 => (2, true),
                    9 => (0, false),
                    0xa => (0, true),
                    0xb => (1, false),
                    _ => (1, true),
                };
                let done = self.ask_usb(device, None, |call| {
                    let bytes = call.memory.read(at, size)?.to_vec();
                    let plugged = call.tree.usb.plugged(device)?;
                    let (place, bytes) = plugged.report(interface, kind, &bytes)?;
                    let what = match (asks, kind) {
                        (true, _) => Do::Get(place, kind),
                        (false, 1) => Do::Tell(place),
                        (false, _) => Do::Set(place, kind),
                    };
                    Ok((Route::Go(Some(interface), what, bytes, 0), 0, asks))
                })?;
                match asks {
                    true => self.give_done(true, at, size, &done),
                    false => Ok(size),
                }
            }
            _ => Err(Errno::NOTTY),
        }
    }
}

/// What a call may wait, in milliseconds. Zero is for ever.
fn time_of(milliseconds: u32) -> Option<Duration> {
    (milliseconds != 0).then(|| Duration::from_millis(milliseconds.into()))
}

fn settle(done: Done) -> Result<Done, Errno> {
    match done.status {
        0 => Ok(done),
        status => Err(as_error(status)),
    }
}

/// Reads from the reports of a device.
pub fn read(reader: &Common<Reader>, buffer: &mut [u8], waits: &mut Waits) -> Answer {
    let answer = reader.borrow_mut().read(buffer);
    if answer == Err(Errno::WAIT) {
        waits.keys.push(key(reader));
    }
    answer
}

/// The hub of the computer that a bus starts with.
fn root(bus: u8) -> UsbDevice {
    let mut descriptors = vec![18, 1, 0, 2, 9, 0, 1, 64, 0x6b, 0x1d, 2, 0, 0, 6, 0, 2, 0, 1];
    descriptors.extend([9, 2, 25, 0, 1, 1, 0, 0xe0, 0, 9, 4, 0, 0, 1, 9, 0, 0, 0]);
    descriptors.extend([7, 5, 0x81, 3, 4, 0, 12]);
    UsbDevice {
        bus,
        address: 1,
        speed: 3,
        descriptors,
        configuration: 1,
        texts: [None, Some("silobox".into()), None],
        ..UsbDevice::default()
    }
}

impl Tree {
    /// Has these devices of USB from now on, and not others. Returns whom to wake.
    pub fn set_usb(&mut self, all: Vec<UsbDevice>) -> Vec<Key> {
        let mut wakes = Vec::new();
        let user = self.user.take();
        let old: Vec<_> = self
            .usb
            .plugged
            .iter()
            .map(|(n, p)| (*n, p.device.clone()))
            .collect();
        for (number, device) in &old {
            if !all.contains(device) {
                self.unplug(*number, &mut wakes);
            }
        }
        for device in all {
            if !old.iter().any(|(_, o)| *o == device) {
                // Without a place for its names it cannot be used, and that is all.
                let mut names = Names::default();
                if self.plug(device, &mut names, &mut wakes).is_err() {
                    for path in names.paths.iter().rev() {
                        self.prune(path);
                    }
                }
            }
        }
        self.user = user;
        wakes
    }

    fn unplug(&mut self, number: u32, wakes: &mut Vec<Key>) {
        let Some(plugged) = self.usb.plugged.remove(&number) else {
            return;
        };
        for port in &plugged.serials {
            wakes.extend(self.ports.remove(*port));
            wakes.push(Key::Ports);
        }
        for path in plugged.names.paths.iter().rev() {
            self.prune(path);
        }
        let going: Vec<_> = self
            .usb
            .going
            .iter()
            .filter(|g| g.1.device == number)
            .collect();
        let going: Vec<_> = going.into_iter().map(|g| *g.0).collect();
        for id in going {
            wakes.extend(self.usb.end(id, Done::failed(GONE)));
        }
        for reader in plugged.reports.values().flat_map(|r| &r.readers) {
            if let Some(reader) = reader.upgrade() {
                reader.borrow_mut().gone = true;
                reader.borrow_mut().changes += 1;
                wakes.push(key(&reader));
            }
        }
        for opened in plugged.openers.iter().filter_map(Weak::upgrade) {
            opened.borrow_mut().gone = true;
            opened.borrow_mut().changes += 1;
            wakes.push(key(&opened));
        }
        self.usb.tell(false, plugged.names.told);
        self.usb.leave(number, Work::End, wakes);
    }

    fn plug(
        &mut self,
        device: UsbDevice,
        names: &mut Names,
        wakes: &mut Vec<Key>,
    ) -> Result<(), Errno> {
        let bus = device.bus;
        let has_bus = self.usb.plugged.values().any(|p| p.device.bus == bus);
        if !has_bus && self.find(ROOT, &format!("{HOME}/usb{bus}"), true).is_err() {
            self.name_usb(
                &root(bus),
                &format!("{HOME}/usb{bus}"),
                &mut Names::default(),
                &BTreeMap::new(),
            )?;
        }
        let mut numbers = BTreeMap::new();
        for interface in device.interfaces() {
            let part = device.part_of(interface[2]).map(|p| &device.parts[p].way);
            if let Some(UsbWay::Reports(all)) = part
                && all.iter().any(|r| r.is_free)
            {
                let taken = self.usb.plugged.values().flat_map(|p| p.numbers.values());
                let taken: Vec<_> = taken.chain(numbers.values()).copied().collect();
                let free = (0..).find(|n| !taken.contains(n)).unwrap_or(0);
                numbers.insert(interface[2], free);
            }
        }
        let mut ports = BTreeMap::new();
        for part in &device.parts {
            if let UsbWay::Serial(name) = &part.way {
                let class = device
                    .interfaces()
                    .iter()
                    .find(|i| i[2] == part.first)
                    .map(|i| i[5]);
                let is_modem = class == Some(2);
                let is_free = |n: &u32| {
                    let one = Device::Serial(is_modem, *n);
                    !self.ports.all.contains_key(&one) && !ports.values().any(|(d, _)| *d == one)
                };
                let number = (0..).find(is_free).unwrap_or(0);
                ports.insert(part.first, (Device::Serial(is_modem, number), name.clone()));
            }
        }
        let path = format!("{HOME}/usb{bus}/{}", device.place());
        self.name_usb(&device, &path, names, &numbers)?;
        for (interface, (port, name)) in &ports {
            self.name_serial(&device, *interface, *port, name, &path, names)?;
        }
        self.usb.last_device += 1;
        let number = self.usb.last_device;
        let told = names.told.clone();
        let plugged = Plugged {
            device,
            holders: BTreeMap::new(),
            forms: BTreeMap::new(),
            reports: BTreeMap::new(),
            numbers,
            serials: ports.values().map(|(device, _)| *device).collect(),
            names: std::mem::take(names),
            opened: 0,
            openers: Vec::new(),
        };
        self.usb.plugged.insert(number, plugged);
        self.usb.tell(true, told);
        self.usb.leave(number, Work::Come, wakes);
        Ok(())
    }

    fn put_text(
        &mut self,
        directory: &str,
        name: &str,
        text: impl Into<Vec<u8>>,
    ) -> Result<(), Errno> {
        let id = self.make_path(directory)?;
        let node = Node::new(Kind::File(text.into().into()), 0o444);
        self.add(id, name, node).map(drop)
    }

    fn put_link(&mut self, path: &str, to: String) -> Result<(), Errno> {
        let (directory, name) = path.rsplit_once('/').ok_or(Errno::INVAL)?;
        let id = self.make_path(directory)?;
        let node = Node::new(Kind::Link(to), 0o777);
        self.add(id, name, node).map(drop)
    }

    fn put_device(&mut self, path: &str, device: Device) -> Result<(), Errno> {
        let (directory, name) = path.rsplit_once('/').ok_or(Errno::INVAL)?;
        let id = self.make_path(directory)?;
        // Who has given it to the container has given it to all its users.
        let node = Node::new(Kind::Device(device), 0o666);
        self.add(id, name, node).map(drop)
    }

    /// Puts something in one of the lists of devices of `/sys`, and in `/dev`.
    fn put_class(
        &mut self,
        names: &mut Names,
        class: &str,
        path: &str,
        device: Device,
    ) -> Result<(), Errno> {
        let name = path.rsplit('/').next().unwrap_or_default().to_owned();
        let (major, minor) = device.numbers();
        self.put_text(path, "dev", format!("{major}:{minor}\n"))?;
        let text = format!("MAJOR={major}\nMINOR={minor}\nDEVNAME={name}\n");
        self.put_text(path, "uevent", text.clone())?;
        let kind = if class == "tty" { "tty" } else { "hidraw" };
        names.told.push((path.into(), kind, text));
        self.put_link(&format!("{path}/subsystem"), format!("/sys/class/{class}"))?;
        // The device is what the class is of.
        self.put_link(&format!("{path}/device"), "../..".into())?;
        for list in [
            format!("sys/class/{class}/{name}"),
            format!("sys/dev/char/{major}:{minor}"),
        ] {
            self.put_link(&list, format!("/{path}"))?;
            names.paths.push(list);
        }
        let place = format!("dev/{name}");
        self.put_device(&place, device)?;
        names.paths.push(place);
        Ok(())
    }

    /// Puts all that Linux tells of a device in `/sys`, and its place in `/dev`.
    fn name_usb(
        &mut self,
        device: &UsbDevice,
        path: &str,
        names: &mut Names,
        numbers: &BTreeMap<u8, u32>,
    ) -> Result<(), Errno> {
        let own = path.rsplit('/').next().unwrap_or_default().to_owned();
        names.paths.push(path.to_owned());
        let node = Device::Usb(device.bus, device.address);
        let (major, minor) = node.numbers();
        let place = format!("bus/usb/{:03}/{:03}", device.bus, device.address);
        let texts = device.facts((major, minor));
        names.told.push((path.into(), "usb", texts[0].1.clone()));
        for (name, text) in texts {
            self.put_text(path, name, text + "\n")?;
        }
        self.put_text(path, "descriptors", device.descriptors.clone())?;
        self.put_link(&format!("{path}/subsystem"), "/sys/bus/usb".into())?;
        self.make_path("sys/bus/usb/drivers")?;
        for list in [
            format!("sys/bus/usb/devices/{own}"),
            format!("sys/dev/char/{major}:{minor}"),
        ] {
            self.put_link(&list, format!("/{path}"))?;
            names.paths.push(list);
        }
        self.name_for_udev(device, node, names)?;
        self.put_device(&format!("dev/{place}"), node)?;
        names.paths.push(format!("dev/{place}"));
        for interface in device.interfaces() {
            let number = interface[2];
            let shown = if device.ports.is_empty() {
                format!("{}-0", device.bus)
            } else {
                own.clone()
            };
            let name = format!("{shown}:{}.{number}", device.configuration);
            let there = format!("{path}/{name}");
            for (file, text) in device.interface_facts(interface) {
                if file == "uevent" {
                    names.told.push((there.clone(), "usb", text.clone()));
                }
                self.put_text(&there, file, text + "\n")?;
            }
            self.put_link(&format!("{there}/subsystem"), "/sys/bus/usb".into())?;
            if let Some(driver) = driver_of(device, number) {
                let place = format!("sys/bus/usb/drivers/{driver}");
                self.make_path(&place)?;
                self.put_link(&format!("{there}/driver"), format!("/{place}"))?;
            }
            let list = format!("sys/bus/usb/devices/{name}");
            self.put_link(&list, format!("/{there}"))?;
            names.paths.push(list);
            if let Some(raw) = numbers.get(&number) {
                self.name_reports(device, number, *raw, &there, names)?;
            }
        }
        Ok(())
    }

    /// The same for an interface with reports.
    fn name_reports(
        &mut self,
        device: &UsbDevice,
        interface: u8,
        raw: u32,
        path: &str,
        names: &mut Names,
    ) -> Result<(), Errno> {
        let (vendor, product) = (device.vendor(), device.product());
        let name = format!("0003:{vendor:04X}:{product:04X}.{:04X}", raw + 1);
        let there = format!("{path}/{name}");
        // What a device says of itself does not make more lines.
        let line = |text: &str| text.replace(char::is_control, " ");
        let title = line(&device.title());
        let serial = line(device.texts[2].as_deref().unwrap_or_default());
        let text = format!(
            "DRIVER=hid-generic\nHID_ID=0003:{vendor:08X}:{product:08X}\nHID_NAME={title}\n\
             HID_PHYS=usb-{}/input{interface}\nHID_UNIQ={serial}\n\
             MODALIAS=hid:b0003g0001v{vendor:08X}p{product:08X}\n",
            device.place()
        );
        self.put_text(&there, "uevent", text.clone())?;
        names.told.push((there.clone(), "hid", text));
        let part = device.part_of(interface).map(|p| &device.parts[p].way);
        let described = match part {
            Some(UsbWay::Reports(all)) => all.iter().flat_map(|r| r.descriptor.clone()).collect(),
            _ => Vec::new(),
        };
        self.put_text(&there, "report_descriptor", described)?;
        self.put_link(&format!("{there}/subsystem"), "/sys/bus/hid".into())?;
        let list = format!("sys/bus/hid/devices/{name}");
        self.put_link(&list, format!("/{there}"))?;
        names.paths.push(list);
        let place = format!("{there}/hidraw/hidraw{raw}");
        self.name_for_udev(device, Device::Reports(raw), names)?;
        self.put_class(names, "hidraw", &place, Device::Reports(raw))
    }

    /// The same for a serial port.
    fn name_serial(
        &mut self,
        device: &UsbDevice,
        interface: u8,
        port: Device,
        name: &str,
        path: &str,
        names: &mut Names,
    ) -> Result<(), Errno> {
        let Device::Serial(is_modem, number) = port else {
            return Err(Errno::INVAL);
        };
        let own = path.rsplit('/').next().unwrap_or_default();
        let there = format!("{path}/{own}:{}.{interface}", device.configuration);
        let place = if is_modem {
            format!("{there}/tty/ttyACM{number}")
        } else {
            // There the port is another device, between the interface and the terminal.
            format!("{there}/ttyUSB{number}/tty/ttyUSB{number}")
        };
        self.name_for_udev(device, port, names)?;
        self.put_class(names, "tty", &place, port)?;
        let node = place.rsplit('/').next().unwrap_or_default();
        let node = self.find(ROOT, &format!("dev/{node}"), true)?;
        self.ports.add(port, name, node);
        Ok(())
    }

    /// Puts a serial port of the computer at a path.
    pub fn add_port(&mut self, number: u32, name: &str, to: &str) -> Result<(), Errno> {
        let device = Device::Port(number);
        self.put_device(to.trim_start_matches('/'), device)?;
        let node = self.find(ROOT, to, true)?;
        self.ports.add(device, name, node);
        Ok(())
    }

    /// What udev would have noted of a device: programs ask it, or read it from there.
    fn name_for_udev(
        &mut self,
        device: &UsbDevice,
        node: Device,
        names: &mut Names,
    ) -> Result<(), Errno> {
        let word = |text: &Option<String>| {
            let is_good = |c: char| c.is_ascii_alphanumeric() || "#+-.:=@_".contains(c);
            let text = text.as_deref().unwrap_or_default();
            text.replace(|c| !is_good(c), "_")
        };
        let [maker, name, serial] = [0, 1, 2].map(|i| word(&device.texts[i]));
        let (vendor, product) = (device.vendor(), device.product());
        let mut text = format!(
            "I:1\nE:ID_BUS=usb\nE:ID_VENDOR_ID={vendor:04x}\nE:ID_MODEL_ID={product:04x}\n\
             E:ID_VENDOR={maker}\nE:ID_MODEL={name}\nE:ID_SERIAL={maker}_{name}"
        );
        if serial.is_empty() {
            text += "\n";
        } else {
            text += &format!("_{serial}\nE:ID_SERIAL_SHORT={serial}\n");
        }
        let (major, minor) = node.numbers();
        let file = format!("c{major}:{minor}");
        // That it is there tells that somebody sends what comes and goes.
        self.put_text("run/udev", "control", "")
            .or_else(|e| match e {
                Errno::EXIST => Ok(()),
                other => Err(other),
            })?;
        self.put_text("run/udev/data", &file, text + "V:1\n")?;
        names.paths.push(format!("run/udev/data/{file}"));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use silobox_common::UsbPart;

    use super::*;

    /// One with two interfaces: a keyboard, and another one with two forms.
    fn device() -> Plugged {
        let mut descriptors = vec![18, 1, 0, 2, 0, 0, 0, 64, 9, 0x12, 1, 0, 0, 1, 1, 2, 3, 1];
        descriptors.extend([9, 2, 55, 0, 2, 1, 0, 0x80, 50]);
        descriptors.extend([9, 4, 0, 0, 1, 3, 0, 0, 0, 7, 5, 0x81, 3, 8, 0, 4]);
        descriptors.extend([9, 4, 1, 0, 0, 255, 0, 0, 0]);
        descriptors.extend([9, 4, 1, 1, 2, 255, 0, 0, 0]);
        descriptors.extend([7, 5, 0x82, 2, 0, 2, 0, 7, 5, 2, 2, 0, 2, 0]);
        let reports = UsbReports {
            path: String::new(),
            sizes: [9, 3, 1],
            numbers: Default::default(),
            descriptor: vec![5, 1],
            is_free: true,
        };
        let part = |first, driver: &str, way| UsbPart {
            first,
            count: 1,
            driver: driver.into(),
            way,
        };
        Plugged {
            device: UsbDevice {
                bus: 1,
                address: 2,
                ports: vec![4],
                descriptors,
                configuration: 1,
                texts: [None, Some("ñ".into()), None],
                parts: vec![
                    part(0, "hidusb", UsbWay::Reports(vec![reports])),
                    part(1, "WinUSB", UsbWay::Whole("x".into())),
                ],
                ..UsbDevice::default()
            },
            ..Plugged::default()
        }
    }

    #[test]
    fn an_end_is_of_the_form_that_the_interface_has() {
        let mut plugged = device();
        assert_eq!(plugged.end(0x81), Some((0, 3)));
        assert_eq!(plugged.end(0x82), None);
        plugged.forms.insert(1, 1);
        assert_eq!(plugged.end(0x82), Some((1, 2)));
        assert_eq!(plugged.end(0x83), None);
    }

    #[test]
    fn what_is_known_is_told_without_the_device() {
        let plugged = device();
        let ask = |setup: [u8; 8]| match plugged.control(1, setup, &[]) {
            Ok(Route::Now(done)) => done.bytes,
            _ => panic!("the device was asked"),
        };
        assert_eq!(ask([0x80, 6, 0, 1, 0, 0, 8, 0]).len(), 8);
        assert_eq!(ask([0x80, 6, 0, 2, 0, 0, 255, 0]).len(), 55);
        assert_eq!(ask([0x80, 6, 2, 3, 9, 4, 255, 0]), [4, 3, 0xf1, 0]);
    }

    #[test]
    fn reports_have_the_size_that_the_device_wants() {
        let plugged = device();
        assert_eq!(plugged.report(0, 1, &[0, 5]), Ok((0, vec![0, 5, 0])));
        // It cannot be told one with that number, nor one of the third kind.
        assert_eq!(plugged.report(0, 1, &[7, 5]), Err(Errno::PIPE));
        assert_eq!(plugged.report(0, 2, &[0, 5]), Err(Errno::PIPE));
        let Ok(Route::Next(0)) = plugged.pipe(0x81, false, vec![0; 8]) else {
            panic!("reading is waiting for a report");
        };
    }

    #[test]
    fn what_it_asks_has_the_size_that_linux_says() {
        for (is_narrow, whole) in [(false, 0x38), (true, 0x2c)] {
            let form = form(is_narrow);
            assert_eq!(form.whole, whole);
            assert!(form.wrong < form.whole && form.moved > form.size as u64);
        }
        let bytes = [1, 0, 0, 0, 2, 0, 0, 0];
        assert_eq!(address(&bytes, 0, true), 1);
        assert_eq!(address(&bytes, 0, false), 0x2_0000_0001);
    }
}
