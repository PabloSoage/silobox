//! What goes to the devices of USB, and what they answer.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Result;

use serde::{Deserialize, Serialize};
use silobox_common::{UsbDevice, UsbWay};

use crate::log::{Out, Said};
use crate::{Kind, Level, orders, pcap};

/// The most orders that are remembered until they have an answer.
const MOST: usize = 100_000;

/// What is asked to a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Asks {
    /// Something of the whole device, or of an interface.
    Control([u8; 8]),
    /// To move bytes through this end.
    Pipe(u8),
    /// The same, at its time.
    Timed(u8),
    /// To have an interface.
    Hold(u8),
    /// To change the form of an interface: which one, and to which.
    Form(u8, u8),
    /// To make an end work again.
    Clear(u8),
    /// To make all of it work again.
    Reset,
    /// To send a report to an interface.
    Tell(u8),
    /// To get a report from an interface, and of which kind.
    Get(u8, u8),
    /// To change one that is kept, and of which kind.
    Set(u8, u8),
}

type Class = (u8, u8, u8);

/// A device, as whoever looks at its orders has to know it.
pub struct Device {
    title: String,
    device: UsbDevice,
    /// The form that each interface has.
    forms: HashMap<u8, u8>,
    /// Those with the reports of security keys.
    keys: HashSet<u8>,
    /// Those that tell what is typed.
    keyboards: HashSet<u8>,
}

impl Device {
    /// Begins to look at one.
    pub fn new(device: UsbDevice) -> Self {
        let with = |starts: &[u8]| {
            let mut found = HashSet::new();
            for part in &device.parts {
                if let UsbWay::Reports(all) = &part.way
                    && all
                        .iter()
                        .any(|r| r.descriptor.windows(starts.len()).any(|w| w == starts))
                {
                    found.insert(part.first);
                }
            }
            found
        };
        let title = device.title();
        let title = format!("{title} {:04x}:{:04x}", device.vendor(), device.product());
        Self {
            title: title.trim().to_owned(),
            keys: with(&[0x06, 0xd0, 0xf1]),
            keyboards: with(&[5, 1, 9, 6]),
            forms: HashMap::new(),
            device,
        }
    }

    /// Notes the form that an interface is going to have.
    fn note(&mut self, what: Asks) {
        // The second is the same, as any program can write it.
        if let Asks::Form(interface, form) | Asks::Control([1, 11, form, _, interface, ..]) = what {
            self.forms.insert(interface, form);
        }
    }

    /// Whether something only asks a device or reads from it. What is not known does not.
    pub fn only_reads(&mut self, what: Asks, bytes: &[u8]) -> bool {
        let is_known = |order: Option<orders::Order>| order.is_some_and(|o| o.0 == Level::Note);
        let good = match what {
            // What all of them have: to ask, and to be set up.
            Asks::Control([how, what, ..]) if how & 0x60 == 0 => {
                how & 0x80 != 0 || matches!(what, 1 | 9 | 11)
            }
            Asks::Control([how, what, _, _, index, ..]) if how & 0x7f == 0x21 => {
                match self.class(index).0 {
                    3 => how & 0x80 != 0 || matches!(what, 10 | 11),
                    // To know how it is, and to make it start again.
                    7 | 8 => matches!((how & 0x80, what), (0x80, _) | (0, 0xff)),
                    0xfe => how & 0x80 != 0 && what != 2,
                    _ => false,
                }
            }
            Asks::Control(_) | Asks::Set(..) => false,
            Asks::Pipe(end) | Asks::Timed(end) if end & 0x80 != 0 => true,
            Asks::Pipe(end) => match self.end(end).map(|e| self.class(e.0).0) {
                // Only whole orders: nothing that hides another.
                Some(8) => is_known(self.disk_order(bytes)),
                Some(3 | 11) => is_known(self.understand(what, bytes)),
                _ => false,
            },
            Asks::Timed(_) => false,
            Asks::Tell(_) => is_known(self.understand(what, bytes)),
            Asks::Hold(_) | Asks::Form(..) | Asks::Clear(_) | Asks::Reset | Asks::Get(..) => true,
        };
        if good {
            self.note(what);
        }
        good
    }

    /// An order for a disk, if that is all that there is.
    fn disk_order(&self, bytes: &[u8]) -> Option<orders::Order> {
        if bytes.len() == 31 && bytes.starts_with(b"USBC") {
            let size = usize::from(bytes[14] & 0x1f).clamp(1, 16);
            return Some(orders::scsi(&bytes[15..15 + size]));
        }
        let extra = usize::from(*bytes.get(6)?);
        (bytes[0] == 1 && bytes.len() == 32 + (extra & 0xfc)).then(|| orders::scsi(&bytes[16..]))
    }

    /// The class of an interface.
    fn class(&self, interface: u8) -> Class {
        let form = self.forms.get(&interface).copied().unwrap_or(0);
        let all = self.device.current();
        let is_it = |d: &&&[u8]| d.len() >= 9 && d[1..4] == [4, interface, form];
        all.iter()
            .find(is_it)
            .map_or((0, 0, 0), |d| (d[5], d[6], d[7]))
    }

    /// The interface of an end, and how it moves things.
    fn end(&self, end: u8) -> Option<(u8, u8)> {
        let mut now = None;
        for descriptor in self.device.current() {
            match *descriptor {
                [_, 4, interface, form, ..] => {
                    let is_it = self.forms.get(&interface).copied().unwrap_or(0) == form;
                    now = is_it.then_some(interface);
                }
                [_, 5, one, how, ..] if one == end && now.is_some() => {
                    return now.map(|i| (i, how & 3));
                }
                _ => {}
            }
        }
        None
    }

    /// What an order means, and of how many bytes.
    fn understand(&self, what: Asks, bytes: &[u8]) -> Option<orders::Order> {
        let note = |what: &str| Some((Level::Note, what.to_owned()));
        let is_out = |end: u8| end & 0x80 == 0;
        match what {
            Asks::Control(setup) => self.control(setup, bytes),
            Asks::Pipe(end) | Asks::Timed(end) => {
                let (interface, _) = self.end(end)?;
                let class = self.class(interface);
                match class {
                    (8, _, 0x62)
                        if is_out(end) && bytes.first() == Some(&1) && bytes.len() >= 32 =>
                    {
                        Some(orders::scsi(&bytes[16..]))
                    }
                    _ if is_out(end) && bytes.len() == 31 && bytes.starts_with(b"USBC") => {
                        self.disk_order(bytes)
                    }
                    // The last packet would be an order for the disk.
                    _ if is_out(end)
                        && bytes.len() > 31
                        && bytes[bytes.len() - 31..].starts_with(b"USBC") =>
                    {
                        let (level, what) = self.disk_order(&bytes[bytes.len() - 31..])?;
                        Some((
                            level.max(Level::Care),
                            format!("{what}, hidden after something else"),
                        ))
                    }
                    // What goes with those orders has been told with them.
                    (8, ..) => None,
                    (11, ..) if is_out(end) => orders::card(bytes),
                    (3, ..) if is_out(end) => self.tell(interface, bytes),
                    (3, ..) => self.listen(interface),
                    _ => {
                        let how = if is_out(end) {
                            "sends bytes to"
                        } else {
                            "reads bytes of"
                        };
                        let level = if class.0 == 0xff && is_out(end) {
                            Level::Care
                        } else {
                            Level::Note
                        };
                        Some((level, format!("{how} its {}", orders::class(class))))
                    }
                }
            }
            Asks::Hold(interface) => {
                let class = orders::class(self.class(interface));
                Some((Level::Note, format!("takes its {class}")))
            }
            Asks::Form(..) | Asks::Clear(_) => note("sets it up"),
            Asks::Reset => Some((Level::Care, "makes it start again".into())),
            // With the number of the report before.
            Asks::Tell(interface) => self.tell(interface, bytes.get(1..).unwrap_or_default()),
            Asks::Get(interface, 0) => self.listen(interface),
            Asks::Get(..) => note("asks for what its reports keep"),
            Asks::Set(..) => Some((Level::Care, "changes what its reports keep".into())),
        }
    }

    fn tell(&self, interface: u8, report: &[u8]) -> Option<orders::Order> {
        if self.keys.contains(&interface) {
            return orders::key(report);
        }
        Some((Level::Care, "sends it reports".into()))
    }

    fn listen(&self, interface: u8) -> Option<orders::Order> {
        Some(
            if self.keyboards.contains(&interface) || self.class(interface) == (3, 1, 1) {
                (Level::Danger, "reads what is typed in it".into())
            } else {
                (Level::Note, "reads its reports".into())
            },
        )
    }

    fn control(&self, setup: [u8; 8], bytes: &[u8]) -> Option<orders::Order> {
        let [how, what, low, _, index, ..] = setup;
        let is_in = how & 0x80 != 0;
        let told = |level, text: &str| Some((level, text.to_owned()));
        let interface = (how & 0x1f == 1).then(|| self.class(index));
        match (how & 0x60, interface) {
            // What all of them have.
            (0, _) => match what {
                7 => told(Level::Danger, "changes what the device says that it is"),
                _ => told(
                    Level::Note,
                    if is_in {
                        "asks what it is"
                    } else {
                        "sets it up"
                    },
                ),
            },
            (0x20, Some((0xfe, 1, _))) => match what {
                1 => told(Level::Danger, "sends it another firmware (DFU)"),
                2 => told(Level::Care, "reads its firmware (DFU)"),
                0 => told(Level::Care, "makes it wait for another firmware (DFU)"),
                _ => told(Level::Note, "asks how its firmware is (DFU)"),
            },
            (0x20, Some((8, ..))) if what == 0 => Some(orders::scsi(bytes)),
            (0x20, Some((3, ..))) => match what {
                9 if low == 0 => self.tell(index, bytes),
                _ => told(Level::Note, "asks for what its reports keep"),
            },
            (0x20, _) if self.class(0) == (0xe0, 1, 1) && what == 0 && !is_in => {
                orders::bluetooth(bytes)
            }
            (0x20, _) => told(Level::Note, "sets it up, as those of its class"),
            _ => match (self.device.vendor(), what, is_in) {
                // The chips of most serial cables.
                (0x0403, 0x91, false) => told(
                    Level::Danger,
                    "writes in the memory where the chip keeps who it is",
                ),
                (0x0403, 0x92, false) => told(
                    Level::Danger,
                    "erases the memory where the chip keeps who it is",
                ),
                (0x0403, ..) => told(Level::Note, "sets up the serial port"),
                (_, what, false) => Some((
                    Level::Care,
                    format!("sends an order that only its maker knows ({what:#04x})"),
                )),
                (_, what, true) => Some((
                    Level::Note,
                    format!("asks something that only its maker knows ({what:#04x})"),
                )),
            },
        }
    }
}

/// An order that has no answer yet.
struct Going {
    device: u32,
    end: u8,
    kind: u8,
    setup: Option<[u8; 8]>,
    said: Option<Said>,
}

#[derive(Default)]
pub struct Devices {
    all: HashMap<u32, Device>,
    going: HashMap<u64, Going>,
    order: VecDeque<u64>,
}

impl Devices {
    pub fn come(&mut self, out: &mut Out, number: u32, device: UsbDevice) -> Result<()> {
        let mut kinds: Vec<_> = device
            .interfaces()
            .iter()
            .map(|d| orders::class((d[5], d[6], d[7])))
            .collect();
        kinds.dedup();
        let device = Device::new(device);
        let title = device.title.clone();
        let what = format!("it can use it ({})", kinds.join(", "));
        out.say(Said::new(Level::Note, Kind::Usb, &title, what), 0)?;
        self.all.insert(number, device);
        Ok(())
    }

    pub fn asks(
        &mut self,
        out: &mut Out,
        device: u32,
        id: u64,
        what: Asks,
        bytes: &[u8],
    ) -> Result<()> {
        let Some(one) = self.all.get_mut(&device) else {
            return Ok(());
        };
        let said = one.understand(what, bytes);
        let said = said.map(|(level, text)| Said::new(level, Kind::Usb, &one.title, text));
        one.note(what);
        let ((end, kind, setup), is_real) = on_the_wire(one, what, bytes.len());
        let is_out = end & 0x80 == 0;
        if let Some(said) = &said {
            out.say(said.clone(), if is_out { bytes.len() as u64 } else { 0 })?;
        }
        if is_real {
            let sent = if is_out { bytes } else { &[] };
            let head = head(
                b'S',
                id,
                &one.device,
                (end, kind, setup),
                out.now,
                -115,
                bytes.len(),
                sent.len(),
            );
            out.packets.add(pcap::USB, out.now, &[&head, sent])?;
        }
        if self.going.len() >= MOST
            && let Some(oldest) = self.order.pop_front()
        {
            self.going.remove(&oldest);
        }
        self.going.insert(
            id,
            Going {
                device,
                end,
                kind,
                setup,
                said,
            },
        );
        self.order.push_back(id);
        while self
            .order
            .front()
            .is_some_and(|f| !self.going.contains_key(f))
        {
            self.order.pop_front();
        }
        Ok(())
    }

    pub fn stopped(&mut self, out: &mut Out, device: u32) -> Result<()> {
        let Some(one) = self.all.get(&device) else {
            return Ok(());
        };
        let what = "the last order would change it, or is not known, and was not sent";
        out.say(Said::new(Level::Care, Kind::Refused, &one.title, what), 0)
    }

    pub fn answers(
        &mut self,
        out: &mut Out,
        id: u64,
        status: i32,
        size: usize,
        bytes: &[u8],
    ) -> Result<()> {
        let Some(going) = self.going.remove(&id) else {
            return Ok(());
        };
        let Some(one) = self.all.get(&going.device) else {
            return Ok(());
        };
        let is_in = going.end & 0x80 != 0;
        let came = if is_in {
            &bytes[..bytes.len().min(size)]
        } else {
            &[]
        };
        let head = head(
            b'C',
            id,
            &one.device,
            (going.end, going.kind, None),
            out.now,
            status,
            size,
            came.len(),
        );
        out.packets.add(pcap::USB, out.now, &[&head, came])?;
        let _ = going.setup;
        // An order that matters and did not work is another thing.
        if status != 0
            && let Some(said) = going.said.filter(|s| s.level > Level::Note)
        {
            let what = format!("{}: the device did not take it", said.what);
            out.say(
                Said {
                    what,
                    level: Level::Care,
                    ..said
                },
                0,
            )?;
        }
        Ok(())
    }

    pub fn report(
        &mut self,
        out: &mut Out,
        device: u32,
        interface: u8,
        bytes: &[u8],
    ) -> Result<()> {
        let Some(one) = self.all.get(&device) else {
            return Ok(());
        };
        if let Some((level, what)) = one.listen(interface) {
            out.say(
                Said::new(level, Kind::Usb, &one.title, what),
                bytes.len() as u64,
            )?;
        }
        let end = one.report_end(interface);
        let head = head(
            b'C',
            0,
            &one.device,
            (end, 1, None),
            out.now,
            0,
            bytes.len(),
            bytes.len(),
        );
        out.packets.add(pcap::USB, out.now, &[&head, bytes])
    }
}

impl Device {
    /// The end where an interface leaves its reports.
    fn report_end(&self, interface: u8) -> u8 {
        let all = self
            .device
            .current()
            .into_iter()
            .filter(|d| d.len() >= 7 && d[1] == 5)
            .map(|d| d[2]);
        let mut all =
            all.filter(|&e| e & 0x80 != 0 && self.end(e).is_some_and(|f| f.0 == interface));
        all.next().unwrap_or(0x81)
    }
}

/// How an order goes through USB: the end, the kind that Linux gives it and what goes first; and
/// whether anything goes at all.
fn on_the_wire(device: &Device, what: Asks, size: usize) -> ((u8, u8, Option<[u8; 8]>), bool) {
    let [low, high] = (size as u16).to_le_bytes();
    let control = |setup: [u8; 8]| ((setup[0] & 0x80, 2, Some(setup)), true);
    match what {
        Asks::Control(setup) => control(setup),
        Asks::Pipe(end) => {
            let kind = if device.end(end).is_some_and(|e| e.1 == 3) {
                1
            } else {
                3
            };
            ((end, kind, None), true)
        }
        Asks::Timed(end) => ((end, 0, None), true),
        Asks::Hold(_) | Asks::Reset => ((0, 2, None), false),
        Asks::Form(interface, form) => control([1, 11, form, 0, interface, 0, 0, 0]),
        Asks::Clear(end) => control([2, 1, 0, 0, end, 0, 0, 0]),
        Asks::Tell(interface) => control([0x21, 9, 0, 2, interface, 0, low, high]),
        Asks::Get(interface, kind) => control([0xa1, 1, 0, kind + 1, interface, 0, low, high]),
        Asks::Set(interface, kind) => control([0x21, 9, 0, kind + 1, interface, 0, low, high]),
    }
}

/// What Linux writes before each thing that goes through USB, as `usbmon` gives it.
#[allow(
    clippy::too_many_arguments,
    reason = "all of it is in what Linux writes"
)]
fn head(
    when: u8,
    id: u64,
    device: &UsbDevice,
    (end, kind, setup): (u8, u8, Option<[u8; 8]>),
    time: u64,
    status: i32,
    size: usize,
    here: usize,
) -> [u8; 64] {
    let mut out = [0; 64];
    out[..8].copy_from_slice(&id.to_le_bytes());
    out[8..12].copy_from_slice(&[when, kind, end, device.address]);
    out[12..14].copy_from_slice(&u16::from(device.bus).to_le_bytes());
    out[14] = if setup.is_some() { 0 } else { b'-' };
    out[15] = match here {
        0 if end & 0x80 != 0 => b'<',
        0 => b'>',
        _ => 0,
    };
    out[16..24].copy_from_slice(&(time / 1_000_000).to_le_bytes());
    out[24..28].copy_from_slice(&((time % 1_000_000) as u32).to_le_bytes());
    out[28..32].copy_from_slice(&status.to_le_bytes());
    out[32..36].copy_from_slice(&(size as u32).to_le_bytes());
    out[36..40].copy_from_slice(&(here as u32).to_le_bytes());
    out[40..48].copy_from_slice(&setup.unwrap_or_default());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::tests::device;

    #[test]
    fn what_changes_a_disk_is_not_only_reading() {
        let mut disk = Device::new(*device([8, 6, 0x50], 1));
        let order = |bytes: &[u8]| {
            let mut all = b"USBC\x01\0\0\0\0\0\0\0\0\0".to_vec();
            all.push(bytes.len() as u8);
            all.extend(bytes);
            all.resize(31, 0);
            all
        };
        let read = order(&[0x28, 0, 0, 0, 0, 1, 0, 0, 1, 0]);
        let write = order(&[0x2a, 0, 0, 1, 0, 0, 0, 0, 1, 0]);
        for (bytes, good) in [
            (&read, true),
            (&write, false),
            (&order(&[0xfe, 0]), false),
            (&vec![0; 512], false),
            (&[&read[..], &[0]].concat(), false),
            (&[&[0; 512], &read[..]].concat(), false),
        ] {
            assert_eq!(disk.only_reads(Asks::Pipe(2), bytes), good, "{bytes:x?}");
        }
        assert!(disk.only_reads(Asks::Pipe(0x81), &[0; 512]));
        assert!(disk.only_reads(Asks::Control([0x80, 6, 0, 1, 0, 0, 18, 0]), &[]));
        // To have other descriptors, something of its maker, and an end that is not there.
        assert!(!disk.only_reads(Asks::Control([0, 7, 0, 1, 0, 0, 18, 0]), &[]));
        assert!(!disk.only_reads(Asks::Control([0xc0, 1, 0, 0, 0, 0, 1, 0]), &[]));
        assert!(!disk.only_reads(Asks::Pipe(9), &read));
        let hidden = [&[0; 512], &write[..]].concat();
        let (level, what) = disk.understand(Asks::Pipe(2), &hidden).unwrap();
        assert!(level == Level::Care && what.contains("hidden"));
    }

    #[test]
    fn firmware_is_not_only_reading() {
        let mut one = Device::new(*device([0xfe, 1, 2], 1));
        assert!(!one.only_reads(Asks::Control([0x21, 1, 0, 0, 0, 0, 64, 0]), &[0; 64]));
        assert!(one.only_reads(Asks::Control([0xa1, 3, 0, 0, 0, 0, 6, 0]), &[]));
        let order = one.understand(Asks::Control([0x21, 1, 0, 0, 0, 0, 64, 0]), &[0; 64]);
        assert_eq!(order.unwrap().0, Level::Danger);
    }
}
