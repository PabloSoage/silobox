//! Devices of USB: what silobox knows of each one, and which of them a container gets.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A device that is plugged in this computer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbDevice {
    /// The number of its bus, from 1.
    pub bus: u8,
    /// Its number in the bus, which is another one each time that it is plugged in.
    pub address: u8,
    /// The ports that lead to it, from that of the computer on.
    pub ports: Vec<u8>,
    /// How fast it goes, as Linux numbers it: 1 is 1.5 Mbit/s; 2, 12; 3, 480; 5, 5000; and 6, 10000.
    pub speed: u8,
    /// What it says of itself, and then of each of its configurations.
    pub descriptors: Vec<u8>,
    /// The number of the configuration that it has now.
    pub configuration: u8,
    /// Who makes it, its name and its serial number.
    pub texts: [Option<String>; 3],
    /// Who has its interfaces.
    pub parts: Vec<UsbPart>,
    /// In Linux, its files in `/dev`: its own, and the ones that its drivers make.
    #[serde(default)]
    pub nodes: Vec<String>,
}

/// Interfaces of a device that go together, and who has them in this computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbPart {
    /// The first one, and how many.
    pub first: u8,
    /// See above.
    pub count: u8,
    /// The name of its driver. Nothing if it has none.
    pub driver: String,
    /// How a program can use it.
    pub way: UsbWay,
}

/// How a program can use some interfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsbWay {
    /// It cannot: the driver of the system has them only for it.
    Taken,
    /// As they are, by opening this.
    Whole(String),
    /// Only its reports: one of these for each collection, as keyboards and controls have.
    Reports(Vec<UsbReports>),
    /// As a serial port with this name.
    Serial(String),
}

/// A collection of reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbReports {
    /// What to open.
    pub path: String,
    /// The bytes of the longest one that the device says, of the longest that it can be told, and of
    /// the longest that it keeps, each with one more before for its number.
    pub sizes: [u16; 3],
    /// The numbers of those reports. Nothing if they do not have any.
    pub numbers: [Vec<u8>; 3],
    /// What it says that is in them.
    pub descriptor: Vec<u8>,
    /// Whether the system lets programs read them.
    pub is_free: bool,
}

/// What Linux tells of one of the parts of a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbNews {
    /// Where it is, from `/sys` on.
    pub path: String,
    /// What kind of thing it is.
    pub kind: String,
    /// All the rest: names with their values, a line for each one.
    pub text: String,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl UsbNews {
    /// All that there is below a directory of `/sys`, from the outside in.
    fn below(at: &std::path::Path, all: &mut Vec<Self>) {
        let read = |name| std::fs::read_to_string(at.join(name)).unwrap_or_default();
        let kind = std::fs::read_link(at.join("subsystem")).ok();
        let kind = kind.and_then(|k| Some(k.file_name()?.to_str()?.to_owned()));
        if let (Some(kind), Ok(path)) = (kind, at.strip_prefix("/sys")) {
            all.push(Self {
                path: format!("/{}", path.display()),
                kind,
                text: read("uevent"),
            });
        }
        for entry in std::fs::read_dir(at).into_iter().flatten().flatten() {
            // Links go to other places.
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                Self::below(&entry.path(), all);
            }
        }
    }

    /// The file in `/dev`, if it has one.
    pub fn node(&self) -> Option<String> {
        let mut lines = self.text.lines();
        lines.find_map(|l| Some(format!("/dev/{}", l.strip_prefix("DEVNAME=")?)))
    }
}

impl UsbDevice {
    /// All that Linux tells of it now.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn news(&self) -> Vec<UsbNews> {
        let mut all = Vec::new();
        let at = std::path::Path::new("/sys/bus/usb/devices").join(self.place());
        if let Ok(at) = at.canonicalize() {
            UsbNews::below(&at, &mut all);
        }
        // One that is plugged in it, if it is a hub, is another device.
        let own = all.first().map(|n| n.path.clone()).unwrap_or_default();
        let others = |n: &UsbNews| n.path != own && n.text.contains("DEVTYPE=usb_device");
        let others: Vec<_> = all
            .iter()
            .filter(|n| others(n))
            .map(|n| n.path.clone())
            .collect();
        all.retain(|n| !others.iter().any(|o| n.path.starts_with(o)));
        all
    }

    /// A number of two bytes of what it says of itself.
    fn number(&self, at: usize) -> u16 {
        match self.descriptors.get(at..at + 2) {
            Some(&[low, high]) => u16::from_le_bytes([low, high]),
            _ => 0,
        }
    }

    /// The number of who makes it.
    pub fn vendor(&self) -> u16 {
        self.number(8)
    }

    /// Its number among those of the same maker.
    pub fn product(&self) -> u16 {
        self.number(10)
    }

    /// Where it is plugged, as Linux writes it: `1-4.2`.
    pub fn place(&self) -> String {
        let ports: Vec<_> = self.ports.iter().map(u8::to_string).collect();
        format!("{}-{}", self.bus, ports.join("."))
    }

    /// What it is called.
    pub fn title(&self) -> String {
        let [maker, name, _] = &self.texts;
        let both = [maker, name].into_iter().flatten().map(String::as_str);
        both.collect::<Vec<_>>().join(" ")
    }

    /// Each of its configurations, whole.
    pub fn configurations(&self) -> Vec<&[u8]> {
        let mut rest = self.descriptors.get(18..).unwrap_or_default();
        let mut all = Vec::new();
        while let Some(&[size @ (9..), 2, low, high, ..]) = rest.first_chunk::<4>() {
            let whole = usize::from(u16::from_le_bytes([low, high])).max(size.into());
            let end = whole.min(rest.len());
            all.push(&rest[..end]);
            rest = &rest[end..];
        }
        all
    }

    /// The descriptors of the configuration that it has now, one by one.
    pub fn current(&self) -> Vec<&[u8]> {
        let all = self.configurations();
        let now = all.iter().find(|c| c.get(5) == Some(&self.configuration));
        now.or(all.first()).map_or_else(Vec::new, |one| split(one))
    }

    /// The interfaces of that configuration, in their first form: the descriptor of each.
    pub fn interfaces(&self) -> Vec<&[u8]> {
        let all = self.current().into_iter();
        all.filter(|d| d.len() >= 9 && d[1] == 4 && d[3] == 0)
            .collect()
    }

    /// How many millions of bits it can carry each second, as Linux writes it.
    fn speed_text(&self) -> &'static str {
        match self.speed {
            1 => "1.5",
            2 => "12",
            3 => "480",
            5 => "5000",
            _ => "10000",
        }
    }

    /// The files that Linux has in `/sys` about it, with their text, and `uevent` first. Its file in
    /// `/dev` has these numbers.
    pub fn facts(&self, (major, minor): (u32, u32)) -> Vec<(&'static str, String)> {
        let about = |at: usize| self.descriptors.get(at).copied().unwrap_or(0);
        let two = |at: usize| u16::from_le_bytes([about(at), about(at + 1)]);
        let current = self.current();
        let head = current.first().copied().unwrap_or(&[0; 9]);
        let head = |at: usize| head.get(at).copied().unwrap_or(0);
        let (vendor, product) = (self.vendor(), self.product());
        let place = format!("bus/usb/{:03}/{:03}", self.bus, self.address);
        // Each unit of power is of 2 mA, and from USB 3 on, of 8.
        let power = u32::from(head(8)) * if self.speed >= 5 { 8 } else { 2 };
        let ports: Vec<_> = self.ports.iter().map(u8::to_string).collect();
        let ports = if ports.is_empty() {
            "0".into()
        } else {
            ports.join(".")
        };
        let kind = format!("{vendor:x}/{product:x}/{:x}", two(12));
        let class = format!("{}/{}/{}", about(4), about(5), about(6));
        let mut texts = vec![
            (
                "uevent",
                format!(
                    "MAJOR={major}\nMINOR={minor}\nDEVNAME={place}\nDEVTYPE=usb_device\nDRIVER=usb\n\
                 PRODUCT={kind}\nTYPE={class}\nBUSNUM={:03}\nDEVNUM={:03}",
                    self.bus, self.address
                ),
            ),
            ("dev", format!("{major}:{minor}")),
            ("busnum", self.bus.to_string()),
            ("devnum", self.address.to_string()),
            ("devpath", ports),
            ("idVendor", format!("{vendor:04x}")),
            ("idProduct", format!("{product:04x}")),
            ("bcdDevice", format!("{:04x}", two(12))),
            ("bDeviceClass", format!("{:02x}", about(4))),
            ("bDeviceSubClass", format!("{:02x}", about(5))),
            ("bDeviceProtocol", format!("{:02x}", about(6))),
            (
                "bMaxPacketSize0",
                match self.speed {
                    5.. => "512".into(),
                    _ => about(7).to_string(),
                },
            ),
            ("bNumConfigurations", about(17).to_string()),
            ("bConfigurationValue", self.configuration.to_string()),
            ("bNumInterfaces", format!("{:2}", head(4))),
            ("bmAttributes", format!("{:02x}", head(7))),
            ("bMaxPower", format!("{power}mA")),
            (
                "version",
                format!("{:>5}", format!("{:x}.{:02x}", about(3), about(2))),
            ),
            ("speed", self.speed_text().into()),
            (
                "maxchild",
                if self.ports.is_empty() { "16" } else { "0" }.into(),
            ),
            ("authorized", "1".into()),
            ("removable", "removable".into()),
            ("urbnum", "0".into()),
            ("configuration", String::new()),
            ("rx_lanes", "1".into()),
            ("tx_lanes", "1".into()),
        ];
        for (name, text) in ["manufacturer", "product", "serial"]
            .into_iter()
            .zip(&self.texts)
        {
            texts.extend(text.clone().map(|t| (name, t)));
        }
        texts
    }

    /// The same about one of its interfaces.
    pub fn interface_facts(&self, interface: &[u8]) -> [(&'static str, String); 8] {
        let about = |at: usize| self.descriptors.get(at).copied().unwrap_or(0);
        let (vendor, product, version) = (self.vendor(), self.product(), self.number(12));
        let [number, class, subclass, protocol] = [2, 5, 6, 7].map(|at| interface[at]);
        let alias = format!(
            "usb:v{vendor:04X}p{product:04X}d{version:04X}dc{:02X}dsc{:02X}dp{:02X}ic{class:02X}\
             isc{subclass:02X}ip{protocol:02X}in{number:02X}",
            about(4),
            about(5),
            about(6)
        );
        [
            (
                "uevent",
                format!(
                    "DEVTYPE=usb_interface\nPRODUCT={vendor:x}/{product:x}/{version:x}\nTYPE={}/{}/{}\n\
                     INTERFACE={class}/{subclass}/{protocol}\nMODALIAS={alias}",
                    about(4),
                    about(5),
                    about(6)
                ),
            ),
            ("modalias", alias),
            ("bInterfaceNumber", format!("{number:02x}")),
            ("bAlternateSetting", " 0".into()),
            ("bNumEndpoints", format!("{:02x}", interface[4])),
            ("bInterfaceClass", format!("{class:02x}")),
            ("bInterfaceSubClass", format!("{subclass:02x}")),
            ("bInterfaceProtocol", format!("{protocol:02x}")),
        ]
    }

    /// The part with an interface.
    pub fn part_of(&self, interface: u8) -> Option<usize> {
        let has = |p: &UsbPart| (p.first..p.first.saturating_add(p.count)).contains(&interface);
        self.parts.iter().position(has)
    }
}

/// Descriptors that come one after another.
pub fn split(mut bytes: &[u8]) -> Vec<&[u8]> {
    let mut all = Vec::new();
    while let Some(&size) = bytes.first()
        && size >= 2
        && usize::from(size) <= bytes.len()
    {
        let (one, rest) = bytes.split_at(size.into());
        all.push(one);
        bytes = rest;
    }
    all
}

/// Which devices a container gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsbWanted {
    /// All that there are.
    All,
    /// Those of a kind, and only with this serial number if there is one.
    Kind(u16, u16, Option<String>),
    /// The one that is plugged there.
    Place(String),
}

impl UsbWanted {
    /// Whether it gets this one.
    pub fn takes(&self, device: &UsbDevice) -> bool {
        match self {
            Self::All => true,
            Self::Kind(vendor, product, serial) => {
                (device.vendor(), device.product()) == (*vendor, *product)
                    && (serial.is_none() || *serial == device.texts[2])
            }
            Self::Place(place) => *place == device.place(),
        }
    }
}

impl FromStr for UsbWanted {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        if text == "all" {
            return Ok(Self::All);
        }
        let number = |text: &str| {
            let good = text.len() == 4 && text.bytes().all(|b| b.is_ascii_hexdigit());
            good.then(|| u16::from_str_radix(text, 16).ok()).flatten()
        };
        let mut parts = text.splitn(3, ':');
        let two = [parts.next(), parts.next()].map(|p| p.and_then(number));
        if let [Some(vendor), Some(product)] = two {
            let serial = parts.next().map(str::to_owned);
            return Ok(Self::Kind(vendor, product, serial));
        }
        let is_place = text.split_once('-').is_some_and(|(bus, ports)| {
            let mut all = std::iter::once(bus).chain(ports.split('.'));
            all.all(|n| n.parse::<u8>().is_ok_and(|n| n > 0))
        });
        if is_place {
            return Ok(Self::Place(text.into()));
        }
        Err(format!(
            "{text}: not a USB device; say all, the numbers of its maker and its kind \
             (as 1d6b:0002, and :SERIAL after them), or where it is plugged (as 1-4)"
        ))
    }
}

impl fmt::Display for UsbWanted {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::All => to.write_str("all"),
            Self::Kind(vendor, product, None) => write!(to, "{vendor:04x}:{product:04x}"),
            Self::Kind(vendor, product, Some(serial)) => {
                write!(to, "{vendor:04x}:{product:04x}:{serial}")
            }
            Self::Place(place) => to.write_str(place),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With an interface of two forms and another one after it.
    fn device() -> UsbDevice {
        let mut descriptors = vec![18, 1, 0, 2, 0, 0, 0, 64, 0x6b, 0x1d, 4, 1, 0, 1, 1, 2, 3, 1];
        let parts: [&[u8]; 6] = [
            &[9, 2, 50, 0, 2, 1, 0, 0x80, 50],
            &[9, 4, 0, 0, 0, 0xff, 0, 0, 0],
            &[9, 4, 0, 1, 1, 0xff, 0, 0, 0],
            &[7, 5, 0x81, 2, 0, 2, 0],
            &[9, 4, 1, 0, 1, 3, 0, 0, 0],
            &[7, 5, 0x82, 3, 8, 0, 10],
        ];
        parts.iter().for_each(|p| descriptors.extend(*p));
        UsbDevice {
            bus: 1,
            address: 9,
            ports: vec![4, 2],
            descriptors,
            configuration: 1,
            texts: [Some("Maker".into()), None, Some("A1".into())],
            ..UsbDevice::default()
        }
    }

    #[test]
    fn a_device_tells_what_it_has() {
        let device = device();
        assert_eq!((device.vendor(), device.product()), (0x1d6b, 0x0104));
        assert_eq!(device.place(), "1-4.2");
        assert_eq!(device.configurations().len(), 1);
        assert_eq!(device.current().len(), 6);
        let interfaces: Vec<_> = device.interfaces().iter().map(|i| i[2]).collect();
        assert_eq!(interfaces, [0, 1]);
    }

    #[test]
    fn what_it_says_of_itself_may_be_wrong() {
        let mut device = device();
        for size in 0..device.descriptors.len() {
            device
                .descriptors
                .truncate(device.descriptors.len() - size.min(1));
            let _ = (device.current(), device.interfaces(), device.vendor());
        }
        assert!(split(&[0, 1, 2]).is_empty());
        assert!(split(&[9, 1, 2]).is_empty());
    }

    #[test]
    fn devices_are_asked_for_in_several_ways() {
        let device = device();
        for (text, takes) in [
            ("all", true),
            ("1d6b:0104", true),
            ("1D6B:0104:A1", true),
            ("1d6b:0104:B2", false),
            ("1d6b:0105", false),
            ("1-4.2", true),
            ("1-4", false),
        ] {
            let wanted: UsbWanted = text.parse().unwrap();
            assert_eq!(wanted.takes(&device), takes, "{text}");
            assert_eq!(
                wanted.to_string(),
                text.to_lowercase().replace("a1", "A1").replace("b2", "B2")
            );
        }
        for text in ["", "1d6b", "1d6b:4", "1-", "-1", "0-1", "1-4.", "none"] {
            assert!(text.parse::<UsbWanted>().is_err(), "{text}");
        }
    }
}
