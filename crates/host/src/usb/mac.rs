//! The devices of USB, as macOS tells of them.

use std::io::{Error, ErrorKind, Result};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use silobox_common::iokit::{Entry, Unit, may_listen};
use silobox_common::{UsbDevice, UsbPart, UsbReports, UsbWay, unit_call};

const DEVICES: &std::ffi::CStr = c"IOUSBHostDevice";
const HUB: u8 = 9;
/// How often to look whether something has changed.
const OFTEN: Duration = Duration::from_millis(500);
/// How long a device can take to come back with another driver.
const PATIENCE: Duration = Duration::from_secs(10);

/// All that are plugged in, but for the hubs.
pub fn list() -> Vec<UsbDevice> {
    let entries = Entry::all(DEVICES);
    let mut all: Vec<_> = entries.iter().filter_map(device).collect();
    all.sort_by_key(|d| (d.bus, d.ports.clone()));
    all
}

fn device(entry: &Entry) -> Option<UsbDevice> {
    let number = |name| entry.number(name).unwrap_or(0);
    let class = number(c"bDeviceClass") as u8;
    if class == HUB {
        return None;
    }
    // The bus, and then the port of each hub until zero.
    let location = entry.number(c"locationID")? as u32;
    let ports = (0..6).map(|i| (location >> (20 - 4 * i)) as u8 & 0xf);
    let ports: Vec<_> = ports.take_while(|p| *p != 0).collect();
    let two = |name| (number(name) as u16).to_le_bytes();
    let mut descriptors = vec![18, 1];
    descriptors.extend(two(c"bcdUSB"));
    descriptors.push(class);
    for name in [c"bDeviceSubClass", c"bDeviceProtocol", c"bMaxPacketSize0"] {
        descriptors.push(number(name) as u8);
    }
    for name in [c"idVendor", c"idProduct", c"bcdDevice"] {
        descriptors.extend(two(name));
    }
    let count = number(c"bNumConfigurations") as u8;
    for name in [c"iManufacturer", c"iProduct", c"iSerialNumber"] {
        descriptors.push(number(name) as u8);
    }
    descriptors.push(count);
    // One that the administrator has taken is only for programs of his.
    let unit = Unit::device(entry).ok();
    let configurations = (0..count).filter_map(|i| unit.as_ref()?.configuration(i));
    descriptors.extend(configurations.flatten());
    let text = |name, other| entry.text(name).or_else(|| entry.text(other));
    let mut device = UsbDevice {
        bus: ((location >> 24) as u8).saturating_add(1),
        // The first one of each bus is the computer itself in Linux.
        address: (entry.number(c"USB Address")? as u8).saturating_add(1),
        ports,
        speed: match number(c"Device Speed") {
            0 => 1,
            1 => 2,
            2 => 3,
            3 => 5,
            _ => 6,
        },
        descriptors,
        configuration: number(c"kUSBCurrentConfiguration") as u8,
        texts: [
            text(c"USB Vendor Name", c"kUSBVendorString"),
            text(c"USB Product Name", c"kUSBProductString"),
            text(c"USB Serial Number", c"kUSBSerialNumberString"),
        ],
        parts: Vec::new(),
        nodes: Vec::new(),
    };
    device.parts = match unit {
        Some(_) => parts(entry, &device),
        None => vec![UsbPart {
            first: 0,
            count: u8::MAX,
            driver: "the administrator".into(),
            way: UsbWay::Taken,
        }],
    };
    Some(device)
}

/// Those that hang from it, however far.
fn all_below(entry: &Entry) -> Vec<Entry> {
    let mut all = Vec::new();
    for one in entry.below() {
        all.extend(all_below(&one));
        all.push(one);
    }
    all
}

fn parts(entry: &Entry, device: &UsbDevice) -> Vec<UsbPart> {
    let below = entry.below();
    let interfaces = below.iter().filter(|e| e.is_a(c"IOUSBHostInterface"));
    let mut all: Vec<_> = interfaces.filter_map(part).collect();
    all.sort_by_key(|p| p.first);
    if all.is_empty() {
        // Somebody has the device whole, or nobody has given it a configuration.
        let (driver, way) = who(entry);
        all.push(UsbPart {
            first: 0,
            count: device.interfaces().len() as u8,
            driver,
            way: way.unwrap_or(UsbWay::Taken),
        });
    }
    all
}

fn part(interface: &Entry) -> Option<UsbPart> {
    let (driver, way) = who(interface);
    let free = || UsbWay::Whole(interface.id().to_string());
    Some(UsbPart {
        first: interface.number(c"bInterfaceNumber")? as u8,
        count: 1,
        way: way.unwrap_or_else(free),
        driver,
    })
}

/// Who takes care of something, and how it lets programs use it. Nothing if nobody does.
fn who(entry: &Entry) -> (String, Option<UsbWay>) {
    let all = all_below(entry);
    // Programs that look at it are also there.
    let is_driver = |e: &&Entry| !e.class().ends_with("UserClient");
    let own = entry.below();
    let Some(driver) = own.iter().find(is_driver) else {
        return (String::new(), None);
    };
    let port = all.iter().find_map(|e| e.text(c"IOCalloutDevice"));
    let reports = all.iter().filter(|e| e.is_a(c"IOHIDDevice"));
    let reports: Vec<_> = reports.filter_map(collection).collect();
    let way = match port {
        Some(port) => UsbWay::Serial(port),
        None if !reports.is_empty() => UsbWay::Reports(reports),
        None => UsbWay::Taken,
    };
    (driver.class(), Some(way))
}

fn collection(entry: &Entry) -> Option<UsbReports> {
    /// The page of the things of a desk, and in it the mouse, the keyboard and the numbers.
    const DESK: u64 = 1;
    const WRITES: [u64; 3] = [2, 6, 7];
    let descriptor = entry.bytes(c"ReportDescriptor")?;
    let numbers = numbers(&descriptor);
    let is_numbered = numbers.iter().any(|n| !n.is_empty());
    let names = [
        c"MaxInputReportSize",
        c"MaxOutputReportSize",
        c"MaxFeatureReportSize",
    ];
    let sizes = names.map(|name| match entry.number(name).unwrap_or(0) as u16 {
        0 => 0,
        // With the number, which macOS only counts if there is one.
        size => size + u16::from(!is_numbered),
    });
    let use_of = |name| entry.number(name).unwrap_or(0);
    let is_own = use_of(c"PrimaryUsagePage") == DESK && WRITES.contains(&use_of(c"PrimaryUsage"));
    Some(UsbReports {
        path: entry.id().to_string(),
        sizes,
        numbers,
        descriptor,
        is_free: !is_own || may_listen(),
    })
}

/// The numbers of the reports of each kind that a descriptor tells of.
fn numbers(mut from: &[u8]) -> [Vec<u8>; 3] {
    let mut all = [const { Vec::new() }; 3];
    let mut now = None;
    while let Some((&item, rest)) = from.split_first() {
        // The size of what follows, and what it is. The long ones tell it after.
        let size = match (item, rest.first()) {
            (0xfe, Some(size)) => usize::from(*size) + 2,
            _ => [0, 1, 2, 4][usize::from(item & 3)],
        };
        let kind = match item & 0xfc {
            0x84 => {
                now = rest.first().copied();
                None
            }
            0x80 => Some(0),
            0x90 => Some(1),
            0xb0 => Some(2),
            _ => None,
        };
        if let (Some(kind), Some(number)) = (kind, now)
            && !all[kind].contains(&number)
        {
            all[kind].push(number);
        }
        from = rest.get(size..).unwrap_or_default();
    }
    all
}

/// Takes a device from the drivers of macOS, for programs to have all of it, or gives it back. Only
/// the administrator can do it. It never needs the computer to start again.
pub fn change(which: &UsbDevice, take: bool) -> Result<bool> {
    /// `kUSBReEnumerateReleaseDeviceMask`, `kUSBReEnumerateCaptureDeviceMask`
    const HOW: [u32; 2] = [1 << 29, 1 << 30];
    const NOT_ALLOWED: [i32; 2] = [0xe000_02c1_u32 as i32, 0xe000_02e2_u32 as i32];
    let entries = Entry::all(DEVICES);
    let is_it = |e: &&Entry| device(e).is_some_and(|d| d.place() == which.place());
    let entry = entries.iter().find(is_it).ok_or(ErrorKind::NotFound)?;
    let told = |error: i32| match error {
        0 => Ok(()),
        error if NOT_ALLOWED.contains(&error) => Err(Error::from(ErrorKind::PermissionDenied)),
        error => Err(Error::other(format!("macOS says {error:#x}"))),
    };
    let unit = Unit::device(entry).or_else(|e| told(e).and(Err(ErrorKind::NotFound.into())))?;
    // SAFETY: `USBDeviceOpenSeize`, `USBDeviceReEnumerate` and `USBDeviceClose`.
    unsafe {
        // The drivers of its interfaces do not have it open, and those of the device leave it.
        let open = unit_call!(unit, 25);
        let done = unit_call!(unit, 33, HOW[usize::from(take)] => u32);
        if open == 0 {
            unit_call!(unit, 5);
        }
        told(done)?;
    }
    drop(unit);
    // It goes away, and comes back with the others.
    let is_back = || {
        let all = list();
        let found = all.iter().find(|d| d.place() == which.place());
        let is_free = |p: &UsbPart| matches!(p.way, UsbWay::Whole(_));
        found.is_some_and(|d| d.parts.iter().all(is_free) == take)
    };
    let start = Instant::now();
    while !is_back() {
        if start.elapsed() > PATIENCE {
            return Err(Error::other("macOS has not changed who has it"));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(false)
}

/// Tells each time that something changes.
pub fn watch(tell: Sender<()>) {
    // The drivers come some time after the device.
    let look = || -> Vec<u64> {
        let all = Entry::all(DEVICES);
        let below = all.iter().flat_map(all_below);
        let all = below.map(|e| e.id()).chain(all.iter().map(Entry::id));
        all.collect()
    };
    let mut last = look();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(OFTEN);
            let now = look();
            if now != last {
                last = now;
                if tell.send(()).is_err() {
                    return;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::numbers;

    #[test]
    fn descriptors_tell_the_numbers_of_their_reports() {
        // One with 1 and 2 to read, and 2 that is kept.
        let some = [
            0x05, 1, 0x85, 1, 0x95, 1, 0x81, 2, 0x81, 1, 0x85, 2, 0x81, 2, 0xb1, 2, 0xc0,
        ];
        assert_eq!(numbers(&some), [vec![1, 2], vec![], vec![2]]);
        assert_eq!(
            numbers(&[0x81, 2, 0x91, 2]),
            [const { Vec::<u8>::new() }; 3]
        );
        for size in 0..some.len() {
            let _ = numbers(&some[..size]);
        }
    }
}
