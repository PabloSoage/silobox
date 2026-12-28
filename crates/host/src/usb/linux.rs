//! The devices of USB, as Linux tells of them in `/sys`.

use std::fs;
use std::path::Path;
use std::sync::mpsc::Sender;
use std::time::Duration;

use silobox_common::{UsbDevice, UsbPart, UsbWay};

const DEVICES: &str = "/sys/bus/usb/devices";
/// How often to look whether something has changed.
const OFTEN: Duration = Duration::from_millis(300);

/// All that are plugged in, without the ones of the computer itself.
pub fn list() -> Vec<UsbDevice> {
    let mut all: Vec<_> = names().iter().filter_map(|name| device(name)).collect();
    all.sort_by_key(|d| (d.bus, d.ports.clone()));
    all
}

/// The devices have names as `1-4.2`; the interfaces, a colon; and the computer, `usb1`.
fn names() -> Vec<String> {
    let entries = fs::read_dir(DEVICES).into_iter().flatten().flatten();
    let names = entries.filter_map(|e| e.file_name().into_string().ok());
    names
        .filter(|n| n.contains('-') && !n.contains(':'))
        .collect()
}

fn device(name: &str) -> Option<UsbDevice> {
    let at = Path::new(DEVICES).join(name);
    let text = |file: &str| {
        let text = fs::read_to_string(at.join(file)).ok()?;
        Some(text.trim().to_owned()).filter(|t| !t.is_empty())
    };
    let (_, ports) = name.split_once('-')?;
    let mut device = UsbDevice {
        bus: text("busnum")?.parse().ok()?,
        address: text("devnum")?.parse().ok()?,
        ports: ports.split('.').filter_map(|p| p.parse().ok()).collect(),
        speed: match text("speed")?.as_str() {
            "1.5" => 1,
            "12" => 2,
            "480" => 3,
            "5000" => 5,
            _ => 6,
        },
        descriptors: fs::read(at.join("descriptors")).ok()?,
        configuration: text("bConfigurationValue")
            .and_then(|t| t.parse().ok())
            .unwrap_or(0),
        texts: ["manufacturer", "product", "serial"].map(text),
        parts: Vec::new(),
    };
    let node = format!("/dev/bus/usb/{:03}/{:03}", device.bus, device.address);
    let parts = device.interfaces().iter().map(|i| i[2]).map(|first| {
        let own = at.join(format!("{name}:{}.{first}", device.configuration));
        let driver = fs::read_link(own.join("driver")).ok();
        let driver = driver.and_then(|d| Some(d.file_name()?.to_str()?.to_owned()));
        UsbPart {
            first,
            count: 1,
            driver: driver.unwrap_or_default(),
            // Programs can take the driver of the system away.
            way: UsbWay::Whole(node.clone()),
        }
    });
    let parts = parts.collect();
    device.parts = parts;
    Some(device)
}

/// Tells each time that something changes.
pub fn watch(tell: Sender<()>) {
    // The messages of the kernel do not reach all the places where this runs, and this does.
    let look = || -> Vec<_> {
        let number = |name: &String| fs::read(Path::new(DEVICES).join(name).join("devnum")).ok();
        let mut all: Vec<_> = names().into_iter().map(|n| (number(&n), n)).collect();
        all.sort();
        all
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
