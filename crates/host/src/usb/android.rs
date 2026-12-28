//! The devices of USB, as Android tells of them to the application, that tells this.

use std::io::{self, Read, Write};
use std::os::android::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::sync::mpsc::Sender;
use std::time::Duration;

use serde::Deserialize;
use silobox_common::{UsbDevice, UsbPart, UsbWay, split};

/// Where the application answers. Android does not let others be reached in this way.
const NAME: &str = "dev.silobox.usb";
/// How often to look whether something has changed.
const OFTEN: Duration = Duration::from_millis(500);

#[derive(Deserialize)]
struct Told {
    /// Its file, that only the application can open.
    name: String,
    texts: [Option<String>; 3],
    /// In base 64.
    descriptors: String,
}

/// All that are plugged in.
pub fn list() -> Vec<UsbDevice> {
    let told = ask().unwrap_or_default();
    let mut all: Vec<_> = told.into_iter().filter_map(device).collect();
    all.sort_by_key(|d| (d.bus, d.address));
    all
}

/// Has Android ask the user for a device, if it has not done it before, and waits for the answer.
/// Tells whether it can be used, and then more is known of it.
pub fn ask_for(device: &UsbDevice) -> bool {
    let file = format!("/dev/bus/usb/{:03}/{:03}", device.bus, device.address);
    let answer = || -> io::Result<u8> {
        let mut line = UnixStream::connect_addr(&SocketAddr::from_abstract_name(NAME)?)?;
        line.write_all(format!("open {file}\n").as_bytes())?;
        // The file that comes with it goes away here.
        let mut answer = [0];
        line.read_exact(&mut answer)?;
        Ok(answer[0])
    };
    answer().is_ok_and(|a| a == b'y')
}

fn ask() -> io::Result<Vec<Told>> {
    let mut line = UnixStream::connect_addr(&SocketAddr::from_abstract_name(NAME)?)?;
    line.write_all(b"list\n")?;
    let mut text = String::new();
    line.read_to_string(&mut text)?;
    Ok(serde_json::from_str(&text)?)
}

fn device(told: Told) -> Option<UsbDevice> {
    let numbers = told.name.strip_prefix("/dev/bus/usb/")?;
    let (bus, address) = numbers.split_once('/')?;
    let (bus, address) = (bus.parse().ok()?, address.parse().ok()?);
    let mut device = UsbDevice {
        bus,
        address,
        // Android does not say where it is plugged in.
        ports: vec![address],
        speed: 2,
        descriptors: bytes(&told.descriptors)?,
        configuration: 0,
        texts: told.texts,
        parts: Vec::new(),
        nodes: Vec::new(),
    };
    let current = device.current();
    let configuration = current.first().and_then(|c| c.get(5)).copied();
    // Nor how fast it goes, but the size of the packets does.
    let bulk = device.configurations().into_iter().flat_map(split);
    let bulk = bulk.filter(|d| d.len() >= 7 && d[1] == 5 && d[3] & 3 == 2);
    let largest = bulk.map(|d| u16::from_le_bytes([d[4], d[5]])).max();
    let parts = device.interfaces().into_iter().map(|interface| UsbPart {
        first: interface[2],
        count: 1,
        driver: String::new(),
        way: UsbWay::Whole(told.name.clone()),
    });
    let parts = parts.collect();
    (device.parts, device.configuration) = (parts, configuration.unwrap_or(1));
    device.speed = match largest {
        Some(1024..) => 5,
        Some(512..) => 3,
        _ => 2,
    };
    Some(device)
}

fn bytes(text: &str) -> Option<Vec<u8>> {
    let mut all = Vec::with_capacity(text.len() / 4 * 3);
    let (mut held, mut count) = (0_u32, 0);
    for c in text.trim_end_matches('=').bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        held = held << 6 | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            all.push((held >> count) as u8);
        }
    }
    Some(all)
}

/// Tells each time that something changes.
pub fn watch(tell: Sender<()>) {
    let mut last = list();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(OFTEN);
            let now = list();
            if now != last {
                last = now;
                if tell.send(()).is_err() {
                    return;
                }
            }
        }
    });
}
