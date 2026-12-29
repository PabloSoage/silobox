//! All that goes through the buses of USB and of Bluetooth, as the kernel gives it to who may listen.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use silobox_audit::{Asks, Record};

use super::names::both;

/// How long something waits, for the program to be known to have opened that device.
const WAIT: Duration = Duration::from_millis(1500);
/// The most bytes that wait.
const MOST: usize = 64 << 20;
/// The most of each thing that goes through.
const LARGEST: usize = 256 << 10;
/// The head of what `usbmon` gives.
const HEAD: usize = 64;

/// Something that went through USB.
struct Moved {
    came: Instant,
    head: [u8; HEAD],
    bytes: Vec<u8>,
}

/// USB, of which only what goes to the devices that the program opens is told.
pub struct Usb {
    file: Option<File>,
    /// By their bus and their number in it.
    open: HashMap<(u16, u8), u32>,
    waiting: VecDeque<Moved>,
    held: usize,
}

impl Usb {
    /// Nothing is lost if there is no USB.
    pub fn listen() -> Self {
        const DEVICE: &str = "/dev/usbmon0";
        const RING: (u32, libc::c_ulong) = (0x9204, 1200 << 10);
        let has_any = fs::read_dir("/sys/bus/usb/devices").is_ok_and(|mut d| d.next().is_some());
        if has_any && !PathBuf::from(DEVICE).exists() {
            let _ = std::process::Command::new("modprobe")
                .args(["-q", "usbmon"])
                .status();
            // Its file comes a bit later.
            for _ in 0..20 {
                if PathBuf::from(DEVICE).exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(DEVICE)
            .ok();
        if let Some(file) = &file {
            // SAFETY: takes a number. With the size that it had it works too.
            unsafe { libc::ioctl(file.as_raw_fd(), RING.0 as _, RING.1) };
        }
        Self {
            file,
            open: HashMap::new(),
            waiting: VecDeque::new(),
            held: 0,
        }
    }

    /// The program has opened a device: if it is of USB, all that goes to it is told from now on. Gives why it
    /// cannot be.
    pub fn opened(
        &mut self,
        device: u32,
        is_block: bool,
        said: &mut Vec<(u64, Record, Vec<u8>)>,
        time: u64,
    ) -> Option<&'static str> {
        let place = place(device, is_block)?;
        if self.open.contains_key(&place) {
            return None;
        }
        let number = self.open.len() as u32 + 1;
        self.open.insert(place, number);
        let all = silobox_host::usb::list();
        let found = all
            .into_iter()
            .find(|d| (u16::from(d.bus), d.address) == place)?;
        said.push((time, Record::Device(number, Box::new(found)), Vec::new()));
        self.file
            .is_none()
            .then_some("what goes through USB cannot be seen, as this Linux does not have usbmon")
    }

    /// Takes what has gone through, and tells what is of the program.
    pub fn ready(&mut self, is_last: bool, said: &mut Vec<(u64, Record, Vec<u8>)>) {
        while let Some((head, bytes)) = self.file.as_ref().and_then(next) {
            if self.held < MOST {
                self.held += bytes.len();
                self.waiting.push_back(Moved {
                    came: Instant::now(),
                    head,
                    bytes,
                });
            }
        }
        while let Some(one) = self.waiting.front() {
            if !is_last && one.came.elapsed() < WAIT {
                break;
            }
            let Some(one) = self.waiting.pop_front() else {
                break;
            };
            self.held -= one.bytes.len();
            let bus = u16::from_ne_bytes([one.head[12], one.head[13]]);
            if let Some(&device) = self.open.get(&(bus, one.head[11])) {
                said.extend(understand(device, &one.head, one.bytes));
            }
        }
    }
}

/// One thing, if there is any.
fn next(file: &File) -> Option<([u8; HEAD], Vec<u8>)> {
    /// `struct mon_bin_get`.
    #[repr(C)]
    struct Get {
        head: *mut u8,
        data: *mut u8,
        size: usize,
    }
    const GET: u32 = 0x4018_920a;
    let mut head = [0; HEAD];
    let mut bytes = vec![0; LARGEST];
    let mut get = Get {
        head: head.as_mut_ptr(),
        data: bytes.as_mut_ptr(),
        size: LARGEST,
    };
    // SAFETY: both places have the size that is said, and outlive the call.
    if unsafe { libc::ioctl(file.as_raw_fd(), GET as _, &raw mut get) } < 0 {
        return None;
    }
    let size = u32::from_ne_bytes(*head[36..].first_chunk()?) as usize;
    bytes.truncate(size);
    Some((head, bytes))
}

fn understand(device: u32, head: &[u8; HEAD], bytes: Vec<u8>) -> Option<(u64, Record, Vec<u8>)> {
    let four = |at: usize| {
        head[at..]
            .first_chunk()
            .map_or(0, |b| i32::from_ne_bytes(*b))
    };
    let eight = |at: usize| {
        head[at..]
            .first_chunk()
            .map_or(0, |b| u64::from_ne_bytes(*b))
    };
    let time = eight(16) * 1_000_000 + four(24) as u64;
    let id = eight(0);
    let record = match head[8] {
        b'S' => {
            let end = head[10];
            let what = match head[9] {
                2 if head[14] == 0 => Asks::Control(*head[40..].first_chunk()?),
                0 => Asks::Timed(end),
                _ => Asks::Pipe(end),
            };
            Record::Asks(device, id, what)
        }
        // How it could not be asked, or how it ended.
        b'E' | b'C' => Record::Answers(id, four(28), four(32) as usize),
        _ => return None,
    };
    Some((time, record, bytes))
}

/// The bus and the number of the device of USB behind a file of `/dev`.
fn place(device: u32, is_block: bool) -> Option<(u16, u8)> {
    let (major, minor) = both(device);
    const DEVICES: u32 = 189;
    if major == DEVICES && !is_block {
        return Some(((minor / 128 + 1) as u16, (minor % 128 + 1) as u8));
    }
    let kind = if is_block { "block" } else { "char" };
    let at = fs::canonicalize(format!("/sys/dev/{kind}/{major}:{minor}")).ok()?;
    at.ancestors().find_map(|at| {
        let one = |name: &str| fs::read_to_string(at.join(name)).ok();
        let (bus, number) = (one("busnum")?, one("devnum")?);
        Some((bus.trim().parse().ok()?, number.trim().parse().ok()?))
    })
}

/// Bluetooth, of the whole computer: who asks for each thing is not known.
pub struct Radio(Option<OwnedFd>);

impl Radio {
    /// Only if there is an adapter, as asking for it would load its drivers.
    pub fn listen() -> Self {
        let has_any = fs::read_dir("/sys/class/bluetooth").is_ok_and(|mut d| d.next().is_some());
        Self(has_any.then(|| Self::open().ok()).flatten())
    }

    fn open() -> io::Result<OwnedFd> {
        const FAMILY: libc::c_int = 31;
        const HCI: libc::c_int = 1;
        /// The family, no adapter alone, and the channel of who only listens.
        const WHERE: [u16; 3] = [31, 0xffff, 2];
        // SAFETY: takes numbers.
        let fd = unsafe {
            let how = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
            libc::socket(FAMILY, how, HCI)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just opened.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: the address has that size.
        let done = unsafe { libc::bind(fd, WHERE.as_ptr().cast(), size_of_val(&WHERE) as u32) };
        if done < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(socket)
    }

    /// What has gone through.
    pub fn ready(&self, time: u64, said: &mut Vec<(u64, Record, Vec<u8>)>) {
        let Some(socket) = &self.0 else {
            return;
        };
        let mut room = vec![0; 1 << 16];
        loop {
            // SAFETY: there is so much room.
            let size =
                unsafe { libc::recv(socket.as_raw_fd(), room.as_mut_ptr().cast(), room.len(), 0) };
            let Some(bytes) = usize::try_from(size).ok().and_then(|size| room.get(..size)) else {
                return;
            };
            said.extend(packet(bytes).map(|(goes, bytes)| (time, Record::Radio(goes), bytes)));
        }
    }
}

/// A packet as others write it, starting with its kind, and whether it goes out.
fn packet(bytes: &[u8]) -> Option<(bool, Vec<u8>)> {
    let (goes, kind) = match u16::from_le_bytes(*bytes.first_chunk()?) {
        2 => (true, 1),
        3 => (false, 4),
        4 => (true, 2),
        5 => (false, 2),
        6 => (true, 3),
        7 => (false, 3),
        18 => (true, 5),
        19 => (false, 5),
        _ => return None,
    };
    Some((goes, [&[kind], bytes.get(6..)?].concat()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_goes_through_usb_is_understood() {
        let mut head = [0; HEAD];
        head[0] = 7;
        (head[8], head[9]) = (b'S', 2);
        head[16] = 2;
        head[40..48].copy_from_slice(&[0x40, 9, 1, 0, 0, 0, 0, 0]);
        let (time, record, _) = understand(3, &head, vec![]).unwrap();
        assert_eq!(time, 2_000_000);
        assert!(matches!(
            record,
            Record::Asks(3, 7, Asks::Control([0x40, 9, ..]))
        ));
        (head[8], head[32]) = (b'C', 5);
        head[28..32].copy_from_slice(&(-32_i32).to_ne_bytes());
        let (_, record, _) = understand(3, &head, vec![]).unwrap();
        assert!(matches!(record, Record::Answers(7, -32, 5)));
    }

    #[test]
    fn packets_of_bluetooth_have_their_kind() {
        assert_eq!(
            packet(&[2, 0, 0, 0, 3, 0, 9, 8, 0]),
            Some((true, vec![1, 9, 8, 0]))
        );
        assert_eq!(packet(&[9, 0, 0, 0, 0, 0]), None);
        assert_eq!(packet(&[2, 0, 0]), None);
    }
}
