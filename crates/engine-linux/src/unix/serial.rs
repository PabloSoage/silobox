//! Serial ports of macOS.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::{sent, take, tell};
use crate::errno::Errno;
use crate::host::Watch;
use crate::kernel::Key;
use crate::serial::{CARRIER, MAY_SEND, READY, RING, SENDS, THERE, Way};
use crate::shared::kernel;
use crate::tree::Device;
use crate::wire::{self, Want};

/// How often to look at the wires when nothing comes, in milliseconds.
const OFTEN: i32 = 50;
/// How long to wait for the last bytes to go.
const PATIENCE: Duration = Duration::from_secs(5);

struct Line {
    file: File,
    over: AtomicBool,
    /// It does not wait any more for the last bytes.
    hurry: AtomicBool,
}

impl Line {
    fn wires(&self) -> Option<u32> {
        let mut wires: libc::c_int = 0;
        // SAFETY: where to leave a number.
        if unsafe { libc::ioctl(self.file.as_raw_fd(), libc::TIOCMGET, &mut wires) } != 0 {
            return None;
        }
        let all = [
            (libc::TIOCM_CTS, MAY_SEND),
            (libc::TIOCM_DSR, THERE),
            (libc::TIOCM_RI, RING),
            (libc::TIOCM_CD, CARRIER),
        ];
        let on = all.iter().filter(|(theirs, _)| wires & theirs != 0);
        Some(on.fold(0, |all, (_, ours)| all | ours))
    }

    /// Waits for a while for something to read, or for room.
    fn wait(&self, events: i16) {
        let mut one = libc::pollfd {
            fd: self.file.as_raw_fd(),
            events,
            revents: 0,
        };
        // SAFETY: one, as it says.
        unsafe { libc::poll(&mut one, 1, OFTEN) };
        if one.revents & !events != 0 {
            // Taken away: it would tell it at once each time.
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Has the container what comes.
    fn read(&self, device: Device) {
        let mut buffer = vec![0_u8; 4096];
        let mut known = None;
        let mut came = 0;
        while !self.over.load(Ordering::Relaxed) {
            let wires = self.wires();
            // How much more fits.
            let Some(room) = tell(device, &buffer[..came], wires.filter(|_| wires != known)) else {
                return;
            };
            known = wires;
            came = 0;
            if room == 0 {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            let room = room.min(buffer.len());
            match (&self.file).read(&mut buffer[..room]) {
                Ok(0) | Err(_) => self.wait(libc::POLLIN),
                Ok(size) => came = size,
            }
        }
    }

    /// Sends what programs write.
    fn write(&self, device: Device) {
        let watch = Watch::new();
        while let Some(bytes) = take(&watch, device, || self.over.load(Ordering::Relaxed)) {
            let mut left = bytes.as_slice();
            while !left.is_empty() && !self.hurry.load(Ordering::Relaxed) {
                match (&self.file).write(left) {
                    Ok(size) => left = &left[size..],
                    Err(e) if e.kind() == ErrorKind::WouldBlock => self.wait(libc::POLLOUT),
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            // What is still in the port has not gone.
            while !self.hurry.load(Ordering::Relaxed) && self.is_sending() {
                std::thread::sleep(Duration::from_millis(1));
            }
            sent(device);
        }
    }

    fn is_sending(&self) -> bool {
        let mut left: libc::c_int = 0;
        // SAFETY: where to leave a number.
        let done = unsafe { libc::ioctl(self.file.as_raw_fd(), libc::TIOCOUTQ, &mut left) };
        done == 0 && left > 0
    }
}

/// A port that is open.
pub struct Port {
    line: Arc<Line>,
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
}

impl Port {
    /// Opens it.
    pub fn open(device: Device, name: &str, way: Way) -> Result<Self, Errno> {
        let line = Arc::new(Line {
            file: wire::ask_file(&Want::Port(name.into()))?,
            over: AtomicBool::new(false),
            hurry: AtomicBool::new(false),
        });
        // Some do not take all the ways. They have the one that they had.
        let _ = set(&line, way);
        let reader = std::thread::spawn({
            let line = line.clone();
            move || line.read(device)
        });
        let writer = std::thread::spawn({
            let line = line.clone();
            move || line.write(device)
        });
        let port = Self {
            line,
            reader,
            writer,
        };
        port.hold(READY | SENDS);
        Ok(port)
    }

    /// Changes how the bytes go.
    pub fn set(&self, way: Way) {
        if way.speed == 0 {
            return self.hold(0);
        }
        let _ = set(&self.line, way);
    }

    /// Holds these wires, and not the others.
    pub fn hold(&self, wires: u32) {
        for (ours, theirs) in [(READY, libc::TIOCM_DTR), (SENDS, libc::TIOCM_RTS)] {
            let how = match wires & ours {
                0 => libc::TIOCMBIC,
                _ => libc::TIOCMBIS,
            };
            // SAFETY: takes where a number is.
            unsafe { libc::ioctl(self.line.file.as_raw_fd(), how, &theirs) };
        }
    }

    /// Sends nothing, or lets it send again.
    pub fn pause(&self, on: bool) {
        let how = if on { libc::TIOCSBRK } else { libc::TIOCCBRK };
        // SAFETY: takes nothing more.
        unsafe { libc::ioctl(self.line.file.as_raw_fd(), how as _) };
    }

    /// Lets others have it, once all has gone.
    pub fn close(self) {
        self.line.over.store(true, Ordering::Relaxed);
        let start = Instant::now();
        // Wakes the one that waits for something to send.
        kernel(|k| k.wake(&[Key::Ports]));
        while !self.writer.is_finished() {
            if start.elapsed() > PATIENCE {
                self.line.hurry.store(true, Ordering::Relaxed);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        // It does not wait for long.
        while !self.reader.is_finished() {
            std::thread::sleep(Duration::from_millis(1));
        }
        self.hold(0);
        // SAFETY: nobody uses it any more. What has not gone would keep it from closing.
        unsafe { libc::tcflush(self.line.file.as_raw_fd(), libc::TCIOFLUSH) };
    }
}

fn set(line: &Line, way: Way) -> Result<(), Errno> {
    let file = line.file.as_raw_fd();
    // SAFETY: the structures are of the kinds that each one takes.
    unsafe {
        let mut all: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(file, &mut all) != 0 {
            return Err(Errno::IO);
        }
        libc::cfmakeraw(&mut all);
        let size = match way.bits {
            5 => libc::CS5,
            6 => libc::CS6,
            7 => libc::CS7,
            _ => libc::CS8,
        };
        let mut bits = size | libc::CREAD | libc::CLOCAL;
        for (is_it, bit) in [
            // Mark and space are not in macOS.
            (matches!(way.parity, 1 | 2), libc::PARENB),
            (way.parity == 1, libc::PARODD),
            (way.two_stops, libc::CSTOPB),
            (way.by_wires, libc::CRTSCTS),
        ] {
            if is_it {
                bits |= bit;
            }
        }
        all.c_cflag = bits;
        all.c_cc[libc::VMIN] = 0;
        all.c_cc[libc::VTIME] = 0;
        // It does not take the strange ones here.
        libc::cfsetspeed(&mut all, libc::B9600);
        if libc::tcsetattr(file, libc::TCSANOW, &all) != 0 {
            return Err(Errno::INVAL);
        }
    }
    set_speed(file, way.speed)
}

/// Any number, and not only the ones that have a name.
#[cfg(target_os = "macos")]
fn set_speed(file: i32, speed: u32) -> Result<(), Errno> {
    /// `IOSSIOSPEED`
    const SPEED: libc::c_ulong = 0x8008_5402;
    let speed = libc::speed_t::from(speed);
    // SAFETY: the structures are of the kinds that each one takes.
    unsafe {
        if libc::ioctl(file, SPEED, &speed) != 0 {
            let mut all: libc::termios = std::mem::zeroed();
            libc::tcgetattr(file, &mut all);
            libc::cfsetspeed(&mut all, speed);
            if libc::tcsetattr(file, libc::TCSANOW, &all) != 0 {
                return Err(Errno::INVAL);
            }
        }
    }
    Ok(())
}

/// Any number, and not only the ones that have a name.
#[cfg(not(target_os = "macos"))]
fn set_speed(file: i32, speed: u32) -> Result<(), Errno> {
    /// `TCGETS2` and `TCSETS2`, whose structure has the ways, the letters and both speeds.
    const GET: u32 = 0x802c_542a;
    const SET: u32 = 0x402c_542b;
    /// `CBAUD`, and `BOTHER` in it: the speed is the number.
    const NAMED: u32 = 0o10017;
    const OTHER: u32 = 0o10000;
    let mut all = [0_u32; 11];
    // SAFETY: the structure has that size.
    let done = unsafe {
        libc::ioctl(file, GET as _, all.as_mut_ptr()) == 0 && {
            all[2] = all[2] & !(NAMED | NAMED << 16) | OTHER;
            [all[9], all[10]] = [speed; 2];
            libc::ioctl(file, SET as _, all.as_ptr()) == 0
        }
    };
    if done { Ok(()) } else { Err(Errno::INVAL) }
}
