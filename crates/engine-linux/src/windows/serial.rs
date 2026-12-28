//! Serial ports of Windows.

use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Devices::Communication::{
    CLRBREAK, CLRDTR, CLRRTS, COMMTIMEOUTS, DCB, EscapeCommFunction, GetCommModemStatus,
    GetCommState, MS_CTS_ON, MS_DSR_ON, MS_RING_ON, MS_RLSD_ON, SETBREAK, SETDTR, SETRTS,
    SetCommState, SetCommTimeouts, SetupComm,
};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_IO_PENDING, GetLastError, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::CreateEventW;

use super::{sent, take, tell};
use crate::errno::Errno;
use crate::host::Watch;
use crate::serial::{CARRIER, MAY_SEND, READY, RING, SENDS, THERE, Way};
use crate::tree::Device;
use crate::wire::{self, Want};

/// How often to look at the wires when nothing comes.
const OFTEN: u32 = 50;
/// How long to wait for the last bytes to go.
const PATIENCE: Duration = Duration::from_secs(5);

struct Line {
    file: HANDLE,
    over: AtomicBool,
}

// SAFETY: the handle is good in any thread, and it is closed when nobody has this any more.
unsafe impl Send for Line {}
// SAFETY: as above.
unsafe impl Sync for Line {}

impl Drop for Line {
    fn drop(&mut self) {
        // SAFETY: nobody else has it.
        unsafe { CloseHandle(self.file) };
    }
}

/// An event for the thread that reads or writes.
struct Event(HANDLE);

impl Event {
    fn new() -> Self {
        // SAFETY: a new one without a name.
        Self(unsafe { CreateEventW(null(), 1, 0, null()) })
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        // SAFETY: nobody else has it.
        unsafe { CloseHandle(self.0) };
    }
}

impl Line {
    /// Does something that goes on by itself, and waits for it. Returns how many bytes.
    fn wait(&self, event: &Event, ask: impl FnOnce(*mut OVERLAPPED) -> i32) -> Option<usize> {
        let mut state = OVERLAPPED {
            hEvent: event.0,
            ..OVERLAPPED::default()
        };
        let mut size = 0;
        // SAFETY: the state is there until it has ended, for which this waits.
        unsafe {
            if ask(&mut state) == 0 && GetLastError() != ERROR_IO_PENDING {
                return None;
            }
            (GetOverlappedResult(self.file, &state, &mut size, 1) != 0).then_some(size as usize)
        }
    }

    fn wires(&self) -> Option<u32> {
        let mut wires = 0;
        // SAFETY: where to leave a number.
        if unsafe { GetCommModemStatus(self.file, &mut wires) } == 0 {
            return None;
        }
        let all = [
            (MS_CTS_ON, MAY_SEND),
            (MS_DSR_ON, THERE),
            (MS_RING_ON, RING),
            (MS_RLSD_ON, CARRIER),
        ];
        let on = all.iter().filter(|(theirs, _)| wires & theirs != 0);
        Some(on.fold(0, |all, (_, ours)| all | ours))
    }

    /// Has the container what comes.
    fn read(&self, device: Device) {
        let event = Event::new();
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
            let (to, room) = (buffer.as_mut_ptr(), room.min(buffer.len()) as u32);
            // SAFETY: the place has at least that size.
            let ask = |state| unsafe { ReadFile(self.file, to, room, null_mut(), state) };
            match self.wait(&event, ask) {
                Some(size) => came = size,
                // Taken away, or closing. The first one is told in another way.
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    /// Sends what programs write.
    fn write(&self, device: Device) {
        let (event, watch) = (Event::new(), Watch::new());
        while let Some(bytes) = take(&watch, device, || self.over.load(Ordering::Relaxed)) {
            let mut left = bytes.as_slice();
            while !left.is_empty() {
                let (from, size) = (left.as_ptr(), left.len() as u32);
                // SAFETY: the bytes are there until it ends.
                let ask = |state| unsafe { WriteFile(self.file, from, size, null_mut(), state) };
                match self.wait(&event, ask) {
                    Some(size) if size > 0 => left = &left[size..],
                    _ => break,
                }
            }
            sent(device);
        }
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
        let given: Result<usize, Errno> = wire::ask(&Want::Port(name.into()));
        let line = Line {
            file: given? as HANDLE,
            over: AtomicBool::new(false),
        };
        // To read what there is, or to wait for something for a while.
        let times = COMMTIMEOUTS {
            ReadIntervalTimeout: u32::MAX,
            ReadTotalTimeoutMultiplier: u32::MAX,
            ReadTotalTimeoutConstant: OFTEN,
            ..COMMTIMEOUTS::default()
        };
        // SAFETY: the structure is as it has to be.
        let good = unsafe {
            SetupComm(line.file, 64 << 10, 64 << 10);
            SetCommTimeouts(line.file, &times)
        };
        if good == 0 {
            return Err(Errno::IO);
        }
        let line = Arc::new(line);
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

    fn escape(&self, what: u32) {
        // SAFETY: takes a number.
        unsafe { EscapeCommFunction(self.line.file, what) };
    }

    /// Holds these wires, and not the others.
    pub fn hold(&self, wires: u32) {
        self.escape(if wires & READY != 0 { SETDTR } else { CLRDTR });
        self.escape(if wires & SENDS != 0 { SETRTS } else { CLRRTS });
    }

    /// Sends nothing, or lets it send again.
    pub fn pause(&self, on: bool) {
        self.escape(if on { SETBREAK } else { CLRBREAK });
    }

    /// Lets others have it, once all has gone.
    pub fn close(self) {
        self.line.over.store(true, Ordering::Relaxed);
        let start = Instant::now();
        // Wakes the one that waits for something to send.
        sent_nothing();
        while !self.writer.is_finished() && start.elapsed() < PATIENCE {
            std::thread::sleep(Duration::from_millis(1));
        }
        while !self.writer.is_finished() || !self.reader.is_finished() {
            // SAFETY: stops all that goes on with the port.
            unsafe { CancelIoEx(self.line.file, null()) };
            std::thread::sleep(Duration::from_millis(1));
        }
        self.hold(0);
    }
}

fn sent_nothing() {
    crate::shared::kernel(|k| k.wake(&[crate::kernel::Key::Ports]));
}

fn set(line: &Line, way: Way) -> Result<(), Errno> {
    // What `DCB` has in its bits.
    const BINARY: u32 = 1;
    const PARITY: u32 = 2;
    const WAITS_FOR_WIRE: u32 = 4;
    const READY_ON: u32 = 1 << 4;
    const SENDS_ON: u32 = 1 << 12;
    const SENDS_BY_ITSELF: u32 = 2 << 12;
    let mut all = DCB {
        DCBlength: size_of::<DCB>() as u32,
        ..DCB::default()
    };
    // SAFETY: the structure has its size.
    if unsafe { GetCommState(line.file, &mut all) } == 0 {
        return Err(Errno::IO);
    }
    let mut bits = BINARY | READY_ON;
    if way.parity != 0 {
        bits |= PARITY;
    }
    bits |= match way.by_wires {
        true => WAITS_FOR_WIRE | SENDS_BY_ITSELF,
        false => SENDS_ON,
    };
    all._bitfield = bits;
    all.BaudRate = way.speed;
    all.ByteSize = way.bits;
    all.Parity = way.parity;
    all.StopBits = if way.two_stops { 2 } else { 0 };
    // SAFETY: as above.
    match unsafe { SetCommState(line.file, &all) } {
        0 => Err(Errno::INVAL),
        _ => Ok(()),
    }
}
