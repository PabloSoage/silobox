//! The part of the guard that uses the devices of USB, through `IOKit`.
//!
//! For each device that programs have open there are two threads: one that does what the other
//! half [asks](Ask), and one in which macOS tells what has ended.

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use silobox_common::iokit::{Entry, Unit};
use silobox_common::{UsbDevice, UsbWay, unit_call};

use crate::errno::Errno;
use crate::usb::{Do, FAILED, GONE, REFUSED, STOPPED, TAKEN, TOO_MUCH};
use crate::wire;

/// The most bytes in one go.
pub const MOST: usize = 256 << 20;
/// How long to wait for what has been stopped to end.
const PATIENCE: Duration = Duration::from_secs(2);

/// What the other half asks for. The bytes that go to the device follow each of them.
#[derive(Debug, Serialize, Deserialize)]
pub enum Ask {
    Go {
        id: u64,
        interface: u8,
        what: Do,
        size: usize,
        packets: Vec<u32>,
    },
    Stop(u64),
    Listen(u8),
}

/// What it is told. The bytes that come from the device follow each of them.
#[derive(Debug, Serialize, Deserialize)]
pub enum Told {
    End {
        id: u64,
        status: i32,
        size: usize,
        packets: Vec<(u32, i32)>,
    },
    /// A report of an interface, with its number first.
    Report(u8),
}

type Thing = *const c_void;
type Ended = extern "C" fn(*mut c_void, i32, usize);
type Came = extern "C" fn(*mut c_void, i32, Thing, u32, u32, *const u8, isize);

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFRunLoopDefaultMode: Thing;
    fn CFRelease(what: Thing);
    fn CFRunLoopGetCurrent() -> Thing;
    fn CFRunLoopRunInMode(mode: Thing, seconds: f64, one: u8) -> i32;
    fn CFRunLoopStop(run: Thing);
    fn CFRunLoopAddSource(run: Thing, source: Thing, mode: Thing);
    fn CFRunLoopRemoveSource(run: Thing, source: Thing, mode: Thing);
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOHIDDeviceCreate(how: Thing, entry: u32) -> Thing;
    fn IOHIDDeviceOpen(device: Thing, how: u32) -> i32;
    fn IOHIDDeviceClose(device: Thing, how: u32) -> i32;
    fn IOHIDDeviceScheduleWithRunLoop(device: Thing, run: Thing, mode: Thing);
    fn IOHIDDeviceUnscheduleFromRunLoop(device: Thing, run: Thing, mode: Thing);
    fn IOHIDDeviceRegisterInputReportCallback(
        device: Thing,
        to: *mut u8,
        size: isize,
        came: Option<Came>,
        what: *mut c_void,
    );
    fn IOHIDDeviceSetReport(
        device: Thing,
        kind: u32,
        id: isize,
        from: *const u8,
        size: isize,
    ) -> i32;
    fn IOHIDDeviceGetReport(
        device: Thing,
        kind: u32,
        id: isize,
        to: *mut u8,
        size: *mut isize,
    ) -> i32;
}

/// `kIOReturnAborted`
const ABORTED: i32 = 0xe000_02eb_u32 as i32;

fn hold<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An answer of macOS as Linux tells it.
fn status_of(error: i32) -> i32 {
    match error as u32 {
        0 => 0,
        0xe000_02eb => STOPPED,
        // kIOUSBPipeStalled
        0xe000_404f => REFUSED,
        // kIOUSBTransactionTimeout, kIOReturnTimeout
        0xe000_4051 | 0xe000_02d6 => -Errno::TIMEDOUT.0,
        // kIOReturnOverrun
        0xe000_02e8 => TOO_MUCH,
        // kIOReturnNoDevice, kIOReturnNotAttached, MACH_SEND_INVALID_DEST
        0xe000_02c0 | 0xe000_02d9 | 0x1000_0003 => GONE,
        // kIOReturnExclusiveAccess, kIOReturnNotPermitted, kIOReturnNotPrivileged
        0xe000_02c5 | 0xe000_02e2 | 0xe000_02c1 => TAKEN,
        _ => FAILED,
    }
}

/// `IOUSBDevRequestTO`
#[repr(C)]
#[derive(Default)]
struct Request {
    how: u8,
    what: u8,
    value: u16,
    index: u16,
    size: u16,
    bytes: usize,
    done: u32,
    no_data: u32,
    whole: u32,
}

/// `IOUSBIsocFrame`
#[repr(C)]
#[derive(Clone, Copy)]
struct Frame {
    status: i32,
    asked: u16,
    moved: u16,
}

/// What could not start, and why.
type Failed = Box<(Going, i32)>;

/// Something that macOS is doing. It has its address until it ends.
struct Going {
    host: Arc<Host>,
    id: u64,
    interface: u8,
    what: Do,
    bytes: Vec<u8>,
    frames: Vec<Frame>,
    request: Request,
    /// Somebody wants it to stop. macOS can only stop all that an end of the device does, and the
    /// others go on.
    stops: bool,
    /// Only the empty packet that goes after something, which nobody waits for.
    is_tail: bool,
}

/// An end of a device.
#[derive(Clone, Copy)]
struct Pipe {
    interface: u8,
    place: u8,
    packet: usize,
    /// Of those that have a time: how often, in eighths of a millisecond, and what is next.
    period: u64,
    next: u64,
}

struct Whole {
    unit: Unit,
    source: Thing,
}

struct Reports {
    device: Thing,
    /// Where macOS leaves each one, and what it needs to tell of it.
    room: Vec<u8>,
    about: *mut (Arc<Host>, u8),
}

#[derive(Default)]
struct State {
    whole: HashMap<u8, Whole>,
    reports: HashMap<u8, Reports>,
    pipes: HashMap<u8, Pipe>,
    going: HashMap<u64, *mut Going>,
    /// The empty packets, that have no number.
    tails: usize,
    leaving: bool,
}

/// A device that programs use.
struct Host {
    device: UsbDevice,
    to: Mutex<File>,
    state: Mutex<State>,
    ended: Condvar,
    /// The one in which macOS tells things.
    run: AtomicUsize,
    over: AtomicBool,
}

// SAFETY: what macOS gives can be used in any thread, and the addresses only with the lock.
unsafe impl Send for Host {}
// SAFETY: as above.
unsafe impl Sync for Host {}

/// Does what is asked for with a device until nobody can ask any more.
pub fn serve(device: UsbDevice, mut from: File, to: File) {
    let host = Arc::new(Host {
        device,
        to: Mutex::new(to),
        state: Mutex::default(),
        ended: Condvar::new(),
        run: AtomicUsize::new(0),
        over: AtomicBool::new(false),
    });
    let (tell, told) = channel();
    let teller = std::thread::spawn({
        let host = host.clone();
        move || {
            host.tell_all(|| {
                let _ = tell.send(());
            })
        }
    });
    if told.recv().is_ok() {
        while let Ok(ask) = wire::receive::<Ask>(&mut from, wire::FROM_INNER) {
            let Ok(bytes) = wire::receive_bytes(&mut from, MOST) else {
                break;
            };
            match ask {
                Ask::Go {
                    id,
                    interface,
                    what,
                    size,
                    packets,
                } => {
                    let mut going = Going {
                        host: host.clone(),
                        id,
                        interface,
                        what,
                        bytes,
                        frames: Vec::new(),
                        request: Request::default(),
                        stops: false,
                        is_tail: false,
                    };
                    going.bytes.resize(size.min(MOST), 0);
                    let frame = |size: &u32| Frame {
                        status: 0,
                        asked: *size as u16,
                        moved: 0,
                    };
                    going.frames = packets.iter().map(frame).collect();
                    // What it says of the parts cannot be more than what there is.
                    let whole: usize = going.frames.iter().map(|f| usize::from(f.asked)).sum();
                    match whole <= going.bytes.len() {
                        true => host.go(going),
                        false => host.fail(&going, -Errno::INVAL.0),
                    }
                }
                Ask::Stop(id) => host.stop(id),
                Ask::Listen(interface) => host.listen(interface),
            }
        }
    }
    let left = host.leave();
    host.over.store(true, Ordering::Relaxed);
    // SAFETY: it is there until the thread ends.
    unsafe { CFRunLoopStop(host.run.load(Ordering::Acquire) as Thing) };
    let _ = teller.join();
    for reports in left {
        // SAFETY: made with the device, and nobody tells anything any more.
        drop(unsafe { Box::from_raw(reports.about) });
    }
}

impl Host {
    /// Has macOS tell in this thread what ends.
    fn tell_all(&self, ready: impl FnOnce()) {
        // SAFETY: the one of this thread, and a name that is always there.
        unsafe {
            let run = CFRunLoopGetCurrent();
            self.run.store(run as usize, Ordering::Release);
            ready();
            while !self.over.load(Ordering::Relaxed) {
                /// `kCFRunLoopRunFinished`
                const NOTHING: i32 = 1;
                if CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.5, 0) == NOTHING {
                    // Nothing is open yet.
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    fn run(&self) -> Thing {
        self.run.load(Ordering::Acquire) as Thing
    }

    fn say(&self, told: &Told, bytes: &[u8]) {
        let mut to = hold(&self.to);
        // If nobody listens, the line of what is asked for ends too.
        let _ = wire::send(&mut *to, told).and_then(|()| wire::send_bytes(&mut *to, bytes));
    }

    fn fail(&self, going: &Going, status: i32) {
        let told = Told::End {
            id: going.id,
            status,
            size: 0,
            packets: Vec::new(),
        };
        self.say(&told, &[]);
    }

    fn good(&self, going: &Going) {
        self.fail(going, 0);
    }

    /// What to open for an interface.
    fn entry(&self, interface: u8) -> Result<Entry, i32> {
        let part = self.device.part_of(interface).ok_or(GONE)?;
        let id = match &self.device.parts[part].way {
            UsbWay::Whole(id) => id,
            UsbWay::Reports(all) => &all.first().ok_or(GONE)?.path,
            _ => return Err(TAKEN),
        };
        let id = id.parse().map_err(|_| GONE)?;
        Entry::of(id).ok_or(GONE)
    }

    fn is_whole(&self, interface: u8) -> bool {
        let part = self.device.part_of(interface);
        part.is_some_and(|p| matches!(self.device.parts[p].way, UsbWay::Whole(_)))
    }

    /// Opens an interface that programs can have whole, if it was not.
    fn whole<'a>(&self, state: &'a mut State, interface: u8) -> Result<&'a Unit, i32> {
        if !self.is_whole(interface) {
            return Err(TAKEN);
        }
        let is_open = state.whole.contains_key(&interface);
        if !is_open {
            let unit = Unit::interface(&self.entry(interface)?).map_err(|_| GONE)?;
            let mut source: Thing = null();
            // SAFETY: `USBInterfaceOpen` and `CreateInterfaceAsyncEventSource`, and
            // `USBInterfaceClose` if it does not go on.
            unsafe {
                let done = unit_call!(unit, 4);
                if done != 0 {
                    return Err(status_of(done));
                }
                let done = unit_call!(unit, 0, &mut source => *mut Thing);
                if done != 0 {
                    unit_call!(unit, 5);
                    return Err(status_of(done));
                }
                CFRunLoopAddSource(self.run(), source, kCFRunLoopDefaultMode);
            }
            state.whole.insert(interface, Whole { unit, source });
            self.find_pipes(state, interface);
        }
        Ok(&state.whole[&interface].unit)
    }

    /// Notes the ends that an interface has in its form.
    fn find_pipes(&self, state: &mut State, interface: u8) {
        state.pipes.retain(|_, p| p.interface != interface);
        let Some(Whole { unit, .. }) = state.whole.get(&interface) else {
            return;
        };
        let mut count = 0_u8;
        // SAFETY: `GetNumEndpoints` and `GetPipeProperties`, with where to leave each thing.
        unsafe {
            unit_call!(unit, 15, &mut count => *mut u8);
            for place in 1..=count {
                let (mut way, mut number, mut kind) = (0_u8, 0_u8, 0_u8);
                let (mut packet, mut interval) = (0_u16, 0_u8);
                let done = unit_call!(unit, 22, place => u8, &mut way => *mut u8,
                    &mut number => *mut u8, &mut kind => *mut u8, &mut packet => *mut u16,
                    &mut interval => *mut u8);
                if done != 0 {
                    continue;
                }
                let step = 1_u64 << interval.saturating_sub(1).min(15);
                let pipe = Pipe {
                    interface,
                    place,
                    packet: packet.into(),
                    period: if self.device.speed < 3 {
                        step * 8
                    } else {
                        step
                    },
                    next: 0,
                };
                state.pipes.insert(number | way << 7, pipe);
            }
        }
    }

    /// Opens an interface with reports, and has them told from then on.
    fn reports<'a>(
        self: &Arc<Self>,
        state: &'a mut State,
        interface: u8,
    ) -> Result<&'a Reports, i32> {
        let is_open = state.reports.contains_key(&interface);
        if !is_open {
            let entry = self.entry(interface)?;
            // SAFETY: the entry is good, and what is made of it is let go if it does not open. The
            // place for the reports and what tells whose they are, are there until it is closed.
            unsafe {
                let device = IOHIDDeviceCreate(null(), entry.raw());
                if device.is_null() {
                    return Err(GONE);
                }
                let done = IOHIDDeviceOpen(device, 0);
                if done != 0 {
                    CFRelease(device);
                    return Err(status_of(done));
                }
                let about = Box::into_raw(Box::new((self.clone(), interface)));
                let mut room = vec![0; 1 << 16];
                let (to, size) = (room.as_mut_ptr(), room.len() as isize);
                IOHIDDeviceRegisterInputReportCallback(device, to, size, Some(came), about.cast());
                IOHIDDeviceScheduleWithRunLoop(device, self.run(), kCFRunLoopDefaultMode);
                let reports = Reports {
                    device,
                    room,
                    about,
                };
                state.reports.insert(interface, reports);
            }
        }
        Ok(&state.reports[&interface])
    }

    fn listen(self: &Arc<Self>, interface: u8) {
        let _ = self.reports(&mut hold(&self.state), interface);
    }

    fn go(self: &Arc<Self>, going: Going) {
        let mut state = hold(&self.state);
        if let Err(failed) = self.start(&mut state, going) {
            let (going, status) = *failed;
            drop(state);
            self.fail(&going, status);
        }
    }

    fn start(self: &Arc<Self>, state: &mut State, mut going: Going) -> Result<(), Failed> {
        macro_rules! good {
            ($what:expr) => {
                match $what {
                    Ok(good) => good,
                    Err(status) => return Err(Failed::new((going, status))),
                }
            };
        }
        let interface = going.interface;
        match going.what {
            Do::Hold if self.is_whole(interface) => {
                good!(self.whole(state, interface));
                self.good(&going);
            }
            Do::Hold => {
                good!(self.reports(state, interface));
                self.good(&going);
            }
            Do::Form(form) => {
                let unit = good!(self.whole(state, interface));
                // SAFETY: `SetAlternateInterface`.
                let done = unsafe { unit_call!(unit, 18, form => u8) };
                good!(if done == 0 {
                    Ok(())
                } else {
                    Err(status_of(done))
                });
                self.find_pipes(state, interface);
                self.good(&going);
            }
            Do::Clear(pipe) => {
                good!(self.whole(state, interface));
                let place = state.pipes.get(&pipe).map(|p| p.place);
                let place = good!(place.ok_or(-Errno::NOENT.0));
                let unit = &state.whole[&interface].unit;
                // SAFETY: `ClearPipeStallBothEnds`.
                let done = unsafe { unit_call!(unit, 41, place => u8) };
                good!(if done == 0 {
                    Ok(())
                } else {
                    Err(status_of(done))
                });
                self.good(&going);
            }
            Do::Reset => {
                for &id in state.going.values() {
                    // SAFETY: while it is in the list and the lock is taken, it is there.
                    unsafe { (*id).stops = true };
                }
                for pipe in state.pipes.values() {
                    if let Some(whole) = state.whole.get(&pipe.interface) {
                        // SAFETY: `AbortPipe` and `ClearPipeStallBothEnds`.
                        unsafe {
                            unit_call!(whole.unit, 24, pipe.place => u8);
                            unit_call!(whole.unit, 41, pipe.place => u8);
                        }
                    }
                }
                self.good(&going);
            }
            Do::Control(setup) => {
                good!(self.whole(state, interface));
                going.request = Request {
                    how: setup[0],
                    what: setup[1],
                    value: u16::from_le_bytes([setup[2], setup[3]]),
                    index: u16::from_le_bytes([setup[4], setup[5]]),
                    size: going.bytes.len() as u16,
                    ..Request::default()
                };
                self.submit(state, going);
            }
            Do::Pipe(pipe, _) | Do::Stream(pipe) => {
                good!(self.whole(state, interface));
                if !state.pipes.contains_key(&pipe) {
                    return Err(Failed::new((going, -Errno::NOENT.0)));
                }
                self.submit(state, going);
            }
            Do::Tell(_) => self.report(state, going, 1, false)?,
            Do::Get(_, kind) => self.report(state, going, kind, true)?,
            Do::Set(_, kind) => self.report(state, going, kind, false)?,
        }
        Ok(())
    }

    /// Asks for a report, or sends one. The first byte is its number, or zero if they have none.
    fn report(
        self: &Arc<Self>,
        state: &mut State,
        mut going: Going,
        kind: usize,
        is_get: bool,
    ) -> Result<(), Failed> {
        let device = match self.reports(state, going.interface) {
            Ok(reports) => reports.device,
            Err(status) => return Err(Failed::new((going, status))),
        };
        let Some(&number) = going.bytes.first() else {
            return Err(Failed::new((going, -Errno::INVAL.0)));
        };
        // macOS wants the number with them only if there is one.
        let skip = usize::from(number == 0);
        let bytes = &mut going.bytes[skip..];
        let mut size = bytes.len() as isize;
        let (kind, id) = (kind as u32, isize::from(number));
        // SAFETY: the bytes are of that size, and it does not go on after it returns.
        let done = unsafe {
            match is_get {
                true => IOHIDDeviceGetReport(device, kind, id, bytes.as_mut_ptr(), &mut size),
                false => IOHIDDeviceSetReport(device, kind, id, bytes.as_ptr(), size),
            }
        };
        if done != 0 {
            return Err(Failed::new((going, status_of(done))));
        }
        let size = (size as usize + skip).min(going.bytes.len());
        let told = Told::End {
            id: going.id,
            status: 0,
            size,
            packets: Vec::new(),
        };
        self.say(&told, if is_get { &going.bytes[..size] } else { &[] });
        Ok(())
    }

    /// Has macOS do something, which is told when it ends.
    fn submit(self: &Arc<Self>, state: &mut State, going: Going) {
        let going = Box::into_raw(Box::new(going));
        // SAFETY: just made, and nobody else has it until macOS does.
        let (id, is_tail) = unsafe { ((*going).id, (*going).is_tail) };
        match is_tail {
            true => state.tails += 1,
            false => drop(state.going.insert(id, going)),
        }
        // SAFETY: as above.
        let done = unsafe { self.start_going(state, going) };
        if done != 0 {
            // In its own thread, as if it had ended.
            // SAFETY: macOS has not taken it.
            let going = unsafe { Box::from_raw(going) };
            match is_tail {
                true => state.tails -= 1,
                false => {
                    state.going.remove(&id);
                    self.fail(&going, status_of(done));
                }
            }
        }
    }

    /// # Safety
    ///
    /// What is going on has to be there until it ends, and nothing can be going on with it now.
    unsafe fn start_going(&self, state: &mut State, going: *mut Going) -> i32 {
        /// `kIOReturnNoDevice`
        const NOBODY: i32 = 0xe000_02c0_u32 as i32;
        // SAFETY: what the caller promises.
        let one = unsafe { &mut *going };
        let State { whole, pipes, .. } = state;
        let Some(Whole { unit, .. }) = whole.get(&one.interface) else {
            return NOBODY;
        };
        let (to, size) = (one.bytes.as_mut_ptr(), one.bytes.len() as u32);
        let what: *mut c_void = going.cast();
        // SAFETY: the functions are, in this order, `ControlRequestAsyncTO`, `GetBusFrameNumber`,
        // `ReadIsochPipeAsync`, `WriteIsochPipeAsync`, `ReadPipeAsync` and `WritePipeAsync`. All
        // that they get is in what is going on.
        unsafe {
            match one.what {
                Do::Control(_) => {
                    one.request.bytes = to as usize;
                    let request: *mut Request = &mut one.request;
                    unit_call!(unit, 34, 0 => u8, request => *mut Request, ended => Ended,
                        what => *mut c_void)
                }
                Do::Stream(pipe) => {
                    let Some(pipe) = pipes.get_mut(&pipe) else {
                        return NOBODY;
                    };
                    /// How far from now something new can start, in milliseconds.
                    const SOON: u64 = 4;
                    let (mut now, mut time) = (0_u64, 0_u64);
                    unit_call!(unit, 19, &mut now => *mut u64, &mut time => *mut u64);
                    let start = pipe.next.max(now + SOON);
                    let count = one.frames.len() as u32;
                    pipe.next = start + (u64::from(count) * pipe.period).div_ceil(8);
                    let is_in = matches!(one.what, Do::Stream(p) if p & 0x80 != 0);
                    let function = if is_in { 31 } else { 32 };
                    unit_call!(unit, function, pipe.place => u8, to => *mut u8, start => u64,
                        count => u32, one.frames.as_mut_ptr() => *mut Frame, ended => Ended,
                        what => *mut c_void)
                }
                Do::Pipe(pipe, _) => {
                    let Some(place) = pipes.get(&pipe).map(|p| p.place) else {
                        return NOBODY;
                    };
                    let function = if pipe & 0x80 != 0 { 29 } else { 30 };
                    unit_call!(unit, function, place => u8, to => *mut u8, size => u32,
                        ended => Ended, what => *mut c_void)
                }
                _ => NOBODY,
            }
        }
    }

    fn stop(&self, id: u64) {
        let state = hold(&self.state);
        let Some(&going) = state.going.get(&id) else {
            return;
        };
        // SAFETY: while it is in the list and the lock is taken, it is there.
        let (interface, what) = unsafe {
            (*going).stops = true;
            ((*going).interface, (*going).what)
        };
        let place = match what {
            Do::Pipe(pipe, _) | Do::Stream(pipe) => state.pipes.get(&pipe).map_or(0, |p| p.place),
            _ => 0,
        };
        if let Some(whole) = state.whole.get(&interface) {
            // SAFETY: `AbortPipe`.
            unsafe { unit_call!(whole.unit, 24, place => u8) };
        }
    }

    /// Closes all that is open, once nothing goes on. Gives what the other thread may still be
    /// using.
    fn leave(&self) -> Vec<Reports> {
        let mut state = hold(&self.state);
        state.leaving = true;
        for whole in state.whole.values() {
            let mut count = 0_u8;
            // SAFETY: `GetNumEndpoints` and `AbortPipe`.
            unsafe {
                unit_call!(whole.unit, 15, &mut count => *mut u8);
                for place in 0..=count {
                    unit_call!(whole.unit, 24, place => u8);
                }
            }
        }
        let is_busy = |s: &mut State| !s.going.is_empty() || s.tails > 0;
        let waited = self.ended.wait_timeout_while(state, PATIENCE, is_busy);
        let (mut state, _) = waited.unwrap_or_else(PoisonError::into_inner);
        let (run, whole) = (self.run(), std::mem::take(&mut state.whole));
        let reports = std::mem::take(&mut state.reports);
        // Who tells of a report may be waiting for this.
        drop(state);
        for whole in whole.into_values() {
            // SAFETY: `USBInterfaceClose`. Nothing goes on with it any more.
            unsafe {
                CFRunLoopRemoveSource(run, whole.source, kCFRunLoopDefaultMode);
                unit_call!(whole.unit, 5);
                CFRelease(whole.source);
            }
        }
        let mut left: Vec<_> = reports.into_values().collect();
        for reports in &mut left {
            let (to, size) = (reports.room.as_mut_ptr(), reports.room.len() as isize);
            // SAFETY: it is open, and it is not used after this.
            unsafe {
                IOHIDDeviceRegisterInputReportCallback(reports.device, to, size, None, null_mut());
                IOHIDDeviceUnscheduleFromRunLoop(reports.device, run, kCFRunLoopDefaultMode);
                IOHIDDeviceClose(reports.device, 0);
                CFRelease(reports.device);
            }
        }
        left
    }

    fn finish(self: &Arc<Self>, mut one: Going, error: i32, size: usize) {
        let mut state = hold(&self.state);
        if one.is_tail {
            state.tails -= 1;
            self.ended.notify_all();
            return;
        }
        state.going.remove(&one.id);
        let is_pipe = matches!(one.what, Do::Pipe(..));
        if error == ABORTED && !one.stops && !state.leaving && is_pipe && size == 0 {
            // It was for another one.
            return self.submit(&mut state, one);
        }
        let mut status = status_of(error);
        if status == STOPPED && !one.stops && size > 0 {
            status = 0;
        }
        let mut size = size.min(one.bytes.len());
        let mut packets = Vec::new();
        if let Do::Stream(_) = one.what {
            size = one.frames.iter().map(|f| usize::from(f.moved)).sum();
            // Some of them say that they have come short, which is not wrong.
            /// `kIOReturnUnderrun`
            const SHORT: i32 = 0xe000_02e7_u32 as i32;
            let part = |f: &Frame| match f.status {
                SHORT => (f.moved.into(), 0),
                other => (f.moved.into(), status_of(other)),
            };
            packets = one.frames.iter().map(part).collect();
            if status == status_of(SHORT) && error == SHORT {
                status = 0;
            }
        }
        if let Do::Pipe(pipe, true) = one.what
            && status == 0
            && !state.leaving
            && size > 0
            && let Some(about) = state.pipes.get(&pipe)
            && size.is_multiple_of(about.packet.max(1))
        {
            let tail = Going {
                host: self.clone(),
                bytes: Vec::new(),
                frames: Vec::new(),
                request: Request::default(),
                is_tail: true,
                stops: false,
                ..one
            };
            self.submit(&mut state, tail);
        }
        self.ended.notify_all();
        drop(state);
        let is_in = match one.what {
            Do::Control(setup) => setup[0] & 0x80 != 0,
            Do::Pipe(pipe, _) | Do::Stream(pipe) => pipe & 0x80 != 0,
            _ => false,
        };
        let come = match one.what {
            _ if !is_in => 0,
            // Each part has its place.
            Do::Stream(_) => one.bytes.len(),
            _ => size,
        };
        let told = Told::End {
            id: one.id,
            status,
            size,
            packets,
        };
        one.bytes.truncate(come);
        self.say(&told, &one.bytes);
    }
}

/// Something has ended.
extern "C" fn ended(going: *mut c_void, error: i32, size: usize) {
    // SAFETY: what was given when it started, and macOS has ended with it.
    let going = unsafe { *Box::from_raw(going.cast::<Going>()) };
    let host = going.host.clone();
    host.finish(going, error, size);
}

/// A report has come.
extern "C" fn came(
    about: *mut c_void,
    error: i32,
    _: Thing,
    _: u32,
    number: u32,
    from: *const u8,
    size: isize,
) {
    if error != 0 || size <= 0 {
        return;
    }
    // SAFETY: what was given with the device, and the bytes that macOS has just left.
    let (about, bytes) = unsafe {
        let bytes = std::slice::from_raw_parts(from, size as usize);
        (&*about.cast::<(Arc<Host>, u8)>(), bytes)
    };
    let (host, interface) = about;
    // Those without a number go with a zero in its place.
    let mut whole = Vec::with_capacity(bytes.len() + 1);
    if number == 0 {
        whole.push(0);
    }
    whole.extend(bytes);
    host.say(&Told::Report(*interface), &whole);
}
