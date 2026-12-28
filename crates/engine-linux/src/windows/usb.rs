//! Devices of USB through Windows: WinUSB for those that a program can have whole, and the
//! driver of the controls and the keyboards for those with reports.
//!
//! What to open is given by the [guard](crate::guard), as this process cannot open anything. All
//! that is asked for goes on by itself, and a thread for each device waits for it to end.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ptr::{NonNull, from_mut, null, null_mut};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use silobox_common::{UsbDevice, UsbWay};
use windows_sys::Win32::Devices::Usb::{
    MAXIMUM_TRANSFER_SIZE, RAW_IO, SHORT_PACKET_TERMINATE, USBD_ISO_PACKET_DESCRIPTOR,
    WINUSB_INTERFACE_HANDLE, WINUSB_PIPE_INFORMATION_EX, WINUSB_SETUP_PACKET, WinUsb_AbortPipe,
    WinUsb_ControlTransfer, WinUsb_Free, WinUsb_GetAssociatedInterface, WinUsb_GetPipePolicy,
    WinUsb_Initialize, WinUsb_QueryPipeEx, WinUsb_ReadIsochPipeAsap, WinUsb_ReadPipe,
    WinUsb_RegisterIsochBuffer, WinUsb_ResetPipe, WinUsb_SetCurrentAlternateSetting,
    WinUsb_SetPipePolicy, WinUsb_UnregisterIsochBuffer, WinUsb_WriteIsochPipeAsap,
    WinUsb_WritePipe,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_BAD_COMMAND, ERROR_DEVICE_NOT_CONNECTED,
    ERROR_FILE_NOT_FOUND, ERROR_GEN_FAILURE, ERROR_IO_PENDING, ERROR_MORE_DATA,
    ERROR_NO_SUCH_DEVICE, ERROR_OPERATION_ABORTED, ERROR_SEM_TIMEOUT, ERROR_SHARING_VIOLATION,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, DeviceIoControl, GetQueuedCompletionStatus, OVERLAPPED,
    PostQueuedCompletionStatus,
};
use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};

use super::{arrived, end};
use crate::errno::Errno;
use crate::usb::{Do, Done, FAILED, GONE, REFUSED, STOPPED, TAKEN, TOO_MUCH, Transfer, Work};
use crate::wire::{self, Want};

/// What the driver of the devices with reports can be asked for: `hidclass.h`.
const IOCTL_HID_SET_FEATURE: u32 = 0xb_0191;
const IOCTL_HID_GET_FEATURE: u32 = 0xb_0192;
const IOCTL_HID_GET_INPUT_REPORT: u32 = 0xb_01a2;

/// How long to wait for what has been stopped to end.
const PATIENCE: Duration = Duration::from_secs(2);

fn hold<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

fn last_error() -> u32 {
    // SAFETY: takes nothing.
    unsafe { GetLastError() }
}

/// An error of Windows as Linux tells it.
fn status_of(error: u32) -> i32 {
    match error {
        0 => 0,
        ERROR_OPERATION_ABORTED => STOPPED,
        ERROR_GEN_FAILURE => REFUSED,
        ERROR_SEM_TIMEOUT => -Errno::TIMEDOUT.0,
        ERROR_MORE_DATA => TOO_MUCH,
        ERROR_DEVICE_NOT_CONNECTED
        | ERROR_NO_SUCH_DEVICE
        | ERROR_FILE_NOT_FOUND
        | ERROR_BAD_COMMAND => GONE,
        ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION => TAKEN,
        _ => FAILED,
    }
}

/// Something that Windows is doing. It has its address until it ends.
#[repr(C)]
struct Going {
    /// First, as it is its address that comes back.
    state: OVERLAPPED,
    file: HANDLE,
    what: Moves,
    /// Of what has its time: where Windows leaves it, and how each part went.
    stream: Vec<u8>,
    parts: Vec<USBD_ISO_PACKET_DESCRIPTOR>,
    registered: *const core::ffi::c_void,
}

enum Moves {
    Transfer(Transfer),
    /// Reads reports: the interface, the collection, and the last one.
    Report(u8, usize, Vec<u8>),
}

/// An end of a device.
#[derive(Default)]
struct Pipe {
    interface: usize,
    /// The largest packet, and the most of each interval.
    packet: usize,
    interval: usize,
    /// The most that can go at once without Windows putting it in pieces.
    largest: usize,
    /// How Windows moves it: at once with nothing in between, and with something empty after.
    mode: (bool, bool),
    going: usize,
    /// What needs another mode has to wait for the rest to end.
    held: VecDeque<Transfer>,
}

/// Interfaces that this process has whole.
struct Whole {
    file: HANDLE,
    /// One for each interface, from the first.
    interfaces: Vec<(u8, WINUSB_INTERFACE_HANDLE)>,
}

#[derive(Default)]
struct State {
    whole: HashMap<usize, Whole>,
    reports: HashMap<(u8, usize), HANDLE>,
    pipes: HashMap<u8, Pipe>,
    /// What is going on, by its number, and where.
    going: HashMap<u64, *mut Going>,
    listening: HashMap<(u8, usize), *mut Going>,
    listened: HashSet<u8>,
    leaving: bool,
}

struct Shared {
    number: u32,
    device: UsbDevice,
    port: HANDLE,
    state: Mutex<State>,
    /// Something has ended.
    ended: Condvar,
}

// SAFETY: handles are good in any thread, and the addresses are only used with the lock.
unsafe impl Send for Shared {}
// SAFETY: as above.
unsafe impl Sync for Shared {}

/// Loads the library of Windows for these devices, which is only looked for when it is used.
pub fn prepare() {
    let name: Vec<u16> = "winusb.dll\0".encode_utf16().collect();
    // SAFETY: the name ends in zero, and is only looked for among the ones of Windows. Without it
    // there are no devices of this kind, and nobody asks for its functions.
    unsafe { LoadLibraryExW(name.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
}

/// A device of the container.
pub struct Device {
    work: Sender<Work>,
}

impl Device {
    /// It is not opened until it is needed.
    pub fn new(number: u32, device: UsbDevice) -> Self {
        // SAFETY: a new port, for nobody else.
        let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) };
        let shared = Arc::new(Shared {
            number,
            device,
            port,
            state: Mutex::default(),
            ended: Condvar::new(),
        });
        let (work, todo) = channel();
        std::thread::spawn({
            let shared = shared.clone();
            move || shared.finish_all()
        });
        std::thread::spawn(move || shared.work(&todo));
        Self { work }
    }

    fn leave_work(&self, work: Work) {
        if let Err(work) = self.work.send(work)
            && let Work::Go(transfer) = work.0
        {
            fail(transfer, GONE);
        }
    }

    /// Asks it for something.
    pub fn go(&self, transfer: Transfer) {
        self.leave_work(Work::Go(transfer));
    }

    /// Stops what was asked for, if it has not ended.
    pub fn stop(&self, id: u64) {
        self.leave_work(Work::Stop(id));
    }

    /// Reads all the reports of an interface.
    pub fn listen(&self, interface: u8) {
        self.leave_work(Work::Listen(interface));
    }

    /// Lets others have it.
    pub fn leave(&self) {
        self.leave_work(Work::Leave);
    }
}

fn fail(transfer: Transfer, status: i32) {
    let done = Done {
        status,
        bytes: transfer.bytes,
        ..Done::default()
    };
    end(transfer.id, done);
}

impl Shared {
    /// Does what is asked for, one after another.
    fn work(&self, todo: &Receiver<Work>) {
        while let Ok(work) = todo.recv() {
            match work {
                Work::Go(transfer) => self.go(transfer),
                Work::Stop(id) => self.stop(id),
                Work::Listen(interface) => {
                    let mut state = hold(&self.state);
                    state.listened.insert(interface);
                    self.listen(&mut state, interface);
                }
                Work::Leave => self.leave(),
                Work::Come | Work::End => {}
            }
        }
        self.leave();
        // SAFETY: nothing goes on any more. The other thread ends with this.
        unsafe { PostQueuedCompletionStatus(self.port, 0, 0, null()) };
    }

    /// Asks the guard for a part of the device, and has what it does told here.
    fn open(&self, interface: u8, place: usize) -> Result<HANDLE, i32> {
        let want = Want::Usb(self.device.place(), self.device.address, interface, place);
        let given: Result<usize, Errno> = wire::ask(&want);
        let file = given.map_err(|e| -e.0)? as HANDLE;
        // SAFETY: the guard gives each handle once, and nobody else has it.
        if unsafe { CreateIoCompletionPort(file, self.port, 0, 0) }.is_null() {
            let error = last_error();
            // SAFETY: as above.
            unsafe { CloseHandle(file) };
            return Err(status_of(error));
        }
        Ok(file)
    }

    /// The handle of an interface, which is opened if it was not.
    fn whole(&self, state: &mut State, interface: u8) -> Result<WINUSB_INTERFACE_HANDLE, i32> {
        let part = self.device.part_of(interface).ok_or(GONE)?;
        if !state.whole.contains_key(&part) {
            let file = self.open(interface, 0)?;
            let mut first = null_mut();
            // SAFETY: the file is open for this, and where to leave the answer.
            if unsafe { WinUsb_Initialize(file, &mut first) } == 0 {
                let error = last_error();
                // SAFETY: nobody else has it.
                unsafe { CloseHandle(file) };
                return Err(status_of(error));
            }
            let start = self.device.parts[part].first;
            let mut interfaces = vec![(start, first)];
            for i in 1..self.device.parts[part].count {
                let mut next = null_mut();
                // SAFETY: the first one is good.
                if unsafe { WinUsb_GetAssociatedInterface(first, i - 1, &mut next) } != 0 {
                    interfaces.push((start + i, next));
                }
            }
            for &(_, one) in &interfaces {
                find_pipes(state, one, 0);
            }
            state.whole.insert(part, Whole { file, interfaces });
        }
        let all = &state.whole[&part].interfaces;
        let found = all.iter().find(|i| i.0 == interface);
        found.map(|i| i.1).ok_or(GONE)
    }

    fn file_of(&self, state: &State, interface: u8) -> HANDLE {
        let part = self.device.part_of(interface);
        let whole = part.and_then(|p| state.whole.get(&p));
        whole.map_or(null_mut(), |w| w.file)
    }

    fn reports(&self, state: &mut State, interface: u8, place: usize) -> Result<HANDLE, i32> {
        if let Some(file) = state.reports.get(&(interface, place)) {
            return Ok(*file);
        }
        let file = self.open(interface, place)?;
        state.reports.insert((interface, place), file);
        Ok(file)
    }

    fn go(&self, transfer: Transfer) {
        let mut state = hold(&self.state);
        let state = &mut *state;
        match self.start(state, transfer) {
            Ok(()) => {}
            Err((transfer, status)) => fail(transfer, status),
        }
    }

    fn start(&self, state: &mut State, transfer: Transfer) -> Result<(), (Transfer, i32)> {
        macro_rules! good {
            ($what:expr) => {
                match $what {
                    Ok(good) => good,
                    Err(status) => return Err((transfer, status)),
                }
            };
        }
        let interface = transfer.interface.unwrap_or(0);
        let part = self.device.part_of(interface);
        let is_whole = part.is_some_and(|p| matches!(self.device.parts[p].way, UsbWay::Whole(_)));
        // SAFETY: in all of them, the handles are open, and what Windows writes in is there until
        // it ends, as it is kept in what is going on.
        unsafe {
            match transfer.what {
                Do::Hold if is_whole => {
                    good!(self.whole(state, interface));
                    end(transfer.id, Done::default());
                }
                Do::Hold => {
                    let all = match part.map(|p| &self.device.parts[p].way) {
                        Some(UsbWay::Reports(all)) => all.as_slice(),
                        _ => &[],
                    };
                    let free = all.iter().enumerate().filter(|(_, r)| r.is_free);
                    let mut last = Err(TAKEN);
                    for (place, _) in free {
                        last = self.reports(state, interface, place).or(last);
                    }
                    good!(last);
                    end(transfer.id, Done::default());
                }
                Do::Form(form) => {
                    let handle = good!(self.whole(state, interface));
                    if WinUsb_SetCurrentAlternateSetting(handle, form) == 0 {
                        return Err((transfer, status_of(last_error())));
                    }
                    let place = handle as usize;
                    state.pipes.retain(|_, p| p.interface != place);
                    find_pipes(state, handle, form);
                    end(transfer.id, Done::default());
                }
                Do::Clear(pipe) => {
                    let handle = good!(self.whole(state, interface));
                    if WinUsb_ResetPipe(handle, pipe) == 0 {
                        return Err((transfer, status_of(last_error())));
                    }
                    end(transfer.id, Done::default());
                }
                Do::Reset => {
                    for (&pipe, about) in &state.pipes {
                        let handle = about.interface as WINUSB_INTERFACE_HANDLE;
                        WinUsb_AbortPipe(handle, pipe);
                        WinUsb_ResetPipe(handle, pipe);
                    }
                    end(transfer.id, Done::default());
                }
                Do::Control(setup) => {
                    let handle = good!(self.whole(state, interface));
                    let file = self.file_of(state, interface);
                    let packet = WINUSB_SETUP_PACKET {
                        RequestType: setup[0],
                        Request: setup[1],
                        Value: u16::from_le_bytes([setup[2], setup[3]]),
                        Index: u16::from_le_bytes([setup[4], setup[5]]),
                        Length: transfer.bytes.len() as u16,
                    };
                    self.submit(state, file, transfer, |going, bytes| {
                        let size = u32::from(packet.Length);
                        WinUsb_ControlTransfer(handle, packet, bytes, size, null_mut(), going)
                    });
                }
                Do::Pipe(pipe, _) | Do::Stream(pipe) => {
                    good!(self.whole(state, interface));
                    let Some(about) = state.pipes.get_mut(&pipe) else {
                        return Err((transfer, -Errno::NOENT.0));
                    };
                    about.held.push_back(transfer);
                    self.advance(state, pipe, interface);
                }
                Do::Tell(place) => {
                    let file = good!(self.reports(state, interface, place));
                    self.submit(state, file, transfer, |going, bytes| {
                        let size = bytes_of(going).len() as u32;
                        WriteFile(file, bytes, size, null_mut(), going)
                    });
                }
                Do::Get(place, kind) | Do::Set(place, kind) => {
                    let is_get = matches!(transfer.what, Do::Get(..));
                    let what = match (is_get, kind) {
                        (true, 0) => IOCTL_HID_GET_INPUT_REPORT,
                        (true, 2) => IOCTL_HID_GET_FEATURE,
                        (false, 2) => IOCTL_HID_SET_FEATURE,
                        _ => return Err((transfer, REFUSED)),
                    };
                    let file = good!(self.reports(state, interface, place));
                    self.submit(state, file, transfer, |going, bytes| {
                        let size = bytes_of(going).len() as u32;
                        let (out, room) = if is_get {
                            (bytes, size)
                        } else {
                            (null_mut(), 0)
                        };
                        let from = bytes.cast();
                        DeviceIoControl(file, what, from, size, out.cast(), room, null_mut(), going)
                    });
                }
            }
        }
        Ok(())
    }

    /// Has Windows do something with a transfer. `ask` gets what has its state, and its bytes.
    unsafe fn submit(
        &self,
        state: &mut State,
        file: HANDLE,
        transfer: Transfer,
        ask: impl FnOnce(*mut OVERLAPPED, *mut u8) -> i32,
    ) {
        let id = transfer.id;
        let going = Box::into_raw(Box::new(Going::new(file, Moves::Transfer(transfer))));
        state.going.insert(id, going);
        // SAFETY: just made, and Windows tells the other thread when it does not need it any more.
        let bytes = unsafe { (*going).bytes().as_mut_ptr() };
        self.see(going, ask(going.cast(), bytes));
    }

    /// If something could not even start, nobody else would tell.
    fn see(&self, going: *mut Going, started: i32) {
        let error = last_error();
        if started == 0 && error != ERROR_IO_PENDING {
            // The other thread takes care of it as if it had ended, with its error in its state.
            // SAFETY: Windows has not taken it.
            unsafe {
                (*going).state.Internal = error as usize | NOT_STARTED;
                PostQueuedCompletionStatus(self.port, 0, 0, going.cast());
            }
        }
    }

    /// Goes on with an end of the device: starts all that can go with what is going on.
    fn advance(&self, state: &mut State, pipe: u8, interface: u8) {
        let file = self.file_of(state, interface);
        loop {
            let Some(about) = state.pipes.get_mut(&pipe) else {
                return;
            };
            let Some(next) = about.held.front() else {
                return;
            };
            let size = next.bytes.len();
            let is_in = pipe & 0x80 != 0;
            let whole = size > 0 && size.is_multiple_of(about.packet.max(1));
            let raw = is_in && whole && size <= about.largest;
            let empty = matches!(next.what, Do::Pipe(_, true));
            let is_stream = matches!(next.what, Do::Stream(_));
            let handle = about.interface as WINUSB_INTERFACE_HANDLE;
            if !is_stream && about.mode != (raw, empty) {
                if about.going > 0 {
                    return;
                }
                set_policy(
                    handle,
                    pipe,
                    if is_in {
                        RAW_IO
                    } else {
                        SHORT_PACKET_TERMINATE
                    },
                    raw || empty,
                );
                about.mode = (raw, empty);
            }
            let Some(transfer) = about.held.pop_front() else {
                return;
            };
            about.going += 1;
            if is_stream {
                let (interval, goes_on) = (about.interval.max(1), about.going > 1);
                self.stream(state, file, handle, transfer, (pipe, interval, goes_on));
                continue;
            }
            // SAFETY: the interface is open, and the bytes are there until it ends.
            unsafe {
                self.submit(state, file, transfer, |going, bytes| match is_in {
                    true => WinUsb_ReadPipe(handle, pipe, bytes, size as u32, null_mut(), going),
                    false => WinUsb_WritePipe(handle, pipe, bytes, size as u32, null_mut(), going),
                });
            }
        }
    }

    /// Starts something that has its time. Windows puts each part where it wants.
    fn stream(
        &self,
        state: &mut State,
        file: HANDLE,
        handle: WINUSB_INTERFACE_HANDLE,
        transfer: Transfer,
        (pipe, interval, goes_on): (u8, usize, bool),
    ) {
        let count = transfer.packets.len();
        let is_in = pipe & 0x80 != 0;
        let mut stream = vec![0_u8; count * interval];
        if !is_in {
            let mut from = 0;
            for (i, size) in transfer.packets.iter().enumerate() {
                let part = &transfer.bytes[from..from + *size as usize];
                let size = part.len().min(interval);
                stream[i * interval..][..size].copy_from_slice(&part[..size]);
                from += part.len();
            }
        }
        let id = transfer.id;
        let mut going = Going::new(file, Moves::Transfer(transfer));
        going.stream = stream;
        going.parts = vec![USBD_ISO_PACKET_DESCRIPTOR::default(); count];
        let going = Box::into_raw(Box::new(going));
        state.going.insert(id, going);
        // SAFETY: what Windows writes in is in `going`, which is there until it ends.
        let started = unsafe {
            let (bytes, size) = ((*going).stream.as_mut_ptr(), (*going).stream.len() as u32);
            let mut registered = null_mut();
            if WinUsb_RegisterIsochBuffer(handle, pipe, bytes, size, &mut registered) == 0 {
                0
            } else {
                (*going).registered = registered;
                let (parts, state) = ((*going).parts.as_mut_ptr(), going.cast());
                let goes_on = i32::from(goes_on);
                match is_in {
                    true => WinUsb_ReadIsochPipeAsap(
                        registered,
                        0,
                        size,
                        goes_on,
                        count as u32,
                        parts,
                        state,
                    ),
                    false => WinUsb_WriteIsochPipeAsap(registered, 0, size, goes_on, state),
                }
            }
        };
        self.see(going, started);
    }

    /// Waits for reports of an interface from now on.
    fn listen(&self, state: &mut State, interface: u8) {
        let part = self.device.part_of(interface);
        let Some(UsbWay::Reports(all)) = part.map(|p| &self.device.parts[p].way) else {
            return;
        };
        for (place, about) in all.iter().enumerate() {
            if !about.is_free
                || about.sizes[0] < 2
                || state.listening.contains_key(&(interface, place))
            {
                continue;
            }
            let Ok(file) = self.reports(state, interface, place) else {
                continue;
            };
            let bytes = vec![0; about.sizes[0].into()];
            let going = Going::new(file, Moves::Report(interface, place, bytes));
            let going = Box::into_raw(Box::new(going));
            state.listening.insert((interface, place), going);
            self.read_report(going);
        }
    }

    fn read_report(&self, going: *mut Going) {
        // SAFETY: nothing goes on with it now, and it is there until it ends.
        let started = unsafe {
            (*going).state = OVERLAPPED::default();
            let bytes = (*going).bytes();
            let (to, size) = (bytes.as_mut_ptr(), bytes.len() as u32);
            ReadFile((*going).file, to, size, null_mut(), going.cast())
        };
        self.see(going, started);
    }

    fn stop(&self, id: u64) {
        let mut state = hold(&self.state);
        if let Some(&going) = state.going.get(&id) {
            // SAFETY: while it is in the list and the lock is taken, it is there.
            unsafe { CancelIoEx((*going).file, going.cast()) };
            return;
        }
        for pipe in state.pipes.values_mut() {
            if let Some(place) = pipe.held.iter().position(|t| t.id == id)
                && let Some(transfer) = pipe.held.remove(place)
            {
                return fail(transfer, STOPPED);
            }
        }
    }

    /// Closes all that is open, once nothing goes on.
    fn leave(&self) {
        let mut state = hold(&self.state);
        state.leaving = true;
        state.listened.clear();
        let held: Vec<_> = state
            .pipes
            .values_mut()
            .flat_map(|p| p.held.drain(..))
            .collect();
        for transfer in held {
            fail(transfer, STOPPED);
        }
        let all: Vec<_> = state
            .going
            .values()
            .chain(state.listening.values())
            .copied()
            .collect();
        for going in all {
            // SAFETY: as in `stop`.
            unsafe { CancelIoEx((*going).file, going.cast()) };
        }
        let is_busy = |s: &mut State| !s.going.is_empty() || !s.listening.is_empty();
        let waited = self.ended.wait_timeout_while(state, PATIENCE, is_busy);
        let (mut state, _) = waited.unwrap_or_else(PoisonError::into_inner);
        for whole in std::mem::take(&mut state.whole).into_values() {
            // SAFETY: nobody uses them any more.
            unsafe {
                for (_, one) in whole.interfaces.into_iter().rev() {
                    WinUsb_Free(one);
                }
                CloseHandle(whole.file);
            }
        }
        for file in std::mem::take(&mut state.reports).into_values() {
            // SAFETY: as above.
            unsafe { CloseHandle(file) };
        }
        state.pipes.clear();
        state.leaving = false;
    }

    /// Takes care of what ends, for as long as the device is there.
    fn finish_all(&self) {
        loop {
            let (mut size, mut key, mut going) = (0, 0, None::<NonNull<Going>>);
            // SAFETY: where to leave each of them. Nothing is the same as a null pointer, and the
            // others are the start of what was made here.
            let good = unsafe {
                let going = (&raw mut going).cast();
                GetQueuedCompletionStatus(self.port, &mut size, &mut key, going, u32::MAX)
            };
            let error = if good == 0 { last_error() } else { 0 };
            let Some(going) = going else {
                // SAFETY: nobody else waits in it.
                unsafe { CloseHandle(self.port) };
                return;
            };
            self.finish(going.as_ptr(), size as usize, error);
        }
    }

    fn finish(&self, going: *mut Going, size: usize, error: u32) {
        // SAFETY: Windows has just said that it has ended with it.
        let state_of = unsafe { (*going).state.Internal };
        let error = match state_of & NOT_STARTED {
            0 => error,
            _ => (state_of & 0xffff_ffff) as u32,
        };
        let mut state = hold(&self.state);
        // SAFETY: as above. It is of this thread from here on.
        let mut ended = unsafe { Box::from_raw(going) };
        let transfer = match &mut ended.what {
            Moves::Report(interface, place, bytes) => {
                let (interface, place) = (*interface, *place);
                let has_come = error == 0 && size > 0;
                if has_come {
                    arrived(
                        self.number,
                        interface,
                        place,
                        &bytes[..size.min(bytes.len())],
                    );
                }
                if state.leaving || !has_come && error != 0 {
                    state.listening.remove(&(interface, place));
                    self.ended.notify_all();
                } else {
                    let going = Box::into_raw(ended);
                    self.read_report(going);
                }
                return;
            }
            Moves::Transfer(_) => {
                let Moves::Transfer(transfer) =
                    std::mem::replace(&mut ended.what, Moves::Report(0, 0, Vec::new()))
                else {
                    return;
                };
                transfer
            }
        };
        state.going.remove(&transfer.id);
        let mut done = Done {
            status: status_of(error),
            // What it says of the ones that were stopped is not to be trusted.
            size: if error == ERROR_OPERATION_ABORTED {
                0
            } else {
                size
            },
            ..Done::default()
        };
        let mut bytes = transfer.bytes;
        if !ended.registered.is_null() {
            // SAFETY: registered with it, and nothing goes on.
            unsafe { WinUsb_UnregisterIsochBuffer(ended.registered) };
        }
        if let Do::Stream(pipe) = transfer.what {
            let (mut to, mut whole) = (0, 0);
            for (room, part) in transfer.packets.iter().zip(&ended.parts) {
                let room = *room as usize;
                let (mut moved, mut status) = (room, done.status);
                if pipe & 0x80 != 0 {
                    // USBD_STATUS: zero is good.
                    status = if part.Status == 0 {
                        done.status
                    } else {
                        FAILED
                    };
                    moved = (part.Length as usize).min(room);
                    let from = ended.stream.get(part.Offset as usize..).unwrap_or_default();
                    moved = moved.min(from.len());
                    bytes[to..to + moved].copy_from_slice(&from[..moved]);
                }
                done.packets.push((moved as u32, status));
                to += room;
                whole += moved;
            }
            done.size = whole;
        }
        done.bytes = bytes;
        if let Do::Pipe(pipe, _) | Do::Stream(pipe) = transfer.what {
            if let Some(about) = state.pipes.get_mut(&pipe) {
                about.going = about.going.saturating_sub(1);
            }
            self.advance(&mut state, pipe, transfer.interface.unwrap_or(0));
        }
        self.ended.notify_all();
        drop(state);
        end(transfer.id, done);
    }
}

/// Something that could not start: the rest of the number is why.
const NOT_STARTED: usize = 1 << 62;

impl Going {
    fn new(file: HANDLE, what: Moves) -> Self {
        Self {
            state: OVERLAPPED::default(),
            file,
            what,
            stream: Vec::new(),
            parts: Vec::new(),
            registered: null(),
        }
    }

    fn bytes(&mut self) -> &mut Vec<u8> {
        match &mut self.what {
            Moves::Transfer(transfer) => &mut transfer.bytes,
            Moves::Report(_, _, bytes) => bytes,
        }
    }
}

/// The bytes of something that is about to start.
///
/// # Safety
///
/// It has to be the start of a [`Going`] that nothing goes on with.
unsafe fn bytes_of<'a>(going: *mut OVERLAPPED) -> &'a [u8] {
    // SAFETY: what the caller promises.
    unsafe { (*going.cast::<Going>()).bytes() }
}

fn set_policy(handle: WINUSB_INTERFACE_HANDLE, pipe: u8, what: u32, on: bool) {
    let value = u8::from(on);
    // SAFETY: the value has the size that is said. If it fails, it goes as before.
    unsafe { WinUsb_SetPipePolicy(handle, pipe, what, 1, (&raw const value).cast()) };
}

/// Notes the ends that an interface has in one of its forms.
fn find_pipes(state: &mut State, handle: WINUSB_INTERFACE_HANDLE, form: u8) {
    for i in 0..=u8::MAX {
        let mut about = WINUSB_PIPE_INFORMATION_EX::default();
        // SAFETY: where to leave it.
        if unsafe { WinUsb_QueryPipeEx(handle, form, i, &mut about) } == 0 {
            return;
        }
        let (mut largest, mut size) = (0_u32, 4);
        // SAFETY: where to leave a number of that size.
        unsafe {
            let to = from_mut(&mut largest).cast();
            WinUsb_GetPipePolicy(handle, about.PipeId, MAXIMUM_TRANSFER_SIZE, &mut size, to);
        }
        let pipe = Pipe {
            interface: handle as usize,
            packet: about.MaximumPacketSize.into(),
            interval: about.MaximumBytesPerInterval as usize,
            largest: largest as usize,
            ..Pipe::default()
        };
        state.pipes.insert(about.PipeId, pipe);
    }
}
