//! Devices of USB through macOS.
//!
//! What macOS gives to use them cannot go to another process, and this one cannot open anything:
//! the [guard](crate::guard) does [all of it](crate::devices), and this tells it what to do.

use std::collections::HashMap;
use std::fs::File;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use silobox_common::UsbDevice;

use super::{arrived, end};
use crate::devices::{Ask, MOST, Told};
use crate::errno::Errno;
use crate::usb::{Do, Done, GONE, Transfer};
use crate::wire::{self, Want};

fn hold<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What has been asked for and has not ended. Nothing once there is nobody to ask.
type Going = Arc<Mutex<Option<HashMap<u64, Transfer>>>>;

/// A device of the container.
pub struct Device {
    number: u32,
    device: UsbDevice,
    line: Mutex<Option<(File, Going)>>,
}

impl Device {
    /// It is not opened until it is needed.
    pub fn new(number: u32, device: UsbDevice) -> Self {
        Self {
            number,
            device,
            line: Mutex::default(),
        }
    }

    /// Where to ask.
    fn open(&self) -> Result<(File, Going), Errno> {
        let want = Want::Device(self.device.place(), self.device.address);
        let ends: Result<(usize, usize), Errno> = wire::ask(&want);
        let (from, to) = ends?;
        let (from, to) = (wire::take(from), wire::take(to));
        let going: Going = Arc::new(Mutex::new(Some(HashMap::new())));
        let (number, all) = (self.number, going.clone());
        std::thread::spawn(move || listen(number, from, &all));
        Ok((to, going))
    }

    fn ask(&self, ask: &Ask, transfer: Option<Transfer>) {
        let mut line = hold(&self.line);
        if line.is_none() {
            match self.open() {
                Ok(new) => *line = Some(new),
                Err(error) => return fail(transfer, -error.0),
            }
        }
        let Some((to, going)) = line.as_mut() else {
            return;
        };
        // What comes back does not need to go.
        let mut bytes = Vec::new();
        if let Some(mut transfer) = transfer {
            if goes_out(&transfer) {
                bytes = std::mem::take(&mut transfer.bytes);
            }
            match &mut *hold(going) {
                Some(all) => drop(all.insert(transfer.id, transfer)),
                None => return fail(Some(transfer), GONE),
            }
        }
        // If nobody listens, the other thread ends all of them.
        let _ = wire::send(to, ask).and_then(|()| wire::send_bytes(to, &bytes));
    }

    /// Asks it for something.
    pub fn go(&self, transfer: Transfer) {
        let ask = Ask::Go {
            id: transfer.id,
            interface: transfer.interface.unwrap_or(0),
            what: transfer.what,
            size: transfer.bytes.len(),
            packets: transfer.packets.clone(),
        };
        self.ask(&ask, Some(transfer));
    }

    /// Stops what was asked for, if it has not ended.
    pub fn stop(&self, id: u64) {
        self.ask(&Ask::Stop(id), None);
    }

    /// Reads all the reports of an interface.
    pub fn listen(&self, interface: u8) {
        self.ask(&Ask::Listen(interface), None);
    }

    /// Lets others have it.
    pub fn leave(&self) {
        // The guard leaves it when it sees that nobody can ask any more, and then the line of the
        // answers ends.
        drop(hold(&self.line).take());
    }
}

/// Whether the bytes are for the device.
fn goes_out(transfer: &Transfer) -> bool {
    match transfer.what {
        Do::Control(setup) => setup[0] & 0x80 == 0,
        Do::Pipe(pipe, _) | Do::Stream(pipe) => pipe & 0x80 == 0,
        // It tells the number of the one that it wants.
        Do::Tell(_) | Do::Get(..) | Do::Set(..) => true,
        _ => false,
    }
}

fn fail(transfer: Option<Transfer>, status: i32) {
    if let Some(transfer) = transfer {
        let done = Done {
            status,
            bytes: transfer.bytes,
            ..Done::default()
        };
        end(transfer.id, done);
    }
}

/// Tells the container what the guard says, until the device is left.
fn listen(number: u32, mut from: File, going: &Going) {
    while let Ok(told) = wire::receive_all::<Told>(&mut from) {
        let Ok(bytes) = wire::receive_bytes(&mut from, MOST) else {
            break;
        };
        match told {
            Told::End {
                id,
                status,
                size,
                packets,
            } => {
                let transfer = hold(going).as_mut().and_then(|all| all.remove(&id));
                if let Some(transfer) = transfer {
                    let mut own = transfer.bytes;
                    // Only what has come: the rest is as it was.
                    let size_in = bytes.len().min(own.len());
                    own[..size_in].copy_from_slice(&bytes[..size_in]);
                    let done = Done {
                        status,
                        bytes: own,
                        size,
                        packets,
                    };
                    end(id, done);
                }
            }
            Told::Report(interface) => arrived(number, interface, 0, &bytes),
        }
    }
    for transfer in hold(going).take().into_iter().flatten() {
        fail(Some(transfer.1), GONE);
    }
}
