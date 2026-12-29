//! The part of the supervisor that asks the devices of USB for what programs
//! [want](crate::usb) of them.

use std::collections::HashMap;

use silobox_audit::{Asks, Record};
use silobox_common::UsbDevice;

use crate::audit;
use crate::host::Watch;
use crate::kernel::{Kernel, Key};
use crate::shared::{self, kernel};
use crate::usb::{Do, Done, GONE, REFUSED, Transfer, Work};

#[cfg_attr(windows, path = "windows/usb.rs")]
#[cfg_attr(target_os = "macos", path = "mac/usb.rs")]
#[cfg_attr(target_os = "linux", path = "linux/usb.rs")]
mod system;
#[cfg(windows)]
pub use system::prepare;

use system::Device;

/// Does what programs ask for, for as long as the container.
pub fn run(only_read: bool) {
    let watch = Watch::new();
    let mut all: HashMap<u32, Device> = HashMap::new();
    // Those that are looked at, for nothing to change them.
    let mut closed: HashMap<u32, silobox_audit::Device> = HashMap::new();
    loop {
        let (number, work) = watch.until(|k| {
            let next = k.tree.usb.work.pop_front();
            next.ok_or_else(|| vec![Key::Usb])
        });
        match work {
            Work::Come => {
                let device = kernel(|k| {
                    let device = k.tree.usb.device(number);
                    shared::privately(|| device.cloned())
                });
                if let Some(device) = device {
                    let known = Box::new(device.clone());
                    audit::tell(&Record::Device(number, known), &[]);
                    if only_read {
                        closed.insert(number, silobox_audit::Device::new(device.clone()));
                    }
                    all.insert(number, Device::new(number, device));
                }
            }
            Work::End => {
                all.remove(&number);
                closed.remove(&number);
            }
            Work::Go(transfer) => match all.get(&number) {
                Some(device) => {
                    let what = asked(&transfer);
                    audit::tell(&Record::Asks(number, transfer.id, what), &transfer.bytes);
                    let closed = closed.get_mut(&number);
                    if closed.is_none_or(|c| c.only_reads(what, &transfer.bytes)) {
                        device.go(transfer);
                    } else {
                        audit::tell(&Record::Stopped(number), &[]);
                        let done = Done {
                            status: REFUSED,
                            ..Done::default()
                        };
                        end(transfer.id, done);
                    }
                }
                None => {
                    let done = Done {
                        status: GONE,
                        ..Done::default()
                    };
                    end(transfer.id, done);
                }
            },
            Work::Stop(id) => with(&all, number, |d| d.stop(id)),
            Work::Listen(interface) => with(&all, number, |d| d.listen(interface)),
            Work::Leave => with(&all, number, Device::leave),
        }
    }
}

fn with(all: &HashMap<u32, Device>, number: u32, f: impl FnOnce(&Device)) {
    if let Some(device) = all.get(&number) {
        f(device);
    }
}

/// What a transfer asks for, for those who look at it.
fn asked(transfer: &Transfer) -> Asks {
    let interface = transfer.interface.unwrap_or(0);
    match transfer.what {
        Do::Control(setup) => Asks::Control(setup),
        Do::Pipe(end, _) => Asks::Pipe(end),
        Do::Stream(end) => Asks::Timed(end),
        Do::Hold => Asks::Hold(interface),
        Do::Form(form) => Asks::Form(interface, form),
        Do::Clear(end) => Asks::Clear(end),
        Do::Reset => Asks::Reset,
        Do::Tell(_) => Asks::Tell(interface),
        Do::Get(_, kind) => Asks::Get(interface, kind as u8),
        Do::Set(_, kind) => Asks::Set(interface, kind as u8),
    }
}

/// Tells how a transfer has ended.
fn end(id: u64, mut done: Done) {
    if audit::is_on() {
        let record = Record::Answers(id, done.status, done.size);
        audit::tell(&record, &done.bytes);
    }
    let parts = std::mem::take(&mut done.packets);
    kernel(|k| {
        // The bytes came from the memory of all, and are there. This was only of this process.
        done.packets.clone_from(&parts);
        let wake = k.tree.usb.end(id, done);
        k.wake(wake.as_slice());
    });
}

/// Gives a report to who waits for it.
#[cfg_attr(target_os = "linux", allow(dead_code, reason = "no device gets there"))]
fn arrived(device: u32, interface: u8, place: usize, report: &[u8]) {
    if audit::is_on() {
        audit::tell(&Record::Report(device, interface), report);
    }
    kernel(|k| {
        let wakes = k.tree.usb.arrived(device, interface, place, report);
        k.wake(&wakes);
    });
}

/// Has these devices from now on.
pub fn set(k: &mut Kernel, all: Vec<UsbDevice>) {
    let mut wakes = k.tree.set_usb(all);
    let news = std::mem::take(&mut k.tree.usb.news);
    wakes.extend(k.net.tell_news(&news));
    k.wake(&wakes);
}
