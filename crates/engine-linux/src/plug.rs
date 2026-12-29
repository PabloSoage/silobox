//! The part of the supervisor that asks the devices of USB for what programs
//! [want](crate::usb) of them.

use std::collections::HashMap;

use silobox_common::UsbDevice;

use crate::host::Watch;
use crate::kernel::{Kernel, Key};
use crate::shared::{self, kernel};
use crate::usb::{Done, GONE, Work};

#[cfg_attr(windows, path = "windows/usb.rs")]
#[cfg_attr(target_os = "macos", path = "mac/usb.rs")]
#[cfg_attr(target_os = "linux", path = "linux/usb.rs")]
mod system;
#[cfg(windows)]
pub use system::prepare;

use system::Device;

/// Does what programs ask for, for as long as the container.
pub fn run() {
    let watch = Watch::new();
    let mut all: HashMap<u32, Device> = HashMap::new();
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
                    all.insert(number, Device::new(number, device));
                }
            }
            Work::End => drop(all.remove(&number)),
            Work::Go(transfer) => match all.get(&number) {
                Some(device) => device.go(transfer),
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

/// Tells how a transfer has ended.
fn end(id: u64, mut done: Done) {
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
