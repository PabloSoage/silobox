//! The part of the supervisor that looks after the [serial ports](crate::serial).

use std::collections::HashMap;
use std::time::Duration;

use crate::host::Watch;
use crate::kernel::Key;
use crate::pipe::key;
use crate::processes;
use crate::serial::{READY, SENDS, Work};
use crate::shared::kernel;
use crate::tree::Device;

#[cfg_attr(windows, path = "windows/serial.rs")]
#[cfg_attr(target_os = "macos", path = "mac/serial.rs")]
mod system;

use system::Port;

/// How long it sends nothing when a program does not say.
const PAUSE: Duration = Duration::from_millis(250);

/// Does what programs ask for, for as long as the container.
pub fn run() {
    let watch = Watch::new();
    let mut open: HashMap<Device, Port> = HashMap::new();
    loop {
        let (device, work) = watch.until(|k| {
            let next = k.tree.ports.work.pop_front();
            next.ok_or_else(|| vec![Key::Ports])
        });
        let port = open.get(&device);
        let is_change = matches!(work, Work::Set(_) | Work::Hold(_) | Work::Break(_));
        match work {
            Work::Open(name, way) => {
                let done = Port::open(device, &name, way);
                let answer = done.as_ref().map(|_| ()).map_err(|e| *e);
                open.extend(done.ok().map(|port| (device, port)));
                kernel(|k| {
                    let wake = k.tree.ports.opened(device, answer);
                    k.wake(wake.as_slice());
                });
            }
            Work::Close => {
                if let Some(port) = open.remove(&device) {
                    port.close();
                }
            }
            Work::Set(way) => port.into_iter().for_each(|p| p.set(way)),
            Work::Hold(wires) => port.into_iter().for_each(|p| p.hold(wires)),
            Work::Break(on) => {
                if let Some(port) = port {
                    port.pause(on.unwrap_or(true));
                    if on.is_none() {
                        std::thread::sleep(PAUSE);
                        port.pause(false);
                    }
                }
            }
        }
        if is_change {
            kernel(|k| {
                if let Some(port) = k.tree.ports.all.get_mut(&device) {
                    port.changing = port.changing.saturating_sub(1);
                    let key = key(&port.terminal);
                    k.wake(&[key]);
                }
            });
        }
    }
}

/// Gives to the container what has come, and how the wires are if they have changed. Returns how
/// much more fits, or nothing if the port is not there.
fn tell(device: Device, bytes: &[u8], wires: Option<u32>) -> Option<usize> {
    kernel(|k| {
        let port = k.tree.ports.all.get_mut(&device)?;
        if let Some(wires) = wires {
            port.wires = port.wires & (READY | SENDS) | wires;
        }
        let terminal = port.terminal.clone();
        let (signals, group, room) = {
            let mut t = terminal.borrow_mut();
            let signals = if bytes.is_empty() {
                Vec::new()
            } else {
                t.press(bytes)
            };
            (signals, t.group(), t.room())
        };
        if !bytes.is_empty() {
            k.wake(&[key(&terminal)]);
        }
        for signal in signals {
            processes::signal_group(k, group, signal);
        }
        Some(room)
    })
}

/// Waits for something to send. Nothing once it is `over` and all has gone, or if the port is not
/// there.
fn take(watch: &Watch, device: Device, over: impl Fn() -> bool) -> Option<Vec<u8>> {
    watch.until(|k| {
        let Some(port) = k.tree.ports.all.get_mut(&device) else {
            return Ok(None);
        };
        let mut buffer = [0; 4096];
        let terminal = port.terminal.clone();
        let size = terminal.borrow_mut().watch_port(&mut buffer);
        if size == 0 {
            return match over() {
                true => Ok(None),
                false => Err(vec![key(&terminal), Key::Ports]),
            };
        }
        port.sends = true;
        k.wake(&[key(&terminal)]);
        Ok(Some(crate::shared::privately(|| buffer[..size].to_vec())))
    })
}

/// What was taken has gone.
fn sent(device: Device) {
    kernel(|k| {
        if let Some(port) = k.tree.ports.all.get_mut(&device) {
            port.sends = false;
            let key = key(&port.terminal);
            k.wake(&[key]);
        }
    });
}
