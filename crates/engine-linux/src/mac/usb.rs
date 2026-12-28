//! Devices of USB through macOS.

use silobox_common::UsbDevice;

use super::end;
use crate::usb::{Done, GONE, Transfer};

/// A device of the container.
pub struct Device;

impl Device {
    /// None can be used yet.
    pub fn new(_: u32, _: UsbDevice) -> Self {
        Self
    }

    /// Asks it for something.
    pub fn go(&self, transfer: Transfer) {
        let done = Done {
            status: GONE,
            bytes: transfer.bytes,
            ..Done::default()
        };
        end(transfer.id, done);
    }

    /// Stops what was asked for, if it has not ended.
    pub fn stop(&self, _: u64) {}

    /// Reads all the reports of an interface.
    pub fn listen(&self, _: u8) {}

    /// Lets others have it.
    pub fn leave(&self) {}
}
