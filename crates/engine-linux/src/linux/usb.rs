//! Devices of USB: not from here, as this engine opens nothing of the computer for its programs.

use silobox_common::UsbDevice;

use super::end;
use crate::usb::{Done, GONE, Transfer};

/// A device of the container.
pub struct Device;

impl Device {
    /// There is none.
    pub fn new(_number: u32, _device: UsbDevice) -> Self {
        Self
    }

    /// Asks it for something, that is not there.
    #[expect(clippy::unused_self, reason = "as in the other systems")]
    pub fn go(&self, transfer: Transfer) {
        let done = Done {
            status: GONE,
            bytes: transfer.bytes,
            ..Done::default()
        };
        end(transfer.id, done);
    }

    /// Stops what was asked for.
    #[expect(clippy::unused_self, reason = "as in the other systems")]
    pub fn stop(&self, _id: u64) {}

    /// Reads all the reports of an interface.
    #[expect(clippy::unused_self, reason = "as in the other systems")]
    pub fn listen(&self, _interface: u8) {}

    /// Lets others have it.
    #[expect(clippy::unused_self, reason = "as in the other systems")]
    pub fn leave(&self) {}
}
