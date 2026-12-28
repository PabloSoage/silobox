//! Serial ports of macOS.

use crate::errno::Errno;
use crate::serial::Way;
use crate::tree::Device;

/// A port that is open.
pub struct Port;

impl Port {
    /// None can be used yet.
    pub fn open(_: Device, _: &str, _: Way) -> Result<Self, Errno> {
        Err(Errno::NODEV)
    }

    pub fn set(&self, _: Way) {}
    pub fn hold(&self, _: u32) {}
    pub fn pause(&self, _: bool) {}
    pub fn close(self) {}
}
