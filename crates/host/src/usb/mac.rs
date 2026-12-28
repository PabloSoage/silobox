//! The devices of USB, as macOS tells of them.

use std::sync::mpsc::Sender;

use silobox_common::UsbDevice;

/// None can be used yet.
pub fn list() -> Vec<UsbDevice> {
    Vec::new()
}

/// Nothing will ever change, but who waits has to go on waiting.
pub fn watch(tell: Sender<()>) {
    std::mem::forget(tell);
}
