//! The devices of USB of this computer.

use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

#[cfg_attr(windows, path = "usb/windows.rs")]
#[cfg_attr(target_os = "macos", path = "usb/mac.rs")]
#[cfg_attr(target_os = "android", path = "usb/android.rs")]
#[cfg_attr(target_os = "linux", path = "usb/linux.rs")]
mod system;

pub use silobox_common::{UsbDevice, UsbPart, UsbReports, UsbWanted, UsbWay};
#[cfg(target_os = "android")]
pub use system::ask_for;
#[cfg(any(windows, target_os = "macos"))]
pub use system::change;
pub use system::list;

/// How long it has to be quiet: a device comes in pieces.
const QUIET: Duration = Duration::from_millis(200);

/// Tells when something is plugged in or taken away.
pub struct Changes(Receiver<()>);

impl Changes {
    /// From now on.
    pub fn new() -> Self {
        let (tell, told) = channel();
        system::watch(tell);
        Self(told)
    }

    /// Waits for a change for this long. Tells whether there has been any.
    pub fn wait(&self, most: Duration) -> bool {
        let any = self.0.recv_timeout(most).is_ok();
        while any && self.0.recv_timeout(QUIET).is_ok() {}
        any
    }
}

impl Default for Changes {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn nothing_changes_by_itself_at_once() {
        let changes = super::Changes::new();
        let _: Vec<super::UsbDevice> = super::list();
        assert!(!changes.wait(std::time::Duration::from_millis(1)));
    }
}
