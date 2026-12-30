//! What the computer offers to silobox.
//!
//! [`Host::probe`] reads the machine and changes nothing; [`checks`] turns what it read into
//! a list of verdicts and is a pure function, so it is tested without a machine.

#[cfg(windows)]
mod credentials;
#[cfg(unix)]
#[path = "secrets.rs"]
mod credentials;
pub mod hardware;
mod language;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
mod lock;
#[cfg(target_os = "macos")]
mod mac;
mod mount;
#[cfg(windows)]
mod pipe;
#[cfg(unix)]
#[path = "socket.rs"]
mod pipe;
#[cfg(windows)]
mod probe;
mod scale;
pub mod usb;
#[cfg(windows)]
mod windows;

pub use credentials::{Credentials, ask};
pub use language::language;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use linux::{Host, checks, is_root, memory, runtime};
pub use lock::{hold, is_held};
#[cfg(target_os = "macos")]
pub use mac::{Host, checks, is_root, memory, runtime};
pub use mount::{Mount, is_mounted, mount, unmount};
pub use pipe::{Mailbox, forget, hand_down, write_to};
pub use scale::{SCALE, scale};
#[cfg(windows)]
pub use windows::{Feature, HcsError, Host, Service, checks, memory};

/// Outcome of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Ready.
    Ok,
    /// Not a blocker, or could not be determined.
    Warn,
    /// Windows containers cannot run until this is fixed.
    Fail,
}

/// One line of `silobox doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// What was looked at.
    pub name: &'static str,
    /// The outcome.
    pub verdict: Verdict,
    /// What was found and, if it is wrong, what to do.
    pub detail: String,
}
