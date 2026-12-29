//! Looks at what a program of this computer does with it, for `silobox audit --run`.
//!
//! The program is not touched: nothing is put in it, nobody stops it and nothing answers in place of the
//! system. It is the kernel who tells, to whoever may ask it.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(windows, target_os = "linux"))]
mod ports;
#[cfg(windows)]
mod windows;

use std::path::PathBuf;

#[cfg(target_os = "linux")]
pub use linux::run;
#[cfg(windows)]
pub use windows::run;

/// What to look at, and how.
#[derive(Debug, Clone)]
pub struct Look {
    /// Where to write it.
    pub file: PathBuf,
    /// The program and its arguments, as Windows wants them.
    pub command: String,
    /// The arguments alone, for the others.
    pub arguments: Vec<String>,
    /// The program alone.
    pub program: String,
    /// Whether it can change nothing of the computer.
    pub is_closed: bool,
    /// The devices that it can write in, even so. Only in Linux: in Windows it is their drivers who say it.
    pub devices: Vec<PathBuf>,
    /// Whether to tell also what it says encrypted, before it is. Only in Linux.
    pub is_open: bool,
    /// Whether it gets the rights of an administrator.
    pub is_elevated: bool,
}

/// Why a program could not be looked at.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Error(pub String);

/// Starts a program and tells what it does, until it and those that it started have ended. Gives how it
/// ended.
#[cfg(not(any(windows, target_os = "linux")))]
pub fn run(_: &Look, _: impl Fn() -> bool) -> Result<u32, Error> {
    let why = "a program can be looked at out of a container only in Windows and Linux yet; see run --audit";
    Err(Error(why.into()))
}
