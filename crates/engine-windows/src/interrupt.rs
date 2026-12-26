//! Ctrl+C and the closing of the terminal, noticed so that a container can be cleaned up.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};

use crate::types::Error;
use crate::win::last_error;

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn handler(event: u32) -> i32 {
    INTERRUPTED.store(true, Ordering::Relaxed);
    if !matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        // The terminal is closing: Windows ends the process as soon as this returns, or after
        // a few seconds. Those are for the cleanup, which ends the process itself.
        std::thread::sleep(Duration::from_secs(60));
    }
    1
}

/// From now on Ctrl+C does not end silobox, and [`interrupted`] tells that it came.
pub fn catch_interrupts() -> Result<(), Error> {
    // SAFETY: the handler is a function that lives as long as the process.
    if unsafe { SetConsoleCtrlHandler(Some(handler), 1) } == 0 {
        return Err(last_error("SetConsoleCtrlHandler"));
    }
    Ok(())
}

/// Whether the user asked to stop.
pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::Relaxed)
}
