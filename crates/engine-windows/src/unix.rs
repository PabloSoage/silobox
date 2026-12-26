//! The terminal silobox runs in, and the signals that ask it to end, where there is no Windows.

use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::termios::{OptionalActions, Termios, isatty, tcgetattr, tcgetwinsize, tcsetattr};

use crate::types::Error;

/// The terminal, passing every key on and drawing what the program sends. Dropping it puts it
/// back as it was.
pub struct Terminal(Termios);

impl Terminal {
    /// Takes the terminal over. Fails if the input or the output is not one.
    pub fn take() -> Result<Self, Error> {
        if !isatty(io::stdin()) || !isatty(io::stdout()) {
            return Err(Error::Io(io::Error::other(
                "-t needs a terminal for input and output",
            )));
        }
        let before = tcgetattr(io::stdin()).map_err(io::Error::from)?;
        let mut raw = before.clone();
        raw.make_raw();
        tcsetattr(io::stdin(), OptionalActions::Now, &raw).map_err(io::Error::from)?;
        Ok(Self(before))
    }

    /// Rows and columns that can be seen.
    pub fn size() -> Option<[u16; 2]> {
        let size = tcgetwinsize(io::stdout()).ok()?;
        (size.ws_row > 0 && size.ws_col > 0).then_some([size.ws_row, size.ws_col])
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = tcsetattr(io::stdin(), OptionalActions::Now, &self.0);
    }
}

/// What is typed, with no key treated as the end of it.
#[derive(Default)]
pub struct Keys(());

impl Read for Keys {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        // Without what the standard library keeps for later.
        loop {
            match rustix::io::read(io::stdin(), &mut *buffer) {
                Err(rustix::io::Errno::INTR) => {}
                other => return Ok(other?),
            }
        }
    }
}

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handler(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

/// From now on Ctrl+C does not end silobox, and [`interrupted`] tells that it came.
pub fn catch_interrupts() -> Result<(), Error> {
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: zero is good for this structure.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = handler as extern "C" fn(libc::c_int) as usize;
        action.sa_flags = libc::SA_RESTART;
        // SAFETY: the handler only writes a number that any thread can, and lives for ever.
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
            return Err(Error::Io(io::Error::last_os_error()));
        }
    }
    Ok(())
}

/// Whether the user asked to stop.
pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::Relaxed)
}

/// Only Windows passes its input and output on to those that have others.
pub fn keep_console_private() {}
