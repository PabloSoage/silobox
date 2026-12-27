//! Containers that start with the computer: those with `--restart always` that nobody has stopped.
//!
//! Something has to call silobox then, as nothing of it is always running.

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(target_os = "macos")]
mod mac;
#[cfg(windows)]
mod windows;

use std::time::Duration;

use crate::Failure;
use crate::home::Home;
use crate::manage::print_line;
use crate::record::{Record, Restart};

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use linux::{is_on, turn_off, turn_on};
#[cfg(target_os = "macos")]
pub use mac::{is_on, turn_off, turn_on};
#[cfg(windows)]
pub use windows::{is_on, turn_off, turn_on};

impl Home {
    /// Starts the containers that have to be always running and are not. What the computer needs for
    /// them may still be starting too, so it is tried for a while. As nobody may be looking, what
    /// fails is also written in `startup.log`.
    pub fn start_all(&self) -> Result<(), Failure> {
        const TIMES: usize = 15;
        let mut left = self.records()?;
        left.retain(|record| self.is_wanted(record));
        let mut errors = String::new();
        for turn in 0..TIMES {
            if turn > 0 {
                std::thread::sleep(Duration::from_secs(2));
            }
            errors.clear();
            left.retain(|record| match self.start(record) {
                Ok(()) => {
                    print_line(record.title());
                    false
                }
                Err(error) => {
                    errors += &format!("{}: {error}\n", record.title());
                    true
                }
            });
            std::fs::write(self.startup_log(), &errors)?;
            if left.is_empty() {
                return Ok(());
            }
        }
        eprint!("{errors}");
        Err("not all of them have started".into())
    }

    fn is_wanted(&self, record: &Record) -> bool {
        let stopped = self.container(&record.id).with_extension("stop").exists();
        record.keep && record.settings.restart == Restart::Always && !stopped
    }
}
