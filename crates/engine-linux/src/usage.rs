//! The time of the processor that each process has used. The system counts it for its processes,
//! which run one of Linux after another.

use std::time::Duration;

use crate::calls::Structure;

#[cfg_attr(windows, path = "windows/spent.rs")]
#[cfg_attr(target_os = "macos", path = "mac/spent.rs")]
#[cfg_attr(target_os = "linux", path = "linux/spent.rs")]
mod spent;

#[cfg(target_os = "linux")]
pub use spent::of as of_process;
#[cfg(target_os = "macos")]
pub use spent::{ask, ticks};
pub use spent::{of_this, of_thread};

/// Time of the program, and of the system for it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Spent {
    /// In the code of the program.
    pub user: Duration,
    /// In Windows.
    pub system: Duration,
}

impl Spent {
    /// Both.
    pub fn all(self) -> Duration {
        self.user + self.system
    }

    fn since(self, before: Self) -> Self {
        Self {
            user: self.user.saturating_sub(before.user),
            system: self.system.saturating_sub(before.system),
        }
    }

    /// The two together.
    pub fn and(self, other: Self) -> Self {
        Self {
            user: self.user + other.user,
            system: self.system + other.system,
        }
    }

    /// In hundredths of a second.
    pub fn ticks(self) -> [u64; 2] {
        [self.user, self.system].map(|t| t.as_millis() as u64 / 10)
    }

    /// As `struct rusage`, with the memory in bytes.
    pub fn report(self, memory: u64) -> Vec<u8> {
        let mut out = Structure::default();
        for time in [self.user, self.system] {
            out = out.u64(time.as_secs()).u64(time.subsec_micros().into());
        }
        out.u64(memory >> 10).zeros(144).0
    }
}

/// What a process has used.
#[derive(Debug, Default)]
pub struct Usage {
    /// The process of Windows that runs it. 0 if it is the one of its parent, or none yet.
    windows: u32,
    /// What that one had used when it started.
    before: Spent,
    /// All that it used, once it has ended.
    end: Option<Spent>,
    /// What its children had used, those that it knows that have ended.
    pub children: Spent,
}

impl Usage {
    /// Starts counting, in the process of Windows that runs it.
    pub fn begin(&mut self) {
        self.windows = std::process::id();
        self.before = spent::of(self.windows);
    }

    /// Until now.
    pub fn spent(&self) -> Spent {
        self.end
            .unwrap_or_else(|| spent::of(self.windows).since(self.before))
    }

    /// The memory that it has in the computer.
    pub fn resident(&self) -> u64 {
        spent::resident(self.windows)
    }

    /// Stops counting.
    pub fn finish(&mut self) {
        self.end = Some(self.spent());
    }
}
