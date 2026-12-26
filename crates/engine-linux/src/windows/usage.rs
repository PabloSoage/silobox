//! The time of the processor that each process has used. Windows counts it for its processes,
//! which run one of Linux after another.

use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThread, GetProcessTimes, GetThreadTimes,
    PROCESS_QUERY_INFORMATION,
};

use crate::calls::Structure;
use crate::shared;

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
        self.before = own();
        // SAFETY: takes no arguments.
        self.windows = unsafe { GetCurrentProcessId() };
    }

    /// Until now.
    pub fn spent(&self) -> Spent {
        self.end
            .unwrap_or_else(|| of(self.windows).since(self.before))
    }

    /// The memory that it has in the computer.
    pub fn resident(&self) -> u64 {
        let mut memory = PROCESS_MEMORY_COUNTERS {
            cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        let ask = |handle| {
            let size = memory.cb;
            // SAFETY: the structure has the size that it says, and Windows checks the handle.
            unsafe { K32GetProcessMemoryInfo(handle, &mut memory, size) };
        };
        with(self.windows, ask);
        memory.WorkingSetSize as u64
    }

    /// Stops counting.
    pub fn finish(&mut self) {
        self.end = Some(self.spent());
    }
}

type Times = unsafe extern "system" fn(
    HANDLE,
    *mut FILETIME,
    *mut FILETIME,
    *mut FILETIME,
    *mut FILETIME,
) -> i32;

/// Asks for the times of a process or of a thread.
unsafe fn ask(function: Times, handle: HANDLE) -> Spent {
    let mut times = [FILETIME::default(); 4];
    let [made, ended, system, user] = &mut times;
    // SAFETY: the caller gives a handle of the right kind, and all the times can be written.
    if unsafe { function(handle, made, ended, system, user) } == 0 {
        return Spent::default();
    }
    let read = |t: &FILETIME| {
        let count = u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime);
        Duration::from_nanos(count * 100)
    };
    Spent {
        user: read(user),
        system: read(system),
    }
}

fn own() -> Spent {
    // SAFETY: the handle is always valid.
    unsafe { ask(GetProcessTimes, GetCurrentProcess()) }
}

/// What this thread has used.
pub fn of_thread() -> Spent {
    // SAFETY: the handle is always valid.
    unsafe { ask(GetThreadTimes, GetCurrentThread()) }
}

/// What another thread of this process of Windows has used, by its handle.
pub fn of_this(thread: usize) -> Spent {
    // SAFETY: Windows checks the handle.
    unsafe { ask(GetThreadTimes, thread as HANDLE) }
}

fn of(process: u32) -> Spent {
    // SAFETY: the handle is of a process.
    with(process, |handle| unsafe { ask(GetProcessTimes, handle) }).unwrap_or_default()
}

/// Does something with a process of Windows, if it is there.
fn with<T>(process: u32, f: impl FnOnce(HANDLE) -> T) -> Option<T> {
    // SAFETY: the handle is closed here, if there is one.
    unsafe {
        if process == GetCurrentProcessId() {
            return Some(f(GetCurrentProcess()));
        }
        if process == 0 {
            return None;
        }
        let handle = shared::open_process(process, PROCESS_QUERY_INFORMATION);
        if handle.is_null() {
            return None;
        }
        let out = f(handle);
        CloseHandle(handle);
        Some(out)
    }
}
