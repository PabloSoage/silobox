//! What Windows tells about the time and the memory of its processes and threads.

use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThread, GetProcessTimes, GetThreadTimes,
    PROCESS_QUERY_INFORMATION,
};

use super::Spent;
use crate::shared;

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

/// What a process of Windows has used.
pub fn of(process: u32) -> Spent {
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

/// The memory that a process of Windows has in the computer.
pub fn resident(process: u32) -> u64 {
    let mut memory = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    let ask = |handle| {
        let size = memory.cb;
        // SAFETY: the structure has the size that it says, and Windows checks the handle.
        unsafe { K32GetProcessMemoryInfo(handle, &mut memory, size) };
    };
    with(process, ask);
    memory.WorkingSetSize as u64
}
