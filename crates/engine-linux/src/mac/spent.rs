//! What macOS tells about the time and the memory of its processes and threads.

use std::time::Duration;

use super::Spent;

/// What this thread has used.
pub fn of_thread() -> Spent {
    // SAFETY: always right.
    of_this(unsafe { libc::pthread_self() } as usize)
}

/// What another thread of this process of macOS has used, by its handle.
pub fn of_this(thread: usize) -> Spent {
    // SAFETY: the thread is there while it is known, and the structure has the size it says.
    unsafe {
        let mut info: libc::thread_basic_info = std::mem::zeroed();
        let mut count = (size_of_val(&info) / 4) as u32;
        let port = libc::pthread_mach_thread_np(thread as libc::pthread_t);
        let what = libc::THREAD_BASIC_INFO as u32;
        let out = (&raw mut info).cast();
        if libc::thread_info(port, what, out, &mut count) != 0 {
            return Spent::default();
        }
        let time = |t: libc::time_value_t| {
            Duration::new(t.seconds as u64, 0) + Duration::from_micros(t.microseconds as u64)
        };
        Spent {
            user: time(info.user_time),
            system: time(info.system_time),
        }
    }
}

/// What a process of macOS has used.
pub fn of(process: u32) -> Spent {
    let info = ask(process);
    Spent {
        user: ticks(info.ri_user_time),
        system: ticks(info.ri_system_time),
    }
}

/// The time that a number of ticks of the processor is.
pub fn ticks(count: u64) -> Duration {
    unsafe extern "C" {
        fn mach_timebase_info(rate: *mut [u32; 2]) -> i32;
    }
    static RATE: std::sync::OnceLock<(u64, u64)> = std::sync::OnceLock::new();
    let (up, down) = *RATE.get_or_init(|| {
        let mut rate = [1; 2];
        // SAFETY: there is room for both.
        unsafe { mach_timebase_info(&mut rate) };
        (rate[0].into(), rate[1].into())
    });
    Duration::from_nanos((u128::from(count) * u128::from(up) / u128::from(down)) as u64)
}

/// All that macOS tells of a process, or zeros.
pub fn ask(process: u32) -> libc::rusage_info_v2 {
    // SAFETY: zeros are right, and the structure is the one of its number.
    unsafe {
        let mut info: libc::rusage_info_v2 = std::mem::zeroed();
        let out = (&raw mut info).cast();
        if process != 0 {
            libc::proc_pid_rusage(process.cast_signed(), libc::RUSAGE_INFO_V2, out);
        }
        info
    }
}

/// The memory that a process of macOS has in the computer.
pub fn resident(process: u32) -> u64 {
    ask(process).ri_phys_footprint
}
