//! What Linux tells about the time and the memory of its processes and threads.

use std::time::Duration;

use super::Spent;

fn time(clock: i32) -> Duration {
    // SAFETY: there is room for it.
    unsafe {
        let mut time: libc::timespec = std::mem::zeroed();
        match libc::clock_gettime(clock, &mut time) {
            0 => Duration::new(time.tv_sec as u64, time.tv_nsec as u32),
            _ => Duration::ZERO,
        }
    }
}

/// The clock of what a process or a thread uses, that Linux makes with its number.
fn clock(number: u32, is_thread: bool) -> i32 {
    !number.cast_signed() << 3 | 2 | i32::from(is_thread) << 2
}

fn ask(who: i32) -> libc::rusage {
    // SAFETY: there is room for it.
    unsafe {
        let mut out: libc::rusage = std::mem::zeroed();
        libc::getrusage(who, &mut out);
        out
    }
}

fn both(who: i32) -> Spent {
    let info = ask(who);
    let time =
        |t: libc::timeval| Duration::new(t.tv_sec as u64, 0) + Duration::from_micros(t.tv_usec as u64);
    Spent {
        user: time(info.ru_utime),
        system: time(info.ru_stime),
    }
}

/// What this thread has used.
pub fn of_thread() -> Spent {
    both(libc::RUSAGE_THREAD)
}

/// What another thread of this process has used, by its handle: its number.
pub fn of_this(thread: usize) -> Spent {
    Spent {
        user: time(clock(thread as u32, true)),
        system: Duration::ZERO,
    }
}

/// What a thread of another process has used, by its number.
pub fn of_other(thread: usize) -> Duration {
    time(clock(thread as u32, true))
}

/// What a process has used. Of the others, all in one.
pub fn of(process: u32) -> Spent {
    match process {
        0 => Spent::default(),
        _ if process == std::process::id() => both(libc::RUSAGE_SELF),
        _ => Spent {
            user: time(clock(process, false)),
            system: Duration::ZERO,
        },
    }
}

/// The most memory that a process has had in the computer. Only each knows its own.
pub fn resident(process: u32) -> u64 {
    if process != std::process::id() {
        return 0;
    }
    (ask(libc::RUSAGE_SELF).ru_maxrss as u64) << 10
}
