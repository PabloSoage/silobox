//! The library that Linux gives to each program to know the time without a system call.
//!
//! It is in this program, which all the processes of a container have at the same address: nothing
//! has to be put anywhere when one starts. Its functions run as part of the program, in its stack
//! and without any lock.

use std::arch::global_asm;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;

use crate::{facts, thread};

// A library with what programs look at to find a function: its parts, its list of names, and where
// each one is. The addresses are counted from its start.
global_asm!(
    ".balign 4096",
    "silobox_vdso:",
    // Of 64 bits, for x86-64, and that can be anywhere.
    ".byte 0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0",
    ".short 3, 62",
    ".long 1",
    ".quad 0, 64, 0",
    ".long 0",
    ".short 64, 56, 2, 0, 0, 0",
    // All of it, to read and run.
    ".long 1, 5",
    ".quad 0, 0, 0",
    ".quad silobox_vdso_end - silobox_vdso, silobox_vdso_end - silobox_vdso, 4096",
    // Where the rest is.
    ".long 2, 4",
    ".quad 4f - silobox_vdso, 4f - silobox_vdso, 4f - silobox_vdso, 5f - 4f, 5f - 4f, 8",
    "4:",
    ".quad 14, 9f - 7f",
    ".quad 4, 6f - silobox_vdso",
    ".quad 5, 7f - silobox_vdso",
    ".quad 6, 8f - silobox_vdso",
    ".quad 10, 3f - 7f",
    ".quad 11, 24",
    // The versions, that Go wants.
    ".quad 0x6ffffff0, 40f - silobox_vdso",
    ".quad 0x6ffffffc, 41f - silobox_vdso",
    ".quad 0x6ffffffd, 2",
    ".quad 0, 0",
    "5:",
    // One list with the three.
    "6:",
    ".long 1, 4, 1, 0, 2, 3, 0",
    ".balign 8",
    "8:",
    ".quad 0, 0, 0",
    ".long 20f - 7f",
    ".byte 0x12, 0",
    ".short 1",
    ".quad 30f - silobox_vdso, 5",
    ".long 21f - 7f",
    ".byte 0x12, 0",
    ".short 1",
    ".quad 31f - silobox_vdso, 5",
    ".long 22f - 7f",
    ".byte 0x12, 0",
    ".short 1",
    ".quad 32f - silobox_vdso, 5",
    // The version of each one, and those that there are: the one of the file, and that of Linux.
    "40:",
    ".short 0, 2, 2, 2",
    "41:",
    ".short 1, 1, 1, 1",
    ".long 0x0deebfa1, 20, 28",
    ".long 9f - 7f, 0",
    ".short 1, 0, 2, 1",
    ".long 0x03ae75f6, 20, 0",
    ".long 23f - 7f, 0",
    "7:",
    ".byte 0",
    "9:",
    ".asciz \"linux-vdso.so.1\"",
    "20:",
    ".asciz \"__vdso_clock_gettime\"",
    "21:",
    ".asciz \"__vdso_gettimeofday\"",
    "22:",
    ".asciz \"__vdso_time\"",
    "23:",
    ".asciz \"LINUX_2.6\"",
    "3:",
    ".balign 16",
    "30:",
    "jmp {clock}",
    ".balign 16",
    "31:",
    "jmp {day}",
    ".balign 16",
    "32:",
    "jmp {seconds}",
    "silobox_vdso_end:",
    ".balign 16",
    clock = sym clock,
    day = sym day,
    seconds = sym seconds,
);

unsafe extern "C" {
    fn silobox_vdso();
}

/// Where it starts, for the programs.
pub fn start() -> Option<u64> {
    Some(silobox_vdso as *const () as u64)
}

/// The time of day, in seconds and in parts of 100 ns.
fn of_day() -> (i64, i64) {
    /// From 1601, where Windows starts to count, to 1970.
    const BEFORE: i64 = 11_644_473_600;
    let mut time = FILETIME::default();
    // SAFETY: writes on a structure.
    unsafe { GetSystemTimePreciseAsFileTime(&mut time) };
    let all = i64::from(time.dwHighDateTime) << 32 | i64::from(time.dwLowDateTime);
    (all / 10_000_000 - BEFORE, all % 10_000_000)
}

/// `clock_gettime`. For the other clocks it is a call.
unsafe extern "sysv64" fn clock(clock: i32, place: *mut [i64; 2]) -> i64 {
    let time = match clock {
        0 | 5 | 11 => {
            let (seconds, rest) = of_day();
            [seconds, rest * 100]
        }
        1 | 4 | 6 | 7 => {
            let (seconds, rest) = facts::running();
            [seconds, rest.into()]
        }
        // SAFETY: it is a program who asks for it, with its thread.
        _ => return unsafe { thread::call(228, clock as u64, place as u64) },
    };
    // SAFETY: the program says that it is there. If not, it is the one that fails, as in Linux.
    unsafe { place.write_unaligned(time) };
    0
}

/// `gettimeofday`. Nobody has used the time zone for decades.
unsafe extern "sysv64" fn day(place: *mut [i64; 2], zone: *mut u64) -> i64 {
    // SAFETY: as above.
    unsafe {
        if !place.is_null() {
            let (seconds, rest) = of_day();
            place.write_unaligned([seconds, rest / 10]);
        }
        if !zone.is_null() {
            zone.write_unaligned(0);
        }
    }
    0
}

/// `time`.
unsafe extern "sysv64" fn seconds(place: *mut i64) -> i64 {
    let (seconds, _) = of_day();
    if !place.is_null() {
        // SAFETY: as above.
        unsafe { place.write_unaligned(seconds) };
    }
    seconds
}
