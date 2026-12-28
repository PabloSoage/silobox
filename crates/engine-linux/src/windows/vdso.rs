//! The library that Linux gives to each program to know the time without a system call.
//!
//! It is in this program, which all the processes of a container have at the same address: nothing
//! has to be put anywhere when one starts. Its functions run as part of the program, in its stack
//! and without any lock.

use std::arch::global_asm;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;

use crate::{facts, memory, thread};

// A library with what programs look at to find a function: its parts, its list of names, and where
// each one is. The addresses are counted from its start.
global_asm!(
    ".balign 4096",
    "silobox_vdso:",
    // Of 64 bits, for x86-64, and that can be anywhere.
    ".byte 0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0",
    ".short 3, 62",
    ".long 1",
    ".quad 0, 64, 43f - silobox_vdso",
    ".long 0",
    ".short 64, 56, 2, 64, 5, 4",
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
    // Its sections, only for debuggers: the code, the list of names, the names, and those of these.
    ".balign 8",
    "43:",
    ".zero 64",
    ".long 45f - 44f, 1",
    ".quad 6, 30b - silobox_vdso, 30b - silobox_vdso, 43b - 30b",
    ".long 0, 0",
    ".quad 16, 0",
    ".long 46f - 44f, 11",
    ".quad 2, 8b - silobox_vdso, 8b - silobox_vdso, 40b - 8b",
    ".long 3, 1",
    ".quad 8, 24",
    ".long 47f - 44f, 3",
    ".quad 2, 7b - silobox_vdso, 7b - silobox_vdso, 3b - 7b",
    ".long 0, 0",
    ".quad 1, 0",
    ".long 48f - 44f, 3",
    ".quad 0, 0, 44f - silobox_vdso, 49f - 44f",
    ".long 0, 0",
    ".quad 1, 0",
    "44:",
    ".byte 0",
    "45:",
    ".asciz \".text\"",
    "46:",
    ".asciz \".dynsym\"",
    "47:",
    ".asciz \".dynstr\"",
    "48:",
    ".asciz \".shstrtab\"",
    "49:",
    "silobox_vdso_end:",
    ".balign 16",
    clock = sym clock,
    day = sym day,
    seconds = sym seconds,
);

unsafe extern "C" {
    fn silobox_vdso();
    static silobox_vdso_end: u8;
}

/// The one of 64 bits, for whoever looks at a program: it is not in its memory.
pub fn wide() -> &'static [u8] {
    let start = silobox_vdso as *const u8;
    // SAFETY: it is all that there is between both, which does not change.
    unsafe {
        std::slice::from_raw_parts(
            start,
            (&raw const silobox_vdso_end).offset_from_unsigned(start),
        )
    }
}

// The same for programs of 32 bits, which is copied to where they get to it, always the same place.
// Its functions go to code of 64 bits, which only tells the time, and write it themselves: if that
// goes wrong, it does in code of the program.
global_asm!(
    ".balign 16",
    "silobox_narrow_vdso:",
    ".byte 0x7f, 0x45, 0x4c, 0x46, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0",
    ".short 3, 3",
    ".long 1, 0, 52, 43f - silobox_narrow_vdso, 0",
    ".short 52, 32, 2, 40, 5, 4",
    ".long 1, 0, 0, 0",
    ".long silobox_narrow_vdso_end - silobox_narrow_vdso",
    ".long silobox_narrow_vdso_end - silobox_narrow_vdso, 5, 4096",
    ".long 2, 4f - silobox_narrow_vdso, 4f - silobox_narrow_vdso, 4f - silobox_narrow_vdso",
    ".long 5f - 4f, 5f - 4f, 4, 4",
    "4:",
    ".long 14, 9f - 7f",
    ".long 4, 6f - silobox_narrow_vdso",
    ".long 5, 7f - silobox_narrow_vdso",
    ".long 6, 8f - silobox_narrow_vdso",
    ".long 10, 3f - 7f",
    ".long 11, 16",
    ".long 0x6ffffff0, 40f - silobox_narrow_vdso",
    ".long 0x6ffffffc, 41f - silobox_narrow_vdso",
    ".long 0x6ffffffd, 2",
    ".long 0, 0",
    "5:",
    "6:",
    ".long 1, 5, 1, 0, 2, 3, 4, 0",
    "8:",
    ".long 0, 0, 0, 0",
    ".long 20f - 7f, 30f - silobox_narrow_vdso, 16",
    ".byte 0x12, 0",
    ".short 1",
    ".long 21f - 7f, 31f - silobox_narrow_vdso, 16",
    ".byte 0x12, 0",
    ".short 1",
    ".long 22f - 7f, 32f - silobox_narrow_vdso, 16",
    ".byte 0x12, 0",
    ".short 1",
    ".long 24f - 7f, 34f - silobox_narrow_vdso, 16",
    ".byte 0x12, 0",
    ".short 1",
    "40:",
    ".short 0, 2, 2, 2, 2, 0",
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
    ".asciz \"linux-gate.so.1\"",
    "20:",
    ".asciz \"__vdso_clock_gettime\"",
    "21:",
    ".asciz \"__vdso_gettimeofday\"",
    "22:",
    ".asciz \"__vdso_time\"",
    "24:",
    ".asciz \"__vdso_clock_gettime64\"",
    "23:",
    ".asciz \"LINUX_2.6\"",
    "3:",
    ".code32",
    // clock_gettime, with seconds of 32 bits.
    ".balign 16",
    "30:",
    "mov ecx, [esp + 4]",
    "call 50f",
    "cmp edx, -1",
    "mov ecx, [esp + 8]",
    "je 2f",
    "mov [ecx], eax",
    "mov [ecx + 4], edx",
    "xor eax, eax",
    "ret",
    "2:",
    "mov eax, 265",
    "jmp 51f",
    // gettimeofday.
    ".balign 16",
    "31:",
    "xor ecx, ecx",
    "call 50f",
    "push ebx",
    "mov ebx, [esp + 8]",
    "test ebx, ebx",
    "jz 2f",
    "mov [ebx], eax",
    "mov eax, edx",
    "xor edx, edx",
    "mov ecx, 1000",
    "div ecx",
    "mov [ebx + 4], eax",
    "2:",
    "mov ebx, [esp + 12]",
    "test ebx, ebx",
    "jz 2f",
    "mov dword ptr [ebx], 0",
    "mov dword ptr [ebx + 4], 0",
    "2:",
    "pop ebx",
    "xor eax, eax",
    "ret",
    // time.
    ".balign 16",
    "32:",
    "xor ecx, ecx",
    "call 50f",
    "mov ecx, [esp + 4]",
    "test ecx, ecx",
    "jz 2f",
    "mov [ecx], eax",
    "2:",
    "ret",
    // clock_gettime64.
    ".balign 16",
    "34:",
    "mov ecx, [esp + 4]",
    "call 50f",
    "cmp edx, -1",
    "je 2f",
    "push ebx",
    "mov ebx, [esp + 12]",
    "mov [ebx], eax",
    "mov [ebx + 4], ecx",
    "mov [ebx + 8], edx",
    "mov dword ptr [ebx + 12], 0",
    "pop ebx",
    "xor eax, eax",
    "ret",
    "2:",
    "mov ecx, [esp + 8]",
    "mov eax, 403",
    // The call that `eax` says, for the other clocks. `ecx` is already the second argument.
    "51:",
    "push ebx",
    "mov ebx, [esp + 8]",
    ".byte 0xff, 0x15",
    ".long {door}",
    "pop ebx",
    "ret",
    // What the clock `ecx` tells: the seconds in `eax` and `ecx`, and the rest in `edx`.
    "50:",
    ".byte 0x9a",
    ".long 52f - silobox_narrow_vdso + {quick}",
    ".short 0x33",
    "ret",
    ".code64",
    ".balign 16",
    "52:",
    // These are not of the program, and the function keeps them.
    "mov r12d, esp",
    "mov r13d, esi",
    "mov r14d, edi",
    "mov edi, ecx",
    "mov esp, esp",
    "and rsp, -16",
    "call qword ptr [rip + 53f]",
    "mov esi, r13d",
    "mov edi, r14d",
    "mov rcx, rax",
    "shr rcx, 32",
    // As when a call [goes back](crate::thread) to 32 bits, if Windows has made one.
    "mov r8d, 0x2b",
    "mov ss, r8d",
    "mov esp, r12d",
    "retf",
    ".balign 8",
    "53:",
    ".quad {clock}",
    // Its sections, as above.
    "43:",
    ".zero 40",
    ".long 45f - 44f, 1, 6, 30b - silobox_narrow_vdso, 30b - silobox_narrow_vdso, 43b - 30b",
    ".long 0, 0, 16, 0",
    ".long 46f - 44f, 11, 2, 8b - silobox_narrow_vdso, 8b - silobox_narrow_vdso, 40b - 8b",
    ".long 3, 1, 4, 16",
    ".long 47f - 44f, 3, 2, 7b - silobox_narrow_vdso, 7b - silobox_narrow_vdso, 3b - 7b",
    ".long 0, 0, 1, 0",
    ".long 48f - 44f, 3, 0, 0, 44f - silobox_narrow_vdso, 49f - 44f",
    ".long 0, 0, 1, 0",
    "44:",
    ".byte 0",
    "45:",
    ".asciz \".text\"",
    "46:",
    ".asciz \".dynsym\"",
    "47:",
    ".asciz \".dynstr\"",
    "48:",
    ".asciz \".shstrtab\"",
    "49:",
    "silobox_narrow_vdso_end:",
    ".balign 16",
    door = const memory::DOOR + thread::DOOR_PLACE as u64,
    quick = const memory::QUICK,
    clock = sym clock_for_narrow,
);

unsafe extern "C" {
    static silobox_narrow_vdso: u8;
    static silobox_narrow_vdso_end: u8;
}

/// The library for programs of 32 bits.
pub fn narrow() -> &'static [u8] {
    let (start, end) = (
        &raw const silobox_narrow_vdso,
        &raw const silobox_narrow_vdso_end,
    );
    // SAFETY: it is all that there is between both, which does not change.
    unsafe { std::slice::from_raw_parts(start, end as usize - start as usize) }
}

/// What a clock tells, as it goes in two registers.
#[repr(C)]
struct Time {
    seconds: i64,
    /// What is left, in nanoseconds, or -1 if only a call tells it.
    rest: i64,
}

/// What a clock tells.
unsafe extern "sysv64" fn clock_for_narrow(clock: i32) -> Time {
    let [seconds, rest] = match clock {
        0 | 5 | 11 => {
            let (seconds, rest) = of_day();
            [seconds, rest * 100]
        }
        1 | 4 | 6 | 7 => {
            let (seconds, rest) = facts::running();
            [seconds, rest.into()]
        }
        _ => [0, -1],
    };
    Time { seconds, rest }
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
