//! What this computer is and has, as Windows and the processor tell it.

use std::arch::x86_64::{__cpuid, __cpuid_count};
use std::fmt::Write;
use std::sync::atomic::{AtomicI64, Ordering};

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::{
    FlushProcessWriteBuffers, GetCurrentProcessorNumber, GetSystemTimes,
};

/// What Linux calls the kind of processor.
pub const MACHINE: &str = "x86_64";
/// The number of its programs, in their files.
pub const PROGRAMS: u64 = 62;
/// The same for programs of 32 bits: the i386.
pub const NARROW_PROGRAMS: Option<u64> = Some(3);
/// The one that filters of calls get, `AUDIT_ARCH_X86_64`.
pub const FILTERS: u32 = 0xc000_003e;
/// The same for programs of 32 bits.
pub const NARROW_FILTERS: u32 = crate::filters::NARROW;

/// What the processor can do, as Linux tells it to every program: `AT_HWCAP` and `AT_HWCAP2`.
pub fn abilities() -> [u64; 2] {
    [__cpuid(1).edx.into(), 0]
}

/// The time since the start, in seconds and nanoseconds. Many programs ask for it all the time, so it
/// does no more than needed: a division by a number that is known is not one for the processor.
pub fn running() -> (i64, u32) {
    let (count, second) = count();
    if second == USUAL {
        return (count / USUAL, (count % USUAL) as u32 * 100);
    }
    split(count, second)
}

/// What all the computers of today count in a second.
const USUAL: i64 = 10_000_000;

/// The count of the clock that never goes back, and how much it counts in a second.
pub fn count() -> (i64, i64) {
    /// What this one does, once it is known. It does not change.
    static SECOND: AtomicI64 = AtomicI64::new(0);
    let mut count = 0;
    // SAFETY: writes on a number.
    unsafe { QueryPerformanceCounter(&mut count) };
    let mut second = SECOND.load(Ordering::Relaxed);
    if second == 0 {
        // SAFETY: as above.
        unsafe { QueryPerformanceFrequency(&mut second) };
        SECOND.store(second, Ordering::Relaxed);
    }
    (count, second)
}

fn split(count: i64, second: i64) -> (i64, u32) {
    let rest = i128::from(count % second) * 1_000_000_000 / i128::from(second);
    (count / second, rest as u32)
}

/// The memory of the computer, all and free, in bytes.
pub fn physical_memory() -> (u64, u64) {
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: the structure says its size.
    unsafe { GlobalMemoryStatusEx(&mut status) };
    (status.ullTotalPhys, status.ullAvailPhys)
}

/// The processor where this thread is.
pub fn processor() -> u32 {
    // SAFETY: takes no arguments.
    unsafe { GetCurrentProcessorNumber() }
}

/// Makes all the threads of this process see what this one has written, and the opposite.
pub fn settle_writes() {
    // SAFETY: takes no arguments.
    unsafe { FlushProcessWriteBuffers() };
}

/// Fills `buffer` with random bytes, and tells whether it could.
pub fn random(buffer: &mut [u8]) -> bool {
    buffer.chunks_mut(1 << 20).all(|part| {
        // SAFETY: the buffer has the size it says.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                part.as_mut_ptr(),
                part.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        status == 0
    })
}

/// Hundredths of a second that the processors have been idle, in the kernel and in programs.
pub fn times() -> (u64, u64, u64) {
    let mut all = [FILETIME::default(); 3];
    let [idle, kernel, user] = &mut all;
    // SAFETY: writes on three structures.
    unsafe { GetSystemTimes(idle, kernel, user) };
    let [idle, kernel, user] =
        all.map(|t| (u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime)) / 100_000);
    // Windows counts the idle time as of the kernel too.
    (idle, kernel.saturating_sub(idle), user)
}

/// What `/proc/cpuinfo` says when there are `count` processors.
pub fn describe(count: usize) -> String {
    let mut out = String::new();
    let brand = brand();
    let leaf = __cpuid(1);
    let family = (leaf.eax >> 8 & 15) + (leaf.eax >> 20 & 255);
    let model = leaf.eax >> 4 & 15 | (leaf.eax >> 16 & 15) << 4;
    let vendor = __cpuid(0);
    let vendor: Vec<u8> = [vendor.ebx, vendor.edx, vendor.ecx]
        .iter()
        .flat_map(|r| r.to_le_bytes())
        .collect();
    let vendor = String::from_utf8_lossy(&vendor);
    for i in 0..count {
        let _ = writeln!(
            out,
            "processor\t: {i}\nvendor_id\t: {vendor}\ncpu family\t: {family}\n\
             model\t\t: {model}\nmodel name\t: {brand}\nstepping\t: {}\n\
             cpu MHz\t\t: 3000.000\ncache size\t: 1024 KB\nphysical id\t: 0\n\
             siblings\t: {count}\ncore id\t\t: {i}\ncpu cores\t: {count}\n\
             fpu\t\t: yes\nwp\t\t: yes\nflags\t\t: {}\nbogomips\t: 6000.00\n\
             clflush size\t: 64\ncache_alignment\t: 64\n\
             address sizes\t: 48 bits physical, 48 bits virtual\n",
            leaf.eax & 15,
            flags()
        );
    }
    out
}

fn brand() -> String {
    if __cpuid(0x8000_0000).eax < 0x8000_0004 {
        return "unknown".into();
    }
    let bytes: Vec<u8> = (0x8000_0002_u32..=0x8000_0004)
        .map(__cpuid)
        .flat_map(|r| [r.eax, r.ebx, r.ecx, r.edx])
        .flat_map(u32::to_le_bytes)
        .collect();
    let text = String::from_utf8_lossy(&bytes);
    text.trim_matches(|c: char| c == '\0' || c == ' ')
        .to_owned()
}

fn flags() -> String {
    let (one, seven, more) = (__cpuid(1), __cpuid_count(7, 0), __cpuid(0x8000_0001));
    let mut out = "fpu".to_owned();
    for (register, bit, name) in [
        (one.edx, 4, "tsc"),
        (one.edx, 8, "cx8"),
        (one.edx, 15, "cmov"),
        (one.edx, 23, "mmx"),
        (one.edx, 24, "fxsr"),
        (one.edx, 25, "sse"),
        (one.edx, 26, "sse2"),
        (one.edx, 28, "ht"),
        (more.edx, 11, "syscall"),
        (more.edx, 20, "nx"),
        (more.edx, 27, "rdtscp"),
        (more.edx, 29, "lm"),
        (one.ecx, 0, "pni"),
        (one.ecx, 1, "pclmulqdq"),
        (one.ecx, 9, "ssse3"),
        (one.ecx, 12, "fma"),
        (one.ecx, 13, "cx16"),
        (one.ecx, 19, "sse4_1"),
        (one.ecx, 20, "sse4_2"),
        (one.ecx, 22, "movbe"),
        (one.ecx, 23, "popcnt"),
        (one.ecx, 25, "aes"),
        (one.ecx, 26, "xsave"),
        (one.ecx, 28, "avx"),
        (one.ecx, 29, "f16c"),
        (one.ecx, 30, "rdrand"),
        (more.ecx, 0, "lahf_lm"),
        (more.ecx, 5, "abm"),
        (seven.ebx, 0, "fsgsbase"),
        (seven.ebx, 3, "bmi1"),
        (seven.ebx, 5, "avx2"),
        (seven.ebx, 8, "bmi2"),
        (seven.ebx, 9, "erms"),
        (seven.ebx, 16, "avx512f"),
        (seven.ebx, 17, "avx512dq"),
        (seven.ebx, 18, "rdseed"),
        (seven.ebx, 19, "adx"),
        (seven.ebx, 29, "sha_ni"),
        (seven.ebx, 30, "avx512bw"),
        (seven.ebx, 31, "avx512vl"),
    ] {
        if register >> bit & 1 != 0 {
            out.push(' ');
            out.push_str(name);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clock_goes_on() {
        assert_eq!(split(35, 10), (3, 500_000_000));
        // The first time it asks how fast it is.
        let first = running();
        let all: Vec<_> = (0..1000).map(|_| running()).collect();
        assert!(first <= all[0] && all.is_sorted(), "{first:?} {all:?}");
        assert!(
            all.iter()
                .all(|t| t.0 - first.0 <= 5 && t.1 < 1_000_000_000)
        );
    }
}
