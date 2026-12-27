//! What this computer is and has, as macOS tells it.

use std::ffi::CStr;
use std::fmt::Write;

/// What Linux calls the kind of processor.
pub const MACHINE: &str = "aarch64";
/// The number of its programs, in their files.
pub const PROGRAMS: u64 = 183;
/// The same for programs of 32 bits, that these processors do not run.
pub const NARROW_PROGRAMS: Option<u64> = None;
/// The one that filters of calls get, `AUDIT_ARCH_AARCH64`.
pub const FILTERS: u32 = 0xc000_00b7;

/// What each ability is called by macOS and by Linux, and its bit in `AT_HWCAP`.
const ABILITIES: [(&CStr, &str, u32); 16] = [
    (c"hw.optional.floatingpoint", "fp", 0),
    (c"hw.optional.AdvSIMD", "asimd", 1),
    (c"hw.optional.arm.FEAT_AES", "aes", 3),
    (c"hw.optional.arm.FEAT_PMULL", "pmull", 4),
    (c"hw.optional.arm.FEAT_SHA1", "sha1", 5),
    (c"hw.optional.arm.FEAT_SHA256", "sha2", 6),
    (c"hw.optional.armv8_crc32", "crc32", 7),
    (c"hw.optional.arm.FEAT_LSE", "atomics", 8),
    (c"hw.optional.arm.FEAT_FP16", "fphp", 9),
    (c"hw.optional.arm.FEAT_FP16", "asimdhp", 10),
    (c"hw.optional.arm.FEAT_RDM", "asimdrdm", 12),
    (c"hw.optional.arm.FEAT_JSCVT", "jscvt", 13),
    (c"hw.optional.arm.FEAT_FCMA", "fcma", 14),
    (c"hw.optional.arm.FEAT_LRCPC", "lrcpc", 15),
    (c"hw.optional.arm.FEAT_SHA3", "sha3", 17),
    (c"hw.optional.arm.FEAT_DotProd", "asimddp", 20),
];

/// A number that macOS knows by its name.
fn number(name: &CStr) -> Option<u64> {
    let (mut out, mut size) = (0_u64, 8);
    let to = (&raw mut out).cast();
    // SAFETY: it says how much room there is.
    let done = unsafe { libc::sysctlbyname(name.as_ptr(), to, &mut size, std::ptr::null_mut(), 0) };
    (done == 0).then_some(out)
}

fn has(name: &CStr) -> bool {
    number(name).is_some_and(|n| n != 0)
}

/// What the processor can do, as Linux tells it to every program: `AT_HWCAP` and `AT_HWCAP2`.
pub fn abilities() -> [u64; 2] {
    let all = ABILITIES.iter().filter(|(name, ..)| has(name));
    [all.fold(0, |all, (.., bit)| all | 1 << bit), 0]
}

fn clock(which: libc::clockid_t) -> (i64, u32) {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: there is room for it.
    unsafe { libc::clock_gettime(which, &mut time) };
    (time.tv_sec, time.tv_nsec as u32)
}

/// The time since the start, in seconds and nanoseconds.
pub fn running() -> (i64, u32) {
    clock(libc::CLOCK_UPTIME_RAW)
}

/// The memory of the computer, all and free, in bytes.
pub fn physical_memory() -> (u64, u64) {
    let all = number(c"hw.memsize").unwrap_or(0);
    let page = number(c"hw.pagesize").unwrap_or(16 << 10);
    // What was read from files and nobody uses is also free.
    let pages = |name| number(name).unwrap_or(0) & 0xffff_ffff;
    let free = pages(c"vm.page_free_count") + pages(c"vm.page_purgeable_count");
    let free = free + pages(c"vm.page_pageable_external_count");
    (all, (free * page).min(all))
}

/// The processor where this thread is.
pub fn processor() -> u32 {
    let mut out = 0;
    // SAFETY: there is room for it.
    unsafe { pthread_cpu_number_np(&mut out) };
    out as u32
}

unsafe extern "C" {
    fn pthread_cpu_number_np(out: *mut usize) -> i32;
}

/// Makes all the threads of this process see what this one has written, and the opposite.
pub fn settle_writes() {
    // Taking rights away from a page that is in use makes macOS interrupt all the processors that
    // run this process.
    let page = 16 << 10;
    let kind = libc::MAP_PRIVATE | libc::MAP_ANON;
    let write = libc::PROT_READ | libc::PROT_WRITE;
    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
    // SAFETY: a page only for this.
    unsafe {
        let at = libc::mmap(std::ptr::null_mut(), page, write, kind, -1, 0);
        if at != libc::MAP_FAILED {
            at.cast::<u8>().write_volatile(1);
            libc::mprotect(at, page, libc::PROT_READ);
            libc::munmap(at, page);
        }
    }
}

/// Fills `buffer` with random bytes, and tells whether it could.
pub fn random(buffer: &mut [u8]) -> bool {
    // SAFETY: each part has the size it says.
    buffer
        .chunks_mut(256)
        .all(|part| unsafe { libc::getentropy(part.as_mut_ptr().cast(), part.len()) == 0 })
}

/// Hundredths of a second that the processors have been idle, in the kernel and in programs.
pub fn times() -> (u64, u64, u64) {
    /// `HOST_CPU_LOAD_INFO`: in programs, in the kernel, idle, and in programs with less right.
    const LOAD: i32 = 3;
    unsafe extern "C" {
        fn mach_host_self() -> u32;
        fn host_statistics(host: u32, what: i32, out: *mut u32, count: *mut u32) -> i32;
    }
    let mut all = [0_u32; 4];
    let mut count = 4;
    // SAFETY: there is room for the four.
    unsafe { host_statistics(mach_host_self(), LOAD, all.as_mut_ptr(), &mut count) };
    let [user, system, idle, nice] = all.map(u64::from);
    (idle, system, user + nice)
}

/// What `/proc/cpuinfo` says when there are `count` processors.
pub fn describe(count: usize) -> String {
    let mut names: Vec<_> = ABILITIES.iter().filter(|a| has(a.0)).map(|a| a.1).collect();
    names.dedup();
    let names = names.join(" ");
    let mut out = String::new();
    for i in 0..count {
        let _ = writeln!(
            out,
            "processor\t: {i}\nBogoMIPS\t: 48.00\nFeatures\t: {names}\n\
             CPU implementer\t: 0x61\nCPU architecture: 8\nCPU variant\t: 0x0\n\
             CPU part\t: 0x000\nCPU revision\t: 0\n"
        );
    }
    out
}
