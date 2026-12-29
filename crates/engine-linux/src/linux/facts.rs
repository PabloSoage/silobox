//! What this computer is and has, as Linux tells it. What is in files is read before this process
//! cannot open any.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::OnceLock;

/// What Linux calls the kind of processor.
pub const MACHINE: &str = "x86_64";
/// The number of its programs, in their files.
pub const PROGRAMS: u64 = 62;
/// The same for programs of 32 bits, that do not run here yet.
pub const NARROW_PROGRAMS: Option<u64> = None;
/// The one that filters of calls get, `AUDIT_ARCH_X86_64`.
pub const FILTERS: u32 = 0xc000_003e;
/// The same for programs of 32 bits.
pub const NARROW_FILTERS: u32 = 0x4000_0003;

/// What the processor can do, as Linux tells it to every program: `AT_HWCAP` and `AT_HWCAP2`.
pub fn abilities() -> [u64; 2] {
    // SAFETY: takes no pointers.
    unsafe {
        [
            libc::getauxval(libc::AT_HWCAP),
            libc::getauxval(libc::AT_HWCAP2),
        ]
    }
}

/// How many processors this process can use.
pub fn processors() -> usize {
    static COUNT: OnceLock<usize> = OnceLock::new();
    *COUNT.get_or_init(|| {
        // SAFETY: there is room for it.
        let count = unsafe {
            let mut all: libc::cpu_set_t = std::mem::zeroed();
            libc::sched_getaffinity(0, size_of_val(&all), &mut all);
            libc::CPU_COUNT(&all)
        };
        usize::try_from(count).unwrap_or(1).max(1)
    })
}

/// The time since the start, in seconds and nanoseconds.
pub fn running() -> (i64, u32) {
    // SAFETY: there is room for it.
    unsafe {
        let mut time: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time);
        (time.tv_sec, time.tv_nsec as u32)
    }
}

/// The memory of the computer, all and free, in bytes.
pub fn physical_memory() -> (u64, u64) {
    // SAFETY: there is room for it.
    unsafe {
        let mut info: libc::sysinfo = std::mem::zeroed();
        libc::sysinfo(&mut info);
        let unit = u64::from(info.mem_unit);
        (info.totalram * unit, (info.freeram + info.bufferram) * unit)
    }
}

/// The processor where this thread is.
pub fn processor() -> u32 {
    // SAFETY: takes nothing.
    unsafe { libc::sched_getcpu() }.max(0).cast_unsigned()
}

/// Makes all the threads of this process see what this one has written, and the opposite.
pub fn settle_writes() {
    /// `MEMBARRIER_CMD_GLOBAL`
    const ALL: i32 = 1;
    // SAFETY: takes no pointers.
    unsafe { libc::syscall(libc::SYS_membarrier, ALL, 0, 0) };
}

/// Fills `buffer` with random bytes, and tells whether it could.
pub fn random(buffer: &mut [u8]) -> bool {
    // SAFETY: each part has the size it says.
    buffer.chunks_mut(256).all(|part| unsafe {
        libc::getrandom(part.as_mut_ptr().cast(), part.len(), 0) == part.len() as isize
    })
}

/// Hundredths of a second that the processors have been idle, in the kernel and in programs.
pub fn times() -> (u64, u64, u64) {
    let mut bytes = [0; 512];
    let size = TIMES
        .get()
        .and_then(|f| f.as_ref()?.read_at(&mut bytes, 0).ok());
    let text = String::from_utf8_lossy(&bytes[..size.unwrap_or(0)]);
    let first = text.lines().next().unwrap_or_default();
    let all: Vec<u64> = first
        .split_whitespace()
        .skip(1)
        .filter_map(|w| w.parse().ok())
        .collect();
    let at = |i: usize| all.get(i).copied().unwrap_or(0);
    (at(3) + at(4), at(2) + at(5) + at(6), at(0) + at(1))
}

/// What `/proc/cpuinfo` says.
static PROCESSORS: OnceLock<String> = OnceLock::new();

/// Where Linux tells the times of the processors.
static TIMES: OnceLock<Option<File>> = OnceLock::new();

/// Reads what later cannot be read.
pub fn prepare() {
    PROCESSORS.get_or_init(|| std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default());
    TIMES.get_or_init(|| File::open("/proc/stat").ok());
}

/// What `/proc/cpuinfo` says when there are `count` processors.
pub fn describe(count: usize) -> String {
    let text = PROCESSORS.get().map_or("", String::as_str);
    let all = text.split("\n\n").filter(|p| !p.trim().is_empty());
    all.take(count).map(|p| p.to_owned() + "\n\n").collect()
}
