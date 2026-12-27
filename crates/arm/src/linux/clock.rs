//! Tells the time without a call to the kernel, as it does for its own programs: with a small library
//! that it puts in all of them.

use core::arch::global_asm;
use core::sync::atomic::{AtomicU64, Ordering};

use linux_raw_sys::general::*;

use crate::raw::ask;

/// The function of the kernel, if there is one.
static OWN: AtomicU64 = AtomicU64::new(0);

/// The number that the calls of the library of here have in their instruction, plus which one.
pub const QUICK: u32 = 0x51_1000;

// The library that programs of 32 bits see. Its functions are calls with a number that no program
// has, which are answered at once.
global_asm!(
    ".pushsection .rodata",
    ".balign 16",
    "silobox_arm_vdso:",
    ".byte 0x7f, 0x45, 0x4c, 0x46, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0",
    ".short 3, 40",
    ".long 1, 0, 52, 0, 0x05000000",
    ".short 52, 32, 2, 0, 0, 0",
    ".long 1, 0, 0, 0",
    ".long silobox_arm_vdso_end - silobox_arm_vdso",
    ".long silobox_arm_vdso_end - silobox_arm_vdso, 5, 4096",
    ".long 2, 4f - silobox_arm_vdso, 4f - silobox_arm_vdso, 4f - silobox_arm_vdso",
    ".long 5f - 4f, 5f - 4f, 4, 4",
    "4:",
    ".long 14, 9f - 7f",
    ".long 4, 6f - silobox_arm_vdso",
    ".long 5, 7f - silobox_arm_vdso",
    ".long 6, 8f - silobox_arm_vdso",
    ".long 10, 3f - 7f",
    ".long 11, 16",
    ".long 0x6ffffff0, 40f - silobox_arm_vdso",
    ".long 0x6ffffffc, 41f - silobox_arm_vdso",
    ".long 0x6ffffffd, 2",
    ".long 0, 0",
    "5:",
    "6:",
    ".long 1, 4, 1, 0, 2, 3, 0",
    "8:",
    ".long 0, 0, 0, 0",
    ".long 20f - 7f, 30f - silobox_arm_vdso, 8",
    ".byte 0x12, 0",
    ".short 1",
    ".long 21f - 7f, 31f - silobox_arm_vdso, 8",
    ".byte 0x12, 0",
    ".short 1",
    ".long 22f - 7f, 32f - silobox_arm_vdso, 8",
    ".byte 0x12, 0",
    ".short 1",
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
    ".asciz \"__vdso_clock_gettime64\"",
    "23:",
    ".asciz \"LINUX_2.6\"",
    "3:",
    ".balign 8",
    "30:",
    ".long 0xef511000, 0xe12fff1e",
    "31:",
    ".long 0xef511001, 0xe12fff1e",
    "32:",
    ".long 0xef511002, 0xe12fff1e",
    "silobox_arm_vdso_end:",
    ".popsection",
);

unsafe extern "C" {
    static silobox_arm_vdso: u8;
    static silobox_arm_vdso_end: u8;
}

/// The library, to put it in the memory of the program.
pub fn library() -> &'static [u8] {
    let (start, end) = (&raw const silobox_arm_vdso, &raw const silobox_arm_vdso_end);
    // SAFETY: both are the ends of what is above.
    unsafe { core::slice::from_raw_parts(start, end as usize - start as usize) }
}

/// Finds the function of the kernel in its library, that starts at `at`.
///
/// # Safety
///
/// It has to be what the kernel says, or zero.
pub unsafe fn find(at: u64) {
    const NAME: &[u8] = b"__kernel_clock_gettime";
    const LOAD: u32 = 1;
    const DYNAMIC: u32 = 2;
    if at == 0 {
        return;
    }
    // SAFETY: the kernel makes it, with all that a library has.
    unsafe {
        let word = |from: u64| (from as *const u64).read_unaligned();
        let half = |from: u64| (from as *const u16).read_unaligned();
        let table = at + word(at + 32);
        let (mut base, mut dynamic) = (at, 0);
        for i in 0..u64::from(half(at + 56)) {
            let piece = table + i * 56;
            match (piece as *const u32).read() {
                LOAD => base = (at + word(piece + 8)).wrapping_sub(word(piece + 16)),
                DYNAMIC => dynamic = at + word(piece + 8),
                _ => {}
            }
        }
        let (mut names, mut symbols, mut hashes) = (0, 0, 0);
        while dynamic != 0 && word(dynamic) != 0 {
            let place = base.wrapping_add(word(dynamic + 8));
            match word(dynamic) {
                4 => hashes = place,
                5 => names = place,
                6 => symbols = place,
                _ => {}
            }
            dynamic += 16;
        }
        // The old table says how many symbols there are. The new one does not, so they are looked at
        // until the names, that go after them.
        let count = match hashes {
            0 => names.saturating_sub(symbols) / 24,
            hashes => u64::from((hashes as *const u32).add(1).read()),
        };
        if names == 0 || symbols == 0 {
            return;
        }
        for i in 0..count.min(256) {
            let symbol = symbols + i * 24;
            let name = names + u64::from((symbol as *const u32).read());
            let name = core::ffi::CStr::from_ptr(name as *const core::ffi::c_char);
            if name.to_bytes() == NAME {
                OWN.store(base.wrapping_add(word(symbol + 8)), Ordering::Relaxed);
            }
        }
    }
}

/// The time of a clock: seconds, and what is left in millionths of thousandths. Or an error.
pub fn time(clock: u32) -> Result<[u64; 2], i32> {
    let mut out = [0_u64; 2];
    let own = OWN.load(Ordering::Relaxed);
    if own != 0 {
        // SAFETY: it is a function of the kernel, that is called so.
        let ok = unsafe {
            let own: extern "C" fn(i32, *mut [u64; 2]) -> i64 = core::mem::transmute(own);
            own(clock.cast_signed(), &raw mut out)
        };
        if ok == 0 {
            return Ok(out);
        }
    }
    let a = [clock.into(), (&raw mut out) as u64, 0, 0, 0, 0];
    // SAFETY: there is room.
    match unsafe { ask(__NR_clock_gettime, a) } {
        0 => Ok(out),
        error => Err(-error as i32),
    }
}
