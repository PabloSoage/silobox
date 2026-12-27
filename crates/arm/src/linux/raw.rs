//! Calls to the kernel, and memory that may not be there. Nothing here needs a C library.

use core::arch::{asm, naked_asm};
use core::sync::atomic::{AtomicU32, Ordering};

use linux_raw_sys::general::*;

/// Asks the kernel for something, as it comes.
///
/// # Safety
///
/// Whatever the call does with its arguments has to be right.
pub unsafe fn ask(number: u32, a: [u64; 6]) -> i64 {
    let answer: i64;
    // SAFETY: as the kernel says that it is called. The rest is of who calls.
    unsafe {
        asm!(
            "svc #0",
            in("x8") u64::from(number),
            inlateout("x0") a[0] => answer,
            in("x1") a[1], in("x2") a[2], in("x3") a[3], in("x4") a[4], in("x5") a[5],
            options(nostack),
        );
    }
    answer
}

/// The same, for a call that may take long. If a signal waits, or comes meanwhile, it is not done, or
/// not to its end.
///
/// # Safety
///
/// As above. `waits` has to be good.
#[unsafe(naked)]
pub unsafe extern "C" fn ask_long(waits: *const u32, a: *const u64, number: u64) -> i64 {
    naked_asm!(
        "mov x9, x0",
        "mov x10, x1",
        "mov x8, x2",
        "ldp x0, x1, [x10]",
        "ldp x2, x3, [x10, #16]",
        "ldp x4, x5, [x10, #32]",
        ".globl silobox_arm_ask",
        "silobox_arm_ask:",
        "ldr w9, [x9]",
        "cbnz w9, 2f",
        "svc #0",
        ".globl silobox_arm_asked",
        "silobox_arm_asked:",
        "ret",
        "2: mov x0, #-4",
        "ret",
    )
}

/// Reads from memory that may not be there: less than zero if it is not.
#[unsafe(naked)]
unsafe extern "C" fn read_half(at: u64) -> i64 {
    naked_asm!(
        ".globl silobox_arm_memory",
        "silobox_arm_memory:",
        "ldrh w0, [x0]",
        "ret",
    )
}

/// Copies memory that may not be there. Says how much is left, so zero if it was all there.
#[unsafe(naked)]
unsafe extern "C" fn copy_some(to: *mut u8, from: *const u8, size: usize) -> i64 {
    naked_asm!(
        "2: cmp x2, #8",
        "b.lo 3f",
        "ldr x3, [x1], #8",
        "str x3, [x0], #8",
        "sub x2, x2, #8",
        "b 2b",
        "3: cbz x2, 4f",
        "ldrb w3, [x1], #1",
        "strb w3, [x0], #1",
        "sub x2, x2, #1",
        "b 3b",
        "4: mov x0, xzr",
        "ret",
        ".globl silobox_arm_missing",
        "silobox_arm_missing:",
        "mov x0, #-1",
        "ret",
    )
}

unsafe extern "C" {
    #[link_name = "silobox_arm_ask"]
    static ASK: u8;
    #[link_name = "silobox_arm_asked"]
    static ASKED: u8;
    #[link_name = "silobox_arm_missing"]
    static MISSING: u8;
}

/// Where to go on if a signal came just before a long call.
pub fn ask_again(pc: u64) -> Option<u64> {
    let (first, end) = ((&raw const ASK) as u64, (&raw const ASKED) as u64);
    // The last one is that of a call that has not started, or that starts again. There what the
    // first one needs is gone, so the call is left as interrupted.
    match pc {
        _ if pc == first => Some(first),
        _ if (first + 4..end).contains(&pc) => Some(end + 4),
        _ => None,
    }
}

/// Where to go on if memory was not there, for those that expect it.
pub fn missing(pc: u64) -> Option<u64> {
    let half = read_half as *const () as u64;
    let copy = copy_some as *const () as u64;
    let end = (&raw const MISSING) as u64;
    ((half..half + 8).contains(&pc) || (copy..end).contains(&pc)).then_some(end)
}

/// Half a word of the program, if it is there.
pub fn peek(at: u32) -> Option<u16> {
    // SAFETY: if it is not, the signal goes on after it.
    let half = unsafe { read_half(at.into()) };
    u16::try_from(half).ok()
}

/// Reads something of the program, if it is there.
pub fn get<T: Copy>(at: u32) -> Option<T> {
    let mut out = core::mem::MaybeUninit::<T>::uninit();
    // SAFETY: there is room for it, and if it is not there, the signal goes on after it. Those who
    // call this only ask for numbers, that are good with any bits.
    unsafe {
        let left = copy_some(
            out.as_mut_ptr().cast(),
            at as usize as *const u8,
            size_of::<T>(),
        );
        (left == 0).then(|| out.assume_init())
    }
}

/// Writes something where the program says. `false` if there is no memory there.
pub fn put<T: Copy>(at: u32, value: &T) -> bool {
    let from = core::ptr::from_ref(value).cast();
    // SAFETY: the same, and it is memory of the program.
    unsafe { copy_some(at as usize as *mut u8, from, size_of::<T>()) == 0 }
}

/// Ends with a message.
pub fn fail(what: &str) -> ! {
    for text in ["silobox-arm: ", what, "\n"] {
        // SAFETY: it is good text.
        unsafe {
            ask(
                __NR_write,
                [2, text.as_ptr() as u64, text.len() as u64, 0, 0, 0],
            )
        };
    }
    loop {
        // SAFETY: it does not come back.
        unsafe { ask(__NR_exit_group, [125, 0, 0, 0, 0, 0]) };
    }
}

/// One at a time.
pub struct Lock(AtomicU32);

/// While it is there, nobody else has it.
pub struct Held<'a>(&'a Lock);

impl Lock {
    /// One that nobody has.
    #[allow(clippy::new_without_default, reason = "it is for what is always there")]
    pub const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    /// Waits for it.
    pub fn take(&self) -> Held<'_> {
        let mut new = 1;
        while self
            .0
            .compare_exchange(0, new, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            // Two says that somebody waits.
            new = 2;
            if self.0.swap(2, Ordering::Acquire) == 0 {
                break;
            }
            self.call(FUTEX_WAIT, 2);
        }
        Held(self)
    }

    fn call(&self, what: u32, value: u64) {
        let what = u64::from(what | FUTEX_PRIVATE_FLAG);
        // SAFETY: the word is there.
        unsafe { ask(__NR_futex, [self.0.as_ptr() as u64, what, value, 0, 0, 0]) };
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        if self.0.0.swap(0, Ordering::Release) == 2 {
            self.0.call(FUTEX_WAKE, 1);
        }
    }
}
