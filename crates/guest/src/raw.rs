//! Calls to the kernel, without a C library: what this code uses cannot depend on the memory that
//! each thread has for itself, as that is of the program.

use core::arch::{asm, naked_asm};

/// What the last argument of a call has when it is of this code, for the filter to let it through.
/// None of the calls that it stops uses that one.
pub const MARK: u64 = 0x5e1f_0b0c_5110_b0c5;

/// Errors of the kernel, as positive numbers.
pub type Result<T = usize> = core::result::Result<T, i32>;

/// Asks the kernel for something, as it comes.
///
/// # Safety
///
/// Whatever the call does with its arguments has to be right.
pub unsafe fn ask(number: u32, a: [u64; 6]) -> i64 {
    let answer: i64;
    // SAFETY: as the kernel says that it is called. The rest is of who calls.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") i64::from(number) => answer,
            in("rdi") a[0], in("rsi") a[1], in("rdx") a[2],
            in("r10") a[3], in("r8") a[4], in("r9") a[5],
            lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
    }
    // SAFETY: the same.
    #[cfg(target_arch = "aarch64")]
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

/// Turns what the kernel answers into a result.
pub fn result(answer: i64) -> Result {
    if (-4095..0).contains(&answer) {
        Err(-answer as i32)
    } else {
        Ok(answer as usize)
    }
}

/// A call of this code, that the filter lets through.
///
/// # Safety
///
/// As in [`ask`].
pub unsafe fn own(number: u32, a: [u64; 5]) -> Result {
    // SAFETY: the same.
    result(unsafe { ask(number, [a[0], a[1], a[2], a[3], a[4], MARK]) })
}

/// Goes on with a function in another stack, and comes back. `top` is the end of it. The function also
/// gets how far the first one is used.
///
/// # Safety
///
/// The stack has to be of nobody else.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub unsafe extern "C" fn over(
    top: u64,
    what: extern "C" fn(*mut u8, *mut u8, u64),
    a: *mut u8,
    b: *mut u8,
) {
    naked_asm!(
        "push rbp",
        "mov rbp, rsp",
        "mov rsp, rdi",
        "mov rax, rsi",
        "mov rdi, rdx",
        "mov rsi, rcx",
        "mov rdx, rbp",
        "call rax",
        "mov rsp, rbp",
        "pop rbp",
        "ret",
    )
}

/// The same.
///
/// # Safety
///
/// The stack has to be of nobody else.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
pub unsafe extern "C" fn over(
    top: u64,
    what: extern "C" fn(*mut u8, *mut u8, u64),
    a: *mut u8,
    b: *mut u8,
) {
    naked_asm!(
        "stp x29, x30, [sp, #-16]!",
        "mov x29, sp",
        "mov sp, x0",
        "mov x9, x1",
        "mov x0, x2",
        "mov x1, x3",
        "mov x2, x29",
        "blr x9",
        "mov sp, x29",
        "ldp x29, x30, [sp], #16",
        "ret",
    )
}

/// Ends the process.
pub fn end(code: i32) -> ! {
    loop {
        // SAFETY: takes a number.
        unsafe {
            ask(
                linux_raw_sys::general::__NR_exit_group,
                [code as u64, 0, 0, 0, 0, 0],
            )
        };
    }
}

/// Says something in the errors of the program.
pub fn tell(parts: &[&[u8]]) {
    let first = [b"silobox: ".as_slice()];
    for part in first.iter().chain(parts).chain(&[b"\n".as_slice()]) {
        // SAFETY: the text is there.
        unsafe {
            ask(
                linux_raw_sys::general::__NR_write,
                [2, part.as_ptr() as u64, part.len() as u64, 0, 0, 0],
            )
        };
    }
}

/// The same, and ends.
pub fn fail(what: &str, why: &[u8]) -> ! {
    tell(&[what.as_bytes(), why]);
    end(127)
}

/// What compilers ask for when there is no C library.
#[allow(
    suspicious_runtime_symbol_definitions,
    reason = "they are what they have to be"
)]
mod needed {
    #[unsafe(no_mangle)]
    unsafe extern "C" fn memcpy(to: *mut u8, from: *const u8, size: usize) -> *mut u8 {
        // SAFETY: who calls this says so. Processors do this quickly.
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::asm!("rep movsb", inout("rcx") size => _, inout("rdi") to => _,
                inout("rsi") from => _, options(nostack, preserves_flags));
        }
        // SAFETY: the same. As text of the processor, or it would be turned into a call to this.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!(
                "2: cmp {n}, #16",
                "b.lo 3f",
                "ldp {a}, {b}, [{from}], #16",
                "stp {a}, {b}, [{to}], #16",
                "sub {n}, {n}, #16",
                "b 2b",
                "3: cbz {n}, 4f",
                "ldrb {a:w}, [{from}], #1",
                "strb {a:w}, [{to}], #1",
                "sub {n}, {n}, #1",
                "b 3b",
                "4:",
                n = inout(reg) size => _, from = inout(reg) from => _, to = inout(reg) to => _,
                a = out(reg) _, b = out(reg) _, options(nostack),
            );
        }
        to
    }

    /// What rust brings for atomics asks with this if the processor has the newer ones. The older
    /// ones are in all.
    #[cfg(target_arch = "aarch64")]
    #[unsafe(no_mangle)]
    extern "C" fn getauxval(_: u64) -> u64 {
        0
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memmove(to: *mut u8, from: *const u8, size: usize) -> *mut u8 {
        // SAFETY: who calls this says so. Backwards, if what is left to read would be written.
        unsafe {
            if (to as usize).wrapping_sub(from as usize) >= size {
                return memcpy(to, from, size);
            }
            for i in (0..size).rev() {
                to.add(i).write_volatile(from.add(i).read());
            }
        }
        to
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memset(to: *mut u8, value: i32, size: usize) -> *mut u8 {
        // SAFETY: who calls this says so. Processors do this quickly.
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::asm!("rep stosb", inout("rcx") size => _, inout("rdi") to => _,
                in("al") value as u8, options(nostack, preserves_flags));
        }
        // SAFETY: the same. As text of the processor, or it would be turned into a call to this.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!(
                "2: cmp {n}, #16",
                "b.lo 3f",
                "stp {v}, {v}, [{to}], #16",
                "sub {n}, {n}, #16",
                "b 2b",
                "3: cbz {n}, 4f",
                "strb {v:w}, [{to}], #1",
                "sub {n}, {n}, #1",
                "b 3b",
                "4:",
                n = inout(reg) size => _, to = inout(reg) to => _,
                v = in(reg) u64::from(value as u8) * 0x0101_0101_0101_0101, options(nostack),
            );
        }
        to
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, size: usize) -> i32 {
        for i in 0..size {
            // SAFETY: who calls this says so.
            let (a, b) = unsafe { (a.add(i).read_volatile(), b.add(i).read_volatile()) };
            if a != b {
                return i32::from(a) - i32::from(b);
            }
        }
        0
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn bcmp(a: *const u8, b: *const u8, size: usize) -> i32 {
        // SAFETY: the same.
        unsafe { memcmp(a, b, size) }
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn strlen(text: *const u8) -> usize {
        let mut size = 0;
        // SAFETY: who calls this says that it ends in a zero.
        while unsafe { text.add(size).read_volatile() } != 0 {
            size += 1;
        }
        size
    }
}
