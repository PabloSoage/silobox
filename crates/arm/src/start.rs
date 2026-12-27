//! Where the kernel comes in. There is no standard library, for the memory of the program to have
//! only what is known here.

use core::arch::naked_asm;

use linux_raw_sys::auxvec::{AT_EXECFN, AT_FLAGS, AT_SYSINFO_EHDR};
use linux_raw_sys::errno::ENOENT;
use silobox_arm::clock;
use silobox_arm::exec::NAMED;
use silobox_arm::load;
use silobox_arm::raw::fail;
use silobox_arm::thread::Thread;
use silobox_arm::told;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    fail("a mistake in the engine")
}

/// Where the kernel comes in.
#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn _start() -> ! {
    naked_asm!(
        "mov x29, xzr",
        "mov x0, sp",
        "adrp x1, _DYNAMIC",
        "add x1, x1, :lo12:_DYNAMIC",
        "adrp x2, __ehdr_start",
        "add x2, x2, :lo12:__ehdr_start",
        "bl {}",
        sym begin,
    )
}

/// Puts the addresses that this program has where it has been loaded.
///
/// # Safety
///
/// Only once, before anything else.
#[inline(always)]
unsafe fn settle(mut dynamic: *const [u64; 2], base: u64) {
    const RELATIVE: u64 = 1027;
    let (mut table, mut size) = (0, 0);
    // SAFETY: the linker leaves both tables so.
    unsafe {
        loop {
            match dynamic.read() {
                [0, _] => break,
                [7, at] => table = base + at,
                [8, all] => size = all,
                _ => {}
            }
            dynamic = dynamic.add(1);
        }
        let mut at = table;
        while at < table + size {
            let [place, kind, value] = (at as *const [u64; 3]).read();
            if kind == RELATIVE {
                ((base + place) as *mut u64).write_volatile(base + value);
            }
            at += 24;
        }
    }
}

/// What `silobox-guest` says in `AT_FLAGS`: that the program is the one of `AT_EXECFN`, and the
/// arguments are all of it.
const HOSTED: u64 = 0x5342;

unsafe extern "C" fn begin(stack: *const *const u8, dynamic: *const [u64; 2], base: u64) -> ! {
    // SAFETY: this is the first thing.
    unsafe { settle(dynamic, base) };
    // SAFETY: the kernel leaves the arguments and the environment so.
    let (arguments, environment) = unsafe {
        let count = stack.read() as usize;
        let environment = stack.add(count + 2);
        let mut size = 0;
        while !environment.add(size).read().is_null() {
            size += 1;
        }
        (
            core::slice::from_raw_parts(stack.add(1), count),
            core::slice::from_raw_parts(environment, size),
        )
    };
    // SAFETY: they are texts of the kernel.
    let text = |at: *const u8| unsafe { core::ffi::CStr::from_ptr(at.cast()) }.to_bytes_with_nul();
    let mut first = [core::ptr::null(); 1];
    // What the kernel tells goes after the environment.
    let tells = |what: u32| {
        // SAFETY: it leaves it so, and it ends in a zero.
        unsafe {
            let mut pair = environment
                .as_ptr()
                .add(environment.len() + 1)
                .cast::<[u64; 2]>();
            while pair.read()[0] != 0 {
                if pair.read()[0] == u64::from(what) {
                    return Some(pair.read()[1]);
                }
                pair = pair.add(1);
            }
        }
        None
    };
    if tells(AT_FLAGS) == Some(HOSTED) {
        load::be_hosted();
    }
    let (path, own, rest) = match arguments {
        [name, rest @ ..] if load::is_hosted() => {
            let path = tells(AT_EXECFN).unwrap_or(0) as *const u8;
            (path, *name, rest)
        }
        [_, how, name, path, rest @ ..] if text(*how) == NAMED => (*path, *name, rest),
        [_, path, rest @ ..] => (*path, *path, rest),
        _ => fail("which program?"),
    };
    first[0] = own;
    if let Some(at) = tells(AT_SYSINFO_EHDR) {
        // SAFETY: it is there, as the kernel says.
        unsafe { clock::find(at) };
    }
    let mut thread = Thread::NEW;
    let loaded = load::load(&mut thread.state, text(path), [&first, rest], environment);
    match loaded {
        Ok(()) => {
            if !load::is_hosted() {
                // SAFETY: they have been copied.
                unsafe { told::hide(arguments, [&first, rest]) };
            }
            thread.start()
        }
        Err(error) if error == ENOENT as i32 => fail("there is no such program, or what loads it"),
        Err(_) => fail("the program cannot be loaded"),
    }
}

/// What compilers ask for when there is no C library.
#[allow(
    suspicious_runtime_symbol_definitions,
    reason = "they are what they have to be"
)]
mod needed {
    /// Nothing is known of the processor: the plainest way is always good.
    #[unsafe(no_mangle)]
    extern "C" fn getauxval(_: u64) -> u64 {
        0
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memcpy(to: *mut u8, from: *const u8, size: usize) -> *mut u8 {
        // SAFETY: who calls this says so. As text of the processor, or it would be a call to this.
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
                n = inout(reg) size => _,
                from = inout(reg) from => _,
                to = inout(reg) to => _,
                a = out(reg) _,
                b = out(reg) _,
                options(nostack),
            );
        }
        to
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memmove(to: *mut u8, from: *const u8, size: usize) -> *mut u8 {
        // SAFETY: who calls this says so.
        unsafe {
            if (to as usize) <= from as usize || to as usize >= from as usize + size {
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
        // SAFETY: who calls this says so.
        unsafe {
            core::arch::asm!(
                "2: cbz {n}, 3f",
                "strb {v:w}, [{to}], #1",
                "sub {n}, {n}, #1",
                "b 2b",
                "3:",
                n = inout(reg) size => _,
                to = inout(reg) to => _,
                v = in(reg) value,
                options(nostack),
            );
        }
        to
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn memcmp(one: *const u8, other: *const u8, size: usize) -> i32 {
        for i in 0..size {
            // SAFETY: who calls this says so.
            let (a, b) = unsafe { (one.add(i).read_volatile(), other.add(i).read_volatile()) };
            if a != b {
                return i32::from(a) - i32::from(b);
            }
        }
        0
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn bcmp(one: *const u8, other: *const u8, size: usize) -> i32 {
        // SAFETY: the same.
        unsafe { memcmp(one, other, size) }
    }

    #[unsafe(no_mangle)]
    unsafe extern "C" fn strlen(text: *const u8) -> usize {
        let mut size = 0;
        // SAFETY: the same.
        while unsafe { text.add(size).read_volatile() } != 0 {
            size += 1;
        }
        size
    }
}
