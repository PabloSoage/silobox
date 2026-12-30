//! The first code of each process of a container, where Linux does not let anybody have its own
//! view of the files: in Android, and where users cannot make namespaces.
//!
//! It loads the program that the container wants in this same process, as nothing that comes from an
//! image can be started as such in Android, and stays in there to answer the calls that have to do
//! with [paths](tree), users and signals. The [filter] tells which: all the others go straight to
//! the kernel, that is the one that the program expects.
//!
//! **This does not keep the program in**: it shares its memory with it. What it can reach is what
//! the system lets this user reach.
//!
//! There is no standard library here, not even one of C: until the program starts, any call of
//! theirs would be stopped with nobody to answer it, and after that the memory of each thread is of
//! the program.

#![no_std]
#![no_main]
#![cfg(target_os = "linux")]

mod elf;
mod filter;
mod path;
mod raw;
mod serve;
mod state;
mod tree;
mod turns;
mod way;

use core::arch::naked_asm;
use core::sync::atomic::Ordering;

use linux_raw_sys::auxvec::*;
use linux_raw_sys::general::*;
use linux_raw_sys::prctl::PR_SET_NAME;

use path::Path;
use raw::{fail, own};

/// What tells `silobox-arm` that the program is the one that the kernel would say, and that who
/// starts others is this code.
const HOSTED: u64 = 0x5342;
/// How the variable starts the first time, when there is no filter yet.
const FIRST: &[u8] = b"SILOBOX_FIRST=";

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    fail("a mistake in the engine", b"")
}

/// Where the kernel comes in.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
unsafe extern "C" fn _start() -> ! {
    naked_asm!(
        "xor ebp, ebp",
        "mov rdi, rsp",
        "lea rsi, [rip + _DYNAMIC]",
        "lea rdx, [rip + __ehdr_start]",
        "and rsp, -16",
        "call {}",
        sym begin,
    )
}

/// Where the kernel comes in.
#[cfg(target_arch = "aarch64")]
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

/// Goes to the program, with the stack that the kernel gave.
#[unsafe(naked)]
unsafe extern "C" fn go(entry: u64, stack: u64) -> ! {
    #[cfg(target_arch = "x86_64")]
    naked_asm!(
        "mov rsp, rsi",
        "mov rax, rdi",
        "xor edx, edx",
        "xor ebp, ebp",
        "jmp rax",
    );
    #[cfg(target_arch = "aarch64")]
    naked_asm!(
        "mov sp, x1",
        "mov x9, x0",
        "mov x0, xzr",
        "mov x29, xzr",
        "mov x30, xzr",
        "br x9",
    );
}

/// Puts the addresses that this program has where it has been loaded.
///
/// # Safety
///
/// Only once, before anything else.
#[inline(always)]
unsafe fn settle(mut dynamic: *const [u64; 2], base: u64) {
    #[cfg(target_arch = "x86_64")]
    const RELATIVE: u64 = 8;
    #[cfg(target_arch = "aarch64")]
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

unsafe extern "C" fn begin(stack: *mut u64, dynamic: *const [u64; 2], base: u64) -> ! {
    // SAFETY: this is the first thing.
    unsafe { settle(dynamic, base) };
    // SAFETY: the kernel leaves the arguments, the environment and what it tells of itself so.
    unsafe {
        let count = stack.read() as usize;
        let environment = stack.add(count + 2);
        let Some(variable) = text(environment.read()) else {
            fail("this is not to be started by hand", b"");
        };
        let (is_first, rest) = match (
            variable.strip_prefix(FIRST),
            variable.strip_prefix(state::NAME),
        ) {
            (Some(rest), _) => (true, rest),
            (_, Some(rest)) => (false, rest),
            _ => fail("this is not to be started by hand", b""),
        };
        if state::read(rest).is_err() {
            fail("wrong container", b"");
        }
        // The program does not see it.
        let mut at = environment;
        loop {
            let next = at.add(1).read();
            at.write(next);
            if next == 0 {
                break;
            }
            at = at.add(1);
        }
        // What the kernel tells goes right after it.
        let auxiliary = at.add(1).cast::<[u64; 2]>();
        let mut pair = auxiliary;
        loop {
            let next = pair.byte_add(8).read_unaligned();
            pair.write(next);
            if next[0] == 0 {
                break;
            }
            pair = pair.add(1);
        }
        prepare(is_first);
        if is_first {
            serve::first(stack.add(1) as u64, environment as u64)
        }
        let program = Path::of(state::state().program);
        let Ok(program) = program else {
            fail("too long a path", b"")
        };
        start(&program, stack, auxiliary)
    }
}

/// The text at an address.
///
/// # Safety
///
/// There has to be one, that stays.
unsafe fn text(at: u64) -> Option<&'static [u8]> {
    // SAFETY: who calls this says so.
    (at != 0)
        .then(|| unsafe { core::ffi::CStr::from_ptr(at as *const core::ffi::c_char) }.to_bytes())
}

/// Gets ready to answer.
fn prepare(is_first: bool) {
    // SAFETY: takes nothing.
    let user = unsafe { own(__NR_getuid, [0; 5]) };
    tree::SELF[0].store(user.unwrap_or(0) as u32, Ordering::Relaxed);
    // SAFETY: the same.
    let group = unsafe { own(__NR_getgid, [0; 5]) };
    tree::SELF[1].store(group.unwrap_or(0) as u32, Ordering::Relaxed);
    if serve::listen().is_err() {
        fail("the signals of the kernel cannot be used", b"");
    }
    if is_first && filter::start().is_err() {
        fail("this Linux does not let a filter be used", b"");
    }
}

/// Loads the program and goes to it.
///
/// # Safety
///
/// Both places have to be the ones that the kernel gave.
unsafe fn start(program: &Path, stack: *mut u64, mut auxiliary: *mut [u64; 2]) -> ! {
    let first = auxiliary;
    let find = |what: u32| {
        let mut at = first;
        // SAFETY: it ends in a zero.
        unsafe {
            while at.read()[0] != 0 {
                if at.read()[0] == what.into() {
                    return at.read()[1];
                }
                at = at.add(1);
            }
        }
        0
    };
    let page = find(AT_PAGESZ).max(4096);
    serve::PAGE.store(page as u32, core::sync::atomic::Ordering::Relaxed);
    let (loaded, is_translated) = match elf::load(program, page) {
        Ok(loaded) => loaded,
        Err(_) => fail("cannot be run: ", program.text()),
    };
    let (mut entry, mut base) = (loaded.entry, 0);
    if let Some(loader) = &loaded.loader {
        match elf::load(loader, page) {
            Ok((loader, _)) => (entry, base) = (loader.entry, loader.base),
            Err(_) => fail(
                "what the program needs to start is not there: ",
                loader.text(),
            ),
        }
    }
    // SAFETY: the kernel left it there, and it ends in a zero. The name stays in the environment.
    unsafe {
        while auxiliary.read()[0] != 0 {
            let [what, value] = auxiliary.read();
            let value = match what as u32 {
                AT_PHDR => loaded.headers,
                AT_PHNUM => loaded.count,
                AT_ENTRY => loaded.entry,
                AT_BASE => base,
                AT_FLAGS if is_translated => HOSTED,
                AT_EXECFN => state::state().program.as_ptr() as u64,
                AT_UID => state::user(0).into(),
                AT_EUID => state::user(1).into(),
                AT_GID => state::user(3).into(),
                AT_EGID => state::user(4).into(),
                AT_SECURE => 0,
                _ => value,
            };
            auxiliary.write([what, value]);
            auxiliary = auxiliary.add(1);
        }
        let name = program.text();
        let name = &name[program.above()..];
        let mut short = [0_u8; 16];
        for (to, from) in short[..15].iter_mut().zip(name.iter().skip(1)) {
            *to = *from;
        }
        let _ = own(
            __NR_prctl,
            [PR_SET_NAME.into(), short.as_ptr() as u64, 0, 0, 0],
        );
        go(entry, stack as u64)
    }
}
