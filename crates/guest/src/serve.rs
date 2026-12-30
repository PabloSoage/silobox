//! Answers the calls that the filter stops. They come as a signal of the kernel, in the stack of
//! the thread or in the one that it has for signals, which can be very small: so this goes on in
//! one of its own.

#![allow(
    non_upper_case_globals,
    reason = "the names of the calls are those of the kernel"
)]

use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use linux_raw_sys::errno::*;
use linux_raw_sys::general::*;

use crate::path::Path;
use crate::raw::{MARK, Result, own};
use crate::state::{GROUPS, Network, USERS, groups, state, user, write};
use crate::tree::{self, File, Found, From, dress, from_real, inside_of, is_tag, resolve, tag};
use crate::{turns, way};

const AT: u64 = AT_FDCWD as i64 as u64;
/// What a stack takes.
const STACK: usize = 256 << 10;
/// The signal of the filter, in a set of them.
const OURS: u64 = 1 << (SIGSYS - 1);
/// All the others that somebody sends. They wait until there is an answer: this code goes on in its
/// own stack, and the kernel would believe that the one for signals is free, and write over where
/// this has to go back to. Those of an address of the program that is wrong are not sent.
const ALL: u64 = !(OURS | 1 << (SIGSEGV - 1) | 1 << (SIGBUS - 1));

/// A stack to answer in. All of them are in a list, and none goes away.
#[repr(C, align(16))]
struct Room {
    next: *mut Room,
    /// The thread that uses it, or 0.
    owner: AtomicU32,
}

static ROOMS: AtomicPtr<Room> = AtomicPtr::new(core::ptr::null_mut());

/// How the kernel wants to know of a handler.
#[repr(C)]
#[derive(Clone, Copy)]
struct Action {
    handler: u64,
    flags: u64,
    restorer: u64,
    held: u64,
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn restore() {
    core::arch::naked_asm!("mov eax, 15", "syscall")
}
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn restore() {
    core::arch::naked_asm!("mov x8, #139", "svc #0")
}

/// Starts to listen to the signal of the filter.
pub fn listen() -> Result<()> {
    const RESTORER: u64 = 0x0400_0000;
    let action = Action {
        handler: trap as *const () as u64,
        flags: RESTORER | u64::from(SA_SIGINFO | SA_ONSTACK | SA_NODEFER | SA_RESTART),
        restorer: restore as *const () as u64,
        held: ALL,
    };
    let set = OURS;
    // SAFETY: the structures are the ones of these calls.
    unsafe {
        own(
            __NR_rt_sigaction,
            [SIGSYS.into(), &raw const action as u64, 0, 8, 0],
        )?;
        own(
            __NR_rt_sigprocmask,
            [SIG_UNBLOCK.into(), &raw const set as u64, 0, 8, 0],
        )?;
    }
    Ok(())
}

pub fn thread() -> u32 {
    // SAFETY: takes nothing.
    unsafe { own(__NR_gettid, [0; 5]) }.unwrap_or(1) as u32
}

/// Gets a stack that nobody uses.
fn room() -> Option<&'static Room> {
    let me = thread();
    let all = || {
        let mut at = ROOMS.load(Ordering::Acquire);
        core::iter::from_fn(move || {
            // SAFETY: they stay for ever once they are in the list.
            let room = unsafe { at.as_ref()? };
            at = room.next;
            Some(room)
        })
    };
    let take = |room: &Room, old| {
        room.owner
            .compare_exchange(old, me, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    };
    if let Some(room) = all().find(|r| take(r, 0)) {
        return Some(room);
    }
    // Those of who left without coming back: a child that shared this memory and became another
    // program, or a thread that was ended.
    let gone = |owner: u32| {
        // SAFETY: takes numbers; the signal 0 is none.
        let answer = unsafe { own(__NR_tkill, [owner.into(), 0, 0, 0, 0]) };
        answer == Err(ESRCH as i32)
    };
    let old = all().find(|r| {
        let owner = r.owner.load(Ordering::Relaxed);
        owner != 0 && gone(owner) && take(r, owner)
    });
    if old.is_some() {
        return old;
    }
    let how = [0, STACK as u64, (PROT_READ | PROT_WRITE).into()];
    let flags = (MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE).into();
    // SAFETY: new memory, that nobody else knows.
    unsafe {
        let at = crate::raw::ask(__NR_mmap, [how[0], how[1], how[2], flags, u64::MAX, 0]);
        let new = crate::raw::result(at).ok()? as *mut Room;
        new.write(Room {
            next: core::ptr::null_mut(),
            owner: AtomicU32::new(me),
        });
        let mut first = ROOMS.load(Ordering::Relaxed);
        loop {
            (*new).next = first;
            match ROOMS.compare_exchange(first, new, Ordering::Release, Ordering::Relaxed) {
                Ok(_) => return Some(&*new),
                Err(now) => first = now,
            }
        }
    }
}

/// The registers of a thread at a signal, and the signals that it holds.
#[repr(C)]
struct Context {
    flags: u64,
    link: u64,
    stack: [u64; 3],
    #[cfg(target_arch = "x86_64")]
    registers: [u64; 32],
    held: u64,
    #[cfg(target_arch = "aarch64")]
    room: [u64; 15],
    #[cfg(target_arch = "aarch64")]
    pad: u64,
    #[cfg(target_arch = "aarch64")]
    registers: [u64; 35],
}

#[cfg(target_arch = "aarch64")]
const _: () = assert!(core::mem::offset_of!(Context, registers) == 176);
#[cfg(target_arch = "x86_64")]
const _: () = assert!(core::mem::offset_of!(Context, held) == 296);

/// Where the number, the six arguments and the answer are in the registers.
#[cfg(target_arch = "x86_64")]
const PLACES: [usize; 8] = [13, 8, 9, 12, 2, 0, 1, 13];
#[cfg(target_arch = "aarch64")]
const PLACES: [usize; 8] = [1 + 8, 1, 2, 3, 4, 5, 6, 1];

unsafe extern "C" fn trap(_signal: i32, info: *mut u8, context: *mut u8) {
    let Some(room) = room() else {
        crate::raw::fail("there is no memory to go on", b"");
    };
    let top = &raw const *room as u64 + STACK as u64;
    // SAFETY: nobody else has it, and the kernel gives right pointers.
    unsafe { crate::raw::over(top, answer, info, context) };
    room.owner.store(0, Ordering::Release);
}

/// What the program that asks has.
pub struct Frame<'a> {
    /// The signals that it holds.
    held: &'a mut u64,
    /// How far its stack is used, or the one for signals if it has one.
    pub stack: u64,
    /// Its registers.
    #[cfg(target_arch = "aarch64")]
    registers: *const u64,
}

/// Something that may take long.
#[repr(C)]
struct Order {
    number: u64,
    a: [u64; 6],
    held: u64,
    answer: i64,
    /// All the signals, and the mark of the calls of this code.
    #[cfg(target_arch = "aarch64")]
    ends: [u64; 2],
}

impl Frame<'_> {
    /// Does something that may have to wait, with the signals of the program, or with others, so it
    /// can be interrupted. It is done from its stack, for the kernel to know which part is free.
    pub fn wait(&self, number: u32, a: [u64; 6], held: Option<u64>) -> Result {
        let mut order = Order {
            number: number.into(),
            a,
            held: held.unwrap_or(*self.held) & !OURS,
            answer: 0,
            #[cfg(target_arch = "aarch64")]
            ends: [ALL, crate::raw::MARK],
        };
        // The compilers use up to 128 bytes further without saying so.
        let top = (self.stack - 128) & !15;
        // SAFETY: nothing of what is under there is of anybody, and the order lives until the end.
        #[cfg(target_arch = "x86_64")]
        unsafe {
            let null = core::ptr::null_mut();
            crate::raw::over(top, obey, (&raw mut order).cast(), null);
        }
        // SAFETY: the same, and the registers are all there.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            obey(&raw mut order, self.registers, top);
        }
        crate::raw::result(order.answer)
    }
}

#[cfg(target_arch = "x86_64")]
extern "C" fn obey(order: *mut u8, _: *mut u8, _: u64) {
    // SAFETY: `wait` gives a right one.
    let order = unsafe { &mut *order.cast::<Order>() };
    let hold = |set: &u64| {
        let how = [SIG_SETMASK.into(), set as *const u64 as u64, 0, 8, 0];
        // SAFETY: the set is there.
        let _ = unsafe { own(__NR_rt_sigprocmask, how) };
    };
    hold(&order.held);
    // SAFETY: as who asks says.
    order.answer = unsafe { crate::raw::ask(order.number as u32, order.a) };
    hold(&ALL);
}

/// The same. The code for signals of Go takes from x28 what it is doing, and so those that a function
/// has to leave as they were are the ones of the program for as long as signals can come.
///
/// # Safety
///
/// The order and the registers have to be there, and what is under `top` has to be of nobody.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn obey(order: *mut Order, registers: *const u64, top: u64) {
    core::arch::naked_asm!(
        "stp x29, x30, [sp, #-96]!",
        "stp x19, x20, [sp, #16]",
        "stp x21, x22, [sp, #32]",
        "stp x23, x24, [sp, #48]",
        "stp x25, x26, [sp, #64]",
        "stp x27, x28, [sp, #80]",
        // The kernel changes none but x0. Before that of x0 there is the address of a mistake.
        "mov x9, x0",
        "mov x10, sp",
        "ldp x19, x20, [x1, #160]",
        "ldp x21, x22, [x1, #176]",
        "ldp x23, x24, [x1, #192]",
        "ldp x25, x26, [x1, #208]",
        "ldp x27, x28, [x1, #224]",
        "ldr x29, [x1, #240]",
        "mov sp, x2",
        "add x1, x9, #56",
        "bl 2f",
        "ldp x0, x1, [x9, #8]",
        "ldp x2, x3, [x9, #24]",
        "ldp x4, x5, [x9, #40]",
        "ldr x8, [x9]",
        "svc #0",
        "str x0, [x9, #64]",
        "add x1, x9, #72",
        "bl 2f",
        "mov sp, x10",
        "ldp x19, x20, [sp, #16]",
        "ldp x21, x22, [sp, #32]",
        "ldp x23, x24, [sp, #48]",
        "ldp x25, x26, [sp, #64]",
        "ldp x27, x28, [sp, #80]",
        "ldp x29, x30, [sp], #96",
        "ret",
        // Holds the signals of x1.
        "2:",
        "mov x0, #{set}",
        "mov x2, xzr",
        "mov x3, #8",
        "mov x4, xzr",
        "ldr x5, [x9, #80]",
        "mov x8, #{mask}",
        "svc #0",
        "ret",
        set = const SIG_SETMASK,
        mask = const __NR_rt_sigprocmask,
    )
}

#[cfg(target_arch = "aarch64")]
const _: () = {
    use core::mem::offset_of;
    assert!(offset_of!(Order, a) == 8 && offset_of!(Order, held) == 56);
    assert!(offset_of!(Order, answer) == 64 && offset_of!(Order, ends) == 72);
};

extern "C" fn answer(info: *mut u8, context: *mut u8, stack: u64) {
    /// `SYS_SECCOMP`
    const FILTER: i32 = 1;
    // SAFETY: the kernel gives right pointers. The code is the third number, and that of the call
    // is after the address of the instruction.
    let (code, number, context) = unsafe {
        let info = info.cast::<i32>();
        (
            info.add(2).read(),
            info.add(6).read(),
            &mut *context.cast::<Context>(),
        )
    };
    if code != FILTER {
        return;
    }
    let a: [u64; 6] = core::array::from_fn(|i| context.registers[PLACES[i + 1]]);
    if a[5] == MARK {
        // One of this code, that another filter has stopped, as that of Android. To do it again
        // would bring it here for ever.
        context.registers[PLACES[7]] = i64::from(-(ENOSYS as i32)) as u64;
        return;
    }
    let done = serve(
        number as u32,
        a,
        &mut Frame {
            held: &mut context.held,
            stack,
            #[cfg(target_arch = "aarch64")]
            registers: context.registers.as_ptr(),
        },
    );
    context.registers[PLACES[7]] = match done {
        Ok(value) => value as u64,
        Err(why) => i64::from(-why) as u64,
    };
}

/// A structure of the program.
///
/// # Safety
///
/// The program says that it is there.
pub unsafe fn read<T: Copy>(at: u64) -> Result<T> {
    if at < 4096 {
        return Err(EFAULT as i32);
    }
    // SAFETY: who calls this says so.
    Ok(unsafe { (at as *const T).read_unaligned() })
}

/// Leaves one where it wants it.
///
/// # Safety
///
/// The same.
pub unsafe fn put<T>(at: u64, value: T) -> Result {
    if at < 4096 {
        return Err(EFAULT as i32);
    }
    // SAFETY: who calls this says so.
    unsafe { (at as *mut T).write_unaligned(value) };
    Ok(0)
}

/// What a program asks for by a path, or by a file that it has open if the path is empty and
/// `flags` say so.
fn find(at: u64, path: u64, flags: u64) -> Result<Found> {
    let path = if path == 0 {
        Path::new()
    } else {
        Path::read(path)?
    };
    let followed = flags & u64::from(AT_SYMLINK_NOFOLLOW) == 0;
    if path.is_empty() && flags & u64::from(AT_EMPTY_PATH) != 0 {
        return resolve(at as i32, &Path::of(b".")?, followed);
    }
    resolve(at as i32, &path, followed)
}

/// The path of the kernel for a file that is open.
fn open_path(file: u64) -> Result<Path> {
    let mut path = Path::of(b"/proc/self/fd/")?;
    path.add(crate::state::decimal(file as u32, &mut [0; 10]))?;
    Ok(path)
}

fn is_empty(path: u64) -> bool {
    // SAFETY: the program says that there is a text.
    path == 0 || unsafe { (path as *const u8).read() } == 0
}

fn serve(number: u32, a: [u64; 6], frame: &mut Frame) -> Result {
    #[cfg(target_arch = "x86_64")]
    let (number, a) = renew(number, a);
    let nofollow = u64::from(AT_SYMLINK_NOFOLLOW);
    // SAFETY: here and in what follows, the paths end in a zero, and what is of the program is where
    // it says: if it is not, it gets the signal that it would have got with its own hands.
    let own = |number, a| unsafe { own(number, a) };
    match number {
        __NR_openat => open(a, frame),
        __NR_ioctl if turns::is_for(a[1]) => turns::control(a[0], a[1], a[2], frame),
        __NR_newfstatat | __NR_statx => {
            let is_new = number == __NR_statx;
            let flags = if is_new { a[2] } else { a[3] };
            if is_empty(a[1]) && flags & u64::from(AT_EMPTY_PATH) != 0 {
                let empty = c"".as_ptr() as u64;
                own(number, [a[0], empty, a[2], a[3], a[4]])?;
                return show(if is_new { a[4] } else { a[2] }, is_new, &open_path(a[0])?);
            }
            let found = find(a[0], a[1], flags)?;
            if found.from == From::Nowhere {
                return Err(ENOENT as i32);
            }
            // Those of the system can have links in the end that are the kernel's to follow.
            let flags = match found.from {
                From::Outside(_) => flags,
                _ => flags | nofollow,
            };
            if is_new {
                own(number, [AT, found.real.at(), flags, a[3], a[4]])?;
                show(a[4], true, &found.real)
            } else {
                own(number, [AT, found.real.at(), a[2], flags, 0])?;
                show(a[2], false, &found.real)
            }
        }
        __NR_fstat => {
            own(number, [a[0], a[1], 0, 0, 0])?;
            show(a[1], false, &open_path(a[0])?)
        }
        __NR_readlinkat => read_link(a),
        __NR_faccessat | __NR_faccessat2 => {
            let flags = if number == __NR_faccessat { 0 } else { a[3] };
            let found = find(a[0], a[1], flags)?;
            if found.from == From::Nowhere {
                return Err(ENOENT as i32);
            }
            if a[2] & u64::from(W_OK) != 0 && found.from == From::Outside(true) {
                return Err(EROFS as i32);
            }
            // For root, only what nobody can run cannot be run.
            let mode = tag(&found.real).map_or(found.mode, |t| t[2]);
            let is_folder = mode & S_IFMT == S_IFDIR;
            if a[2] & u64::from(X_OK) != 0 && !is_folder && mode & 0o111 == 0 {
                return Err(EACCES as i32);
            }
            found.allows(a[2] as u32 & 7, flags & u64::from(AT_EACCESS) == 0)?;
            match found.from {
                From::Outside(_) => own(__NR_faccessat, [AT, found.real.at(), a[2], 0, 0]),
                _ => Ok(0),
            }
        }
        __NR_mkdirat => {
            let mut found = find(a[0], a[1], nofollow)?;
            found.allows_change()?;
            found.make_room()?;
            own(number, [AT, found.real.at(), a[2] | 0o700, 0, 0])?;
            found.cover()?;
            found.give(a[2] as u32, None).map(|()| 0)
        }
        __NR_mknodat => {
            let mut found = find(a[0], a[1], nofollow)?;
            found.allows_change()?;
            found.make_room()?;
            let kind = a[2] as u32 & S_IFMT;
            if matches!(kind, S_IFCHR | S_IFBLK) {
                return Err(EPERM as i32);
            }
            own(number, [AT, found.real.at(), a[2] | 0o600, a[3], 0])?;
            found.give(a[2] as u32, None).map(|()| 0)
        }
        __NR_symlinkat => {
            let mut found = find(a[1], a[2], nofollow)?;
            found.allows_change()?;
            found.make_room()?;
            own(number, [a[0], AT, found.real.at(), 0, 0])
        }
        __NR_linkat => {
            let followed = a[4] & u64::from(AT_SYMLINK_FOLLOW) != 0;
            let how = a[4] & u64::from(AT_EMPTY_PATH) | if followed { 0 } else { nofollow };
            let mut from = find(a[0], a[1], how)?;
            let mut to = find(a[2], a[3], nofollow)?;
            from.raise(true)?;
            to.allows_change()?;
            to.make_room()?;
            // One that is open and may have no name has to be reached through its number.
            let through = if tree::is_open(&from.real) {
                AT_SYMLINK_FOLLOW
            } else {
                0
            };
            match own(
                number,
                [AT, from.real.at(), AT, to.real.at(), through.into()],
            ) {
                // Android does not let it: another file with the same.
                Err(e) if matches!(e as u32, EACCES | EPERM) => {
                    tree::copy(&from.real, &to.real, true)?;
                    count_name(&from.real, &to.real);
                    Ok(0)
                }
                done => done,
            }
        }
        __NR_unlinkat => {
            let is_folder = a[2] & u64::from(AT_REMOVEDIR) != 0;
            let mut found = find(a[0], a[1], nofollow)?;
            if found.from != From::Nowhere {
                found.allows_change()?;
            }
            found.remove(is_folder).map(|()| 0)
        }
        __NR_renameat2 => {
            let mut from = find(a[0], a[1], nofollow)?;
            let mut to = find(a[2], a[3], nofollow)?;
            if from.from != From::Nowhere {
                from.allows_change()?;
                to.allows_change()?;
            }
            from.rename(&mut to, a[4] as u32).map(|()| 0)
        }
        #[cfg(target_arch = "aarch64")]
        __NR_renameat => serve(__NR_renameat2, [a[0], a[1], a[2], a[3], 0, 0], frame),
        __NR_fchmodat | __NR_fchmodat2 => {
            let flags = if number == __NR_fchmodat { 0 } else { a[3] };
            let mut found = find(a[0], a[1], flags)?;
            if found.from != From::Nowhere {
                is_its(&found.real)?;
            }
            found.raise(true)?;
            set_mode(&found.real, a[2] as u32)
        }
        __NR_fchmod => {
            let real = open_path(a[0])?;
            is_its(&real)?;
            set_mode(&real, a[1] as u32)
        }
        __NR_fchownat => {
            let mut found = find(a[0], a[1], a[4])?;
            if found.from != From::Nowhere {
                may_give(&found.real, a[2] as u32, a[3] as u32)?;
            }
            found.raise(true)?;
            set_owner(&found.real, a[2] as u32, a[3] as u32)
        }
        __NR_fchown => {
            let real = open_path(a[0])?;
            may_give(&real, a[1] as u32, a[2] as u32)?;
            set_owner(&real, a[1] as u32, a[2] as u32)
        }
        __NR_truncate => {
            let mut found = find(AT, a[0], 0)?;
            found.raise(true)?;
            own(number, [found.real.at(), a[1], 0, 0, 0])
        }
        __NR_utimensat => {
            if a[1] == 0 {
                return own(number, [a[0], 0, a[2], a[3], 0]);
            }
            let mut found = find(a[0], a[1], a[3])?;
            found.raise(true)?;
            own(number, [AT, found.real.at(), a[2], nofollow, 0])
        }
        __NR_chdir => {
            let found = find(AT, a[0], 0)?;
            if found.from == From::Nowhere {
                return Err(ENOENT as i32);
            }
            own(number, [found.real.at(), 0, 0, 0, 0])
        }
        __NR_getcwd => {
            let here = inside_of(AT_FDCWD).map_err(|_| ENOENT as i32)?;
            let here: &[u8] = if here.is_empty() { b"/" } else { here.text() };
            if (a[1] as usize) <= here.len() {
                return Err(ERANGE as i32);
            }
            // SAFETY: the program says that there is so much room.
            unsafe {
                core::ptr::copy_nonoverlapping(here.as_ptr(), a[0] as *mut u8, here.len());
                (a[0] as *mut u8).add(here.len()).write(0);
            }
            Ok(here.len() + 1)
        }
        __NR_chroot => {
            let found = find(AT, a[0], 0)?;
            if found.inside.is_empty() {
                Ok(0)
            } else {
                Err(EPERM as i32)
            }
        }
        __NR_execve => run(find(AT, a[0], 0)?, a[0], a[1], a[2]),
        __NR_execveat => {
            let flags = a[4] & u64::from(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW);
            run(find(a[0], a[1], flags)?, a[1], a[2], a[3])
        }
        __NR_statfs => {
            let found = find(AT, a[0], 0)?;
            own(number, [found.real.at(), a[1], 0, 0, 0])
        }
        __NR_inotify_add_watch => {
            let how = if a[2] & u64::from(IN_DONT_FOLLOW) != 0 {
                nofollow
            } else {
                0
            };
            let found = find(AT, a[1], how)?;
            own(number, [a[0], found.real.at(), a[2], 0, 0])
        }
        __NR_getdents64 => tree::read_folder(a[0] as i32, a[1], a[2]),
        __NR_getxattr | __NR_lgetxattr | __NR_listxattr | __NR_llistxattr => {
            let is_link = matches!(number, __NR_lgetxattr | __NR_llistxattr);
            let found = find(AT, a[0], if is_link { nofollow } else { 0 })?;
            if matches!(number, __NR_getxattr | __NR_lgetxattr) {
                if is_tag(Path::read(a[1])?.text()) {
                    return Err(tree::NO_ATTRIBUTE);
                }
                return own(__NR_lgetxattr, [found.real.at(), a[1], a[2], a[3], 0]);
            }
            let size = own(__NR_llistxattr, [found.real.at(), a[1], a[2], 0, 0])?;
            Ok(if a[2] == 0 {
                size
            } else {
                without_tag(a[1], size)
            })
        }
        __NR_setxattr | __NR_lsetxattr | __NR_removexattr | __NR_lremovexattr => {
            let is_link = matches!(number, __NR_lsetxattr | __NR_lremovexattr);
            let mut found = find(AT, a[0], if is_link { nofollow } else { 0 })?;
            if is_tag(Path::read(a[1])?.text()) {
                return Err(EPERM as i32);
            }
            found.raise(true)?;
            let sets = matches!(number, __NR_setxattr | __NR_lsetxattr);
            let number = if sets {
                __NR_lsetxattr
            } else {
                __NR_lremovexattr
            };
            own(number, [found.real.at(), a[1], a[2], a[3], a[4]])
        }
        __NR_socket => {
            if matches!(state().network, Network::None) && matches!(a[0] as u16, INTERNET | NEWER) {
                return Err(EACCES as i32);
            }
            let done = own(number, [a[0], a[1], a[2], 0, 0]);
            if a[0] as u16 == KERNEL && a[2] == LOG && done == Err(EACCES as i32) {
                // As if Linux did not have it: `groupadd` and others only go on without it then.
                return Err(EPROTONOSUPPORT as i32);
            }
            if a[0] as u16 == KERNEL && a[2] == NEWS && done == Err(EACCES as i32) {
                // Android does not tell the news of the devices, and libusb does not go on without
                // somewhere to listen. In this one nobody ever speaks.
                return own(number, [UNIX.into(), a[1], 0, 0, 0]);
            }
            done
        }
        __NR_bind | __NR_connect => socket(number, a, frame),
        __NR_getsockname => {
            own(number, [a[0], a[1], a[2], 0, 0])?;
            // SAFETY: the kernel has just written both.
            unsafe { tell_port(a[1], a[2]) }
        }
        __NR_sendto => {
            // The mark does not go in this one. The other one is the same, and has a place for it.
            let part = [a[1], a[2]];
            send(
                a[0],
                &[a[4], a[5], &raw const part as u64, 1, 0, 0, 0],
                a[3],
                frame,
            )
        }
        __NR_sendmsg => {
            // SAFETY: the program says that it is there.
            let message = unsafe { read(a[1])? };
            send(a[0], &message, a[2], frame)
        }
        __NR_sendmmsg => {
            for i in 0..a[2] {
                /// With how much of it has been sent, which takes as much as an address.
                const EACH: u64 = 64;
                let at = a[1] + i * EACH;
                // SAFETY: the same, and there is room for the size.
                let done = unsafe { read(at) }
                    .and_then(|message| send(a[0], &message, a[3], frame))
                    .and_then(|size| unsafe { put(at + EACH - 8, size as u32) });
                match done {
                    Ok(_) => {}
                    Err(why) if i == 0 => return Err(why),
                    Err(_) => return Ok(i as usize),
                }
            }
            Ok(a[2] as usize)
        }
        __NR_setsockopt => {
            static ARE_HEARD: AtomicU32 = AtomicU32::new(0);
            let done = own(number, [a[0], a[1], a[2], a[3], a[4]])?;
            let is_it = a[1] == SOL_SOCKET as u64 && a[2] == crate::filter::SO_PASSCRED.into();
            // SAFETY: the kernel has just read it.
            let is_on = is_it && unsafe { read::<u32>(a[3])? } != 0;
            if is_on && ARE_HEARD.swap(1, Ordering::Relaxed) == 0 {
                // Without it, they are the ones that the kernel knows.
                let _ = crate::filter::hear_senders();
            }
            Ok(done)
        }
        __NR_recvmsg => {
            let done = frame.wait(number, [a[0], a[1], a[2], 0, 0, MARK], None)?;
            // SAFETY: the kernel has just written it.
            unsafe {
                let message = read(a[1])?;
                name_senders(&message);
                tell_other(a[0], message[0], message[1]);
            }
            Ok(done)
        }
        __NR_recvmmsg => {
            let done = frame.wait(number, [a[0], a[1], a[2], a[3], a[4], MARK], None)?;
            for i in 0..done as u64 {
                // SAFETY: the same, and each one takes this.
                unsafe {
                    let message = read(a[1] + i * 64)?;
                    name_senders(&message);
                    tell_other(a[0], message[0], message[1]);
                }
            }
            Ok(done)
        }
        __NR_recvfrom => {
            // As with the one that sends: the mark has no place in this one.
            let part = [a[1], a[2]];
            // SAFETY: the program says that the size is there, if it wants it.
            let room: u32 = if a[5] == 0 { 0 } else { unsafe { read(a[5])? } };
            let mut message = [a[4], room.into(), &raw const part as u64, 1, 0, 0, 0];
            let at = &raw mut message as u64;
            let done = frame.wait(__NR_recvmsg, [a[0], at, a[2 + 1], 0, 0, MARK], None)?;
            // SAFETY: the kernel has just written it.
            unsafe {
                tell_other(a[0], message[0], message[1]);
                if a[5] != 0 {
                    put(a[5], message[1] as u32)?;
                }
            }
            Ok(done)
        }
        __NR_getpeername => {
            own(number, [a[0], a[1], a[2], 0, 0])?;
            // SAFETY: the kernel has just written both.
            unsafe { tell_other(a[0], a[1], read::<u32>(a[2])?.into()) };
            Ok(0)
        }
        __NR_getsockopt => {
            own(number, [a[0], a[1], a[2], a[3], a[4]])?;
            if a[1] != SOL_SOCKET as u64 {
                return Ok(0);
            }
            // SAFETY: the kernel has just written the size, and that much of who it is.
            unsafe {
                if read::<u32>(a[4])? == size_of::<Sender>() as u32 {
                    let mut other: Sender = read(a[3])?;
                    if other.user == real_user() {
                        // Nobody knows who others say that they are. Most are the same as this one.
                        (other.user, other.group) = (user(1), user(4));
                        put(a[3], other)?;
                    }
                }
            }
            Ok(0)
        }
        __NR_uname => {
            own(number, [a[0], 0, 0, 0, 0])?;
            let name = &state().name[..state().name.len().min(64)];
            // SAFETY: the second of the texts of 65 bytes.
            unsafe {
                let to = (a[0] as *mut u8).add(65);
                to.write_bytes(0, 65);
                core::ptr::copy_nonoverlapping(name.as_ptr(), to, name.len());
            }
            Ok(0)
        }
        __NR_rt_sigaction => {
            if a[0] == u64::from(SIGSYS) {
                return Ok(0);
            }
            if a[1] == 0 {
                return own(number, [a[0], 0, a[2], a[3], 0]);
            }
            // SAFETY: the program says that it is there.
            let mut action: Action = unsafe { read(a[1])? };
            action.held &= !OURS;
            own(number, [a[0], &raw const action as u64, a[2], a[3], 0])
        }
        __NR_rt_sigprocmask => {
            let before = *frame.held;
            if a[1] != 0 {
                // SAFETY: the same.
                let set: u64 = unsafe { read(a[1])? };
                let set = set & !OURS;
                *frame.held = match a[0] as u32 {
                    SIG_BLOCK => before | set,
                    SIG_UNBLOCK => before & !set,
                    SIG_SETMASK => set,
                    _ => return Err(EINVAL as i32),
                };
            }
            if a[2] != 0 {
                // SAFETY: the same.
                unsafe { put(a[2], before)? };
            }
            Ok(0)
        }
        __NR_mprotect => match own(number, [a[0], a[1], a[2], 0, 0]) {
            Err(e) if e == EACCES as i32 => apart(a[0], a[1], a[2]),
            done => done,
        },
        __NR_rt_sigsuspend => {
            // SAFETY: the same.
            let set = unsafe { read::<u64>(a[0])? } & !OURS;
            frame.wait(number, [&raw const set as u64, 8, 0, 0, 0, MARK], None)
        }
        __NR_ppoll => {
            if a[3] == 0 {
                return frame.wait(number, [a[0], a[1], a[2], 0, 0, MARK], None);
            }
            // SAFETY: the same.
            let set = unsafe { read::<u64>(a[3])? } & !OURS;
            let set = &raw const set as u64;
            frame.wait(number, [a[0], a[1], a[2], set, 8, MARK], None)
        }
        __NR_pselect6 => {
            // SAFETY: the same: the address of the set and its size.
            let set = unsafe { read::<u64>(a[5])? };
            let set = held_by(set)?;
            // As it came, without the last argument.
            frame.wait(number, [a[0], a[1], a[2], a[3], a[4], 0], set)
        }
        __NR_epoll_pwait => {
            let set = held_by(a[4])?;
            frame.wait(number, [a[0], a[1], a[2], a[3], 0, 8], set)
        }
        __NR_close_range => close(a),
        __NR_mount | __NR_umount2 | __NR_mount_setattr | __NR_sethostname => Err(EPERM as i32),
        __NR_seccomp => Err(EINVAL as i32),
        _ => {
            #[cfg(target_arch = "x86_64")]
            if let Some(done) = old(number, a, frame) {
                return done;
            }
            users(number, a).unwrap_or(Err(ENOSYS as i32))
        }
    }
}

/// The size of the pages.
pub static PAGE: AtomicU32 = AtomicU32::new(4096);

/// Lets memory be code when Android does not, as what comes from a file and has been changed. The
/// same without a file can be. Wine does it with all of its libraries.
fn apart(at: u64, size: u64, how: u64) -> Result {
    let size = size.next_multiple_of(PAGE.load(Ordering::Relaxed).into());
    let (reads, writes) = (PROT_READ.into(), (PROT_READ | PROT_WRITE).into());
    let flags = (MAP_PRIVATE | MAP_ANONYMOUS).into();
    // SAFETY: the memory is there, as the first of these says, and the new one is of nobody else
    // until it takes its place.
    unsafe {
        own(__NR_mprotect, [at, size, reads, 0, 0])?;
        let new = crate::raw::ask(__NR_mmap, [0, size, writes, flags, u64::MAX, 0]);
        let new = crate::raw::result(new)? as u64;
        core::ptr::copy_nonoverlapping(at as *const u8, new as *mut u8, size as usize);
        let moved = own(__NR_mprotect, [new, size, how, 0, 0]).and_then(|_| {
            let how = (MREMAP_MAYMOVE | MREMAP_FIXED).into();
            own(__NR_mremap, [new, size, size, how, at])
        });
        if moved.is_err() {
            let _ = own(__NR_munmap, [new, size, 0, 0, 0]);
        }
        moved.map(|_| 0)
    }
}

/// The signals that a program wants to hold while it waits, if it gave them.
fn held_by(set: u64) -> Result<Option<u64>> {
    if set == 0 {
        return Ok(None);
    }
    // SAFETY: the program says that they are there.
    unsafe { read(set).map(Some) }
}

/// The old calls without paths, that Android does not let programs use: it only has the newer ones,
/// that do the same.
#[cfg(target_arch = "x86_64")]
fn old(number: u32, a: [u64; 6], frame: &Frame) -> Option<Result> {
    // SAFETY: what is of the program is where it says, and the rest is here.
    let own = |number, a| unsafe { own(number, a) };
    // SAFETY: the same.
    let get = |at| unsafe { read::<[i64; 2]>(at) };
    Some(match number {
        __NR_pipe => own(__NR_pipe2, [a[0], 0, 0, 0, 0]),
        __NR_dup2 if a[0] == a[1] => {
            own(__NR_fcntl, [a[0], F_GETFD.into(), 0, 0, 0]).map(|_| a[0] as usize)
        }
        __NR_dup2 => own(__NR_dup3, [a[0], a[1], 0, 0, 0]),
        // The one that waits for its child in the same memory cannot come back twice from here. With
        // its own copy of the memory, nobody sees the difference.
        __NR_fork | __NR_vfork => own(__NR_clone, [SIGCHLD.into(), 0, 0, 0, 0]),
        __NR_poll => {
            let time = a[2] as i32;
            let limit = [i64::from(time / 1000), i64::from(time % 1000) * 1_000_000];
            let limit = if time < 0 { 0 } else { &raw const limit as u64 };
            frame.wait(__NR_ppoll, [a[0], a[1], limit, 0, 0, MARK], None)
        }
        __NR_select => (|| {
            let mut limit = [0_i64; 2];
            if a[4] != 0 {
                let [seconds, millionths] = get(a[4])?;
                if seconds < 0 || millionths < 0 {
                    return Err(EINVAL as i32);
                }
                limit = [
                    seconds + millionths / 1_000_000,
                    millionths % 1_000_000 * 1000,
                ];
            }
            let at = if a[4] == 0 { 0 } else { &raw mut limit as u64 };
            let done = frame.wait(__NR_pselect6, [a[0], a[1], a[2], a[3], at, 0], None);
            if a[4] != 0 {
                // SAFETY: the program says that it is there.
                unsafe { put(a[4], [limit[0], limit[1] / 1000])? };
            }
            done
        })(),
        __NR_epoll_create if a[0] as i32 <= 0 => Err(EINVAL as i32),
        __NR_epoll_create => own(__NR_epoll_create1, [0; 5]),
        __NR_epoll_wait => frame.wait(__NR_epoll_pwait, [a[0], a[1], a[2], a[3], 0, 8], None),
        __NR_eventfd => own(__NR_eventfd2, [a[0], 0, 0, 0, 0]),
        __NR_signalfd => own(__NR_signalfd4, [a[0], a[1], a[2], 0, 0]),
        __NR_inotify_init => own(__NR_inotify_init1, [0; 5]),
        __NR_accept => frame.wait(__NR_accept4, [a[0], a[1], a[2], 0, 0, MARK], None),
        __NR_pause => frame.wait(__NR_ppoll, [0, 0, 0, 0, 0, MARK], None),
        __NR_getpgrp => own(__NR_getpgid, [0; 5]),
        __NR_getrlimit => own(__NR_prlimit64, [0, a[0], 0, a[1], 0]),
        __NR_setrlimit => own(__NR_prlimit64, [0, a[0], a[1], 0, 0]),
        __NR_time => (|| {
            let mut now = [0_i64; 2];
            own(__NR_clock_gettime, [0, &raw mut now as u64, 0, 0, 0])?;
            if a[0] != 0 {
                // SAFETY: the same.
                unsafe { put(a[0], now[0])? };
            }
            Ok(now[0] as usize)
        })(),
        __NR_alarm => {
            let new = [0, 0, a[0] as i64, 0];
            let mut last = [0_i64; 4];
            own(
                __NR_setitimer,
                [0, &raw const new as u64, &raw mut last as u64, 0, 0],
            )
            .map(|_| last[2] as usize + usize::from(last[3] > 0))
        }
        _ => return None,
    })
}

/// The calls that newer processors do not have, as the ones that they do.
#[cfg(target_arch = "x86_64")]
fn renew(number: u32, a: [u64; 6]) -> (u32, [u64; 6]) {
    let nofollow = u64::from(AT_SYMLINK_NOFOLLOW);
    match number {
        __NR_open => (__NR_openat, [AT, a[0], a[1], a[2], 0, 0]),
        __NR_creat => {
            let how = (O_CREAT | O_WRONLY | O_TRUNC).into();
            (__NR_openat, [AT, a[0], how, a[1], 0, 0])
        }
        __NR_stat => (__NR_newfstatat, [AT, a[0], a[1], 0, 0, 0]),
        __NR_lstat => (__NR_newfstatat, [AT, a[0], a[1], nofollow, 0, 0]),
        __NR_readlink => (__NR_readlinkat, [AT, a[0], a[1], a[2], 0, 0]),
        __NR_access => (__NR_faccessat, [AT, a[0], a[1], 0, 0, 0]),
        __NR_mkdir => (__NR_mkdirat, [AT, a[0], a[1], 0, 0, 0]),
        __NR_rmdir => (__NR_unlinkat, [AT, a[0], AT_REMOVEDIR.into(), 0, 0, 0]),
        __NR_unlink => (__NR_unlinkat, [AT, a[0], 0, 0, 0, 0]),
        __NR_rename => (__NR_renameat2, [AT, a[0], AT, a[1], 0, 0]),
        __NR_renameat => (__NR_renameat2, [a[0], a[1], a[2], a[3], 0, 0]),
        __NR_link => (__NR_linkat, [AT, a[0], AT, a[1], 0, 0]),
        __NR_symlink => (__NR_symlinkat, [a[0], AT, a[1], 0, 0, 0]),
        __NR_chmod => (__NR_fchmodat, [AT, a[0], a[1], 0, 0, 0]),
        __NR_chown => (__NR_fchownat, [AT, a[0], a[1], a[2], 0, 0]),
        __NR_lchown => (__NR_fchownat, [AT, a[0], a[1], a[2], nofollow, 0]),
        __NR_mknod => (__NR_mknodat, [AT, a[0], a[1], a[2], 0, 0]),
        _ => (number, a),
    }
}

fn open(a: [u64; 6], frame: &Frame) -> Result {
    let how = a[2] as u32;
    let makes = how & O_CREAT != 0;
    let is_alone = makes && how & O_EXCL != 0;
    let is_link = how & O_NOFOLLOW != 0 || is_alone;
    let mut found = find(
        a[0],
        a[1],
        if is_link {
            AT_SYMLINK_NOFOLLOW.into()
        } else {
            0
        },
    )?;
    let real = |found: &Found, how: u32| {
        let all = [AT, found.real.at(), how.into(), a[3], 0, MARK];
        if matches!(found.mode & S_IFMT, S_IFIFO | S_IFCHR) {
            // Until there is somebody in the other end.
            return frame.wait(__NR_openat, all, None);
        }
        // SAFETY: the path ends in a zero.
        unsafe { crate::raw::result(crate::raw::ask(__NR_openat, all)) }
    };
    let writes = how & O_ACCMODE != O_RDONLY || how & O_TRUNC != 0;
    if found.inside.text() == b"/dev/ntsync" {
        // That of the kernel, if it has it.
        return real(&found, how & !(O_CREAT | O_EXCL)).or_else(|_| turns::device(how));
    }
    match found.from {
        From::Nowhere if !makes => Err(ENOENT as i32),
        From::Nowhere if Path::read(a[1])?.text().ends_with(b"/") => Err(EISDIR as i32),
        From::Nowhere => {
            found.allows_change()?;
            found.make_room()?;
            // SAFETY: the same.
            let file = unsafe {
                own(
                    __NR_openat,
                    [AT, found.real.at(), how.into(), a[3] | 0o600, 0],
                )?
            };
            found.give(a[3] as u32, Some(file))?;
            Ok(file)
        }
        _ if is_alone => Err(EEXIST as i32),
        From::Outside(true) if writes => Err(EROFS as i32),
        From::Outside(_) if how & O_PATH == 0 && tree::is_usb(&found) => open_usb(&found, how),
        From::Outside(_) => real(&found, how),
        _ => {
            // Also a file with no name, that needs a folder to be in.
            const NAMELESS: u32 = O_TMPFILE & !O_DIRECTORY;
            if how & O_PATH == 0 {
                let what = match how & O_ACCMODE {
                    _ if how & NAMELESS != 0 => 3,
                    O_RDONLY => 4,
                    O_WRONLY => 2,
                    _ => 6,
                };
                found.allows(what | if how & O_TRUNC != 0 { 2 } else { 0 }, false)?;
            }
            if how & O_PATH == 0 && (writes || how & NAMELESS != 0) {
                if found.mode & S_IFMT == S_IFDIR && how & NAMELESS == 0 {
                    return Err(EISDIR as i32);
                }
                found.raise(how & O_TRUNC == 0)?;
            }
            real(&found, how & !(O_CREAT | O_EXCL))
        }
    }
}

/// Opens a device of USB. In Android only the application can, once the user has let it.
fn open_usb(found: &Found, how: u32) -> Result {
    /// With no file, and seen by all: only the application answers there.
    const NAME: &[u8] = b"\0dev.silobox.usb";
    let mut address = [0_u8; 2 + NAME.len()];
    address[..2].copy_from_slice(&UNIX.to_ne_bytes());
    address[2..].copy_from_slice(NAME);
    let mut asked = Path::of(b"open ")?;
    asked.add(found.inside.text())?;
    asked.add(b"\n")?;
    let mut answer = 0_u8;
    let mut part = [&raw mut answer as u64, 1];
    // The head of what comes beside the byte, and the number of the file.
    let mut beside = [0_u64; 3];
    let mut message = [
        0,
        0,
        &raw mut part as u64,
        1,
        beside.as_mut_ptr() as u64,
        size_of_val(&beside) as u64,
        0,
    ];
    let kept = if how & O_CLOEXEC != 0 { CLOSED } else { 0 };
    // SAFETY: all that they point to is here until the end.
    unsafe {
        let line = own(__NR_socket, [UNIX.into(), 1 | O_CLOEXEC as u64, 0, 0, 0])?;
        let line = File(line as i32);
        let to = line.0 as u64;
        let known = [to, address.as_ptr() as u64, address.len() as u64, 0, 0];
        own(__NR_connect, known).map_err(|_| ENODEV as i32)?;
        let text = [to, asked.at(), asked.text().len() as u64, 0, 0];
        own(__NR_write, text)?;
        let at = &raw mut message as u64;
        while own(__NR_recvmsg, [to, at, kept, 0, 0]) == Err(EINTR as i32) {}
    }
    match (answer, beside[1]) {
        // It is of `SOL_SOCKET`, and has a file.
        (b'y', 0x1_0000_0001) => Ok(beside[2] as u32 as usize),
        (b'n', _) => Err(EACCES as i32),
        _ => Err(ENODEV as i32),
    }
}

/// For a file that comes from another process to close with the program: `MSG_CMSG_CLOEXEC`.
const CLOSED: u64 = 0x4000_0000;

/// Changes what the kernel has said of a file into what the container has to see.
fn show(at: u64, is_new: bool, real: &Path) -> Result {
    // Nothing else would know the ones of the kernel, as pipes: they have none.
    let tag = tag(real);
    // The others have the ones of the kernel.
    let last = tag.filter(|t| t[3] != 0);
    let is_file = last.is_some_and(|t| t[2] & S_IFMT == S_IFREG);
    let device = last.filter(|_| !is_file).map(|t| u64::from(t[3]));
    let names = last.filter(|_| is_file).map(|t| t[3]);
    // SAFETY: the kernel has just written it there.
    unsafe {
        if is_new {
            let out = &mut *(at as *mut statx);
            let mut mode = out.stx_mode.into();
            dress(&mut out.stx_uid, &mut out.stx_gid, &mut mode, None, tag);
            out.stx_mode = mode as u16;
            if let Some(names) = names {
                out.stx_nlink = names;
            }
            if let Some(number) = device {
                out.stx_rdev_major = (number >> 8) as u32 & 0xfff;
                out.stx_rdev_minor = (number & 0xff | number >> 12 & !0xff) as u32;
            }
        } else {
            let out = &mut *(at as *mut stat);
            dress(
                &mut out.st_uid,
                &mut out.st_gid,
                &mut out.st_mode,
                None,
                tag,
            );
            if let Some(names) = names {
                out.st_nlink = names as _;
            }
            if let Some(number) = device {
                out.st_rdev = number;
            }
        }
    }
    Ok(0)
}

/// Has a file and its copy, which should be two names of the same one, say so when they are asked:
/// it is how some programs know that a lock is theirs. It is not taken back when one goes away.
fn count_name(from: &Path, to: &Path) {
    let Ok(mut tag) = tag_of(from) else { return };
    if tag[2] & S_IFMT == S_IFREG {
        tag[3] = tag[3].max(1).saturating_add(1);
        // Without it, everything else is right.
        let _ = tree::set_tag(from, &tag);
        let _ = tree::set_tag(to, &tag);
    }
}

/// The mark of a file, or the one that it would have.
fn tag_of(real: &Path) -> Result<tree::Tag> {
    if let Some(tag) = tag(real) {
        return Ok(tag);
    }
    // SAFETY: all of it can be zero.
    let mut found: stat = unsafe { core::mem::zeroed() };
    let flags = if tree::is_open(real) {
        0
    } else {
        AT_SYMLINK_NOFOLLOW.into()
    };
    // SAFETY: the path ends in a zero, and there is room.
    unsafe {
        own(
            __NR_newfstatat,
            [AT, real.at(), &raw mut found as u64, flags, 0],
        )?
    };
    dress(
        &mut found.st_uid,
        &mut found.st_gid,
        &mut found.st_mode,
        None,
        None,
    );
    Ok([found.st_uid, found.st_gid, found.st_mode, 0])
}

/// Fails if something is of neither the user nor for root to change. What is out of the container has no
/// mark of who made it: it can be anybody's who can get there.
fn is_its(real: &Path) -> crate::raw::Result<()> {
    if user(1) == 0 || tag_of(real)?[0] == user(1) || tag(real).is_none() && tree::is_outside(real)
    {
        Ok(())
    } else {
        Err(EPERM as i32)
    }
}

/// Fails if the user cannot give something away: only root can, and others only change its group, to one of
/// theirs.
fn may_give(real: &Path, to: u32, group: u32) -> crate::raw::Result<()> {
    is_its(real)?;
    let is_good = to == u32::MAX || to == user(1);
    let is_in = group == u32::MAX || group == user(4) || crate::state::groups().any(|g| g == group);
    if user(1) == 0 || is_good && is_in {
        Ok(())
    } else {
        Err(EPERM as i32)
    }
}

fn set_mode(real: &Path, mode: u32) -> Result {
    let mut new = tag_of(real)?;
    let mode = mode & 0o7777;
    new[2] = new[2] & S_IFMT | mode;
    let least = if new[2] & S_IFMT == S_IFDIR {
        0o700
    } else {
        0o600
    };
    // SAFETY: the path ends in a zero.
    unsafe { own(__NR_fchmodat, [AT, real.at(), (mode | least).into(), 0, 0])? };
    // Only if the kernel does not already say so.
    if tag(real).is_some() || mode & least != least {
        tree::set_tag(real, &new)?;
    }
    Ok(0)
}

fn set_owner(real: &Path, user: u32, group: u32) -> Result {
    let mut new = tag_of(real)?;
    let old = new;
    for (to, from) in new.iter_mut().zip([user, group]) {
        if from != u32::MAX {
            *to = from;
        }
    }
    if new != old {
        // Links cannot have one, and nobody looks at whose they are.
        match tree::set_tag(real, &new) {
            Err(e) if e == EPERM as i32 && new[2] & S_IFMT == S_IFLNK => {}
            done => done?,
        }
    }
    Ok(0)
}

fn read_link(a: [u64; 6]) -> Result {
    if is_empty(a[1]) {
        // SAFETY: the program says that there is room.
        return unsafe { own(__NR_readlinkat, [a[0], c"".as_ptr() as u64, a[2], a[3], 0]) };
    }
    let found = find(a[0], a[1], AT_SYMLINK_NOFOLLOW.into())?;
    if found.from == From::Nowhere {
        return Err(ENOENT as i32);
    }
    let give = |text: &[u8]| {
        let size = text.len().min(a[3] as usize);
        // SAFETY: the program says that there is so much room.
        unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), a[2] as *mut u8, size) };
        Ok(size)
    };
    let mut to = Path::new();
    if matches!(found.from, From::Outside(_)) {
        let all = crate::state::places();
        let mut places =
            all.filter_map(|p| Some((p, crate::path::under(found.inside.text(), p.inside)?)));
        if places.any(|(place, rest)| tree::is_program(place, rest)) {
            return give(state().program);
        }
    }
    // SAFETY: the path ends in a zero, and there is room.
    to.fill(|at, size| unsafe { own(__NR_readlinkat, [AT, found.real.at(), at, size, 0]) })?;
    if found.inside.text().starts_with(b"/proc/")
        && let Some(inside) = from_real(to.text())
    {
        return give(if inside.is_empty() {
            b"/"
        } else {
            inside.text()
        });
    }
    give(to.text())
}

/// Takes the mark out of a list of names.
fn without_tag(at: u64, size: usize) -> usize {
    // SAFETY: the kernel has just left so many bytes there.
    let all = unsafe { core::slice::from_raw_parts_mut(at as *mut u8, size) };
    let (mut from, mut to) = (0, 0);
    while from < size {
        let end = all[from..]
            .iter()
            .position(|b| *b == 0)
            .map_or(size, |e| from + e + 1);
        if !is_tag(&all[from..end - 1]) {
            all.copy_within(from..end, to);
            to += end - from;
        }
        from = end;
    }
    to
}

/// The kinds of addresses of the internet, the old ones and the others.
const INTERNET: u16 = 2;
const NEWER: u16 = 10;
/// Where the ports that only root can have are.
const MOVED: u16 = 20_000;
/// How an old address starts as a new one.
const MAPPED: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
/// How the addresses of the containers start, and which one of them is this computer.
const CONTAINERS: [u8; 2] = [127, 30];
const COMPUTER: [u8; 4] = [127, 30, 0, 1];

/// What an address is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    Bind,
    Connect,
    Send,
}

/// Does `call` with an address of the internet, as it is for this computer.
///
/// All the addresses that start with 127 are of this computer, so each container has one of them:
/// two can have the same port, and those that know its address find it. What they offer to all is
/// only in that one, but for the ports that were asked for, that are where others look for them.
fn reach(
    from: u64,
    size: u64,
    family: u16,
    socket: u64,
    what: Reach,
    call: impl Fn(u64, u64) -> Result,
) -> Result {
    let (is_bind, is_connect) = (what == Reach::Bind, what == Reach::Connect);
    let mut address = [0_u8; 28];
    let size = (size as usize).min(address.len());
    let host = if family == INTERNET { 4..8 } else { 8..24 };
    if size < host.end {
        return Err(EINVAL as i32);
    }
    // SAFETY: the program says that it is there.
    unsafe { core::ptr::copy_nonoverlapping(from as *const u8, address.as_mut_ptr(), size) };
    let host = &mut address[host];
    let mut is_only_new = false;
    if let Network::Own(own_address, ports) = &state().network {
        let old: Option<[u8; 4]> = match host.len() {
            4 => host.first_chunk().copied(),
            _ if host[..12] == MAPPED => host.last_chunk().copied(),
            _ if host[..15] == [0; 15] && host[15] == 0 => Some([0; 4]),
            _ if host[..15] == [0; 15] && host[15] == 1 => Some([127, 0, 0, 1]),
            _ => None,
        };
        let port = u16::from_be_bytes([address[2], address[3]]);
        let low = if port != 0 && port < 1024 {
            port + MOVED
        } else {
            port
        };
        let to = match old {
            // Those that ask for any port are going to look for others, maybe out of this computer.
            Some([0, 0, 0, 0]) if is_bind && port == 0 => None,
            Some(COMPUTER) if !is_bind => Some(([127, 0, 0, 1], port)),
            Some([0, 0, 0, 0] | [127, 0, 0, 1]) => {
                Some(meet(*own_address, ports, port, low, is_bind))
            }
            Some(old) if old == *own_address => Some(meet(old, ports, port, low, is_bind)),
            Some(old) if old[..2] == CONTAINERS => Some((old, low)),
            Some([127, ..]) => None,
            _ if is_bind => None,
            // Of outside.
            old => {
                let to = old.map(|ip| way::Address { ip, port });
                way::lead(socket, to, is_connect)?.map(|to| (to.ip, to.port))
            }
        };
        if let Some((to, port)) = to {
            address[2..4].copy_from_slice(&port.to_be_bytes());
            if family == INTERNET {
                address[4..8].copy_from_slice(&to);
            } else if to == [0; 4] {
                address[8..24].fill(0);
            } else {
                address[8..20].copy_from_slice(&MAPPED);
                address[20..24].copy_from_slice(&to);
                is_only_new = is_bind && only_new(socket);
            }
        }
    }
    if is_only_new {
        // An old address is not for it. This one is of all the containers: if another one has the
        // port, this one can only be found by its old address, as most do.
        address[8..23].fill(0);
        address[23] = 1;
    }
    let done = call(address.as_ptr() as u64, size as u64);
    if is_only_new && done == Err(EADDRINUSE as i32) {
        address[2..4].fill(0);
        return call(address.as_ptr() as u64, size as u64);
    }
    done
}

/// Where a port of this container is.
fn meet(
    own: [u8; 4],
    ports: &[Option<crate::state::Port>],
    port: u16,
    low: u16,
    is_bind: bool,
) -> ([u8; 4], u16) {
    match ports.iter().flatten().find(|p| p.inside == port) {
        Some(known) if !is_bind && known.address == [0; 4] => ([127, 0, 0, 1], known.outside),
        Some(known) => (known.address, known.outside),
        None => (own, low),
    }
}

/// The kind of an address, or zero if there is none.
///
/// # Safety
///
/// The program has to say that it is there.
unsafe fn family(at: u64, size: u64) -> Result<u16> {
    if size < 2 {
        return Ok(0);
    }
    // SAFETY: who calls this says so.
    unsafe { read(at) }
}

/// Whether a socket is only for new addresses.
fn only_new(socket: u64) -> bool {
    let (mut value, mut size) = (0_u32, 4_u32);
    let to = [
        socket,
        IPPROTO_IPV6,
        V6_ONLY,
        &raw mut value as u64,
        &raw mut size as u64,
    ];
    const IPPROTO_IPV6: u64 = 41;
    const V6_ONLY: u64 = 26;
    // SAFETY: both numbers are there.
    unsafe { own(__NR_getsockopt, to) }.is_ok() && value != 0
}

/// Who is at the other end for the program, where the kernel has left that it is silobox.
///
/// # Safety
///
/// If it is not zero, the kernel has to have written an address there.
unsafe fn tell_other(socket: u64, address: u64, size: u64) {
    let size = size as u32 as usize;
    if address == 0 || size < 16 {
        return;
    }
    // SAFETY: it is that long.
    let bytes = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, size.min(28)) };
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    if !matches!(family, INTERNET | NEWER) {
        return;
    }
    let known = way::Address::read(bytes).and_then(|seen| way::other(socket, seen));
    if let Some(known) = known {
        let at = if family == INTERNET { 4 } else { 20 };
        bytes[2..4].copy_from_slice(&known.port.to_be_bytes());
        bytes[at..at + 4].copy_from_slice(&known.ip);
    }
}

/// The port that the program knows, where the kernel has left the one that there is.
unsafe fn tell_port(address: u64, size: u64) -> Result {
    // SAFETY: the kernel has just written both.
    unsafe {
        if let Network::Own(_, ports) = &state().network
            && read::<u32>(size)? >= 4
            && matches!(read::<u16>(address)?, INTERNET | NEWER)
        {
            let port = u16::from_be(read(address + 2)?);
            let known = ports.iter().flatten().find(|p| p.outside == port);
            let old = match known {
                Some(known) => known.inside,
                None if (MOVED..MOVED + 1024).contains(&port) => port - MOVED,
                None => port,
            };
            put(address + 2, old.to_be())?;
        }
    }
    Ok(0)
}

/// Who sends something, as the kernel tells it to who gets it.
#[derive(Clone, Copy)]
#[repr(C)]
struct Sender {
    process: u32,
    user: u32,
    group: u32,
}

/// Who this process is for the kernel, that never changes.
fn real_user() -> u32 {
    // SAFETY: takes nothing.
    unsafe { own(__NR_getuid, [0; 5]) }.unwrap_or(0) as u32
}

/// Changes who has sent a message into who they are in the container.
///
/// # Safety
///
/// What goes beside it has to be there, as the kernel leaves it.
unsafe fn name_senders(message: &[u64; 7]) {
    const HEAD: usize = 16;
    let (beside, size) = (message[4] as *mut u8, message[5] as usize);
    let mut at = 0;
    while !beside.is_null() && at + HEAD <= size {
        // SAFETY: the head of each one is in it, and so is the sender if its size says it.
        unsafe {
            let part = beside.add(at);
            let length = part.cast::<u64>().read_unaligned() as usize;
            let kind = part.add(8).cast::<[i32; 2]>().read_unaligned();
            if kind == [SOL_SOCKET, SENDER] && length == HEAD + size_of::<Sender>() {
                let sender = part.add(HEAD).cast::<Sender>();
                let mut who = sender.read_unaligned();
                if at + length <= size && who.user == real_user() {
                    // As with who is at the other end.
                    (who.user, who.group) = (user(1), user(4));
                    sender.write_unaligned(who);
                }
            }
            if length < HEAD {
                return;
            }
            at = at.saturating_add(length).next_multiple_of(8);
        }
    }
}

/// What goes beside a message is of the socket, and which of them is who sends it.
const SOL_SOCKET: i32 = 1;
const SENDER: i32 = 2;

/// `sendmsg`, with the address where it is here, and who sends it as the kernel knows it: it does
/// not let anybody say that it is root.
///
/// The message has the address and its size, the parts and how many, and what goes beside them, as
/// open files, and its size.
fn send(socket: u64, message: &[u64; 7], flags: u64, frame: &Frame) -> Result {
    /// Room for the most files that can go in one, and who sends them.
    const MOST: usize = 1280;
    let mut message = *message;
    let mut beside = [0_u64; MOST / 8];
    let size = message[5] as usize;
    if message[4] != 0 && (16..=MOST).contains(&size) {
        let to: *mut u8 = beside.as_mut_ptr().cast();
        // SAFETY: the program says that it is there, and it fits.
        unsafe { core::ptr::copy_nonoverlapping(message[4] as *const u8, to, size) };
        let (mut at, mut has_sender) = (0, false);
        while at + 16 <= size {
            // SAFETY: the head of each one is in what has been copied, and so is the sender if its size says it.
            unsafe {
                let part = to.add(at);
                let length = part.cast::<u64>().read() as usize;
                let kind = part.add(8).cast::<[i32; 2]>().read();
                let whole = 16 + size_of::<Sender>();
                if kind == [SOL_SOCKET, SENDER] && length == whole && at + whole <= size {
                    let sender = part.add(16).cast::<Sender>();
                    let known = [user(0), user(1), user(2)];
                    if user(1) != 0 && !known.contains(&(*sender).user) {
                        return Err(EPERM as i32);
                    }
                    (*sender).user = real_user();
                    (*sender).group = own(__NR_getgid, [0; 5])? as u32;
                    has_sender = true;
                }
                if length < 16 {
                    break;
                }
                at = at.saturating_add(length).next_multiple_of(8);
            }
        }
        if has_sender {
            message[4] = to as u64;
        }
    }
    let send = |address, size| {
        let message = [
            address, size, message[2], message[3], message[4], message[5], 0,
        ];
        let message = &raw const message as u64;
        frame.wait(__NR_sendmsg, [socket, message, flags, 0, 0, MARK], None)
    };
    let (address, size) = (message[0], u64::from(message[1] as u32));
    if address == 0 {
        return send(0, 0);
    }
    // SAFETY: the program says that it is there.
    let family = unsafe { family(address, size)? };
    if matches!(family, INTERNET | NEWER) {
        return reach(address, size, family, socket, Reach::Send, send);
    }
    match path_in(family, address, size as usize)? {
        Some(path) => {
            let short = Short::of(&there(&path)?)?;
            send(short.at(), short.size)
        }
        None => send(address, size),
    }
}

/// The kind of the sockets that are files.
const UNIX: u16 = 1;
/// The kind of the sockets where the kernel speaks, and the one of its news.
const KERNEL: u16 = 16;
const NEWS: u64 = 15;
/// The one where programs tell what is to be written for the administrator.
const LOG: u64 = 9;

/// `bind` and `connect`: the sockets that are files have paths.
fn socket(number: u32, a: [u64; 6], frame: &Frame) -> Result {
    let size = a[2] as usize;
    // SAFETY: the program says that it is there.
    let family = unsafe { family(a[1], a[2])? };
    if matches!(family, INTERNET | NEWER) {
        // SAFETY: the address is there.
        let call = |at, size| match number {
            __NR_connect => frame.wait(number, [a[0], at, size, 0, 0, MARK], None),
            // SAFETY: the same.
            _ => unsafe { own(number, [a[0], at, size, 0, 0]) },
        };
        let what = if number == __NR_bind {
            Reach::Bind
        } else {
            Reach::Connect
        };
        return reach(a[1], a[2], family, a[0], what, call);
    }
    let Some(path) = path_in(family, a[1], size)? else {
        // SAFETY: as it came.
        let done = unsafe { own(number, [a[0], a[1], a[2], 0, 0]) };
        if family == KERNEL && done == Err(EINVAL as i32) && is_silent(a[0]) {
            return Ok(0);
        }
        return done;
    };
    if number == __NR_connect {
        let short = Short::of(&there(&path)?)?;
        return frame.wait(number, [a[0], short.at(), short.size, 0, 0, MARK], None);
    }
    let mut found = resolve(AT_FDCWD, &path, true)?;
    match found.make_room() {
        Err(e) if e == EEXIST as i32 => return Err(EADDRINUSE as i32),
        done => done?,
    }
    let short = Short::of(&found)?;
    // SAFETY: it is there.
    unsafe { own(number, [a[0], short.at(), short.size, 0, 0]) }
}

/// Whether a socket is one of those that take the place of the news of the kernel.
fn is_silent(socket: u64) -> bool {
    const KIND: u64 = 39;
    let (mut kind, mut size) = (0_i32, 4_u32);
    let to = [&raw mut kind as u64, &raw mut size as u64];
    // SAFETY: there is room for what it writes.
    let done = unsafe {
        own(
            __NR_getsockopt,
            [socket, SOL_SOCKET as u64, KIND, to[0], to[1]],
        )
    };
    done.is_ok() && kind == i32::from(UNIX)
}

/// The path of the address of a socket, if it is a file: not one of the network, nor one with only
/// a name.
fn path_in(family: u16, at: u64, size: usize) -> Result<Option<Path>> {
    // SAFETY: the program says that the address is there.
    if family != UNIX || size <= 2 || unsafe { read::<u8>(at + 2)? } == 0 {
        return Ok(None);
    }
    // SAFETY: the same: the path may not end in a zero.
    let text = unsafe { core::slice::from_raw_parts((at + 2) as *const u8, (size - 2).min(108)) };
    let end = text.iter().position(|b| *b == 0).unwrap_or(text.len());
    Path::of(&text[..end]).map(Some)
}

/// Something that has to be there.
fn there(path: &Path) -> Result<Found> {
    let found = resolve(AT_FDCWD, path, true)?;
    match found.from {
        From::Nowhere => Err(ENOENT as i32),
        _ => Ok(found),
    }
}

/// The address of a socket that is a file, for the kernel. There is not much room in it, and its path
/// there can be much longer, so it goes through its folder, which has to be open.
struct Short {
    _folder: File,
    address: [u8; 110],
    size: u64,
}

impl Short {
    fn of(found: &Found) -> Result<Self> {
        let folder = Path::of(&found.real.text()[..found.real.above()])?;
        let folder = File::open(&folder, O_PATH | O_DIRECTORY, 0)?;
        let mut path = open_path(folder.0 as u64)?;
        path.add(&found.real.text()[found.real.above()..])?;
        let path = path.text();
        if path.len() >= 108 {
            return Err(ENAMETOOLONG as i32);
        }
        let mut address = [0_u8; 110];
        address[..2].copy_from_slice(&UNIX.to_ne_bytes());
        address[2..2 + path.len()].copy_from_slice(path);
        Ok(Self {
            _folder: folder,
            address,
            size: path.len() as u64 + 3,
        })
    }

    fn at(&self) -> u64 {
        self.address.as_ptr() as u64
    }
}

/// `close_range`, that Android stops.
fn close(a: [u64; 6]) -> Result {
    // SAFETY: takes numbers.
    let done = unsafe { own(__NR_close_range, [a[0], a[1], a[2], 0, 0]) };
    if done != Err(ENOSYS as i32) || a[2] != 0 {
        return done;
    }
    for file in a[0]..=a[1].min(4095) {
        // SAFETY: the same.
        let _ = unsafe { own(__NR_close, [file, 0, 0, 0, 0]) };
    }
    Ok(0)
}

/// Those that ask who the program is, or change it: everybody is who it says.
fn users(number: u32, a: [u64; 6]) -> Option<Result> {
    const SAME: u32 = u32::MAX;
    let set = |first: usize, new: [u32; 3]| {
        // Only root can be anybody.
        let old = [user(first), user(first + 1), user(first + 2)];
        let is_root = user(1) == 0;
        if !is_root && new.iter().any(|n| *n != SAME && !old.contains(n)) {
            return Err(EPERM as i32);
        }
        for (place, new) in USERS[first..].iter().zip(new) {
            if new != SAME {
                place.store(new, Ordering::Relaxed);
            }
        }
        Ok(0)
    };
    let one = |first: usize| {
        let new = a[0] as u32;
        let saved = if user(1) == 0 { new } else { SAME };
        set(first, [saved, new, saved])
    };
    let three = |first: usize| {
        for (i, to) in a[..3].iter().enumerate() {
            // SAFETY: the program says that there is room.
            unsafe { put(*to, user(first + i))? };
        }
        Ok(0)
    };
    Some(match number {
        __NR_getuid => Ok(user(0) as usize),
        __NR_geteuid => Ok(user(1) as usize),
        __NR_getgid => Ok(user(3) as usize),
        __NR_getegid => Ok(user(4) as usize),
        __NR_getresuid => three(0),
        __NR_getresgid => three(3),
        __NR_setuid => one(0),
        __NR_setgid => one(3),
        __NR_setreuid => set(0, [a[0] as u32, a[1] as u32, a[1] as u32]),
        __NR_setregid => set(3, [a[0] as u32, a[1] as u32, a[1] as u32]),
        __NR_setresuid => set(0, [a[0] as u32, a[1] as u32, a[2] as u32]),
        __NR_setresgid => set(3, [a[0] as u32, a[1] as u32, a[2] as u32]),
        __NR_setfsuid => Ok(user(1) as usize),
        __NR_setfsgid => Ok(user(4) as usize),
        __NR_getgroups => {
            let count = user(6) as usize;
            if a[0] == 0 {
                Ok(count)
            } else if (a[0] as usize) < count {
                Err(EINVAL as i32)
            } else {
                for (i, group) in groups().enumerate() {
                    // SAFETY: the program says that there is room.
                    if let Err(e) = unsafe { put(a[1] + i as u64 * 4, group) } {
                        return Some(Err(e));
                    }
                }
                Ok(count)
            }
        }
        __NR_setgroups if user(1) != 0 => Err(EPERM as i32),
        __NR_setgroups => {
            let count = (a[0] as usize).min(GROUPS);
            for i in 0..count {
                // SAFETY: the program says that they are there.
                match unsafe { read(a[1] + i as u64 * 4) } {
                    Ok(group) => USERS[7 + i].store(group, Ordering::Relaxed),
                    Err(e) => return Some(Err(e)),
                }
            }
            USERS[6].store(count as u32, Ordering::Relaxed);
            Ok(0)
        }
        _ => return None,
    })
}

/// Becomes the first program of the container, as it was asked for.
pub fn first(arguments: u64, environment: u64) -> ! {
    let name = state().program;
    let folder = state().folder;
    let mut why = ENOENT as i32;
    let mut start = || {
        go_to(if folder.is_empty() { b"/" } else { folder })?;
        if name.contains(&b'/') {
            return Path::of(name)
                .and_then(|p| run(resolve(AT_FDCWD, &p, true)?, p.at(), arguments, environment));
        }
        let mut at = environment as *const u64;
        let mut all: &[u8] = b"/bin:/usr/bin";
        // SAFETY: the list ends in a zero, and has texts.
        unsafe {
            while at.read() != 0 {
                let text = core::ffi::CStr::from_ptr(at.read() as *const core::ffi::c_char);
                if let Some(folders) = text.to_bytes().strip_prefix(b"PATH=") {
                    all = folders;
                }
                at = at.add(1);
            }
        }
        for folder in all.split(|b| *b == b':') {
            let mut path = Path::of(if folder.is_empty() { b"." } else { folder })?;
            path.add(b"/")?;
            path.add(name)?;
            let done = resolve(AT_FDCWD, &path, true)
                .and_then(|f| run(f, path.at(), arguments, environment));
            if let Err(e) = done
                && !matches!(e as u32, ENOENT | ENOTDIR)
            {
                why = e;
            }
        }
        Err(why)
    };
    let why: Result = start();
    let what: &[u8] = match why.err().unwrap_or(0) as u32 {
        ENOENT | ENOTDIR => b": not found",
        _ => b": it cannot be run",
    };
    crate::raw::tell(&[name, what]);
    crate::raw::end(if what == b": not found" { 127 } else { 126 })
}

/// Goes to a folder, making those that are missing.
fn go_to(folder: &[u8]) -> Result<()> {
    let mut path = Path::new();
    for part in folder.split(|b| *b == b'/').filter(|p| !p.is_empty()) {
        path.add(b"/")?;
        path.add(part)?;
        let mut found = resolve(AT_FDCWD, &path, true)?;
        if found.from == From::Nowhere {
            found.make_room()?;
            // SAFETY: the path ends in a zero.
            unsafe { own(__NR_mkdirat, [AT, found.real.at(), 0o755, 0, 0])? };
        }
    }
    let to = if path.is_empty() {
        Path::of(b"/")?
    } else {
        path
    };
    let found = resolve(AT_FDCWD, &to, true)?;
    // SAFETY: the same.
    unsafe { own(__NR_chdir, [found.real.at(), 0, 0, 0, 0]).map(drop) }
}

/// `execve`: the engine again, with the program in what it has to know.
fn run(mut found: Found, name: u64, arguments: u64, environment: u64) -> Result {
    /// More than what most programs get.
    const NEAR: usize = 4096;
    let mut path = Path::read(name)?;
    // What goes before the arguments of the program, if it is a script.
    let mut scripts = [const {
        Script {
            text: [0; 256],
            size: [0; 2],
        }
    }; 4];
    let mut depth = 0;
    loop {
        match found.from {
            From::Nowhere => return Err(ENOENT as i32),
            _ if found.mode & S_IFMT != S_IFREG => return Err(EACCES as i32),
            _ => {}
        }
        if tag(&found.real).map_or(found.mode, |t| t[2]) & 0o111 == 0 {
            return Err(EACCES as i32);
        }
        found.allows(1, false)?;
        let mut first = [0_u8; 256];
        let file = File::open(&found.real, O_RDONLY, 0)?;
        // SAFETY: there is room.
        let size = unsafe {
            let [at, size] = [first.as_mut_ptr() as u64, first.len() as u64];
            own(__NR_pread64, [file.0 as u64, at, size, 0, 0])?
        };
        let first = &first[..size];
        if crate::elf::is_program(first) || crate::elf::is_translated(first) {
            break;
        }
        let Some(line) = first.strip_prefix(b"#!") else {
            return Err(ENOEXEC as i32);
        };
        if depth == scripts.len() {
            return Err(ELOOP as i32);
        }
        let end = line.iter().position(|b| *b == b'\n').unwrap_or(line.len());
        let line = line[..end].trim_ascii();
        let end = line
            .iter()
            .position(u8::is_ascii_whitespace)
            .unwrap_or(line.len());
        let (program, argument) = (&line[..end], line[end..].trim_ascii());
        let script = &mut scripts[depth];
        script.text[..program.len()].copy_from_slice(program);
        let start = program.len() + 1;
        script.text[start..start + argument.len()].copy_from_slice(argument);
        script.size = [program.len(), argument.len()];
        depth += 1;
        found = resolve(AT_FDCWD, &Path::of(program)?, true)?;
    }
    let count = |mut at: u64| {
        let mut count = 0;
        // SAFETY: the program says that it ends in a zero.
        while at != 0 && unsafe { (at as *const u64).read() } != 0 {
            at += 8;
            count += 1;
        }
        count
    };
    let (old, variables) = (count(arguments), count(environment));
    let all = old + variables + scripts.len() * 2 + 6;
    let mut near = [0_u64; NEAR];
    // Many: they need their own memory. It goes away with this program.
    let far = if all > NEAR {
        let flags = (MAP_PRIVATE | MAP_ANONYMOUS).into();
        let how = (PROT_READ | PROT_WRITE).into();
        // SAFETY: new memory.
        let at =
            unsafe { crate::raw::ask(__NR_mmap, [0, all as u64 * 8, how, flags, u64::MAX, 0]) };
        crate::raw::result(at)?
    } else {
        0
    };
    let room = match far {
        0 => &mut near[..],
        // SAFETY: it has just been made that long.
        at => unsafe { core::slice::from_raw_parts_mut(at as *mut u64, all) },
    };
    let mut size = 0;
    let mut add = |word: u64| {
        room[size] = word;
        size += 1;
    };
    for script in scripts[..depth].iter().rev() {
        add(script.text.as_ptr() as u64);
        if script.size[1] > 0 {
            add(script.text.as_ptr() as u64 + script.size[0] as u64 + 1);
        }
    }
    let mut from = 0;
    if depth > 0 {
        // The path of the script, as it was asked for.
        if path.text()[0] != b'/' && !path.text().contains(&b'/') {
            path.put_first(b"./")?;
        }
        add(path.at());
        from = 1;
    }
    for i in from..old {
        // SAFETY: they have been counted.
        add(unsafe { (arguments as *const u64).add(i).read() });
    }
    add(0);
    let mut text = [0_u8; 32 << 10];
    let mut program = Path::of(found.inside.text())?;
    if tree::is_open(&found.real) || found.mode & S_IFMT == S_IFREG && is_number(&found) {
        // It may be the only thing that keeps it, and be closed when the new program starts.
        let file = File::open(&found.real, O_RDONLY, 0)?;
        // SAFETY: takes numbers.
        let kept = unsafe { own(__NR_fcntl, [file.0 as u64, F_DUPFD.into(), 0, 0, 0])? };
        let mut digits = [0; 10];
        program.cut(0);
        program.add(b"/proc/self/fd/")?;
        program.add(crate::state::decimal(kept as u32, &mut digits))?;
    }
    // Those that are to be run as their owner.
    let mut who = users_now();
    if let Some([user, group, mode, _]) = tag(&found.real).or(Some([0, 0, found.mode, 0]))
        && matches!(found.from, From::Upper | From::Lower)
    {
        if mode & S_ISUID != 0 {
            (who[1], who[2]) = (user, user);
        }
        if mode & (S_ISGID | 0o010) == S_ISGID | 0o010 {
            (who[4], who[5]) = (group, group);
        }
    }
    write(&program, &who[..7 + who[6] as usize], &mut text)?;
    let start = size;
    let mut add = |word: u64| {
        room[size] = word;
        size += 1;
    };
    add(text.as_ptr() as u64);
    for i in 0..variables {
        // SAFETY: the same.
        add(unsafe { (environment as *const u64).add(i).read() });
    }
    add(0);
    let place = room.as_ptr() as u64;
    let own_path = c"/proc/self/exe".as_ptr() as u64;
    // SAFETY: both lists end in a zero.
    let done = unsafe {
        own(
            __NR_execve,
            [own_path, place, place + start as u64 * 8, 0, 0],
        )
    };
    if far != 0 {
        // SAFETY: nobody else has it.
        let _ = unsafe { own(__NR_munmap, [far as u64, all as u64 * 8, 0, 0, 0]) };
    }
    done
}

/// Whether a file was asked for by the number that it has in a program.
fn is_number(found: &Found) -> bool {
    let text = found.inside.text();
    let rest = text.strip_prefix(b"/proc/").or(text.strip_prefix(b"/dev/"));
    rest.is_some_and(|r| r.windows(3).any(|w| w == b"fd/"))
}

/// Who this process is, for the container.
fn users_now() -> [u32; USERS.len()] {
    core::array::from_fn(user)
}

/// The first line of a script: who runs it, and what it says to it.
struct Script {
    text: [u8; 256],
    size: [usize; 2],
}
