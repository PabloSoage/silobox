//! What the kernel gives back to this process instead of doing it: all that has paths, users or
//! what would leave this code without its signal.

use linux_raw_sys::general::*;
use linux_raw_sys::prctl::PR_SET_NO_NEW_PRIVS;

use crate::raw::{MARK, Result, own};

/// The calls of all processors.
const STOPPED: &[u32] = &[
    __NR_openat,
    __NR_readlinkat,
    __NR_newfstatat,
    __NR_fstat,
    __NR_statx,
    __NR_faccessat,
    __NR_faccessat2,
    __NR_mkdirat,
    __NR_unlinkat,
    __NR_renameat2,
    __NR_linkat,
    __NR_symlinkat,
    __NR_fchmodat,
    __NR_fchmod,
    __NR_fchownat,
    __NR_fchown,
    __NR_mknodat,
    __NR_truncate,
    __NR_utimensat,
    __NR_chdir,
    __NR_getcwd,
    __NR_chroot,
    __NR_execve,
    __NR_execveat,
    __NR_statfs,
    __NR_inotify_add_watch,
    __NR_getdents64,
    __NR_setxattr,
    __NR_lsetxattr,
    __NR_getxattr,
    __NR_lgetxattr,
    __NR_listxattr,
    __NR_llistxattr,
    __NR_removexattr,
    __NR_lremovexattr,
    __NR_getuid,
    __NR_geteuid,
    __NR_getgid,
    __NR_getegid,
    __NR_getresuid,
    __NR_getresgid,
    __NR_setuid,
    __NR_setgid,
    __NR_setreuid,
    __NR_setregid,
    __NR_setresuid,
    __NR_setresgid,
    __NR_setfsuid,
    __NR_setfsgid,
    __NR_getgroups,
    __NR_setgroups,
    __NR_uname,
    __NR_sethostname,
    __NR_bind,
    __NR_socket,
    __NR_getsockname,
    __NR_connect,
    __NR_sendmsg,
    __NR_sendmmsg,
    __NR_rt_sigaction,
    __NR_rt_sigprocmask,
    __NR_rt_sigsuspend,
    __NR_ppoll,
    __NR_clone3,
    __NR_openat2,
    __NR_mount,
    __NR_umount2,
    __NR_seccomp,
    __NR_fchmodat2,
    __NR_mount_setattr,
    __NR_close_range,
    #[cfg(target_arch = "aarch64")]
    __NR_renameat,
];

/// The old ones, that newer processors do not have.
#[cfg(target_arch = "x86_64")]
const OLD: &[u32] = &[
    __NR_open,
    __NR_creat,
    __NR_stat,
    __NR_lstat,
    __NR_readlink,
    __NR_access,
    __NR_mkdir,
    __NR_rmdir,
    __NR_unlink,
    __NR_rename,
    __NR_renameat,
    __NR_link,
    __NR_symlink,
    __NR_chmod,
    __NR_chown,
    __NR_lchown,
    __NR_mknod,
    __NR_utime,
    __NR_utimes,
    __NR_futimesat,
    __NR_getdents,
];
#[cfg(target_arch = "aarch64")]
const OLD: &[u32] = &[];

/// Those that are only stopped when an argument is not zero: the signals that are held meanwhile, or
/// an address.
const SOMETIMES: [(u32, u32); 3] = [(__NR_pselect6, 5), (__NR_epoll_pwait, 4), (__NR_sendto, 4)];

const fn step(code: u32, k: u32, yes: u8, no: u8) -> sock_filter {
    sock_filter {
        code: code as u16,
        jt: yes,
        jf: no,
        k,
    }
}

const LOAD: u32 = BPF_LD | BPF_W | BPF_ABS;
const EQUAL: u32 = BPF_JMP | BPF_JEQ | BPF_K;
const HAS: u32 = BPF_JMP | BPF_JSET | BPF_K;
const ANSWER: u32 = BPF_RET | BPF_K;
/// `BPF_ALU | BPF_AND`
const ONLY: u32 = 0x54;
const NUMBER: u32 = 0;
const FIRST: u32 = 16;
const LAST: u32 = FIRST + 5 * 8;

#[repr(C)]
#[allow(non_camel_case_types, reason = "as the kernel calls them")]
struct sock_filter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

const BPF_LD: u32 = 0;
const BPF_W: u32 = 0;
const BPF_ABS: u32 = 0x20;
const BPF_JMP: u32 = 5;
const BPF_JEQ: u32 = 0x10;
const BPF_JSET: u32 = 0x40;
const BPF_K: u32 = 0;
const BPF_RET: u32 = 6;
/// The same in all processors that this is for.
const SO_PEERCRED: u32 = 17;
pub const SO_PASSCRED: u32 = 16;
const ALLOW: u32 = 0x7fff_0000;
const TRAP: u32 = 0x0003_0000;

/// Asks for it. It stays for all the programs that this process starts.
pub fn start() -> Result<()> {
    const MOST: usize = 256;
    let mut steps = [const { step(0, 0, 0, 0) }; MOST];
    let mut size = 0;
    let mut add = |s| {
        steps[size] = s;
        size += 1;
    };
    add(step(LOAD, NUMBER, 0, 0));
    for (number, argument) in SOMETIMES {
        // Both halves of it: with none, it goes on.
        add(step(EQUAL, number, 0, 7));
        for half in [0, 4] {
            add(step(LOAD, FIRST + argument * 8 + half, 0, 0));
            add(step(EQUAL, 0, 1, 0));
            add(step(ANSWER, TRAP, 0, 0));
        }
        add(step(ANSWER, ALLOW, 0, 0));
    }
    let all = STOPPED.len() + OLD.len();
    // Only when it asks who is at the other end, or to be told who sends, and as with the next one.
    let asks = [
        (__NR_setsockopt, SO_PASSCRED, 15),
        (__NR_getsockopt, SO_PEERCRED, 11),
    ];
    for (number, what, left) in asks {
        add(step(EQUAL, number, 0, 3));
        add(step(LOAD, FIRST + 2 * 8, 0, 0));
        add(step(EQUAL, what, all as u8 + left, 0));
        add(step(ANSWER, ALLOW, 0, 0));
    }
    // Only those of what programs of Windows wait for.
    add(step(EQUAL, __NR_ioctl, 0, 4));
    add(step(LOAD, FIRST + 8, 0, 0));
    add(step(ONLY, 0xff80, 0, 0));
    add(step(EQUAL, 0x4e80, all as u8 + 6, 0));
    add(step(ANSWER, ALLOW, 0, 0));
    // For code, and then only if it is not of here: that is looked at after all the others.
    add(step(EQUAL, __NR_mprotect, 0, 3));
    add(step(LOAD, FIRST + 2 * 8, 0, 0));
    add(step(HAS, PROT_EXEC, all as u8 + 2, 0));
    add(step(ANSWER, ALLOW, 0, 0));
    for (i, number) in STOPPED.iter().chain(OLD).enumerate() {
        // Over those left and the answer for the others.
        add(step(EQUAL, *number, (all - i) as u8, 0));
    }
    add(step(ANSWER, ALLOW, 0, 0));
    for (at, half) in [(LAST, MARK as u32), (LAST + 4, (MARK >> 32) as u32)] {
        add(step(LOAD, at, 0, 0));
        add(step(EQUAL, half, 1, 0));
        add(step(ANSWER, TRAP, 0, 0));
    }
    add(step(ANSWER, ALLOW, 0, 0));
    // SAFETY: takes numbers.
    unsafe { own(__NR_prctl, [PR_SET_NO_NEW_PRIVS.into(), 1, 0, 0, 0])? };
    put(&steps[..size], 0)?;
    if crate::state::state().led.is_some() {
        hear_others()?;
    }
    Ok(())
}

/// Asks also for those that say who is at the other end, when it may be silobox. Those that receive
/// only say it if they are asked for it.
fn hear_others() -> Result<()> {
    const WHERE: u32 = FIRST + 4 * 8;
    let steps = [
        step(LOAD, NUMBER, 0, 0),
        step(EQUAL, __NR_recvmsg, 8, 0),
        step(EQUAL, __NR_recvmmsg, 7, 0),
        step(EQUAL, __NR_getpeername, 6, 0),
        step(EQUAL, __NR_recvfrom, 0, 4),
        step(LOAD, WHERE, 0, 0),
        step(EQUAL, 0, 0, 3),
        step(LOAD, WHERE + 4, 0, 0),
        step(EQUAL, 0, 0, 1),
        step(ANSWER, ALLOW, 0, 0),
        step(LOAD, LAST, 0, 0),
        step(EQUAL, MARK as u32, 1, 0),
        step(ANSWER, TRAP, 0, 0),
        step(LOAD, LAST + 4, 0, 0),
        step(EQUAL, (MARK >> 32) as u32, 1, 0),
        step(ANSWER, TRAP, 0, 0),
        step(ANSWER, ALLOW, 0, 0),
    ];
    put(&steps, 0)
}

/// Asks also for those that receive messages, once somebody wants to know who sends them. The others
/// do not pay for it.
pub fn hear_senders() -> Result<()> {
    /// For all the threads.
    const TOGETHER: u64 = 1;
    let steps = [
        step(LOAD, NUMBER, 0, 0),
        step(EQUAL, __NR_recvmsg, 2, 0),
        step(EQUAL, __NR_recvmmsg, 1, 0),
        step(ANSWER, ALLOW, 0, 0),
        step(LOAD, LAST, 0, 0),
        step(EQUAL, MARK as u32, 1, 0),
        step(ANSWER, TRAP, 0, 0),
        step(LOAD, LAST + 4, 0, 0),
        step(EQUAL, (MARK >> 32) as u32, 1, 0),
        step(ANSWER, TRAP, 0, 0),
        step(ANSWER, ALLOW, 0, 0),
    ];
    put(&steps, TOGETHER)
}

fn put(steps: &[sock_filter], how: u64) -> Result<()> {
    #[repr(C)]
    struct Program {
        size: u16,
        steps: *const sock_filter,
    }
    let program = Program {
        size: steps.len() as u16,
        steps: steps.as_ptr(),
    };
    let put = |how| {
        // SAFETY: takes numbers, and a program that is there until the call ends.
        unsafe { own(__NR_seccomp, [1, how, &raw const program as u64, 0, 0]).map(drop) }
    };
    /// Before 5.16, Linux also makes the processor guess less in a process with a filter, unless told
    /// not to, and then Python takes half as long again. This one is not for the safety of anybody.
    const GUESSES: u64 = 1 << 2;
    put(how | GUESSES).or_else(|_| put(how))
}
