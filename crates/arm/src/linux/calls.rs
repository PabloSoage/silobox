//! The calls of programs of 32 bits, as the kernel of 64 has them.
//!
//! Most are the same with another number. In the others, numbers of 64 bits go in two registers, or
//! what goes in memory has another shape.

use linux_raw_sys::errno::*;
use linux_raw_sys::general::*;
use linux_raw_sys::prctl;

use crate::clock;
use crate::exec;
use crate::load;
use crate::numbers::{self as n, SAME};
use crate::raw::{ask, ask_long, get, put};
use crate::run::forget;
use crate::space::{self, PAGE};
use crate::thread::{Action, EVERY, SIGNALS, Thread, action, narrow_info, set_mask, wide_info};
use crate::told;

/// What the program sees after a call.
pub enum After {
    /// An answer.
    Is(i32),
    /// It goes on somewhere else.
    Nothing,
}

type Answer = core::result::Result<u64, i32>;

/// How many pieces of memory a call may have.
const PIECES: usize = 1024;
/// How much a message may say besides what it has.
const BESIDES: usize = 16 * 1024;

fn result(answer: i64) -> Answer {
    if (-4095..0).contains(&answer) {
        Err(-answer as i32)
    } else {
        Ok(answer.cast_unsigned())
    }
}

/// Whether a call may tell the program that a signal stopped it. Any other one is made again.
pub fn may_be_stopped(number: u32) -> bool {
    never_again(number)
        || matches!(
            number,
            3 | 4 | 145 | 146 | 361 | 362 // read, write
                | 5 | 54 | 55 | 143 | 221 | 322 // open, ioctl, fcntl, flock, openat
                | 114 | 280 // wait4, waitid
                | 187 | 239 | 340 | 342 | 343 // sendfile, splice, tee, vmsplice
                | 240 | 422 // futex
                | 276 | 277 | 418 | 419 // mq
                | 283 | 285 | 289
                ..=292 | 296 | 297 | 365 | 366 | 374 // sockets
                | 384 // getrandom
        )
}

/// Those that are not made again after a signal, whatever its function says.
pub fn never_again(number: u32) -> bool {
    matches!(
        number,
        29 | 72
            | 142
            | 162
            | 168
            | 177
            | 179
            | 252
            | 265
            | 298
            | 301
            | 302
            | 312
            | 335
            | 336
            | 346
            | 407
            | 413
            | 414
            | 417
            | 420
            | 421
            | 441
    )
}

/// The pieces of memory of a call, as the kernel wants them.
struct Pieces([[u64; 2]; PIECES]);

impl Pieces {
    const NEW: Self = Self([[0; 2]; PIECES]);

    fn read(&mut self, at: u32, count: u32) -> Result<u64, i32> {
        let to = self.0.get_mut(..count as usize).ok_or(EINVAL as i32)?;
        for (i, piece) in to.iter_mut().enumerate() {
            let [first, size] = get::<[u32; 2]>(at + i as u32 * 8).ok_or(EFAULT as i32)?;
            *piece = [first.into(), size.into()];
        }
        Ok(to.as_ptr() as u64)
    }
}

/// A time of the program: seconds, and what is left.
fn time(at: u32) -> Result<Option<[i64; 2]>, i32> {
    if at == 0 {
        return Ok(None);
    }
    let [first, rest] = get::<[i32; 2]>(at).ok_or(EFAULT as i32)?;
    Ok(Some([first.into(), rest.into()]))
}

/// The same, where the rest are millionths.
fn time_of_day(at: u32) -> Result<Option<[i64; 2]>, i32> {
    Ok(time(at)?.map(|[first, rest]| [first, rest * 1000]))
}

fn pointer<T>(value: &Option<T>) -> u64 {
    value.as_ref().map_or(0, |v| core::ptr::from_ref(v) as u64)
}

fn give<T: Copy>(at: u32, value: &T) -> Result<(), i32> {
    if put(at, value) {
        Ok(())
    } else {
        Err(EFAULT as i32)
    }
}

/// Numbers of 64 bits to others of 32.
fn give_words<const N: usize>(at: u32, value: &[u64; N]) -> Result<(), i32> {
    if at == 0 {
        return Ok(());
    }
    give(at, &value.map(|v| v as u32))
}

/// The bytes of a structure of the kernel, as words of 64 bits.
fn half(all: &[u64], at: usize) -> u32 {
    (all[at / 8] >> (at % 8 * 8)) as u32
}

/// What a file is.
fn give_stat(at: u32, s: &[u64; 16]) -> Result<(), i32> {
    let mut out = [0_u32; 26];
    let mut long = |place: usize, value: u64| {
        out[place / 4] = value as u32;
        out[place / 4 + 1] = (value >> 32) as u32;
    };
    long(0, s[0]);
    long(32, s[4]);
    long(48, s[6]);
    long(64, s[8]);
    long(96, s[1]);
    out[3] = s[1] as u32;
    for (to, from) in [(4, 16), (5, 20), (6, 24), (7, 28), (14, 56)] {
        out[to] = half(s, from);
    }
    for (to, from) in (18..24).zip(9..15) {
        out[to] = s[from] as u32;
    }
    give(at, &out)
}

/// What a disk is, in both ways.
fn give_disk(at: u32, s: &[u64; 15], is_long: bool) -> Result<(), i32> {
    let mut out = [0_u32; 21];
    let mut size = 0;
    let mut push = |value: u32| {
        out[size] = value;
        size += 1;
    };
    push(s[0] as u32);
    push(s[1] as u32);
    for &value in &s[2..7] {
        push(value as u32);
        if is_long {
            push((value >> 32) as u32);
        }
    }
    push(s[7] as u32);
    push((s[7] >> 32) as u32);
    for &value in &s[8..11] {
        push(value as u32);
    }
    // The rest are zeros.
    if is_long {
        give(at, &out)
    } else {
        give(at, &<[u32; 16]>::try_from(&out[..16]).unwrap_or([0; 16]))
    }
}

/// The largest path that a program can have.
type Raw = [u64; 6];

/// Makes a call that may wait.
fn long(thread: &Thread, number: u32, a: Raw) -> Answer {
    // SAFETY: what it does is what the program wants done with its own memory, and what is of here is
    // there.
    result(unsafe { ask_long(&raw const thread.state.waits, a.as_ptr(), number.into()) })
}

/// Makes one that does not.
fn now(number: u32, a: Raw) -> Answer {
    // SAFETY: the same.
    result(unsafe { ask(number, a) })
}

fn signed(value: u32) -> u64 {
    i64::from(value.cast_signed()).cast_unsigned()
}

fn joined(low: u32, high: u32) -> u64 {
    u64::from(low) | u64::from(high) << 32
}

/// Makes a call: its number and its arguments are in the registers.
pub fn call(thread: &mut Thread) -> After {
    let regs = thread.state.regs;
    let a: [u32; 6] = [regs[0], regs[1], regs[2], regs[3], regs[4], regs[5]];
    let number = match thread.state.extra.wrapping_sub(clock::QUICK) {
        // The functions of the library with the time.
        0 => n::CLOCK_GETTIME,
        1 => n::GETTIMEOFDAY,
        2 => n::CLOCK_GETTIME64,
        _ => regs[7],
    };
    match number {
        n::RT_SIGRETURN | n::SIGRETURN => {
            thread.back(number == n::RT_SIGRETURN);
            return After::Nothing;
        }
        #[cfg(feature = "counts")]
        248 => crate::counts::tell(),
        n::EXIT => thread.end(a[0]),
        _ => {}
    }
    let same = SAME.get(number as usize).copied().unwrap_or(u16::MAX);
    let out = match same {
        u16::MAX => other(thread, number, a),
        same => long(thread, same.into(), a.map(u64::from)),
    };
    After::Is(match out {
        Ok(value) => value as u32 as i32,
        Err(error) => -error,
    })
}

const HERE: u64 = (AT_FDCWD as i64).cast_unsigned();

fn other(thread: &mut Thread, number: u32, a: [u32; 6]) -> Answer {
    let w = a.map(u64::from);
    let error = |e: u32| Err(e as i32);
    // Whether times are of 64 bits.
    let is_new = number >= 403;
    match number {
        n::SET_TLS => {
            thread.state.tls = a[0];
            Ok(0)
        }
        n::GET_TLS => Ok(thread.state.tls.into()),
        n::CACHEFLUSH => {
            if a[1] < a[0] {
                return error(EINVAL);
            }
            forget(a[0], a[1] - a[0]);
            Ok(0)
        }

        // Memory.
        n::BRK => Ok(space::heap(a[0]).into()),
        n::MMAP2 => space::map(a[0], a[1], a[2], a[3], a[4], w[5] * u64::from(PAGE)).map(u64::from),
        n::MUNMAP => space::unmap(a[0], a[1]).map(u64::from),
        n::MPROTECT => space::protect(a[0], a[1], a[2]).map(u64::from),
        n::MREMAP => space::remap(a[0], a[1], a[2], a[3], a[4]).map(u64::from),
        n::SHMAT => {
            let mut s = [0_u64; 14];
            now(__NR_shmctl, [w[0], 2, s.as_mut_ptr() as u64, 0, 0, 0])?;
            space::attach(a[0], a[1], s[6] as u32, a[2]).map(u64::from)
        }
        n::SHMDT => space::detach(a[0]).map(u64::from),

        // Processes and threads.
        n::CLONE => result(thread.clone(a[0], a[1], a[2], a[3], a[4])),
        n::FORK => result(thread.clone(SIGCHLD, 0, 0, 0, 0)),
        n::VFORK => result(thread.clone(SIGCHLD | CLONE_VM | CLONE_VFORK, 0, 0, 0, 0)),
        n::EXECVE => Err(exec::replace(a[0], a[1], a[2])),
        n::EXECVEAT if a[0].cast_signed() == AT_FDCWD && a[4] == 0 => {
            Err(exec::replace(a[1], a[2], a[3]))
        }
        n::SET_ROBUST_LIST => {
            thread.locks = a[0];
            Ok(0)
        }
        n::WAIT4 | n::GETRUSAGE => {
            let mut usage = [0_u64; 18];
            let place = usage.as_mut_ptr() as u64;
            let (out, to) = match number {
                n::WAIT4 => {
                    let place = if a[3] == 0 { 0 } else { place };
                    (
                        long(thread, __NR_wait4, [w[0], w[1], w[2], place, 0, 0])?,
                        a[3],
                    )
                }
                _ => (now(__NR_getrusage, [w[0], place, 0, 0, 0, 0])?, a[1]),
            };
            give_words(to, &usage)?;
            Ok(out)
        }
        n::WAITID => {
            let (mut info, mut usage) = ([0_u64; 16], [0_u64; 18]);
            let place = if a[4] == 0 {
                0
            } else {
                usage.as_mut_ptr() as u64
            };
            let to = info.as_mut_ptr() as u64;
            long(thread, __NR_waitid, [w[0], w[1], to, w[3], place, 0])?;
            if a[2] != 0 {
                give(a[2], &narrow_info(&info))?;
            }
            give_words(a[4], &usage)?;
            Ok(0)
        }
        n::GETPGRP => now(__NR_getpgid, [0; 6]),
        n::NICE => {
            let old = 20 - now(__NR_getpriority, [0; 6])?.cast_signed();
            let new = (old + i64::from(a[0].cast_signed())).clamp(-20, 19);
            now(__NR_setpriority, [0, 0, new.cast_unsigned(), 0, 0, 0])?;
            Ok(new.cast_unsigned())
        }
        n::PRCTL => match a[0] {
            // The filters would see the calls of here.
            prctl::PR_SET_SECCOMP => error(EINVAL),
            _ => long(thread, __NR_prctl, w),
        },
        n::UNAME => {
            const EACH: usize = 65;
            let mut names = [0_u8; EACH * 6];
            now(__NR_uname, [names.as_mut_ptr() as u64, 0, 0, 0, 0, 0])?;
            names[EACH * 4..EACH * 5].fill(0);
            names[EACH * 4..][..6].copy_from_slice(b"armv7l");
            give(a[0], &names)?;
            Ok(0)
        }
        n::SYSINFO => {
            let mut s = [0_u64; 14];
            now(__NR_sysinfo, [s.as_mut_ptr() as u64, 0, 0, 0, 0, 0])?;
            // The sizes are told in units that make them fit.
            let mut unit = half(&s, 104);
            let mut less = 0;
            while (s[4] | s[8]) >> less > u32::MAX.into() && unit < PAGE {
                less += 1;
                unit *= 2;
            }
            let mut out = [0_u32; 16];
            for i in 0..4 {
                out[i] = s[i] as u32;
            }
            for i in 4..10 {
                out[i] = (s[i] >> less) as u32;
            }
            out[10] = half(&s, 80) & 0xffff;
            (out[11], out[12], out[13]) = (0, 0, unit);
            give(a[0], &out)?;
            Ok(0)
        }
        n::SETRLIMIT => {
            let [now_, most] = get::<[u32; 2]>(a[1]).ok_or(EFAULT as i32)?;
            let wide = |v: u32| if v == u32::MAX { u64::MAX } else { v.into() };
            let new = [wide(now_), wide(most)];
            now(__NR_prlimit64, [0, w[0], new.as_ptr() as u64, 0, 0, 0])
        }
        n::UGETRLIMIT => {
            let mut old = [0_u64; 2];
            now(__NR_prlimit64, [0, w[0], 0, old.as_mut_ptr() as u64, 0, 0])?;
            give(a[1], &old.map(|v| u32::try_from(v).unwrap_or(u32::MAX)))?;
            Ok(0)
        }

        // Signals.
        n::RT_SIGACTION | n::SIGACTION => {
            if a[0] == 0 || a[0] as usize > SIGNALS {
                return error(EINVAL);
            }
            let new = match (a[1], number) {
                (0, _) => None,
                (at, n::RT_SIGACTION) => Some(get::<Action>(at).ok_or(EFAULT as i32)?),
                (at, _) => {
                    let [handler, mask, flags, restorer] =
                        get::<[u32; 4]>(at).ok_or(EFAULT as i32)?;
                    Some(Action {
                        handler,
                        flags,
                        restorer,
                        mask: [mask, 0],
                    })
                }
            };
            if new.is_some() && matches!(a[0], SIGKILL | SIGSTOP) {
                return error(EINVAL);
            }
            let old = action(thread, a[0], new)?;
            match (a[2], number) {
                (0, _) => {}
                (at, n::RT_SIGACTION) => give(at, &old)?,
                (at, _) => give(at, &[old.handler, old.mask[0], old.flags, old.restorer])?,
            }
            Ok(0)
        }
        n::RT_SIGPROCMASK | n::SIGPROCMASK => {
            let is_long = number == n::RT_SIGPROCMASK;
            if is_long && a[3] != 8 {
                return error(EINVAL);
            }
            let read = |at: u32| match is_long {
                true => get::<[u32; 2]>(at),
                false => get::<u32>(at).map(|low| [low, 0]),
            };
            let new = match a[1] {
                0 => None,
                at => Some(read(at).ok_or(EFAULT as i32)?).map(|[l, h]| joined(l, h)),
            };
            let old = thread.change_mask(a[0], new)?;
            if a[2] != 0 {
                match is_long {
                    true => give(a[2], &[old as u32, (old >> 32) as u32])?,
                    false => give(a[2], &(old as u32))?,
                }
            }
            Ok(0)
        }
        n::RT_SIGSUSPEND | n::SIGSUSPEND => {
            let mask = match number {
                n::RT_SIGSUSPEND => get::<[u32; 2]>(a[0]).ok_or(EFAULT as i32)?,
                _ => [a[2], 0],
            };
            let mask = joined(mask[0], mask[1]);
            let at = (&raw const mask) as u64;
            long(thread, __NR_rt_sigsuspend, [at, 8, 0, 0, 0, 0])
        }
        n::PAUSE => {
            let mask = set_mask(EVERY);
            set_mask(mask);
            let at = (&raw const mask) as u64;
            long(thread, __NR_rt_sigsuspend, [at, 8, 0, 0, 0, 0])
        }
        n::RT_SIGTIMEDWAIT | n::RT_SIGTIMEDWAIT_TIME64 => {
            let mut info = [0_u64; 16];
            let short = if is_new { None } else { time(a[2])? };
            let time = if is_new { w[2] } else { pointer(&short) };
            let to = info.as_mut_ptr() as u64;
            let out = long(thread, __NR_rt_sigtimedwait, [w[0], to, time, w[3], 0, 0])?;
            if a[1] != 0 {
                give(a[1], &narrow_info(&info))?;
            }
            Ok(out)
        }
        n::RT_SIGQUEUEINFO | n::RT_TGSIGQUEUEINFO => {
            let is_thread = number == n::RT_TGSIGQUEUEINFO;
            let at = if is_thread { a[3] } else { a[2] };
            let info = wide_info(&get::<[u32; 32]>(at).ok_or(EFAULT as i32)?);
            let place = info.as_ptr() as u64;
            match is_thread {
                true => now(__NR_rt_tgsigqueueinfo, [w[0], w[1], w[2], place, 0, 0]),
                false => now(__NR_rt_sigqueueinfo, [w[0], w[1], place, 0, 0, 0]),
            }
        }
        n::SIGALTSTACK => {
            let new = match a[0] {
                0 => None,
                at => Some(get::<[u32; 3]>(at).ok_or(EFAULT as i32)?),
            };
            let [at, size, off] = thread.other_stack;
            let inside = size != 0 && thread.state.regs[13].wrapping_sub(at + 1) < size;
            if a[1] != 0 {
                let how = if inside { SS_ONSTACK } else { off & SS_DISABLE };
                give(a[1], &[at, how, size])?;
            }
            if let Some([at, how, size]) = new {
                if inside {
                    return error(EPERM);
                }
                let off = how & SS_DISABLE != 0;
                if !off && size < 2048 {
                    return error(ENOMEM);
                }
                thread.other_stack = if off {
                    [0, 0, SS_DISABLE]
                } else {
                    [at, size, 0]
                };
            }
            Ok(0)
        }

        // Files, by names that go from where the process is.
        n::OPEN => open(thread, [HERE, w[0], w[1], w[2], 0, 0]),
        n::OPENAT => open(thread, w),
        n::CREAT => {
            let how = u64::from(O_CREAT | O_WRONLY | O_TRUNC);
            long(thread, __NR_openat, [HERE, w[0], how, w[1], 0, 0])
        }
        n::LINK => long(thread, __NR_linkat, [HERE, w[0], HERE, w[1], 0, 0]),
        n::UNLINK => long(thread, __NR_unlinkat, [HERE, w[0], 0, 0, 0, 0]),
        n::RMDIR => {
            let how = u64::from(AT_REMOVEDIR);
            long(thread, __NR_unlinkat, [HERE, w[0], how, 0, 0, 0])
        }
        n::MKNOD => long(thread, __NR_mknodat, [HERE, w[0], w[1], w[2], 0, 0]),
        n::MKDIR => long(thread, __NR_mkdirat, [HERE, w[0], w[1], 0, 0, 0]),
        n::CHMOD => long(thread, __NR_fchmodat, [HERE, w[0], w[1], 0, 0, 0]),
        n::CHOWN | n::CHOWN32 => long(thread, __NR_fchownat, [HERE, w[0], w[1], w[2], 0, 0]),
        n::LCHOWN | n::LCHOWN32 => {
            let how = u64::from(AT_SYMLINK_NOFOLLOW);
            long(thread, __NR_fchownat, [HERE, w[0], w[1], w[2], how, 0])
        }
        n::ACCESS => long(thread, __NR_faccessat, [HERE, w[0], w[1], 0, 0, 0]),
        n::RENAME => long(thread, __NR_renameat, [HERE, w[0], HERE, w[1], 0, 0]),
        n::SYMLINK => long(thread, __NR_symlinkat, [w[0], HERE, w[1], 0, 0, 0]),
        n::READLINK => link(thread, [HERE, w[0], w[1], w[2], 0, 0]),
        n::READLINKAT => link(thread, w),
        n::PIPE => long(thread, __NR_pipe2, [w[0], 0, 0, 0, 0, 0]),
        n::DUP2 if a[0] == a[1] => {
            now(__NR_fcntl, [w[0], F_GETFD.into(), 0, 0, 0, 0])?;
            Ok(w[1])
        }
        n::DUP2 => long(thread, __NR_dup3, [w[0], w[1], 0, 0, 0, 0]),
        n::STAT64 | n::LSTAT64 | n::FSTAT64 | n::FSTATAT64 => {
            let mut s = [0_u64; 16];
            let place = s.as_mut_ptr() as u64;
            let (out, to) = match number {
                n::FSTAT64 => (long(thread, __NR_fstat, [w[0], place, 0, 0, 0, 0]), a[1]),
                n::FSTATAT64 => {
                    let a_ = [w[0], w[1], place, w[3], 0, 0];
                    (long(thread, __NR_newfstatat, a_), a[2])
                }
                _ => {
                    let is_link = number == n::LSTAT64;
                    let how = if is_link { AT_SYMLINK_NOFOLLOW } else { 0 };
                    let a_ = [HERE, w[0], place, how.into(), 0, 0];
                    (long(thread, __NR_newfstatat, a_), a[1])
                }
            };
            out?;
            give_stat(to, &s)?;
            Ok(0)
        }
        n::STATFS | n::FSTATFS | n::STATFS64 | n::FSTATFS64 => {
            let mut s = [0_u64; 15];
            let is_long = matches!(number, n::STATFS64 | n::FSTATFS64);
            let is_name = matches!(number, n::STATFS | n::STATFS64);
            let call = if is_name { __NR_statfs } else { __NR_fstatfs };
            long(thread, call, [w[0], s.as_mut_ptr() as u64, 0, 0, 0, 0])?;
            give_disk(if is_long { a[2] } else { a[1] }, &s, is_long)?;
            Ok(0)
        }
        n::UTIMES => {
            let times = match a[1] {
                0 => None,
                at => {
                    let t = get::<[i32; 4]>(at).ok_or(EFAULT as i32)?.map(i64::from);
                    Some([t[0], t[1] * 1000, t[2], t[3] * 1000])
                }
            };
            long(
                thread,
                __NR_utimensat,
                [HERE, w[0], pointer(&times), 0, 0, 0],
            )
        }
        n::UTIMENSAT => {
            let times = match a[2] {
                0 => None,
                at => Some(get::<[i32; 4]>(at).ok_or(EFAULT as i32)?.map(i64::from)),
            };
            long(
                thread,
                __NR_utimensat,
                [w[0], w[1], pointer(&times), w[3], 0, 0],
            )
        }

        // Files, by numbers of 64 bits.
        n::LSEEK => {
            let out = long(thread, __NR_lseek, [w[0], signed(a[1]), w[2], 0, 0, 0])?;
            if out > i32::MAX as u64 {
                return error(EOVERFLOW);
            }
            Ok(out)
        }
        n::LLSEEK => {
            let out = long(
                thread,
                __NR_lseek,
                [w[0], joined(a[2], a[1]), w[4], 0, 0, 0],
            )?;
            give(a[3], &[out as u32, (out >> 32) as u32])?;
            Ok(0)
        }
        n::PREAD64 | n::PWRITE64 => {
            let call = if number == n::PREAD64 {
                __NR_pread64
            } else {
                __NR_pwrite64
            };
            long(thread, call, [w[0], w[1], w[2], joined(a[4], a[5]), 0, 0])
        }
        n::TRUNCATE => long(thread, __NR_truncate, [w[0], signed(a[1]), 0, 0, 0, 0]),
        n::FTRUNCATE => long(thread, __NR_ftruncate, [w[0], signed(a[1]), 0, 0, 0, 0]),
        n::TRUNCATE64 => long(
            thread,
            __NR_truncate,
            [w[0], joined(a[2], a[3]), 0, 0, 0, 0],
        ),
        n::FTRUNCATE64 => long(
            thread,
            __NR_ftruncate,
            [w[0], joined(a[2], a[3]), 0, 0, 0, 0],
        ),
        n::FALLOCATE => {
            let (from, size) = (joined(a[2], a[3]), joined(a[4], a[5]));
            long(thread, __NR_fallocate, [w[0], w[1], from, size, 0, 0])
        }
        n::ARM_FADVISE64_64 => {
            let (from, size) = (joined(a[2], a[3]), joined(a[4], a[5]));
            long(thread, __NR_fadvise64, [w[0], from, size, w[1], 0, 0])
        }
        n::SYNC_FILE_RANGE2 => {
            let (from, size) = (joined(a[2], a[3]), joined(a[4], a[5]));
            long(thread, __NR_sync_file_range, [w[0], from, size, w[1], 0, 0])
        }
        n::READAHEAD => long(
            thread,
            __NR_readahead,
            [w[0], joined(a[2], a[3]), w[4], 0, 0, 0],
        ),
        n::FANOTIFY_MARK => {
            let mask = joined(a[2], a[3]);
            long(
                thread,
                __NR_fanotify_mark,
                [w[0], w[1], mask, w[4], w[5], 0],
            )
        }
        n::SENDFILE => {
            let mut from = match a[2] {
                0 => None,
                at => Some(i64::from(get::<i32>(at).ok_or(EFAULT as i32)?)),
            };
            let place = from.as_mut().map_or(0, |f| core::ptr::from_mut(f) as u64);
            let out = long(thread, __NR_sendfile, [w[0], w[1], place, w[3], 0, 0])?;
            if let Some(from) = from {
                give(a[2], &(from as i32))?;
            }
            Ok(out)
        }
        n::READV | n::WRITEV | n::VMSPLICE => {
            let mut pieces = Pieces::NEW;
            let at = pieces.read(a[1], a[2])?;
            let call = match number {
                n::READV => __NR_readv,
                n::WRITEV => __NR_writev,
                _ => __NR_vmsplice,
            };
            long(thread, call, [w[0], at, w[2], w[3], 0, 0])
        }
        n::PREADV | n::PWRITEV => {
            let mut pieces = Pieces::NEW;
            let at = pieces.read(a[1], a[2])?;
            let call = if number == n::PREADV {
                __NR_preadv
            } else {
                __NR_pwritev
            };
            long(thread, call, [w[0], at, w[2], joined(a[3], a[4]), 0, 0])
        }
        n::PROCESS_VM_READV | n::PROCESS_VM_WRITEV => {
            let (mut own, mut there) = (Pieces::NEW, Pieces::NEW);
            let (own, there) = (own.read(a[1], a[2])?, there.read(a[3], a[4])?);
            let call = match number {
                n::PROCESS_VM_READV => __NR_process_vm_readv,
                _ => __NR_process_vm_writev,
            };
            long(thread, call, [w[0], own, w[2], there, w[4], w[5]])
        }
        n::FCNTL | n::FCNTL64 => files(thread, a),

        // Waiting for files.
        n::POLL => {
            let limit = a[2].cast_signed();
            let time = (limit >= 0)
                .then(|| [i64::from(limit / 1000), i64::from(limit % 1000) * 1_000_000]);
            long(thread, __NR_ppoll, [w[0], w[1], pointer(&time), 0, 0, 0])
        }
        n::PPOLL => {
            let time = time(a[2])?;
            long(
                thread,
                __NR_ppoll,
                [w[0], w[1], pointer(&time), w[3], w[4], 0],
            )
        }
        n::NEWSELECT => {
            let mut time = time_of_day(a[4])?;
            let place = time.as_mut().map_or(0, |t| t.as_mut_ptr() as u64);
            let out = long(thread, __NR_pselect6, [w[0], w[1], w[2], w[3], place, 0])?;
            // The kernel says how much was left.
            if let Some([first, rest]) = time {
                give(a[4], &[first as i32, (rest / 1000) as i32])?;
            }
            Ok(out)
        }
        n::PSELECT6 | n::PSELECT6_TIME64 => {
            let mask = match a[5] {
                0 => None,
                at => Some(get::<[u32; 2]>(at).ok_or(EFAULT as i32)?.map(u64::from)),
            };
            let short = if is_new { None } else { time(a[4])? };
            let time = if is_new { w[4] } else { pointer(&short) };
            let set = pointer(&mask);
            long(thread, __NR_pselect6, [w[0], w[1], w[2], w[3], time, set])
        }
        n::EPOLL_CREATE if a[0].cast_signed() <= 0 => error(EINVAL),
        n::EPOLL_CREATE => long(thread, __NR_epoll_create1, [0; 6]),
        n::EPOLL_WAIT => long(thread, __NR_epoll_pwait, [w[0], w[1], w[2], w[3], 0, 0]),
        n::EVENTFD => long(thread, __NR_eventfd2, [w[0], 0, 0, 0, 0, 0]),
        n::SIGNALFD => long(thread, __NR_signalfd4, [w[0], w[1], w[2], 0, 0, 0]),
        n::INOTIFY_INIT => long(thread, __NR_inotify_init1, [0; 6]),

        // Times.
        n::NANOSLEEP | n::CLOCK_NANOSLEEP => {
            let is_clock = number == n::CLOCK_NANOSLEEP;
            let (from, to) = if is_clock { (a[2], a[3]) } else { (a[0], a[1]) };
            let time = time(from)?;
            let mut left = [0_i64; 2];
            let (time, place) = (pointer(&time), left.as_mut_ptr() as u64);
            let out = match is_clock {
                true => long(
                    thread,
                    __NR_clock_nanosleep,
                    [w[0], w[1], time, place, 0, 0],
                ),
                false => long(thread, __NR_nanosleep, [time, place, 0, 0, 0, 0]),
            };
            let is_whole = is_clock && a[1] & 1 != 0;
            if out == Err(EINTR as i32) && to != 0 && !is_whole {
                give(to, &left.map(|t| t as i32))?;
            }
            out
        }
        n::CLOCK_GETTIME => {
            give_words(a[1], &clock::time(a[0])?)?;
            Ok(0)
        }
        n::CLOCK_GETTIME64 => {
            give(a[1], &clock::time(a[0])?)?;
            Ok(0)
        }
        n::CLOCK_GETRES | n::SCHED_RR_GET_INTERVAL => {
            let mut time = [0_u64; 2];
            let call = match number {
                n::CLOCK_GETRES => __NR_clock_getres,
                _ => __NR_sched_rr_get_interval,
            };
            now(call, [w[0], time.as_mut_ptr() as u64, 0, 0, 0, 0])?;
            give_words(a[1], &time)?;
            Ok(0)
        }
        n::CLOCK_SETTIME => {
            let time = time(a[1])?;
            now(__NR_clock_settime, [w[0], pointer(&time), 0, 0, 0, 0])
        }
        n::GETTIMEOFDAY => {
            if a[1] != 0 {
                now(__NR_gettimeofday, [0, w[1], 0, 0, 0, 0])?;
            }
            let [first, rest] = clock::time(CLOCK_REALTIME)?;
            give_words(a[0], &[first, rest / 1000])?;
            Ok(0)
        }
        n::SETTIMEOFDAY => {
            let time = time(a[0])?;
            now(__NR_settimeofday, [pointer(&time), w[1], 0, 0, 0, 0])
        }
        n::TIMES => {
            let mut times = [0_u64; 4];
            let out = now(__NR_times, [times.as_mut_ptr() as u64, 0, 0, 0, 0, 0])?;
            give_words(a[0], &times)?;
            Ok(out)
        }
        n::SETITIMER | n::GETITIMER => {
            let mut old = [0_u64; 4];
            let to = old.as_mut_ptr() as u64;
            if number == n::GETITIMER {
                now(__NR_getitimer, [w[0], to, 0, 0, 0, 0])?;
                give_words(a[1], &old)?;
                return Ok(0);
            }
            let new = match a[1] {
                0 => None,
                at => Some(get::<[i32; 4]>(at).ok_or(EFAULT as i32)?.map(i64::from)),
            };
            now(__NR_setitimer, [w[0], pointer(&new), to, 0, 0, 0])?;
            give_words(a[2], &old)?;
            Ok(0)
        }
        n::TIMER_CREATE => {
            let event = match a[1] {
                0 => None,
                at => {
                    let e = get::<[u32; 4]>(at).ok_or(EFAULT as i32)?;
                    let mut wide = [0_u64; 8];
                    wide[0] = e[0].into();
                    wide[1] = joined(e[1], e[2]);
                    wide[2] = e[3].into();
                    Some(wide)
                }
            };
            now(__NR_timer_create, [w[0], pointer(&event), w[2], 0, 0, 0])
        }
        n::TIMER_SETTIME | n::TIMERFD_SETTIME | n::TIMER_GETTIME | n::TIMERFD_GETTIME => {
            let mut old = [0_u64; 4];
            let to = old.as_mut_ptr() as u64;
            let gets = match number {
                n::TIMER_GETTIME => Some(__NR_timer_gettime),
                n::TIMERFD_GETTIME => Some(__NR_timerfd_gettime),
                _ => None,
            };
            if let Some(call) = gets {
                now(call, [w[0], to, 0, 0, 0, 0])?;
                give_words(a[1], &old)?;
                return Ok(0);
            }
            let new = get::<[i32; 4]>(a[2]).ok_or(EFAULT as i32)?.map(i64::from);
            let call = match number {
                n::TIMER_SETTIME => __NR_timer_settime,
                _ => __NR_timerfd_settime,
            };
            now(call, [w[0], w[1], new.as_ptr() as u64, to, 0, 0])?;
            give_words(a[3], &old)?;
            Ok(0)
        }
        n::FUTEX => {
            let waits = matches!(
                a[1] & FUTEX_CMD_MASK.cast_unsigned(),
                FUTEX_WAIT
                    | FUTEX_WAIT_BITSET
                    | FUTEX_LOCK_PI
                    | FUTEX_WAIT_REQUEUE_PI
                    | FUTEX_LOCK_PI2
            );
            let time = if waits { time(a[3])? } else { None };
            let fourth = if waits { pointer(&time) } else { w[3] };
            long(thread, __NR_futex, [w[0], w[1], w[2], fourth, w[4], w[5]])
        }

        // Sockets.
        n::SEND => long(thread, __NR_sendto, [w[0], w[1], w[2], w[3], 0, 0]),
        n::RECV => long(thread, __NR_recvfrom, [w[0], w[1], w[2], w[3], 0, 0]),
        n::SENDMSG => message(thread, true, w[0], a[1], w[2]),
        n::RECVMSG => message(thread, false, w[0], a[1], w[2]),
        n::SENDMMSG | n::RECVMMSG | n::RECVMMSG_TIME64 => {
            const EACH: u32 = 32;
            let sends = number == n::SENDMMSG;
            let mut done = 0;
            // The limit is only looked at between them, as the kernel does.
            for i in 0..a[2].min(1024) {
                let at = a[1] + i * EACH;
                // Only the first one is waited for, if the program says so.
                let mut how = w[3] & !u64::from(0x1_0000_u32);
                if i > 0 && !sends && (a[3] & 0x1_0000 != 0 || a[4] != 0) {
                    how |= 0x40;
                }
                match message(thread, sends, w[0], at, how) {
                    Ok(size) => give(at + EACH - 4, &(size as u32))?,
                    Err(_) if done > 0 => break,
                    Err(error) => return Err(error),
                }
                done += 1;
            }
            Ok(done)
        }
        n::SETSOCKOPT | n::GETSOCKOPT => options(thread, number == n::SETSOCKOPT, a),

        // Those of System V.
        n::SEMTIMEDOP => {
            let time = time(a[3])?;
            long(
                thread,
                __NR_semtimedop,
                [w[0], w[1], w[2], pointer(&time), 0, 0],
            )
        }
        n::SEMCTL => match a[2] & !0x100 {
            // Those that tell about one are of another shape.
            command @ (0 | 11..=17) => now(__NR_semctl, [w[0], w[1], command.into(), w[3], 0, 0]),
            _ => error(ENOSYS),
        },
        n::MSGCTL if a[1] & !0x100 == 0 => now(__NR_msgctl, [w[0], 0, 0, 0, 0, 0]),
        n::SHMCTL => match a[1] & !0x100 {
            command @ (0 | 11 | 12) => now(__NR_shmctl, [w[0], command.into(), 0, 0, 0, 0]),
            2 => {
                let mut s = [0_u64; 14];
                now(__NR_shmctl, [w[0], 2, s.as_mut_ptr() as u64, 0, 0, 0])?;
                let mut out = [0_u32; 21];
                for (i, to) in out[..7].iter_mut().enumerate() {
                    *to = half(&s, i * 4);
                }
                out[9] = s[6] as u32;
                for i in 0..3 {
                    (out[10 + i * 2], out[11 + i * 2]) = (s[7 + i] as u32, (s[7 + i] >> 32) as u32);
                }
                (out[16], out[17], out[18]) = (half(&s, 80), half(&s, 84), s[11] as u32);
                give(a[2], &out)?;
                Ok(0)
            }
            _ => error(ENOSYS),
        },
        n::MSGSND | n::MSGRCV => {
            const LARGEST: usize = 8192;
            let size = a[2] as usize;
            if size > LARGEST {
                return error(EINVAL);
            }
            let kind = match number {
                n::MSGSND => get::<u32>(a[1]).ok_or(EFAULT as i32)?,
                _ => 0,
            };
            let mut text = [0_u64; LARGEST / 8 + 1];
            text[0] = signed(kind);
            let place = text.as_mut_ptr() as u64;
            if number == n::MSGSND {
                copy(a[1] + 4, place + 8, size, true)?;
                return long(thread, __NR_msgsnd, [w[0], place, w[2], w[3], 0, 0]);
            }
            let kind = signed(a[3]);
            let out = long(thread, __NR_msgrcv, [w[0], place, w[2], kind, w[4], 0])?;
            give(a[1], &(text[0] as u32))?;
            copy(a[1] + 4, place + 8, out as usize, false)?;
            Ok(out)
        }
        _ => error(ENOSYS),
    }
}

/// Opens a file, that may be one that is [told](told) here.
fn open(thread: &Thread, a: Raw) -> Answer {
    let mut path = [0; exec::LONGEST];
    if let Ok(size) = exec::path(a[1] as u32, &mut path)
        && let Some(out) = told::open(&path[..size], a[2] as u32)
    {
        return result(out);
    }
    long(thread, __NR_openat, a)
}

/// What a link says. The one of the program itself says the program, and not this engine.
fn link(thread: &Thread, a: Raw) -> Answer {
    let mut path = [0; exec::LONGEST];
    let size = exec::path(a[1] as u32, &mut path)?;
    if !load::is_own(&path[..size]) {
        return long(thread, __NR_readlinkat, a);
    }
    let own = load::program();
    let size = (own.len() - 1).min(a[3] as usize);
    copy(a[2] as u32, own.as_ptr() as u64, size, false)?;
    Ok(size as u64)
}

/// Copies between the program and here. `there` has room for it.
fn copy(at: u32, there: u64, size: usize, reads: bool) -> Result<(), i32> {
    for i in 0..size {
        let place = (there + i as u64) as *mut u8;
        let at = at + i as u32;
        // SAFETY: who calls this has room for so many.
        unsafe {
            match reads {
                true => place.write(get(at).ok_or(EFAULT as i32)?),
                false => give(at, &place.read())?,
            }
        }
    }
    Ok(())
}

/// `fcntl`, where locks have two shapes.
fn files(thread: &Thread, a: [u32; 6]) -> Answer {
    let w = a.map(u64::from);
    match a[1] {
        // Those of 32 bits.
        5..=7 => {
            #[derive(Clone, Copy)]
            #[repr(C)]
            struct Short {
                kind: u32,
                start: i32,
                size: i32,
                process: u32,
            }
            let old = get::<Short>(a[2]).ok_or(EFAULT as i32)?;
            let start = i64::from(old.start).cast_unsigned();
            let size = i64::from(old.size).cast_unsigned();
            let mut lock = [old.kind.into(), start, size, old.process.into()];
            let out = long(
                thread,
                __NR_fcntl,
                [w[0], w[1], lock.as_mut_ptr() as u64, 0, 0, 0],
            )?;
            if a[1] == 5 {
                let new = Short {
                    kind: lock[0] as u32,
                    start: lock[1] as i32,
                    size: lock[2] as i32,
                    process: lock[3] as u32,
                };
                give(a[2], &new)?;
            }
            Ok(out)
        }
        // Those of 64 are the only ones that there are here.
        12..=14 => long(thread, __NR_fcntl, [w[0], w[1] - 7, w[2], 0, 0, 0]),
        _ => long(thread, __NR_fcntl, [w[0], w[1], w[2], 0, 0, 0]),
    }
}

/// The options of a socket, but for those that have another shape.
fn options(thread: &Thread, sets: bool, a: [u32; 6]) -> Answer {
    const SOCKET: u32 = 1;
    let w = a.map(u64::from);
    let call = if sets {
        __NR_setsockopt
    } else {
        __NR_getsockopt
    };
    match (a[1], a[2]) {
        // How long to wait.
        (SOCKET, 20 | 21) if sets => {
            let time = time(a[3])?;
            let place = pointer(&time);
            long(thread, call, [w[0], w[1], w[2], place, 16, 0])
        }
        (SOCKET, 20 | 21) => {
            let (mut time, mut size) = ([0_u64; 2], 16_u32);
            let place = time.as_mut_ptr() as u64;
            long(
                thread,
                call,
                [w[0], w[1], w[2], place, (&raw mut size) as u64, 0],
            )?;
            give_words(a[3], &time)?;
            give(a[4], &8_u32)?;
            Ok(0)
        }
        // The new ones, with 64 bits: a program that has them has the same shape.
        (SOCKET, 66 | 67) => long(thread, call, w),
        // A filter: how many instructions, and where they are.
        (SOCKET, 26 | 51) if sets => {
            let [count, at] = get::<[u32; 2]>(a[3]).ok_or(EFAULT as i32)?;
            let filter = [u64::from(count & 0xffff), at.into()];
            let place = filter.as_ptr() as u64;
            long(thread, call, [w[0], w[1], w[2], place, 16, 0])
        }
        _ => long(thread, call, w),
    }
}

/// Sends or receives one with all it may have.
fn message(thread: &Thread, sends: bool, socket: u64, at: u32, how: u64) -> Answer {
    // Name, its size, the pieces, how many, what goes besides, its size, and flags.
    let short = get::<[u32; 7]>(at).ok_or(EFAULT as i32)?;
    let mut pieces = Pieces::NEW;
    let there = pieces.read(short[2], short[3])?;
    let mut besides = [0_u64; BESIDES / 8];
    let mut besides_size = 0;
    if short[4] != 0 && short[5] != 0 {
        if sends {
            besides_size = widen(short[4], short[5], &mut besides)?;
        } else {
            // Each thing is a little larger here.
            besides_size = (short[5] as usize * 2 + 16).min(BESIDES);
        }
    }
    let place = if besides_size == 0 {
        0
    } else {
        besides.as_mut_ptr() as u64
    };
    let mut wide = [
        short[0].into(),
        short[1].into(),
        there,
        short[3].into(),
        place,
        besides_size as u64,
        short[6].into(),
    ];
    let call = if sends { __NR_sendmsg } else { __NR_recvmsg };
    let out = long(
        thread,
        call,
        [socket, wide.as_mut_ptr() as u64, how, 0, 0, 0],
    )?;
    if !sends {
        let mut flags = wide[6] as u32;
        let size = match short[4] {
            0 => 0,
            to => narrow(&besides, wide[5] as usize, to, short[5], &mut flags)?,
        };
        give(at + 4, &(wide[1] as u32))?;
        give(at + 20, &[size, flags & !0x8000_0000])?;
    }
    Ok(out)
}

/// What goes besides a message, to the shape of here. Each thing has its size, what it is, and its
/// bytes.
fn widen(from: u32, size: u32, to: &mut [u64; BESIDES / 8]) -> Result<usize, i32> {
    let (mut at, mut out) = (0, 0);
    let start = to.as_mut_ptr() as u64;
    while at + 12 <= size {
        let [whole, level, kind] = get::<[u32; 3]>(from + at).ok_or(EFAULT as i32)?;
        if whole < 12 || whole > size - at {
            return Err(EINVAL as i32);
        }
        let bytes = whole as usize - 12;
        if out + 16 + bytes.next_multiple_of(8) > BESIDES {
            return Err(ENOBUFS as i32);
        }
        to[out / 8] = 16 + bytes as u64;
        to[out / 8 + 1] = joined(level, kind);
        copy(from + at + 12, start + out as u64 + 16, bytes, true)?;
        at += whole.next_multiple_of(4);
        out += 16 + bytes.next_multiple_of(8);
    }
    Ok(out)
}

/// The opposite. Says how much there is.
fn narrow(
    from: &[u64; BESIDES / 8],
    size: usize,
    to: u32,
    room: u32,
    flags: &mut u32,
) -> Result<u32, i32> {
    /// Not all of it fits.
    const CUT: u32 = 8;
    let (mut at, mut out) = (0, 0);
    let start = from.as_ptr() as u64;
    while at + 16 <= size {
        let whole = from[at / 8] as usize;
        if whole < 16 || whole > size - at {
            break;
        }
        let (level, kind) = (from[at / 8 + 1] as u32, (from[at / 8 + 1] >> 32) as u32);
        let mut bytes = whole as u32 - 16;
        let is_file = (level, kind) == (1, 1);
        if out + 12 + bytes > room {
            *flags |= CUT;
            let left = room.saturating_sub(out + 12) & !3;
            if is_file {
                // Those that nobody will know about are not left open.
                for i in left / 4..bytes / 4 {
                    let file = half(from, at + 16 + i as usize * 4);
                    let _ = now(__NR_close, [file.into(), 0, 0, 0, 0, 0]);
                }
            }
            if left == 0 {
                at += whole.next_multiple_of(8);
                continue;
            }
            bytes = left;
        }
        give(to + out, &[12 + bytes, level, kind])?;
        copy(to + out + 12, start + at as u64 + 16, bytes as usize, false)?;
        out = (out + 12 + bytes).next_multiple_of(4).min(room);
        at += whole.next_multiple_of(8);
    }
    Ok(out)
}
