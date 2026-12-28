//! The sockets of programs of 32 bits of Intel.
//!
//! Many of them, as all those of Debian, ask for everything about sockets with one call,
//! `socketcall`, and the kind of socket is where the filter of the container cannot look. Refusing it
//! leaves them without a network, and allowing it opens to all the kinds that are closed for having had
//! faults, as `AF_ALG` (CVE-2026-31431).
//!
//! So that only the making of a socket is asked here, and the rest goes on to Linux. This side reads
//! what is wanted, makes it, and hands it over: what the program writes there meanwhile does not matter,
//! as nobody reads it again. It is made in the network of the container and with the rights of who asks,
//! and no more.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::thread;

use crate::{seccomp, sys};

const MAKE: u64 = 1;
const PAIR: u64 = 8;

/// `seccomp_notif`.
#[repr(C)]
#[derive(Default)]
struct Asked {
    id: u64,
    process: u32,
    flags: u32,
    number: i32,
    processor: u32,
    place: u64,
    arguments: [u64; 6],
}

/// `seccomp_notif_resp`.
#[repr(C)]
struct Answer {
    id: u64,
    value: i64,
    error: i32,
    flags: u32,
}

/// `seccomp_notif_addfd`.
#[repr(C)]
struct Gift {
    id: u64,
    flags: u32,
    own: u32,
    theirs: u32,
    how: u32,
}

const RECEIVE: u32 = 0xc050_2100;
const SEND: u32 = 0xc018_2101;
const IS_THERE: u32 = 0x4008_2102;
const GIVE: u32 = 0x4018_2103;
/// For `GIVE` to be also the answer.
const AND_ANSWER: u32 = 2;

/// Serves what is asked through `line`, until there are no programs that can ask. `first` is a process
/// of the container.
pub fn serve(line: OwnedFd, first: i32) -> io::Result<()> {
    let name = "sockets".to_owned();
    thread::Builder::new().name(name).spawn(move || {
        let mut is_there = false;
        while let Some(asked) = next(&line) {
            // Only now, as most containers never ask.
            let ready = match is_there {
                true => Ok(()),
                false => enter(first),
            };
            is_there = ready.is_ok();
            let done = ready.and_then(|()| answer(&line, &asked));
            let error = match done {
                Ok(true) => continue,
                Ok(false) => 0,
                Err(e) => -e.raw_os_error().unwrap_or(libc::EPERM),
            };
            let answer = Answer {
                id: asked.id,
                value: 0,
                error,
                flags: 0,
            };
            // It may have gone.
            let _ = ask(&line, SEND, &answer);
        }
    })?;
    Ok(())
}

fn ask<T>(line: &OwnedFd, what: u32, with: *const T) -> io::Result<i64> {
    // SAFETY: each of these has its structure, which is the one that is given, and lives until the
    // call ends.
    sys::check(unsafe { libc::ioctl(line.as_raw_fd(), what as _, with) })
}

fn next(line: &OwnedFd) -> Option<Asked> {
    loop {
        let mut wait = libc::pollfd {
            fd: line.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: there is one.
        unsafe { libc::poll(&mut wait, 1, -1) };
        if wait.revents & libc::POLLIN == 0 {
            if wait.revents != 0 {
                return None;
            }
            continue;
        }
        let mut asked = Asked::default();
        // SAFETY: as in `ask`, and Linux writes in it.
        let read = unsafe { libc::ioctl(line.as_raw_fd(), RECEIVE as _, &raw mut asked) };
        // Otherwise who asked has gone meanwhile.
        if read == 0 {
            return Some(asked);
        }
    }
}

/// Takes this thread, and no other, to the network of the container.
fn enter(first: i32) -> io::Result<()> {
    let network = |who: &str| std::fs::File::open(format!("/proc/{who}/ns/net"));
    let (theirs, own) = (network(&first.to_string())?, network("thread-self")?);
    let number = |file: &std::fs::File| {
        use std::os::unix::fs::MetadataExt;
        file.metadata().map(|m| m.ino())
    };
    if number(&theirs)? == number(&own)? {
        return Ok(());
    }
    // SAFETY: takes numbers.
    sys::check(unsafe { libc::setns(theirs.as_raw_fd(), libc::CLONE_NEWNET) }).map(drop)
}

/// Whether it has also been answered.
fn answer(line: &OwnedFd, asked: &Asked) -> io::Result<bool> {
    let [what, place, ..] = asked.arguments;
    let count = match what {
        MAKE => 3,
        PAIR => 4,
        _ => return Err(io::Error::from_raw_os_error(libc::EPERM)),
    };
    let mut words = [0_u32; 4];
    copy(asked.process, place as u32, &mut words[..count], false)?;
    let [family, kind, protocol, pair] = words;
    if !seccomp::is_open(family) {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    let rights = rights_of(asked.process)?;
    // What has been read may be of another process, with the number of the one that asked.
    ask(line, IS_THERE, &asked.id)?;

    let mut made = [-1; 2];
    sys::with_rights(rights, || {
        let kind = kind as i32 | libc::SOCK_CLOEXEC;
        let (family, protocol) = (family as i32, protocol as i32);
        // SAFETY: takes numbers, and a place for two.
        sys::check(unsafe {
            match what {
                MAKE => {
                    made[0] = libc::socket(family, kind, protocol);
                    made[0]
                }
                _ => libc::socketpair(family, kind, protocol, made.as_mut_ptr()),
            }
        })
    })??;
    // SAFETY: just made, and of nobody else.
    let made = made
        .into_iter()
        .filter(|n| *n >= 0)
        .map(|n| unsafe { OwnedFd::from_raw_fd(n) });
    let made: Vec<_> = made.collect();

    let give = |file: &OwnedFd, flags: u32| {
        let gift = Gift {
            id: asked.id,
            flags,
            own: file.as_raw_fd() as u32,
            theirs: 0,
            how: kind & libc::SOCK_CLOEXEC as u32,
        };
        ask(line, GIVE, &gift)
    };
    if what == MAKE {
        return give(&made[0], AND_ANSWER).map(|_| true);
    }
    let mut theirs = [0_u32; 2];
    for (theirs, file) in theirs.iter_mut().zip(&made) {
        *theirs = give(file, 0)? as u32;
    }
    copy(asked.process, pair, &mut theirs, true)?;
    Ok(false)
}

/// Brings words from the memory of a process, or takes them there.
fn copy(process: u32, place: u32, words: &mut [u32], there: bool) -> io::Result<()> {
    let size = size_of_val(words);
    let own = libc::iovec {
        iov_base: words.as_mut_ptr().cast(),
        iov_len: size,
    };
    let theirs = libc::iovec {
        iov_base: place as usize as *mut _,
        iov_len: size,
    };
    // SAFETY: the words are where it says. The other place is of another process, and Linux looks at
    // whether it is good.
    let done = unsafe {
        let call = if there {
            libc::SYS_process_vm_writev
        } else {
            libc::SYS_process_vm_readv
        };
        libc::syscall(call, process, &own, 1_usize, &theirs, 1_usize, 0_usize)
    };
    match sys::check(done)? == size as i64 {
        true => Ok(()),
        false => Err(io::Error::from_raw_os_error(libc::EFAULT)),
    }
}

/// What a thread may do now.
fn rights_of(thread: u32) -> io::Result<u64> {
    let text = std::fs::read_to_string(format!("/proc/{thread}/status"))?;
    let line = text.lines().find_map(|l| l.strip_prefix("CapEff:"));
    let rights = line.and_then(|l| u64::from_str_radix(l.trim(), 16).ok());
    rights.ok_or_else(|| io::Error::other("no rights"))
}
