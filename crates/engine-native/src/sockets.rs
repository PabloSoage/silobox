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

use crate::asks::{Asked, next};
use crate::{seccomp, sys};

const MAKE: u64 = 1;
const PAIR: u64 = 8;

/// Serves what is asked through `line`, until there are no programs that can ask. `first` is a process
/// of the container, and `tight` tells whether only a few kinds are open.
pub fn serve(line: OwnedFd, first: i32, tight: bool) -> io::Result<()> {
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
            let done = ready.and_then(|()| answer(&line, &asked, tight));
            asked.answer(&line, done);
        }
    })?;
    Ok(())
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

fn answer(line: &OwnedFd, asked: &Asked, tight: bool) -> io::Result<i64> {
    let [what, place, ..] = asked.arguments;
    let count = match what {
        MAKE => 3,
        PAIR => 4,
        _ => return Err(io::Error::from_raw_os_error(libc::EPERM)),
    };
    let mut bytes = [0; 16];
    asked.read(place & 0xffff_ffff, &mut bytes[..count * 4])?;
    let words: [u32; 4] =
        std::array::from_fn(|i| u32::from_ne_bytes(std::array::from_fn(|j| bytes[i * 4 + j])));
    let [family, kind, protocol, pair] = words;
    if !seccomp::is_open(family, tight) {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    let rights = rights_of(asked.process)?;
    asked.is_there(line)?;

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

    let closes = kind & libc::SOCK_CLOEXEC as u32 != 0;
    let first = asked.give(line, &made[0], closes)?;
    let Some(second) = made.get(1) else {
        return Ok(first);
    };
    let second = asked.give(line, second, closes)?;
    let numbers = [first as u32, second as u32].map(u32::to_ne_bytes);
    asked.write(pair.into(), numbers.as_flattened())?;
    Ok(0)
}
/// What a thread may do now.
fn rights_of(thread: u32) -> io::Result<u64> {
    let text = std::fs::read_to_string(format!("/proc/{thread}/status"))?;
    let line = text.lines().find_map(|l| l.strip_prefix("CapEff:"));
    let rights = line.and_then(|l| u64::from_str_radix(l.trim(), 16).ok());
    rights.ok_or_else(|| io::Error::other("no rights"))
}
