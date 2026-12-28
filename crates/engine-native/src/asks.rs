//! What a filter of system calls leaves for another process to decide: how it is asked and answered.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use crate::sys;

/// `seccomp_notif`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Asked {
    pub id: u64,
    pub process: u32,
    flags: u32,
    pub number: i32,
    processor: u32,
    place: u64,
    pub arguments: [u64; 6],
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
/// For the kernel to do it as if there were no filter.
const GO_ON: u32 = 1;

fn ask<T>(line: &OwnedFd, what: u32, with: *const T) -> io::Result<i64> {
    // SAFETY: each of these has its structure, which is the one that is given, and lives until the
    // call ends.
    sys::check(unsafe { libc::ioctl(line.as_raw_fd(), what as _, with) })
}

/// Waits for the next one. Nothing if there is nobody left who can ask.
pub fn next(line: &OwnedFd) -> Option<Asked> {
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
        // Otherwise who asked has gone meanwhile, or another thread has it.
        if read == 0 {
            return Some(asked);
        }
    }
}

impl Asked {
    /// Fails if who asked has gone: what has been read may be of another process with its number.
    pub fn is_there(&self, line: &OwnedFd) -> io::Result<()> {
        ask(line, IS_THERE, &self.id).map(drop)
    }

    /// Answers with a number or an error. It may have gone, and then nobody cares.
    pub fn answer(&self, line: &OwnedFd, value: io::Result<i64>) {
        let (value, error) = match value {
            Ok(value) => (value, 0),
            Err(e) => (0, -e.raw_os_error().unwrap_or(libc::EPERM)),
        };
        let _ = self.send(line, value, error, 0);
    }

    /// Lets the kernel do it. Only for what does not depend on the memory of who asks.
    pub fn go_on(&self, line: &OwnedFd) {
        let _ = self.send(line, 0, 0, GO_ON);
    }

    fn send(&self, line: &OwnedFd, value: i64, error: i32, flags: u32) -> io::Result<()> {
        let answer = Answer {
            id: self.id,
            value,
            error,
            flags,
        };
        ask(line, SEND, &answer).map(drop)
    }

    /// Leaves it a file, and returns the number that it has there.
    pub fn give(&self, line: &OwnedFd, file: &OwnedFd, closes: bool) -> io::Result<i64> {
        let gift = Gift {
            id: self.id,
            flags: 0,
            own: file.as_raw_fd() as u32,
            theirs: 0,
            how: if closes { libc::O_CLOEXEC as u32 } else { 0 },
        };
        ask(line, GIVE, &gift)
    }

    /// Brings bytes from its memory.
    pub fn read(&self, place: u64, to: &mut [u8]) -> io::Result<()> {
        copy(self.process, place, to.as_mut_ptr(), to.len(), false)
    }

    /// Leaves some there.
    pub fn write(&self, place: u64, from: &[u8]) -> io::Result<()> {
        copy(
            self.process,
            place,
            from.as_ptr().cast_mut(),
            from.len(),
            true,
        )
    }
}

/// Whether Linux can give files in this way, since 5.9.
pub fn can_give(line: &OwnedFd) -> bool {
    let nobody = Asked::default();
    // SAFETY: takes a number.
    let done = nobody.give(line, line, true);
    done.is_err_and(|e| e.raw_os_error() == Some(libc::ENOENT))
}

fn copy(process: u32, place: u64, own: *mut u8, size: usize, there: bool) -> io::Result<()> {
    let own = libc::iovec {
        iov_base: own.cast(),
        iov_len: size,
    };
    let theirs = libc::iovec {
        iov_base: place as usize as *mut _,
        iov_len: size,
    };
    // SAFETY: only this side is of this process: those who call this have it, and it is only written
    // when it is theirs to change. Linux looks at whether the other one is good.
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
