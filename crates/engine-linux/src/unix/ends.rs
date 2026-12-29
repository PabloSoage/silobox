//! Pipes, and files for another process.
//!
//! What a process has from its start goes by its own number. What it gets later comes through a
//! socket, each with a number that is only for that.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Error, ErrorKind, Result as Done};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

/// What the system calls something that is open. Of a process, it is the socket to give it files.
#[allow(clippy::upper_case_acronyms, reason = "as in the other systems")]
pub type HANDLE = usize;

/// Something that is open.
pub trait Raw {
    /// How the system knows it.
    fn raw(&self) -> HANDLE;
}

impl<T: AsRawFd> Raw for T {
    fn raw(&self) -> HANDLE {
        self.as_raw_fd() as HANDLE
    }
}

/// The variable that tells a process where its files come from.
pub const CHANNEL: &str = "SILOBOX_CHANNEL";
/// The first number of what does not come from the start.
const GIVEN: usize = 1 << 32;

/// The two ends of a new pipe: to read and to write.
pub fn pipe() -> Done<(File, File)> {
    let (from, to) = std::io::pipe()?;
    Ok((
        File::from(OwnedFd::from(from)),
        File::from(OwnedFd::from(to)),
    ))
}

/// Room for a message with one file.
#[repr(C, align(8))]
struct Control([u8; 32]);

/// A message with a number and room for a file.
fn message(part: &mut libc::iovec, control: &mut Control) -> libc::msghdr {
    // SAFETY: zeros are right for all its fields.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = part;
    message.msg_iovlen = 1;
    message.msg_control = control.0.as_mut_ptr().cast();
    // SAFETY: only calculates.
    message.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as _;
    message
}

/// Gives a file to another process. Returns its number there.
pub fn give(process: HANDLE, file: &impl Raw) -> Done<usize> {
    static LAST: AtomicUsize = AtomicUsize::new(GIVEN);
    static ONE: Mutex<()> = Mutex::new(());
    let number = LAST.fetch_add(1, Ordering::Relaxed);
    let mut bytes = number.to_le_bytes();
    let mut part = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut control = Control([0; 32]);
    let message = message(&mut part, &mut control);
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    // SAFETY: there is room for a header and a file.
    let sent = unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(4) as _;
        libc::CMSG_DATA(header)
            .cast::<RawFd>()
            .write_unaligned(file.raw() as RawFd);
        libc::sendmsg(process as RawFd, &message, 0)
    };
    match sent {
        8 => Ok(number),
        0.. => Err(ErrorKind::WriteZero.into()),
        _ => Err(Error::last_os_error()),
    }
}

/// Gets the next file from a socket, with its number.
pub fn next(channel: RawFd) -> Done<(usize, OwnedFd)> {
    let mut bytes = [0; 8];
    let mut part = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut control = Control([0; 32]);
    let mut message = message(&mut part, &mut control);
    // SAFETY: as in `give`. The file is new, and nobody else knows it.
    unsafe {
        loop {
            let size = libc::recvmsg(channel, &mut message, 0);
            match size {
                8 => break,
                0.. => return Err(ErrorKind::UnexpectedEof.into()),
                _ if Error::last_os_error().kind() == ErrorKind::Interrupted => {}
                _ => return Err(Error::last_os_error()),
            }
        }
        let header = libc::CMSG_FIRSTHDR(&message);
        if header.is_null() || (*header).cmsg_type != libc::SCM_RIGHTS {
            return Err(ErrorKind::InvalidData.into());
        }
        let file = libc::CMSG_DATA(header).cast::<RawFd>().read_unaligned();
        libc::fcntl(file, libc::F_SETFD, libc::FD_CLOEXEC);
        Ok((usize::from_le_bytes(bytes), OwnedFd::from_raw_fd(file)))
    }
}

/// Takes a file that the other half has given to this process.
pub fn take(number: usize) -> File {
    /// Those that have come before the one that somebody wanted.
    static ARRIVED: Mutex<Option<HashMap<usize, OwnedFd>>> = Mutex::new(None);
    if number < GIVEN {
        // SAFETY: the guard tells each one once, and nobody else in this process knows it.
        return unsafe { File::from_raw_fd(number as RawFd) };
    }
    let mut arrived = ARRIVED.lock().unwrap_or_else(PoisonError::into_inner);
    let arrived = arrived.get_or_insert_default();
    loop {
        if let Some(file) = arrived.remove(&number) {
            return file.into();
        }
        let channel = std::env::var(CHANNEL).ok().and_then(|c| c.parse().ok());
        let Ok((number, file)) = next(channel.unwrap_or(-1)) else {
            // The guard has ended, and this has nothing else to do.
            std::process::exit(70);
        };
        arrived.insert(number, file);
    }
}
