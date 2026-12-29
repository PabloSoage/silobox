//! The network between containers.
//!
//! macOS only has 127.0.0.1 for the programs of the computer, unless the administrator adds more.
//! So the ports of a container are sockets of the system of files, in a directory that only the
//! user has: one directory for each container, by the end of its address, and in it a socket for
//! each port. A container can only write in its own, so nobody can say that they are another.

use std::fs::{self, File};
use std::io::{Error, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU16, Ordering};

use crate::net::{HOST, from_windows};

/// What goes through a socket. The connections that a container makes have an end of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Stream,
    Packets,
    Connection,
}

const KINDS: [(Kind, &str); 3] = [
    (Kind::Stream, "tcp"),
    (Kind::Packets, "udp"),
    (Kind::Connection, "end"),
];

/// A directory that only this user has, for a while.
fn private() -> Option<PathBuf> {
    let mut bytes = [0_u8; 1024];
    // SAFETY: it says how much room there is.
    let size = unsafe {
        let to = bytes.as_mut_ptr().cast();
        libc::confstr(libc::_CS_DARWIN_USER_CACHE_DIR, to, bytes.len())
    };
    let path = bytes.get(..size.saturating_sub(1))?;
    (!path.is_empty()).then(|| Path::new(std::ffi::OsStr::from_bytes(path)).into())
}

/// The directory of all.
fn folder() -> Result<&'static Path, Error> {
    static FOLDER: OnceLock<PathBuf> = OnceLock::new();
    if let Some(folder) = FOLDER.get() {
        return Ok(folder);
    }
    let path = private().ok_or(ErrorKind::NotFound)?.join("silobox-net");
    fs::create_dir_all(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    let path = path.canonicalize()?;
    Ok(FOLDER.get_or_init(|| path))
}

/// The end of the address of a container, if it is one.
pub fn of(ip: IpAddr) -> Option<u8> {
    match ip.to_canonical() {
        IpAddr::V4(ip) => match from_windows(ip).octets() {
            [172, 30, 0, last] if from_windows(ip) != HOST => Some(last),
            _ => None,
        },
        IpAddr::V6(_) => None,
    }
}

fn place(whose: u8) -> Result<PathBuf, Error> {
    Ok(folder()?.join(whose.to_string()))
}

fn path(whose: u8, port: u16, kind: Kind) -> Result<PathBuf, Error> {
    let end = KINDS.iter().find(|k| k.0 == kind).map_or("", |k| k.1);
    Ok(place(whose)?.join(format!("{port}.{end}")))
}

/// The address for macOS of a port.
pub fn store(whose: u8, port: u16, kind: Kind) -> Result<(libc::sockaddr_un, u32), Error> {
    let path = path(whose, port, kind)?;
    let path = path.as_os_str().as_bytes();
    // SAFETY: zeros are right for a structure of numbers.
    let mut out: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    // There has to be a zero at the end.
    if path.len() >= out.sun_path.len() {
        return Err(ErrorKind::InvalidInput.into());
    }
    let size = size_of_val(&out);
    out.sun_len = size as u8;
    out.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (to, &from) in out.sun_path.iter_mut().zip(path) {
        *to = from.cast_signed();
    }
    Ok((out, size as u32))
}

/// The container and the port of an address of those.
pub fn load(address: &libc::sockaddr_un) -> Option<SocketAddr> {
    let path = address.sun_path.map(i8::cast_unsigned);
    let path = path.split(|&b| b == 0).next()?;
    let mut parts = path.rsplit(|&b| b == b'/');
    let (name, whose) = (parts.next()?, parts.next()?);
    let port = name.split(|&b| b == b'.').next()?;
    let number = |text| std::str::from_utf8(text).ok()?.parse::<u16>().ok();
    let last = u8::try_from(number(whose)?).ok()?;
    let ip = Ipv4Addr::new(172, 30, 0, last);
    Some(SocketAddr::from((ip, number(port)?)))
}

/// Gives a socket an address of a container, and says its port: another one if it is 0. What an
/// older container had left there goes away.
pub fn bind(socket: i32, whose: u8, port: u16, kind: Kind) -> Result<u16, Error> {
    /// The ones for those that do not ask for any.
    const FIRST: u16 = 32_768;
    const COUNT: u16 = 28_232;
    static NEXT: AtomicU16 = AtomicU16::new(0);
    for _ in 0..COUNT {
        let port = match port {
            0 => FIRST + NEXT.fetch_add(1, Ordering::Relaxed) % COUNT,
            port => {
                forget(whose, port, kind);
                port
            }
        };
        let (address, size) = store(whose, port, kind)?;
        // SAFETY: the address says its size.
        if unsafe { libc::bind(socket, (&raw const address).cast(), size) } == 0 {
            return Ok(port);
        }
        let error = Error::last_os_error();
        if error.raw_os_error() != Some(libc::EADDRINUSE) {
            return Err(error);
        }
    }
    Err(ErrorKind::AddrInUse.into())
}

/// Takes away the name of a socket. What it had goes on.
pub fn forget(whose: u8, port: u16, kind: Kind) {
    if let Ok(path) = path(whose, port, kind) {
        let _ = fs::remove_file(path);
    }
}

/// Whether the other end of a connection is of this same user: nobody else sees the directory.
pub fn is_own(_socket: i32) -> bool {
    true
}

/// Takes a packet, and from where it comes.
pub fn receive(socket: i32, bytes: &mut [u8], from: &mut libc::sockaddr_storage) -> isize {
    let mut length = size_of_val(from) as u32;
    // SAFETY: each one says how much room there is.
    unsafe {
        let place = (&raw mut *from).cast();
        let to = bytes.as_mut_ptr().cast();
        libc::recvfrom(socket, to, bytes.len(), 0, place, &mut length)
    }
}

/// The place of a container in the network. It is free when this goes away, however it is.
pub struct Held(#[allow(dead_code, reason = "it is open")] File);

/// Takes the place of a container, unless there is one with it.
pub fn hold(whose: Ipv4Addr) -> Option<Held> {
    let place = place(of(whose.into())?).ok()?;
    fs::create_dir_all(&place).ok()?;
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(place.join("lock"))
        .ok()?;
    is_free(&file).then_some(Held(file))
}

fn is_free(file: &File) -> bool {
    // SAFETY: takes no pointers.
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

/// Whether there is a container there. For the supervisor, that cannot take places.
pub fn is_there(whose: u8) -> bool {
    let lock = place(whose).and_then(|p| File::open(p.join("lock")));
    lock.is_ok_and(|file| !is_free(&file))
}

/// Takes away what an older container with this address had. For who holds it.
pub fn clean(whose: Ipv4Addr) {
    let Some(place) = of(whose.into()).and_then(|w| place(w).ok()) else {
        return;
    };
    for entry in fs::read_dir(place).into_iter().flatten().flatten() {
        if entry.file_name() != "lock" {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// What the supervisor of a container may do with the directories, for its
/// [jail](crate::jail::lock).
pub fn rules(whose: Ipv4Addr) -> String {
    let (Some(last), Ok(folder)) = (of(whose.into()), folder()) else {
        return String::new();
    };
    let quoted = |path: &Path| {
        let text = path.to_string_lossy();
        format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
    };
    format!(
        "(allow file-read* (subpath {}))(allow file-read* file-write* (subpath {}))",
        quoted(folder),
        quoted(&folder.join(last.to_string()))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_come_back() {
        let ip = Ipv4Addr::new(172, 30, 0, 251);
        assert_eq!((of(ip.into()), of(HOST.into())), (Some(251), None));
        assert_eq!(of(Ipv4Addr::new(172, 30, 1, 2).into()), None);
        let (address, _) = store(251, 53, Kind::Packets).unwrap();
        assert_eq!(load(&address), Some(SocketAddr::from((ip, 53))));
    }

    #[test]
    fn only_one_holds_a_place() {
        let ip = Ipv4Addr::new(172, 30, 0, 254);
        let held = hold(ip).unwrap();
        assert!(hold(ip).is_none() && is_there(254));
        drop(held);
        assert!(!is_there(254));
    }
}
