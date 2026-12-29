//! The network between containers.
//!
//! The ports of a container are sockets with a name that is in no system of files, so the
//! [supervisor](crate::jail::lock) does not have to open anything. All the computer sees those names:
//! they have a number that only this user knows before they are there, and nobody else is heard.

use std::io::{Error, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use crate::net::{HOST, from_windows};

/// What goes through a socket. The connections that a container makes have an end of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Stream,
    Packets,
    Connection,
}

/// The variable that has the number for the supervisor.
pub const VARIABLE: &str = "SILOBOX_NETWORK";
/// The number of the network of this user.
static KEY: OnceLock<String> = OnceLock::new();

/// Says the number of the network of this user, which has to be the same for all containers.
pub fn set_key(key: String) {
    let _ = KEY.set(key);
}

/// The number, if there is one.
pub fn key() -> Option<&'static str> {
    if let Some(key) = KEY.get() {
        return Some(key);
    }
    let key = std::env::var(VARIABLE).ok()?;
    Some(KEY.get_or_init(|| key))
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

/// An address with a name.
fn named(whose: u8, what: &str) -> Result<(libc::sockaddr_un, u32), Error> {
    let name = format!(
        "silobox/{}/{whose}/{what}",
        key().ok_or(ErrorKind::NotFound)?
    );
    // SAFETY: zeros are right for a structure of numbers.
    let mut out: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    // It starts with a zero.
    if name.len() >= out.sun_path.len() {
        return Err(ErrorKind::InvalidInput.into());
    }
    out.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (to, from) in out.sun_path[1..].iter_mut().zip(name.bytes()) {
        *to = from as libc::c_char;
    }
    let size = std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + name.len();
    Ok((out, size as u32))
}

/// The address for Linux of a port.
pub fn store(whose: u8, port: u16, kind: Kind) -> Result<(libc::sockaddr_un, u32), Error> {
    let end = match kind {
        Kind::Stream => "tcp",
        Kind::Packets => "udp",
        Kind::Connection => "end",
    };
    named(whose, &format!("{port}.{end}"))
}

/// The container and the port of an address of those.
pub fn load(address: &libc::sockaddr_un) -> Option<SocketAddr> {
    let name = address.sun_path.map(|c| c as u8);
    let name = name[1..].split(|&b| b == 0).next()?;
    let mut parts = name.rsplit(|&b| b == b'/');
    let (what, whose) = (parts.next()?, parts.next()?);
    let port = what.split(|&b| b == b'.').next()?;
    let number = |text| std::str::from_utf8(text).ok()?.parse::<u16>().ok();
    let last = u8::try_from(number(whose)?).ok()?;
    let ip = Ipv4Addr::new(172, 30, 0, last);
    Some(SocketAddr::from((ip, number(port)?)))
}

/// Gives a socket an address of a container, and says its port: another one if it is 0.
pub fn bind(socket: i32, whose: u8, port: u16, kind: Kind) -> Result<u16, Error> {
    /// The ones for those that do not ask for any.
    const FIRST: u16 = 32_768;
    const COUNT: u16 = 28_232;
    /// How many times to try with the same: the one that had it may be about to close it.
    const TIMES: u16 = 200;
    static NEXT: AtomicU16 = AtomicU16::new(0);
    for _ in 0..if port == 0 { COUNT } else { TIMES } {
        let one = match port {
            0 => FIRST + NEXT.fetch_add(1, Ordering::Relaxed) % COUNT,
            port => port,
        };
        let (address, size) = store(whose, one, kind)?;
        // SAFETY: the address says its size.
        if unsafe { libc::bind(socket, (&raw const address).cast(), size) } == 0 {
            if kind == Kind::Packets {
                tell_who(socket);
            }
            return Ok(one);
        }
        let error = Error::last_os_error();
        if error.raw_os_error() != Some(libc::EADDRINUSE) {
            return Err(error);
        }
        if port != 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    Err(ErrorKind::AddrInUse.into())
}

/// The name of a socket goes away when it is closed.
pub fn forget(_whose: u8, _port: u16, _kind: Kind) {}

/// Has Linux tell who sends each packet.
fn tell_who(socket: i32) {
    let on = 1_i32;
    // SAFETY: a number, with its size.
    unsafe {
        let on = (&raw const on).cast();
        libc::setsockopt(socket, libc::SOL_SOCKET, libc::SO_PASSCRED, on, 4);
    }
}

fn is_this_user(who: &libc::ucred) -> bool {
    // SAFETY: takes nothing.
    who.uid == unsafe { libc::getuid() }
}

/// Whether the other end of a connection is of this same user.
pub fn is_own(socket: i32) -> bool {
    let mut who = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut size = size_of_val(&who) as u32;
    // SAFETY: it says how much room there is.
    let done = unsafe {
        let to = (&raw mut who).cast();
        libc::getsockopt(socket, libc::SOL_SOCKET, libc::SO_PEERCRED, to, &mut size)
    };
    done == 0 && is_this_user(&who)
}

/// Room for who sends a packet.
#[repr(C, align(8))]
struct Control([u8; 64]);

/// Takes a packet, and from where it comes. If it is from another user it is as one that did not
/// arrive.
pub fn receive(socket: i32, bytes: &mut [u8], from: &mut libc::sockaddr_storage) -> isize {
    let mut part = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut control = Control([0; 64]);
    // SAFETY: zeros are right for the structure, and then each part says its size.
    unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_name = (&raw mut *from).cast();
        message.msg_namelen = size_of_val(from) as u32;
        message.msg_iov = &mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.0.as_mut_ptr().cast();
        message.msg_controllen = control.0.len() as _;
        let size = libc::recvmsg(socket, &mut message, libc::MSG_CMSG_CLOEXEC);
        if size < 0 {
            return size;
        }
        let mut good = false;
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            let kind = ((*header).cmsg_level, (*header).cmsg_type);
            if kind == (libc::SOL_SOCKET, libc::SCM_CREDENTIALS) {
                let who = libc::CMSG_DATA(header).cast::<libc::ucred>();
                good = is_this_user(&who.read_unaligned());
            } else if kind == (libc::SOL_SOCKET, libc::SCM_RIGHTS) {
                // Nobody of silobox sends files here.
                let end = header.cast::<u8>().add((*header).cmsg_len as usize);
                let mut file = libc::CMSG_DATA(header).cast::<i32>();
                while file.add(1).cast::<u8>().cast_const() <= end.cast_const() {
                    libc::close(file.read_unaligned());
                    file = file.add(1);
                }
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
        if good {
            return size;
        }
        *libc::__errno_location() = libc::EINTR;
        -1
    }
}

/// A new socket for packets.
fn new() -> Option<OwnedFd> {
    let kind = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC;
    // SAFETY: takes no pointers, and nobody else has the new one.
    unsafe {
        let socket = libc::socket(libc::AF_UNIX, kind, 0);
        (socket >= 0).then(|| OwnedFd::from_raw_fd(socket))
    }
}

/// The place of a container in the network. It is free when this goes away, however it is.
pub struct Held(#[allow(dead_code, reason = "it is open")] OwnedFd);

/// Takes the place of a container, unless there is one with it.
pub fn hold(whose: Ipv4Addr) -> Option<Held> {
    let (address, size) = named(of(whose.into())?, "place").ok()?;
    let socket = new()?;
    // SAFETY: the address says its size.
    let done = unsafe { libc::bind(socket.as_raw_fd(), (&raw const address).cast(), size) };
    (done == 0).then_some(Held(socket))
}

/// Whether there is a container there.
pub fn is_there(whose: u8) -> bool {
    let (Ok((address, size)), Some(socket)) = (named(whose, "place"), new()) else {
        return false;
    };
    // SAFETY: the address says its size.
    unsafe { libc::connect(socket.as_raw_fd(), (&raw const address).cast(), size) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_holds_a_place() {
        set_key(format!("test-{}", std::process::id()));
        let ip = Ipv4Addr::new(172, 30, 0, 254);
        let held = hold(ip).unwrap();
        assert!(hold(ip).is_none() && is_there(254));
        drop(held);
        assert!(!is_there(254));
        let (address, _) = store(251, 53, Kind::Packets).unwrap();
        let ip = Ipv4Addr::new(172, 30, 0, 251);
        assert_eq!(load(&address), Some(SocketAddr::from((ip, 53))));
        assert_eq!((of(ip.into()), of(HOST.into())), (Some(251), None));
    }

    #[test]
    fn packets_say_who_sends_them() {
        set_key(format!("test-{}", std::process::id()));
        let (one, other) = (new().unwrap(), new().unwrap());
        let at = bind(one.as_raw_fd(), 250, 7, Kind::Packets).unwrap();
        let from = bind(other.as_raw_fd(), 249, 0, Kind::Packets).unwrap();
        let (to, size) = store(250, at, Kind::Packets).unwrap();
        // SAFETY: the bytes and the address say their sizes.
        let sent = unsafe {
            let to = (&raw const to).cast();
            libc::sendto(other.as_raw_fd(), b"hi".as_ptr().cast(), 2, 0, to, size)
        };
        assert_eq!(sent, 2);
        let mut bytes = [0; 8];
        // SAFETY: zeros are right for a structure of numbers.
        let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        assert_eq!(receive(one.as_raw_fd(), &mut bytes, &mut address), 2);
        // SAFETY: it is of this kind.
        let address = unsafe { (&raw const address).cast::<libc::sockaddr_un>().read() };
        let ip = Ipv4Addr::new(172, 30, 0, 249);
        assert_eq!(load(&address), Some(SocketAddr::from((ip, from))));
    }
}
