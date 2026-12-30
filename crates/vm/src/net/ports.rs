//! The ports of this computer where a machine listens.

use std::io;
use std::net::{SocketAddr, TcpListener, UdpSocket};

/// Those of the sixth version are only that in Windows.
#[cfg(not(target_os = "linux"))]
pub fn listen(at: SocketAddr) -> io::Result<TcpListener> {
    TcpListener::bind(at)
}

#[cfg(not(target_os = "linux"))]
pub fn packets(at: SocketAddr) -> io::Result<UdpSocket> {
    UdpSocket::bind(at)
}

/// In Linux, one of the sixth version for every address also takes the port of the fourth, which has its own.
#[cfg(target_os = "linux")]
pub fn listen(at: SocketAddr) -> io::Result<TcpListener> {
    if at.is_ipv4() {
        return TcpListener::bind(at);
    }
    let socket = alone(at, libc::SOCK_STREAM)?;
    // SAFETY: it is a socket of ours.
    if unsafe { libc::listen(std::os::fd::AsRawFd::as_raw_fd(&socket), 128) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket.into())
}

#[cfg(target_os = "linux")]
pub fn packets(at: SocketAddr) -> io::Result<UdpSocket> {
    match at.is_ipv4() {
        true => UdpSocket::bind(at),
        false => Ok(alone(at, libc::SOCK_DGRAM)?.into()),
    }
}

#[cfg(target_os = "linux")]
fn alone(at: SocketAddr, kind: libc::c_int) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let SocketAddr::V6(at) = at else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let sure = |result: libc::c_int| match result {
        -1 => Err(io::Error::last_os_error()),
        good => Ok(good),
    };
    // SAFETY: nobody else has the new socket, and what each call reads is there and is of the size that it is told.
    unsafe {
        let socket = sure(libc::socket(libc::AF_INET6, kind | libc::SOCK_CLOEXEC, 0))?;
        let socket = OwnedFd::from_raw_fd(socket);
        let mut options = vec![(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY)];
        if kind == libc::SOCK_STREAM {
            // As the standard library does.
            options.push((libc::SOL_SOCKET, libc::SO_REUSEADDR));
        }
        for (level, name) in options {
            let yes: libc::c_int = 1;
            let size = size_of_val(&yes) as libc::socklen_t;
            let fd = socket.as_raw_fd();
            sure(libc::setsockopt(
                fd,
                level,
                name,
                (&raw const yes).cast(),
                size,
            ))?;
        }
        let mut place: libc::sockaddr_in6 = std::mem::zeroed();
        place.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        place.sin6_port = at.port().to_be();
        place.sin6_addr.s6_addr = at.ip().octets();
        place.sin6_scope_id = at.scope_id();
        let size = size_of_val(&place) as libc::socklen_t;
        sure(libc::bind(
            socket.as_raw_fd(),
            (&raw const place).cast(),
            size,
        ))?;
        Ok(socket)
    }
}
