//! Asks Linux whether somebody is there, with the sockets that it has for any user.

use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use crate::errno::Errno;
use crate::wire::Echoed;

fn last() -> Errno {
    std::io::Error::last_os_error().into()
}

fn set(socket: i32, option: i32, value: i32) {
    // SAFETY: a number, with its size.
    unsafe {
        let value = (&raw const value).cast();
        libc::setsockopt(socket, libc::IPPROTO_IP, option, value, 4)
    };
}

/// An address and its size.
fn address(ip: Ipv4Addr) -> libc::sockaddr_in {
    // SAFETY: zeros are right for a structure of numbers.
    let mut out: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    out.sin_family = libc::AF_INET as libc::sa_family_t;
    out.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
    out
}

#[repr(C, align(8))]
struct Control([u8; 256]);

/// What a message says of itself: from where, how many hops are left, and what went wrong.
struct Got {
    from: Ipv4Addr,
    hops: u8,
    /// The kind, the code, and who tells it.
    lost: Option<(u8, u8, Ipv4Addr)>,
}

/// Takes a message, or a mistake.
fn take(socket: i32, flags: i32) -> Option<Got> {
    let mut bytes = [0_u8; 64];
    let mut part = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut from = address(Ipv4Addr::UNSPECIFIED);
    let mut control = Control([0; 256]);
    // SAFETY: zeros are right for the structure, and then each part says its size.
    unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_name = (&raw mut from).cast();
        message.msg_namelen = size_of_val(&from) as u32;
        message.msg_iov = &mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.0.as_mut_ptr().cast();
        message.msg_controllen = control.0.len() as _;
        if libc::recvmsg(socket, &mut message, flags | libc::MSG_DONTWAIT) < 0 {
            return None;
        }
        let ip = |a: &libc::sockaddr_in| Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes());
        let mut got = Got {
            from: ip(&from),
            hops: 64,
            lost: None,
        };
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            let data = libc::CMSG_DATA(header);
            match ((*header).cmsg_level, (*header).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_TTL) => {
                    got.hops = data.cast::<i32>().read_unaligned() as u8;
                }
                (libc::IPPROTO_IP, libc::IP_RECVERR) => {
                    let error = data.cast::<libc::sock_extended_err>();
                    // After it there is who has told it.
                    let who = error.add(1).cast::<libc::sockaddr_in>().read_unaligned();
                    let error = error.read_unaligned();
                    if error.ee_origin == libc::SO_EE_ORIGIN_ICMP {
                        got.lost = Some((error.ee_type, error.ee_code, ip(&who)));
                    }
                }
                _ => {}
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
        Some(got)
    }
}

/// Sends an echo and waits for the answer.
pub fn echo(to: Ipv4Addr, hops: u8, data: &[u8], patience: Duration) -> Result<Echoed, Errno> {
    let kind = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC;
    // SAFETY: takes no pointers, and nobody else has the new one.
    let socket = unsafe {
        let socket = libc::socket(libc::AF_INET, kind, libc::IPPROTO_ICMP);
        if socket < 0 {
            return Err(last());
        }
        OwnedFd::from_raw_fd(socket)
    };
    let raw = socket.as_raw_fd();
    set(raw, libc::IP_TTL, hops.max(1).into());
    set(raw, libc::IP_RECVTTL, 1);
    set(raw, libc::IP_RECVERR, 1);
    // Linux puts the sum and a mark, and only gives what comes with it.
    let mut message = vec![8, 0, 0, 0, 0, 0, 0, 1];
    message.extend(data);
    let place = address(to);
    // SAFETY: the bytes and the address say their sizes.
    let sent = unsafe {
        let size = size_of_val(&place) as u32;
        let place = (&raw const place).cast();
        libc::sendto(raw, message.as_ptr().cast(), message.len(), 0, place, size)
    };
    if sent < 0 {
        return Err(last());
    }
    let until = Instant::now() + patience;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Errno::TIMEDOUT);
        }
        let mut wait = libc::pollfd {
            fd: raw,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: there is one, that can be written.
        unsafe { libc::poll(&mut wait, 1, left.as_millis() as i32 + 1) };
        if wait.revents & libc::POLLERR != 0
            && let Some(got) = take(raw, libc::MSG_ERRQUEUE)
            && let Some((kind, code, from)) = got.lost
        {
            let status = match kind {
                11 => 11_013,
                3 => 11_002 + u32::from(code.min(3)),
                _ => continue,
            };
            return Ok(Echoed {
                status,
                from: from.octets(),
                hops: got.hops,
            });
        }
        if let Some(got) = take(raw, 0) {
            return Ok(Echoed {
                status: 0,
                from: got.from.octets(),
                hops: got.hops,
            });
        }
    }
}
