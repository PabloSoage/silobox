//! What the guard asks macOS about the network.

use std::net::Ipv4Addr;
use std::time::Duration;
#[cfg(target_os = "macos")]
use std::{
    io::ErrorKind,
    net::{SocketAddr, UdpSocket},
    os::fd::FromRawFd,
    sync::atomic::{AtomicU16, Ordering},
    time::Instant,
};

use crate::errno::Errno;
use crate::near;
pub use crate::near::{Held, hold as hold_place};
use crate::net::HOST;
use crate::wire::Echoed;

/// Time to wait for an echo.
const PATIENCE: Duration = Duration::from_secs(5);

/// The servers of names that this computer uses.
pub fn name_servers() -> Vec<String> {
    let read = |path| std::fs::read_to_string(path).unwrap_or_default();
    let own = read("/etc/resolv.conf");
    // One that is only of this computer, such as that of systemd, cannot be reached from a container. It
    // leaves there the ones that it asks.
    for text in [&own, &read("/run/systemd/resolve/resolv.conf")] {
        let mut all = servers(text);
        all.retain(|server| !server.is_loopback());
        if !all.is_empty() {
            return all.iter().map(ToString::to_string).collect();
        }
    }
    match servers(&own)[..] {
        [] => Vec::new(),
        _ => vec![HOST.to_string()],
    }
}

fn servers(text: &str) -> Vec<std::net::IpAddr> {
    let all = text.lines().filter_map(|l| l.strip_prefix("nameserver"));
    all.filter_map(|server| server.trim().parse().ok())
        .collect()
}

#[cfg(target_os = "macos")]
/// The sum that messages have, for whoever gets them to know that they are right.
fn sum(bytes: &[u8]) -> u16 {
    let words = bytes
        .chunks(2)
        .map(|w| u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0)));
    let mut all: u32 = words.sum();
    while all >> 16 != 0 {
        all = (all & 0xffff) + (all >> 16);
    }
    !(all as u16)
}

/// Sends an echo and waits for the answer.
pub fn echo(to: Ipv4Addr, hops: u8, data: &[u8]) -> Result<Echoed, Errno> {
    if near::of(to.into()).is_some() {
        // The guard has seen that it is there.
        return Ok(Echoed {
            status: 0,
            from: to.octets(),
            hops: 64,
        });
    }
    #[cfg(target_os = "linux")]
    return crate::ping::echo(to, hops, data, PATIENCE);
    #[cfg(target_os = "macos")]
    ask(to, hops, data)
}

#[cfg(target_os = "macos")]
fn ask(to: Ipv4Addr, hops: u8, data: &[u8]) -> Result<Echoed, Errno> {
    static LAST: AtomicU16 = AtomicU16::new(0);
    // Only the ones of this program are told from others by it.
    let mark = [
        (std::process::id() as u16).to_be_bytes(),
        LAST.fetch_add(1, Ordering::Relaxed).to_be_bytes(),
    ]
    .concat();
    // SAFETY: takes no pointers, and nobody else has the new one. It is not one of UDP, but it is
    // used in the same way.
    let socket = unsafe {
        let socket = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP);
        if socket < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        UdpSocket::from_raw_fd(socket)
    };
    socket.set_ttl(hops.max(1).into())?;
    let mut message = vec![8, 0, 0, 0];
    message.extend(&mark);
    message.extend(data);
    let check = sum(&message).to_be_bytes();
    message[2..4].copy_from_slice(&check);
    socket.send_to(&message, (to, 0))?;
    let until = Instant::now() + PATIENCE;
    let mut buffer = vec![0; 64 << 10];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Errno::TIMEDOUT);
        }
        socket.set_read_timeout(Some(left))?;
        let (size, from) = match socket.recv_from(&mut buffer) {
            Ok(got) => got,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => return Err(e.into()),
        };
        let packet = &buffer[..size];
        // It comes with the header of the network.
        let header = usize::from(packet.first().copied().unwrap_or(0) & 15) * 4;
        let (Some(&hops), Some(inside)) = (packet.get(8), packet.get(header..)) else {
            continue;
        };
        let SocketAddr::V4(from) = from else { continue };
        let status = match *inside {
            [0, _, _, _, a, b, c, d, ..] if [a, b, c, d] == *mark => 0,
            // With the start of what was sent.
            [kind @ (3 | 11), code, ..] => {
                let lost = inside.get(8..).unwrap_or_default();
                let header = usize::from(lost.first().copied().unwrap_or(0) & 15) * 4;
                if lost.get(header + 4..header + 8) != Some(&mark[..]) {
                    continue;
                }
                match kind {
                    11 => 11_013,
                    _ => 11_002 + u32::from(code.min(3)),
                }
            }
            _ => continue,
        };
        return Ok(Echoed {
            status,
            from: from.ip().octets(),
            hops,
        });
    }
}
