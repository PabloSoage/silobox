//! Where other containers find the ports of this one.
//!
//! Each container has an address of its own of this computer, 127.30.0.N, but Windows gives what goes
//! there to any program that listens at all addresses, if nobody has that port at that one. So a
//! container would reach the services of this computer through the address of another, also from
//! networks that are closed; and who has a port here for all addresses, or for itself alone, would
//! leave a container without it. So nobody goes to a port without asking first: a thread of each
//! container answers where each of its ports is, which may be another number, or that there is none.

use std::collections::HashMap;
use std::io::{Error, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::net::{HOST, from_windows, to_windows};
use crate::shared::kernel;

/// Where each one answers. Nothing else of this computer uses it: it is older than most.
const DOOR: u16 = 2;
/// How each message begins.
const MARK: [u8; 4] = *b"SbDr";
/// The mark, the number of the question, what is asked and a port.
const SIZE: usize = 4 + 8 + 1 + 2;
/// The most to wait for an answer. One that is not there is known at once.
const PATIENCE: Duration = Duration::from_millis(500);
/// How long what others have answered about packets is good for.
const FRESH: Duration = Duration::from_secs(1);

/// What is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    /// Where connections to a port go.
    Stream,
    /// Where packets to a port go.
    Packets,
    /// From which port are the packets that come from one of this computer.
    From,
}

/// The ports of this container, and those of this computer where they are.
static OWN: Mutex<Vec<(Kind, u16, u16)>> = Mutex::new(Vec::new());

fn own() -> MutexGuard<'static, Vec<(Kind, u16, u16)>> {
    OWN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Tells where a port is from now on.
pub fn open(kind: Kind, port: u16, real: u16) {
    own().push((kind, port, real));
}

/// Nobody has to come any more to one that was in that port of this computer.
pub fn close(kind: Kind, real: u16) {
    own().retain(|d| (d.0, d.2) != (kind, real));
}

/// The address for this computer of another container, if it is of one.
pub fn of(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let ip = from_windows(ip);
            (ip != HOST && to_windows(ip) != ip).then(|| to_windows(ip))
        }
        IpAddr::V6(_) => None,
    }
}

fn answer(kind: u8, port: u16) -> u16 {
    let own = own();
    let mut all = own.iter();
    let found = match kind {
        0 | 1 => all.rfind(|d| (d.0 as u8, d.1) == (kind, port)).map(|d| d.2),
        2 => all
            .rfind(|d| (d.0, d.2) == (Kind::Packets, port))
            .map(|d| d.1),
        _ => None,
    };
    found.unwrap_or(0)
}

/// Starts answering to the others, for as long as this process is there.
pub fn start(own: Ipv4Addr) -> std::io::Result<()> {
    let socket = UdpSocket::bind((to_windows(own), DOOR))?;
    std::thread::spawn(move || {
        let mut message = [0; SIZE + 1];
        loop {
            // It fails if one that asked is gone.
            let Ok((SIZE, from)) = socket.recv_from(&mut message) else {
                continue;
            };
            if message[..4] != MARK || kernel(|k| k.net.refuses(from_windows_too(from.ip()))) {
                continue;
            }
            let port = u16::from_be_bytes([message[13], message[14]]);
            let port = answer(message[12], port).to_be_bytes();
            message[13..SIZE].copy_from_slice(&port);
            let _ = socket.send_to(&message[..SIZE], from);
        }
    });
    Ok(())
}

fn from_windows_too(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(ip) => from_windows(ip).into(),
        six => six,
    }
}

/// Asks another container. `None` if it has no such port, or it is not there.
pub fn find(own: Ipv4Addr, whose: Ipv4Addr, kind: Kind, port: u16) -> Option<u16> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let ask = || -> std::io::Result<u16> {
        let number = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let socket = UdpSocket::bind((to_windows(own), 0))?;
        // From now on it only takes what comes from there.
        socket.connect((whose, DOOR))?;
        socket.set_read_timeout(Some(PATIENCE))?;
        let mut message = [0; SIZE];
        message[..4].copy_from_slice(&MARK);
        message[4..12].copy_from_slice(&number);
        message[12] = kind as u8;
        message[13..].copy_from_slice(&port.to_be_bytes());
        socket.send(&message)?;
        let mut got = [0; SIZE + 1];
        let size = socket.recv(&mut got)?;
        if size != SIZE || got[..13] != message[..13] {
            return Err(Error::from(ErrorKind::InvalidData));
        }
        Ok(u16::from_be_bytes([got[13], got[14]]))
    };
    ask().ok().filter(|&port| port != 0)
}

/// What others have answered about packets, to not ask for each of them.
#[derive(Default)]
pub struct Known(HashMap<(Kind, Ipv4Addr, u16), (Option<u16>, Instant)>);

impl Known {
    /// Changes the port of an address of another container for that of this computer, or the other way
    /// round if it is [`Kind::From`]. `None` if there is none.
    pub fn change(&mut self, own: Ipv4Addr, kind: Kind, at: SocketAddr) -> Option<SocketAddr> {
        /// More than any program talks to at once.
        const MOST: usize = 4096;
        let Some(whose) = of(at.ip()) else {
            return Some(at);
        };
        let now = Instant::now();
        let is_fresh = |known: &(Option<u16>, Instant)| now - known.1 < FRESH;
        let which = (kind, whose, at.port());
        let port = match self.0.get(&which).filter(|k| is_fresh(k)) {
            Some(known) => known.0,
            None => {
                if self.0.len() >= MOST {
                    self.0.retain(|_, known| is_fresh(known));
                }
                if self.0.len() >= MOST {
                    self.0.clear();
                }
                let port = find(own, whose, kind, at.port());
                self.0.insert(which, (port, Instant::now()));
                port
            }
        };
        port.map(|port| SocketAddr::new(at.ip(), port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_found_by_who_asks() {
        open(Kind::Stream, 80, 50_001);
        open(Kind::Packets, 53, 50_002);
        open(Kind::Packets, 40_000, 40_000);
        assert_eq!(
            (answer(0, 80), answer(1, 53), answer(2, 50_002)),
            (50_001, 50_002, 53)
        );
        // Each kind has its own, and what nobody has is nowhere.
        assert_eq!((answer(1, 80), answer(0, 53), answer(2, 53)), (0, 0, 0));
        assert_eq!((answer(0, 445), answer(7, 80)), (0, 0));
        close(Kind::Packets, 50_002);
        assert_eq!((answer(1, 53), answer(1, 40_000)), (0, 40_000));
    }

    #[test]
    fn only_containers_have_a_door() {
        let ip = |text: &str| of(text.parse().unwrap());
        let there = Some(Ipv4Addr::new(127, 30, 0, 9));
        assert_eq!((ip("172.30.0.9"), ip("127.30.0.9")), (there, there));
        assert_eq!(ip("::ffff:172.30.0.9"), there);
        assert_eq!(
            (ip("172.30.0.1"), ip("127.0.0.1"), ip("1.1.1.1")),
            (None, None, None)
        );
    }
}
