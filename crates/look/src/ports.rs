//! The packets of the network that are of the program, among all those of the computer.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

/// How long a packet waits for somebody to say whose it is.
const WAIT: Duration = Duration::from_secs(4);
/// How long it is believed whose a port is, before asking again.
const TRUST: Duration = Duration::from_millis(500);
/// The most bytes that wait.
const MOST: usize = 64 << 20;

pub const TCP: u8 = 6;
pub const ICMP: u8 = 1;
pub const ICMP6: u8 = 58;
pub const UDP: u8 = 17;

/// A packet, once it is known which way it goes.
struct Packet {
    time: u64,
    came: Instant,
    goes: bool,
    key: (u8, u16),
    bytes: Vec<u8>,
}

/// Who has each port, and the packets of which it is not known yet.
pub struct Ports {
    own: Vec<IpAddr>,
    owners: HashMap<(u8, u16), (bool, Instant)>,
    waiting: VecDeque<Packet>,
    held: usize,
    /// Ports of the program with some packet.
    seen: HashSet<(u8, u16)>,
    /// What the kernel says that was moved: with whom, and the bytes sent and got.
    moved: HashMap<(u8, u16, SocketAddr), (u64, u64)>,
}

/// The parts of a packet that say whose it is: the protocol, and the two sides.
fn sides(packet: &[u8]) -> Option<(u8, SocketAddr, SocketAddr)> {
    let (protocol, from, to, at) = match packet.first()? >> 4 {
        4 => {
            let ip = |at: usize| Some(Ipv4Addr::from(*packet.get(at..)?.first_chunk::<4>()?));
            // Of one that comes in parts, only the first has ports.
            let is_first = u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]) & 0x1fff == 0;
            if !is_first {
                return None;
            }
            let at = usize::from(packet[0] & 15) * 4;
            (*packet.get(9)?, ip(12)?.into(), ip(16)?.into(), at)
        }
        6 => {
            let ip = |at: usize| Some(Ipv6Addr::from(*packet.get(at..)?.first_chunk::<16>()?));
            (
                *packet.get(6)?,
                IpAddr::from(ip(8)?),
                IpAddr::from(ip(24)?),
                40,
            )
        }
        _ => return None,
    };
    let port = |at: usize| Some(u16::from_be_bytes(*packet.get(at..)?.first_chunk::<2>()?));
    let (a, b) = match protocol {
        // Those that ask whether somebody is there, and the answers, have a number instead.
        ICMP if matches!(packet.get(at)?, 0 | 8) => (port(at + 4)?, port(at + 4)?),
        ICMP6 if matches!(packet.get(at)?, 128 | 129) => (port(at + 4)?, port(at + 4)?),
        TCP | UDP => (port(at)?, port(at + 2)?),
        _ => (0, 0),
    };
    Some((protocol, SocketAddr::new(from, a), SocketAddr::new(to, b)))
}

impl Ports {
    pub fn new(own: Vec<IpAddr>) -> Self {
        Self {
            own,
            owners: HashMap::new(),
            waiting: VecDeque::new(),
            held: 0,
            seen: HashSet::new(),
            moved: HashMap::new(),
        }
    }

    /// The kernel says that a process has a port, with whom it talks and how much it moves: whether it sends it,
    /// and the bytes.
    pub fn told(
        &mut self,
        (protocol, port): (u8, u16),
        is_own: bool,
        with: Option<SocketAddr>,
        moved: Option<(bool, u64)>,
    ) {
        self.owners
            .insert((protocol, port), (is_own, Instant::now()));
        if let Some(with) = with.filter(|_| is_own && self.moved.len() < 10_000) {
            let count = self.moved.entry((protocol, port, with)).or_default();
            match moved {
                Some((true, size)) => count.0 += size,
                Some((false, size)) => count.1 += size,
                None => {}
            }
        }
    }

    /// Whether an address is of this computer.
    #[cfg(windows)]
    pub fn is_here(&self, address: IpAddr) -> bool {
        self.own.contains(&address)
    }

    /// Whether a packet goes from the computer to itself.
    #[cfg(windows)]
    pub fn stays(&self, bytes: &[u8]) -> bool {
        let sides = sides(bytes);
        sides.is_some_and(|(_, a, b)| self.own.contains(&a.ip()) && self.own.contains(&b.ip()))
    }

    /// A packet of the computer. `whose` tells whether a port is now of the program, if that can be known.
    pub fn packet(&mut self, time: u64, bytes: &[u8], whose: impl Fn(u8, u16) -> Option<bool>) {
        let Some((protocol, from, to)) = sides(bytes) else {
            return;
        };
        if !matches!(protocol, TCP | UDP | ICMP | ICMP6) || self.held > MOST {
            return;
        }
        let goes = self.own.contains(&from.ip());
        // Inside of the computer both sides are its own, and may be of the program.
        let both = goes && self.own.contains(&to.ip());
        let sides = [(goes, from.port(), true), (!goes || both, to.port(), false)];
        for (_, port, goes) in sides.into_iter().filter(|side| side.0) {
            let key = (protocol, port);
            let is_old = |(_, when): &(bool, Instant)| when.elapsed() > TRUST;
            if self.owners.get(&key).is_none_or(is_old)
                && let Some(is_own) = whose(protocol, port)
            {
                self.owners.insert(key, (is_own, Instant::now()));
            }
            // One that was of another one may be now of the program: it has to be asked again.
            if self.owners.get(&key).is_some_and(|o| !o.0 && !is_old(o)) {
                continue;
            }
            self.held += bytes.len();
            let bytes = bytes.to_vec();
            self.waiting.push_back(Packet {
                time,
                came: Instant::now(),
                goes,
                key,
                bytes,
            });
        }
    }

    /// Those that are known to be of the program, in order.
    pub fn ready(&mut self, all: bool) -> Vec<(u64, bool, Vec<u8>)> {
        let mut out = Vec::new();
        for packet in std::mem::take(&mut self.waiting) {
            match self.owners.get(&packet.key) {
                Some((true, _)) => {
                    self.held -= packet.bytes.len();
                    self.seen.insert(packet.key);
                    out.push((packet.time, packet.goes, packet.bytes));
                }
                _ if all || packet.came.elapsed() > WAIT => self.held -= packet.bytes.len(),
                _ => self.waiting.push_back(packet),
            }
        }
        out
    }

    /// Whom the program spoke with without any packet having been seen.
    pub fn unseen(&self) -> Vec<(SocketAddr, u64, u64)> {
        let all = self
            .moved
            .iter()
            .filter(|((p, port, _), _)| !self.seen.contains(&(*p, *port)));
        let mut all: Vec<_> = all
            .map(|((_, _, with), (out, back))| (*with, *out, *back))
            .collect();
        all.sort();
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_packets_of_the_program_are_kept() {
        let port = 40_000_u16;
        let mut packet = vec![0_u8; 32];
        (packet[0], packet[9]) = (0x45, UDP);
        packet[12..16].copy_from_slice(&[127, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[9, 9, 9, 9]);
        packet[20..22].copy_from_slice(&port.to_be_bytes());
        for is_own in [true, false] {
            let mut ports = Ports::new(vec![Ipv4Addr::LOCALHOST.into()]);
            ports.packet(5, &packet, |_, asked| Some(is_own && asked == port));
            #[cfg(windows)]
            assert!(!ports.stays(&packet));
            let ready = ports.ready(true);
            assert_eq!(ready.len(), usize::from(is_own));
            assert!(ready.iter().all(|(time, goes, _)| *time == 5 && *goes));
        }
    }
}
