//! The network interfaces that a container sees, and the two ways of asking for them: `ioctl` on
//! any socket, and netlink sockets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::Answer;
use crate::calls::{Call, Structure};
use crate::errno::Errno;
use crate::net::{HOST, INET, INET6, Net, Passed};

const UP: u32 = 0x1;
const BROADCAST: u32 = 0x2;
const LOOPBACK: u32 = 0x8;
const RUNNING: u32 = 0x40;
const MULTICAST: u32 = 0x1000;
const LOWER_UP: u32 = 0x1_0000;

struct Link {
    number: u32,
    name: &'static str,
    flags: u32,
    size: u32,
    hardware: [u8; 6],
    addresses: Vec<(IpAddr, u8)>,
}

impl Link {
    fn is_loopback(&self) -> bool {
        self.flags & LOOPBACK != 0
    }

    fn v4(&self) -> Option<(Ipv4Addr, u8)> {
        self.addresses.iter().find_map(|a| match a {
            (IpAddr::V4(ip), length) => Some((*ip, *length)),
            _ => None,
        })
    }
}

impl Net {
    fn links(&self) -> Vec<Link> {
        let mut out = vec![Link {
            number: 1,
            name: "lo",
            flags: UP | LOOPBACK | RUNNING | LOWER_UP,
            size: 65_536,
            hardware: [0; 6],
            addresses: vec![
                (Ipv4Addr::LOCALHOST.into(), 8),
                (Ipv6Addr::LOCALHOST.into(), 128),
            ],
        }];
        if !self.alone {
            let [a, b, c, d] = self.own().octets();
            out.push(Link {
                number: 2,
                name: "eth0",
                flags: UP | BROADCAST | RUNNING | MULTICAST | LOWER_UP,
                size: 1500,
                hardware: [2, 0x42, a, b, c, d],
                addresses: vec![(self.own().into(), 24)],
            });
        }
        out
    }

    /// Whether there is an interface with this number.
    pub fn has_link(&self, number: u32) -> bool {
        self.links().iter().any(|l| l.number == number)
    }

    /// What the system answers to what a program writes in a netlink socket. `port` is the number
    /// of that socket, and `sockets` whether it is for asking about the others.
    pub fn answer(&self, request: &[u8], port: u32, sockets: bool) -> Vec<Vec<u8>> {
        const ERROR: u16 = 2;
        const DONE: u16 = 3;
        /// The program wants to know that it was done.
        const ACKNOWLEDGE: u16 = 4;
        const DUMP: u16 = 0x300;
        let mut out = Vec::new();
        let mut rest = request;
        while let Some(head) = rest.first_chunk::<16>() {
            let word = |at: usize| u32::from_le_bytes([0, 1, 2, 3].map(|i| head[at + i]));
            let (size, sequence) = (word(0) as usize, word(8));
            let (kind, flags) = (word(4) as u16, (word(4) >> 16) as u16);
            if size < 16 || size > rest.len() {
                break;
            }
            let body = &rest[16..size];
            rest = &rest[size.next_multiple_of(4).min(rest.len())..];
            // In the requests that change something, these flags mean other things.
            let all = (sockets || kind & 3 == 2) && flags & DUMP != 0;
            let message = |kind: u16, flags: u16, body: &[u8]| {
                Structure::default()
                    .u32(16 + body.len() as u32)
                    .u16(kind)
                    .u16(flags)
                    .u32(sequence)
                    .u32(port)
                    .bytes(body)
                    .zeros((16 + body.len()).next_multiple_of(4))
                    .0
            };
            let found = match kind {
                20 if sockets && all => self.tell_sockets(body),
                _ if sockets => Err(Errno::NOENT),
                // RTM_GETLINK, RTM_GETADDR, RTM_GETROUTE
                18 => Ok(self.tell_links(body, all)),
                22 => Ok(self.tell_addresses(body)),
                26 if all => Ok(self.tell_routes(body)),
                26 => Ok(self.tell_route(body)),
                // Neighbours, rules and the like: there are none.
                _ if all => Ok(Vec::new()),
                // Nothing can be changed, as in the containers of others.
                16.. => Err(Errno::PERM),
                _ => Err(Errno::OPNOTSUPP),
            };
            let error = |number: i32| {
                let body = Structure::default().u32((-number).cast_unsigned());
                message(ERROR, 0, &body.bytes(head).0)
            };
            match found {
                Ok(found) if all => {
                    // Several together, as they come from the kernel.
                    let mut together = Vec::new();
                    for (kind, body) in found {
                        together.extend(message(kind, 2, &body));
                    }
                    if !together.is_empty() {
                        out.push(together);
                    }
                    out.push(message(DONE, 2, &[0; 4]));
                }
                Ok(found) => match found.first() {
                    Some((kind, body)) => {
                        out.push(message(*kind, 0, body));
                        if flags & ACKNOWLEDGE != 0 {
                            out.push(error(0));
                        }
                    }
                    None => out.push(error(Errno::NODEV.0)),
                },
                Err(number) => out.push(error(number.0)),
            }
        }
        out
    }

    fn tell_links(&self, body: &[u8], all: bool) -> Vec<(u16, Vec<u8>)> {
        const NAME: u16 = 3;
        let number = body
            .get(4..8)
            .and_then(|b| b.first_chunk())
            .map_or(0, |b| u32::from_le_bytes(*b));
        let name = attribute(body.get(16..).unwrap_or_default(), NAME);
        let wanted = |link: &Link| {
            let named = |n: &[u8]| n.strip_suffix(&[0]).unwrap_or(n) == link.name.as_bytes();
            all || link.number == number || name.is_some_and(named)
        };
        let tell = |link: Link| {
            let kind = if link.is_loopback() { 772 } else { 1 };
            let head = Structure::default()
                .u16(0)
                .u16(kind)
                .u32(link.number)
                .u32(link.flags)
                .u32(0);
            let broadcast = if link.is_loopback() {
                [0; 6]
            } else {
                [0xff; 6]
            };
            let mut body = head.0;
            put(&mut body, NAME, format!("{}\0", link.name).as_bytes());
            put(&mut body, 1, &link.hardware);
            put(&mut body, 2, &broadcast);
            put(&mut body, 4, &link.size.to_le_bytes());
            put(&mut body, 6, b"noqueue\0");
            // The length of the queue, that it is up, and how it is linked.
            put(&mut body, 13, &1000_u32.to_le_bytes());
            put(&mut body, 16, &[if link.is_loopback() { 0 } else { 6 }]);
            put(&mut body, 17, &[0]);
            // How much has gone through it. The first four are packets and bytes, each way.
            let Passed { received, sent } = if link.is_loopback() {
                Passed::default()
            } else {
                self.passed.get()
            };
            let mut counts = [0; 25];
            counts[..4].copy_from_slice(&[received[1], sent[1], received[0], sent[0]]);
            put(
                &mut body,
                7,
                &counts.map(|n| (n as u32).to_le_bytes()).concat()[..96],
            );
            put(&mut body, 23, &counts.map(u64::to_le_bytes).concat());
            (16, body)
        };
        self.links().into_iter().filter(wanted).map(tell).collect()
    }

    fn tell_addresses(&self, body: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let family = body.first().map_or(0, |&f| u16::from(f));
        let mut out = Vec::new();
        for link in self.links() {
            for &(ip, length) in &link.addresses {
                let own = if ip.is_ipv4() { INET } else { INET6 };
                if family != 0 && family != own {
                    continue;
                }
                let bytes = octets(ip);
                // For ever, and of this computer or of everywhere.
                let scope = if link.is_loopback() { 254 } else { 0 };
                let mut body = vec![own as u8, length, 0x80, scope];
                body.extend(link.number.to_le_bytes());
                put(&mut body, 1, &bytes);
                if let IpAddr::V4(ip) = ip {
                    put(&mut body, 2, &bytes);
                    if !link.is_loopback() {
                        put(&mut body, 4, &broadcast(ip, length).octets());
                    }
                    put(&mut body, 3, format!("{}\0", link.name).as_bytes());
                }
                put(&mut body, 8, &0x80_u32.to_le_bytes());
                let ever = u32::MAX.to_le_bytes();
                put(&mut body, 6, &[ever, ever, [0; 4], [0; 4]].concat());
                out.push((20, body));
            }
        }
        out
    }

    fn tell_routes(&self, body: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let family = body.first().map_or(0, |&f| u16::from(f));
        if self.alone || family == INET6 {
            return Vec::new();
        }
        let route = |length: u8, scope: u8, protocol: u8| {
            vec![
                INET as u8, length, 0, 0, 254, protocol, scope, 1, 0, 0, 0, 0,
            ]
        };
        let own = self.own().octets();
        let interface = 2_u32.to_le_bytes();
        let mut all = route(0, 0, 3);
        put(&mut all, 15, &254_u32.to_le_bytes());
        put(&mut all, 5, &HOST.octets());
        put(&mut all, 4, &interface);
        let mut near = route(24, 253, 2);
        put(&mut near, 15, &254_u32.to_le_bytes());
        put(&mut near, 1, &[own[0], own[1], own[2], 0]);
        put(&mut near, 7, &own);
        put(&mut near, 4, &interface);
        vec![(24, all), (24, near)]
    }
}

impl Net {
    /// How to get to the address that a program asks for.
    fn tell_route(&self, body: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let to = attribute(body.get(12..).unwrap_or_default(), 1).and_then(|b| b.first_chunk());
        let Some(to) = to.map(|b: &[u8; 4]| Ipv4Addr::from(*b)) else {
            return Vec::new();
        };
        let here = to.is_loopback() || to == self.own();
        if self.alone && !here || body.first() != Some(&(INET as u8)) {
            return Vec::new();
        }
        // In the table of this computer, or in the main one.
        let (table, kind) = if here { (255, 2) } else { (254, 1) };
        let mut out = vec![INET as u8, 32, 0, 0, table, 0, 0, kind, 0, 2, 0, 0];
        put(&mut out, 15, &u32::from(table).to_le_bytes());
        put(&mut out, 1, &to.octets());
        if !here && to.octets()[..3] != self.own().octets()[..3] {
            put(&mut out, 5, &HOST.octets());
        }
        put(&mut out, 4, &(if here { 1_u32 } else { 2 }).to_le_bytes());
        let from = if to.is_loopback() { to } else { self.own() };
        put(&mut out, 7, &from.octets());
        vec![(24, out)]
    }
}

fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

fn mask(length: u8) -> Ipv4Addr {
    let bits = u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0);
    Ipv4Addr::from_bits(bits)
}

fn broadcast(ip: Ipv4Addr, length: u8) -> Ipv4Addr {
    Ipv4Addr::from_bits(ip.to_bits() | !mask(length).to_bits())
}

/// Adds an attribute to a message of netlink.
fn put(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend((4 + value.len() as u16).to_le_bytes());
    out.extend(kind.to_le_bytes());
    out.extend(value);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn attribute(mut bytes: &[u8], wanted: u16) -> Option<&[u8]> {
    while let Some(&[a, b, c, d]) = bytes.first_chunk() {
        let size = usize::from(u16::from_le_bytes([a, b]));
        let value = bytes.get(4..size)?;
        if u16::from_le_bytes([c, d]) == wanted {
            return Some(value);
        }
        bytes = bytes.get(size.next_multiple_of(4)..)?;
    }
    None
}

impl Call<'_> {
    /// `ioctl` on a socket, about the interfaces.
    pub fn control_socket(&mut self, request: u32, at: u64) -> Answer {
        let links = self.net.links();
        // SIOCGIFCONF: the ones with an address, as many as there is room for.
        if request == 0x8912 {
            let room = self.memory.number(at)? as u32;
            let to = self.memory.number(at + 8)?;
            let mut out = Structure::default();
            for link in &links {
                if let Some((ip, _)) = link.v4() {
                    let start = out.0.len();
                    out = out.bytes(link.name.as_bytes()).zeros(start + 16);
                    out = out.bytes(&address(ip)).zeros(start + 40);
                }
            }
            let mut size = out.0.len();
            if to != 0 {
                size = size.min(room as usize / 40 * 40);
                self.memory.put(to, &out.0[..size])?;
            }
            return self
                .memory
                .put(at, &(size as u32).to_le_bytes())
                .map(|()| 0);
        }
        if !(0x8910..=0x8970).contains(&request) {
            return Err(Errno::NOTTY);
        }
        let asked = self.memory.read(at, 40)?.to_vec();
        // SIOCGIFNAME goes from the number to the name.
        if request == 0x8910 {
            let number = u32::from_le_bytes([16, 17, 18, 19].map(|i| asked[i]));
            let link = links.iter().find(|l| l.number == number);
            let name = link.ok_or(Errno::NODEV)?.name;
            let out = Structure::default().bytes(name.as_bytes()).zeros(16);
            return self.memory.put(at, &out.0).map(|()| 0);
        }
        let end = asked[..16].iter().position(|&b| b == 0).unwrap_or(16);
        let link = links.iter().find(|l| l.name.as_bytes() == &asked[..end]);
        let link = link.ok_or(Errno::NODEV)?;
        let (ip, length) = link.v4().ok_or(Errno::ADDRNOTAVAIL)?;
        let value = match request {
            0x8913 => (link.flags as u16).to_le_bytes().to_vec(),
            0x8915 | 0x8917 => address(ip),
            0x8919 => address(broadcast(ip, length)),
            0x891b => address(mask(length)),
            0x891d => vec![0; 4],
            0x8921 => link.size.to_le_bytes().to_vec(),
            0x8927 => {
                let kind = if link.is_loopback() { 772 } else { 1 };
                Structure::default().u16(kind).bytes(&link.hardware).0
            }
            0x8933 => link.number.to_le_bytes().to_vec(),
            0x8942 => 1000_u32.to_le_bytes().to_vec(),
            0x8970 => vec![0; 24],
            // The ones that change something.
            0x8914 | 0x8916 | 0x891a | 0x891c | 0x8922 | 0x8924 => return Err(Errno::PERM),
            _ => return Err(Errno::OPNOTSUPP),
        };
        self.memory.put(at + 16, &value).map(|()| 0)
    }
}

/// As `ioctl` tells it.
fn address(ip: Ipv4Addr) -> Vec<u8> {
    Structure::default()
        .u16(INET)
        .u16(0)
        .bytes(&ip.octets())
        .zeros(16)
        .0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interfaces_are_told() {
        let net = Net::default();
        let ask = |kind: u16| {
            let head = Structure::default().u32(17).u16(kind).u16(0x301).u32(7);
            net.answer(&head.u32(0).bytes(&[0]).0, 9, false)
        };
        let kinds = |answer: &[Vec<u8>]| {
            let mut out = Vec::new();
            for mut part in answer.iter().map(Vec::as_slice) {
                while !part.is_empty() {
                    let size = u32::from_le_bytes([0, 1, 2, 3].map(|i| part[i])) as usize;
                    out.push(part[4]);
                    part = &part[size..];
                }
            }
            out
        };
        assert_eq!(kinds(&ask(18)), [16, 16, 3]);
        assert_eq!(kinds(&ask(22)), [20, 20, 20, 3]);
        assert_eq!(kinds(&ask(26)), [24, 24, 3]);
        assert_eq!(kinds(&ask(30)), [3]);
        let mut attributes = Vec::new();
        put(&mut attributes, 1, b"abc");
        put(&mut attributes, 3, b"eth0\0");
        assert_eq!(attribute(&attributes, 3), Some(&b"eth0\0"[..]));
        assert_eq!(attribute(&attributes, 4), None);
        assert_eq!(broadcast([172, 30, 0, 9].into(), 24).octets()[3], 255);
    }
}
