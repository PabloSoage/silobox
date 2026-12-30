//! What goes by the card: Ethernet, ARP, IPv4, ICMP, UDP and TCP, only what is needed of each.

use std::net::Ipv4Addr;

/// The addresses of the two cards.
pub const OURS: [u8; 6] = [2, 0x73, 0x69, 0x6c, 0x6f, 1];
pub const ITS: [u8; 6] = [2, 0x73, 0x69, 0x6c, 0x6f, 2];

pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const PSH: u8 = 8;
pub const ACK: u8 = 16;

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP: u8 = 1;

/// The size of what goes before the data of TCP.
pub const HEADS: usize = 14 + 20 + 20;

/// A packet of IPv4 that has come whole.
#[derive(Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    pub kind: u8,
    pub from: Ipv4Addr,
    pub to: Ipv4Addr,
    pub data: &'a [u8],
}

fn half(all: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([all[at], all[at + 1]])
}

fn word(all: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([all[at], all[at + 1], all[at + 2], all[at + 3]])
}

fn address(all: &[u8], at: usize) -> Ipv4Addr {
    word(all, at).into()
}

impl<'a> Packet<'a> {
    /// Nothing for what is of another kind, or only a part.
    pub fn read(frame: &'a [u8]) -> Option<Self> {
        let all = frame.get(14..).filter(|p| p.len() >= 20)?;
        let (head, size) = (usize::from(all[0] & 15) * 4, usize::from(half(all, 2)));
        let is_part = half(all, 6) & 0x3fff != 0;
        if half(frame, 12) != 0x0800 || all[0] >> 4 != 4 || head < 20 || is_part {
            return None;
        }
        Some(Self {
            kind: all[9],
            from: address(all, 12),
            to: address(all, 16),
            data: all.get(head..size)?,
        })
    }
}

/// What is said of a segment of TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Segment {
    pub from: u16,
    pub to: u16,
    pub number: u32,
    pub heard: u32,
    pub flags: u8,
    pub window: u16,
    /// How much of the packet is before the data.
    pub head: usize,
    /// How much its window is multiplied by, as a power of two, if it says it.
    pub scale: Option<u8>,
}

impl Segment {
    pub fn read(all: &[u8]) -> Option<Self> {
        let head = usize::from(*all.get(12)? >> 4) * 4;
        let mut options = all.get(20..head).filter(|_| all.len() >= head)?;
        let mut scale = None;
        while let [kind, rest @ ..] = options {
            options = match (kind, rest) {
                (0, _) => break,
                (1, _) => rest,
                (kind, [size, ..]) if *size >= 2 => {
                    if *kind == 3 && *size == 3 {
                        scale = rest.get(1).map(|s| (*s).min(14));
                    }
                    options.get(usize::from(*size)..).unwrap_or_default()
                }
                _ => break,
            };
        }
        Some(Self {
            from: half(all, 0),
            to: half(all, 2),
            number: word(all, 4),
            heard: word(all, 8),
            flags: all[13],
            window: half(all, 14),
            head,
            scale,
        })
    }
}

/// The sum of all, without turning it around.
fn sum(all: &[u8]) -> u16 {
    let mut total: u32 = all
        .chunks(2)
        .map(|two| u32::from(two[0]) << 8 | u32::from(*two.get(1).unwrap_or(&0)))
        .sum();
    while total >> 16 != 0 {
        total = (total & 0xffff) + (total >> 16);
    }
    total as u16
}

/// What goes before a packet of IPv4 with that much data.
fn before(kind: u8, from: Ipv4Addr, to: Ipv4Addr, size: usize) -> Vec<u8> {
    let mut all = Vec::with_capacity(HEADS);
    all.extend(ITS);
    all.extend(OURS);
    all.extend([8, 0, 0x45, 0]);
    all.extend((size as u16 + 20).to_be_bytes());
    all.extend([0, 0, 0x40, 0, 64, kind, 0, 0]);
    all.extend(from.octets());
    all.extend(to.octets());
    let sum = !sum(&all[14..]);
    all[24..26].copy_from_slice(&sum.to_be_bytes());
    all
}

/// The sum of the addresses, that the card of the machine takes as the start of the one of all: nobody has to add up the data.
fn half_sum(kind: u8, from: Ipv4Addr, to: Ipv4Addr, size: usize) -> [u8; 2] {
    let mut all = Vec::with_capacity(12);
    all.extend(from.octets());
    all.extend(to.octets());
    all.extend([0, kind]);
    all.extend((size as u16).to_be_bytes());
    sum(&all).to_be_bytes()
}

/// What goes before the data of a segment.
pub fn segment(from: Ipv4Addr, to: Ipv4Addr, one: &Segment, size: usize) -> Vec<u8> {
    // A segment that starts says how large the others can be, and its scale.
    let options: Vec<u8> = match one.scale {
        Some(scale) => {
            let [high, low] = (super::MTU - 40).to_be_bytes();
            vec![2, 4, high, low, 1, 3, 3, scale]
        }
        None => Vec::new(),
    };
    let size = 20 + options.len() + size;
    let mut all = before(TCP, from, to, size);
    all.extend(one.from.to_be_bytes());
    all.extend(one.to.to_be_bytes());
    all.extend(one.number.to_be_bytes());
    all.extend(one.heard.to_be_bytes());
    all.extend([((20 + options.len()) as u8 / 4) << 4, one.flags]);
    all.extend(one.window.to_be_bytes());
    all.extend(half_sum(TCP, from, to, size));
    all.extend([0, 0]);
    all.extend(options);
    all
}

/// A whole packet of UDP.
pub fn datagram(from: (Ipv4Addr, u16), to: (Ipv4Addr, u16), data: &[u8]) -> Vec<u8> {
    let size = 8 + data.len();
    let mut all = before(UDP, from.0, to.0, size);
    all.extend(from.1.to_be_bytes());
    all.extend(to.1.to_be_bytes());
    all.extend((size as u16).to_be_bytes());
    all.extend(half_sum(UDP, from.0, to.0, size));
    all.extend(data);
    all
}

/// A whole packet of ICMP.
pub fn message(from: Ipv4Addr, to: Ipv4Addr, what: [u8; 8], data: &[u8]) -> Vec<u8> {
    let mut all = before(ICMP, from, to, 8 + data.len());
    let at = all.len();
    all.extend(what);
    all.extend(data);
    all[at + 2..at + 4].fill(0);
    let sum = !sum(&all[at..]);
    all[at + 2..at + 4].copy_from_slice(&sum.to_be_bytes());
    all
}

/// The answer for who asks what card has an address: always this one, but for its own.
pub fn arp(frame: &[u8], own: Ipv4Addr) -> Option<Vec<u8>> {
    let asked = frame.get(14..42)?;
    if half(frame, 12) != 0x0806 || asked[..8] != [0, 1, 8, 0, 6, 4, 0, 1] {
        return None;
    }
    let (from, to) = (address(asked, 14), address(asked, 24));
    // It looks for whether somebody else has its address.
    if to == own || from.is_unspecified() {
        return None;
    }
    let mut all = Vec::with_capacity(42);
    all.extend(ITS);
    all.extend(OURS);
    all.extend([8, 6, 0, 1, 8, 0, 6, 4, 0, 2]);
    all.extend(OURS);
    all.extend(to.octets());
    all.extend(ITS);
    all.extend(from.octets());
    Some(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(172, 30, 0, 1);
    const B: Ipv4Addr = Ipv4Addr::new(172, 30, 0, 2);

    #[test]
    fn what_is_written_is_read() {
        let one = Segment {
            from: 80,
            to: 4000,
            number: 7,
            heard: 9,
            flags: SYN | ACK,
            window: 500,
            scale: Some(5),
            head: 28,
        };
        let all = segment(A, B, &one, 0);
        let packet = Packet::read(&all).unwrap();
        assert_eq!((packet.kind, packet.from, packet.to), (TCP, A, B));
        assert_eq!(Segment::read(packet.data), Some(one));
        // What is summed with its own sum is all ones.
        assert_eq!(sum(&all[14..34]), 0xffff);
        let all = datagram((A, 53), (B, 1000), b"some");
        assert_eq!(&Packet::read(&all).unwrap().data[8..], b"some");
    }

    #[test]
    fn what_is_not_whole_is_not_read() {
        let one = Segment {
            scale: Some(5),
            ..Segment::default()
        };
        let all = segment(A, B, &one, 0);
        for size in 0..all.len() {
            let packet = Packet::read(&all[..size]);
            assert!(packet.is_none(), "{size}");
        }
        let data = Packet::read(&all).unwrap().data;
        for size in 0..data.len() {
            assert!(Segment::read(&data[..size]).is_none(), "{size}");
        }
        // Options that go on for ever, or out of the head.
        let mut bad = data.to_vec();
        bad[20..28].copy_from_slice(&[9, 0, 9, 0, 9, 0, 3, 200]);
        assert!(Segment::read(&bad).is_some());
        bad[20..28].copy_from_slice(&[1, 1, 1, 1, 1, 1, 1, 3]);
        assert_eq!(Segment::read(&bad).unwrap().scale, None);
    }
}
