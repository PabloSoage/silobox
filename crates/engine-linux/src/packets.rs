//! The packets of the network of a container, for those who look at them.
//!
//! There are none: what programs send goes from one memory to another, or to a socket of Windows.
//! When somebody looks, they are made from what goes through each socket, with the addresses that
//! the container sees. So they have the data, its order and its time, but nothing gets lost, and
//! nobody tells that it has received something but with the next data.

use std::cell::RefCell;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::{Rc, Weak};
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::calls::Structure;
use crate::data::{Data, Pages};
use crate::errno::Errno;
use crate::kernel::Key;
use crate::net::HOST;
use crate::pipe::{Address, Common, Pipe, key};
use crate::shared;

/// The family of the sockets that see packets.
pub const LINK: u16 = 17;
const FOUR: u16 = 0x0800;
const SIX: u16 = 0x86dd;
const ETHERNET: usize = 14;

const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const PSH: u8 = 8;
const ACK: u8 = 16;

/// Those who look, and what is needed to make packets for them.
#[derive(Debug, Default)]
pub struct Taps {
    list: Vec<Weak<RefCell<Tap>>>,
    /// The address of the container.
    pub own: Option<Ipv4Addr>,
    /// Of the last packet.
    number: u16,
}

impl Taps {
    /// Whether somebody looks.
    pub fn any(&self) -> bool {
        !self.list.is_empty()
    }

    /// Adds one.
    pub fn add(&mut self, tap: &Common<Tap>) {
        self.list.push(Rc::downgrade(tap));
    }

    fn is_inside(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_loopback() || ip.is_unspecified() || self.own.is_some_and(|own| ip == own)
    }
}

/// Somebody who looks at packets.
#[derive(Debug)]
pub struct Tap {
    /// Without what goes before the address of the network.
    pub bare: bool,
    /// Only the ones of this interface, or 0 for all.
    pub interface: u32,
    /// Only the ones of this protocol: 3 for all, and 0 for none.
    pub protocol: u16,
    /// With the time before each one, in microseconds.
    pub timed: bool,
    /// Only those that come.
    pub only_in: bool,
    filter: Option<Vec<Step>>,
    ring: Option<Ring>,
    /// Room to leave before each packet of the ring.
    reserve: u32,
    seen: u32,
    dropped: u32,
    output: Common<Pipe>,
}

/// Memory of a program where packets are left: `TPACKET_V2`.
#[derive(Debug)]
struct Ring {
    pages: Rc<Pages>,
    block: u32,
    frame: u32,
    count: u32,
    next: u32,
}

impl Ring {
    fn place(&self, frame: u32) -> u64 {
        let each = self.block / self.frame;
        u64::from(frame / each) * u64::from(self.block) + u64::from(frame % each * self.frame)
    }

    fn is_free(&self, frame: u32) -> bool {
        self.pages.word(self.place(frame)).load(Ordering::Acquire) == 0
    }
}

/// A packet, as it goes through an interface.
struct Seen<'a> {
    frame: &'a [u8],
    protocol: u16,
    interface: u32,
    goes: bool,
}

impl Seen<'_> {
    /// `sockaddr_ll`
    fn address(&self) -> [u8; 20] {
        let kind: u16 = if self.interface == 1 { 772 } else { 1 };
        let mut out = [0; 20];
        out[..2].copy_from_slice(&LINK.to_le_bytes());
        out[2..4].copy_from_slice(&self.protocol.to_be_bytes());
        out[4..8].copy_from_slice(&self.interface.to_le_bytes());
        out[8..10].copy_from_slice(&kind.to_le_bytes());
        out[10] = if self.goes { 4 } else { 0 };
        out[11] = 6;
        out[12..18].copy_from_slice(&self.frame[6..12]);
        out
    }
}

impl Tap {
    /// One that leaves the packets here.
    pub fn new(output: Common<Pipe>, bare: bool, protocol: u16) -> Self {
        Self {
            bare,
            interface: 0,
            protocol,
            timed: false,
            only_in: false,
            filter: None,
            ring: None,
            reserve: 0,
            seen: 0,
            dropped: 0,
            output,
        }
    }

    fn see(&mut self, packet: &Seen, time: Duration) -> Option<Key> {
        if self.interface != 0 && self.interface != packet.interface
            || self.protocol != 3 && self.protocol != packet.protocol
            || self.only_in && packet.goes
        {
            return None;
        }
        let bytes = &packet.frame[if self.bare { ETHERNET } else { 0 }..];
        let size = match &self.filter {
            Some(steps) => run(steps, bytes, packet).min(bytes.len()),
            None => bytes.len(),
        };
        if size == 0 {
            return None;
        }
        self.seen = self.seen.wrapping_add(1);
        let given = match &mut self.ring {
            None => {
                let from = Address::Link(packet.address());
                let mut output = self.output.borrow_mut();
                if self.timed {
                    let time = (time.as_micros() as u64).to_le_bytes();
                    let all = [&time, &bytes[..size]].concat();
                    output.give(&all, from, Vec::new()).is_ok()
                } else {
                    output.give(&bytes[..size], from, Vec::new()).is_ok()
                }
            }
            Some(ring) => {
                let free = ring.is_free(ring.next);
                if free {
                    let before = if self.bare { 0 } else { ETHERNET };
                    // After what tells how it is, aligned to 16, and before it what they asked for.
                    let network = 80 + self.reserve;
                    let start = network - before as u32;
                    let size = size.min(ring.frame.saturating_sub(start) as usize);
                    let at = ring.place(ring.next);
                    let head = Structure::default()
                        .u32(bytes.len() as u32)
                        .u32(size as u32)
                        .u16(start as u16)
                        .u16(network as u16)
                        .u32(time.as_secs() as u32)
                        .u32(time.subsec_nanos())
                        .zeros(28)
                        .bytes(&packet.address());
                    ring.pages.put(at + 4, &head.0);
                    ring.pages.put(at + u64::from(start), &bytes[..size]);
                    // The program looks at this without asking: it has to be the last.
                    ring.pages.word(at).store(1, Ordering::Release);
                    ring.next = (ring.next + 1) % ring.count;
                    self.output.borrow_mut().changes += 1;
                }
                free
            }
        };
        if !given {
            self.dropped = self.dropped.wrapping_add(1);
        }
        given.then(|| key(&self.output))
    }

    /// Whether there is something in the ring, if there is a ring.
    pub fn has_some(&self) -> Option<bool> {
        let ring = self.ring.as_ref()?;
        let last = (ring.next + ring.count - 1) % ring.count;
        Some(!ring.is_free(last))
    }

    /// Where packets are left without a ring.
    pub fn output(&self) -> Common<Pipe> {
        self.output.clone()
    }

    /// The memory of the ring.
    pub fn pages(&self) -> Option<Rc<Pages>> {
        self.ring.as_ref().map(|r| r.pages.clone())
    }

    /// `PACKET_RX_RING`, with the numbers that come: how large the blocks are, how many, and the
    /// same of the frames.
    pub fn set_ring(&mut self, numbers: [u32; 4]) -> Result<(), Errno> {
        let [block, blocks, frame, count] = numbers;
        if blocks == 0 {
            self.ring = None;
            return Ok(());
        }
        let good = block > 0
            && block.is_multiple_of(4096)
            && frame.is_multiple_of(16)
            && frame > 80 + self.reserve
            && frame <= block
            && u64::from(block / frame.max(1)) * u64::from(blocks) == u64::from(count);
        if !good {
            return Err(Errno::INVAL);
        }
        if self.ring.is_some() {
            return Err(Errno::BUSY);
        }
        let size = u64::from(block) * u64::from(blocks);
        if size > 1 << 30 {
            return Err(Errno::NOMEM);
        }
        self.ring = Some(Ring {
            pages: Data::default().share(size)?,
            block,
            frame,
            count,
            next: 0,
        });
        Ok(())
    }

    /// `PACKET_RESERVE`
    pub fn set_reserve(&mut self, size: u32) -> Result<(), Errno> {
        if self.ring.is_some() {
            return Err(Errno::BUSY);
        }
        if size > 4096 {
            return Err(Errno::INVAL);
        }
        self.reserve = size.next_multiple_of(16);
        Ok(())
    }

    /// `PACKET_STATISTICS`: what has come, and what of it did not fit, since the last time.
    pub fn counts(&mut self) -> [u32; 2] {
        [
            std::mem::take(&mut self.seen),
            std::mem::take(&mut self.dropped),
        ]
    }

    /// Only lets through what a program for `SO_ATTACH_FILTER` says.
    pub fn set_filter(&mut self, program: Option<&[u8]>) -> Result<(), Errno> {
        let Some(program) = program else {
            self.filter = None;
            return Ok(());
        };
        let steps: Vec<_> = program
            .as_chunks()
            .0
            .iter()
            .map(|&[a, b, yes, no, c, d, e, f]| Step {
                code: u16::from_le_bytes([a, b]),
                yes,
                no,
                value: u32::from_le_bytes([c, d, e, f]),
            })
            .collect();
        // The last always gives an answer, so none goes past it.
        if !steps.last().is_some_and(|s| s.code & 7 == 6) {
            return Err(Errno::INVAL);
        }
        self.filter = Some(steps);
        Ok(())
    }
}

/// An instruction of a filter.
#[derive(Debug)]
struct Step {
    code: u16,
    yes: u8,
    no: u8,
    value: u32,
}

/// How many bytes of a packet a filter wants. They only go forward, so they end.
fn run(steps: &[Step], bytes: &[u8], packet: &Seen) -> usize {
    let (mut a, mut x, mut memory, mut at) = (0_u32, 0_u32, [0_u32; 16], 0);
    // Reading past the end lets nothing through.
    let load = |code: u16, place: u32| -> Option<u32> {
        // What is not in the packet is at places that no packet has.
        if place >= 0xffff_f000 {
            return Some(match place - 0xffff_f000 {
                0 => packet.protocol.into(),
                4 => {
                    if packet.goes {
                        4
                    } else {
                        0
                    }
                }
                8 => packet.interface,
                _ => 0,
            });
        }
        let part = bytes.get(place as usize..)?;
        Some(match code & 0x18 {
            0 => u32::from_be_bytes(*part.first_chunk()?),
            8 => u16::from_be_bytes(*part.first_chunk()?).into(),
            _ => (*part.first()?).into(),
        })
    };
    while let Some(step) = steps.get(at) {
        at += 1;
        let k = step.value;
        let code = step.code;
        let other = if code & 8 == 0 { k } else { x };
        match code & 7 {
            kind @ (0 | 1) => {
                let value = match code & 0xe0 {
                    0 => Some(k),
                    0x20 => load(code, k),
                    0x40 => load(code, k.wrapping_add(x)),
                    0x60 => memory.get(k as usize).copied(),
                    0x80 => Some(bytes.len() as u32),
                    // The length of the header of the network.
                    0xa0 => bytes.get(k as usize).map(|b| u32::from(b & 15) * 4),
                    _ => None,
                };
                let Some(value) = value else { return 0 };
                *(if kind == 0 { &mut a } else { &mut x }) = value;
            }
            kind @ (2 | 3) => {
                let Some(place) = memory.get_mut(k as usize) else {
                    return 0;
                };
                *place = if kind == 2 { a } else { x };
            }
            4 => {
                a = match code & 0xf0 {
                    0 => a.wrapping_add(other),
                    0x10 => a.wrapping_sub(other),
                    0x20 => a.wrapping_mul(other),
                    0x30 if other == 0 => return 0,
                    0x30 => a / other,
                    0x40 => a | other,
                    0x50 => a & other,
                    0x60 => a.checked_shl(other).unwrap_or(0),
                    0x70 => a.checked_shr(other).unwrap_or(0),
                    0x80 => a.wrapping_neg(),
                    0x90 if other == 0 => return 0,
                    0x90 => a % other,
                    0xa0 => a ^ other,
                    _ => return 0,
                };
            }
            5 => {
                let jump = match code & 0xf0 {
                    0 => k as usize,
                    test => {
                        let yes = match test {
                            0x10 => a == other,
                            0x20 => a > other,
                            0x30 => a >= other,
                            _ => a & other != 0,
                        };
                        usize::from(if yes { step.yes } else { step.no })
                    }
                };
                at += jump;
            }
            6 => return if code & 0x18 == 0x10 { a } else { k } as usize,
            _ if code & 0xf8 == 0 => x = a,
            _ => a = x,
        }
    }
    0
}

/// The two ends of what a socket sends and gets.
#[derive(Debug, Clone, Copy)]
pub struct Flow {
    /// Its address.
    pub local: SocketAddr,
    /// The one of the other.
    pub remote: SocketAddr,
}

/// Where each direction of a connection is.
#[derive(Debug, Clone, Copy, Default)]
pub struct Numbers {
    /// Bytes sent before.
    pub sent: u64,
    /// Bytes that have come.
    pub got: u64,
}

impl Flow {
    fn back(self) -> Self {
        Self {
            local: self.remote,
            remote: self.local,
        }
    }

    /// Shows a piece of a connection.
    fn piece(self, goes: bool, flags: u8, sent: u32, got: u32, bytes: &[u8], wakes: &mut Vec<Key>) {
        let six = self.has_six();
        self.show(goes, wakes, |interface, frames| {
            // As much as fits, so that programs with room for one of those have all of it.
            let most = match (interface, six) {
                (1, _) => 0xffff - 60,
                (_, false) => 1460,
                _ => 1440,
            };
            let count = bytes.len().div_ceil(most).max(1);
            for i in 0..count {
                let part = &bytes[i * most..bytes.len().min((i + 1) * most)];
                let last = if i + 1 == count {
                    flags
                } else {
                    flags & !(PSH | FIN)
                };
                let (from, to) = if goes {
                    (self.local, self.remote)
                } else {
                    (self.remote, self.local)
                };
                let mut out = Vec::with_capacity(20 + part.len());
                out.extend(from.port().to_be_bytes());
                out.extend(to.port().to_be_bytes());
                out.extend(sent.wrapping_add((i * most) as u32).to_be_bytes());
                out.extend(if flags & ACK == 0 { 0 } else { got }.to_be_bytes());
                let words = if flags & SYN == 0 { 5 } else { 6 };
                out.extend([words << 4, last, 0xff, 0xff, 0, 0, 0, 0]);
                if flags & SYN != 0 {
                    // The most that a packet has.
                    out.extend([2, 4]);
                    out.extend((most as u16).to_be_bytes());
                }
                out.extend(part);
                frames.push((6, 16, out));
            }
        });
    }

    /// Data of a connection.
    pub fn data(self, goes: bool, numbers: Numbers, bytes: &[u8], wakes: &mut Vec<Key>) {
        let (sent, got) = (after(numbers.sent), after(numbers.got));
        self.piece(goes, PSH | ACK, sent, got, bytes, wakes);
    }

    /// Somebody asks for a connection.
    pub fn asks(self, goes: bool, wakes: &mut Vec<Key>) {
        self.piece(goes, SYN, 0, 0, &[], wakes);
    }

    /// The answer to that, which goes the other way: whether it is accepted.
    pub fn answers(self, goes: bool, good: bool, wakes: &mut Vec<Key>) {
        if good {
            self.other(!goes, SYN | ACK, 0, 1, wakes);
            self.piece(goes, ACK, 1, 1, &[], wakes);
        } else {
            self.other(!goes, RST | ACK, 0, 1, wakes);
        }
    }

    /// Something that goes the other way. Inside, everything goes from somebody.
    fn other(self, goes: bool, flags: u8, sent: u32, got: u32, wakes: &mut Vec<Key>) {
        if shared::taps().is_inside(self.remote.ip()) {
            self.back().piece(true, flags, sent, got, &[], wakes);
        } else {
            self.piece(goes, flags, sent, got, &[], wakes);
        }
    }

    /// One of the ends sends nothing else, or breaks the connection.
    pub fn ends(self, goes: bool, broken: bool, numbers: Numbers, wakes: &mut Vec<Key>) {
        let flags = if broken { RST } else { FIN } | ACK;
        let (sent, got) = (after(numbers.sent), after(numbers.got));
        self.piece(goes, flags, sent, got, &[], wakes);
    }

    /// A packet without a connection.
    pub fn packet(self, goes: bool, bytes: &[u8], wakes: &mut Vec<Key>) {
        self.show(goes, wakes, |_, frames| {
            let (from, to) = if goes {
                (self.local, self.remote)
            } else {
                (self.remote, self.local)
            };
            let mut out = Vec::with_capacity(8 + bytes.len());
            out.extend(from.port().to_be_bytes());
            out.extend(to.port().to_be_bytes());
            out.extend((8 + bytes.len() as u16).to_be_bytes());
            out.extend([0; 2]);
            out.extend(bytes);
            frames.push((17, 6, out));
        });
    }

    /// A message of ICMP.
    pub fn echo(self, goes: bool, bytes: &[u8], wakes: &mut Vec<Key>) {
        self.show(goes, wakes, |_, frames| {
            let mut bytes = bytes.to_vec();
            bytes[2..4].fill(0);
            frames.push((1, 2, bytes));
        });
    }

    fn has_six(&self) -> bool {
        let six = |a: SocketAddr| a.ip().to_canonical().is_ipv6();
        six(self.local) || six(self.remote)
    }

    /// Shows what `make` makes: the number of its protocol, where its sum goes, and its bytes.
    fn show(
        mut self,
        goes: bool,
        wakes: &mut Vec<Key>,
        make: impl FnOnce(u32, &mut Vec<(u8, usize, Vec<u8>)>),
    ) {
        let taps = shared::taps();
        taps.list.retain(|t| t.strong_count() > 0);
        if !taps.any() {
            return;
        }
        let inside = taps.is_inside(self.remote.ip());
        let own = taps.own.unwrap_or(Ipv4Addr::LOCALHOST);
        if self.remote.ip().to_canonical().is_unspecified() {
            self.remote.set_ip(Ipv4Addr::LOCALHOST.into());
        }
        if self.local.ip().to_canonical().is_unspecified() {
            let same = if inside { self.remote.ip() } else { own.into() };
            self.local.set_ip(same);
        }
        let interface = if inside { 1 } else { 2 };
        let six = self.has_six();
        let hardware = |ip: IpAddr| match ip.to_canonical() {
            _ if inside => [0; 6],
            IpAddr::V4(ip) if ip.octets()[..3] == own.octets()[..3] => of(ip),
            _ => of(HOST),
        };
        let mut addresses = [
            (self.local.ip(), hardware(own.into())),
            (self.remote.ip(), hardware(self.remote.ip())),
        ];
        if !goes {
            addresses.reverse();
        }
        let [(from, from_hardware), (to, to_hardware)] = addresses;
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut parts = Vec::new();
        make(interface, &mut parts);
        for (kind, sum_at, mut body) in parts {
            let protocol = if six { SIX } else { FOUR };
            let mut frame = Vec::with_capacity(ETHERNET + 40 + body.len());
            frame.extend(to_hardware);
            frame.extend(from_hardware);
            frame.extend(protocol.to_be_bytes());
            taps.number = taps.number.wrapping_add(1);
            let ends = head(&mut frame, (from, to), six, (kind, 64), &body, taps.number);
            let start = match kind {
                1 => 0,
                _ => add(u32::from(kind) + body.len() as u32, &ends),
            };
            let start = add(start, &body);
            let sum = match fold(start) {
                // 0 is for those without one.
                0 if kind == 17 => 0xffff,
                sum => sum,
            };
            body[sum_at..sum_at + 2].copy_from_slice(&sum.to_be_bytes());
            frame.extend(body);
            let seen = Seen {
                frame: &frame,
                protocol,
                interface,
                goes: goes && !inside,
            };
            for tap in taps.list.iter().filter_map(Weak::upgrade) {
                if let Some(key) = tap.borrow_mut().see(&seen, time)
                    && !wakes.contains(&key)
                {
                    wakes.push(key);
                }
            }
        }
    }
}

/// The address of the hardware of a container.
fn of(ip: Ipv4Addr) -> [u8; 6] {
    let [a, b, c, d] = ip.octets();
    [2, 0x42, a, b, c, d]
}

/// The number of the byte that goes after these, as the first packet takes one.
fn after(bytes: u64) -> u32 {
    (bytes as u32).wrapping_add(1)
}

/// A message of ICMP like `bytes`, but of another kind.
pub fn message(kind: [u8; 2], bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[..4].copy_from_slice(&[kind[0], kind[1], 0, 0]);
    let sum = fold(add(0, &out));
    out[2..4].copy_from_slice(&sum.to_be_bytes());
    out
}

/// The same with the header of the network.
pub fn whole(from: Ipv4Addr, to: Ipv4Addr, hops: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + bytes.len());
    let ends = (from.into(), to.into());
    head(&mut out, ends, false, (1, hops), bytes, 0);
    out.extend(bytes);
    out
}

/// Adds the header of the network. Returns the addresses as they are there.
fn head(
    out: &mut Vec<u8>,
    (from, to): (IpAddr, IpAddr),
    six: bool,
    (kind, hops): (u8, u8),
    body: &[u8],
    number: u16,
) -> Vec<u8> {
    let start = out.len();
    let wide = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => ip.octets(),
    };
    if six {
        let ends = [wide(from), wide(to)].concat();
        out.extend([0x60, 0, 0, 0]);
        out.extend((body.len() as u16).to_be_bytes());
        out.extend([kind, hops]);
        out.extend(&ends);
        return ends;
    }
    let ends = [&wide(from)[12..], &wide(to)[12..]].concat();
    out.extend([0x45, 0]);
    out.extend((20 + body.len() as u16).to_be_bytes());
    out.extend(number.to_be_bytes());
    // Not to be cut.
    out.extend([0x40, 0, hops, kind, 0, 0]);
    out.extend(&ends);
    let sum = fold(add(0, &out[start..]));
    out[start + 10..start + 12].copy_from_slice(&sum.to_be_bytes());
    ends
}

fn add(sum: u32, bytes: &[u8]) -> u32 {
    let (pairs, rest) = bytes.as_chunks();
    let all: u32 = pairs
        .iter()
        .map(|b| u32::from(u16::from_be_bytes(*b)))
        .sum();
    let last = rest.first().map_or(0, |&b| u32::from(b) << 8);
    let sum = sum + all + last;
    (sum & 0xffff) + (sum >> 16)
}

fn fold(sum: u32) -> u16 {
    let sum = (sum & 0xffff) + (sum >> 16);
    !((sum & 0xffff) + (sum >> 16)) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(frame: &[u8]) -> Seen<'_> {
        Seen {
            frame,
            protocol: FOUR,
            interface: 2,
            goes: true,
        }
    }

    #[test]
    fn sums_are_the_ones_of_the_protocol() {
        let mut out = Vec::new();
        let ends = ([10, 0, 0, 1].into(), [10, 0, 0, 2].into());
        assert_eq!(head(&mut out, ends, false, (6, 64), &[0; 20], 1).len(), 8);
        // With its sum in it, all adds up to nothing.
        assert_eq!((out.len(), fold(add(0, &out))), (20, 0));
        assert_eq!(fold(add(0, &[1])), !0x100);
    }

    #[test]
    fn filters_choose() {
        // What `tcpdump -dd ip and tcp port 80` starts with: the protocol, and a byte.
        let program = [
            (0x28, 0, 0, 12),
            (0x15, 0, 3, 0x800),
            (0x30, 0, 0, 23),
            (0x15, 0, 1, 6),
            (0x6, 0, 0, 100),
            (0x6, 0, 0, 0),
        ];
        let bytes: Vec<u8> = program
            .iter()
            .flat_map(|&(code, yes, no, value): &(u16, u8, u8, u32)| {
                let head = Structure::default().u16(code).bytes(&[yes, no]);
                head.u32(value).0
            })
            .collect();
        let mut tap = Tap::new(crate::pipe::common(Pipe::new(100, true)), false, 3);
        assert!(tap.set_filter(Some(&bytes[..8])).is_err());
        tap.set_filter(Some(&bytes)).unwrap();
        let steps = tap.filter.unwrap();
        let mut frame = [0; 60];
        frame[12..14].copy_from_slice(&FOUR.to_be_bytes());
        assert_eq!(run(&steps, &frame, &seen(&frame)), 0);
        frame[23] = 6;
        assert_eq!(run(&steps, &frame, &seen(&frame)), 100);
        // Too short.
        assert_eq!(run(&steps, &frame[..20], &seen(&frame)), 0);
    }

    #[test]
    fn who_looks_gets_what_it_asked_for() {
        let pipe = crate::pipe::common(Pipe::new(1000, true));
        let mut tap = Tap::new(pipe.clone(), true, 3);
        tap.interface = 1;
        let frame = [7; 30];
        assert!(tap.see(&seen(&frame), Duration::ZERO).is_none());
        tap.interface = 2;
        assert!(tap.see(&seen(&frame), Duration::ZERO).is_some());
        tap.only_in = true;
        assert!(tap.see(&seen(&frame), Duration::ZERO).is_none());
        assert_eq!((pipe.borrow().next_size(), tap.counts()), (16, [1, 0]));
    }
}
