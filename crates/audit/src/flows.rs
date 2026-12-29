//! The connections of a program.

use std::collections::HashMap;
use std::io::Result;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::log::{Out, Said, asked};
use crate::names::{self, Hello};
use crate::{Kind, Level, pcap};

/// How many names of addresses are kept.
const NAMES: usize = 100_000;
/// What is kept of the start of a connection, until it says to whom it is.
const START: usize = 16 << 10;
/// The most that goes in each packet of the file.
const PIECE: usize = 32 << 10;

const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const PSH: u8 = 8;
const ACK: u8 = 16;

struct Flow {
    with: Option<SocketAddr>,
    packets: bool,
    comes: bool,
    /// Whether somebody has answered.
    met: bool,
    /// What it has sent, while it is not known what it is.
    start: Option<Vec<u8>>,
    /// The next number in each direction: what it sends, and what it gets.
    numbers: [u32; 2],
    /// Its own port, made up.
    port: u16,
}

pub struct Flows {
    all: HashMap<u32, Flow>,
    /// What each address was asked for as.
    names: HashMap<IpAddr, String>,
    own: IpAddr,
    host: Option<IpAddr>,
    /// The connections that are seen as packets: its own port, and who is at the other end.
    seen: HashMap<(u8, u16, SocketAddr), Seen>,
    last: u32,
    /// Whether the packets are written as they come, and not made here.
    is_real: bool,
}

/// A connection that is seen as packets.
struct Seen {
    id: u32,
    /// The next number of what it sends and of what it gets, once it is known.
    next: [Option<u32>; 2],
    /// Whether each side has said that it is over.
    over: [bool; 2],
}

impl Flows {
    pub fn new(own: Option<IpAddr>, host: Option<IpAddr>) -> Self {
        Self {
            all: HashMap::new(),
            names: HashMap::new(),
            own: own.unwrap_or(Ipv4Addr::new(172, 30, 0, 1).into()),
            host,
            seen: HashMap::new(),
            last: 0,
            is_real: false,
        }
    }

    /// Notes what a name was said to be.
    pub fn name(&mut self, name: &str, addresses: &[IpAddr]) {
        for &ip in addresses {
            if self.names.len() < NAMES {
                self.names.insert(ip.to_canonical(), name.to_owned());
            }
        }
    }

    /// Notes a packet of the network, from its IP header on, that the program sends or gets.
    pub fn whole(&mut self, out: &mut Out, goes: bool, packet: &[u8]) -> Result<()> {
        out.packets.add(pcap::NETWORK, out.now, &[packet])?;
        self.is_real = true;
        let done = self.understand(out, goes, packet);
        self.is_real = false;
        done
    }

    fn understand(&mut self, out: &mut Out, goes: bool, packet: &[u8]) -> Result<()> {
        let Some((protocol, from, to, inside)) = addresses(packet) else {
            return Ok(());
        };
        let port = |at: usize| Some(u16::from_be_bytes([*inside.get(at)?, *inside.get(at + 1)?]));
        let (with, order) = if goes { (to, [0, 2]) } else { (from, [2, 0]) };
        if matches!(protocol, 1 | 58) {
            let asks = if protocol == 1 { 8 } else { 128 };
            if goes && inside.first() == Some(&asks) {
                return self.ping(out, with);
            }
            return Ok(());
        }
        let (Some(own), Some(other)) = (port(order[0]), port(order[1])) else {
            return Ok(());
        };
        let with = SocketAddr::new(with, other);
        if protocol == 17 {
            // Whoever it talks to, it is the same socket.
            let key = (17, own, SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0));
            let id = match self.seen.get(&key) {
                Some(seen) => seen.id,
                None => self.meets(key, out, None, false)?,
            };
            let bytes = inside.get(8..).unwrap_or_default();
            return self.moves(out, id, goes, Some(with), bytes);
        }
        let (Some(&flags), Some(&size)) = (inside.get(13), inside.get(12)) else {
            return Ok(());
        };
        if protocol != 6 {
            return Ok(());
        }
        let number = u32::from_be_bytes([inside[4], inside[5], inside[6], inside[7]]);
        let bytes = inside.get(usize::from(size >> 4) * 4..).unwrap_or_default();
        let key = (6, own, with);
        let begins = flags & (SYN | ACK) == SYN;
        if begins && let Some(old) = self.seen.get(&key) {
            // The same again, as nobody has answered, or another one with the same port.
            if old.next[usize::from(!goes)] == Some(number.wrapping_add(1)) {
                return Ok(());
            }
            let id = old.id;
            self.seen.remove(&key);
            self.close(out, id, false)?;
        }
        let id = match self.seen.get(&key) {
            Some(seen) if seen.over == [true; 2] => return Ok(()),
            Some(seen) => seen.id,
            // The end of one that is not known says nothing.
            None if flags & (FIN | RST) != 0 => return Ok(()),
            None => {
                let id = self.meets(key, out, Some(with), begins && !goes)?;
                if !begins {
                    self.meet(out, id)?;
                }
                id
            }
        };
        if flags & (SYN | ACK) == SYN | ACK {
            self.meet(out, id)?;
        }
        let mut fresh = bytes;
        if let Some(seen) = self.seen.get_mut(&key) {
            let next = &mut seen.next[usize::from(!goes)];
            if flags & SYN != 0 {
                *next = Some(number.wrapping_add(1));
            } else {
                // What was already seen comes again when it is lost.
                let before = next.map_or(0, |next| next.wrapping_sub(number));
                if before < 1 << 31 {
                    fresh = bytes.get(before as usize..).unwrap_or_default();
                }
                if !fresh.is_empty() {
                    *next = Some(number.wrapping_add(bytes.len() as u32));
                }
            }
        }
        if !fresh.is_empty() {
            self.moves(out, id, goes, None, fresh)?;
        }
        if let Some(seen) = self.seen.get_mut(&key)
            && flags & (FIN | RST) != 0
        {
            // It is still known, as more may come to say that it was heard.
            seen.over[usize::from(!goes)] = true;
            if flags & RST != 0 || seen.over == [true; 2] {
                seen.over = [true; 2];
                self.close(out, id, false)?;
            }
        }
        Ok(())
    }

    /// Begins to follow a connection that is seen for the first time.
    fn meets(
        &mut self,
        key: (u8, u16, SocketAddr),
        out: &mut Out,
        with: Option<SocketAddr>,
        comes: bool,
    ) -> Result<u32> {
        // A program could open them for ever.
        if self.seen.len() >= NAMES {
            self.seen.clear();
        }
        self.last = self.last.wrapping_add(1);
        let id = self.last;
        let next = [None, None];
        let over = [false; 2];
        self.seen.insert(key, Seen { id, next, over });
        self.open(out, id, with, with.is_none(), comes)?;
        Ok(id)
    }

    /// An address, with its name if it was asked for, and whether it is near.
    fn tell(&self, with: SocketAddr) -> (Level, String) {
        let ip = with.ip().to_canonical();
        let with = SocketAddr::new(ip, with.port());
        if self.host == Some(ip) {
            return (Level::Care, format!("{with} (this computer)"));
        }
        let what = self.names.get(&ip);
        let mut text = what.map_or_else(|| with.to_string(), |name| format!("{with} ({name})"));
        if let (IpAddr::V4(own), IpAddr::V4(ip)) = (self.own, ip)
            && own.octets()[..3] == ip.octets()[..3]
        {
            return (Level::Note, format!("{text}, another container"));
        }
        let near = match ip {
            IpAddr::V4(ip) => {
                ip.is_private()
                    || ip.is_link_local()
                    || ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64
            }
            IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
        };
        // Where names are asked for is nearly always near.
        if near && with.port() != 53 {
            text += ", in your network";
            return (Level::Care, text);
        }
        (Level::Note, text)
    }

    fn say(&self, out: &mut Out, with: SocketAddr, what: &str, bytes: usize) -> Result<()> {
        let (level, about) = self.tell(with);
        out.say(Said::new(level, Kind::Network, &about, what), bytes as u64)
    }

    pub fn open(
        &mut self,
        out: &mut Out,
        id: u32,
        with: Option<SocketAddr>,
        packets: bool,
        comes: bool,
    ) -> Result<()> {
        let flow = Flow {
            with,
            packets,
            comes,
            met: packets || comes,
            start: (!packets && !comes).then(Vec::new),
            numbers: [1, 1],
            port: match (comes, with) {
                _ if !comes || with.is_none() => 32_768 + (id % 28_000) as u16,
                _ => 0,
            },
        };
        if let Some(with) = with.filter(|_| !packets) {
            let what = if comes {
                "is connected from there"
            } else {
                "wants to connect"
            };
            self.say(out, with, what, 0)?;
            self.segment(out, &flow, !comes, SYN, 0, &[])?;
        }
        self.all.insert(id, flow);
        Ok(())
    }

    /// Somebody has answered.
    pub fn meet(&mut self, out: &mut Out, id: u32) -> Result<()> {
        let Some(mut flow) = self.all.remove(&id) else {
            return Ok(());
        };
        flow.met = true;
        let done = self.segment(out, &flow, false, SYN | ACK, 0, &[]);
        self.all.insert(id, flow);
        done
    }

    pub fn moves(
        &mut self,
        out: &mut Out,
        id: u32,
        goes: bool,
        with: Option<SocketAddr>,
        bytes: &[u8],
    ) -> Result<()> {
        let Some(mut flow) = self.all.remove(&id) else {
            return Ok(());
        };
        let done = self.moved(out, &mut flow, goes, with, bytes);
        self.all.insert(id, flow);
        done
    }

    fn moved(
        &mut self,
        out: &mut Out,
        flow: &mut Flow,
        goes: bool,
        with: Option<SocketAddr>,
        bytes: &[u8],
    ) -> Result<()> {
        let Some(with) = with.or(flow.with) else {
            return Ok(());
        };
        let to_ask = matches!(with.port(), 53 | 5353 | 5355);
        if flow.packets {
            self.packet(out, flow.port, goes, with, bytes)?;
        } else {
            for piece in bytes.chunks(PIECE) {
                let number = flow.numbers[usize::from(!goes)];
                self.segment(out, flow, goes, PSH | ACK, number, piece)?;
                let next = number.wrapping_add(piece.len() as u32);
                flow.numbers[usize::from(!goes)] = next;
            }
        }
        // Over a connection it has its size before.
        let message = if flow.packets {
            Some(bytes)
        } else {
            bytes.get(2..)
        };
        if to_ask && let Some(name) = message.and_then(names::question) {
            if goes {
                let said = Said::new(Level::Note, Kind::Network, &name.name, asked(&name));
                out.say(said, 0)?;
            }
            if name.is_answer && !goes {
                for ip in name.addresses {
                    if self.names.len() < NAMES {
                        self.names.insert(ip, name.name.clone());
                    }
                }
            }
        }
        self.say(
            out,
            with,
            if goes { "sends" } else { "receives" },
            bytes.len(),
        )?;
        if goes && let Some(start) = &mut flow.start {
            let room = START - start.len();
            start.extend(&bytes[..bytes.len().min(room)]);
            let what = match names::hello(start) {
                Hello::More if start.len() < START => return Ok(()),
                Hello::Tls(Some(name)) => Some(format!("says that it is for {name} (encrypted)")),
                Hello::Tls(None) => Some("does not say for whom it is (encrypted)".into()),
                Hello::Web(asks, host) => Some(format!("asks {asks} of {host} (not encrypted)")),
                Hello::More | Hello::Other => None,
            };
            flow.start = None;
            if let Some(what) = what {
                self.say(out, with, &what, 0)?;
            }
        }
        Ok(())
    }

    pub fn close(&mut self, out: &mut Out, id: u32, failed: bool) -> Result<()> {
        let Some(flow) = self.all.remove(&id) else {
            return Ok(());
        };
        let Some(with) = flow.with.filter(|_| !flow.packets) else {
            return Ok(());
        };
        if failed || !flow.met {
            self.say(out, with, "gets no answer", 0)?;
            return self.segment(out, &flow, flow.comes, RST | ACK, 0, &[]);
        }
        let number = flow.numbers[0];
        self.segment(out, &flow, true, FIN | ACK, number, &[])
    }

    pub fn ping(&mut self, out: &mut Out, to: IpAddr) -> Result<()> {
        let (level, about) = self.tell(SocketAddr::new(to, 0));
        let about = about.replacen(":0", "", 1);
        out.say(
            Said::new(level, Kind::Network, &about, "asks if it is there"),
            0,
        )
    }

    pub fn finish(&mut self, out: &mut Out) -> Result<()> {
        let all: Vec<_> = self.all.keys().copied().collect();
        all.into_iter()
            .try_for_each(|id| self.close(out, id, false))
    }

    /// Writes a part of a connection.
    fn segment(
        &self,
        out: &mut Out,
        flow: &Flow,
        goes: bool,
        flags: u8,
        number: u32,
        bytes: &[u8],
    ) -> Result<()> {
        let Some(with) = flow.with else { return Ok(()) };
        let mut head = [0; 20];
        let ports = ports(goes, flow.port, with.port());
        head[..4].copy_from_slice(&ports);
        head[4..8].copy_from_slice(&number.to_be_bytes());
        if flags & ACK != 0 {
            let seen = flow.numbers[usize::from(goes)];
            head[8..12].copy_from_slice(&seen.to_be_bytes());
        }
        (head[12], head[13]) = (5 << 4, flags);
        head[14..16].copy_from_slice(&[0xff, 0xff]);
        self.write(out, goes, with.ip(), 6, &mut head, 16, bytes)
    }

    fn packet(
        &self,
        out: &mut Out,
        port: u16,
        goes: bool,
        with: SocketAddr,
        bytes: &[u8],
    ) -> Result<()> {
        let bytes = &bytes[..bytes.len().min(65_000)];
        let mut head = [0; 8];
        head[..4].copy_from_slice(&ports(goes, port, with.port()));
        head[4..6].copy_from_slice(&(bytes.len() as u16 + 8).to_be_bytes());
        self.write(out, goes, with.ip(), 17, &mut head, 6, bytes)
    }

    /// Writes a packet, with its sums as they have to be.
    #[allow(clippy::too_many_arguments, reason = "all of it is what a packet is")]
    fn write(
        &self,
        out: &mut Out,
        goes: bool,
        with: IpAddr,
        protocol: u8,
        head: &mut [u8],
        sum_at: usize,
        bytes: &[u8],
    ) -> Result<()> {
        if self.is_real {
            return Ok(());
        }
        let with = with.to_canonical();
        let size = head.len() + bytes.len();
        let mut ip = Vec::with_capacity(40);
        let addresses = match (self.own, with) {
            (IpAddr::V4(own), IpAddr::V4(with)) => {
                let (from, to) = if goes { (own, with) } else { (with, own) };
                ip.extend([0x45, 0]);
                ip.extend((size as u16 + 20).to_be_bytes());
                ip.extend([0, 0, 0x40, 0, 64, protocol, 0, 0]);
                ip.extend([from.octets(), to.octets()].concat());
                let sum = sum(&[&ip]);
                ip[10..12].copy_from_slice(&sum);
                12..20
            }
            (own, with) => {
                let six = |ip: IpAddr| match ip {
                    IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                    IpAddr::V6(ip) => ip,
                };
                let (own, with) = (six(own), six(with));
                let (from, to) = if goes { (own, with) } else { (with, own) };
                ip.extend([0x60, 0, 0, 0]);
                ip.extend((size as u16).to_be_bytes());
                ip.extend([protocol, 64]);
                ip.extend([from.octets(), to.octets()].concat());
                8..40
            }
        };
        let extra = [&[0, protocol], &(size as u16).to_be_bytes()[..]].concat();
        let sum = sum(&[&ip[addresses], &extra, head, bytes]);
        head[sum_at..sum_at + 2].copy_from_slice(&sum);
        out.packets.add(pcap::NETWORK, out.now, &[&ip, head, bytes])
    }
}

/// The protocol of a packet, whom it is from and to, and what is in it.
fn addresses(packet: &[u8]) -> Option<(u8, IpAddr, IpAddr, &[u8])> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let head = usize::from(packet[0] & 15) * 4;
            let [from, to] = [12, 16].map(|at| packet.get(at..at + 4)?.first_chunk::<4>().copied());
            // The parts of one that was cut have no ports, but for the first one.
            if packet.get(6)? & 0x1f != 0 || *packet.get(7)? != 0 {
                return None;
            }
            let size = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            // With zero, it was going to be cut by the card, and all of it is there.
            let end = if size == 0 {
                packet.len()
            } else {
                size.min(packet.len())
            };
            Some((packet[9], from?.into(), to?.into(), packet.get(head..end)?))
        }
        6 if packet.len() >= 40 => {
            let [from, to] =
                [8, 24].map(|at| packet.get(at..at + 16)?.first_chunk::<16>().copied());
            Some((packet[6], from?.into(), to?.into(), packet.get(40..)?))
        }
        _ => None,
    }
}

fn ports(goes: bool, own: u16, with: u16) -> [u8; 4] {
    let (from, to) = if goes { (own, with) } else { (with, own) };
    let ([a, b], [c, d]) = (from.to_be_bytes(), to.to_be_bytes());
    [a, b, c, d]
}

/// The sum that Internet uses. All the parts but the last have an even size.
fn sum(parts: &[&[u8]]) -> [u8; 2] {
    let mut all = 0_u64;
    for part in parts {
        for pair in part.chunks(2) {
            let low = pair.get(1).copied().unwrap_or(0);
            all += u64::from(u16::from_be_bytes([pair[0], low]));
        }
    }
    while all > 0xffff {
        all = (all & 0xffff) + (all >> 16);
    }
    (!(all as u16)).to_be_bytes()
}
