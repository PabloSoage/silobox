//! The network of a machine ("Network Device" in the specification of virtio). There is no other card outside: what it says is
//! turned here into connections and packets of this program, so nobody has to have more rights for it.

mod flow;
mod frame;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::pci::{Bell, Device};
use crate::queue::Chain;
use flow::Flow;
use frame::{ICMP, Packet, Segment, TCP, UDP};

/// The largest packet. The machine has it so large, that few have to go.
const MTU: u16 = 65520;
/// What goes before each frame for the card.
const HEAD: usize = 12;
/// What says that somebody still has to add up the data, which nobody does, as it goes from memory to memory.
const NOT_SUMMED: u8 = 1;
/// The most packets, that are not of a connection, waiting for the machine. More are lost, as in any other network.
const WAITING: usize = 1024;
/// The most connections, and as many who talk by packets.
const MOST: usize = 4096;
/// The time after which who talks by packets, and says nothing, is forgotten.
const SILENCE: Duration = Duration::from_secs(120);

const TO_MACHINE: usize = 0;
const FROM_MACHINE: usize = 1;

/// What a machine has of a network.
pub struct Network {
    /// Its address.
    pub own: Ipv4Addr,
    /// The one of this computer for it.
    pub gate: Ipv4Addr,
    /// Whether it can come to what listens in this computer.
    pub reaches_host: bool,
    /// Who knows the names.
    pub names: Vec<SocketAddr>,
    /// Where to listen here for its ports.
    pub ports: Vec<(SocketAddr, u16)>,
    /// The same for packets.
    pub packets: Vec<(SocketAddr, u16)>,
}

/// The two ends of a connection: the one of the machine, and the other.
type Ends = (SocketAddrV4, SocketAddrV4);

/// What goes to the machine.
enum Out {
    /// A frame that is whole.
    Frame(Vec<u8>),
    /// What a connection has to say now.
    Flow(Ends),
}

#[derive(Default)]
struct All {
    flows: HashMap<Ends, Flow>,
    /// Those that talk by packets: who in the machine.
    talks: HashMap<SocketAddrV4, Arc<UdpSocket>>,
    /// Who has come from outside with packets, by the port that it has for the machine.
    callers: HashMap<u16, Caller>,
    out: VecDeque<Out>,
    /// How many of those are frames.
    frames: usize,
    ended: bool,
}

/// Somebody of outside who has sent a packet to a port of the machine.
struct Caller {
    socket: Arc<UdpSocket>,
    from: SocketAddr,
    /// The one of the machine.
    port: u16,
    last: Instant,
}

struct Shared {
    all: Mutex<All>,
    /// Something is different for some connection.
    changed: Condvar,
    bell: Mutex<Option<Bell>>,
    network: Network,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, All> {
        self.all.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Never with `all` taken.
    fn ring(&self) {
        let bell = self.bell.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(bell) = &*bell {
            bell.ring(TO_MACHINE);
        }
    }

    fn send(&self, frame: Vec<u8>) {
        let mut all = self.lock();
        if all.frames < WAITING {
            all.frames += 1;
            all.out.push_back(Out::Frame(frame));
            drop(all);
            self.ring();
        }
    }

    /// Where something that the machine calls so is for this computer. Nothing if it cannot go there.
    fn place(&self, to: SocketAddrV4) -> Option<SocketAddr> {
        let network = &self.network;
        let ip = *to.ip();
        if ip == network.gate {
            let local = SocketAddr::from((Ipv4Addr::LOCALHOST, to.port()));
            return network.reaches_host.then_some(local);
        }
        // Those would be of this computer, and not of the machine.
        let is_right = !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast();
        (is_right && !ip.is_broadcast()).then_some(to.into())
    }
}

/// What the machine sees of it.
pub struct Card {
    shared: Arc<Shared>,
    about: [u8; 12],
}

impl Card {
    /// Listens at once, to say it if a port is taken.
    pub fn new(network: Network) -> io::Result<Self> {
        let mut about = [0; 12];
        about[..6].copy_from_slice(&frame::ITS);
        // That there is a cable, and one queue in each direction.
        about[6..10].copy_from_slice(&[1, 0, 1, 0]);
        about[10..].copy_from_slice(&MTU.to_le_bytes());
        let taken = |at: &SocketAddr, e: io::Error| io::Error::new(e.kind(), format!("{at}: {e}"));
        let mut listeners = Vec::new();
        for (at, port) in &network.ports {
            let listener = TcpListener::bind(at).map_err(|e| taken(at, e))?;
            listeners.push((listener, *port));
        }
        let mut sockets = Vec::new();
        for (at, port) in &network.packets {
            let socket = UdpSocket::bind(at).map_err(|e| taken(at, e))?;
            sockets.push((socket, *port));
        }
        let shared = Arc::new(Shared {
            all: Mutex::default(),
            changed: Condvar::new(),
            bell: Mutex::default(),
            network,
        });
        for (listener, port) in listeners {
            let shared = shared.clone();
            thread::spawn(move || flow::listen(&shared, &listener, port));
        }
        for (socket, port) in sockets {
            let shared = shared.clone();
            thread::spawn(move || listen_packets(&shared, &Arc::new(socket), port));
        }
        let watched = shared.clone();
        thread::spawn(move || flow::watch(&watched));
        Ok(Self { shared, about })
    }

    fn hear(&self, frame: &[u8]) {
        let shared = &self.shared;
        let network = &shared.network;
        if let Some(answer) = frame::arp(frame, network.own) {
            return shared.send(answer);
        }
        let Some(packet) = Packet::read(frame).filter(|p| p.from == network.own) else {
            return;
        };
        match packet.kind {
            TCP => {
                if let Some(segment) = Segment::read(packet.data) {
                    let ends = (
                        SocketAddrV4::new(packet.from, segment.from),
                        SocketAddrV4::new(packet.to, segment.to),
                    );
                    flow::hear(shared, ends, &segment, &packet.data[segment.head..]);
                }
            }
            UDP if packet.data.len() >= 8 => {
                let port = |at: usize| u16::from_be_bytes([packet.data[at], packet.data[at + 1]]);
                let from = SocketAddrV4::new(packet.from, port(0));
                let to = SocketAddrV4::new(packet.to, port(2));
                talk(shared, from, to, &packet.data[8..]);
            }
            // Only this computer answers when it is called.
            ICMP if packet.data.first() == Some(&8)
                && packet.data.len() >= 8
                && packet.to == network.gate =>
            {
                let mut what = [0; 8];
                what[4..].copy_from_slice(&packet.data[4..8]);
                let data = &packet.data[8..];
                shared.send(frame::message(packet.to, packet.from, what, data));
            }
            _ => {}
        }
    }
}

/// Answers a question about names.
fn answer(shared: &Shared, question: &[u8]) -> Option<Vec<u8>> {
    const PATIENCE: Duration = Duration::from_secs(4);
    for server in &shared.network.names {
        let any: SocketAddr = match server {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let ask = || -> io::Result<Vec<u8>> {
            let socket = UdpSocket::bind(any)?;
            socket.connect(server)?;
            socket.set_read_timeout(Some(PATIENCE))?;
            socket.send(question)?;
            let mut all = vec![0; 65535];
            let size = socket.recv(&mut all)?;
            all.truncate(size);
            Ok(all)
        };
        match ask() {
            Ok(all) if all.get(..2) == question.get(..2) => return Some(all),
            _ => {}
        }
    }
    None
}

/// The answers for one of the machine that talks by packets, until there have been none for a while.
fn carry(shared: &Shared, socket: &Arc<UdpSocket>, own: SocketAddrV4) {
    let mut room = vec![0; 65535];
    let _ = socket.set_read_timeout(Some(SILENCE));
    loop {
        match socket.recv_from(&mut room) {
            Ok((size, SocketAddr::V4(from))) => {
                let gate = shared.network.gate;
                let is_here = from.ip().is_loopback();
                let ip = if is_here { gate } else { *from.ip() };
                let ends = ((ip, from.port()), (*own.ip(), own.port()));
                shared.send(frame::datagram(ends.0, ends.1, &room[..size]));
            }
            Ok(_) => {}
            // Windows says so that a packet before was for nobody.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
            Err(_) => break,
        }
        if shared.lock().ended {
            break;
        }
    }
    let mut all = shared.lock();
    if all.talks.get(&own).is_some_and(|s| Arc::ptr_eq(s, socket)) {
        all.talks.remove(&own);
    }
}

/// A packet that the machine sends.
fn talk(shared: &Arc<Shared>, from: SocketAddrV4, to: SocketAddrV4, data: &[u8]) {
    let network = &shared.network;
    if *to.ip() == network.gate && to.port() == 53 {
        let (shared, question) = (shared.clone(), data.to_vec());
        thread::spawn(move || {
            if let Some(answer) = answer(&shared, &question) {
                let ends = ((*to.ip(), to.port()), (*from.ip(), from.port()));
                shared.send(frame::datagram(ends.0, ends.1, &answer));
            }
        });
        return;
    }
    let all = shared.lock();
    // An answer for somebody who came from outside.
    if *to.ip() == network.gate
        && let Some(caller) = all
            .callers
            .get(&to.port())
            .filter(|c| c.port == from.port())
    {
        let (socket, client) = (caller.socket.clone(), caller.from);
        drop(all);
        let _ = socket.send_to(data, client);
        return;
    }
    let known = all.talks.get(&from).cloned();
    drop(all);
    let Some(place) = shared.place(to) else {
        return;
    };
    let socket = match known {
        Some(socket) => socket,
        None => {
            let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
                return;
            };
            let socket = Arc::new(socket);
            let mut all = shared.lock();
            if all.talks.len() >= MOST {
                return;
            }
            all.talks.insert(from, socket.clone());
            drop(all);
            let (shared, own) = (shared.clone(), socket.clone());
            thread::spawn(move || carry(&shared, &own, from));
            socket
        }
    };
    let _ = socket.send_to(data, place);
}

/// The first of the ports that who comes from outside has.
const FIRST_PORT: u16 = 49152;

/// Takes the packets that come to a port of this computer to one of the machine.
fn listen_packets(shared: &Arc<Shared>, socket: &Arc<UdpSocket>, port: u16) {
    let mut room = vec![0; 65535];
    loop {
        let (size, from) = match socket.recv_from(&mut room) {
            Ok(all) => all,
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(_) => return,
        };
        let mut all = shared.lock();
        if all.ended {
            return;
        }
        let known = all
            .callers
            .iter()
            .find(|(_, c)| c.from == from && c.port == port)
            .map(|(p, _)| *p);
        let own = known.or_else(|| {
            all.callers.retain(|_, c| c.last.elapsed() < SILENCE);
            (FIRST_PORT..=u16::MAX).find(|p| !all.callers.contains_key(p))
        });
        let Some(own) = own.filter(|_| known.is_some() || all.callers.len() < MOST) else {
            continue;
        };
        let caller = Caller {
            socket: socket.clone(),
            from,
            port,
            last: Instant::now(),
        };
        all.callers.insert(own, caller);
        drop(all);
        let network = &shared.network;
        let ends = ((network.gate, own), (network.own, port));
        shared.send(frame::datagram(ends.0, ends.1, &room[..size]));
    }
}

/// How the card wants what goes before a frame: which part is still to be added up, and where the sum goes.
fn head(frame: &[u8]) -> [u8; HEAD] {
    let mut head = [0; HEAD];
    let place = match frame.get(23) {
        Some(&TCP) if frame[12..14] == [8, 0] => 16_u8,
        Some(&UDP) if frame[12..14] == [8, 0] => 6,
        _ => 0,
    };
    if place > 0 {
        head[0] = NOT_SUMMED;
        head[6] = 34;
        head[8] = place;
    }
    head[10] = 1;
    head
}

impl Device for Card {
    fn kind(&self) -> u16 {
        1
    }

    fn class(&self) -> u32 {
        0x02_0000
    }

    fn features(&self) -> u64 {
        const NO_SUMS: u64 = 1 | 1 << 1;
        const SAYS_MTU: u64 = 1 << 3;
        const SAYS_ADDRESS: u64 = 1 << 5;
        NO_SUMS | SAYS_MTU | SAYS_ADDRESS
    }

    fn queues(&self) -> usize {
        2
    }

    fn about(&self) -> &[u8] {
        &self.about
    }

    fn take_bell(&mut self, bell: Bell) {
        let place = &self.shared.bell;
        *place.lock().unwrap_or_else(PoisonError::into_inner) = Some(bell);
    }

    fn serve(&mut self, queue: usize, chain: &Chain) -> Option<u32> {
        if queue == FROM_MACHINE {
            let size: usize = chain.given.iter().map(|p| p.size).sum();
            let mut frame = vec![0; size.saturating_sub(HEAD).min(usize::from(MTU) + 14)];
            let size = chain.take(HEAD, &mut frame);
            self.hear(&frame[..size]);
            return Some(0);
        }
        let mut all = self.shared.lock();
        loop {
            match all.out.pop_front()? {
                Out::Frame(frame) => {
                    all.frames -= 1;
                    drop(all);
                    let done = chain.put(0, &head(&frame)) + chain.put(HEAD, &frame);
                    return Some(done as u32);
                }
                Out::Flow(ends) => {
                    let Some((frame, data)) = flow::say(&mut all, ends) else {
                        continue;
                    };
                    drop(all);
                    chain.put(0, &head(&frame));
                    chain.put(HEAD, &frame);
                    let size = HEAD + frame.len();
                    let more = data.map_or(0, |data| chain.put(size, &data));
                    return Some((size + more) as u32);
                }
            }
        }
    }
}

impl Drop for Card {
    fn drop(&mut self) {
        let mut all = self.shared.lock();
        all.ended = true;
        flow::end_all(&mut all);
        drop(all);
        self.shared.changed.notify_all();
    }
}
