//! Sockets.
//!
//! What stays in the container goes through its shared memory. Only what goes out reaches the
//! sockets of Windows, which the supervisor has: see [`crate::bridge`].

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::rc::{Rc, Weak};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use silobox_common::way::{Failure, Proxy, Route, Said, Target, Way};

use crate::Answer;
use crate::calls::{Call, Structure};
use crate::data::Pages;
use crate::echo::{self, Echo};
use crate::errno::Errno;
use crate::files::{Descriptor, NO_WAIT, What};
use crate::kernel::Key;
use crate::memory::PAGE;
use crate::packets::{Flow, LINK, Numbers, Tap};
use crate::pipe::{Address, Common, Extra, LARGE, Pipe, common, key};
use crate::poll::{CLOSED, ERROR, IN, OUT, READ_CLOSED, Ready, Waits};
use crate::shared;
use crate::tree::{Kind, Node};
use crate::usb::News;
use crate::users::right;

const UNIX: u16 = 1;
/// The fourth version of the protocol of the network, and the sixth.
pub const INET: u16 = 2;
pub const INET6: u16 = 10;
/// To ask the system about the network.
const NETLINK: u16 = 16;
/// What can be asked there: the interfaces with their routes, and the sockets.
const ROUTES: u64 = 0;
const SOCKETS: u64 = 4;
/// What devices come and go.
const DEVICES: u64 = 15;
const STREAM: u32 = 1;
const PACKETS: u32 = 2;

/// The options of the sockets that see packets.
const PACKET: u64 = 263;

const URGENT: u64 = 1;
const PEEK: u64 = 2;
const TRUNCATED: u32 = 0x20;
const DO_NOT_WAIT: u64 = 0x40;
const WAIT_ALL: u64 = 0x100;
const MISTAKES: u64 = 0x2000;
const MORE: u64 = 0x8000;
const NO_SIGNAL: u64 = 0x4000;
const CLOSE_RIGHTS: u64 = 0x4000_0000;

/// The address of the container in its network.
pub const OWN: Ipv4Addr = Ipv4Addr::new(172, 30, 0, 2);
/// The address where a container finds this computer.
pub const HOST: Ipv4Addr = Ipv4Addr::new(172, 30, 0, 1);

/// Where Windows has an address of the containers. All of 127.0.0.0/8 is of this computer, and
/// nobody has to ask for it nor can come to it from another.
pub fn to_windows(ip: Ipv4Addr) -> Ipv4Addr {
    match ip.octets() {
        _ if ip == HOST => Ipv4Addr::LOCALHOST,
        [172, 30, 0, last] => Ipv4Addr::new(127, 30, 0, last),
        _ => ip,
    }
}

/// The opposite. What is of this computer, and of no container, comes from [`HOST`].
pub fn from_windows(ip: Ipv4Addr) -> Ipv4Addr {
    match ip.octets() {
        [127, 30, 0, last] => Ipv4Addr::new(172, 30, 0, last),
        [127, ..] => HOST,
        _ => ip,
    }
}

#[derive(Debug)]
enum State {
    New,
    /// Connections to accept, and how many there can be.
    Listening(VecDeque<Common<Socket>>, usize),
    Connecting,
    Connected,
}

/// A socket.
#[derive(Debug)]
pub struct Socket {
    family: u16,
    kind: u32,
    protocol: u32,
    local: Address,
    remote: Address,
    state: State,
    /// What comes, and what goes. Those that are not of streams always have the first.
    input: Option<Common<Pipe>>,
    output: Option<Common<Pipe>>,
    /// What goes to other containers, if it is of packets.
    near: Option<Common<Pipe>>,
    /// The most that receiving and sending wait.
    limits: [Option<Duration>; 2],
    read_shut: bool,
    write_shut: bool,
    error: Option<Errno>,
    /// Whether `connect` still has to tell how it went.
    told: bool,
    changes: u64,
    /// The process that made it.
    process: u32,
    /// What it sees, if it is for looking at packets.
    tap: Option<Common<Tap>>,
    /// If it is for `ping`.
    pub echo: Option<Echo>,
    /// `SO_REUSEADDR` and `SO_REUSEPORT`.
    shares: [bool; 2],
    /// Options that only have to be remembered: level, number and value.
    options: Vec<(u32, u32, u32)>,
    /// Whether the system chose its address: the port, and the rest.
    chosen: [bool; 2],
    /// Which news of the devices it wants: the ones of Linux are the first, and of udev the second.
    news: u32,
    /// Whether it knows that nobody gets what it sends.
    knows: bool,
    /// The start of a packet, whose end comes later.
    held: Vec<u8>,
}

/// What a name of a local socket is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Name {
    /// Something in the tree, by the number that nothing else will have.
    Node(u64),
    /// Only a name.
    Text(Vec<u8>),
}

/// The same as [`Net::same`], for the bridge.
pub static SAME: AtomicBool = AtomicBool::new(false);

/// How the bridge goes to an address of the outside.
#[derive(Debug)]
pub enum By {
    Itself,
    /// It asks a proxy, that is there, for this.
    Proxy(SocketAddr, Proxy, Target),
    /// It asks for names, and silobox answers there.
    Names(SocketAddr),
    /// It does not.
    Nothing,
}

/// What a program gets to know when a proxy does not let through.
pub fn not_by_proxy(why: Failure) -> Errno {
    match why {
        Failure::Refused => Errno::CONNREFUSED,
        Failure::TimedOut => Errno::TIMEDOUT,
        Failure::Unreachable | Failure::Proxy => Errno::HOSTUNREACH,
    }
}

/// Something for the bridge to do.
#[derive(Debug)]
pub enum Work {
    /// Connect to the outside.
    Connect(SocketAddr),
    /// Send and receive packets: whether of the sixth version, and at which address of this
    /// computer, if it matters. There, of both versions.
    Packets(bool, Option<SocketAddr>),
    /// The same with other containers, at this address of this computer.
    Near(SocketAddr),
    /// Go on with a connection that came from the outside.
    Accepted(usize),
    /// Ask whether somebody is there.
    Echo(echo::Question),
    /// Let other containers come to a port, as long as somebody listens there.
    Listen(u16),
    /// Listen at an address of this computer, as long as somebody in the container does. Only with
    /// [`Net::same`].
    Here(SocketAddr),
    /// End a connection, as who is at the other end is not for the container any more.
    Cut,
}

/// A connection with the outside, as the container sees it.
#[derive(Debug)]
pub struct Outside {
    /// The socket, while the program has it.
    pub socket: Weak<std::cell::RefCell<Socket>>,
    /// What comes from the outside.
    pub input: Common<Pipe>,
    /// What goes to it.
    pub output: Common<Pipe>,
}

impl Outside {
    /// An address of the outside as the socket sees it.
    pub fn seen_from(socket: &Common<Socket>, address: Address) -> Address {
        let six = socket.borrow().family == INET6;
        match address {
            Address::Net(a) => Address::Net(widen(a, six)),
            other => other,
        }
    }
}

/// How much has come and gone through the interface: bytes, and packets as they would be.
#[derive(Debug, Clone, Copy, Default)]
pub struct Passed {
    pub received: [u64; 2],
    pub sent: [u64; 2],
}

/// Counts something in one of the two ways of [`Passed`].
pub fn count(way: &mut [u64; 2], bytes: usize) {
    /// The most that a packet of a stream takes.
    const PART: usize = 1448;
    way[0] += bytes as u64;
    way[1] += bytes.div_ceil(PART).max(1) as u64;
}

/// What is known about a socket from the outside of it.
struct Seen {
    local: SocketAddr,
    remote: SocketAddr,
    /// The number that Linux gives to its state.
    state: u8,
    /// What waits to be accepted, and how much can.
    queue: [u32; 2],
    number: u32,
}

/// The network of a container.
#[derive(Debug, Default)]
pub struct Net {
    /// The sockets with an address: whether they are of streams, and the address.
    bound: Vec<(bool, SocketAddr, Weak<std::cell::RefCell<Socket>>)>,
    names: Vec<(Name, Weak<std::cell::RefCell<Socket>>)>,
    /// The ones that came to those that listen, only to tell them, and how many of them there
    /// have to be for looking which are gone.
    accepted: (Vec<Weak<std::cell::RefCell<Socket>>>, usize),
    /// The ones that see all that comes of ICMP.
    pub raw: Vec<Weak<std::cell::RefCell<Socket>>>,
    /// The ones that want to know what devices come and go.
    news: Vec<Weak<std::cell::RefCell<Socket>>>,
    last_port: u16,
    /// Connections with the outside.
    pub outside: BTreeMap<u32, Outside>,
    last: u32,
    /// Work for the bridge.
    pub work: Vec<(u32, Work)>,
    /// Connections where something has changed.
    pub kicks: Vec<u32>,
    /// Names, without the first 0, are given in order.
    last_name: u32,
    /// Ports for packets, and the addresses of this computer that lead to them.
    pub published: Vec<(u16, SocketAddr)>,
    /// The name of the container.
    pub name: String,
    /// Whether there is nothing outside.
    pub alone: bool,
    /// Whether this computer is not to be found at [`HOST`].
    pub no_host: bool,
    /// What it is told about names, and the proxy that it goes out by.
    pub way: Way,
    /// Who this computer asks for names.
    pub servers: Vec<String>,
    /// Where the questions about names that come by a connection are answered.
    pub names_at: Option<SocketAddr>,
    /// Where that one is.
    pub proxy_at: Option<SocketAddr>,
    /// Whether what is of this computer alone is as if it was inside.
    pub same: bool,
    /// The addresses of this computer where it listens then, and whether it could.
    pub here: Vec<(SocketAddr, bool)>,
    /// Whether there are only the usual sockets.
    pub is_narrow: bool,
    /// Whether it has devices, and may be told of them even so.
    pub has_devices: bool,
    /// Whether there are only other containers.
    pub inside: bool,
    /// The ends of the addresses of the containers of its networks, and no others are for it. None if it is
    /// in the one that all have.
    pub near: Option<Vec<u8>>,
    /// The address where other containers find this one, if they do.
    pub address: Option<Ipv4Addr>,
    /// Ports where they can come to, now.
    pub open: Vec<u16>,
    /// What has gone through it.
    pub passed: std::cell::Cell<Passed>,
}

impl Net {
    /// Tells of the devices that come and go. Returns whom to wake.
    pub fn tell_news(&self, all: &[News]) -> Vec<Key> {
        let mut wakes = Vec::new();
        for socket in self.news.iter().filter_map(Weak::upgrade) {
            let s = socket.borrow();
            let Some(input) = &s.input else {
                continue;
            };
            for news in all {
                for (group, bytes) in [1, 2].into_iter().zip(news.messages()) {
                    if s.news & group != 0 {
                        // Who does not read them loses them, as in Linux.
                        let from = Address::System(group);
                        let _ = input.borrow_mut().give(&bytes, from, Vec::new());
                    }
                }
            }
            wakes.push(key(input));
        }
        wakes
    }

    /// The address of the container.
    pub fn own(&self) -> Ipv4Addr {
        self.address.unwrap_or(OWN)
    }

    pub fn is_inside(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => ip.is_loopback() || ip == self.own() || ip.is_unspecified(),
            IpAddr::V6(ip) => ip.is_loopback() || ip.is_unspecified(),
        }
    }

    /// Whether nothing can be sent there, which is not inside.
    pub fn is_closed(&self, ip: IpAddr) -> bool {
        self.alone || self.refuses(ip) || self.no_host && ip.to_canonical() == IpAddr::V4(HOST)
    }

    /// Whether what goes there is a question about names, which the rules are for.
    fn is_for_names(&self, to: SocketAddr) -> bool {
        to.port() == 53 && !self.is_near(to.ip())
    }

    /// By where to go to an address of the outside. This computer and the other containers are not
    /// for a proxy.
    fn route(&self, to: SocketAddr) -> Route {
        if to.ip().to_canonical() == IpAddr::V4(HOST) || self.is_near(to.ip()) {
            return Route::Direct;
        }
        self.way.route(to)
    }

    /// Whether what goes to an address of the outside goes by no proxy.
    pub fn is_direct(&self, to: SocketAddr) -> bool {
        self.route(to) == Route::Direct
    }

    /// Looks at a packet that has come from the outside, before the program can.
    pub fn learn(&mut self, from: SocketAddr, bytes: &[u8]) {
        if from.port() == 53 {
            self.way.learn(bytes);
        }
    }

    /// The same, for the bridge, with all that it needs.
    pub fn by(&self, to: SocketAddr) -> By {
        if let Some(at) = self.names_at.filter(|_| self.is_for_names(to)) {
            return By::Names(at);
        }
        match (self.route(to), self.proxy_at, self.way.proxy()) {
            (Route::Direct, ..) => By::Itself,
            (Route::Proxy(target), Some(at), Some(proxy)) => {
                shared::privately(|| By::Proxy(at, proxy.clone(), target.clone()))
            }
            _ => By::Nothing,
        }
    }

    /// Whether who has this address is in no network of this container. It is looked at both ways: a
    /// container of the network that all have does not know who is in others.
    pub fn refuses(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) if ip != HOST && to_windows(ip) != ip => {
                let last = ip.octets()[3];
                self.near.as_ref().is_some_and(|near| !near.contains(&last))
            }
            _ => self.inside,
        }
    }

    /// The address of this computer that one of the container is, for packets.
    fn outer(&self, at: SocketAddr) -> SocketAddr {
        let ip = match at.ip().to_canonical() {
            IpAddr::V4(ip) if ip == self.own() || ip.is_unspecified() => Ipv6Addr::UNSPECIFIED,
            IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            IpAddr::V6(ip) => ip,
        };
        SocketAddr::from((ip, at.port()))
    }

    /// Whether what goes to an address where nobody inside listens has to be tried in this computer.
    fn is_tried_here(&self, to: SocketAddr) -> bool {
        self.same && (is_here(to.ip()) || to.ip().to_canonical().is_unspecified())
    }

    /// Whether somebody listens at a port for others to come.
    pub fn listens(&self, port: u16) -> bool {
        self.find(true, (self.own(), port).into(), None).is_some()
    }

    /// Whether there are connections with the outside at this port of the container.
    #[cfg(windows)]
    pub fn is_talking(&self, port: u16) -> bool {
        let all = self.outside.values().filter_map(|o| o.socket.upgrade());
        all.into_iter().any(|socket| {
            let socket = socket.borrow();
            socket.is_stream() && matches!(&socket.local, Address::Net(at) if at.port() == port)
        })
    }

    /// Who listens at exactly this address.
    pub fn who_listens(&self, at: SocketAddr) -> Option<Common<Socket>> {
        let mut all = self.bound.iter().filter(|b| b.0 && b.1 == at);
        all.find_map(|b| {
            let socket = b.2.upgrade()?;
            let listens = matches!(socket.borrow().state, State::Listening(..));
            listens.then_some(socket)
        })
    }

    /// Changes who is near, and cuts the connections with those that are not any more. Returns whom to wake.
    pub fn set_near(&mut self, near: Option<Vec<u8>>) -> Option<Key> {
        self.near = near;
        let is_lost = |outside: &Outside| {
            let socket = outside.socket.upgrade()?;
            let socket = socket.borrow();
            match &socket.remote {
                Address::Net(remote) if socket.is_stream() => Some(self.refuses(remote.ip())),
                _ => None,
            }
        };
        let all = self.outside.iter();
        let lost: Vec<u32> = all
            .filter(|(_, o)| is_lost(o) == Some(true))
            .map(|(&id, _)| id)
            .collect();
        let any = !lost.is_empty();
        self.work.extend(lost.into_iter().map(|id| (id, Work::Cut)));
        any.then_some(Key::Bridge(0))
    }

    /// Asks the bridge to look again at the ports where nobody listens any more.
    pub fn look_at_open(&mut self) -> bool {
        let gone: Vec<_> = self
            .open
            .iter()
            .copied()
            .filter(|&p| !self.listens(p))
            .collect();
        let here = self.here.iter().map(|h| h.0);
        let here: Vec<_> = here.filter(|&at| self.who_listens(at).is_none()).collect();
        let any = !gone.is_empty() || !here.is_empty();
        self.work
            .extend(gone.into_iter().map(|p| (0, Work::Listen(p))));
        self.work
            .extend(here.into_iter().map(|at| (0, Work::Here(at))));
        any
    }

    /// The socket that gets what comes to an address `from` another, if that is known.
    fn find(
        &self,
        stream: bool,
        to: SocketAddr,
        from: Option<SocketAddr>,
    ) -> Option<Common<Socket>> {
        let ip = to.ip().to_canonical();
        let all = self.bound.iter().filter_map(|(s, at, socket)| {
            let mine = at.ip().to_canonical();
            let same = mine == ip
                || mine.is_unspecified() && (at.is_ipv6() || ip.is_ipv4())
                || ip.is_unspecified();
            if *s != stream || at.port() != to.port() || !same {
                return None;
            }
            let socket = socket.upgrade()?;
            let connected = {
                let s = socket.borrow();
                if stream && !matches!(s.state, State::Listening(..)) {
                    return None;
                }
                if ip.is_ipv4() && at.is_ipv6() && s.is_only_six() {
                    return None;
                }
                match (&s.remote, from) {
                    (Address::Net(remote), Some(from)) if !stream => {
                        if !is_same(*remote, from) {
                            return None;
                        }
                        true
                    }
                    _ => false,
                }
            };
            // Programs that listen in both versions of the protocol expect each in its own.
            let version = at.is_ipv4() == ip.is_ipv4();
            Some(((connected, mine == ip, version), socket))
        });
        // Those that know best what they want go first. If several share it, the last one, or each
        // time one if that is what they have asked for.
        let mut best: Vec<Common<Socket>> = Vec::new();
        let mut most = (false, false, false);
        for (how, socket) in all {
            if how > most {
                best.clear();
                most = how;
            }
            if how == most {
                best.push(socket);
            }
        }
        let last = best.len().checked_sub(1)?;
        let place = if best[last].borrow().shares[1] {
            usize::from(from.map_or(self.last_port, |f| f.port())) % best.len()
        } else {
            last
        };
        Some(best.swap_remove(place))
    }

    /// Where a packet that has come from outside through a connection has to be left. `None` if
    /// nobody wants it.
    pub fn target(&self, outside: &Outside, from: SocketAddr) -> Option<Common<Socket>> {
        if self.refuses(from.ip()) {
            return None;
        }
        let first = outside.socket.upgrade()?;
        let (local, wants) = {
            let s = first.borrow();
            let wants = match &s.remote {
                Address::Net(remote) => is_same(*remote, from),
                _ => true,
            };
            if wants && s.shares == [false; 2] {
                drop(s);
                return Some(first);
            }
            (s.local.clone(), wants)
        };
        let found = match local {
            Address::Net(local) => {
                let to = SocketAddr::new(self.own().into(), local.port());
                self.find(false, to, Some(from))
            }
            _ => None,
        };
        found.or(wants.then_some(first))
    }

    /// Lets a socket use the connections of another that has the same port. Windows would not let
    /// both have it.
    fn share(&self, socket: &Common<Socket>, port: u16) -> bool {
        let mut all = self.bound.iter().filter(|b| !b.0 && b.1.port() == port);
        let first = all.find_map(|b| {
            let other = b.2.upgrade()?;
            let good = !Rc::ptr_eq(&other, socket) && {
                let o = other.borrow();
                !o.write_shut && (o.output.is_some() || o.near.is_some())
            };
            good.then_some(other)
        });
        let Some(first) = first else { return false };
        let (first, mut s) = (first.borrow(), socket.borrow_mut());
        for output in [&first.output, &first.near].into_iter().flatten() {
            output.borrow_mut().writers += 1;
        }
        s.output.clone_from(&first.output);
        s.near.clone_from(&first.near);
        if let (Some(theirs), Some(input)) = (&first.input, &s.input) {
            input.borrow_mut().bridges = theirs.borrow().bridges;
        }
        true
    }

    /// Gives a connection whose socket is gone to another that shared it. Returns whether there is
    /// one.
    pub fn inherit(&mut self, id: u32) -> bool {
        let Some(outside) = self.outside.get_mut(&id) else {
            return false;
        };
        let heir = self.bound.iter().find_map(|b| {
            let socket = b.2.upgrade().filter(|_| !b.0)?;
            let s = socket.borrow();
            let mut outputs = [&s.output, &s.near].into_iter().flatten();
            let is = !s.read_shut && outputs.any(|o| Rc::ptr_eq(o, &outside.output));
            let input = s.input.clone().filter(|_| is)?;
            Some((Rc::downgrade(&socket), input))
        });
        let Some((socket, input)) = heir else {
            return false;
        };
        (outside.socket, outside.input) = (socket, input);
        true
    }

    /// Whether what is at `at` lets this other socket be there too.
    fn is_taken(&self, socket: &Socket, to: SocketAddr, listens: bool) -> bool {
        let stream = socket.is_stream();
        self.bound.iter().any(|b| {
            let same = b.1.ip() == to.ip() || b.1.ip().is_unspecified() || to.ip().is_unspecified();
            if b.0 != stream || b.1.port() != to.port() || !same {
                return false;
            }
            let Some(other) = b.2.upgrade() else {
                return false;
            };
            // The one that asks may be there already.
            let Ok(other) = other.try_borrow() else {
                return false;
            };
            if b.1.is_ipv6() != to.is_ipv6() {
                // One of the sixth version may be for both.
                let (six, at) = if to.is_ipv6() {
                    (socket, to)
                } else {
                    (&*other, b.1)
                };
                if !at.ip().is_unspecified() || six.is_only_six() {
                    return false;
                }
            }
            let both = |i: usize| socket.shares[i] && other.shares[i];
            let is_listening = matches!(other.state, State::Listening(..));
            if listens {
                return is_listening && !both(1);
            }
            !(both(1) || both(0) && !(stream && is_listening))
        })
    }

    fn free_port(&mut self, stream: bool) -> Result<u16, Errno> {
        self.clean();
        for _ in 0..28_000 {
            self.last_port = if (32_768..60_999).contains(&self.last_port) {
                self.last_port + 1
            } else {
                32_768
            };
            let port = self.last_port;
            if self
                .bound
                .iter()
                .all(|b| b.0 != stream || b.1.port() != port)
            {
                return Ok(port);
            }
        }
        Err(Errno::ADDRINUSE)
    }

    fn clean(&mut self) {
        self.bound.retain(|b| b.2.strong_count() > 0);
        self.names.retain(|n| n.1.strong_count() > 0);
        self.raw.retain(|s| s.strong_count() > 0);
    }

    /// Notes a connection that a program has accepted.
    fn note_accepted(&mut self, socket: &Common<Socket>) {
        let (all, limit) = &mut self.accepted;
        if all.len() >= *limit {
            all.retain(|s| s.strong_count() > 0);
            *limit = (all.len() * 2).max(64);
        }
        all.push(Rc::downgrade(socket));
    }

    /// Notes a connection with the outside, and what the bridge has to do with it.
    fn add_outside(&mut self, socket: &Common<Socket>, work: Work) {
        self.last += 1;
        let id = self.last;
        let packets = matches!(work, Work::Packets(..));
        let mut s = socket.borrow_mut();
        let input = match &s.input {
            Some(input) => input.clone(),
            None => common(Pipe::new(LARGE, packets)),
        };
        let output = common(Pipe::new(LARGE, packets));
        input.borrow_mut().bridges[0] = Some(id);
        output.borrow_mut().bridges[0] = Some(id);
        s.input = Some(input.clone());
        s.output = Some(output.clone());
        let outside = Outside {
            socket: Rc::downgrade(socket),
            input,
            output,
        };
        self.outside.insert(id, outside);
        self.work.push((id, work));
    }

    /// Lets a socket send packets to other containers, and get theirs at a port. 0 for any.
    fn add_near(&mut self, socket: &Common<Socket>, port: u16) {
        self.last += 1;
        let id = self.last;
        let mut s = socket.borrow_mut();
        let output = common(Pipe::new(LARGE, true));
        output.borrow_mut().bridges[0] = Some(id);
        s.near = Some(output.clone());
        // They always have it.
        let Some(input) = s.input.clone() else { return };
        input.borrow_mut().bridges[1] = Some(id);
        let outside = Outside {
            socket: Rc::downgrade(socket),
            input,
            output,
        };
        self.outside.insert(id, outside);
        let at = SocketAddr::from((to_windows(self.own()), port));
        self.work.push((id, Work::Near(at)));
    }

    /// Whether an address is of another container.
    fn is_near(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => {
                self.address.is_some() && ip != HOST && ip != self.own() && to_windows(ip) != ip
            }
            IpAddr::V6(_) => false,
        }
    }

    /// The sockets with an address, of streams or of packets, and of one version.
    fn sockets(&self, stream: bool, six: bool) -> impl Iterator<Item = Seen> {
        let own = self.own();
        let bound = self.bound.iter().filter(move |b| b.0 == stream);
        let bound = bound.filter_map(|b| Some((b.1, b.2.upgrade()?)));
        let accepted = self.accepted.0.iter().filter(move |_| stream);
        let accepted = accepted.filter_map(|s| {
            let socket = s.upgrade()?;
            let Address::Net(local) = socket.borrow().local else {
                return None;
            };
            Some((local, socket))
        });
        let all = bound.chain(accepted).filter(move |s| s.0.is_ipv6() == six);
        let none = SocketAddr::new(
            if six {
                Ipv6Addr::UNSPECIFIED.into()
            } else {
                Ipv4Addr::UNSPECIFIED.into()
            },
            0,
        );
        all.map(move |(mut local, socket)| {
            let s = socket.borrow();
            let mut queue = [0; 2];
            let state = match &s.state {
                State::Listening(waiting, most) => {
                    queue = [waiting.len() as u32, *most as u32];
                    10
                }
                State::Connected => 1,
                State::Connecting => 2,
                State::New => 7,
            };
            let remote = match &s.remote {
                Address::Net(remote) => widen(*remote, six),
                _ => none,
            };
            let other = remote.ip().to_canonical();
            if local.ip().is_unspecified() && !other.is_unspecified() {
                // The one that it goes out from.
                let ip = if other.is_loopback() {
                    other
                } else {
                    own.into()
                };
                local = widen((ip, local.port()).into(), six);
            }
            Seen {
                local,
                remote,
                state,
                queue,
                number: (Rc::as_ptr(&socket) as usize >> 4) as u32,
            }
        })
    }

    /// The same, as a program that asks the system for them gets them.
    pub fn tell_sockets(&self, body: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, Errno> {
        let &[family, protocol, _, _, a, b, c, d, ..] = body else {
            return Err(Errno::INVAL);
        };
        let six = match u16::from(family) {
            INET => false,
            INET6 => true,
            // They look then in `/proc`.
            _ => return Err(Errno::NOENT),
        };
        let states = u32::from_le_bytes([a, b, c, d]);
        let bytes = |ip: IpAddr| match ip {
            IpAddr::V4(ip) => [&ip.octets()[..], &[0; 12]].concat(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        let stream = match protocol {
            6 => true,
            17 => false,
            _ => return Ok(Vec::new()),
        };
        let wanted = self.sockets(stream, six);
        let wanted = wanted.filter(|s| states.checked_shr(s.state.into()).unwrap_or(0) & 1 != 0);
        let tell = |s: Seen| {
            let out = Structure::default()
                .bytes(&[family, s.state, 0, 0])
                .bytes(&s.local.port().to_be_bytes())
                .bytes(&s.remote.port().to_be_bytes())
                .bytes(&bytes(s.local.ip()))
                .bytes(&bytes(s.remote.ip()))
                // The interface, and what tells it from others.
                .u32(0)
                .u32(s.number)
                .u32(0)
                // When something expires, the queues, the user and the number.
                .u32(0)
                .u32(s.queue[0])
                .u32(s.queue[1])
                .u32(0)
                .u32(s.number);
            (20, out.0)
        };
        Ok(wanted.map(tell).collect())
    }

    /// How many sockets there are, as `/proc/net/sockstat` tells it.
    pub fn socket_counts(&self) -> String {
        let count =
            |stream| self.sockets(stream, false).count() + self.sockets(stream, true).count();
        let (streams, packets) = (count(true), count(false));
        format!(
            "sockets: used {}\nTCP: inuse {streams} orphan 0 tw 0 alloc {streams} mem 0\n\
             UDP: inuse {packets} mem 0\nUDPLITE: inuse 0\nRAW: inuse {}\nFRAG: inuse 0 memory 0\n",
            streams + packets + self.names.len(),
            self.raw.len(),
        )
    }

    /// The sockets with an address, as `/proc/net/tcp` and its family tell them.
    pub fn table(&self, stream: bool, six: bool) -> String {
        let mut out = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when \
                       retrnsmt   uid  timeout inode\n"
            .to_owned();
        let text = |address: &SocketAddr| {
            let ip = match address.ip() {
                IpAddr::V4(ip) => format!("{:08X}", u32::from_ne_bytes(ip.octets())),
                IpAddr::V6(ip) => ip
                    .octets()
                    .as_chunks()
                    .0
                    .iter()
                    .map(|part| format!("{:08X}", u32::from_ne_bytes(*part)))
                    .collect(),
            };
            format!("{ip}:{:04X}", address.port())
        };
        for (i, s) in self.sockets(stream, six).enumerate() {
            let Seen { state, number, .. } = s;
            let [waiting, _] = s.queue;
            out += &format!(
                "{i:4}: {} {} {state:02X} 00000000:{waiting:08X} 00:00000000 00000000     0        0 \
                 {number} 1 0000000000000000 100 0 0 10 0\n",
                text(&s.local),
                text(&s.remote)
            );
        }
        out
    }

    /// The local sockets with a name, as `/proc/net/unix` tells them.
    pub fn names_table(&self) -> String {
        let mut out = "Num       RefCount Protocol Flags    Type St Inode Path\n".to_owned();
        for (_, socket) in &self.names {
            let Some(socket) = socket.upgrade() else {
                continue;
            };
            let s = socket.borrow();
            let Address::Unix(path) = &s.local else {
                continue;
            };
            let listens = matches!(s.state, State::Listening(..));
            let (flags, state) = if listens { (0x1_0000, 1) } else { (0, 3) };
            let number = Rc::as_ptr(&socket) as usize >> 4 & 0xffff_ffff;
            let path = String::from_utf8_lossy(path).replace('\0', "@");
            out += &format!(
                "0000000000000000: 00000002 00000000 {flags:08X} {:04X} {state:02X} {number} {path}\n",
                s.kind
            );
        }
        out
    }

    /// A connection has come from the outside to a port. `handle` is the socket of Windows.
    /// Returns whom to wake.
    pub fn accept(&mut self, port: u16, from: SocketAddr, handle: usize) -> Option<Vec<Key>> {
        if self.refuses(from.ip()) {
            return None;
        }
        let own = SocketAddr::new(self.own().into(), port);
        let (to, listener) = if self.same {
            let inside = [Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
            let mut all = inside.map(|ip: IpAddr| SocketAddr::new(ip, port)).to_vec();
            all.insert(if is_here(from.ip()) { 2 } else { 0 }, own);
            all.into_iter()
                .find_map(|to| Some((to, self.find(true, to, Some(from))?)))?
        } else {
            (own, self.find(true, own, Some(from))?)
        };
        let mut l = listener.borrow_mut();
        let six = l.family == INET6;
        if !matches!(&l.state, State::Listening(queue, most) if queue.len() <= *most) {
            return None;
        }
        let new = common(Socket::new(l.family, STREAM, 0, l.process));
        let mut wakes = vec![key(&listener), Key::Bridge(0)];
        {
            let mut n = new.borrow_mut();
            n.state = State::Connected;
            n.local = Address::Net(widen(to, six));
            n.remote = Address::Net(widen(from, six));
            if let Some(flow) = n.flow() {
                flow.asks(false, &mut wakes);
                flow.answers(false, true, &mut wakes);
            }
        }
        self.add_outside(&new, Work::Accepted(handle));
        let State::Listening(queue, _) = &mut l.state else {
            return None;
        };
        queue.push_back(new);
        l.changes += 1;
        drop(l);
        Some(wakes)
    }
}

/// Where Linux goes when it is told to go to no address: to the computer itself.
fn to_itself(mut to: SocketAddr) -> SocketAddr {
    match to.ip().to_canonical() {
        IpAddr::V4(ip) if ip.is_unspecified() => to.set_ip(Ipv4Addr::LOCALHOST.into()),
        IpAddr::V6(ip) if ip.is_unspecified() => to.set_ip(Ipv6Addr::LOCALHOST.into()),
        _ => {}
    }
    to
}

/// Whether an address only leads to the computer where it is said.
fn is_here(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

/// Whether two addresses are the same one, of whichever version.
fn is_same(one: SocketAddr, other: SocketAddr) -> bool {
    one.port() == other.port() && one.ip().to_canonical() == other.ip().to_canonical()
}

/// An address as a socket of the other version sees it.
fn widen(address: SocketAddr, six: bool) -> SocketAddr {
    match address {
        SocketAddr::V4(a) if six => (a.ip().to_ipv6_mapped(), a.port()).into(),
        other => other,
    }
}

impl Socket {
    fn new(family: u16, kind: u32, protocol: u32, process: u32) -> Self {
        Self {
            family,
            kind,
            protocol,
            local: Address::None,
            remote: Address::None,
            state: State::New,
            input: (kind != STREAM).then(|| common(Pipe::new(LARGE, true))),
            output: None,
            near: None,
            limits: [None; 2],
            read_shut: false,
            write_shut: false,
            error: None,
            told: true,
            changes: 0,
            process,
            tap: None,
            echo: None,
            shares: [false; 2],
            options: Vec::new(),
            chosen: [false; 2],
            news: 0,
            knows: false,
            held: Vec::new(),
        }
    }

    /// Where what comes is left.
    pub fn input(&self) -> Option<Common<Pipe>> {
        self.input.clone()
    }

    /// Whether it cannot know that nobody gets what it sends.
    fn is_unaware(&self) -> bool {
        self.family != UNIX && !self.knows
    }

    /// An option that a program has set.
    fn option(&self, level: u64, number: u64) -> Option<u32> {
        let same = |o: &&(u32, u32, u32)| (o.0, o.1) == (level as u32, number as u32);
        self.options.iter().find(same).map(|o| o.2)
    }

    /// Sets it.
    fn remember(&mut self, level: u64, number: u64, value: u32) {
        let (level, number) = (level as u32, number as u32);
        self.options.retain(|o| (o.0, o.1) != (level, number));
        self.options.push((level, number, value));
    }

    /// Whether it wants something to be told with each packet.
    fn wants(&self, level: u64, number: u64) -> bool {
        self.option(level, number).is_some_and(|v| v != 0)
    }

    /// Whether it wants nothing from the fourth version: `IPV6_V6ONLY`.
    fn is_only_six(&self) -> bool {
        self.wants(41, 26)
    }

    /// Whether the other end went without reading all. Only the first time.
    fn take_reset(&mut self) -> bool {
        let input = self.input.as_ref();
        let reset = input.is_some_and(|i| std::mem::take(&mut i.borrow_mut().reset));
        self.knows |= reset;
        reset
    }

    /// Where this many bytes can be written or read now, if there is nothing else to look at: it is
    /// a connection where nobody looks at what goes, and nothing has gone wrong.
    pub fn quick(&self, writes: bool, size: u64) -> Option<&Common<Pipe>> {
        let input = self.input.as_ref()?;
        let is_usual = self.is_stream()
            && matches!(self.state, State::Connected)
            && matches!(self.family, INET | INET6 | UNIX)
            && self.tap.is_none()
            && self.echo.is_none()
            && self.error.is_none()
            && !shared::taps().any();
        if !is_usual || size == 0 {
            return None;
        }
        if writes {
            let output = self.output.as_ref()?;
            let fits = !self.write_shut && output.borrow().has_room(size);
            return (fits && !input.borrow().reset).then_some(output);
        }
        (!self.read_shut && input.borrow().is_quick()).then_some(input)
    }

    fn is_stream(&self) -> bool {
        self.kind == STREAM
    }

    /// Its ends, if they are in the network and somebody wants to see what goes between them.
    fn flow(&self) -> Option<Flow> {
        if !shared::taps().any() {
            return None;
        }
        match (&self.local, &self.remote) {
            (&Address::Net(local), &Address::Net(remote)) => Some(Flow { local, remote }),
            _ => None,
        }
    }

    fn numbers(&self) -> Numbers {
        let total = |p: &Option<Common<Pipe>>| p.as_ref().map_or(0, |p| p.borrow().total());
        Numbers {
            sent: total(&self.output),
            got: total(&self.input),
        }
    }

    /// Shows what the supervisor has brought from the outside, before it is in the socket.
    pub fn show_arrived(&self, bytes: &[u8], from: Option<SocketAddr>, wakes: &mut Vec<Key>) {
        if self.kind == PACKETS {
            if let (Address::Net(local), Some(remote), true) =
                (&self.local, from, shared::taps().any())
            {
                let local = *local;
                Flow { local, remote }.packet(false, bytes, wakes);
            }
        } else if let Some(flow) = self.flow() {
            let Numbers { sent, got } = self.numbers();
            let numbers = Numbers {
                sent: got,
                got: sent,
            };
            if bytes.is_empty() {
                flow.ends(false, false, numbers, wakes);
            } else {
                flow.data(false, numbers, bytes, wakes);
            }
        }
    }

    /// How it is, for `poll`.
    pub fn ready(&self, waits: &mut Waits) -> Ready {
        let mut out = Ready {
            events: 0,
            changes: self.changes,
        };
        if let State::Listening(queue, _) = &self.state {
            out.events = if queue.is_empty() { 0 } else { IN };
            return out;
        }
        if self.error.is_some() {
            out.events |= ERROR | IN | OUT | CLOSED;
        }
        if let Some(any) = self.tap.as_ref().and_then(|t| t.borrow().has_some()) {
            if let Some(input) = &self.input {
                waits.on(key(input));
                out.changes += input.borrow().changes;
            }
            out.events = if any { IN } else { 0 };
            return out;
        }
        if self.kind != PACKETS && !matches!(self.state, State::Connected) {
            if matches!(self.state, State::New) {
                out.events |= OUT | CLOSED;
            }
            return out;
        }
        let mut closed = 0;
        if let Some(input) = &self.input {
            waits.on(key(input));
            let p = input.borrow();
            out.changes += p.changes;
            if p.reset {
                out.events |= ERROR | IN | OUT | CLOSED;
            }
            if p.can_read() || self.read_shut {
                out.events |= IN;
            }
            if (p.writers == 0 || self.read_shut) && self.kind != PACKETS {
                out.events |= READ_CLOSED;
                closed += 1;
            }
        }
        match &self.output {
            Some(output) => {
                waits.on(crate::pipe::room(output));
                let p = output.borrow();
                out.changes += p.freed;
                if p.can_write() || self.write_shut {
                    out.events |= OUT;
                }
                // In a network, that nobody reads is known only after sending something.
                let gone = p.readers == 0 && (self.family == UNIX || self.knows);
                if (gone || self.write_shut) && self.kind != PACKETS {
                    closed += 1;
                }
            }
            None => out.events |= OUT,
        }
        if closed == 2 {
            out.events |= CLOSED;
        }
        out
    }

    /// Bytes to read at once.
    pub fn next_size(&self) -> usize {
        self.input.as_ref().map_or(0, |i| i.borrow().next_size())
    }

    /// The connection with the outside is there, or not.
    pub fn connected(&mut self, how: Result<SocketAddr, Errno>, wakes: &mut Vec<Key>) {
        self.changes += 1;
        if let Some(flow) = self.flow()
            && matches!(how, Ok(_) | Err(Errno::CONNREFUSED))
        {
            flow.answers(true, how.is_ok(), wakes);
        }
        match how {
            Ok(_) => self.state = State::Connected,
            Err(error) => {
                self.state = State::New;
                self.error = Some(error);
                (self.input, self.output) = (None, None);
            }
        }
    }

    /// The other end has broken the connection.
    pub fn broken(&mut self, wakes: &mut Vec<Key>) {
        self.changes += 1;
        if let Some(flow) = self.flow() {
            let Numbers { sent, got } = self.numbers();
            let numbers = Numbers {
                sent: got,
                got: sent,
            };
            flow.ends(false, true, numbers, wakes);
        }
        self.error = Some(Errno::CONNRESET);
    }

    /// Whether it is one of the names in this computer.
    pub fn is_local(&self) -> bool {
        self.family == UNIX
    }

    /// Where the answers of the system come to it, if it is one to ask it.
    pub fn system_input(&self) -> Option<Common<Pipe>> {
        self.input.clone().filter(|_| self.family == NETLINK)
    }

    fn shut(&mut self, read: bool, write: bool, wakes: &mut Vec<Key>) {
        if read && !self.read_shut {
            self.read_shut = true;
            if let Some(input) = &self.input {
                let mut p = input.borrow_mut();
                p.readers = p.readers.saturating_sub(1);
                p.changes += 1;
                p.freed += 1;
                wakes.push(key(input));
                wakes.extend(p.bridge_keys());
            }
        }
        if write && !self.write_shut {
            self.write_shut = true;
            if self.is_stream()
                && self.output.is_some()
                && matches!(self.state, State::Connected)
                && let Some(flow) = self.flow()
            {
                flow.ends(true, false, self.numbers(), wakes);
            }
            for output in [&self.output, &self.near].into_iter().flatten() {
                let mut p = output.borrow_mut();
                p.writers = p.writers.saturating_sub(1);
                p.changes += 1;
                wakes.push(key(output));
                wakes.extend(p.bridge_keys());
            }
        }
    }

    /// Nobody has it open any more. Returns the descriptors that were on their way to it.
    pub fn close(&mut self, wakes: &mut Vec<Key>) -> Vec<Descriptor> {
        if let State::Listening(queue, _) = &mut self.state {
            let queue = std::mem::take(queue);
            for socket in queue {
                socket.borrow_mut().close(wakes);
            }
        }
        if self.kind != PACKETS
            && let (Some(input), Some(output)) = (&self.input, &self.output)
            && (input.borrow().size() > 0 && !self.read_shut || self.option(1, 13) == Some(1))
        {
            output.borrow_mut().reset = true;
        }
        self.shut(true, true, wakes);
        self.input
            .take()
            .map(|i| i.borrow_mut().abandoned())
            .unwrap_or_default()
    }
}

/// What to send or receive.
struct Message {
    name: (u64, u64),
    parts: Vec<(u64, u64)>,
    control: (u64, u64),
}

/// Reads an address as programs write them.
pub fn parse(bytes: &[u8]) -> Result<Address, Errno> {
    let family = u16::from_le_bytes(*bytes.first_chunk().ok_or(Errno::INVAL)?);
    let port = |b: &[u8]| u16::from_be_bytes([b[2], b[3]]);
    match family {
        0 => Ok(Address::None),
        UNIX => {
            let path = &bytes[2..];
            let end = match path.first() {
                // Names that start with 0 use all the size.
                Some(0) => path.len(),
                _ => path.iter().position(|&b| b == 0).unwrap_or(path.len()),
            };
            Ok(Address::Unix(path[..end].to_vec()))
        }
        INET if bytes.len() >= 16 => {
            let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            Ok(Address::Net((ip, port(bytes)).into()))
        }
        INET6 if bytes.len() >= 24 => {
            let ip: [u8; 16] = *bytes[8..].first_chunk().ok_or(Errno::INVAL)?;
            Ok(Address::Net((Ipv6Addr::from(ip), port(bytes)).into()))
        }
        LINK if bytes.len() >= 12 => {
            let mut out = [0; 20];
            let size = bytes.len().min(20);
            out[..size].copy_from_slice(&bytes[..size]);
            Ok(Address::Link(out))
        }
        INET | INET6 | LINK => Err(Errno::INVAL),
        _ => Err(Errno::AFNOSUPPORT),
    }
}

fn unparse(address: &Address, family: u16) -> Vec<u8> {
    let mut out = Vec::new();
    match address {
        Address::None if family == UNIX => out.extend(UNIX.to_le_bytes()),
        // From the system, whose number is 0.
        Address::None if family == NETLINK => {
            out.extend(NETLINK.to_le_bytes());
            out.resize(12, 0);
        }
        Address::None => {
            out.extend(family.to_le_bytes());
            out.resize(if family == INET { 16 } else { 28 }, 0);
        }
        Address::Unix(path) => {
            out.extend(UNIX.to_le_bytes());
            out.extend(path);
            if path.first().is_some_and(|&b| b != 0) {
                out.push(0);
            }
        }
        Address::Link(address) => out.extend(address),
        Address::System(group) => {
            out.extend(NETLINK.to_le_bytes());
            out.resize(8, 0);
            out.extend(group.to_le_bytes());
        }
        Address::Net(SocketAddr::V4(a)) => {
            out.extend(INET.to_le_bytes());
            out.extend(a.port().to_be_bytes());
            out.extend(a.ip().octets());
            out.resize(16, 0);
        }
        Address::Net(SocketAddr::V6(a)) => {
            out.extend(INET6.to_le_bytes());
            out.extend(a.port().to_be_bytes());
            out.extend([0; 4]);
            out.extend(a.ip().octets());
            out.resize(28, 0);
        }
    }
    out
}

impl Call<'_> {
    fn socket(&self, number: u64) -> Result<Common<Socket>, Errno> {
        match self.files.what(number)? {
            What::Socket(socket) => Ok(socket),
            _ => Err(Errno::NOTSOCK),
        }
    }

    fn address(&self, at: u64, size: u64) -> Result<Address, Errno> {
        if !(2..=128).contains(&size) {
            return Err(Errno::INVAL);
        }
        parse(self.memory.read(at, size)?)
    }

    fn put_address(&mut self, bytes: &[u8], at: u64, size: u64) -> Result<(), Errno> {
        if at == 0 || size == 0 {
            return Ok(());
        }
        let room = u32::from_le_bytes(
            *self
                .memory
                .read(size, 4)?
                .first_chunk()
                .ok_or(Errno::FAULT)?,
        );
        if room >> 31 != 0 {
            return Err(Errno::INVAL);
        }
        let part = &bytes[..bytes.len().min(room as usize)];
        self.memory.put(at, part)?;
        self.memory.put(size, &(bytes.len() as u32).to_le_bytes())
    }

    fn new_socket(&mut self, family: u64, kind: u64, protocol: u64) -> Result<Socket, Errno> {
        const FLAGS: u32 = NO_WAIT | crate::files::CLOSE_ON_EXEC;
        let mut base = kind as u32 & 0xf;
        if kind as u32 & !(0xf | FLAGS) != 0 || base > 10 {
            return Err(Errno::INVAL);
        }
        let family = u16::try_from(family).map_err(|_| Errno::AFNOSUPPORT)?;
        let tells = family == NETLINK && protocol == DEVICES && self.net.has_devices;
        if self.net.is_narrow && matches!(family, NETLINK | LINK) && !tells {
            return Err(Errno::PERM);
        }
        if family == NETLINK {
            // The others that can be asked are not there.
            if !matches!(protocol, ROUTES | SOCKETS | DEVICES) {
                return Err(Errno::PROTONOSUPPORT);
            }
            base = PACKETS;
        }
        let process = crate::processes::current();
        if family == LINK {
            if !matches!(base, 2 | 3) {
                return Err(Errno::SOCKTNOSUPPORT);
            }
            if !self.user.has(right::PACKETS) {
                return Err(Errno::PERM);
            }
            let mut socket = Socket::new(family, PACKETS, protocol as u32, process);
            let output = socket.input.clone().ok_or(Errno::INVAL)?;
            let tap = Tap::new(output, base == 2, (protocol as u16).swap_bytes());
            let tap = common(tap);
            shared::taps().add(&tap);
            socket.tap = Some(tap);
            return Ok(socket);
        }
        if family == INET && protocol == 1 && matches!(base, 2 | 3) {
            if base == 3 && (!self.user.has(right::PACKETS) || self.net.is_narrow) {
                return Err(Errno::PERM);
            }
            let mut socket = Socket::new(family, PACKETS, 1, process);
            socket.echo = Some(Echo {
                raw: base == 3,
                hops: 64,
                tells: false,
                last: 0,
            });
            return Ok(socket);
        }
        // TCP and UDP. Programs that prefer another one then use these.
        if matches!(family, INET | INET6)
            && !matches!(
                (base, protocol),
                (1 | 2, 0) | (1, 6) | (2, 17 | 136) | (3, 1..) | (4.., _)
            )
        {
            return Err(Errno::PROTONOSUPPORT);
        }
        let good = match (family, base) {
            (UNIX, 1 | 2 | 5) | (INET | INET6, 1 | 2) | (NETLINK, _) => true,
            (UNIX | INET | INET6, _) => return Err(Errno::SOCKTNOSUPPORT),
            _ => false,
        };
        if !good {
            return Err(Errno::AFNOSUPPORT);
        }
        Ok(Socket::new(family, base, protocol as u32, process))
    }

    fn add_socket(&mut self, socket: Common<Socket>, kind: u64) -> Answer {
        let flags = kind as u32;
        self.files
            .add(What::Socket(socket), 2 | flags & NO_WAIT, flags)
    }

    fn name_of(&self, path: &[u8]) -> Result<Name, Errno> {
        if path.first() == Some(&0) {
            return Ok(Name::Text(path.to_vec()));
        }
        let path = silobox_common::decode(path);
        let id = self.tree.find(self.files.current, &path, true)?;
        self.tree.allow(id, crate::users::WRITE)?;
        Ok(Name::Node(self.tree.node(id).number))
    }

    /// `bind` of a socket that sees packets: which ones.
    fn bind_tap(&mut self, tap: &Common<Tap>, address: &Address) -> Answer {
        let Address::Link(address) = address else {
            return Err(Errno::INVAL);
        };
        let number = u32::from_le_bytes([4, 5, 6, 7].map(|i| address[i]));
        if number != 0 && !self.net.has_link(number) {
            return Err(Errno::NODEV);
        }
        let mut tap = tap.borrow_mut();
        tap.interface = number;
        let protocol = u16::from_be_bytes([address[2], address[3]]);
        if protocol != 0 {
            tap.protocol = protocol;
        }
        Ok(0)
    }

    fn bind(&mut self, socket: &Common<Socket>, address: Address) -> Answer {
        let tap = socket.borrow().tap.clone();
        if let Some(tap) = tap {
            let done = self.bind_tap(&tap, &address)?;
            socket.borrow_mut().local = address;
            return Ok(done);
        }
        if socket.borrow().echo.is_some() {
            // It has no port that others could find.
            socket.borrow_mut().local = address;
            return Ok(0);
        }
        let wants_port = matches!(&address, Address::Net(to) if to.port() != 0);
        let (stream, family) = {
            let s = socket.borrow();
            if s.local != Address::None {
                return Err(Errno::INVAL);
            }
            (s.is_stream(), s.family)
        };
        self.net.clean();
        let address = match address {
            Address::Net(mut to) => {
                if family == UNIX || family == INET && to.is_ipv6() {
                    return Err(Errno::AFNOSUPPORT);
                }
                if !self.net.is_inside(to.ip()) {
                    return Err(Errno::ADDRNOTAVAIL);
                }
                if to.port() == 0 {
                    to.set_port(self.net.free_port(stream)?);
                } else {
                    if self.net.is_taken(&socket.borrow(), to, false) {
                        return Err(Errno::ADDRINUSE);
                    }
                }
                self.net.bound.push((stream, to, Rc::downgrade(socket)));
                Address::Net(to)
            }
            Address::Unix(mut path) => {
                if family != UNIX {
                    return Err(Errno::AFNOSUPPORT);
                }
                let name = if path.first().is_none_or(|&b| b == 0) {
                    if path.is_empty() {
                        self.net.last_name += 1;
                        path = format!("\0{:05x}", self.net.last_name).into_bytes();
                    }
                    let name = Name::Text(path.clone());
                    if self.net.names.iter().any(|n| n.0 == name) {
                        return Err(Errno::ADDRINUSE);
                    }
                    name
                } else {
                    let text = silobox_common::decode(&path);
                    let (directory, name) = self.tree.place(self.files.current, &text)?;
                    if self.tree.entries(directory)?.contains_key(name) {
                        return Err(Errno::ADDRINUSE);
                    }
                    let node = Node::new(Kind::Socket, 0o777 & !self.files.mask);
                    let id = self.tree.add(directory, name, node)?;
                    Name::Node(self.tree.node(id).number)
                };
                self.net.names.push((name, Rc::downgrade(socket)));
                Address::Unix(path)
            }
            Address::None | Address::Link(_) | Address::System(_) => return Err(Errno::INVAL),
        };
        let port = match &address {
            Address::Net(at) if !stream && (!is_here(at.ip()) || self.net.same) => at.port(),
            _ => 0,
        };
        socket.borrow_mut().local = address;
        if port != 0 && self.net.share(socket, port) {
            return Ok(0);
        }
        let here = match &socket.borrow().local {
            Address::Net(at) if self.net.same && port != 0 && wants_port => {
                Some(self.net.outer(*at))
            }
            _ => None,
        };
        let published = self.net.published.iter().find(|p| p.0 == port);
        if let Some(at) = here.or(published.map(|p| p.1)) {
            self.net.add_outside(socket, Work::Packets(true, Some(at)));
            self.files.wakes.push(Key::Bridge(0));
        }
        if port != 0 && wants_port && self.net.address.is_some() {
            self.net.add_near(socket, port);
            self.files.wakes.push(Key::Bridge(0));
        }
        Ok(0)
    }

    /// Gives an address to one that has none, to send from it.
    fn bind_any(&mut self, socket: &Common<Socket>, to: &Address) -> Result<(), Errno> {
        let family = socket.borrow().family;
        if family == UNIX || socket.borrow().local != Address::None {
            return Ok(());
        }
        let ip: IpAddr = match to {
            Address::Net(to) if to.ip().to_canonical().is_loopback() => to.ip(),
            _ if family == INET6 => self.net.own().to_ipv6_mapped().into(),
            _ => self.net.own().into(),
        };
        self.bind(socket, Address::Net((ip, 0).into()))?;
        socket.borrow_mut().chosen[0] = true;
        Ok(())
    }

    /// Says from which address a socket sends, once it is known where.
    fn choose(&self, socket: &Common<Socket>, to: SocketAddr) {
        let mut s = socket.borrow_mut();
        let six = s.family == INET6;
        let is_chosen = s.chosen.contains(&true);
        if let Address::Net(local) = &mut s.local
            && (is_chosen || local.ip().to_canonical().is_unspecified())
        {
            let ip = to.ip().to_canonical();
            let ip = if ip.is_loopback() {
                ip
            } else {
                self.net.own().into()
            };
            *local = widen((ip, local.port()).into(), six);
            s.chosen[1] = true;
        }
    }

    /// `connect` to no address: packets may come from anybody again.
    fn disconnect(&mut self, socket: &Common<Socket>) {
        let mut s = socket.borrow_mut();
        s.remote = Address::None;
        match (s.chosen, &mut s.local) {
            ([true, _], local) => {
                *local = Address::None;
                let gone = Rc::as_ptr(socket);
                self.net.bound.retain(|b| b.2.as_ptr() != gone);
            }
            ([_, true], Address::Net(local)) => local.set_ip(if local.is_ipv6() {
                Ipv6Addr::UNSPECIFIED.into()
            } else {
                Ipv4Addr::UNSPECIFIED.into()
            }),
            _ => {}
        }
        s.chosen = [false; 2];
    }

    /// The socket that has a local address.
    fn named(&self, path: &[u8]) -> Result<Common<Socket>, Errno> {
        let name = self.name_of(path)?;
        let found = self.net.names.iter().find(|n| n.0 == name);
        found.and_then(|n| n.1.upgrade()).ok_or(Errno::CONNREFUSED)
    }

    fn connect(&mut self, number: u64, address: Address) -> Answer {
        let socket = self.socket(number)?;
        let waits = self.files.flags(number)? & NO_WAIT == 0;
        {
            let mut s = socket.borrow_mut();
            if s.kind != PACKETS {
                self.files.waits.limit = s.limits[1];
                if !s.told && !matches!(s.state, State::Connecting) {
                    s.told = true;
                    return match s.error.take() {
                        Some(error) => Err(error),
                        None => Ok(0),
                    };
                }
                match s.state {
                    State::Connected => return Err(Errno::ISCONN),
                    State::Listening(..) => return Err(Errno::INVAL),
                    State::Connecting if waits => {
                        self.files.waits.keys.push(key(&socket));
                        return Err(Errno::WAIT);
                    }
                    State::Connecting => return Err(Errno::ALREADY),
                    State::New => {}
                }
            }
        }
        if socket.borrow().kind == PACKETS {
            if address == Address::None && socket.borrow().family != UNIX {
                self.disconnect(&socket);
                return Ok(0);
            }
            if let Address::Net(to) = address
                && !self.net.is_inside(to.ip())
                && self.net.is_closed(to.ip())
            {
                return Err(Errno::NETUNREACH);
            }
            self.bind_any(&socket, &address)?;
            if let Address::Net(to) = address {
                self.choose(&socket, to);
            }
            let mut s = socket.borrow_mut();
            if let Address::Unix(path) = &address {
                drop(s);
                if self.named(path)?.borrow().kind != PACKETS {
                    return Err(Errno::PROTOTYPE);
                }
                s = socket.borrow_mut();
            }
            s.remote = match address {
                Address::Net(to) if to.ip().to_canonical().is_unspecified() => {
                    let ip: IpAddr = match to {
                        SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
                        SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
                    };
                    Address::Net((ip, to.port()).into())
                }
                other => other,
            };
            return Ok(0);
        }
        let listener = match &address {
            Address::Net(to) if socket.borrow().family != UNIX => {
                let here = self.net.is_tried_here(*to) && self.net.find(true, *to, None).is_none();
                if here || !self.net.is_inside(to.ip()) {
                    let is_closed =
                        self.net.is_closed(to.ip()) || self.net.route(*to) == Route::Closed;
                    if !here && is_closed {
                        return Err(Errno::NETUNREACH);
                    }
                    self.bind_any(&socket, &address)?;
                    self.net.add_outside(&socket, Work::Connect(to_itself(*to)));
                    self.files.wakes.push(Key::Bridge(0));
                    let mut s = socket.borrow_mut();
                    s.state = State::Connecting;
                    s.remote = address;
                    s.told = false;
                    if let Some(flow) = s.flow() {
                        flow.asks(true, &mut self.files.wakes);
                    }
                    if waits {
                        self.files.waits.keys.push(key(&socket));
                        return Err(Errno::WAIT);
                    }
                    return Err(Errno::INPROGRESS);
                }
                let found = self.net.find(true, *to, None);
                if found.is_none() && shared::taps().any() {
                    self.bind_any(&socket, &address)?;
                    if let Address::Net(local) = socket.borrow().local {
                        let flow = Flow { local, remote: *to };
                        flow.asks(true, &mut self.files.wakes);
                        flow.answers(true, false, &mut self.files.wakes);
                    }
                }
                if found.is_none() && !waits {
                    // As in any network, it is known later.
                    self.bind_any(&socket, &address)?;
                    let mut s = socket.borrow_mut();
                    s.error = Some(Errno::CONNREFUSED);
                    s.told = false;
                    s.changes += 1;
                    return Err(Errno::INPROGRESS);
                }
                found.ok_or(Errno::CONNREFUSED)?
            }
            Address::Unix(path) => self.named(path)?,
            _ => return Err(Errno::AFNOSUPPORT),
        };
        if listener.borrow().kind != socket.borrow().kind {
            return Err(Errno::PROTOTYPE);
        }
        self.bind_any(&socket, &address)?;
        let mut l = listener.borrow_mut();
        let (family, kind, process) = (l.family, l.kind, l.process);
        let State::Listening(queue, most) = &mut l.state else {
            return Err(Errno::CONNREFUSED);
        };
        if queue.len() > *most {
            if !waits {
                return Err(Errno::AGAIN);
            }
            self.files.waits.keys.push(key(&listener));
            return Err(Errno::WAIT);
        }
        let mut s = socket.borrow_mut();
        if s.kind != kind {
            return Err(Errno::PROTOTYPE);
        }
        let mut other = Socket::new(family, kind, 0, process);
        join(&mut s, &mut other);
        let six = family == INET6;
        other.local = match &address {
            Address::Net(a) => Address::Net(widen(*a, six)),
            other => other.clone(),
        };
        other.remote = match &s.local {
            Address::Net(a) => Address::Net(widen(*a, six)),
            other => other.clone(),
        };
        other.process = s.process;
        s.process = process;
        s.remote = address;
        if let Some(flow) = s.flow() {
            flow.asks(true, &mut self.files.wakes);
            flow.answers(true, true, &mut self.files.wakes);
        }
        queue.push_back(common(other));
        l.changes += 1;
        drop(l);
        self.files.wakes.push(key(&listener));
        if s.family != UNIX && !waits {
            s.told = false;
            return Err(Errno::INPROGRESS);
        }
        Ok(0)
    }

    fn accept(&mut self, number: u64, address: u64, size: u64, flags: u64) -> Answer {
        let socket = self.socket(number)?;
        let mut s = socket.borrow_mut();
        let family = s.family;
        if s.kind == PACKETS {
            return Err(Errno::OPNOTSUPP);
        }
        let State::Listening(queue, most) = &mut s.state else {
            return Err(Errno::INVAL);
        };
        let was_full = queue.len() > *most;
        let new = queue.pop_front();
        self.files.waits.limit = s.limits[0];
        drop(s);
        let Some(new) = new else {
            return self.not_now(number, 0, &[key(&socket)]);
        };
        if was_full {
            self.files.wakes.push(key(&socket));
        }
        let remote = unparse(&new.borrow().remote, family);
        if family != UNIX {
            self.net.note_accepted(&new);
        }
        let out = self.add_socket(new, flags)?;
        self.put_address(&remote, address, size)?;
        Ok(out)
    }

    /// What to answer when something cannot be done yet.
    fn not_now(&mut self, number: u64, flags: u64, keys: &[Key]) -> Answer {
        if flags & DO_NOT_WAIT != 0 || self.files.flags(number)? & NO_WAIT != 0 {
            return Err(Errno::AGAIN);
        }
        self.files.waits.keys.extend(keys);
        Err(Errno::WAIT)
    }

    fn message(&self, at: u64) -> Result<Message, Errno> {
        let get = |place| self.memory.number(at + place);
        let (list, count) = (get(16)?, get(24)?);
        if count > 1024 {
            return Err(Errno::MSGSIZE);
        }
        if get(0)? != 0 && get(8)? >> 31 & 1 != 0 {
            return Err(Errno::INVAL);
        }
        let parts = (0..count)
            .map(|i| {
                let at = list + i * 16;
                Ok((self.memory.number(at)?, self.memory.number(at + 8)?))
            })
            .collect::<Result<_, Errno>>()?;
        Ok(Message {
            name: (get(0)?, get(8)? & 0xffff_ffff),
            parts,
            control: (get(32)?, get(40)?),
        })
    }

    /// What goes with a packet: how a program wants it to go, and from which address.
    fn extra(
        &self,
        socket: &Socket,
        control: (u64, u64),
        to: Option<SocketAddr>,
    ) -> Result<(Extra, Option<IpAddr>), Errno> {
        let mut out = Extra::default();
        if socket.kind != PACKETS {
            return Ok((out, None));
        }
        let (user, group) = self.user.effective;
        out.sender = [crate::processes::current(), user, group];
        out.to = to.map(|t| t.ip());
        let (hops, class) = match socket.family {
            INET => (socket.option(0, 2), socket.option(0, 1)),
            _ => (socket.option(41, 16), socket.option(41, 67)),
        };
        out.hops = Some(hops.and_then(|h| h.try_into().ok()).unwrap_or(64));
        out.class = class.unwrap_or(0) as u8;
        let mut source = None;
        let (mut at, end) = (control.0, control.0 + control.1);
        while control.0 != 0 && at + 16 <= end {
            let (size, kind) = (self.memory.number(at)?, self.memory.number(at + 8)?);
            if size < 16 || at + size > end {
                return Err(Errno::INVAL);
            }
            let data = self.memory.read(at + 16, size - 16)?;
            let number = data.first_chunk().map(|b| i32::from_le_bytes(*b));
            match (kind as u32, kind >> 32, number) {
                (0, 2, Some(n)) | (41, 52, Some(n)) if n >= 0 => out.hops = Some(n as u8),
                (0, 1, Some(n)) | (41, 67, Some(n)) if n >= 0 => out.class = n as u8,
                // IP_PKTINFO and IPV6_PKTINFO: the interface, and the address.
                (0, 8, _) if data.len() >= 12 => {
                    let ip = Ipv4Addr::new(data[4], data[5], data[6], data[7]);
                    source = Some(IpAddr::from(ip)).filter(|ip| !ip.is_unspecified());
                }
                (41, 50, _) => {
                    let ip = data.first_chunk::<16>().map(|b| Ipv6Addr::from(*b).into());
                    source = ip.filter(|ip: &IpAddr| !ip.is_unspecified());
                }
                _ => {}
            }
            at += size.next_multiple_of(8);
        }
        Ok((out, source))
    }

    /// What a socket has asked to be told with each packet: level, number and contents.
    fn told_with(&self, socket: &Socket, extra: &Extra) -> Vec<(u32, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let (seconds, rest) = crate::tree::now();
        for (number, unit) in [(29, 1000), (35, 1)] {
            if socket.wants(1, number) {
                let time = Structure::default().time((seconds, rest / unit));
                out.push((1, number as u32, time.0));
            }
        }
        if socket.family == UNIX {
            if socket.wants(1, 16) {
                let sender = if socket.kind == PACKETS {
                    extra.sender
                } else {
                    [socket.process, 0, 0]
                };
                out.push((1, 2, sender.iter().flat_map(|n| n.to_le_bytes()).collect()));
            }
            return out;
        }
        if socket.family == NETLINK {
            // SCM_CREDENTIALS: from the system.
            if socket.wants(1, 16) {
                out.push((1, 2, vec![0; 12]));
            }
            return out;
        }
        if socket.kind != PACKETS {
            return out;
        }
        let to = extra.to.map(|ip| ip.to_canonical());
        let to = to.filter(|ip| !ip.is_unspecified());
        let to = to.unwrap_or(self.net.own().into());
        let interface: u32 = if to.is_loopback() { 1 } else { 2 };
        let hops = u32::from(extra.hops.unwrap_or(64)).to_le_bytes().to_vec();
        if let (INET, IpAddr::V4(ip)) = (socket.family, to) {
            if socket.wants(0, 8) {
                let ip = u32::from_le_bytes(ip.octets());
                let all = Structure::default().u32(interface).u32(ip).u32(ip);
                out.push((0, 8, all.0));
            }
            if socket.wants(0, 12) {
                out.push((0, 2, hops));
            }
            if socket.wants(0, 13) {
                out.push((0, 1, vec![extra.class]));
            }
        } else if socket.family == INET6 {
            if socket.wants(41, 49) {
                let ip = match to {
                    IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                    IpAddr::V6(ip) => ip,
                };
                out.push((
                    41,
                    50,
                    Structure::default().bytes(&ip.octets()).u32(interface).0,
                ));
            }
            if socket.wants(41, 51) {
                out.push((41, 52, hops));
            }
            if socket.wants(41, 66) {
                out.push((41, 67, u32::from(extra.class).to_le_bytes().into()));
            }
        }
        out
    }

    /// The descriptors that go with a message.
    fn rights(&self, control: (u64, u64)) -> Result<Vec<Descriptor>, Errno> {
        let mut out = Vec::new();
        let (mut at, end) = (control.0, control.0 + control.1);
        while control.0 != 0 && at + 16 <= end {
            let size = self.memory.number(at)?;
            if size < 16 || at + size > end {
                return Err(Errno::INVAL);
            }
            // SOL_SOCKET and SCM_RIGHTS.
            if self.memory.number(at + 8)? == 1 | 1 << 32 {
                for bytes in self.memory.read(at + 16, size - 16)?.as_chunks().0 {
                    let number = u32::from_le_bytes(*bytes);
                    out.push(self.files.share(u64::from(number))?);
                }
            }
            at += size.next_multiple_of(8);
        }
        Ok(out)
    }

    /// Sends bytes that are not of the program.
    pub fn send_bytes(&mut self, number: u64, bytes: &[u8]) -> Answer {
        let message = Message {
            name: (0, 0),
            parts: Vec::new(),
            control: (0, 0),
        };
        self.send(number, &message, 0, Some(bytes))
    }

    fn send(&mut self, number: u64, message: &Message, flags: u64, given: Option<&[u8]>) -> Answer {
        let socket = self.socket(number)?;
        let is_part = {
            let s = socket.borrow();
            let is_packet = s.kind == PACKETS && matches!(s.family, INET | INET6);
            is_packet && s.echo.is_none() && (flags & MORE != 0 || !s.held.is_empty())
        };
        if !is_part {
            return self.send_all(number, message, flags, given);
        }
        let mut all = socket.borrow().held.clone();
        let before = all.len();
        match given {
            Some(given) => all.extend(given),
            None => {
                for &(at, size) in &message.parts {
                    all.extend(self.memory.read(at, size)?);
                }
            }
        }
        let size = (all.len() - before) as u64;
        if all.len() > 0xffff {
            return Err(Errno::MSGSIZE);
        }
        if flags & MORE != 0 {
            socket.borrow_mut().held = all;
            return Ok(size);
        }
        let answer = self.send_all(number, message, flags, Some(&all));
        if answer != Err(Errno::WAIT) {
            socket.borrow_mut().held.clear();
        }
        answer.map(|_| size)
    }

    fn send_all(
        &mut self,
        number: u64,
        message: &Message,
        flags: u64,
        given: Option<&[u8]>,
    ) -> Answer {
        let socket = self.socket(number)?;
        self.files.waits.limit = socket.borrow().limits[1];
        if flags & URGENT != 0 && socket.borrow().kind == PACKETS {
            return Err(Errno::OPNOTSUPP);
        }
        let mut bytes = Vec::new();
        // The usual case does not need a copy.
        let one = match message.parts[..] {
            [(at, size)] => Some((at, size)),
            _ => {
                for &(at, size) in &message.parts {
                    bytes.extend(self.memory.read(at, size)?);
                }
                None
            }
        };
        if socket.borrow().family == NETLINK {
            if let Some((at, size)) = one {
                bytes.extend(self.memory.read(at, size)?);
            }
            return self.ask_system(&socket, given.unwrap_or(&bytes));
        }
        let to = if message.name.0 == 0 || message.name.1 == 0 {
            None
        } else {
            Some(self.address(message.name.0, message.name.1)?)
        };
        if socket.borrow().tap.is_some() {
            return Err(Errno::OPNOTSUPP);
        }
        if socket.borrow().echo.is_some() {
            let to = to.unwrap_or_else(|| socket.borrow().remote.clone());
            let Address::Net(to) = to else {
                return Err(Errno::DESTADDRREQ);
            };
            let bytes = match (given, one) {
                (Some(given), _) => given,
                (_, Some((at, size))) => self.memory.read(at, size)?,
                _ => &bytes,
            };
            let wakes = echo::ask(self.net, &socket, to.ip(), bytes)?;
            self.files.wakes.extend(wakes);
            return Ok(bytes.len() as u64);
        }
        let rights = self.rights(message.control)?;
        let kind = socket.borrow().kind;
        if kind == PACKETS && self.net.way.is_used() && socket.borrow().family != UNIX {
            let to = to.clone().unwrap_or_else(|| socket.borrow().remote.clone());
            let bytes = match (given, one) {
                (Some(given), _) => given,
                (_, Some((at, size))) => self.memory.read(at, size)?,
                _ => &bytes,
            };
            let bytes = bytes.to_vec();
            if let Address::Net(to) = to
                && self.is_answered(&socket, to, &bytes)?
            {
                return Ok(bytes.len() as u64);
            }
        }
        let mut target = None;
        let mut from = Address::None;
        let output = if kind == PACKETS {
            let to = match to {
                Some(to) => to,
                None => socket.borrow().remote.clone(),
            };
            if let Address::Net(to) = &to {
                target = Some(*to);
            }
            if let Some(error) = socket.borrow_mut().error.take() {
                return Err(error);
            }
            match self.packet_target(&socket, &to, &mut from) {
                Err(Errno::CONNREFUSED) if socket.borrow().family != UNIX => None,
                other => Some(other?),
            }
        } else {
            let mut s = socket.borrow_mut();
            if let Some(error) = s.error.take() {
                return Err(error);
            }
            if s.take_reset() {
                return Err(Errno::CONNRESET);
            }
            match (&s.output, &s.state) {
                (Some(_), _) if s.write_shut => return self.no_pipe(flags),
                (Some(output), State::Connected) => Some(output.clone()),
                (_, State::Connecting) => {
                    drop(s);
                    return self.not_now(number, flags, &[key(&socket)]);
                }
                (_, State::New) if s.family != UNIX => return self.no_pipe(flags),
                _ => return Err(Errno::NOTCONN),
            }
        };
        let bytes = match (given, one) {
            (Some(given), _) => given,
            (_, Some((at, size))) => self.memory.read(at, size)?,
            _ => &bytes,
        };
        if kind != STREAM && bytes.len() > 0xffff && socket.borrow().family != UNIX {
            return Err(Errno::MSGSIZE);
        }
        let extra = self.extra(&socket.borrow(), message.control, target)?;
        if let (Some(source), Address::Net(from)) = (extra.1, &mut from)
            && target.is_some_and(|t| self.net.is_inside(t.ip()))
        {
            *from = widen((source, from.port()).into(), from.is_ipv6());
        }
        let gone = |o: &Common<Pipe>| kind == PACKETS && o.borrow().readers == 0;
        let output = output.filter(|o| !gone(o) || socket.borrow().family == UNIX);
        let Some(output) = output else {
            // Who sends always to the same one gets to know it with the next call.
            let mut s = socket.borrow_mut();
            if s.remote != Address::None {
                s.error = Some(Errno::CONNREFUSED);
                s.changes += 1;
                self.files.wakes.extend(s.input.as_ref().map(key));
            }
            return Ok(bytes.len() as u64);
        };
        // What did not fit the times before.
        let (whole, before) = (bytes.len() as u64, self.written.take());
        let bytes = &bytes[before as usize..];
        let bytes = &bytes[..output.borrow().room(bytes.len())];
        let size = bytes.len() as u64;
        let rights = if before == 0 { rights } else { Vec::new() };
        let given = output.borrow_mut().give_with(bytes, from, rights, extra.0);
        match given {
            Ok(()) => {
                if shared::taps().any() {
                    let s = socket.borrow();
                    if kind == STREAM
                        && let Some(flow) = s.flow()
                    {
                        let mut numbers = s.numbers();
                        numbers.sent -= size;
                        flow.data(true, numbers, bytes, &mut self.files.wakes);
                    } else if let (Address::Net(local), Some(remote)) = (&s.local, target) {
                        let local = *local;
                        Flow { local, remote }.packet(true, bytes, &mut self.files.wakes);
                    }
                }
                self.files.wakes.push(crate::pipe::data(&output));
                self.files.wakes.extend(output.borrow().bridge_keys());
                let sent = before + size;
                if sent == whole {
                    return Ok(whole);
                }
                match self.not_now(number, flags, &[key(&output)]) {
                    Err(Errno::WAIT) => {
                        self.written.set(sent);
                        Err(Errno::WAIT)
                    }
                    _ => Ok(sent),
                }
            }
            Err(Errno::WAIT) => {
                self.written.set(before);
                self.not_now(number, flags, &[key(&output)])
            }
            Err(Errno::PIPE) if kind == PACKETS => Err(Errno::CONNREFUSED),
            // In a network this is when it is known, and the program the next time.
            Err(Errno::PIPE) if whole == 0 && socket.borrow().is_unaware() => Ok(0),
            Err(Errno::PIPE) if before == 0 && socket.borrow().is_unaware() => {
                socket.borrow_mut().knows = true;
                self.files.wakes.push(key(&output));
                Ok(whole)
            }
            Err(Errno::PIPE) if before > 0 => Ok(before),
            Err(Errno::PIPE) => self.no_pipe(flags),
            Err(error) => Err(error),
        }
    }

    /// Leaves in a netlink socket the answers to what a program asks.
    fn ask_system(&mut self, socket: &Common<Socket>, request: &[u8]) -> Answer {
        let s = socket.borrow();
        if u64::from(s.protocol) == DEVICES {
            return Err(Errno::CONNREFUSED);
        }
        let input = s.input.clone().ok_or(Errno::INVAL)?;
        for answer in self
            .net
            .answer(request, s.process, u64::from(s.protocol) == SOCKETS)
        {
            input
                .borrow_mut()
                .give(&answer, Address::None, Vec::new())?;
        }
        self.files.wakes.push(key(&input));
        Ok(request.len() as u64)
    }

    fn no_pipe(&self, flags: u64) -> Answer {
        // The second does not bring a signal.
        Err(if flags & NO_SIGNAL == 0 {
            Errno::PIPE
        } else {
            Errno::PIPE_QUIET
        })
    }

    /// What a socket of packets has for those that go outside, to there.
    /// Answers what is asked about names, if it is not for the server, and refuses what would go
    /// out without the proxy.
    fn is_answered(
        &mut self,
        socket: &Common<Socket>,
        to: SocketAddr,
        bytes: &[u8],
    ) -> Result<bool, Errno> {
        if self.net.is_inside(to.ip()) || self.net.is_closed(to.ip()) {
            return Ok(false);
        }
        if self.net.is_for_names(to) {
            let answer = match self.net.way.answer(bytes) {
                Said::Ask => return Ok(false),
                Said::Nothing => return Ok(true),
                Said::Answer(answer) => answer,
            };
            if crate::audit::is_on()
                && let Some((name, kind, all)) = silobox_audit::answered(&answer)
            {
                // It does not go out, where the others are seen.
                crate::audit::tell(&silobox_audit::Record::Asked(name, kind, all), &[]);
            }
            self.bind_any(socket, &Address::Net(to))?;
            let mut wakes = Vec::new();
            let s = socket.borrow();
            if let Address::Net(local) = s.local {
                Flow { local, remote: to }.packet(true, bytes, &mut wakes);
            }
            s.show_arrived(&answer, Some(to), &mut wakes);
            if let Some(input) = &s.input {
                let from = Address::Net(widen(to, s.family == INET6));
                let _ = input.borrow_mut().give(&answer, from, Vec::new());
                wakes.push(key(input));
            }
            wakes.push(key(socket));
            self.files.wakes.extend(wakes);
            return Ok(true);
        }
        match self.net.is_direct(to) {
            true => Ok(false),
            // Those that know another way, such as browsers, take it at once.
            false => Err(Errno::CONNREFUSED),
        }
    }

    fn way_out(&mut self, socket: &Common<Socket>, to: SocketAddr) -> Result<Common<Pipe>, Errno> {
        if socket.borrow().output.is_none() {
            let six = to.ip().to_canonical().is_ipv6();
            self.net.add_outside(socket, Work::Packets(six, None));
            self.files.wakes.push(Key::Bridge(0));
        }
        socket.borrow().output.clone().ok_or(Errno::INVAL)
    }

    /// Where a packet has to go, and from which address the other will see it come.
    fn packet_target(
        &mut self,
        socket: &Common<Socket>,
        to: &Address,
        from: &mut Address,
    ) -> Result<Common<Pipe>, Errno> {
        self.bind_any(socket, to)?;
        let target = match to {
            Address::Link(_) | Address::System(_) => return Err(Errno::AFNOSUPPORT),
            Address::None => {
                // A pair, made by `socketpair`.
                return socket.borrow().output.clone().ok_or(Errno::DESTADDRREQ);
            }
            Address::Unix(path) => {
                *from = socket.borrow().local.clone();
                self.named(path)?
            }
            Address::Net(to) if !self.net.is_inside(to.ip()) => {
                if self.net.is_closed(to.ip()) {
                    return Err(Errno::NETUNREACH);
                }
                // For the outside, the address that goes with the packet is where it goes to.
                *from = Address::Net(*to);
                if self.net.is_near(to.ip()) {
                    if socket.borrow().near.is_none() {
                        self.net.add_near(socket, 0);
                        self.files.wakes.push(Key::Bridge(0));
                    }
                    return socket.borrow().near.clone().ok_or(Errno::INVAL);
                }
                return self.way_out(socket, *to);
            }
            Address::Net(to) => {
                let Address::Net(mut own) = socket.borrow().local.clone() else {
                    return Err(Errno::INVAL);
                };
                if own.ip().to_canonical().is_unspecified() {
                    // The address that it goes out from.
                    let ip = to.ip().to_canonical();
                    own.set_ip(match ip {
                        _ if ip.is_loopback() => ip,
                        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
                        IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
                        IpAddr::V4(_) => self.net.own().into(),
                    });
                }
                *from = Address::Net(own);
                match self.net.find(false, *to, Some(own)) {
                    Some(target) => target,
                    None if self.net.is_tried_here(*to) => {
                        let to = to_itself(*to);
                        *from = Address::Net(to);
                        return self.way_out(socket, to);
                    }
                    None => return Err(Errno::CONNREFUSED),
                }
            }
        };
        let six = target.borrow().family == INET6;
        if let Address::Net(a) = from {
            *a = widen(*a, six);
        }
        let input = target.borrow().input.clone();
        input.ok_or(Errno::CONNREFUSED)
    }

    /// Receives. Returns the size, the address of the sender, the descriptors that came and the
    /// flags to tell.
    #[allow(clippy::type_complexity, reason = "only used here")]
    fn receive(
        &mut self,
        number: u64,
        parts: &[(u64, u64)],
        flags: u64,
    ) -> Result<(u64, Address, Vec<Descriptor>, u32, Extra), Errno> {
        let socket = self.socket(number)?;
        // There is never anything urgent, nor mistakes told apart.
        if flags & URGENT != 0 {
            return Err(Errno::INVAL);
        }
        if flags & MISTAKES != 0 {
            return Err(Errno::AGAIN);
        }
        let mut s = socket.borrow_mut();
        self.files.waits.limit = s.limits[0];
        let input = match (&s.input, &s.state) {
            (Some(input), State::Connected) => input.clone(),
            (Some(input), _) if s.kind == PACKETS => input.clone(),
            (_, State::Connecting) => {
                drop(s);
                return Err(self
                    .not_now(number, flags, &[key(&socket)])
                    .err()
                    .unwrap_or(Errno::AGAIN));
            }
            _ => {
                return Err(s.error.take().unwrap_or(Errno::NOTCONN));
            }
        };
        if s.read_shut {
            return Ok((0, Address::None, Vec::new(), 0, Extra::default()));
        }
        let peek = flags & PEEK != 0;
        let total: u64 = parts.iter().map(|p| p.1).sum();
        let mut pipe = input.borrow_mut();
        if flags & WAIT_ALL != 0
            && s.is_stream()
            && (pipe.size() as u64) < total.min(LARGE as u64)
            && pipe.writers > 0
        {
            drop((pipe, s));
            return Err(self
                .not_now(number, flags, &[key(&input)])
                .err()
                .unwrap_or(Errno::AGAIN));
        }
        if pipe.size() == 0
            && let Some(error) = s.error.take()
        {
            return Err(error);
        }
        if pipe.size() == 0 && std::mem::take(&mut pipe.reset) {
            s.knows = true;
            self.files.wakes.push(key(&input));
            return Err(Errno::CONNRESET);
        }
        let mut temporary = Vec::new();
        let taken = match parts {
            [(at, size)] => pipe.take(self.memory.write(*at, *size)?, peek),
            _ => {
                temporary.resize((total as usize).min(pipe.next_size()), 0);
                pipe.take(&mut temporary, peek)
            }
        };
        let taken = match taken {
            Ok(taken) => taken,
            Err(Errno::WAIT) => {
                drop((pipe, s));
                return Err(self
                    .not_now(number, flags, &[key(&input)])
                    .err()
                    .unwrap_or(Errno::AGAIN));
            }
            Err(error) => return Err(error),
        };
        if taken.was_full {
            self.files.wakes.push(key(&input));
            self.files.wakes.extend(pipe.bridge_keys());
        }
        drop((pipe, s));
        let mut rest = &temporary[..taken.size.min(temporary.len())];
        for &(at, size) in parts.iter().filter(|_| !rest.is_empty()) {
            let size = rest.len().min(size as usize);
            self.memory.put(at, &rest[..size])?;
            rest = &rest[size..];
        }
        let (mut size, mut out) = (taken.size as u64, 0);
        if taken.whole > taken.size {
            out |= TRUNCATED;
            if flags & u64::from(TRUNCATED) != 0 {
                size = taken.whole as u64;
            }
        }
        Ok((size, taken.from, taken.rights, out, taken.extra))
    }

    fn send_message(&mut self, number: u64, at: u64, flags: u64) -> Answer {
        let message = self.message(at)?;
        self.send(number, &message, flags, None)
    }

    fn receive_message(&mut self, number: u64, at: u64, flags: u64) -> Answer {
        let message = self.message(at)?;
        let (size, from, rights, mut out, extra) = self.receive(number, &message.parts, flags)?;
        let family = self.socket(number)?.borrow().family;
        if message.name.0 != 0 {
            let bytes = if from == Address::None && family != NETLINK {
                Vec::new()
            } else {
                unparse(&from, family)
            };
            let part = bytes.len().min(message.name.1 as usize);
            self.memory.put(message.name.0, &bytes[..part])?;
            let length = bytes.len() as u32;
            self.memory.put(at + 8, &length.to_le_bytes())?;
        }
        let mut control = 0;
        if !rights.is_empty() {
            let room = (message.control.1.saturating_sub(16) / 4) as usize;
            let mut numbers = Vec::new();
            for (i, descriptor) in rights.into_iter().enumerate() {
                if message.control.0 == 0 || i >= room {
                    // MSG_CTRUNC
                    out |= 8;
                    self.files.drop_descriptor(self.tree, descriptor);
                    continue;
                }
                let number = self.files.receive(descriptor, flags & CLOSE_RIGHTS != 0)?;
                numbers.extend((number as u32).to_le_bytes());
            }
            if !numbers.is_empty() {
                control = 16 + numbers.len() as u64;
                let head = Structure::default().u64(control).u32(1).u32(1);
                self.memory.put(message.control.0, &head.0)?;
                self.memory.put(message.control.0 + 16, &numbers)?;
            }
        }
        let echo = self.socket(number)?.borrow().echo;
        if let Some(echo) = echo.filter(|e| e.tells)
            && message.control.0 != 0
            && message.control.1 >= 24
        {
            // IP_TTL
            control = 24;
            let head = Structure::default().u64(20).u32(0).u32(2);
            let head = head.u32(echo.last.into()).zeros(24);
            self.memory.put(message.control.0, &head.0)?;
        } else if echo.is_none() {
            let socket = self.socket(number)?;
            let told = self.told_with(&socket.borrow(), &extra);
            let room = if message.control.0 == 0 {
                0
            } else {
                message.control.1
            };
            control = control.next_multiple_of(8).min(room);
            for (level, kind, bytes) in told {
                let left = room - control;
                if left < 16 {
                    // MSG_CTRUNC
                    out |= 8;
                    break;
                }
                let size = (left - 16).min(bytes.len() as u64);
                if size < bytes.len() as u64 {
                    out |= 8;
                }
                let head = Structure::default().u64(16 + size).u32(level).u32(kind);
                let at = message.control.0 + control;
                let all = head.bytes(&bytes[..size as usize]).0;
                self.memory.put(at, &all)?;
                control += (16 + size).next_multiple_of(8).min(left);
            }
        }
        self.memory.put(at + 40, &control.to_le_bytes())?;
        self.memory.put(at + 48, &out.to_le_bytes())?;
        Ok(size)
    }

    /// Has a socket told of the devices that come and go, if it is for that.
    fn want_news(&mut self, socket: &Common<Socket>, groups: u32) {
        let mut s = socket.borrow_mut();
        if u64::from(s.protocol) == DEVICES {
            s.news = groups;
            let news = &mut self.net.news;
            news.retain(|n| n.strong_count() > 0);
            if !news.iter().any(|n| n.ptr_eq(&Rc::downgrade(socket))) {
                news.push(Rc::downgrade(socket));
            }
        }
    }

    fn is_netlink(&self, number: u64) -> bool {
        self.socket(number)
            .is_ok_and(|s| s.borrow().family == NETLINK)
    }

    /// `setsockopt`. What only makes a difference in a real network is accepted.
    fn set_option(&mut self, a: [u64; 6]) -> Answer {
        let socket = self.socket(a[0])?;
        let tap = socket.borrow().tap.clone();
        if let Some(tap) = tap
            && let Some(answer) = self.set_tap(&mut tap.borrow_mut(), a)
        {
            return answer;
        }
        if let Some(error) = refused(socket.borrow().family, &a) {
            return Err(error);
        }
        if a[4] <= PAGE {
            self.memory.read(a[3], a[4])?;
        }
        // IP_TTL and IP_RECVTTL
        if a[1] == 0
            && matches!(a[2], 2 | 12)
            && let Some(echo) = &mut socket.borrow_mut().echo
        {
            let value = self.memory.read(a[3], a[4].min(4))?;
            let value = value.first().copied().unwrap_or(0);
            match a[2] {
                12 => echo.tells = value != 0,
                _ if value == 0 => return Err(Errno::INVAL),
                _ => echo.hops = value,
            }
            return Ok(0);
        }
        // NETLINK_ADD_MEMBERSHIP
        if (a[1], a[2]) == (270, 1) && a[4] >= 4 {
            let bytes = self.memory.read(a[3], 4)?;
            let group = bytes.first().copied().unwrap_or(0);
            if (1..=32).contains(&group) {
                let before = socket.borrow().news;
                self.want_news(&socket, before | 1 << (group - 1));
            }
            return Ok(0);
        }
        // SO_LINGER: whether, and how long. Here, one more or nothing.
        if (a[1], a[2]) == (1, 13) {
            if a[4] < 8 {
                return Err(Errno::INVAL);
            }
            let value = self.memory.number(a[3])?;
            let time = (value >> 32) as u32;
            let value = if value as u32 == 0 {
                0
            } else {
                time.saturating_add(1)
            };
            socket.borrow_mut().remember(1, 13, value);
            return Ok(0);
        }
        if a[1] == 1 && matches!(a[2], 2 | 15) {
            let value = self.memory.read(a[3], 4)?;
            let value = value.iter().any(|&b| b != 0);
            socket.borrow_mut().shares[usize::from(a[2] == 15)] = value;
            return Ok(0);
        }
        if a[1] == 1 && matches!(a[2], 20 | 21 | 66 | 67) {
            if a[4] < 16 {
                return Err(Errno::INVAL);
            }
            let (seconds, rest) = (self.memory.number(a[3])?, self.memory.number(a[3] + 8)?);
            if rest >= 1_000_000 {
                return Err(Errno::DOM);
            }
            let limit = Duration::from_secs(seconds.min(1 << 32)) + Duration::from_micros(rest);
            let which = usize::from(matches!(a[2], 21 | 67));
            socket.borrow_mut().limits[which] = Some(limit).filter(|l| !l.is_zero());
        } else if (1..=4).contains(&a[4]) {
            let bytes = self.memory.read(a[3], a[4])?;
            let mut value = [0; 4];
            value[..bytes.len()].copy_from_slice(bytes);
            let mut value = u32::from_le_bytes(value);
            if a[1] == 1 && matches!(a[2], 7 | 8) {
                // Linux counts also what it needs for itself.
                value = value.clamp(2304, 212_992) * 2;
            }
            socket.borrow_mut().remember(a[1], a[2], value);
        }
        Ok(0)
    }

    /// The options of the sockets that see packets. `None` for those of all.
    fn set_tap(&mut self, tap: &mut Tap, a: [u64; 6]) -> Option<Answer> {
        let number = |i: u64| -> Result<u32, Errno> {
            let bytes = self.memory.read(a[3] + i * 4, 4)?;
            Ok(u32::from_le_bytes(
                *bytes.first_chunk().ok_or(Errno::FAULT)?,
            ))
        };
        let done = match (a[1], a[2]) {
            // SO_ATTACH_FILTER: how many steps, and where they are.
            (1, 26) => self.memory.number(a[3]).and_then(|count| {
                let from = self.memory.number(a[3] + 8)?;
                let size = u64::from(count as u16) * 8;
                tap.set_filter(Some(self.memory.read(from, size)?))
            }),
            (1, 27) => tap.set_filter(None),
            // PACKET_RX_RING
            (PACKET, 5) => (|| {
                let numbers = [number(0)?, number(1)?, number(2)?, number(3)?];
                tap.set_ring(numbers)
            })(),
            // PACKET_VERSION: only the second.
            (PACKET, 10) => number(0).and_then(|version| {
                if version == 1 {
                    Ok(())
                } else {
                    Err(Errno::INVAL)
                }
            }),
            (PACKET, 12) => number(0).and_then(|size| tap.set_reserve(size)),
            // PACKET_IGNORE_OUTGOING
            (PACKET, 23) => number(0).map(|value| tap.only_in = value != 0),
            // Being a member of what comes, PACKET_AUXDATA and PACKET_TIMESTAMP
            (PACKET, 1 | 2 | 8 | 17) => Ok(()),
            (PACKET, _) => Err(Errno::NOPROTOOPT),
            _ => return None,
        };
        Some(done.map(|()| 0))
    }

    /// What can be asked to them.
    fn tap_option(&mut self, tap: &mut Tap, a: [u64; 6]) -> Answer {
        let out = match a[2] {
            6 => tap.counts().map(u32::to_le_bytes).concat(),
            // PACKET_HDRLEN: the size of the header of a version.
            11 => {
                if self.memory.read(a[3], 4)? != 1_u32.to_le_bytes() {
                    return Err(Errno::INVAL);
                }
                32_u32.to_le_bytes().to_vec()
            }
            10 => 1_u32.to_le_bytes().to_vec(),
            _ => return Err(Errno::NOPROTOOPT),
        };
        self.put_address(&out, a[3], a[4]).map(|()| 0)
    }

    /// The memory of the ring of a socket, for the program to have it.
    pub fn ring(&self, number: u64) -> Option<Rc<Pages>> {
        let socket = self.socket(number).ok()?;
        let tap = socket.borrow().tap.clone()?;
        tap.borrow().pages()
    }

    fn option(&mut self, a: [u64; 6]) -> Answer {
        const SOCKET: u64 = 1;
        let socket = self.socket(a[0])?;
        let tap = socket.borrow().tap.clone();
        if let Some(tap) = tap
            && a[1] == PACKET
        {
            return self.tap_option(&mut tap.borrow_mut(), a);
        }
        let mut s = socket.borrow_mut();
        let room = u32::from_le_bytes(
            *self
                .memory
                .read(a[4], 4)?
                .first_chunk()
                .ok_or(Errno::FAULT)?,
        );
        if room >> 31 != 0 {
            return Err(Errno::INVAL);
        }
        if a[1] != SOCKET && s.family == UNIX || !is_level(a[1]) {
            return Err(Errno::OPNOTSUPP);
        }
        if a[2] >> 31 & 1 != 0 {
            return Err(Errno::NOPROTOOPT);
        }
        let value = match (a[1], a[2]) {
            (SOCKET, 3) if s.tap.as_ref().is_some_and(|t| !t.borrow().bare) => 3,
            (SOCKET, 3) => s.kind,
            (SOCKET, 2) => s.shares[0].into(),
            (SOCKET, 15) => s.shares[1].into(),
            (SOCKET, 4) if s.take_reset() => Errno::CONNRESET.0 as u32,
            (SOCKET, 4) => s.error.take().map_or(0, |e| e.0 as u32),
            (SOCKET, 30) => u32::from(matches!(s.state, State::Listening(..))),
            (SOCKET, 38) => s.protocol,
            (SOCKET, 39) => u32::from(s.family),
            // SO_RCVTIMEO and SO_SNDTIMEO, with their old and new numbers.
            (SOCKET, 20 | 21 | 66 | 67) => {
                let limit = s.limits[usize::from(matches!(a[2], 21 | 67))].unwrap_or_default();
                let out = Structure::default().u64(limit.as_secs());
                let out = out.u64(limit.subsec_micros().into());
                drop(s);
                self.memory.put(a[3], &out.0)?;
                self.memory.put(a[4], &16_u32.to_le_bytes())?;
                return Ok(0);
            }
            (SOCKET, 13) => {
                let value = s.option(1, 13).unwrap_or(0);
                let out = Structure::default().u32((value != 0).into());
                let out = out.u32(value.saturating_sub(1));
                drop(s);
                self.memory.put(a[3], &out.0)?;
                self.memory.put(a[4], &8_u32.to_le_bytes())?;
                return Ok(0);
            }
            (SOCKET, 17) => {
                let out = Structure::default().u32(s.process).u32(0).u32(0);
                drop(s);
                self.memory.put(a[3], &out.0)?;
                self.memory.put(a[4], &12_u32.to_le_bytes())?;
                return Ok(0);
            }
            // TCP_MAXSEG
            (6, 2) => 1460,
            // TCP_INFO and TCP_CONGESTION
            (6, 11 | 13 | 31) | (17, 103) => return Err(Errno::NOPROTOOPT),
            (level, number) => s.option(level, number).unwrap_or(match (level, number) {
                (SOCKET, 7 | 8) => 212_992,
                // The hops of the packets, and those for many
                (0, 2) | (41, 16) => 64,
                (0, 33 | 34) | (41, 18 | 19) => 1,
                // TCP_KEEPIDLE, TCP_KEEPINTVL and TCP_KEEPCNT
                (6, 4) => 7200,
                (6, 5) => 75,
                (6, 6) => 9,
                _ => 0,
            }),
        };
        drop(s);
        let size = room.min(4);
        self.memory
            .put(a[3], &value.to_le_bytes()[..size as usize])?;
        self.memory.put(a[4], &size.to_le_bytes())?;
        Ok(0)
    }

    /// Reads from a socket, for `read`.
    pub fn read_socket(&mut self, number: u64, to: u64, size: u64) -> Answer {
        Ok(self.receive(number, &[(to, size)], 0)?.0)
    }

    /// Writes to a socket, for `write`.
    pub fn write_socket(&mut self, number: u64, from: u64, size: u64) -> Answer {
        let message = Message {
            name: (0, 0),
            parts: vec![(from, size)],
            control: (0, 0),
        };
        self.send(number, &message, 0, None)
    }

    /// The same from several places.
    pub fn write_parts(&mut self, number: u64, parts: Vec<(u64, u64)>) -> Answer {
        let message = Message {
            name: (0, 0),
            parts,
            control: (0, 0),
        };
        self.send(number, &message, 0, None)
    }

    /// The system calls about sockets. `None` if it is another one.
    pub fn net(&mut self, number: u64, a: [u64; 6]) -> Option<Answer> {
        // connect, shutdown and listen: it is another thing for those who look at it from now on.
        if matches!(number, 42 | 48 | 50)
            && let Ok(socket) = self.socket(a[0])
        {
            self.files.wakes.push(key(&socket));
        }
        Some(match number {
            41 => self.new_socket(a[0], a[1], a[2]).and_then(|s| {
                let is_raw = s.echo.is_some_and(|e| e.raw);
                let socket = common(s);
                if is_raw {
                    self.net.clean();
                    self.net.raw.push(Rc::downgrade(&socket));
                }
                self.add_socket(socket, a[1])
            }),
            // They have the number of the process as address, whatever they ask for.
            49 | 42 if self.is_netlink(a[0]) => self.socket(a[0]).and_then(|socket| {
                if number == 49 && a[2] >= 12 {
                    let address = self.memory.number(a[1] + 4)?;
                    self.want_news(&socket, (address >> 32) as u32);
                }
                Ok(0)
            }),
            42 => self
                .address(a[1], a[2])
                .and_then(|address| self.connect(a[0], address)),
            43 => self.accept(a[0], a[1], a[2], 0),
            288 => self.accept(a[0], a[1], a[2], a[3]),
            44 => {
                let message = Message {
                    name: (a[4], a[5]),
                    parts: vec![(a[1], a[2])],
                    control: (0, 0),
                };
                self.send(a[0], &message, a[3], None)
            }
            45 => self.receive_from(a),
            46 => self.send_message(a[0], a[1], a[2]),
            47 => self.receive_message(a[0], a[1], a[2]),
            // sendmmsg, recvmmsg
            307 | 299 => {
                if number == 299 && a[4] != 0 {
                    let time = [a[4], a[4] + 8].map(|at| self.memory.number(at));
                    match time {
                        [Ok(seconds), Ok(rest)] if seconds >> 63 == 0 && rest < 1_000_000_000 => {}
                        [Ok(_), Ok(_)] => return Some(Err(Errno::INVAL)),
                        _ => return Some(Err(Errno::FAULT)),
                    }
                }
                let mut done = 0;
                for i in 0..a[2].min(1024) {
                    let at = a[1] + i * 64;
                    let one = if number == 307 {
                        // After the first one, without waiting.
                        let flags = if done == 0 { 0 } else { DO_NOT_WAIT };
                        self.send_message(a[0], at, a[3] | flags)
                    } else {
                        self.receive_message(a[0], at, a[3])
                    };
                    let size = match one {
                        Ok(size) => size as u32,
                        Err(error) if done == 0 => return Some(Err(error)),
                        Err(_) => break,
                    };
                    if let Err(error) = self.memory.put(at + 56, &size.to_le_bytes()) {
                        return Some(Err(error));
                    }
                    done += 1;
                }
                self.files.waits.keys.clear();
                Ok(done)
            }
            48 => self.socket(a[0]).and_then(|socket| {
                if a[1] > 2 {
                    return Err(Errno::INVAL);
                }
                let mut s = socket.borrow_mut();
                if let State::Listening(queue, _) = &mut s.state {
                    if a[1] != 1 {
                        // Servers end so: who waits in `accept` is told that it is over.
                        for waiting in std::mem::take(queue) {
                            waiting.borrow_mut().close(&mut self.files.wakes);
                        }
                        s.state = State::New;
                        s.changes += 1;
                        drop(s);
                        self.files.wakes.push(key(&socket));
                        if self.net.look_at_open() {
                            self.files.wakes.push(Key::Bridge(0));
                        }
                    }
                    return Ok(0);
                }
                if s.kind != PACKETS && !matches!(s.state, State::Connected) {
                    return Err(Errno::NOTCONN);
                }
                s.shut(a[1] != 1, a[1] != 0, &mut self.files.wakes);
                Ok(0)
            }),
            49 => self.address(a[1], a[2]).and_then(|address| {
                let socket = self.socket(a[0])?;
                self.bind(&socket, address)
            }),
            50 => self.listen(a[0], a[1]),
            51 | 52 => self.socket(a[0]).and_then(|socket| {
                if a[1] == 0 || a[2] == 0 {
                    return Err(Errno::FAULT);
                }
                let s = socket.borrow();
                if s.family == NETLINK {
                    let own = if number == 51 { s.process } else { 0 };
                    let out = Structure::default().u32(NETLINK.into()).u32(own).u32(0);
                    drop(s);
                    return self.put_address(&out.0, a[1], a[2]).map(|()| 0);
                }
                let gone = s.knows || s.input.as_ref().is_some_and(|i| i.borrow().reset);
                let there = s.remote != Address::None || matches!(s.state, State::Connected);
                if number == 52 && (!there || gone && s.family != UNIX) {
                    return Err(Errno::NOTCONN);
                }
                let address = if number == 51 { &s.local } else { &s.remote };
                let bytes = unparse(address, s.family);
                self.put_address(&bytes, a[1], a[2]).map(|()| 0)
            }),
            53 => self.pair(a),
            54 => self.set_option(a),
            55 => self.option(a),
            _ => return None,
        })
    }

    fn receive_from(&mut self, a: [u64; 6]) -> Answer {
        let (size, from, rights, ..) = self.receive(a[0], &[(a[1], a[2])], a[3])?;
        for descriptor in rights {
            self.files.drop_descriptor(self.tree, descriptor);
        }
        if a[4] != 0 {
            let socket = self.socket(a[0])?;
            let (family, stream) = (socket.borrow().family, socket.borrow().is_stream());
            let bytes = if stream {
                Vec::new()
            } else {
                unparse(&from, family)
            };
            self.put_address(&bytes, a[4], a[5])?;
        }
        Ok(size)
    }

    fn listen(&mut self, number: u64, most: u64) -> Answer {
        let socket = self.socket(number)?;
        if socket.borrow().kind == PACKETS {
            return Err(Errno::OPNOTSUPP);
        }
        self.bind_any(&socket, &Address::None)?;
        let mut s = socket.borrow_mut();
        let most = (most as u32 as usize).clamp(1, 4096);
        let has_address = s.local != Address::None;
        if let (Address::Net(at), State::New) = (&s.local, &s.state)
            && self.net.is_taken(&s, *at, true)
        {
            return Err(Errno::ADDRINUSE);
        }
        match &mut s.state {
            State::Listening(_, old) => *old = most,
            State::New if has_address => {
                s.state = State::Listening(VecDeque::new(), most);
            }
            _ => return Err(Errno::INVAL),
        }
        if let Address::Net(at) = s.local
            && self.net.same
        {
            // It may be that a program of this computer has it, so it waits to know.
            let done = self.net.here.iter().find(|h| h.0 == at).map(|h| h.1);
            if done == Some(false) {
                s.state = State::New;
            }
            if done != Some(true) {
                self.net.work.push((0, Work::Here(at)));
                self.files.wakes.push(Key::Bridge(0));
            }
            return match done {
                Some(true) => Ok(0),
                Some(false) => Err(Errno::ADDRINUSE),
                None => {
                    self.files.waits.limit = None;
                    self.files.waits.keys.push(key(&socket));
                    Err(Errno::WAIT)
                }
            };
        }
        if let Address::Net(at) = &s.local
            && !at.ip().to_canonical().is_loopback()
            && self.net.address.is_some()
        {
            self.net.work.push((0, Work::Listen(at.port())));
            self.files.wakes.push(Key::Bridge(0));
        }
        Ok(0)
    }

    fn pair(&mut self, a: [u64; 6]) -> Answer {
        self.memory.write(a[3], 8)?;
        let mut one = self.new_socket(a[0], a[1], a[2])?;
        if a[0] != u64::from(UNIX) {
            return Err(Errno::OPNOTSUPP);
        }
        let mut other = self.new_socket(a[0], a[1], a[2])?;
        join(&mut one, &mut other);
        let first = self.add_socket(common(one), a[1])?;
        let second = self.add_socket(common(other), a[1])?;
        self.memory
            .put(a[3], &(first | second << 32).to_le_bytes())?;
        Ok(0)
    }
}

/// Whether something is known about this level of options: those of all the sockets, IP, TCP, UDP,
/// IPv6, ICMP, and of the sockets that see packets or ask the system.
fn is_level(level: u64) -> bool {
    matches!(level as u32, 0 | 1 | 6 | 17 | 41 | 58 | 255 | 263 | 270)
}

/// Why an option cannot be set, if it cannot. Programs go on without those that have to say no.
fn refused(family: u16, a: &[u64; 6]) -> Option<Errno> {
    /// SO_BINDTODEVICE, which may be empty.
    const INTERFACE: u64 = 25;
    let [_, level, name, _, size, _] = *a;
    Some(match (level, name) {
        _ if size >> 31 & 1 != 0 => Errno::INVAL,
        _ if name >> 31 & 1 != 0 => Errno::NOPROTOOPT,
        (1, name) if size < 4 && name != INTERFACE => Errno::INVAL,
        // SO_ZEROCOPY: nobody would tell when the memory can be used again.
        (1, 60) => Errno::OPNOTSUPP,
        (1, _) => return None,
        _ if family == UNIX => Errno::OPNOTSUPP,
        // TCP_ULP: that the system encrypts what is sent.
        (6, 31) => Errno::NOENT,
        // UDP_SEGMENT: that the system cuts what is sent.
        (17, 103) => Errno::NOPROTOOPT,
        _ if is_level(level) => return None,
        _ => Errno::NOPROTOOPT,
    })
}

/// Connects two sockets.
fn join(one: &mut Socket, other: &mut Socket) {
    let packets = one.kind != STREAM;
    let (there, back) = (
        common(Pipe::new(LARGE, packets)),
        common(Pipe::new(LARGE, packets)),
    );
    (one.output, other.input) = (Some(there.clone()), Some(there));
    (other.output, one.input) = (Some(back.clone()), Some(back));
    one.state = State::Connected;
    other.state = State::Connected;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_go_and_come_back() {
        for (address, family) in [
            (Address::Net(([10, 1, 2, 3], 80).into()), INET),
            (Address::Net((Ipv6Addr::LOCALHOST, 443).into()), INET6),
            (Address::Unix(b"/run/x".into()), UNIX),
            (Address::Unix(b"\0name".into()), UNIX),
        ] {
            assert_eq!(parse(&unparse(&address, family)).unwrap(), address);
        }
    }

    #[test]
    fn only_those_of_its_networks_are_for_it() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let mut net = Net {
            address: Some([172, 30, 0, 9].into()),
            ..Net::default()
        };
        assert!(!net.refuses(ip("172.30.0.7")));
        net.near = Some(vec![8]);
        assert!(!net.refuses(ip("172.30.0.8")) && !net.is_closed(ip("172.30.0.8")));
        assert!(net.refuses(ip("172.30.0.7")) && net.is_closed(ip("::ffff:172.30.0.7")));
        assert!(!net.refuses(HOST.into()) && !net.is_closed(ip("1.1.1.1")));
        net.inside = true;
        assert!(net.refuses(HOST.into()) && net.is_closed(ip("1.1.1.1")));
        assert!(net.is_closed(ip("2606:4700:4700::1111")));
        assert!(!net.is_closed(ip("172.30.0.8")));
    }

    #[test]
    fn what_is_inside() {
        let mut net = Net {
            address: Some([172, 30, 0, 9].into()),
            ..Net::default()
        };
        assert!(net.is_inside("127.0.0.53".parse().unwrap()));
        assert!(net.is_inside("::ffff:127.0.0.1".parse().unwrap()));
        assert!(net.is_inside("172.30.0.9".parse().unwrap()));
        assert!(!net.is_inside("172.30.0.8".parse().unwrap()));
        assert!(!net.is_inside("1.1.1.1".parse().unwrap()));
        assert!(!net.is_closed(HOST.into()));
        net.no_host = true;
        assert!(net.is_closed(HOST.into()));
        assert!(net.is_closed(HOST.to_ipv6_mapped().into()));
        assert!(!net.is_closed("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn addresses_of_containers_are_of_this_computer() {
        let [one, there] = [[172, 30, 0, 9], [127, 30, 0, 9]].map(Ipv4Addr::from);
        assert_eq!((to_windows(one), from_windows(there)), (there, one));
        assert_eq!(to_windows(HOST), Ipv4Addr::LOCALHOST);
        assert_eq!(from_windows(Ipv4Addr::LOCALHOST), HOST);
        let other = Ipv4Addr::new(10, 0, 0, 1);
        assert_eq!((to_windows(other), from_windows(other)), (other, other));
    }
}
