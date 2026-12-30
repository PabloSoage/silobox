//! The network of the containers.
//!
//! Each has a cable to a bridge in the [hub](crate::hub), where the others are, and `pasta` for the
//! rest: it takes what the container says to the outside to connections of this computer, and
//! what comes to its published ports to the container. Nobody has to be root for any of it, and
//! nothing changes in the network of the computer.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use silobox_common::{Lan, Near, Program};

use crate::sys;
use crate::way::{self, Relay};

/// This computer, seen from the containers.
pub const HOST: Ipv4Addr = Ipv4Addr::new(172, 30, 0, 1);
/// Who knows the names of the internet.
pub const NAMES: Ipv4Addr = Ipv4Addr::new(172, 30, 0, 2);
/// The address of those that others do not have to find.
pub const NOBODY: Ipv4Addr = Ipv4Addr::new(172, 30, 1, 2);
const BRIDGE: &str = "silobox0";
/// The network that all have if nothing is said.
const DEFAULT: &str = "nat";

// Kinds of messages for Linux, and what they have.
const NEW_LINK: u16 = 16;
const DELETE_LINK: u16 = 17;
const NEW_ADDRESS: u16 = 20;
const NEW_ROUTE: u16 = 24;
const DELETE_ROUTE: u16 = 25;
const REQUEST: u16 = 1;
const ACKNOWLEDGE: u16 = 4;
const CREATE: u16 = 0x400 | 0x200;

/// A message for Linux about the network.
pub struct Message(Vec<u8>);

impl Message {
    pub fn new(kind: u16, flags: u16, body: &[u8]) -> Self {
        let mut out = vec![0; 4];
        out.extend(kind.to_ne_bytes());
        out.extend((REQUEST | ACKNOWLEDGE | flags).to_ne_bytes());
        out.extend([0; 8]);
        out.extend(body);
        Self(out)
    }

    /// About an interface: its number, and whether to turn it on.
    fn link(flags: u16, number: u32, on: bool) -> Self {
        Self::about(NEW_LINK, flags, number, on)
    }

    fn about(what: u16, flags: u16, number: u32, on: bool) -> Self {
        let up = u32::from(on);
        let mut body = vec![0; 4];
        body.extend(number.to_ne_bytes());
        body.extend(up.to_ne_bytes());
        body.extend(up.to_ne_bytes());
        Self::new(what, flags, &body)
    }

    pub fn put(mut self, kind: u16, value: &[u8]) -> Self {
        self.0.extend((value.len() as u16 + 4).to_ne_bytes());
        self.0.extend(kind.to_ne_bytes());
        self.0.extend(value);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    /// Something that has more things inside.
    pub fn nest(mut self, kind: u16, inside: impl FnOnce(Self) -> Self) -> Self {
        let start = self.0.len();
        self.0.extend([0; 2]);
        self.0.extend(kind.to_ne_bytes());
        let mut out = inside(self);
        let size = (out.0.len() - start) as u16;
        out.0[start..start + 2].copy_from_slice(&size.to_ne_bytes());
        out
    }

    /// One that Linux does not answer.
    pub fn quiet(kind: u16, body: &[u8]) -> Self {
        let mut out = Self::new(kind, 0, body);
        out.0[6..8].copy_from_slice(&REQUEST.to_ne_bytes());
        out
    }

    /// Whether Linux answers it.
    pub fn is_answered(&self) -> bool {
        self.0[6] & ACKNOWLEDGE as u8 != 0
    }

    /// Sends it, and waits for Linux to do it.
    fn send(self) -> io::Result<()> {
        netlink(libc::NETLINK_ROUTE, vec![self], 1)
    }
}

/// Sends messages to a part of Linux all at once, and waits for `count` answers.
pub fn netlink(part: i32, all: Vec<Message>, count: usize) -> io::Result<()> {
    let mut bytes = Vec::new();
    for (i, mut message) in all.into_iter().enumerate() {
        let size = (message.0.len() as u32).to_ne_bytes();
        message.0[..4].copy_from_slice(&size);
        message.0[8..12].copy_from_slice(&(i as u32).to_ne_bytes());
        bytes.extend(message.0);
    }
    let socket = socket(libc::AF_NETLINK, libc::SOCK_RAW, part)?;
    let number = socket.as_raw_fd();
    // SAFETY: the bytes have the size that is said.
    unsafe { sys::check(libc::send(number, bytes.as_ptr().cast(), bytes.len(), 0) as i64)? };
    let mut left = count;
    let mut answer = [0_u8; 8192];
    while left > 0 {
        // SAFETY: there is as much room as it says.
        let read = unsafe {
            let to = answer.as_mut_ptr().cast();
            sys::check(libc::recv(number, to, answer.len(), 0) as i64)?
        };
        let mut rest = &answer[..read as usize];
        while let Some(&[a, b, c, d]) = rest.get(..4) {
            // After the header of the answer goes the error, or a zero.
            let Some(&[e, f, g, h]) = rest.get(16..20) else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            match i32::from_ne_bytes([e, f, g, h]) {
                0 => left = left.saturating_sub(1),
                error => return Err(io::Error::from_raw_os_error(-error)),
            }
            let size = u32::from_ne_bytes([a, b, c, d]) as usize;
            rest = rest.get(size.next_multiple_of(4)..).unwrap_or_default();
        }
    }
    Ok(())
}

fn socket(family: i32, kind: i32, protocol: i32) -> io::Result<OwnedFd> {
    use std::os::fd::FromRawFd;
    // SAFETY: takes numbers, and what it gives is only of this process.
    unsafe {
        let number = sys::check(libc::socket(family, kind | libc::SOCK_CLOEXEC, protocol))?;
        Ok(OwnedFd::from_raw_fd(number as i32))
    }
}

/// The number of an interface.
fn number_of(name: &str) -> io::Result<u32> {
    let name = sys::text(name)?;
    // SAFETY: the text ends in NUL.
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        number => Ok(number),
    }
}

// What an interface has: its name, the size of its packets, who has it, what it is, and the network where it goes.
const NAME: u16 = 3;
const MTU: u16 = 4;
const MASTER: u16 = 10;
const ABOUT: u16 = 18;
const KIND: u16 = 1;
const DATA: u16 = 2;
const PEER: u16 = 1;
const NETWORK: u16 = 28;
/// The interface that it is over, and what people write of it.
const OVER: u16 = 5;
const ALIAS: u16 = 20;
/// What those that silobox has made say.
const OURS: &str = "silobox";

/// The name of the bridge of a network. Linux only takes 15 letters.
fn bridge_of(network: &str) -> String {
    // The one that all have is there from the start.
    if network == DEFAULT {
        return BRIDGE.into();
    }
    let mix = |sum: u64, byte| (sum ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
    let sum = network.bytes().fold(0xcbf2_9ce4_8422_2325, mix);
    format!("n{:014x}", (sum ^ sum >> 56) & 0xff_ffff_ffff_ffff)
}

/// Makes a bridge, in the network where this process is, and returns its number. Nothing goes from one to
/// another: this one does not pass packets on, and has no address in any.
fn bridge(network: &str) -> io::Result<u32> {
    let name = bridge_of(network);
    if let Ok(number) = number_of(&name) {
        return Ok(number);
    }
    let made = Message::link(CREATE, 0, true)
        .put(NAME, format!("{name}\0").as_bytes())
        .nest(ABOUT, |m| m.put(KIND, b"bridge"))
        .send();
    match made {
        // Another container of the network was faster.
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
        _ => number_of(&name),
    }
}

/// Makes the bridge of the containers, in the network where this process is.
pub fn make_bridge() -> io::Result<()> {
    Message::link(0, 1, true).send()?;
    bridge(DEFAULT)?;
    // What the computer sends to the hub, which is nothing, is not to go to the containers.
    let path = "/proc/sys/net/ipv4/ip_forward";
    let _ = fs::write(path, "0");
    Ok(())
}

/// Does something in another network, from another thread.
pub fn within<T: Send>(network: &File, f: impl FnOnce() -> io::Result<T> + Send) -> io::Result<T> {
    std::thread::scope(|scope| {
        let thread = scope.spawn(|| {
            sys::setns(network, libc::CLONE_NEWNET)?;
            f()
        });
        thread
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("a thread has ended")))
    })
}

/// Gives an address to an interface.
fn add_address(interface: u32, address: Ipv4Addr, bits: u8) -> io::Result<()> {
    let mut body = vec![libc::AF_INET as u8, bits, 0, 0];
    body.extend(interface.to_ne_bytes());
    Message::new(NEW_ADDRESS, CREATE, &body)
        .put(1, &address.octets())
        .put(2, &address.octets())
        .send()
}

/// Has all that a container sends to the outside come back to itself, where the [rules](crate::rules)
/// take it.
pub fn go_to_itself(address: Ipv4Addr) -> io::Result<()> {
    Message::link(0, 1, true).send()?;
    add_address(1, address, 32)?;
    // This computer looks as one more container, but is not in their network.
    add_route(1, Some(HOST), None)?;
    add_route(1, None, None)
}

/// Says that an address, or all if none, is reached through an interface.
fn add_route(interface: u32, to: Option<Ipv4Addr>, through: Option<Ipv4Addr>) -> io::Result<()> {
    route(NEW_ROUTE, interface, to, through)
}

fn route(
    what: u16,
    interface: u32,
    to: Option<Ipv4Addr>,
    through: Option<Ipv4Addr>,
) -> io::Result<()> {
    /// The main table, set by the user, and for only one address.
    const HOW: [u8; 3] = [254, 4, 1];
    let bits = if to.is_some() { 32 } else { 0 };
    // Whether it is right there, or anywhere.
    let scope = if through.is_some() { 0 } else { 253 };
    let mut body = vec![libc::AF_INET as u8, bits, 0, 0];
    body.extend([HOW[0], HOW[1], scope, HOW[2]]);
    body.extend([0; 4]);
    let flags = if what == NEW_ROUTE { CREATE } else { 0 };
    let mut message = Message::new(what, flags, &body);
    if let Some(to) = to {
        message = message.put(1, &to.octets());
    }
    if let Some(through) = through {
        message = message.put(5, &through.octets());
    }
    message.put(4, &interface.to_ne_bytes()).send()
}

/// What keeps a container connected.
pub struct Connection {
    pasta: Option<OwnedFd>,
    _relay: Option<Relay>,
    /// Whether it has ports of the computer.
    has_ports: bool,
}

impl Drop for Connection {
    fn drop(&mut self) {
        // It ends by itself, but not at once, and its ports have to be free now. Without them,
        // nobody has to wait for Linux to take the network apart.
        if let Some(pasta) = &self.pasta
            && sys::send_signal(pasta, 9).is_ok()
            && self.has_ports
        {
            let mut wait = libc::pollfd {
                fd: pasta.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: there is one, that can be written.
            unsafe { libc::poll(&mut wait, 1, 2000) };
        }
    }
}

impl Connection {
    /// For a container that uses the one of the computer.
    pub fn none() -> Self {
        Self {
            pasta: None,
            _relay: None,
            has_ports: false,
        }
    }
}

/// The cables of a container to the bridges of its networks, all with its address. What is in the
/// first network is looked for there; those of the others, one by one.
#[derive(Default)]
pub struct Cables {
    /// The network where each goes: the first is `eth1`.
    networks: Vec<Option<String>>,
    /// Those that are not in the first one, and which cable leads to each.
    routes: BTreeMap<Ipv4Addr, usize>,
}

/// The name of a cable inside of the container.
fn interface(cable: usize) -> String {
    format!("eth{}", cable + 1)
}

impl Cables {
    /// Leaves the ones of these networks, and the ways to those that are near.
    pub fn set(
        &mut self,
        process: i32,
        address: Ipv4Addr,
        networks: &[String],
        near: &[Near],
    ) -> io::Result<()> {
        let network = File::open(format!("/proc/{process}/ns/net"))?;
        let default = [DEFAULT.to_owned()];
        let networks = if networks.is_empty() {
            &default
        } else {
            networks
        };
        for i in 0..self.networks.len() {
            let is_over = |has: &String| !networks.contains(has);
            if self.networks[i].as_ref().is_some_and(is_over) {
                within(&network, || {
                    let number = number_of(&interface(i))?;
                    Message::about(DELETE_LINK, 0, number, false).send()
                })?;
                self.networks[i] = None;
                self.routes.retain(|_, &mut cable| cable != i);
            }
        }
        for name in networks {
            if self.networks.iter().flatten().any(|has| has == name) {
                continue;
            }
            let free = self.networks.iter().position(Option::is_none);
            let cable = free.unwrap_or(self.networks.len());
            plug(process, &network, name, cable)?;
            within(&network, || {
                let number = number_of(&interface(cable))?;
                Message::link(0, number, true).send()?;
                add_address(number, address, if cable == 0 { 24 } else { 32 })
            })?;
            if cable == self.networks.len() {
                self.networks.push(None);
            }
            self.networks[cable] = Some(name.clone());
        }
        let cable = |name: &String| self.networks.iter().position(|n| n.as_ref() == Some(name));
        let ways = near
            .iter()
            .filter_map(|(ip, name)| Some((*ip, cable(name)?)));
        let ways: BTreeMap<_, _> = ways.filter(|&(_, cable)| cable != 0).collect();
        if ways == self.routes {
            return Ok(());
        }
        within(&network, || {
            for (&ip, &cable) in self
                .routes
                .iter()
                .filter(|&(ip, c)| ways.get(ip) != Some(c))
            {
                route(DELETE_ROUTE, number_of(&interface(cable))?, Some(ip), None)?;
            }
            for (&ip, &cable) in ways
                .iter()
                .filter(|&(ip, c)| self.routes.get(ip) != Some(c))
            {
                add_route(number_of(&interface(cable))?, Some(ip), None)?;
            }
            Ok(())
        })?;
        self.routes = ways;
        Ok(())
    }
}

/// Puts a cable from a container to the bridge of a network.
fn plug(process: i32, network: &File, name: &str, cable: usize) -> io::Result<()> {
    let hub = crate::hub::network()?;
    let near = format!("v{process}x{cable}\0");
    let far = interface(cable) + "\0";
    within(&hub, || {
        let bridge = bridge(name)?;
        Message::link(CREATE, 0, true)
            .put(NAME, near.as_bytes())
            .put(MASTER, &bridge.to_ne_bytes())
            .nest(ABOUT, |m| {
                m.put(KIND, b"veth").nest(DATA, |m| {
                    m.nest(PEER, |mut m| {
                        m.0.extend([0; 16]);
                        m.put(NAME, far.as_bytes())
                            .put(NETWORK, &network.as_raw_fd().to_ne_bytes())
                    })
                })
            })
            .send()
    })
}

/// The usual name of the interface of a VLAN.
pub fn vlan_name(parent: &str, vlan: u16) -> String {
    format!("{parent}.{vlan}")
}

/// The interface where the containers of the network of a card go: the card, or one over it that puts
/// the number of the VLAN in each packet. That one is of the computer and not of the container, which
/// so cannot send anything to another VLAN.
fn card(lan: &Lan) -> io::Result<u32> {
    if lan.parent.contains('/') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let parent = number_of(&lan.parent)?;
    let Some(vlan) = lan.vlan else {
        return Ok(parent);
    };
    let name = vlan_name(&lan.parent, vlan);
    if number_of(&name).is_err() {
        let made = Message::link(CREATE, 0, true)
            .put(NAME, format!("{name}\0").as_bytes())
            .put(OVER, &parent.to_ne_bytes())
            .nest(ABOUT, |m| {
                m.put(KIND, b"vlan")
                    .nest(DATA, |m| m.put(1, &vlan.to_ne_bytes()))
            })
            .send();
        match made {
            // Another container of the network was faster.
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            Err(_) => {}
            // Linux does not take it while it makes one.
            Ok(()) => Message::link(0, number_of(&name)?, true)
                .put(ALIAS, OURS.as_bytes())
                .send()?,
        }
    }
    number_of(&name)
}

/// Takes away the interface of a VLAN, if it was silobox who made it.
pub fn forget_vlan(lan: &Lan) -> io::Result<()> {
    let Some(vlan) = lan.vlan else { return Ok(()) };
    let name = vlan_name(&lan.parent, vlan);
    let note = fs::read_to_string(format!("/sys/class/net/{name}/ifalias"));
    if note.is_ok_and(|n| n.trim() == OURS) {
        Message::about(DELETE_LINK, 0, number_of(&name)?, false).send()?;
    }
    Ok(())
}

/// Puts a container in the network of a card, with an interface of its own over it.
pub fn join(network: &File, lan: &Lan, address: Ipv4Addr) -> io::Result<()> {
    let over = card(lan)?;
    // How they talk among them: through the card, without going out.
    let (kind, how): (&[u8], &[u8]) = match lan.shares_address {
        true => (b"ipvlan", &0_u16.to_ne_bytes()),
        false => (b"macvlan", &4_u32.to_ne_bytes()),
    };
    Message::link(CREATE, 0, false)
        .put(NAME, b"eth0\0")
        .put(OVER, &over.to_ne_bytes())
        .put(NETWORK, &network.as_raw_fd().to_ne_bytes())
        .nest(ABOUT, |m| m.put(KIND, kind).nest(DATA, |m| m.put(1, how)))
        .send()?;
    within(network, || {
        Message::link(0, 1, true).send()?;
        let interface = number_of("eth0")?;
        Message::link(0, interface, true).send()?;
        add_address(interface, address, lan.bits)?;
        match lan.gateway {
            Some(gateway) => add_route(interface, None, Some(gateway)),
            None => Ok(()),
        }
    })
}

/// Connects the container whose first process is this one. `folder` is for a file of `pasta`.
pub fn connect(
    process: i32,
    program: &Program,
    folder: &Path,
) -> Result<(Connection, Cables), String> {
    let bad = |what: &str| {
        let what = what.to_owned();
        move |e: io::Error| format!("the network of the container: {what}: {e}")
    };
    let mut cables = Cables::default();
    if program.extra.same_network {
        return Ok((Connection::none(), cables));
    }
    let path = format!("/proc/{process}/ns/net");
    let network = File::open(&path).map_err(bad("not there"))?;
    let own = || Message::link(0, 1, true).send();
    if program.lan.is_some() && program.extra.is_led() {
        return Err("--proxy and --dns-rule are not for the networks of a card".into());
    }
    if let (Some(lan), Some(address)) = (&program.lan, program.address) {
        crate::cards::connect(process, lan, address)
            .map_err(bad(&format!("the card {}", lan.parent)))?;
        return Ok((Connection::none(), cables));
    }
    let near = program.near.as_deref().unwrap_or_default();
    if program.alone || program.inside {
        within(&network, own).map_err(bad("lo"))?;
        // No `pasta`: there is no way out that could be left open.
        if let (false, Some(address)) = (program.alone, program.address) {
            let done = cables.set(process, address, &program.networks, near);
            done.map_err(bad("the cable"))?;
        }
        return Ok((Connection::none(), cables));
    }
    let address = program.address.unwrap_or(NOBODY);
    if program.extra.proxy.is_some() {
        if !program.packets.is_empty() {
            return Err("ports of UDP cannot be published with --proxy, which has no UDP".into());
        }
        // No `pasta` either: the only way out is the proxy.
        let relay = way::start(&network, program, address);
        let relay = relay.map_err(bad("the proxy"))?;
        if let Some(address) = program.address {
            let done = cables.set(process, address, &program.networks, near);
            done.map_err(bad("the cable"))?;
        }
        let connection = Connection {
            pasta: None,
            _relay: relay,
            has_ports: false,
        };
        return Ok((connection, cables));
    }
    let (pasta, takes_whole) = std::thread::scope(|scope| {
        let cable = scope.spawn(|| match program.address {
            Some(address) => cables.set(process, address, &program.networks, near),
            None => Ok(()),
        });
        let pasta = start_pasta(&path, address, program, folder);
        let cable = cable.join().map_err(|_| "a thread has ended".to_owned());
        cable?.map_err(bad("the cable"))?;
        pasta
    })?;
    within(&network, || {
        own()?;
        let interface = number_of("eth0")?;
        // The packets only go to a program of this computer, which takes them this large.
        Message::link(0, interface, true)
            .put(MTU, &65520_u32.to_ne_bytes())
            .send()?;
        add_address(interface, address, 32)?;
        for near in [HOST, NAMES] {
            add_route(interface, Some(near), None)?;
        }
        add_route(interface, None, Some(HOST))
    })
    .map_err(bad("eth0"))?;
    let mut relay = way::start(&network, program, address).map_err(bad("the names"))?;
    if relay.is_none() && !takes_whole {
        // Where Linux has no rules, only what does not fit in a packet is missing.
        relay = way::start_whole(&network).ok();
    }
    let connection = Connection {
        pasta: Some(pasta),
        _relay: relay,
        has_ports: !program.ports.is_empty() || !program.packets.is_empty(),
    };
    Ok((connection, cables))
}

/// The addresses of this computer that lead to a container, as `pasta` wants them.
fn ports(ports: &[(SocketAddr, u16)]) -> Vec<String> {
    let mut all = Vec::new();
    for (from, to) in ports {
        match from.ip() {
            IpAddr::V4(ip) => all.push(format!("{ip}/{}:{to}", from.port())),
            // The containers have no addresses of this kind, and the same port is in the others.
            IpAddr::V6(ip) if ip.is_unspecified() => {
                let any = format!("0.0.0.0/{}:{to}", from.port());
                if !all.contains(&any) {
                    all.push(any);
                }
            }
            IpAddr::V6(_) => {}
        }
    }
    all.sort();
    all.dedup();
    all
}

/// The way from the containers to this computer. Those of before the summer of 2024, as the one of
/// Ubuntu 24.04, do not have it, but do the same with the address of the gateway, which is the same.
const TO_COMPUTER: &str = "--map-host-loopback";

/// Also says whether it takes the questions about names that come by a connection. Those that do not
/// have the way to this computer do not take them.
fn start_pasta(
    network: &str,
    address: Ipv4Addr,
    program: &Program,
    folder: &Path,
) -> Result<(OwnedFd, bool), String> {
    match start_this_pasta(network, address, program, folder, true) {
        Err(why) if why.contains(TO_COMPUTER) => {
            let pasta = start_this_pasta(network, address, program, folder, false)?;
            Ok((pasta, false))
        }
        Ok(pasta) if program.extra.no_host => {
            // It has not been asked for that way.
            let help = Command::new("pasta").arg("--help").output();
            let has = |b: &[u8]| String::from_utf8_lossy(b).contains(TO_COMPUTER);
            Ok((pasta, help.is_ok_and(|h| has(&h.stdout) || has(&h.stderr))))
        }
        done => done.map(|pasta| (pasta, true)),
    }
}

fn start_this_pasta(
    network: &str,
    address: Ipv4Addr,
    program: &Program,
    folder: &Path,
    is_new: bool,
) -> Result<OwnedFd, String> {
    let note = folder.join("pasta.pid");
    let _ = fs::remove_file(&note);
    let is_root = silobox_host::is_root();
    let mut pasta = Command::new("pasta");
    pasta
        .args(["--quiet", "--ipv4-only", "--ns-ifname", "eth0"])
        .args(["--address", &address.to_string(), "--netmask", "24"])
        .args(["--gateway", &HOST.to_string()])
        .args(["--dns-forward", &NAMES.to_string()])
        // Nothing of the container is seen in the ports of this computer unless it is asked for.
        .args(["-T", "none", "-U", "none"])
        .arg("--pid")
        .arg(if is_root { Path::new(LENT_NOTE) } else { &note })
        .stdin(Stdio::null())
        .current_dir("/");
    if program.extra.no_host {
        pasta.arg("--no-map-gw");
    } else if is_new {
        pasta.args([TO_COMPUTER, &HOST.to_string()]);
    }
    if is_root {
        lend_network(&mut pasta, network, folder)?;
    } else {
        pasta.args(["--netns", network]);
    }
    for (option, all) in [("-t", &program.ports), ("-u", &program.packets)] {
        let all = ports(all);
        if all.is_empty() {
            pasta.args([option, "none"]);
        }
        for port in all {
            pasta.args([option, &port]);
        }
    }
    let done = pasta.output().map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => {
            "the network of the containers needs pasta, of the package passt; \
             see silobox doctor, or use --network none"
                .to_owned()
        }
        _ => format!("pasta: {e}"),
    })?;
    if !done.status.success() {
        let why = String::from_utf8_lossy(&done.stderr);
        return Err(format!(
            "the network of the container: pasta: {}",
            why.trim()
        ));
    }
    let number = fs::read_to_string(&note).ok();
    let _ = fs::remove_file(&note);
    let number = number.and_then(|n| n.trim().parse().ok());
    let number = number.ok_or("pasta has not said its number")?;
    sys::open_process(number).map_err(|e| format!("pasta has ended: {e}"))
}

/// Where the `pasta` of root has the folder of the container: distributions with AppArmor only let it
/// have files there, or in the home of the user, or in `/run/user`. The door has a folder of its own
/// because `pasta` also reads the one where it is, and it may not read `/tmp` itself.
const LENT: &CStr = c"/tmp";
const LENT_NOTE: &str = "/tmp/pasta.pid";
const LENT_DOOR: &CStr = c"/tmp/door/net";

/// Lets the `pasta` of root into a network. It leaves most of its rights before it looks for it, and
/// then it cannot see what is of another process, but it can open a file. So the network is
/// put in one of the folder, where only this `pasta` sees it. The file has to stay: it ends without
/// it.
fn lend_network(pasta: &mut Command, network: &str, folder: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    let bad = |e: io::Error| format!("the network of the container: {}: {e}", folder.display());
    let door = folder.join("door");
    fs::create_dir_all(&door).map_err(bad)?;
    File::create(door.join("net")).map_err(bad)?;
    let text = |bytes: &[u8]| CString::new(bytes).map_err(|e| bad(e.into()));
    let network = text(network.as_bytes())?;
    let folder = text(folder.as_os_str().as_bytes())?;
    // Not as `nobody`, who could not open it.
    pasta.args(["--runas", "0:0", "--netns"]);
    pasta.arg(std::ffi::OsStr::from_bytes(LENT_DOOR.to_bytes()));
    // SAFETY: only makes calls that are good between `fork` and `exec`, with texts made before.
    unsafe {
        pasta.pre_exec(move || {
            sys::unshare(libc::CLONE_NEWNS)?;
            let private = libc::MS_REC | libc::MS_PRIVATE;
            sys::mount(None, c"/", None, private, None)?;
            sys::mount(Some(&folder), LENT, None, libc::MS_BIND, None)?;
            sys::mount(Some(&network), LENT_DOOR, None, libc::MS_BIND, None)
        });
    }
    Ok(())
}

/// The text of `/etc/resolv.conf`: who knows the names, and how this computer looks for them.
pub fn names(program: &Program) -> String {
    let extra = &program.extra;
    if program.inside {
        // Nobody could answer, and it is better to know it at once.
        return String::new();
    }
    if extra.is_led() && extra.names.is_empty() {
        // Whoever asks, it is silobox that answers.
        return format!("nameserver {NAMES}\n");
    }
    let own = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    if (extra.same_network || crate::plain::is_on()) && extra.names.is_empty() {
        // Android does not say it, and these are the ones that it uses itself when it knows none.
        return if own.contains("nameserver") {
            own
        } else {
            "nameserver 8.8.8.8\nnameserver 8.8.4.4\n".into()
        };
    }
    let mut out = String::new();
    for address in &extra.names {
        out += &format!("nameserver {address}\n");
    }
    if out.is_empty() && program.lan.is_some() {
        // Those of the computer, if they can be found from another one.
        let more = fs::read_to_string("/run/systemd/resolve/resolv.conf").unwrap_or_default();
        let all = own.lines().chain(more.lines());
        let good = all.filter(|l| l.starts_with("nameserver ") && !l.contains(" 127."));
        out = good.map(|l| format!("{l}\n")).collect();
        if out.is_empty() {
            out = "nameserver 8.8.8.8\nnameserver 8.8.4.4\n".into();
        }
    }
    if out.is_empty() {
        out = format!("nameserver {NAMES}\n");
    }
    for line in own.lines() {
        if line.starts_with("search ") || line.starts_with("options ") {
            // This one is for a server that is only of the computer.
            let line = line.replace(" edns0", "").replace(" trust-ad", "");
            if line.contains(' ') {
                out += &format!("{line}\n");
            }
        }
    }
    out
}

/// Gives each packet that comes to a container or goes from it to `to`, until it says that it is
/// enough, or the container ends. The first one is empty.
pub fn capture(process: i32, mut to: impl FnMut(Duration, &[u8]) -> bool) -> io::Result<()> {
    /// `PACKET_OUTGOING`, which the crate does not have for Android.
    const GOES: u8 = 4;
    let network = File::open(format!("/proc/{process}/ns/net"))?;
    let all = i32::from((libc::ETH_P_ALL as u16).to_be());
    let packets = within(&network, || {
        let packets = socket(libc::AF_PACKET, libc::SOCK_DGRAM, all)?;
        let size: i32 = 8 << 20;
        // SAFETY: the number is as large as it is said.
        unsafe {
            let size = (&raw const size).cast();
            let number = packets.as_raw_fd();
            libc::setsockopt(number, libc::SOL_SOCKET, libc::SO_RCVBUF, size, 4);
        }
        Ok(packets)
    })?;
    drop(network);
    let container = sys::open_process(process)?;
    let mut buffer = vec![0_u8; 1 << 17];
    // One with nothing says that it has begun.
    if !to(Duration::ZERO, &[]) {
        return Ok(());
    }
    loop {
        let mut wait = [packets.as_raw_fd(), container.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        // SAFETY: there are two, and they can be written.
        unsafe { libc::poll(wait.as_mut_ptr(), 2, -1) };
        if wait[0].revents == 0 {
            if wait[1].revents != 0 {
                return Ok(());
            }
            continue;
        }
        // SAFETY: zero is good for the structure, and all the sizes are the ones of what is given.
        let (read, from) = unsafe {
            let mut from: libc::sockaddr_ll = std::mem::zeroed();
            let mut size = size_of_val(&from) as u32;
            let (to, room) = (buffer.as_mut_ptr().cast(), buffer.len());
            let whose = (&raw mut from).cast();
            let read = libc::recvfrom(packets.as_raw_fd(), to, room, 0, whose, &mut size);
            (sys::check(read as i64)?, from)
        };
        // Only what is of IP. What this computer says to a published port comes by the interface of
        // the container for itself, where each packet is seen when it goes and when it comes.
        let protocol = i32::from(u16::from_be(from.sll_protocol));
        let is_ip = protocol == libc::ETH_P_IP || protocol == libc::ETH_P_IPV6;
        let is_again = from.sll_ifindex == 1 && from.sll_pkttype == GOES;
        if is_again || !is_ip {
            continue;
        }
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        if !to(time, &buffer[..read as usize]) {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_goes_inside_counts_in_what_it_is_in() {
        let m = Message::link(0, 1, true).nest(ABOUT, |m| m.put(KIND, b"veth!"));
        // 16 of the header and 16 of the interface, and then 4 and 4 + 5 and 3 to fill.
        assert_eq!(m.0.len(), 48);
        assert_eq!(m.0[32..34], 16_u16.to_ne_bytes());
        assert_eq!(m.0[36..38], 9_u16.to_ne_bytes());
    }

    #[test]
    fn each_network_has_its_bridge() {
        assert_eq!(bridge_of("nat"), BRIDGE);
        let (a, b) = (bridge_of("network/a"), bridge_of("network/b"));
        assert!(a != b && a != BRIDGE && a.len() == 15 && a.is_ascii());
    }

    #[test]
    fn the_same_port_is_only_said_once() {
        let all = ["0.0.0.0:80", "[::]:80", "127.0.0.1:81"].map(|a| (a.parse().unwrap(), 8080));
        assert_eq!(ports(&all), ["0.0.0.0/80:8080", "127.0.0.1/81:8080"]);
    }
}
