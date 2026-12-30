//! The connections of a container with the outside.
//!
//! Only the supervisor has sockets of macOS. A thread of it moves the data between them and the
//! [pipes](crate::pipe) of the sockets of the container.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::mem::ManuallyDrop;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::sync::atomic::Ordering;
use std::time::Duration;

use silobox_common::way::{Step, Talk};

use crate::audit;
use crate::echo;
use crate::errno::Errno;
use crate::kernel::Key;
use crate::near::{self, Kind};
use crate::net::{
    By, HOST, Net, Outside, Passed, SAME, Work, count, from_windows, not_by_proxy, to_windows,
};
use crate::pipe::{Address, LARGE, key};
use crate::queue::Queue;
use crate::shared::{self, kernel};

const BUFFER: usize = 128 << 10;
/// What is not a socket.
const NONE: RawFd = -1;
/// How the queue calls the pipe that tells that there is something to do.
const KICKED: usize = usize::MAX;

struct Connection {
    socket: RawFd,
    packets: bool,
    six: bool,
    /// Whether it is with other containers.
    near: bool,
    connecting: bool,
    /// What is said to a proxy, until it lets the container through.
    talk: Option<Talk>,
    /// Whether there may be something to read, or room to write: until macOS says that not.
    readable: bool,
    writable: bool,
    /// What the container has sent, and macOS has not taken yet: from where, and to whom.
    sending: Option<(usize, Address)>,
    buffer: Vec<u8>,
    /// Nothing else comes, and nothing else goes.
    ended: bool,
    shut: bool,
}

/// An address as macOS has it.
fn store(address: SocketAddr, six: bool) -> (libc::sockaddr_storage, u32) {
    // SAFETY: zeros are right for a structure of numbers.
    let mut out: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let place = &raw mut out;
    let ip = match address.ip().to_canonical() {
        IpAddr::V4(ip) => to_windows(ip).into(),
        six => six,
    };
    // SAFETY: the structure has room for both, which only have numbers.
    unsafe {
        match ip {
            IpAddr::V4(ip) if !six => {
                let size = size_of::<libc::sockaddr_in>();
                let a = &mut *place.cast::<libc::sockaddr_in>();
                #[cfg(target_os = "macos")]
                {
                    a.sin_len = size as u8;
                }
                a.sin_family = libc::AF_INET as libc::sa_family_t;
                a.sin_port = address.port().to_be();
                a.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
                (out, size as u32)
            }
            _ => {
                let ip = match ip {
                    IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                    IpAddr::V6(ip) => ip,
                };
                let size = size_of::<libc::sockaddr_in6>();
                let a = &mut *place.cast::<libc::sockaddr_in6>();
                #[cfg(target_os = "macos")]
                {
                    a.sin6_len = size as u8;
                }
                a.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                a.sin6_port = address.port().to_be();
                a.sin6_addr.s6_addr = ip.octets();
                (out, size as u32)
            }
        }
    }
}

/// An address of macOS as the container has to see it.
fn seen(address: SocketAddr) -> SocketAddr {
    let ip = match address.ip().to_canonical() {
        ip if ip.is_loopback() && SAME.load(Ordering::Relaxed) => ip,
        IpAddr::V4(ip) => from_windows(ip).into(),
        IpAddr::V6(ip) if ip.is_loopback() => HOST.into(),
        six => six,
    };
    SocketAddr::new(ip, address.port())
}

fn load(address: &libc::sockaddr_storage) -> SocketAddr {
    let place = &raw const *address;
    // SAFETY: the family tells which of them it is.
    unsafe {
        if i32::from(address.ss_family) == libc::AF_INET6 {
            let a = place.cast::<libc::sockaddr_in6>().read();
            let ip = std::net::Ipv6Addr::from(a.sin6_addr.s6_addr);
            SocketAddr::new(ip.into(), u16::from_be(a.sin6_port))
        } else if i32::from(address.ss_family) == libc::AF_UNIX {
            near::load(&place.cast::<libc::sockaddr_un>().read())
                .unwrap_or(SocketAddr::from((HOST, 0)))
        } else {
            let a = place.cast::<libc::sockaddr_in>().read();
            let ip = std::net::Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes());
            SocketAddr::new(ip.into(), u16::from_be(a.sin_port))
        }
    }
}

/// The last mistake of macOS.
fn last() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// What Linux calls a mistake of macOS.
fn error(number: i32) -> Errno {
    match number {
        libc::ECONNREFUSED => Errno::CONNREFUSED,
        libc::ETIMEDOUT => Errno::TIMEDOUT,
        libc::ENETUNREACH | libc::ENETDOWN => Errno::NETUNREACH,
        libc::EHOSTUNREACH | libc::EHOSTDOWN | libc::EADDRNOTAVAIL => Errno::HOSTUNREACH,
        _ => Errno::CONNRESET,
    }
}

fn set(socket: RawFd, level: i32, option: i32, value: i32) {
    // SAFETY: a number, with its size.
    unsafe { libc::setsockopt(socket, level, option, (&raw const value).cast(), 4) };
}

fn bind(socket: RawFd, to: SocketAddr, six: bool) -> Result<(), i32> {
    let (address, size) = store(to, six);
    // SAFETY: the address says its size.
    match unsafe { libc::bind(socket, (&raw const address).cast(), size) } {
        0 => Ok(()),
        _ => Err(last()),
    }
}

/// Starts connecting. Returns whether it is done already.
fn connect(socket: RawFd, to: SocketAddr, six: bool) -> Result<bool, i32> {
    if let Some(whose) = near::of(to.ip()) {
        return connect_near(socket, whose, to.port()).map(|()| true);
    }
    let (to, size) = store(to, six);
    // SAFETY: the address says its size.
    if unsafe { libc::connect(socket, (&raw const to).cast(), size) } == 0 {
        return Ok(true);
    }
    match last() {
        libc::EINPROGRESS => Ok(false),
        other => Err(other),
    }
}

/// Connects to another container, which macOS does at once.
fn connect_near(socket: RawFd, whose: u8, port: u16) -> Result<(), i32> {
    let number = |e: std::io::Error| e.raw_os_error().unwrap_or(libc::EHOSTUNREACH);
    let own = kernel(|k| k.net.address).ok_or(libc::EHOSTUNREACH)?;
    let own = near::of(own.into()).ok_or(libc::EHOSTUNREACH)?;
    // For the other container to know who it is.
    let mine = near::bind(socket, own, 0, Kind::Connection).map_err(number)?;
    let (address, size) = near::store(whose, port, Kind::Stream).map_err(number)?;
    // SAFETY: the address says its size.
    let result = unsafe { libc::connect(socket, (&raw const address).cast(), size) };
    let error = last();
    near::forget(own, mine, Kind::Connection);
    match (result, error) {
        (0, _) if near::is_own(socket) => Ok(()),
        _ if !near::is_there(whose) => Err(libc::EHOSTUNREACH),
        _ => Err(libc::ECONNREFUSED),
    }
}

/// Runs for as long as the supervisor.
pub fn run() {
    let port = shared::port();
    let queue = Queue::new();
    queue.listen(port, false, KICKED);
    let mut all: HashMap<u32, Connection> = HashMap::new();
    let mut listeners = HashMap::new();
    let mut here = HashMap::new();
    loop {
        for event in queue.wait() {
            if event.id == KICKED {
                look(&mut all, (&mut listeners, &mut here), (port, &queue));
                continue;
            }
            let id = event.id as u32;
            if let Some(c) = all.get_mut(&id) {
                c.readable |= event.reads;
                c.writable |= event.writes;
                if c.connecting && event.writes {
                    arrive(c, id);
                }
            }
            advance(&mut all, id);
        }
    }
}

/// Does what the container has asked for.
fn look(
    all: &mut HashMap<u32, Connection>,
    (listeners, here): (
        &mut HashMap<u16, RawFd>,
        &mut HashMap<SocketAddr, Vec<RawFd>>,
    ),
    (port, queue): (RawFd, &Queue),
) {
    let mut bytes = [0_u8; 256];
    // SAFETY: it says how much room there is.
    while unsafe { libc::read(port, bytes.as_mut_ptr().cast(), bytes.len()) } > 0 {}
    let (work, kicks) = kernel(|k| {
        (
            std::mem::take(&mut k.net.work),
            std::mem::take(&mut k.net.kicks),
        )
    });
    for (id, work) in work {
        match work {
            Work::Echo(question) => echo::send(question),
            Work::Listen(port) => open(listeners, port),
            Work::Here(at) => open_here(here, at),
            Work::Cut => {
                if let Some(c) = all.get_mut(&id) {
                    broken(c, id);
                }
                advance(all, id);
            }
            work => start(all, id, &work, queue),
        }
    }
    for &id in &kicks {
        advance(all, id);
    }
    // What they have is of the container.
    kernel(|_| drop(kicks));
}

/// Has a thread that listens end. In Linux it is the one that closes it, as it would go on waiting.
fn stop(socket: RawFd) {
    // SAFETY: takes no pointers.
    unsafe {
        if cfg!(target_os = "macos") {
            libc::close(socket);
        } else {
            libc::shutdown(socket, libc::SHUT_RDWR);
        }
    }
}

fn is_taken(error: &std::io::Error) -> bool {
    let kinds = [ErrorKind::AddrInUse, ErrorKind::PermissionDenied];
    kinds.contains(&error.kind())
}

/// Listens at an address of this computer for a program that does, or stops if none does any more.
fn open_here(all: &mut HashMap<SocketAddr, Vec<RawFd>>, at: SocketAddr) {
    let listens = kernel(|k| k.net.who_listens(at).is_some());
    if listens && !all.contains_key(&at) {
        let own = kernel(|k| k.net.own());
        let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, at.port()));
        let wanted = match at.ip().to_canonical() {
            // One of the sixth version is for both.
            IpAddr::V6(ip) if ip.is_unspecified() => vec![any, at],
            IpAddr::V4(ip) if ip == own => vec![any],
            ip => vec![SocketAddr::new(ip, at.port())],
        };
        let mut sockets = Vec::new();
        let mut done = true;
        for at in wanted {
            match publish(at, at.port()) {
                Ok(socket) => sockets.push(socket),
                Err(e) => done &= !sockets.is_empty() && !is_taken(&e),
            }
        }
        if !done {
            sockets.drain(..).for_each(stop);
        }
        all.insert(at, sockets);
        kernel(|k| {
            k.net.here.push((at, done));
            if let Some(socket) = k.net.who_listens(at) {
                let key = key(&socket);
                k.wake(&[key]);
            }
        });
    } else if !listens && let Some(sockets) = all.remove(&at) {
        sockets.into_iter().for_each(stop);
        kernel(|k| k.net.here.retain(|h| h.0 != at));
    }
}

/// Opens a port for other containers, or closes it if nobody listens there any more.
fn open(all: &mut HashMap<u16, RawFd>, port: u16) {
    let (listens, own) = kernel(|k| (k.net.listens(port), k.net.address));
    let Some(own) = own else { return };
    if listens && !all.contains_key(&port) {
        match publish_near(own, port) {
            Ok(socket) => {
                all.insert(port, socket);
                kernel(|k| k.net.open.push(port));
            }
            Err(e) => {
                // Told once.
                all.insert(port, NONE);
                eprintln!("silobox: other containers cannot come to port {port}: {e}");
            }
        }
    } else if !listens && let Some(socket) = all.remove(&port) {
        stop(socket);
        if let Some(own) = near::of(own.into()) {
            near::forget(own, port, Kind::Stream);
        }
        kernel(|k| k.net.open.retain(|&p| p != port));
    }
}

fn start(all: &mut HashMap<u32, Connection>, id: u32, work: &Work, queue: &Queue) {
    audit::opens(id, work, who_is);
    let mut talk = None;
    let by = match work {
        Work::Connect(to) => kernel(|k| k.net.by(*to)),
        _ => By::Itself,
    };
    let work = match by {
        By::Itself => work,
        By::Names(at) => &Work::Connect(at),
        By::Proxy(at, proxy, target) => {
            talk = Some(Talk::new(&proxy, target));
            &Work::Connect(at)
        }
        By::Nothing => {
            connected(id, Err(Errno::NETUNREACH));
            audit::closes(id, true);
            return forget(id);
        }
    };
    let (packets, six) = match work {
        Work::Connect(to) => (false, to.ip().to_canonical().is_ipv6()),
        Work::Packets(six, _) => (true, *six),
        // They only have the fourth.
        Work::Near(_) => (true, false),
        Work::Accepted(_) | Work::Listen(_) | Work::Here(_) | Work::Echo(_) | Work::Cut => {
            (false, false)
        }
    };
    let near = match work {
        Work::Connect(to) => near::of(to.ip()).is_some(),
        Work::Near(_) => true,
        _ => false,
    };
    // SAFETY: takes no pointers.
    let socket = unsafe {
        let socket = match work {
            Work::Accepted(socket) => *socket as RawFd,
            _ => libc::socket(
                match (near, six) {
                    (true, _) => libc::AF_UNIX,
                    (_, true) => libc::AF_INET6,
                    _ => libc::AF_INET,
                },
                if packets {
                    libc::SOCK_DGRAM
                } else {
                    libc::SOCK_STREAM
                },
                0,
            ),
        };
        libc::fcntl(socket, libc::F_SETFL, libc::O_NONBLOCK);
        libc::fcntl(socket, libc::F_SETFD, libc::FD_CLOEXEC);
        socket
    };
    // Those with other containers may be of any kind of socket.
    let is_named = near || matches!(work, Work::Accepted(_)) && is_unix(socket);
    if packets || is_named {
        // For the largest ones, that at first it does not take.
        set(socket, libc::SOL_SOCKET, libc::SO_SNDBUF, 1 << 18);
        set(socket, libc::SOL_SOCKET, libc::SO_RCVBUF, 1 << 20);
    } else {
        // The container already joins what is small, or does not want to.
        set(socket, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1);
    }
    let any = if six {
        SocketAddr::from(([0_u16; 8], 0))
    } else {
        SocketAddr::from(any_four())
    };
    // Whether it is still connecting.
    let result = match work {
        Work::Connect(to) => connect(socket, *to, six).map(|done| !done),
        Work::Packets(_, at) => {
            if at.is_some() {
                set(socket, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0);
            }
            bind(socket, at.unwrap_or(any), six).map(|()| false)
        }
        Work::Near(at) => near::of(at.ip())
            .ok_or(libc::EADDRNOTAVAIL)
            .and_then(|own| {
                let done = near::bind(socket, own, at.port(), Kind::Packets);
                done.map_err(|e| e.raw_os_error().unwrap_or(0))
            })
            .map(|_| false),
        Work::Accepted(_) | Work::Listen(_) | Work::Here(_) | Work::Echo(_) | Work::Cut => {
            Ok(false)
        }
    };
    let connecting = match result {
        Ok(connecting) => connecting,
        Err(number) => {
            if let Work::Near(at) = work {
                let port = at.port();
                eprintln!(
                    "silobox: packets of other containers cannot come to port {port}: {number}"
                );
            } else {
                connected(id, Err(error(number)));
            }
            // SAFETY: only this had it.
            unsafe { libc::close(socket) };
            audit::closes(id, true);
            return forget(id);
        }
    };
    if matches!(work, Work::Connect(_)) && !connecting && talk.is_none() {
        audit::meets(id);
        connected(id, Ok(SocketAddr::from(any_four())));
    }
    queue.listen(socket, true, id as usize);
    all.insert(
        id,
        Connection {
            socket,
            packets,
            six,
            near,
            connecting,
            readable: false,
            writable: !connecting,
            sending: talk.as_ref().map(|_| (0, Address::None)),
            buffer: talk.as_ref().map(|t| t.1.clone()).unwrap_or_default(),
            talk: talk.map(|t| t.0),
            ended: false,
            shut: false,
        },
    );
    advance(all, id);
}

/// Who is at the other end of a connection.
fn who_is(socket: usize) -> Option<SocketAddr> {
    // SAFETY: zeros are right for a structure of numbers, and it says how much room there is.
    unsafe {
        let mut address: libc::sockaddr_storage = std::mem::zeroed();
        let mut size = size_of_val(&address) as u32;
        let place = (&raw mut address).cast();
        let done = libc::getpeername(socket as RawFd, place, &mut size);
        (done == 0).then(|| seen(load(&address)))
    }
}

fn any_four() -> ([u8; 4], u16) {
    ([0; 4], 0)
}

fn forget(id: u32) {
    kernel(|k| {
        // Here, and not outside of the lock: what it has is shared.
        k.net.outside.remove(&id);
    });
}

/// Tells the container how a connection went.
fn connected(id: u32, how: Result<SocketAddr, Errno>) {
    kernel(|k| {
        let Some(outside) = k.net.outside.get(&id) else {
            return;
        };
        if let Some(socket) = outside.socket.upgrade() {
            let mut keys = vec![key(&socket)];
            socket.borrow_mut().connected(how, &mut keys);
            k.wake(&keys);
        }
    });
}

/// Counts what has gone through the network.
fn note(net: &Net, bytes: usize, way: impl Fn(&mut Passed) -> &mut [u64; 2]) {
    let mut passed = net.passed.get();
    count(way(&mut passed), bytes);
    net.passed.set(passed);
}

/// Does something with a connection, and wakes those who wait for it.
fn with<T>(id: u32, f: impl FnOnce(&Net, &Outside, &mut Vec<Key>) -> (T, bool)) -> Option<T> {
    kernel(|k| {
        let outside = k.net.outside.get(&id)?;
        let mut keys = Vec::new();
        let (result, wakes) = f(&k.net, outside, &mut keys);
        if wakes {
            keys.extend([key(&outside.input), key(&outside.output)]);
            keys.extend(outside.socket.upgrade().map(|s| key(&s)));
            k.wake(&keys);
        }
        Some(result)
    })
}

/// A connection is there, or cannot be.
fn arrive(c: &mut Connection, id: u32) {
    c.connecting = false;
    let (mut number, mut size) = (0_i32, 4);
    // SAFETY: a number, with its size.
    unsafe {
        let to = (&raw mut number).cast();
        libc::getsockopt(c.socket, libc::SOL_SOCKET, libc::SO_ERROR, to, &mut size);
    }
    if number == 0 && c.talk.is_some() {
        // Not yet: it is only the proxy.
    } else if number == 0 {
        audit::meets(id);
        connected(id, Ok(SocketAddr::from(any_four())));
    } else {
        connected(id, Err(error(number)));
        audit::closes(id, true);
        (c.ended, c.shut) = (true, true);
    }
}

/// Shows what has come to those who look at the packets.
fn show(o: &Outside, bytes: &[u8], keys: &mut Vec<Key>) {
    if shared::taps().any()
        && let Some(socket) = o.socket.upgrade()
    {
        socket.borrow().show_arrived(bytes, None, keys);
    }
}

fn broken(c: &mut Connection, id: u32) {
    (c.ended, c.shut, c.sending) = (true, true, None);
    with(id, |_, o, keys| {
        o.input.borrow_mut().writers = 0;
        o.output.borrow_mut().readers = 0;
        if let Some(socket) = o.socket.upgrade() {
            socket.borrow_mut().broken(keys);
        }
        ((), true)
    });
}

/// Goes on with what is said to the proxy.
fn talk(c: &mut Connection, id: u32) {
    let mut buffer = [0; 4096];
    let failure = loop {
        // The program does not want it any more.
        if !with(id, |_, o, _| (o.input.borrow().readers > 0, false)).unwrap_or(false) {
            break Errno::CONNRESET;
        }
        if let Some((start, _)) = &mut c.sending {
            let part = &c.buffer[*start..];
            // SAFETY: the bytes say their size.
            let sent = unsafe { libc::send(c.socket, part.as_ptr().cast(), part.len(), 0) };
            match usize::try_from(sent) {
                Ok(sent) if sent < part.len() => *start += sent,
                Ok(_) => c.sending = None,
                Err(_) => match last() {
                    libc::EINTR => {}
                    libc::EAGAIN => {
                        c.writable = false;
                        return;
                    }
                    number => break error(number),
                },
            }
            continue;
        }
        if !c.readable {
            return;
        }
        // SAFETY: it says how much room there is.
        let got = unsafe { libc::recv(c.socket, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
        let bytes = match usize::try_from(got) {
            Ok(0) => break Errno::HOSTUNREACH,
            Ok(size) => &buffer[..size],
            Err(_) => match last() {
                libc::EINTR => continue,
                libc::EAGAIN => {
                    c.readable = false;
                    return;
                }
                number => break error(number),
            },
        };
        match c.talk.as_mut().map(|talk| talk.hear(bytes)) {
            Some(Step::Send(more)) if more.is_empty() => {}
            Some(Step::Send(more)) => (c.buffer, c.sending) = (more, Some((0, Address::None))),
            Some(Step::Failed(why)) => break not_by_proxy(why),
            Some(Step::Done(used)) => {
                c.talk = None;
                audit::meets(id);
                connected(id, Ok(SocketAddr::from(any_four())));
                if used < bytes.len() {
                    arrived(id, &bytes[used..]);
                }
                return;
            }
            None => return,
        }
    };
    (c.talk, c.sending, c.ended, c.shut) = (None, None, true, true);
    connected(id, Err(failure));
    audit::closes(id, true);
}

/// Moves what can be moved, and closes what has nothing else to do.
fn advance(all: &mut HashMap<u32, Connection>, id: u32) {
    let Some(c) = all.get_mut(&id) else { return };
    if c.connecting {
        return;
    }
    if c.talk.is_some() {
        talk(c, id);
        if c.talk.is_some() {
            return;
        }
    }
    let mut scratch = Vec::new();
    // Whether anybody is still there.
    let mut left;
    loop {
        while !c.shut && c.writable && send(c, id) {}
        let (room, readers) = with(id, |_, o, _| {
            let input = o.input.borrow();
            ((input.can_write(), input.readers > 0), false)
        })
        .unwrap_or((false, false));
        // The program may have closed it with others at the same port.
        if c.packets && !readers && kernel(|k| k.net.inherit(id)) {
            continue;
        }
        left = readers;
        if !(room && readers && c.readable && !c.ended) {
            break;
        }
        receive(c, id, &mut scratch);
    }
    if c.shut && (c.ended || !left) {
        // SAFETY: only this had it.
        unsafe { libc::close(c.socket) };
        all.remove(&id);
        audit::closes(id, false);
        forget(id);
    }
}

/// Sends something, and tells whether there may be more.
fn send(c: &mut Connection, id: u32) -> bool {
    if c.sending.is_none() {
        c.buffer.resize(BUFFER, 0);
        let buffer = &mut c.buffer;
        let taken = with(id, |_, o, _| {
            let mut output = o.output.borrow_mut();
            let size = output.next_size().min(BUFFER);
            match output.take(&mut buffer[..size], false) {
                Ok(taken) => (Some((taken.size, taken.from)), taken.was_full),
                Err(_) => (None, false),
            }
        });
        // Nothing yet.
        let Some((size, from)) = taken.flatten() else {
            return false;
        };
        // The copy that the state of the container has cannot be kept.
        let mut to = Address::None;
        to.clone_from(&from);
        if size == 0 && to == Address::None {
            c.shut = true;
            // SAFETY: the socket is ours.
            unsafe { libc::shutdown(c.socket, libc::SHUT_WR) };
            return false;
        }
        c.buffer.truncate(size);
        c.sending = Some((0, to));
    }
    let Some((start, to)) = &mut c.sending else {
        return false;
    };
    let part = &c.buffer[*start..];
    // SAFETY: the bytes and the address say their sizes.
    let sent = unsafe {
        if let Address::Net(to) = to
            && c.near
        {
            let whose = near::of(to.ip()).unwrap_or_default();
            // If it is not there, it is lost.
            let Ok((to, length)) = near::store(whose, to.port(), Kind::Packets) else {
                c.sending = None;
                return true;
            };
            let to = (&raw const to).cast();
            libc::sendto(c.socket, part.as_ptr().cast(), part.len(), 0, to, length)
        } else if let Address::Net(to) = to {
            let (to, length) = store(*to, c.six);
            let to = (&raw const to).cast();
            libc::sendto(c.socket, part.as_ptr().cast(), part.len(), 0, to, length)
        } else {
            libc::send(c.socket, part.as_ptr().cast(), part.len(), 0)
        }
    };
    let Ok(sent) = usize::try_from(sent) else {
        match last() {
            libc::EINTR => return true,
            libc::EAGAIN => c.writable = false,
            // The next ones may arrive. With no room in the network, they are lost.
            _ if c.packets => {
                c.sending = None;
                return true;
            }
            _ => broken(c, id),
        }
        return false;
    };
    let with = match to {
        Address::Net(to) => Some(*to),
        _ => None,
    };
    audit::moves(id, true, with, &part[..sent.min(part.len())]);
    kernel(|k| note(&k.net, sent, |p| &mut p.sent));
    *start += sent;
    if c.packets || *start >= c.buffer.len() {
        c.sending = None;
    }
    true
}

fn receive(c: &mut Connection, id: u32, buffer: &mut Vec<u8>) {
    buffer.resize(BUFFER.min(LARGE), 0);
    // SAFETY: zeros are right for a structure of numbers.
    let mut from: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut length = size_of_val(&from) as u32;
    let got = if c.packets && c.near {
        near::receive(c.socket, buffer, &mut from)
    } else {
        // SAFETY: each one says how much room there is.
        unsafe {
            let place = (&raw mut from).cast();
            let to = buffer.as_mut_ptr().cast();
            libc::recvfrom(c.socket, to, buffer.len(), 0, place, &mut length)
        }
    };
    let Ok(size) = usize::try_from(got) else {
        match last() {
            libc::EINTR => {}
            libc::EAGAIN => c.readable = false,
            // Of a packet that did not arrive.
            _ if c.packets => {}
            _ => broken(c, id),
        }
        return;
    };
    let bytes = &buffer[..size];
    if c.packets {
        let from = seen(load(&from));
        audit::moves(id, false, Some(from), bytes);
        return receive_packet(id, bytes, from);
    }
    c.ended = size == 0;
    arrived(id, bytes);
}

/// Gives the container what has come by a connection. Nothing is that no more will.
fn arrived(id: u32, bytes: &[u8]) {
    if !bytes.is_empty() {
        audit::moves(id, false, None, bytes);
    }
    with(id, |net, o, keys| {
        if !bytes.is_empty() {
            note(net, bytes.len(), |p| &mut p.received);
        }
        show(o, bytes, keys);
        let mut input = o.input.borrow_mut();
        if bytes.is_empty() {
            input.writers = 0;
            input.changes += 1;
        } else {
            let _ = input.give(bytes, Address::None, Vec::new());
        }
        ((), true)
    });
}

fn receive_packet(id: u32, bytes: &[u8], from: SocketAddr) {
    kernel(|k| {
        note(&k.net, bytes.len(), |p| &mut p.received);
        k.net.learn(from, bytes);
        let Some(outside) = k.net.outside.get(&id) else {
            return;
        };
        let mut keys = vec![key(&outside.output)];
        if let Some(socket) = k.net.target(outside, from) {
            socket.borrow().show_arrived(bytes, Some(from), &mut keys);
            let from = Outside::seen_from(&socket, Address::Net(from));
            if let Some(input) = socket.borrow().input() {
                let _ = input.borrow_mut().give(bytes, from, Vec::new());
                keys.push(key(&input));
            }
            keys.push(key(&socket));
        }
        k.wake(&keys);
    });
}

/// Takes the packets to an address of this computer to a port of the container, and back.
pub fn publish_packets(at: SocketAddr, to: u16) -> std::io::Result<()> {
    // The socket will be one of the sixth version, that also takes the fourth.
    let ip = match at.ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    let own = at;
    let at = SocketAddr::from((ip, at.port()));
    // Only to know now if somebody has it. The container takes it when it wants it.
    if !own.is_ipv6() || cfg!(target_os = "macos") {
        std::net::UdpSocket::bind(own)?;
    }
    kernel(|k| k.net.published.push((to, at)));
    Ok(())
}

/// Whether a socket is one of those between containers.
fn is_unix(socket: RawFd) -> bool {
    // SAFETY: zeros are right for a structure of numbers, and it says how much room there is.
    unsafe {
        let mut address: libc::sockaddr_storage = std::mem::zeroed();
        let mut size = size_of_val(&address) as u32;
        libc::getsockname(socket, (&raw mut address).cast(), &mut size) == 0
            && i32::from(address.ss_family) == libc::AF_UNIX
    }
}

/// Gives a connection to the container. Returns whether somebody was waiting for it.
fn give(port: u16, from: SocketAddr, socket: RawFd) -> bool {
    kernel(|k| {
        let keys = k.net.accept(port, from, socket as usize)?;
        k.wake(&keys);
        Some(())
    })
    .is_some()
}

/// Takes the connections of other containers to a port of this one, in the same way.
fn publish_near(own: Ipv4Addr, port: u16) -> std::io::Result<RawFd> {
    const WAITING: i32 = 1024;
    let own = near::of(own.into()).ok_or(ErrorKind::AddrNotAvailable)?;
    // SAFETY: takes no pointers.
    let socket = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if socket < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let ready = near::bind(socket, own, port, Kind::Stream).and_then(|_| {
        // SAFETY: takes no pointers.
        match unsafe { libc::listen(socket, WAITING) } {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        }
    });
    if let Err(error) = ready {
        // SAFETY: only this had it.
        unsafe { libc::close(socket) };
        return Err(error);
    }
    std::thread::spawn(move || {
        loop {
            // SAFETY: zeros are right for a structure of numbers, and it says how much room there
            // is.
            let (connection, from) = unsafe {
                let mut from: libc::sockaddr_storage = std::mem::zeroed();
                let mut size = size_of_val(&from) as u32;
                let place = (&raw mut from).cast();
                (libc::accept(socket, place, &mut size), from)
            };
            if connection < 0 {
                match last() {
                    libc::ECONNABORTED | libc::EINTR => continue,
                    libc::EMFILE | libc::ENFILE => std::thread::sleep(PAUSE),
                    _ => {
                        if !cfg!(target_os = "macos") {
                            // SAFETY: nobody else closes it.
                            unsafe { libc::close(socket) };
                        }
                        return;
                    }
                }
            } else if !near::is_own(connection) || !give(port, load(&from), connection) {
                // SAFETY: nobody else has it.
                unsafe { libc::close(connection) };
            }
        }
    });
    Ok(socket)
}

/// To let others go when there is no room for more.
const PAUSE: Duration = Duration::from_millis(50);

/// Listens at an address. One of the sixth version leaves those of the fourth for others.
fn listen(at: SocketAddr) -> std::io::Result<TcpListener> {
    if !at.is_ipv6() {
        return TcpListener::bind(at);
    }
    // SAFETY: the structures have the sizes that are said, and nobody else has the new socket.
    unsafe {
        let socket = libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0);
        if socket < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let listener = TcpListener::from_raw_fd(socket);
        libc::fcntl(socket, libc::F_SETFD, libc::FD_CLOEXEC);
        for (level, name) in [
            (libc::IPPROTO_IPV6, libc::IPV6_V6ONLY),
            (libc::SOL_SOCKET, libc::SO_REUSEADDR),
        ] {
            let on = 1_i32;
            libc::setsockopt(socket, level, name, (&raw const on).cast(), 4);
        }
        let (address, size) = store(at, true);
        let place = (&raw const address).cast();
        if libc::bind(socket, place, size) != 0 || libc::listen(socket, 128) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(listener)
    }
}

/// Takes the connections to an address of this computer to a port of the container, until the
/// socket that it returns is closed.
pub fn publish(at: SocketAddr, port: u16) -> std::io::Result<RawFd> {
    let listener = ManuallyDrop::new(listen(at)?);
    let socket = listener.as_raw_fd();
    std::thread::spawn(move || {
        for connection in listener.incoming() {
            let connection = match connection {
                Ok(connection) => connection,
                Err(e) => match (e.kind(), e.raw_os_error()) {
                    // Only that connection was over.
                    (ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted, _) => continue,
                    (_, Some(libc::EMFILE | libc::ENFILE)) => {
                        std::thread::sleep(PAUSE);
                        continue;
                    }
                    _ => return,
                },
            };
            let Ok(from) = connection.peer_addr() else {
                continue;
            };
            let handle = connection.as_raw_fd();
            let from = seen(from);
            if give(port, from, handle) {
                // The bridge has it from now on.
                let _ = connection.into_raw_fd();
            }
        }
    });
    Ok(socket)
}

/// Makes the bridge look.
pub fn kick(net: &mut Net, id: u32) {
    let first = net.kicks.is_empty();
    if id != 0 && !net.kicks.contains(&id) {
        net.kicks.push(id);
    }
    if first || id == 0 {
        shared::post();
    }
}
