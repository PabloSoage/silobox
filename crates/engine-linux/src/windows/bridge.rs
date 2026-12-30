//! The connections of a container with the outside.
//!
//! Only the supervisor has sockets of Windows. A thread of it moves the data between them and
//! the [pipes](crate::pipe) of the sockets of the container.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::mem::ManuallyDrop;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::os::windows::io::{AsRawSocket, IntoRawSocket};
use std::ptr::{null, null_mut};
use std::sync::atomic::Ordering;

use silobox_common::way::{Step, Talk};

use windows_sys::Win32::Foundation::{GetLastError, HANDLE};
use windows_sys::Win32::Networking::WinSock::*;
use windows_sys::Win32::System::IO::{
    CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED,
};

use crate::audit;
use crate::doors::{self, Kind, Known};
use crate::echo;
use crate::errno::Errno;
use crate::kernel::Key;
use crate::net::{
    By, HOST, Net, Outside, Passed, SAME, Work, count, from_windows, not_by_proxy, to_windows,
};
use crate::pipe::{Address, LARGE, key};
use crate::shared::{self, kernel};

const BUFFER: usize = 128 << 10;

/// Something that Windows does meanwhile. The first field is the one it knows it by.
#[repr(C)]
struct Operation {
    state: OVERLAPPED,
    going: bool,
    buffer: Vec<u8>,
}

impl Operation {
    fn new() -> Self {
        Self {
            state: OVERLAPPED::default(),
            going: false,
            buffer: Vec::new(),
        }
    }

    fn part(&mut self) -> WSABUF {
        WSABUF {
            len: self.buffer.len() as u32,
            buf: self.buffer.as_mut_ptr(),
        }
    }
}

struct Connection {
    socket: SOCKET,
    packets: bool,
    six: bool,
    connecting: bool,
    /// What is said to a proxy, until it lets the container through, and what comes first.
    talk: Option<(Talk, Vec<u8>)>,
    receiving: Operation,
    sending: Operation,
    /// Of the packet that is coming.
    from: SOCKADDR_STORAGE,
    from_size: i32,
    /// Nothing else comes, and nothing else goes.
    ended: bool,
    shut: bool,
    closed: bool,
    /// For the packets of other containers: its own address, and where their ports are.
    near: Option<(Ipv4Addr, Known)>,
    /// The port of this computer where it is, for those.
    real: u16,
    /// To whom the last packet went.
    to: Option<SocketAddr>,
}

/// An address as Windows has it.
fn store(address: SocketAddr, six: bool) -> (SOCKADDR_STORAGE, i32) {
    let mut out = SOCKADDR_STORAGE::default();
    let place = &raw mut out;
    let ip = match address.ip().to_canonical() {
        IpAddr::V4(ip) => to_windows(ip).into(),
        six => six,
    };
    // SAFETY: the structure has room for both, which only have numbers.
    unsafe {
        match ip {
            IpAddr::V4(ip) if !six => {
                let a = &mut *place.cast::<SOCKADDR_IN>();
                a.sin_family = AF_INET;
                a.sin_port = address.port().to_be();
                a.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
                (out, size_of::<SOCKADDR_IN>() as i32)
            }
            _ => {
                let ip = match ip {
                    IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                    IpAddr::V6(ip) => ip,
                };
                let a = &mut *place.cast::<SOCKADDR_IN6>();
                a.sin6_family = AF_INET6;
                a.sin6_port = address.port().to_be();
                a.sin6_addr.u.Byte = ip.octets();
                (out, size_of::<SOCKADDR_IN6>() as i32)
            }
        }
    }
}

/// An address of Windows as the container has to see it.
fn seen(address: SocketAddr) -> SocketAddr {
    let ip = match address.ip().to_canonical() {
        ip if ip.is_loopback() && SAME.load(Ordering::Relaxed) => ip,
        IpAddr::V4(ip) => from_windows(ip).into(),
        IpAddr::V6(ip) if ip.is_loopback() => HOST.into(),
        six => six,
    };
    SocketAddr::new(ip, address.port())
}

fn load(address: &SOCKADDR_STORAGE) -> SocketAddr {
    let place = &raw const *address;
    // SAFETY: the family tells which of them it is.
    unsafe {
        if address.ss_family == AF_INET6 {
            let a = place.cast::<SOCKADDR_IN6>().read();
            let ip = std::net::Ipv6Addr::from(a.sin6_addr.u.Byte);
            SocketAddr::new(ip.into(), u16::from_be(a.sin6_port))
        } else {
            let a = place.cast::<SOCKADDR_IN>().read();
            let ip = std::net::Ipv4Addr::from(a.sin_addr.S_un.S_addr.to_ne_bytes());
            SocketAddr::new(ip.into(), u16::from_be(a.sin_port))
        }
    }
}

/// What Linux calls a mistake of Windows.
fn error(number: u32) -> Errno {
    match number as i32 {
        // The same, as the completion port and as the sockets tell them.
        1225 | WSAECONNREFUSED => Errno::CONNREFUSED,
        121 | 1460 | WSAETIMEDOUT => Errno::TIMEDOUT,
        1231 | WSAENETUNREACH => Errno::NETUNREACH,
        1232 | WSAEHOSTUNREACH => Errno::HOSTUNREACH,
        _ => Errno::CONNRESET,
    }
}

/// Starts connecting. Only a function that has to be asked for does it without waiting.
unsafe fn connect(c: &mut Connection, to: SocketAddr) -> Result<(), u32> {
    // SAFETY: the structures are right, and the connection stays in its place until it is done.
    unsafe {
        let mut function: LPFN_CONNECTEX = None;
        let (mut id, mut size) = (WSAID_CONNECTEX, 0);
        let failed = WSAIoctl(
            c.socket,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw mut id).cast(),
            size_of_val(&id) as u32,
            (&raw mut function).cast(),
            size_of_val(&function) as u32,
            &mut size,
            null_mut(),
            None,
        );
        let any = if c.six { "[::]:0" } else { "0.0.0.0:0" };
        let mut any: SocketAddr = any.parse().map_err(|_| 0_u32)?;
        let mut to = to;
        if let Some(whose) = doors::of(to.ip())
            && let Some(own) = kernel(|k| k.net.address)
        {
            // For the other container to know who it is.
            any.set_ip(own.into());
            let refused = WSAECONNREFUSED as u32;
            to.set_port(doors::find(own, whose, Kind::Stream, to.port()).ok_or(refused)?);
        }
        let (from, from_size) = store(any, c.six);
        let (to, to_size) = store(to, c.six);
        let Some(function) = function.filter(|_| failed == 0) else {
            return Err(WSAGetLastError() as u32);
        };
        if bind(c.socket, (&raw const from).cast(), from_size) != 0 {
            return Err(WSAGetLastError() as u32);
        }
        let state = &raw mut c.sending.state;
        let to = (&raw const to).cast();
        if function(c.socket, to, to_size, null(), 0, null_mut(), state) == 0
            && WSAGetLastError() != WSA_IO_PENDING
        {
            return Err(WSAGetLastError() as u32);
        }
        c.connecting = true;
        c.sending.going = true;
        Ok(())
    }
}

/// Runs for as long as the supervisor.
pub fn run() {
    let port = shared::port();
    let mut all: HashMap<u32, Box<Connection>> = HashMap::new();
    let mut listeners = HashMap::new();
    let mut here = HashMap::new();
    let mut data = WSADATA::default();
    // SAFETY: the structure is right.
    unsafe { WSAStartup(0x202, &mut data) };
    if let Some(own) = kernel(|k| k.net.address)
        && let Err(e) = doors::start(own)
    {
        eprintln!("silobox: other containers cannot come to this one: {e}");
    }
    loop {
        let (mut size, mut id, mut state) = (0, 0, null_mut());
        // SAFETY: all of them are there to be written.
        let ok = unsafe {
            GetQueuedCompletionStatus(port, &mut size, &mut id, &mut state, u32::MAX) != 0
        };
        // SAFETY: takes no arguments.
        let failure = if ok { 0 } else { unsafe { GetLastError() } };
        if state.is_null() {
            let (work, kicks) = kernel(|k| {
                (
                    std::mem::take(&mut k.net.work),
                    std::mem::take(&mut k.net.kicks),
                )
            });
            for (id, work) in work {
                let work = match work {
                    Work::Echo(question) => {
                        echo::send(question);
                        continue;
                    }
                    other => other,
                };
                if let Work::Listen(port) = work {
                    open(&mut listeners, port);
                    continue;
                }
                if let Work::Here(at) = work {
                    open_here(&mut here, at);
                    continue;
                }
                if let Work::Cut = work {
                    if let Some(c) = all.get_mut(&id) {
                        broken(c, id);
                    }
                    advance(&mut all, id);
                    continue;
                }
                start(&mut all, id, &work, port);
            }
            for &id in &kicks {
                advance(&mut all, id);
            }
            continue;
        }
        let id = id as u32;
        if let Some(c) = all.get_mut(&id) {
            done(c, id, state, size as usize, failure);
        }
        advance(&mut all, id);
    }
}

/// Opens a port for other containers, or closes it if nobody listens there any more.
fn open(all: &mut HashMap<u16, SOCKET>, port: u16) {
    let (listens, own, inside) = kernel(|k| (k.net.listens(port), k.net.address, k.net.inside));
    let Some(own) = own else { return };
    if listens && !all.contains_key(&port) {
        // The programs of this computer can find it at the same port, unless it is closed to them or
        // somebody has it.
        let at = |port| SocketAddr::from((to_windows(own), port));
        let usual = (!inside).then(|| take(at(port), port).ok()).flatten();
        match usual.map_or_else(|| take(at(0), port), Ok) {
            Ok(socket) => {
                all.insert(port, socket);
                doors::open(Kind::Stream, port, port_of(socket));
                kernel(|k| k.net.open.push(port));
            }
            Err(e) => {
                // Told once.
                all.insert(port, INVALID_SOCKET);
                eprintln!("silobox: other containers cannot come to port {port}: {e}");
            }
        }
    } else if !listens && let Some(socket) = all.remove(&port) {
        doors::close(Kind::Stream, port_of(socket));
        stop(socket);
        kernel(|k| k.net.open.retain(|&p| p != port));
    }
}

/// Has a thread that listens end.
fn stop(socket: SOCKET) {
    // SAFETY: the thread that has it ends with this, and does not close it.
    unsafe { closesocket(socket) };
}

fn is_taken(error: &std::io::Error) -> bool {
    let kinds = [ErrorKind::AddrInUse, ErrorKind::PermissionDenied];
    kinds.contains(&error.kind())
}

/// Listens at an address of this computer for a program that does, or stops if none does any more.
fn open_here(all: &mut HashMap<SocketAddr, Vec<SOCKET>>, at: SocketAddr) {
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

/// The port of this computer that a socket has. 0 if it has none.
fn port_of(socket: SOCKET) -> u16 {
    let mut address = SOCKADDR_STORAGE::default();
    let mut size = size_of_val(&address) as i32;
    // SAFETY: it says how much room there is.
    match unsafe { getsockname(socket, (&raw mut address).cast(), &mut size) } {
        0 => load(&address).port(),
        _ => 0,
    }
}

fn start(all: &mut HashMap<u32, Box<Connection>>, id: u32, work: &Work, port: HANDLE) {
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
            kernel(|k| {
                // Here, and not outside of the lock: what it has is shared.
                k.net.outside.remove(&id);
            });
            return;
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
    // SAFETY: takes no pointers but an empty one.
    let socket = unsafe {
        match work {
            Work::Accepted(socket) => *socket as SOCKET,
            _ => WSASocketW(
                i32::from(if six { AF_INET6 } else { AF_INET }),
                if packets { SOCK_DGRAM } else { SOCK_STREAM },
                0,
                null(),
                0,
                WSA_FLAG_OVERLAPPED,
            ),
        }
    };
    let mut c = Box::new(Connection {
        socket,
        packets,
        six,
        connecting: false,
        talk,
        receiving: Operation::new(),
        sending: Operation::new(),
        from: SOCKADDR_STORAGE::default(),
        from_size: 0,
        ended: false,
        shut: false,
        closed: false,
        near: None,
        real: 0,
        to: None,
    });
    // SAFETY: the socket is ours, and the options are numbers.
    let failure = unsafe {
        CreateIoCompletionPort(socket as HANDLE, port, id as usize, 0);
        let yes = 1_i32;
        if !packets {
            // The container already joins what is small, or does not want to.
            let yes = (&raw const yes).cast();
            setsockopt(socket, IPPROTO_TCP, TCP_NODELAY, yes, 4);
        }
        match work {
            Work::Connect(to) => connect(&mut c, *to).err(),
            Work::Packets(_, at) => {
                let any = if six { "[::]:0" } else { "0.0.0.0:0" };
                if at.is_some() {
                    let no = 0_i32;
                    let no = (&raw const no).cast();
                    setsockopt(socket, IPPROTO_IPV6, IPV6_V6ONLY, no, 4);
                }
                at.or_else(|| any.parse().ok()).and_then(|any| {
                    let (address, size) = store(any, six);
                    let failed = bind(socket, (&raw const address).cast(), size) != 0;
                    failed.then(|| WSAGetLastError() as u32)
                })
            }
            Work::Near(at) => {
                // As with those that listen.
                let inside = kernel(|k| k.net.inside);
                let first = if inside { 0 } else { at.port() };
                let done = [first, 0].into_iter().any(|port| {
                    let (address, size) = store(SocketAddr::new(at.ip(), port), false);
                    bind(socket, (&raw const address).cast(), size) == 0
                });
                if done && let IpAddr::V4(own) = seen(*at).ip() {
                    c.near = Some((own, Known::default()));
                    c.real = port_of(socket);
                    let port = if at.port() == 0 { c.real } else { at.port() };
                    doors::open(Kind::Packets, port, c.real);
                }
                (!done).then(|| WSAGetLastError() as u32)
            }
            Work::Accepted(_) | Work::Listen(_) | Work::Here(_) | Work::Echo(_) | Work::Cut => None,
        }
    };
    if let Some(number) = failure {
        if let Work::Near(at) = work {
            let port = at.port();
            eprintln!("silobox: packets of other containers cannot come to port {port}: {number}");
        } else {
            connected(id, Err(error(number)));
        }
        audit::closes(id, true);
        c.closed = true;
        // SAFETY: only this had it.
        unsafe { closesocket(socket) };
        kernel(|k| {
            // Here, and not outside of the lock: what it has is shared.
            k.net.outside.remove(&id);
        });
        return;
    }
    all.insert(id, c);
    advance(all, id);
}

/// Who is at the other end of a connection.
fn who_is(socket: usize) -> Option<SocketAddr> {
    let mut address = SOCKADDR_STORAGE::default();
    let mut size = size_of_val(&address) as i32;
    // SAFETY: it says how much room there is.
    let done = unsafe { getpeername(socket as SOCKET, (&raw mut address).cast(), &mut size) };
    (done == 0).then(|| seen(load(&address)))
}

/// Says something to the proxy.
fn say(c: &mut Connection, id: u32, what: Vec<u8>) {
    c.sending.buffer = what;
    c.sending.state = OVERLAPPED::default();
    let part = c.sending.part();
    let state = &raw mut c.sending.state;
    // SAFETY: the connection stays in its place until this is done.
    let failure = unsafe {
        match WSASend(c.socket, &part, 1, null_mut(), 0, state, None) {
            0 => 0,
            _ => WSAGetLastError(),
        }
    };
    c.sending.going = failure == 0 || failure == WSA_IO_PENDING;
    if !c.sending.going {
        give_up(c, id, error(failure as u32));
    }
}

/// The proxy does not let the container through.
fn give_up(c: &mut Connection, id: u32, why: Errno) {
    (c.talk, c.ended, c.shut) = (None, true, true);
    connected(id, Err(why));
    audit::closes(id, true);
}

/// Takes what the proxy has said.
fn hear(c: &mut Connection, id: u32, size: usize, failure: u32) {
    if failure != 0 {
        return give_up(c, id, error(failure));
    }
    let Some((talk, _)) = &mut c.talk else { return };
    match talk.hear(&c.receiving.buffer[..size]) {
        _ if size == 0 => give_up(c, id, Errno::HOSTUNREACH),
        Step::Send(more) if more.is_empty() => {}
        Step::Send(more) => say(c, id, more),
        Step::Failed(why) => give_up(c, id, not_by_proxy(why)),
        Step::Done(used) => {
            c.talk = None;
            audit::meets(id);
            connected(id, Ok(SocketAddr::from(([0; 4], 0))));
            if used < size {
                arrived(id, &c.receiving.buffer[used..size]);
            }
        }
    }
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
fn with<T>(id: u32, f: impl FnOnce(&Outside, &mut Vec<Key>) -> (T, bool)) -> Option<T> {
    kernel(|k| {
        let outside = k.net.outside.get(&id)?;
        let mut keys = Vec::new();
        let (result, wakes) = f(outside, &mut keys);
        if wakes {
            keys.extend([key(&outside.input), key(&outside.output)]);
            keys.extend(outside.socket.upgrade().map(|s| key(&s)));
            k.wake(&keys);
        }
        Some(result)
    })
}

/// Something that was going on has finished.
fn done(c: &mut Connection, id: u32, state: *mut OVERLAPPED, size: usize, failure: u32) {
    if failure == 0 && size > 0 {
        let is_sent = std::ptr::eq(state, &raw const c.sending.state);
        kernel(|k| {
            note(&k.net, size, |p| {
                if is_sent {
                    &mut p.sent
                } else {
                    &mut p.received
                }
            });
        });
    }
    if std::ptr::eq(state, &raw const c.sending.state) {
        c.sending.going = false;
        if failure == 0 && !c.connecting && c.talk.is_none() {
            let size = size.min(c.sending.buffer.len());
            audit::moves(id, true, c.to, &c.sending.buffer[..size]);
        }
        if c.connecting {
            c.connecting = false;
            if failure != 0 {
                connected(id, Err(error(failure)));
                audit::closes(id, true);
                (c.ended, c.shut) = (true, true);
                return;
            }
            // SAFETY: the option has no value.
            unsafe { setsockopt(c.socket, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, null(), 0) };
            if let Some((_, first)) = &mut c.talk {
                // It is only the proxy.
                let first = std::mem::take(first);
                return say(c, id, first);
            }
            audit::meets(id);
            connected(id, Ok(SocketAddr::from(([0; 4], 0))));
        } else if failure != 0 && c.talk.is_some() {
            give_up(c, id, error(failure));
        } else if failure != 0 && !c.packets {
            broken(c, id);
        }
        return;
    }
    c.receiving.going = false;
    if c.talk.is_some() {
        hear(c, id, size, failure);
    } else if c.packets {
        let from = seen(load(&c.from));
        let from = match &mut c.near {
            // Nor do programs of this computer send from there.
            Some((own, known)) if doors::of(from.ip()).is_some() => {
                known.change(*own, Kind::From, from)
            }
            Some(_) => None,
            None => Some(from),
        };
        if failure == 0
            && let Some(from) = from
        {
            let bytes = &c.receiving.buffer[..size];
            audit::moves(id, false, Some(from), bytes);
            kernel(|k| {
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
    } else if failure != 0 {
        broken(c, id);
    } else {
        c.ended = size == 0;
        arrived(id, &c.receiving.buffer[..size]);
    }
}

/// Gives the container what has come by a connection. Nothing is that no more will.
fn arrived(id: u32, bytes: &[u8]) {
    if !bytes.is_empty() {
        audit::moves(id, false, None, bytes);
    }
    with(id, |o, keys| {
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

/// Shows what has come to those who look at the packets.
fn show(o: &Outside, bytes: &[u8], keys: &mut Vec<Key>) {
    if shared::taps().any()
        && let Some(socket) = o.socket.upgrade()
    {
        socket.borrow().show_arrived(bytes, None, keys);
    }
}

fn broken(c: &mut Connection, id: u32) {
    (c.ended, c.shut) = (true, true);
    with(id, |o, keys| {
        o.input.borrow_mut().writers = 0;
        o.output.borrow_mut().readers = 0;
        if let Some(socket) = o.socket.upgrade() {
            socket.borrow_mut().broken(keys);
        }
        ((), true)
    });
}

/// Starts what can be started, and closes what has nothing else to do.
fn advance(all: &mut HashMap<u32, Box<Connection>>, id: u32) {
    let Some(c) = all.get_mut(&id) else { return };
    if c.connecting {
        return;
    }
    // Whether anybody is still there.
    let mut left = false;
    if c.talk.is_some() {
        let is_wanted = with(id, |o, _| (o.input.borrow().readers > 0, false));
        if is_wanted.unwrap_or(false) {
            if !c.receiving.going {
                receive(c, id);
            }
            return;
        }
        // The program does not want it any more. What is going on finishes with an error.
        give_up(c, id, Errno::CONNRESET);
    }
    if !c.sending.going && !c.shut {
        while send(c, id) {}
    }
    if !c.closed {
        let (room, readers) = with(id, |o, _| {
            let input = o.input.borrow();
            ((input.can_write(), input.readers > 0), false)
        })
        .unwrap_or((false, false));
        // The program may have closed it with others at the same port.
        if c.packets && !readers && kernel(|k| k.net.inherit(id)) {
            return advance(all, id);
        }
        left = readers;
        if room && readers && !c.receiving.going && !c.ended {
            receive(c, id);
        }
    }
    if !c.closed && c.shut && !c.sending.going && (c.ended || !left) {
        c.closed = true;
        if c.near.is_some() {
            doors::close(Kind::Packets, c.real);
        }
        // SAFETY: only this had it. What was going on finishes with an error.
        unsafe { closesocket(c.socket) };
    }
    if c.closed && !c.sending.going && !c.receiving.going {
        audit::closes(id, false);
        all.remove(&id);
        kernel(|k| {
            // Here, and not outside of the lock: what it has is shared.
            k.net.outside.remove(&id);
        });
    }
}

/// Sends what is next. Returns whether it was a packet for a port that nobody has, which is lost as in
/// any network, and there may be more.
fn send(c: &mut Connection, id: u32) -> bool {
    let mut to = Address::None;
    c.sending.buffer.resize(BUFFER, 0);
    let buffer = &mut c.sending.buffer;
    let taken = with(id, |o, _| {
        let mut output = o.output.borrow_mut();
        let size = output.next_size().min(BUFFER);
        match output.take(&mut buffer[..size], false) {
            Ok(taken) => (Some((taken.size, taken.from)), taken.was_full),
            Err(_) => (None, false),
        }
    });
    let size = match taken.flatten() {
        // Nothing yet.
        None => return false,
        Some((size, from)) => {
            // The copy that the state of the container has cannot be kept.
            to.clone_from(&from);
            size
        }
    };
    if size == 0 && to == Address::None {
        c.shut = true;
        // SAFETY: the socket is ours.
        unsafe { shutdown(c.socket, SD_SEND) };
        return false;
    }
    c.to = match &to {
        Address::Net(to) => Some(*to),
        _ => None,
    };
    if let (Some((own, known)), Address::Net(at)) = (&mut c.near, &mut to) {
        match known.change(*own, Kind::Packets, *at) {
            Some(there) => *at = there,
            None => return true,
        }
    }
    c.sending.buffer.truncate(size);
    c.sending.state = OVERLAPPED::default();
    let part = c.sending.part();
    let state = &raw mut c.sending.state;
    // SAFETY: the connection stays in its place until this is done.
    let failed = unsafe {
        let result = if let Address::Net(to) = to {
            let (to, length) = store(to, c.six);
            let to = (&raw const to).cast();
            WSASendTo(c.socket, &part, 1, null_mut(), 0, to, length, state, None)
        } else {
            WSASend(c.socket, &part, 1, null_mut(), 0, state, None)
        };
        result != 0 && WSAGetLastError() != WSA_IO_PENDING
    };
    c.sending.going = !failed;
    if failed && !c.packets {
        broken(c, id);
    }
    false
}

fn receive(c: &mut Connection, id: u32) {
    c.receiving.buffer.resize(BUFFER.min(LARGE), 0);
    c.receiving.state = OVERLAPPED::default();
    c.from_size = size_of::<SOCKADDR_STORAGE>() as i32;
    let part = c.receiving.part();
    let state = &raw mut c.receiving.state;
    let mut flags = 0;
    // SAFETY: as in `send`.
    let failed = unsafe {
        let result = if c.packets {
            let from = (&raw mut c.from).cast();
            let size = &raw mut c.from_size;
            WSARecvFrom(
                c.socket,
                &part,
                1,
                null_mut(),
                &mut flags,
                from,
                size,
                state,
                None,
            )
        } else {
            WSARecv(c.socket, &part, 1, null_mut(), &mut flags, state, None)
        };
        result != 0 && WSAGetLastError() != WSA_IO_PENDING
    };
    c.receiving.going = !failed;
    if failed && !c.packets {
        broken(c, id);
    }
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
    std::net::UdpSocket::bind(own)?;
    kernel(|k| k.net.published.push((to, at)));
    Ok(())
}

/// Fails if somebody listens at that port of this computer, and at that address or at all of them.
/// Windows lets one listen at all the addresses, and another at one of them, which is then who gets the
/// connections. Linux does not, and neither of them would know.
fn is_free(at: SocketAddr) -> std::io::Result<()> {
    if at.port() == 0 || kernel(|k| k.net.is_talking(at.port())) {
        return Ok(());
    }
    let all = at.ip().is_unspecified();
    let any = match at.ip() {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    let family = if at.is_ipv6() { AF_INET6 } else { AF_INET };
    let (address, size) = store(SocketAddr::new(any, at.port()), at.is_ipv6());
    // SAFETY: the structures have the sizes that are said, and nobody else has the socket.
    let failure = unsafe {
        let socket = WSASocketW(i32::from(family), SOCK_STREAM, 0, null(), 0, 0);
        // The usual way only fails for those that are at all the addresses. This one, also for the others.
        let yes = i32::from(all);
        let yes = (&raw const yes).cast();
        setsockopt(socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, yes, 4);
        let failed = bind(socket, (&raw const address).cast(), size) != 0;
        let failure = if failed { WSAGetLastError() } else { 0 };
        closesocket(socket);
        failure
    };
    match failure {
        WSAEADDRINUSE => Err(std::io::Error::from_raw_os_error(failure)),
        _ => Ok(()),
    }
}

/// Takes the connections to an address of this computer to a port of the container, until the
/// socket that it returns is closed.
pub fn publish(at: SocketAddr, port: u16) -> std::io::Result<SOCKET> {
    is_free(at)?;
    take(at, port)
}

/// The same, but whoever else is at that port.
fn take(at: SocketAddr, port: u16) -> std::io::Result<SOCKET> {
    let listener = ManuallyDrop::new(TcpListener::bind(at)?);
    let socket = listener.as_raw_socket() as SOCKET;
    std::thread::spawn(move || {
        for connection in listener.incoming() {
            let connection = match connection {
                Ok(connection) => connection,
                // It is over, unless only that connection was.
                Err(e) if e.kind() == ErrorKind::ConnectionReset => continue,
                Err(_) => return,
            };
            let Ok(from) = connection.peer_addr() else {
                continue;
            };
            let handle = connection.as_raw_socket() as usize;
            let from = seen(from);
            let taken = kernel(|k| {
                let keys = k.net.accept(port, from, handle)?;
                k.wake(&keys);
                Some(())
            });
            if taken.is_some() {
                // The bridge has it from now on.
                let _ = connection.into_raw_socket();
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
