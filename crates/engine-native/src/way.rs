//! What a container is told about names, and the proxy that it goes out by without knowing it.
//!
//! With a proxy, the container has no way out: what goes to the outside comes back to itself, where
//! silobox has two sockets, one for connections and one for questions about names. This process, which
//! is in the network of the computer, does the rest. So whatever a program does, even if it can
//! change its network, nothing goes out in another way.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use silobox_common::Program;
use silobox_common::way::{Proxy, Route, Said, Step, Talk, Way};

use crate::net::{self, HOST};
use crate::{rules, sys};

/// The time for a server of names to answer. Who asks does it again much before.
const PATIENCE: Duration = Duration::from_secs(10);
/// The most questions that wait at once.
const MOST_ASKED: usize = 1024;
/// How much of a connection waits in Linux to go on.
const ROOM: i32 = 1 << 18;

// How each thing that is looked at is called. Those of connections and questions come after.
const STOP: u64 = 0;
const COMES: u64 = 1;
const NAMES: u64 = 2;
const FIRST: u64 = 16;

/// Ends the thread when it goes away.
#[derive(Debug)]
pub struct Relay {
    _stop: OwnedFd,
}

/// Puts the ways of a container that is starting, and goes on with them in a thread.
pub fn start(network: &File, program: &Program, address: Ipv4Addr) -> io::Result<Option<Relay>> {
    let bad = |e: String| io::Error::new(io::ErrorKind::InvalidInput, e);
    let extra = &program.extra;
    let way = extra.way().map_err(bad)?;
    if !way.is_used() {
        return Ok(None);
    }
    let proxy = way.proxy().cloned().zip(extra.proxy_at);
    let has_proxy = way.proxy().is_some();
    if has_proxy && proxy.is_none() {
        return Err(bad("nobody has looked for the proxy".into()));
    }
    let (comes, names) = net::within(network, || {
        if has_proxy {
            // Before the sockets: with the interface off, Linux forgets the address that they are
            // given, and answers from another.
            net::go_to_itself(address)?;
        }
        let comes = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        // SAFETY: the socket is ours. For many programs that start at once.
        unsafe { libc::listen(comes.as_raw_fd(), 4096) };
        let names = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let to = has_proxy.then_some(comes.local_addr()?.port());
        rules::set(address, names.local_addr()?.port(), to)?;
        Ok((comes, names))
    })?;
    let mut published = Vec::new();
    if has_proxy {
        for (from, to) in &program.ports {
            match TcpListener::bind(from) {
                Ok(listener) => published.push((listener, *to)),
                // The other version may already have both.
                Err(_) if from.is_ipv6() && !published.is_empty() => {}
                Err(e) => return Err(io::Error::new(e.kind(), format!("the port {from}: {e}"))),
            }
        }
    }
    let (read, write) = pipe()?;
    let mut work = Work {
        queue: queue()?,
        network: network.try_clone()?,
        address,
        way,
        proxy,
        has_host: !extra.no_host,
        server: server(&extra.names),
        comes,
        names,
        published,
        connections: HashMap::new(),
        questions: HashMap::new(),
        next: FIRST,
    };
    work.begin(read.as_raw_fd())?;
    std::thread::Builder::new()
        .name("way".into())
        .spawn(move || {
            work.run();
            drop(read);
        })?;
    Ok(Some(Relay { _stop: write }))
}

/// Who this computer asks for names.
fn server(told: &[String]) -> Option<SocketAddr> {
    let own = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let own = own.lines().filter_map(|l| l.strip_prefix("nameserver"));
    let mut all = told.iter().map(String::as_str).chain(own);
    all.find_map(|s| Some((s.trim().parse::<IpAddr>().ok()?, 53).into()))
}

/// Something that goes from one end to the other, without coming to this process.
struct Flow {
    pipe: (OwnedFd, OwnedFd),
    held: usize,
    /// Nothing else comes, and the other end knows it.
    ended: bool,
    told: bool,
}

impl Flow {
    fn new() -> io::Result<Self> {
        let pipe = pipe()?;
        // SAFETY: takes numbers. With no more room for the user, it stays as it was.
        unsafe { libc::fcntl(pipe.1.as_raw_fd(), libc::F_SETPIPE_SZ, ROOM) };
        Ok(Self {
            pipe,
            held: 0,
            ended: false,
            told: false,
        })
    }

    /// Moves what can be moved now.
    fn go(&mut self, from: &TcpStream, to: &TcpStream) -> io::Result<()> {
        loop {
            let mut has_moved = false;
            if !self.ended && self.held < ROOM as usize {
                match splice(from.as_raw_fd(), self.pipe.1.as_raw_fd()) {
                    Ok(0) => self.ended = true,
                    Ok(size) => {
                        self.held += size;
                        has_moved = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if self.held > 0 {
                match splice(self.pipe.0.as_raw_fd(), to.as_raw_fd()) {
                    Ok(size) => {
                        self.held -= size;
                        has_moved = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if self.ended && self.held == 0 && !self.told {
                self.told = true;
                // It may be gone already.
                let _ = to.shutdown(std::net::Shutdown::Write);
            }
            if !has_moved {
                return Ok(());
            }
        }
    }
}

struct Connection {
    /// Who began it, and where it goes.
    from: TcpStream,
    to: TcpStream,
    is_there: bool,
    talk: Option<Talk>,
    /// What has to be said to the proxy, and what came after what it said.
    out: Vec<u8>,
    early: Vec<u8>,
    there: Flow,
    back: Flow,
}

impl Connection {
    /// Does all that can be done now. Returns whether it is over.
    fn go(&mut self) -> io::Result<bool> {
        if !self.is_there {
            if let Some(error) = self.to.take_error()? {
                return Err(error);
            }
            match self.to.peer_addr() {
                Ok(_) => self.is_there = true,
                Err(e) if e.kind() == io::ErrorKind::NotConnected => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        while self.talk.is_some() || !self.out.is_empty() {
            if !send(&mut self.to, &mut self.out)? {
                return Ok(false);
            }
            let Some(talk) = &mut self.talk else { break };
            let mut buffer = [0; 4096];
            let size = match self.to.read(&mut buffer) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(size) => size,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e),
            };
            match talk.hear(&buffer[..size]) {
                Step::Send(more) => self.out = more,
                Step::Failed(_) => return Err(io::ErrorKind::ConnectionRefused.into()),
                Step::Done(used) => {
                    self.early = buffer[used..size].to_vec();
                    self.talk = None;
                }
            }
        }
        if send(&mut self.from, &mut self.early)? {
            self.back.go(&self.to, &self.from)?;
        }
        self.there.go(&self.from, &self.to)?;
        Ok(self.there.told && self.back.told)
    }
}

/// Sends what there is, and returns whether nothing is left.
fn send(to: &mut TcpStream, bytes: &mut Vec<u8>) -> io::Result<bool> {
    while !bytes.is_empty() {
        match to.write(bytes) {
            Ok(size) => drop(bytes.drain(..size)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// A question that a server has been asked.
struct Question {
    socket: UdpSocket,
    from: SocketAddr,
    until: Instant,
}

struct Work {
    queue: OwnedFd,
    network: File,
    address: Ipv4Addr,
    way: Way,
    proxy: Option<(Proxy, SocketAddr)>,
    has_host: bool,
    server: Option<SocketAddr>,
    comes: TcpListener,
    names: UdpSocket,
    published: Vec<(TcpListener, u16)>,
    connections: HashMap<u64, Connection>,
    questions: HashMap<u64, Question>,
    next: u64,
}

impl Work {
    fn begin(&self, stop: RawFd) -> io::Result<()> {
        self.comes.set_nonblocking(true)?;
        self.names.set_nonblocking(true)?;
        self.look(stop, STOP, false)?;
        self.look(self.comes.as_raw_fd(), COMES, false)?;
        self.look(self.names.as_raw_fd(), NAMES, false)?;
        for (i, (listener, _)) in self.published.iter().enumerate() {
            listener.set_nonblocking(true)?;
            // After all the rest that there can ever be.
            self.look(listener.as_raw_fd(), u64::MAX - i as u64, false)?;
        }
        Ok(())
    }

    /// Has the queue tell about something, by a number. Of connections, only what is new.
    fn look(&self, what: RawFd, number: u64, both: bool) -> io::Result<()> {
        let how = libc::EPOLLIN
            | if both {
                libc::EPOLLOUT | libc::EPOLLET
            } else {
                0
            };
        let mut event = libc::epoll_event {
            events: how as u32,
            u64: number,
        };
        // SAFETY: the structure is there.
        let done = unsafe {
            let queue = self.queue.as_raw_fd();
            libc::epoll_ctl(queue, libc::EPOLL_CTL_ADD, what, &raw mut event)
        };
        sys::check(i64::from(done)).map(drop)
    }

    fn run(&mut self) {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 256];
        loop {
            // Only questions are forgotten with time.
            let wait = if self.questions.is_empty() { -1 } else { 1000 };
            // SAFETY: it says how many there is room for.
            let count = unsafe {
                let queue = self.queue.as_raw_fd();
                libc::epoll_wait(queue, events.as_mut_ptr(), events.len() as i32, wait)
            };
            let Ok(count) = usize::try_from(count) else {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return;
            };
            for event in &events[..count] {
                // It may not be in its place, and cannot be looked at there.
                let what = event.u64;
                match what {
                    STOP => return,
                    COMES => self.take(),
                    NAMES => self.asked(),
                    number if number > u64::MAX - self.published.len() as u64 => {
                        self.come((u64::MAX - number) as usize);
                    }
                    number if self.questions.contains_key(&number) => self.answered(number),
                    number => self.go(number),
                }
            }
            if !self.questions.is_empty() {
                let now = Instant::now();
                self.questions.retain(|_, q| q.until > now);
            }
        }
    }

    fn go(&mut self, number: u64) {
        let Some(connection) = self.connections.get_mut(&number) else {
            return;
        };
        match connection.go() {
            Ok(false) => {}
            Ok(true) => drop(self.connections.remove(&number)),
            Err(_) => {
                cut(&connection.from);
                self.connections.remove(&number);
            }
        }
    }

    /// Takes the connections of the container to the outside.
    fn take(&mut self) {
        loop {
            let from = match self.comes.accept() {
                Ok((from, _)) => from,
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                Err(e) => return wait_for_room(&e),
            };
            let Some(wanted) = wanted(&from) else {
                // Somebody has come to this port itself.
                cut(&from);
                continue;
            };
            let to = match (self.route(wanted), &self.proxy) {
                (Route::Direct, _) => connect(wanted).map(|to| (to, None)),
                (Route::Proxy(target), Some((proxy, at))) => {
                    connect_to(*at).map(|to| (to, Some(Talk::new(proxy, target))))
                }
                _ => Err(io::ErrorKind::NetworkUnreachable.into()),
            };
            match to {
                Ok((to, talk)) => self.join(from, to, talk),
                Err(_) => cut(&from),
            }
        }
    }

    /// By where to go, with the address of this computer as it is here.
    fn route(&self, wanted: SocketAddr) -> Route {
        match self.way.route(wanted) {
            // Neither the ones of the network of containers, which are not there, nor this process.
            _ if wanted.ip() == IpAddr::V4(HOST) && self.has_host => Route::Direct,
            Route::Proxy(_) if is_ours(wanted.ip()) => Route::Closed,
            other => other,
        }
    }

    fn join(&mut self, from: TcpStream, to: TcpStream, talk: Option<(Talk, Vec<u8>)>) {
        let (talk, out) = talk.unzip();
        let number = self.next;
        self.next += 1;
        let made = || {
            for one in [&from, &to] {
                one.set_nonblocking(true)?;
                // Whoever writes already joins what is small, or does not want to.
                one.set_nodelay(true)?;
                self.look(one.as_raw_fd(), number, true)?;
            }
            Ok::<_, io::Error>((Flow::new()?, Flow::new()?))
        };
        match made() {
            Ok((there, back)) => {
                let connection = Connection {
                    from,
                    to,
                    is_there: false,
                    talk,
                    out: out.unwrap_or_default(),
                    early: Vec::new(),
                    there,
                    back,
                };
                self.connections.insert(number, connection);
                self.go(number);
            }
            Err(_) => cut(&from),
        }
    }

    /// Takes the connections to a published port.
    fn come(&mut self, which: usize) {
        while let Some((listener, port)) = self.published.get(which) {
            let from = match listener.accept() {
                Ok((from, _)) => from,
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                Err(e) => return wait_for_room(&e),
            };
            let at = SocketAddr::from((self.address, *port));
            match net::within(&self.network, || connect_to(at)) {
                Ok(to) => self.join(from, to, None),
                Err(_) => cut(&from),
            }
        }
    }

    /// Takes the questions about names.
    fn asked(&mut self) {
        let mut buffer = [0; 4096];
        while let Ok((size, from)) = self.names.recv_from(&mut buffer) {
            match self.way.answer(&buffer[..size]) {
                Said::Nothing => {}
                Said::Answer(answer) => drop(self.names.send_to(&answer, from)),
                Said::Ask if self.questions.len() >= MOST_ASKED => {}
                // Without an answer, whoever asks does it again.
                Said::Ask => drop(self.ask(&buffer[..size], from)),
            }
        }
    }

    fn ask(&mut self, question: &[u8], from: SocketAddr) -> io::Result<()> {
        let server = self.server.ok_or(io::ErrorKind::NotFound)?;
        let any: SocketAddr = match server {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        // One for each, with a port that nobody outside knows: that only the server can answer.
        let socket = UdpSocket::bind(any)?;
        socket.connect(server)?;
        socket.set_nonblocking(true)?;
        let number = self.next;
        self.next += 1;
        self.look(socket.as_raw_fd(), number, false)?;
        socket.send(question)?;
        let until = Instant::now() + PATIENCE;
        let question = Question {
            socket,
            from,
            until,
        };
        self.questions.insert(number, question);
        Ok(())
    }

    fn answered(&mut self, number: u64) {
        let Some(question) = self.questions.remove(&number) else {
            return;
        };
        let mut buffer = [0; 4096];
        if let Ok(size) = question.socket.recv(&mut buffer) {
            self.way.learn(&buffer[..size]);
            let _ = self.names.send_to(&buffer[..size], question.from);
        }
    }
}

/// Whether an address is one of those that silobox gives to containers.
fn is_ours(ip: IpAddr) -> bool {
    matches!(ip.to_canonical(), IpAddr::V4(ip) if ip.octets()[..2] == HOST.octets()[..2])
}

/// With no more files to open, it would be told of the same thing all the time.
fn wait_for_room(error: &io::Error) {
    if error.kind() != io::ErrorKind::WouldBlock {
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Ends a connection as if nobody was there.
fn cut(connection: &TcpStream) {
    let how = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: the structure is there, with its size.
    unsafe {
        let number = connection.as_raw_fd();
        let size = size_of_val(&how) as u32;
        let how = (&raw const how).cast();
        libc::setsockopt(number, libc::SOL_SOCKET, libc::SO_LINGER, how, size);
    }
}

/// Where a connection was going before the rules brought it here.
fn wanted(connection: &TcpStream) -> Option<SocketAddr> {
    const ORIGINAL: i32 = 80;
    // SAFETY: zeros are right for a structure of numbers, and it says how much room there is.
    let address = unsafe {
        let mut address: libc::sockaddr_in = std::mem::zeroed();
        let mut size = size_of_val(&address) as u32;
        let to = (&raw mut address).cast();
        let number = connection.as_raw_fd();
        if libc::getsockopt(number, libc::SOL_IP, ORIGINAL, to, &raw mut size) != 0 {
            return None;
        }
        address
    };
    let ip = Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes());
    let at = SocketAddr::from((ip, u16::from_be(address.sin_port)));
    (Some(at) != connection.local_addr().ok()).then_some(at)
}

/// Begins a connection from this computer.
fn connect(to: SocketAddr) -> io::Result<TcpStream> {
    match to.ip().to_canonical() {
        IpAddr::V4(HOST) => connect_to((Ipv4Addr::LOCALHOST, to.port()).into()),
        // One that a rule or a server has given: what only listens here is asked for at `HOST`.
        ip if ip.is_loopback() || ip.is_unspecified() => {
            Err(io::ErrorKind::NetworkUnreachable.into())
        }
        _ => connect_to(to),
    }
}

/// Begins a connection, without waiting for it.
fn connect_to(to: SocketAddr) -> io::Result<TcpStream> {
    let family = if to.is_ipv6() {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    // SAFETY: each structure goes with its size, and nobody else has the socket.
    unsafe {
        let number = sys::check(i64::from(libc::socket(family, kind, 0)))? as i32;
        let socket = TcpStream::from_raw_fd(number);
        let done = match to {
            SocketAddr::V4(to) => {
                let mut at: libc::sockaddr_in = std::mem::zeroed();
                at.sin_family = libc::AF_INET as _;
                at.sin_port = to.port().to_be();
                at.sin_addr.s_addr = u32::from_ne_bytes(to.ip().octets());
                libc::connect(number, (&raw const at).cast(), size_of_val(&at) as u32)
            }
            SocketAddr::V6(to) => {
                let mut at: libc::sockaddr_in6 = std::mem::zeroed();
                at.sin6_family = libc::AF_INET6 as _;
                at.sin6_port = to.port().to_be();
                at.sin6_addr.s6_addr = to.ip().octets();
                libc::connect(number, (&raw const at).cast(), size_of_val(&at) as u32)
            }
        };
        match sys::check(i64::from(done)) {
            Err(e) if e.raw_os_error() != Some(libc::EINPROGRESS) => Err(e),
            _ => Ok(socket),
        }
    }
}

fn queue() -> io::Result<OwnedFd> {
    // SAFETY: takes numbers, and what it gives is only of this process.
    unsafe {
        let number = sys::check(i64::from(libc::epoll_create1(libc::EPOLL_CLOEXEC)))?;
        Ok(OwnedFd::from_raw_fd(number as i32))
    }
}

fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut ends = [0; 2];
    // SAFETY: there is room for both, which are only of this process.
    unsafe {
        let done = libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK);
        sys::check(i64::from(done))?;
        Ok((OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])))
    }
}

fn splice(from: RawFd, to: RawFd) -> io::Result<usize> {
    let how = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
    // SAFETY: takes numbers, and no places.
    let size = unsafe { libc::splice(from, null_mut(), to, null_mut(), ROOM as usize, how) };
    sys::check(size as i64).map(|size| size as usize)
}
