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
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use silobox_common::Program;
use silobox_common::way::{Proxy, Route, Said, Step, Talk, Way};

use crate::net::{self, HOST, NAMES as NAMES_AT};
use crate::{rules, sys};

/// The time for a server of names to answer. Who asks does it again much before.
const PATIENCE: Duration = Duration::from_secs(10);
/// The most questions that wait at once.
const MOST_ASKED: usize = 1024;
/// The most connections with questions at once.
const MOST_WHOLE: usize = 64;
/// How much of a connection waits in Linux to go on.
const ROOM: i32 = 1 << 18;

// How each thing that is looked at is called. Those of connections and questions come after.
const STOP: u64 = 0;
const COMES: u64 = 1;
const NAMES: u64 = 2;
const NOTES: u64 = 3;
const WHOLE: u64 = 4;
const FIRST: u64 = 16;

/// Ends the thread when it goes away.
#[derive(Debug)]
pub struct Relay {
    _stop: OwnedFd,
}

/// What `silobox-guest` tells to the relay, where a container has the network of this computer and
/// nothing can bring its connections here: where each one goes, before it begins.
struct Notes {
    socket: UdpSocket,
    /// What only the container knows: other programs of this computer also see these ports.
    key: [u8; KEY],
    /// By where each one comes from.
    wanted: HashMap<SocketAddr, SocketAddr>,
}

const KEY: usize = 16;

impl Notes {
    fn new() -> io::Result<Self> {
        let mut bytes = [0; KEY / 2];
        File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        let mut key = [0; KEY];
        for (i, to) in key.iter_mut().enumerate() {
            *to = b"0123456789abcdef"[usize::from(bytes[i / 2] >> (i % 2 * 4) & 15)];
        }
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            key,
            wanted: HashMap::new(),
        })
    }

    /// Reads all that there is: from where, and to where, or nothing to ask for it.
    fn read(&mut self) {
        let mut buffer = [0; 64];
        while let Ok((size, who)) = self.socket.recv_from(&mut buffer) {
            let Some(rest) = buffer[..size].strip_prefix(&self.key) else {
                continue;
            };
            let address = |b: &[u8]| {
                let ip: [u8; 4] = b[..4].try_into().ok()?;
                Some(SocketAddr::from((ip, u16::from_be_bytes([b[4], b[5]]))))
            };
            match rest.len() {
                12 => {
                    if let (Some(from), Some(to)) = (address(rest), address(&rest[6..])) {
                        self.wanted.insert(from, to);
                    }
                }
                6 => {
                    let known = address(rest).and_then(|from| self.wanted.get(&from));
                    let mut answer = Vec::new();
                    if let Some(SocketAddr::V4(to)) = known {
                        answer.extend(to.ip().octets());
                        answer.extend(to.port().to_be_bytes());
                    }
                    // It waits for one, even with nothing.
                    let _ = self.socket.send_to(&answer, who);
                }
                _ => {}
            }
        }
    }
}

/// As [`start`], where the container has the network of this computer. Also gives what
/// `silobox-guest` has to know: the ports for connections, names and notes, whether there is a proxy,
/// and the key.
pub fn start_near(program: &Program) -> io::Result<Option<(Relay, String)>> {
    let (way, proxy) = ways(program)?;
    if !way.is_used() {
        return Ok(None);
    }
    let comes = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let names = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let notes = Notes::new()?;
    let ports = [
        comes.local_addr()?.port(),
        names.local_addr()?.port(),
        notes.socket.local_addr()?.port(),
    ];
    let mut said: String = ports.iter().map(|p| format!("{p}:")).collect();
    said += if way.proxy().is_some() { "1:" } else { "0:" };
    said.extend(notes.key.map(char::from));
    let relay = begin(Work {
        queue: queue()?,
        network: None,
        address: Ipv4Addr::LOCALHOST,
        way: Arc::new(Mutex::new(way)),
        proxy,
        has_host: !program.extra.no_host,
        server: server(&program.extra.names),
        comes,
        names,
        whole: None,
        notes: Some(notes),
        published: Vec::new(),
        connections: HashMap::new(),
        questions: HashMap::new(),
        next: FIRST,
    })?;
    Ok(Some((relay, said)))
}

fn bad(why: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

/// What there is to do, and the proxy with its address.
fn ways(program: &Program) -> io::Result<(Way, Option<(Proxy, SocketAddr)>)> {
    let extra = &program.extra;
    let way = extra.way().map_err(bad)?;
    let proxy = way.proxy().cloned().zip(extra.proxy_at);
    if way.proxy().is_some() && proxy.is_none() {
        return Err(bad("nobody has looked for the proxy".into()));
    }
    Ok((way, proxy))
}

/// Answers the questions about names that come by a connection, for a `pasta` that only takes those
/// of one packet. Without them, an answer that does not fit in one never comes.
pub fn start_whole(network: &File) -> io::Result<Relay> {
    let (comes, names, whole) = net::within(network, || {
        let whole = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        rules::set_whole(NAMES_AT, whole.local_addr()?.port())?;
        // Nothing leads to these two.
        let comes = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let names = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        Ok((comes, names, whole))
    })?;
    begin(Work {
        queue: queue()?,
        network: None,
        address: Ipv4Addr::LOCALHOST,
        way: Arc::default(),
        proxy: None,
        has_host: false,
        server: server(&[]),
        comes,
        names,
        whole: Some(whole),
        notes: None,
        published: Vec::new(),
        connections: HashMap::new(),
        questions: HashMap::new(),
        next: FIRST,
    })
}

/// Puts the ways of a container that is starting, and goes on with them in a thread.
pub fn start(network: &File, program: &Program, address: Ipv4Addr) -> io::Result<Option<Relay>> {
    let extra = &program.extra;
    let (way, proxy) = ways(program)?;
    if !way.is_used() {
        return Ok(None);
    }
    let has_proxy = proxy.is_some();
    let (comes, names, whole) = net::within(network, || {
        if has_proxy {
            // Before the sockets: with the interface off, Linux forgets the address that they are
            // given, and answers from another.
            net::go_to_itself(address)?;
        }
        let comes = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        // SAFETY: the socket is ours. For many programs that start at once.
        unsafe { libc::listen(comes.as_raw_fd(), 4096) };
        let names = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let whole = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let to = has_proxy.then_some(comes.local_addr()?.port());
        let (one, other) = (names.local_addr()?.port(), whole.local_addr()?.port());
        rules::set(address, one, other, to)?;
        Ok((comes, names, whole))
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
    let work = Work {
        queue: queue()?,
        network: Some(network.try_clone()?),
        address,
        way: Arc::new(Mutex::new(way)),
        proxy,
        has_host: !extra.no_host,
        server: server(&extra.names),
        comes,
        names,
        whole: Some(whole),
        notes: None,
        published,
        connections: HashMap::new(),
        questions: HashMap::new(),
        next: FIRST,
    };
    begin(work).map(Some)
}

/// Goes on with it in a thread.
fn begin(mut work: Work) -> io::Result<Relay> {
    let (read, write) = pipe()?;
    work.begin(read.as_raw_fd())?;
    std::thread::Builder::new()
        .name("way".into())
        .spawn(move || {
            work.run();
            drop(read);
        })?;
    Ok(Relay { _stop: write })
}

/// Who this computer asks for names.
fn server(told: &[String]) -> Option<SocketAddr> {
    let own = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let own = own.lines().filter_map(|l| l.strip_prefix("nameserver"));
    let mut all = told.iter().map(String::as_str).chain(own);
    let known = all.find_map(|s| Some((s.trim().parse::<IpAddr>().ok()?, 53).into()));
    // Android does not say it, and this is the one that it uses itself when it knows none.
    known.or_else(|| cfg!(target_os = "android").then(|| ([8, 8, 8, 8], 53).into()))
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
    /// How it is in the notes.
    noted: Option<SocketAddr>,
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
    /// The one of the container, if it has its own.
    network: Option<File>,
    address: Ipv4Addr,
    way: Arc<Mutex<Way>>,
    proxy: Option<(Proxy, SocketAddr)>,
    has_host: bool,
    server: Option<SocketAddr>,
    comes: TcpListener,
    names: UdpSocket,
    /// For the questions that come by a connection.
    whole: Option<TcpListener>,
    notes: Option<Notes>,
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
        if let Some(whole) = &self.whole {
            whole.set_nonblocking(true)?;
            self.look(whole.as_raw_fd(), WHOLE, false)?;
        }
        if let Some(notes) = &self.notes {
            self.look(notes.socket.as_raw_fd(), NOTES, false)?;
        }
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
                    WHOLE => self.asked_whole(),
                    NOTES => self.notes.iter_mut().for_each(Notes::read),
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
            Ok(true) => self.end(number),
            Err(_) => {
                cut(&connection.from);
                self.end(number);
            }
        }
    }

    fn end(&mut self, number: u64) {
        let gone = self.connections.remove(&number);
        if let (Some(gone), Some(notes)) = (gone, &mut self.notes)
            && let Some(from) = gone.noted
        {
            notes.wanted.remove(&from);
        }
    }

    /// Takes the connections of the container to the outside.
    fn take(&mut self) {
        loop {
            let (from, who) = match self.comes.accept() {
                Ok(both) => both,
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                Err(e) => return wait_for_room(&e),
            };
            let wanted = match &mut self.notes {
                Some(notes) => {
                    // They come before the connection, but may not have been read.
                    notes.read();
                    notes.wanted.get(&who).copied()
                }
                None => wanted(&from),
            };
            let Some(wanted) = wanted else {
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
                Ok((to, talk)) => {
                    let noted = self.notes.is_some().then_some(who);
                    self.join(from, to, talk, noted);
                }
                Err(_) => cut(&from),
            }
        }
    }

    /// By where to go, with the address of this computer as it is here.
    fn route(&self, wanted: SocketAddr) -> Route {
        match with(&self.way, |w| w.route(wanted)) {
            // Neither the ones of the network of containers, which are not there, nor this process.
            _ if wanted.ip() == IpAddr::V4(HOST) && self.has_host => Route::Direct,
            Route::Proxy(_) if is_ours(wanted.ip()) => Route::Closed,
            other => other,
        }
    }

    fn join(
        &mut self,
        from: TcpStream,
        to: TcpStream,
        talk: Option<(Talk, Vec<u8>)>,
        noted: Option<SocketAddr>,
    ) {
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
                    noted,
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
            let Some(network) = &self.network else { return };
            match net::within(network, || connect_to(at)) {
                Ok(to) => self.join(from, to, None, None),
                Err(_) => cut(&from),
            }
        }
    }

    /// Takes the questions about names.
    fn asked(&mut self) {
        let mut buffer = [0; 4096];
        while let Ok((size, from)) = self.names.recv_from(&mut buffer) {
            match with(&self.way, |w| w.answer(&buffer[..size])) {
                Said::Nothing => {}
                Said::Answer(answer) => drop(self.names.send_to(&answer, from)),
                Said::Ask if self.questions.len() >= MOST_ASKED => {}
                // Without an answer, whoever asks does it again.
                Said::Ask => drop(self.ask(&buffer[..size], from)),
            }
        }
    }

    /// Takes the connections that are for asking for names.
    fn asked_whole(&mut self) {
        let Some(whole) = &self.whole else { return };
        loop {
            let from = match whole.accept() {
                Ok((from, _)) => from,
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                Err(e) => return wait_for_room(&e),
            };
            // Each has one of these while it goes on.
            if Arc::strong_count(&self.way) > MOST_WHOLE {
                cut(&from);
                continue;
            }
            let (way, server) = (Arc::clone(&self.way), self.server);
            let thread = std::thread::Builder::new().name("names".into());
            let _ = thread.spawn(move || drop(answer_all(&from, &way, server)));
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
            with(&self.way, |w| w.learn(&buffer[..size]));
            let _ = self.names.send_to(&buffer[..size], question.from);
        }
    }
}

fn with<T>(way: &Mutex<Way>, what: impl FnOnce(&mut Way) -> T) -> T {
    what(&mut way.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Answers the questions that come by a connection, one after another, until it ends.
fn answer_all(
    mut from: &TcpStream,
    way: &Mutex<Way>,
    server: Option<SocketAddr>,
) -> io::Result<()> {
    from.set_nonblocking(false)?;
    from.set_nodelay(true)?;
    from.set_read_timeout(Some(PATIENCE))?;
    from.set_write_timeout(Some(PATIENCE))?;
    let mut other: Option<TcpStream> = None;
    loop {
        let question = hear(from)?;
        let answer = match with(way, |w| w.answer(&question)) {
            Said::Nothing => return Ok(()),
            Said::Answer(answer) => answer,
            Said::Ask => {
                let mut to = match other.take() {
                    Some(to) => to,
                    None => {
                        let server = server.ok_or(io::ErrorKind::NotFound)?;
                        let to = TcpStream::connect_timeout(&server, PATIENCE)?;
                        to.set_nodelay(true)?;
                        to.set_read_timeout(Some(PATIENCE))?;
                        to.set_write_timeout(Some(PATIENCE))?;
                        to
                    }
                };
                say(&mut to, &question)?;
                let answer = hear(&mut to)?;
                with(way, |w| w.learn(&answer));
                other = Some(to);
                answer
            }
        };
        say(&mut from, &answer)?;
    }
}

/// Reads one of those of a connection, which have their size before.
fn hear(mut from: impl Read) -> io::Result<Vec<u8>> {
    let mut size = [0; 2];
    from.read_exact(&mut size)?;
    let mut all = vec![0; usize::from(u16::from_be_bytes(size))];
    from.read_exact(&mut all)?;
    Ok(all)
}

fn say(mut to: impl Write, what: &[u8]) -> io::Result<()> {
    let size = u16::try_from(what.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    // All at once: some do not wait for the rest of a size that comes alone.
    let mut all = size.to_be_bytes().to_vec();
    all.extend(what);
    to.write_all(&all)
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
