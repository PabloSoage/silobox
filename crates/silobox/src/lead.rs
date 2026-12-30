//! Rules for names and proxies with Windows images. Windows brings the connections of the container to
//! a silobox that runs in it as a user that the programs do not have, and that one hands them by a pipe
//! to the silobox of this computer, which does the rest. The network of the container leads nowhere, so
//! nothing goes out in another way, whatever a program does.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use silobox_common::ask;
use silobox_common::way::{Proxy, Route, Said, Step, Talk, Way};
use silobox_engine_windows::{
    CARRIER, Connection, Folder, Listener, Pipe, Process, ProcessSpec, Resources, Stop, System,
    create_carrier_dir, cut, wanted,
};

use crate::Failure;
use crate::container::new_id;
use crate::home::Home;
use crate::record::Record;

/// The folder of the container with silobox.
const FOLDER: &str = r"C:\silobox-lead";
/// How the pipe is called in the container.
const PIPE: &str = "silobox-lead";
/// The command of silobox that carries the connections, in the container.
pub const COMMAND: &str = "lead";

/// What is asked by a pipe: names, the same for who can take an answer of any size, or a connection.
const NAMES: u8 = b'N';
const WHOLE: u8 = b'W';
const CONNECT: u8 = b'C';
/// The answers for a connection: it goes on by the pipe, it is for the container itself, or it cannot be.
const JOINED: u8 = b'J';
const OWN: u8 = b'O';
const CLOSED: u8 = b'X';

/// How long somebody outside may take to answer.
const PATIENCE: Duration = Duration::from_secs(30);
/// The same for names, which whoever asks does again before.
const SHORT_PATIENCE: Duration = Duration::from_secs(5);
/// The most that is asked for at once.
const MOST: usize = 4096;

/// The half of this computer. When it goes away, nobody else can come.
pub struct Lead {
    folder: PathBuf,
    pipe: String,
    stop: Stop,
    listener: Option<Listener>,
    work: Arc<Work>,
    /// Whether the connections come here, and not only what is asked about names.
    has_proxy: bool,
    process: Option<Process>,
}

struct Work {
    way: Mutex<Way>,
    proxy: Option<(Proxy, SocketAddr)>,
    /// This computer in the network of the container, if it can come to it.
    host: Option<Ipv4Addr>,
    /// The addresses of the network of the container.
    is_near: Box<dyn Fn(Ipv4Addr) -> bool + Send + Sync>,
    servers: Vec<SocketAddr>,
    busy: AtomicUsize,
}

impl Lead {
    /// Prepares the one of a container that is starting. If it is `inside` its network, there is no proxy
    /// for it either.
    pub fn new(
        home: &Home,
        record: &Record,
        connection: &Connection,
        inside: bool,
    ) -> Result<Self, Failure> {
        let mut extra = record.settings.extra.clone();
        crate::linux::find_proxy(&mut extra)?;
        let way = extra.way()?;
        let proxy = way.proxy().cloned().zip(extra.proxy_at);
        let gate = connection.gate()?;
        let own = connection.address()?;
        let network = connection.length()?;
        let is_near = move |ip: Ipv4Addr| {
            let shift = 32 - u32::from(network.clamp(1, 32));
            ip.to_bits() >> shift == own.to_bits() >> shift
        };
        let pipe = format!(r"\\.\pipe\{PIPE}-{}", record.id);
        let stop = Stop::new()?;
        let listener = Listener::new(&pipe, stop.clone())?;
        let lead = Self {
            folder: home.build(&new_id()),
            pipe,
            stop,
            listener: Some(listener),
            has_proxy: proxy.is_some() && !inside,
            work: Arc::new(Work {
                way: Mutex::new(way),
                proxy,
                host: (!inside && !extra.no_host).then_some(gate),
                is_near: Box::new(is_near),
                servers: servers(&extra.names),
                busy: AtomicUsize::new(0),
            }),
            process: None,
        };
        create_carrier_dir(&lead.folder)?;
        fs::copy(std::env::current_exe()?, lead.folder.join("silobox.exe"))?;
        Ok(lead)
    }

    /// Gives the container what it needs of it.
    pub fn add_to(&self, resources: &mut Resources) -> Result<(), Failure> {
        let path = self.folder.to_str();
        resources.folders.push(Folder {
            host_path: path.ok_or("the path of silobox is not Unicode")?.into(),
            container_path: FOLDER.into(),
            read_only: true,
        });
        resources.pipes.push((self.pipe.clone(), PIPE.into()));
        Ok(())
    }

    /// This computer as the container has to know it, if it goes out by a proxy that would look for its name.
    pub fn host(&self) -> Option<Ipv4Addr> {
        self.work.host.filter(|_| self.has_proxy)
    }

    /// Starts the half of the container, before any program of its image.
    pub fn start(&mut self, system: &System, connection: &Connection) -> Result<(), Failure> {
        if let Some(mut listener) = self.listener.take() {
            let work = self.work.clone();
            thread::Builder::new().name("lead".into()).spawn(move || {
                while let Ok(pipe) = listener.accept() {
                    let work = work.clone();
                    // With no room for more, whoever comes is let go.
                    let _ = thread::Builder::new().spawn(move || work.attend(pipe));
                }
            })?;
        }
        let mut process = system.spawn(&ProcessSpec {
            command_line: format!(r"{FOLDER}\silobox.exe {COMMAND} {}", connection.address()?),
            user: CARRIER.into(),
            create_std_out_pipe: true,
            ..ProcessSpec::default()
        })?;
        let output = process.console.stdout.take();
        let output = output.ok_or("silobox says nothing in the container")?;
        let (send, said) = mpsc::channel();
        thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(output).read_line(&mut line);
            let _ = send.send(line);
        });
        let line = said.recv_timeout(PATIENCE).unwrap_or_default();
        let port = line.trim().parse().map_err(|_| {
            format!(
                "the container cannot be led: {}",
                if line.is_empty() {
                    "silobox does not start in it"
                } else {
                    line.trim()
                }
            )
        })?;
        if self.has_proxy {
            connection.lead(port)?;
        }
        self.process = Some(process);
        Ok(())
    }
}

impl Drop for Lead {
    fn drop(&mut self) {
        self.stop.now();
        if let Some(process) = &self.process {
            // Usually gone already, with the container.
            let _ = process.terminate();
        }
        let _ = fs::remove_dir_all(&self.folder);
    }
}

/// Who is asked for names: these, or those of this computer.
fn servers(told: &[String]) -> Vec<SocketAddr> {
    #[cfg(windows)]
    let own = silobox_engine_linux::name_servers();
    #[cfg(not(windows))]
    let own = Vec::new();
    let all = if told.is_empty() { &own } else { told };
    let read = |s: &String| Some(SocketAddr::new(s.parse::<IpAddr>().ok()?, 53));
    all.iter().filter_map(read).collect()
}

impl Work {
    fn attend(&self, pipe: Pipe) {
        if self.busy.fetch_add(1, Ordering::Relaxed) < MOST {
            let mut room = vec![0; 1 << 16];
            // If it fails, whoever asks sees that the pipe has ended.
            if let Ok(size) = pipe.read(&mut room) {
                match &room[..size] {
                    [NAMES, question @ ..] => {
                        let _ = pipe.write(&self.answer(question, false));
                    }
                    [WHOLE, question @ ..] => {
                        let _ = pipe.write(&self.answer(question, true));
                    }
                    [CONNECT, a, b, c, d, high, low] => {
                        let ip = Ipv4Addr::new(*a, *b, *c, *d);
                        let to = SocketAddrV4::new(ip, u16::from_be_bytes([*high, *low]));
                        self.join(pipe, to);
                    }
                    _ => {}
                }
            }
        }
        self.busy.fetch_sub(1, Ordering::Relaxed);
    }

    fn way(&self) -> std::sync::MutexGuard<'_, Way> {
        self.way.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn answer(&self, question: &[u8], is_whole: bool) -> Vec<u8> {
        let said = self.way().answer(question);
        match said {
            Said::Answer(answer) => answer,
            Said::Nothing => Vec::new(),
            Said::Ask => {
                let answer = if is_whole {
                    ask::ask(&self.servers, question)
                } else {
                    let mut all = self.servers.iter();
                    all.find_map(|at| ask_by_packet(*at, question).ok())
                };
                let answer = answer.unwrap_or_default();
                if !answer.is_empty() {
                    self.way().learn(&answer);
                }
                answer
            }
        }
    }

    fn join(&self, pipe: Pipe, to: SocketAddrV4) {
        match self.connect(to) {
            Some(Ok((socket, early))) => {
                if pipe.write(&[JOINED]).is_ok() && (early.is_empty() || pipe.write(&early).is_ok())
                {
                    pipe.carry(&socket);
                }
            }
            Some(Err(_)) => drop(pipe.write(&[CLOSED])),
            None => drop(pipe.write(&[OWN])),
        }
    }

    /// Goes to an address, and gives what has already come from there. Nothing if the container has to do it.
    fn connect(&self, to: SocketAddrV4) -> Option<io::Result<(TcpStream, Vec<u8>)>> {
        let closed = || io::Error::from(io::ErrorKind::NetworkUnreachable);
        if Some(*to.ip()) == self.host {
            let at = SocketAddr::from((Ipv4Addr::LOCALHOST, to.port()));
            return Some(TcpStream::connect_timeout(&at, PATIENCE).map(|s| (s, Vec::new())));
        }
        if (self.is_near)(*to.ip()) {
            return None;
        }
        let route = self.way().route(to.into());
        Some(match (route, &self.proxy) {
            // One that a rule or a server has given: what only listens here is asked for in another way.
            (Route::Direct, _) if to.ip().is_loopback() || to.ip().is_unspecified() => {
                Err(closed())
            }
            (Route::Direct, _) => {
                TcpStream::connect_timeout(&to.into(), PATIENCE).map(|s| (s, Vec::new()))
            }
            (Route::Proxy(target), Some((proxy, at))) => by_proxy(*at, Talk::new(proxy, target)),
            _ => Err(closed()),
        })
    }
}

fn by_proxy(at: SocketAddr, talk: (Talk, Vec<u8>)) -> io::Result<(TcpStream, Vec<u8>)> {
    let mut socket = TcpStream::connect_timeout(&at, PATIENCE)?;
    socket.set_read_timeout(Some(PATIENCE))?;
    let (mut talk, mut out) = talk;
    let mut room = [0; 4096];
    loop {
        socket.write_all(&out)?;
        let size = socket.read(&mut room)?;
        if size == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        match talk.hear(&room[..size]) {
            Step::Send(more) => out = more,
            Step::Failed(_) => return Err(io::ErrorKind::ConnectionRefused.into()),
            Step::Done(used) => {
                socket.set_read_timeout(None)?;
                return Ok((socket, room[used..size].to_vec()));
            }
        }
    }
}

fn ask_by_packet(server: SocketAddr, question: &[u8]) -> io::Result<Vec<u8>> {
    let any: IpAddr = if server.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    };
    // One for each, with a port that nobody outside knows: that only the server can answer.
    let socket = UdpSocket::bind((any, 0))?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(SHORT_PATIENCE))?;
    socket.send(question)?;
    let mut answer = vec![0; 4096];
    let size = socket.recv(&mut answer)?;
    answer.truncate(size);
    Ok(answer)
}

/// What [`COMMAND`] does in the container, whose address it is given, until it ends.
pub fn run(arguments: &[String]) -> Result<(), Failure> {
    let own: Ipv4Addr = match arguments {
        [own] => own.parse()?,
        _ => return Err("it needs the address of the container".into()),
    };
    let pipe: &'static str = Box::leak(format!(r"\\.\pipe\{PIPE}").into_boxed_str());
    let comes = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    match UdpSocket::bind((own, 53)) {
        Ok(names) => {
            let names = Arc::new(names);
            thread::spawn(move || names_come(&names, own, pipe));
        }
        Err(e) => {
            println!("it cannot answer to names: {e}");
            return Ok(());
        }
    }
    if let Ok(whole) = TcpListener::bind((own, 53)) {
        thread::spawn(move || whole_names_come(&whole, own, pipe));
    }
    println!("{}", comes.local_addr()?.port());
    io::stdout().flush()?;
    for from in comes.incoming() {
        match from {
            Ok(from) => {
                let _ = thread::Builder::new().spawn(move || take(&from, pipe));
            }
            // With no room for more, it would fail all the time.
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
    Ok(())
}

/// The same as [`names_come`], for those that ask by a connection.
fn whole_names_come(whole: &TcpListener, own: Ipv4Addr, pipe: &'static str) {
    for from in whole.incoming() {
        let Ok(from) = from else {
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        if from.peer_addr().is_ok_and(|who| who.ip() == own) {
            let _ = thread::Builder::new().spawn(move || {
                ask::answer_all(&from, |question| {
                    let ask = || {
                        let pipe = Pipe::open(pipe)?;
                        pipe.write(&[&[WHOLE], question].concat())?;
                        let mut answer = vec![0; 1 << 16];
                        let size = pipe.read(&mut answer)?;
                        answer.truncate(size);
                        Ok::<_, io::Error>(answer)
                    };
                    ask().ok().filter(|answer| !answer.is_empty())
                })
            });
        }
    }
}

fn names_come(names: &Arc<UdpSocket>, own: Ipv4Addr, pipe: &'static str) {
    let mut room = [0; 4097];
    room[0] = NAMES;
    loop {
        // An answer that nobody wanted any more is told here as an error.
        let Ok((size, from)) = names.recv_from(&mut room[1..]) else {
            continue;
        };
        if from.ip() != own {
            // Another container.
            continue;
        }
        let (question, names) = (room[..=size].to_vec(), names.clone());
        let _ = thread::Builder::new().spawn(move || {
            let ask = || {
                let pipe = Pipe::open(pipe)?;
                pipe.write(&question)?;
                let mut answer = vec![0; 4096];
                let size = pipe.read(&mut answer)?;
                if size > 0 {
                    names.send_to(&answer[..size], from)?;
                }
                Ok::<_, io::Error>(())
            };
            // Without an answer, whoever asks does it again.
            let _ = ask();
        });
    }
}

/// Takes a connection of a program to where it was going.
fn take(from: &TcpStream, pipe: &str) {
    let go = || {
        // Without it, somebody has come to this port itself.
        let to = wanted(from).ok_or(io::ErrorKind::NotFound)?;
        if !to.ip().is_loopback() {
            let pipe = Pipe::open(pipe)?;
            let mut ask = vec![CONNECT];
            ask.extend(to.ip().octets());
            ask.extend(to.port().to_be_bytes());
            pipe.write(&ask)?;
            let mut said = [0];
            pipe.read(&mut said)?;
            match said {
                [JOINED] => {
                    pipe.carry(from);
                    return Ok(());
                }
                [OWN] => {}
                _ => return Err(io::ErrorKind::ConnectionRefused.into()),
            }
        }
        meet(from, &TcpStream::connect(to)?);
        Ok::<_, io::Error>(())
    };
    if go().is_err() {
        cut(from);
    }
}

/// Joins two connections of the container until both have ended.
fn meet(one: &TcpStream, other: &TcpStream) {
    let copy = |mut from: &TcpStream, mut to: &TcpStream| {
        let mut room = vec![0; 1 << 16];
        let mut go = || loop {
            match from.read(&mut room)? {
                0 => return to.shutdown(std::net::Shutdown::Write),
                size => to.write_all(&room[..size])?,
            }
        };
        if go().is_err() {
            for end in [one, other] {
                cut(end);
                let _ = end.shutdown(std::net::Shutdown::Read);
            }
        }
    };
    for end in [one, other] {
        let _ = end.set_nodelay(true);
    }
    thread::scope(|scope| {
        scope.spawn(|| copy(one, other));
        copy(other, one);
    });
}
