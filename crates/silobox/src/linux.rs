//! Containers of Linux images. They need no administrator rights, and this same process looks
//! after their programs.

use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use silobox_common::Extra;
use silobox_engine_linux::{Folder, Program, Setup, Started, Streams, is_settled, settle};
use silobox_engine_windows::{Protocol, Terminal, interrupted, mark};
use silobox_host::usb::{Changes, UsbDevice, UsbWanted};
use silobox_oci::{Descriptor, Healthcheck, Image, RunConfig};

use crate::Failure;
use crate::container::{Request, Session};
use crate::control::{self, Command};
use crate::home::{Home, Os, is_attended, narrow};
use crate::manage::GRACE;
use crate::networks::{DEFAULT, shown};
use crate::quote;
use crate::record::{Health, Record, Status, now};
use crate::view;

/// Where Linux looks for programs if the image does not say.
pub const PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// What a container of Linux needs besides what all of them do.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Linux {
    /// Its program, with its arguments.
    pub arguments: Vec<String>,
    /// Its variables, `NAME=value`.
    pub environment: Vec<String>,
    /// The signal that asks it to end.
    pub stop_signal: u32,
    /// Whether the image is of programs of 32 bits.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub narrow: bool,
}

/// The number of a signal, by its name or its number.
pub fn signal_number(text: &str) -> Option<u32> {
    const NAMES: [&str; 31] = [
        "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV", "USR2",
        "PIPE", "ALRM", "TERM", "STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG",
        "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "IO", "PWR", "SYS",
    ];
    if let Ok(number) = text.parse() {
        return (1..=64).contains(&number).then_some(number);
    }
    let name = text.to_ascii_uppercase();
    let name = name.strip_prefix("SIG").unwrap_or(&name);
    let place = NAMES.iter().position(|n| *n == name);
    if let Some(place) = place {
        return Some(place as u32 + 1);
    }
    let rest = name.strip_prefix("RTMIN")?;
    let more: u32 = if rest.is_empty() {
        0
    } else {
        rest.strip_prefix('+')?.parse().ok()?
    };
    (34 + more <= 64).then_some(34 + more)
}

/// A line for the shell of the image.
pub fn shell(config: &RunConfig, text: &str) -> Vec<String> {
    let mut line = config
        .shell
        .clone()
        .unwrap_or_else(|| vec!["/bin/sh".into(), "-c".into()]);
    line.push(text.into());
    line
}

/// Fills in what the container is going to run.
pub fn fill(record: &mut Record, request: &Request, image: &Image) -> Result<(), Failure> {
    let config = &image.config.config;
    let mut arguments = match &request.entrypoint {
        Some(entrypoint) => entrypoint.clone(),
        None => config.entrypoint.clone().unwrap_or_default(),
    };
    if !request.arguments.is_empty() {
        arguments.extend_from_slice(&request.arguments);
    } else if request.entrypoint.is_none() {
        arguments.extend(config.cmd.clone().unwrap_or_default());
    }
    if arguments.is_empty() {
        return Err("the image has no default command; give one".into());
    }
    let mut environment = vec![PATH.to_owned()];
    environment.push(format!("HOSTNAME={}", record.settings.host_name));
    if request.terminal {
        environment.push("TERM=xterm".into());
    }
    let own = request.environment.iter().map(|(n, v)| format!("{n}={v}"));
    for pair in config.env.iter().flatten().cloned().chain(own) {
        set(&mut environment, pair);
    }
    let own = record.settings.stop_signal.as_ref();
    let stop_signal = match own.or(config.stop_signal.as_ref()) {
        None => 15,
        Some(text) => signal_number(text).ok_or_else(|| format!("no such signal: {text}"))?,
    };
    if let Some(health) = &mut record.settings.health {
        // Settled now, because the image may be gone later.
        health.test = match health.test.split_first() {
            Some((kind, rest)) if kind == "CMD" => rest.to_vec(),
            Some((kind, [text])) if kind == "CMD-SHELL" => shell(config, text),
            _ => Vec::new(),
        };
        if health.test.is_empty() {
            record.settings.health = None;
        }
    }
    let user = request.user.clone();
    let directory = request.directory.clone();
    record.process.command_line = quote::join(&arguments);
    record.process.user = user.unwrap_or_else(|| config.user.clone());
    record.process.working_directory = directory.unwrap_or_else(|| config.working_dir.clone());
    record.process.create_std_in_pipe = request.interactive;
    record.process.emulate_console = request.terminal;
    record.linux = Some(Linux {
        arguments,
        environment,
        stop_signal,
        narrow: narrow().is_some_and(|name| image.config.architecture == name),
    });
    Ok(())
}

/// Sets a variable, instead of the one that there was.
fn set(environment: &mut Vec<String>, pair: String) {
    let name = pair.split('=').next().unwrap_or_default();
    environment.retain(|old| old.split('=').next() != Some(name));
    environment.push(pair);
}

/// The size of the terminal of silobox, as Linux has it.
fn terminal_size() -> (u16, u16) {
    Terminal::size().map_or((80, 24), |[rows, columns]| (columns, rows))
}

/// Something to run in a container that exists.
pub fn command(
    record: &Record,
    arguments: Vec<String>,
    more: impl Iterator<Item = String>,
    terminal: bool,
    interactive: bool,
) -> Command {
    let linux = record.linux.clone().unwrap_or_default();
    let mut environment = linux.environment;
    if terminal {
        set(&mut environment, "TERM=xterm".into());
    }
    more.for_each(|pair| set(&mut environment, pair));
    Command {
        arguments,
        environment,
        user: record.process.user.clone(),
        directory: record.process.working_directory.clone(),
        interactive,
        behind: false,
        tool: None,
        extra: record.settings.extra.clone(),
        terminal: terminal.then(terminal_size),
    }
}

/// The files of an image together, in the systems that need it. The ones with a layer are so.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn whole(layers: &[PathBuf]) -> Option<PathBuf> {
    let is_needed = silobox_engine_linux::is_plain() && layers.len() > 1;
    is_needed.then(|| silobox_engine_linux::whole(layers))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn whole(_: &[PathBuf]) -> Option<PathBuf> {
    None
}

/// Finds out where the proxy of a container is, which only this computer may know how to look for.
fn find_proxy(extra: &mut Extra) -> Result<(), Failure> {
    let way = extra.way()?;
    let is_native = cfg!(any(target_os = "linux", target_os = "android")) && !extra.isolated;
    if way.is_used() && is_native {
        let why = "--proxy and --dns-rule are not yet for what runs in the kernel of this computer; \
                   with --isolation kernel they are";
        return Err(why.into());
    }
    if let Some(proxy) = way.proxy() {
        let bad = |why: String| format!("the proxy {}: {why}", proxy.host);
        let at = (proxy.host.as_str(), proxy.port).to_socket_addrs();
        let all: Vec<_> = at.map_err(|e| bad(e.to_string()))?.collect();
        // Many listen only at one of the fourth version.
        let at = all.iter().find(|a| a.is_ipv4()).or(all.first());
        extra.proxy_at = Some(*at.ok_or_else(|| bad("it has no address".into()))?);
    }
    Ok(())
}

impl Home {
    /// Where the packs of these layers are, or would be, nearest first.
    fn places(&self, layers: &[Descriptor]) -> Vec<PathBuf> {
        let path = |layer: &Descriptor| self.layer(&layer.digest).with_extension("pack");
        layers.iter().rev().map(path).collect()
    }

    /// What a container of an image has under its own, which is all of it in only one layer where
    /// Linux does not put them together.
    pub fn ground(&self, layers: &[Descriptor]) -> Result<Vec<PathBuf>, Failure> {
        let whole = match self.os() {
            Os::Linux => whole(&self.places(layers)),
            Os::Windows => None,
        };
        let Some(whole) = whole else {
            return self.layers(layers);
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if !whole.is_dir() {
            silobox_engine_linux::make_whole(&self.layers(layers)?)?;
        }
        Ok(vec![whole])
    }

    /// All that the containers of an image need of its layers.
    pub fn used(&self, layers: &[Descriptor]) -> Vec<PathBuf> {
        let mut used = self.places(layers);
        used.extend(whole(&used));
        used
    }

    /// Deletes the layers that are only wanted to put other images together, which are made again
    /// from what was downloaded. Nobody else may be using them.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn thin(&self) -> Result<(), Failure> {
        let folder = self.folder("layers");
        if self.os() == Os::Windows
            || !silobox_engine_linux::is_plain()
            || silobox_engine_linux::shares_files(&folder)
        {
            return Ok(());
        }
        let mut kept: Vec<PathBuf> = Vec::new();
        for record in self.records()? {
            kept.extend(record.layers);
        }
        let mut spare = Vec::new();
        let store = self.store()?;
        for stored in store.images()? {
            let layers = &stored.image.manifest.layers;
            let places = self.places(layers);
            let is_here = layers.iter().all(|l| store.contains(&l.digest));
            // With only one layer, that is what its containers use.
            match whole(&places).is_some() && is_here {
                true => spare.extend(places),
                false => kept.extend(places),
            }
        }
        for layer in spare {
            if !kept.contains(&layer) && layer.is_dir() {
                // Half a layer is never to be taken for a whole one.
                let gone = layer.with_extension("gone");
                if gone.exists() {
                    silobox_engine_linux::discard(&gone)?;
                }
                fs::rename(&layer, &gone)?;
                silobox_engine_linux::discard(&gone)?;
            }
        }
        Ok(())
    }

    /// The same, if nobody is using them.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn thin_if_alone(&self) {
        if let Ok(_alone) = self.alone()
            && let Err(e) = self.thin()
        {
            eprintln!("silobox: deleting layers: {e}");
        }
    }

    /// The layers of an image as packs, nearest first, making the missing ones.
    pub fn packs(
        &self,
        layers: &[Descriptor],
        open: impl Fn(&Descriptor) -> Result<Box<dyn Read>, Failure> + Sync,
    ) -> Result<Vec<PathBuf>, Failure> {
        let path = |layer: &Descriptor| self.layer(&layer.digest).with_extension("pack");
        let missing = |layer: &&Descriptor| !path(layer).exists();
        if layers.iter().any(|l| missing(&l)) {
            let _lock = self.lock()?;
            thread::scope(|scope| {
                let made: Vec<_> = layers
                    .iter()
                    .filter(missing)
                    .map(|layer| {
                        eprintln!("silobox: unpacking {}", &layer.digest.hex()[..12]);
                        let (open, target) = (&open, path(layer));
                        scope.spawn(move || {
                            let partial = target.with_extension("partial");
                            let source = open(layer).map_err(|e| e.to_string())?;
                            silobox_engine_linux::pack(source, &partial)
                                .and_then(|()| fs::rename(&partial, &target))
                                .map_err(|e| e.to_string())
                        })
                    })
                    .collect();
                for made in made {
                    made.join()
                        .map_err(|_| "a layer could not be unpacked".to_owned())??;
                }
                Ok::<_, String>(())
            })?;
        }
        let packs: Vec<_> = layers.iter().rev().map(path).collect();
        if !packs.iter().all(|p| is_settled(p)) {
            let _lock = self.lock()?;
            for (i, pack) in packs.iter().enumerate().rev() {
                if !is_settled(pack) {
                    let under: Vec<_> = packs[i + 1..].iter().map(PathBuf::as_path).collect();
                    settle(pack, &under)?;
                }
            }
        }
        Ok(packs)
    }
}

/// How the program of a container has ended.
pub struct Ended {
    /// Its code.
    pub code: i32,
    /// Somebody asked for it.
    pub stopped: bool,
}

/// The file with what the container has changed: the last one that is whole.
pub fn changes(container: &Path) -> (Option<PathBuf>, PathBuf) {
    if let Err(e) = silobox_engine_linux::recover(container) {
        eprintln!("silobox: what the container changed before it was killed is lost: {e}");
    }
    let number = |path: &PathBuf| -> Option<u64> { path.file_stem()?.to_str()?.parse().ok() };
    let mut all: Vec<_> = fs::read_dir(container)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "pack") && number(p).is_some())
        .collect();
    all.sort_by_key(number);
    let last = all.pop();
    // Those of before cannot be deleted while the container that has them runs.
    for old in all {
        let _ = silobox_engine_linux::discard(&old);
    }
    let next = last.as_ref().and_then(number).unwrap_or(0) + 1;
    (last, container.join(format!("{next}.pack")))
}

impl Session<'_> {
    /// Runs the program of the container to its end. Only once per process.
    pub fn turn_linux(&self) -> Result<Ended, Failure> {
        let record = self.record().clone();
        let mut linux = record.linux.clone().ok_or("not a container of Linux")?;
        let settings = &record.settings;
        let terminal = record.process.emulate_console;
        let (last, next) = changes(&self.path);
        // In Linux it is there where it is all the time.
        let is_saved = record.keep || cfg!(any(target_os = "linux", target_os = "android"));
        if is_saved {
            fs::create_dir_all(&self.path)?;
        }
        let inside = self.home.is_inside(settings)?;
        let mut ports = Vec::new();
        let mut packets = Vec::new();
        for port in settings.ports.iter().filter(|_| !inside) {
            if port.protocol == Protocol::Udp {
                let address = port.address.unwrap_or(Ipv6Addr::UNSPECIFIED.into());
                packets.push((SocketAddr::from((address, port.host)), port.container));
                continue;
            }
            if let Some(address) = port.address {
                ports.push((SocketAddr::from((address, port.host)), port.container));
                continue;
            }
            let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port.host));
            ports.push((any, port.container));
            // Programs try this one first when they look for `localhost`.
            let six = SocketAddr::from((Ipv6Addr::UNSPECIFIED, port.host));
            if std::net::TcpListener::bind(six).is_ok() {
                ports.push((six, port.container));
            }
        }
        let alone = self.take_volumes()?;
        let shared = settings.resources.folders.iter();
        let folders = shared.map(|folder| Folder {
            path: folder.host_path.clone().into(),
            target: folder.container_path.clone(),
            read_only: folder.read_only,
            // The volumes of silobox start with what the image has there, as with Docker.
            fill: self.home.is_of_volume(Path::new(&folder.host_path)),
            alone: alone && self.home.is_volume(Path::new(&folder.host_path)),
        });
        let mut folders: Vec<Folder> = folders.collect();
        if settings.extra.sandbox && settings.network && !inside {
            // It may have been opened since.
            return Err("--sandbox only goes with networks made with --internal".into());
        }
        let has_own = settings.network && !settings.extra.same_network;
        let address = has_own.then(|| self.take_address()).transpose()?;
        let (hosts, near) = self.around()?;
        let mut usb = Plugged::new(&settings.extra.usb)?;
        if let Some(file) = &settings.extra.audit {
            let folders = settings.resources.folders.iter();
            let folders = folders
                .filter(|f| !f.read_only)
                .map(|f| Path::new(&f.host_path));
            if crate::audit::is_exposed(file, folders) {
                return Err(
                    "--audit: the file is in a folder that the container can change".into(),
                );
            }
        }
        // It ends with this container.
        let networks = settings.networks();
        let screen = settings.screen.then(|| {
            let network = networks.first().map(|key| shown(key));
            let network = network.filter(|_| !settings.networks.is_empty());
            let dots = crate::screen::dots(silobox_host::scale());
            crate::screen::Server::start(
                &view::screen_of(&record.id),
                network,
                dots,
                settings.resources.gpus,
            )
        });
        let screen = screen.transpose()?;
        if let Some(screen) = &screen {
            for (path, to) in &screen.files {
                folders.push(Folder {
                    path: path.clone(),
                    target: to.clone(),
                    read_only: to.ends_with("xauthority"),
                    fill: false,
                    alone: false,
                });
            }
            for pair in &screen.environment {
                // What it has been told is worth more.
                let name = pair.split_once('=').map_or("", |p| p.0);
                let is_there = |v: &String| v.split_once('=').is_some_and(|p| p.0 == name);
                if !linux.environment.iter().any(is_there) {
                    linux.environment.push(pair.clone());
                }
            }
        }
        let mut extra = settings.extra.clone();
        crate::hardware::find(&mut extra)?;
        find_proxy(&mut extra)?;
        let program = Program {
            title: format!("{} ({})", record.title(), record.image),
            tool: None,
            arguments: linux.arguments,
            environment: linux.environment,
            user: record.process.user.clone(),
            directory: record.process.working_directory.clone(),
            ports,
            packets,
            alone: !settings.network,
            address,
            networks: settings.networks().into_iter().map(String::from).collect(),
            inside,
            near,
            lan: self.home.card_of(settings)?.map(|card| card.lan),
            memory: settings.resources.memory_mb.map(|mb| mb << 20),
            processor: settings.resources.processor,
            terminal: terminal.then(terminal_size),
            empty: settings.empty.clone(),
            save: is_saved.then_some(next),
            graphics: settings.resources.gpus,
            cards: settings.resources.only_gpus.clone(),
            narrow: linux.narrow,
            folders,
            usb: usb.now(),
            extra,
            profile: settings
                .extra
                .profile
                .as_ref()
                .map(|_| silobox_profile::RATE),
        };
        // The others know this one before anybody is told that it runs.
        let telling = self.tell_group();
        let fill = |setup: &mut Setup| {
            for layer in record.layers.iter().rev() {
                setup.add_layer(layer)?;
            }
            if let Some(last) = &last {
                setup.add_changes(last)?;
            }
            setup.add_system(&settings.host_name, &hosts)
        };
        let interactive = record.process.create_std_in_pipe;
        let streams = control::streams(&self.output, interactive, self.terminal.is_some())?;
        let over = AtomicBool::new(false);
        let stopped = AtomicBool::new(false);
        let (sender, resizer) = mpsc::channel();
        let mut failure = None;
        let code = thread::scope(|scope| {
            let (over, stopped) = (&over, &stopped);
            let watcher = scope.spawn(move || {
                self.watch(over, stopped, linux.stop_signal, terminal, &resizer);
            });
            if !settings.extra.usb.is_empty() {
                scope.spawn(|| usb.follow(over));
            }
            if has_own {
                scope.spawn(|| self.follow_names(&program, &settings.host_name, over));
            }
            let health = settings.health.as_ref();
            let checker = health.map(|health| {
                scope.spawn(|| {
                    self.check_health(health, over, |timeout| {
                        while control::is_paused() && !over.load(Ordering::Relaxed) {
                            thread::sleep(Duration::from_millis(50));
                        }
                        check(&record, health, timeout, over)
                    });
                })
            });
            let code = silobox_engine_linux::run(fill, &program, streams, |started: &Started| {
                mark("started");
                // Taken in, for the other end not to wait for ever if this never runs.
                let sender = sender;
                let _ = sender.send(started.resizer());
                let listens = control::listen(&record.id);
                if let Some(path) = &settings.extra.profile {
                    scope.spawn(|| crate::profile::keep(path));
                }
                // For those that have not found this one listening.
                control::ask_for_names();
                for one in telling {
                    let _ = one.join();
                }
                failure = listens
                    .map_err(Failure::from)
                    .and_then(|()| {
                        self.change(|state| {
                            state.status = Status::Running;
                            state.pid = Some(std::process::id());
                            state.started = Some(now());
                            state.finished = None;
                            state.exit_code = None;
                            state.health = health.map(|_| Health::Starting);
                            state.paused = false;
                        })
                    })
                    .err();
            });
            mark("process");
            over.store(true, Ordering::Relaxed);
            // Whoever waits for something about the names sees at once that it is over.
            control::ask_for_names();
            watcher.thread().unpark();
            if let Some(checker) = checker {
                checker.thread().unpark();
            }
            code
        })?;
        control::ended(code);
        if let Some(failure) = failure {
            return Err(failure);
        }
        self.change(|state| {
            state.status = Status::Exited;
            state.finished = Some(now());
            state.exit_code = Some(code.cast_unsigned());
            state.pid = None;
            state.health = None;
            state.paused = false;
            state.address = None;
        })?;
        Ok(Ended {
            code,
            stopped: stopped.load(Ordering::Relaxed) || self.stop_asked(),
        })
    }

    /// Tells whether nobody else is using the volumes of the container. Whoever had them alone
    /// is told first.
    fn take_volumes(&self) -> Result<bool, Failure> {
        let (id, folders) = {
            let record = self.record();
            (record.id.clone(), record.settings.resources.folders.clone())
        };
        let is_ours = |path: &str| {
            self.home.is_volume(Path::new(path)) && folders.iter().any(|f| f.host_path == path)
        };
        let is_there = |record: &Record| is_attended(&self.home.container(&record.id));
        let others: Vec<_> = {
            let _lock = self.home.lock()?;
            let mut others = self.home.records()?;
            others.retain(|r| {
                let theirs = &r.settings.resources.folders;
                r.id != id && theirs.iter().any(|f| is_ours(&f.host_path)) && is_there(r)
            });
            self.change(|state| state.alone = others.is_empty())?;
            others
        };
        for other in others.iter().filter(|r| r.state.alone) {
            // It may still be starting. If it ends, it leaves all in the disk.
            while is_there(other) && !control::share_volumes(&other.id) {
                thread::sleep(Duration::from_millis(20));
            }
        }
        Ok(others.is_empty())
    }

    /// Gives the container an address that no other one has. It is always the same one if it can
    /// be.
    fn take_address(&self) -> Result<Ipv4Addr, Failure> {
        /// This computer, and those that nobody has to find, have the first ones.
        const FIRST: u8 = 3;
        const COUNT: u8 = 252;
        let _lock = self.home.lock()?;
        let (id, name) = {
            let record = self.record();
            (record.id.clone(), record.title().to_owned())
        };
        let others = self.home.records()?.into_iter();
        let others = others.filter(|r| r.id != id && is_attended(&self.home.container(&r.id)));
        let taken: Vec<_> = others.filter_map(|r| r.state.address).collect();
        let start = name
            .bytes()
            .fold(0_u32, |n, b| n.wrapping_mul(31) + u32::from(b));
        let start = (start % u32::from(COUNT)) as u8;
        let settings = self.record().settings.clone();
        let wanted = settings.address;
        if let Some(card) = self.home.card_of(&settings)? {
            let address = card.choose(wanted, |a| taken.contains(&a.to_string()))?;
            self.change(|state| state.address = Some(address.to_string()))?;
            return Ok(address);
        }
        if let Some(address) = wanted.filter(|a| taken.contains(&a.to_string())) {
            return Err(format!("another container has the address {address}").into());
        }
        let free = (0..COUNT)
            .map(|n| (u16::from(start) + u16::from(n)) % u16::from(COUNT))
            .map(|n| Ipv4Addr::new(172, 30, 0, FIRST + n as u8))
            .find(|a| !taken.contains(&a.to_string()));
        let free = wanted.or(free).ok_or("there are too many containers")?;
        self.change(|state| state.address = Some(free.to_string()))?;
        Ok(free)
    }

    /// Tells the other containers of its group that there is a new one, each in its own thread.
    fn tell_group(&self) -> Vec<thread::JoinHandle<()>> {
        let (id, settings) = {
            let record = self.record();
            (record.id.clone(), record.settings.clone())
        };
        let networks = settings.networks();
        // In the one that all have, nobody has to know.
        if networks.is_empty() || networks == [DEFAULT] {
            return Vec::new();
        }
        let mut others = self.home.others(&id, &networks).unwrap_or_default();
        others.retain(|r| r.state.status == Status::Running && !r.state.paused);
        let ids = others.into_iter().map(|r| r.id);
        ids.map(|id| thread::spawn(move || control::tell_names(&id)))
            .collect()
    }

    /// Keeps the names and the addresses of its networks up to date in the container, and the networks
    /// too. `started` is what it has.
    fn follow_names(&self, started: &Program, name: &str, over: &AtomicBool) {
        // The records are files of this folder, and each change is another file.
        let changed = || fs::metadata(self.path.parent()?).ok()?.modified().ok();
        let mut last = None;
        let mut known = Vec::new();
        let mut known_networks = (started.networks.clone(), started.near.clone());
        while !over.load(Ordering::Relaxed) {
            let asked = control::wait_for_names(Duration::from_millis(100));
            let now = changed();
            let is_new = now != last && self.take_networks();
            if (now != last || asked.is_some())
                && let Ok((hosts, near)) = self.around()
            {
                last = now;
                let settings = self.record().settings.clone();
                let networks = settings.networks().into_iter().map(String::from);
                let networks = (networks.collect(), near);
                if networks != known_networks {
                    match silobox_engine_linux::set_networks(&networks.0, networks.1.as_deref()) {
                        Ok(()) => known_networks = networks,
                        // Tried again in a moment.
                        Err(_) => last = None,
                    }
                }
                if hosts != known && silobox_engine_linux::set_hosts(name, &hosts).is_ok() {
                    known = hosts;
                }
                if is_new && last.is_some() {
                    self.networks_are_done();
                }
            }
            if let Some(asked) = asked {
                control::names_are_done(asked);
            }
        }
    }

    /// Ends the program when somebody asks, and tells it when the terminal changes.
    fn watch(
        &self,
        over: &AtomicBool,
        stopped: &AtomicBool,
        signal: u32,
        terminal: bool,
        resizer: &mpsc::Receiver<impl Fn((u16, u16))>,
    ) {
        let Ok(resize) = resizer.recv() else {
            return;
        };
        let mut size = terminal_size();
        let mut limit = None;
        while !over.load(Ordering::Relaxed) {
            thread::park_timeout(Duration::from_millis(50));
            if control::is_paused() != self.record().state.paused {
                // Tried again in a moment.
                let _ = self.change(|state| state.paused = control::is_paused());
            }
            if limit.is_none() && self.stop_asked() {
                if control::is_paused() {
                    let _ = control::pause_here(false);
                }
                stopped.store(true, Ordering::Relaxed);
                let asked = fs::read_to_string(self.path.with_extension("stop"));
                let seconds = match asked {
                    Ok(text) => text.trim().parse().unwrap_or(0),
                    Err(_) => GRACE,
                };
                limit = Some(Instant::now() + Duration::from_secs(seconds));
                if seconds > 0 {
                    silobox_engine_linux::stop(if interrupted() { 2 } else { signal });
                }
            }
            if limit.is_some_and(|limit| limit <= Instant::now()) {
                silobox_engine_linux::stop(9);
                return;
            }
            if terminal && terminal_size() != size {
                size = terminal_size();
                resize(size);
            }
        }
    }
}

/// Runs a health check. Tells whether it went well.
fn check(record: &Record, health: &Healthcheck, timeout: Duration, over: &AtomicBool) -> bool {
    let command = command(
        record,
        health.test.clone(),
        std::iter::empty(),
        false,
        false,
    );
    let streams = Streams {
        input: None,
        output: Box::new(std::io::sink()),
        errors: Box::new(std::io::sink()),
    };
    let Ok(started) = silobox_engine_linux::exec(&command.program(), streams) else {
        return false;
    };
    let number = started.number;
    let (sender, ended) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(started.wait());
    });
    let until = Instant::now() + timeout;
    loop {
        match ended.recv_timeout(Duration::from_millis(100)) {
            Ok(code) => return code == 0,
            Err(_) if over.load(Ordering::Relaxed) => return false,
            Err(_) if Instant::now() < until => {}
            Err(_) => {
                silobox_engine_linux::signal(number, 9);
                return false;
            }
        }
    }
}

/// The devices of USB that a container has, of those that there are.
struct Plugged {
    wanted: Vec<UsbWanted>,
    changes: Option<Changes>,
    known: Vec<UsbDevice>,
}

impl Plugged {
    fn new(wanted: &[String]) -> Result<Self, Failure> {
        let wanted: Result<Vec<UsbWanted>, _> = wanted.iter().map(|w| w.parse()).collect();
        let wanted = wanted.map_err(crate::arguments::UsageError)?;
        // Before the first list, not to miss anything in between.
        let changes = (!wanted.is_empty()).then(Changes::new);
        let mut plugged = Self {
            wanted,
            changes,
            known: Vec::new(),
        };
        plugged.look();
        for wanted in &plugged.wanted {
            if !plugged.known.iter().any(|d| wanted.takes(d)) {
                eprintln!(
                    "silobox: no USB device is {wanted} now; the container gets it when it is plugged in"
                );
            }
        }
        Ok(plugged)
    }

    fn now(&self) -> Vec<UsbDevice> {
        self.known.clone()
    }

    /// Looks at what there is. Tells whether it has changed.
    fn look(&mut self) -> bool {
        if self.wanted.is_empty() {
            return false;
        }
        let mut now = silobox_host::usb::list();
        // One that has just come may not have its number yet. The first one is of the computer.
        now.retain(|d| d.address > 1 && self.wanted.iter().any(|w| w.takes(d)));
        #[cfg(target_os = "android")]
        {
            let is_new = |d: &&UsbDevice| !self.known.iter().any(|k| k.place() == d.place());
            let asked = now.iter().filter(is_new).map(silobox_host::usb::ask_for);
            // All of them, and not only until the first one.
            if asked.fold(false, |any, one| any | one) {
                let all = silobox_host::usb::list();
                for device in &mut now {
                    if let Some(told) = all.iter().find(|d| d.place() == device.place()) {
                        device.clone_from(told);
                    }
                }
            }
        }
        for device in &mut now {
            // One in use looks as if somebody else had it: it is this container.
            if let Some(known) = self.known.iter().find(|k| is_same(k, device)) {
                device.clone_from(known);
            }
        }
        let is_new = now != self.known;
        self.known = now;
        is_new
    }

    /// Gives to the container what is plugged in while it runs, and takes away what is not there.
    fn follow(&mut self, over: &AtomicBool) {
        while !over.load(Ordering::Relaxed) {
            let changes = self.changes.as_ref();
            if changes.is_some_and(|c| c.wait(Duration::from_millis(100)))
                && self.look()
                && let Err(why) = silobox_engine_linux::set_usb(self.now())
            {
                eprintln!("silobox: the USB devices are not the same in the container: {why}");
            }
        }
    }
}

/// Whether two lists tell of the same device, with the same drivers.
fn is_same(a: &UsbDevice, b: &UsbDevice) -> bool {
    let drivers = |d: &UsbDevice| -> Vec<_> {
        let parts = d.parts.iter();
        parts
            .map(|p| (p.first, p.driver.clone(), std::mem::discriminant(&p.way)))
            .collect()
    };
    (a.place(), a.address, &a.descriptors, &a.texts)
        == (b.place(), b.address, &b.descriptors, &b.texts)
        && drivers(a) == drivers(b)
        && a.nodes == b.nodes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_have_names_and_numbers() {
        for (text, number) in [
            ("SIGTERM", Some(15)),
            ("quit", Some(3)),
            ("9", Some(9)),
            ("SIGRTMIN+3", Some(37)),
            ("SIGNOTHING", None),
            ("70", None),
        ] {
            assert_eq!(signal_number(text), number, "{text}");
        }
    }

    #[test]
    fn a_variable_takes_the_place_of_another() {
        let mut environment = vec!["A=1".into(), "AB=2".into()];
        set(&mut environment, "A=3".into());
        assert_eq!(environment, ["AB=2", "A=3"]);
    }
}
