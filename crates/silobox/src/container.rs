//! Makes containers, and looks after each while it runs.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::BuildHasher;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use silobox_engine_linux::Near;
use silobox_engine_windows::{
    Connection, Exit, Network, ProcessSpec, Reach, Scratch, System, Terminal, catch_interrupts,
    interrupted, keep_console_private, mark,
};
use silobox_host::hand_down;
use silobox_oci::{Healthcheck, Image, Reference, RunConfig};

use crate::Failure;
use crate::attach::{Output, attend};
use crate::cards::{self, Handed};
use crate::closed;
use crate::home::{Home, Os, is_name, lock_container, number};
use crate::lead::Lead;
use crate::linux;
use crate::log::Log;
use crate::networks::Around;
use crate::ports::{self, parse_ports};
use crate::quote;
use crate::record::{Health, Record, Restart, Settings, State, Status, now};

/// The user that can change anything inside a container.
pub const ADMINISTRATOR: &str = "ContainerAdministrator";

/// What to run, as the user asks for it.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    /// The image.
    pub image: String,
    /// Replaces the default arguments of the image, if there are any.
    pub arguments: Vec<String>,
    /// Replaces the program of the image.
    pub entrypoint: Option<Vec<String>>,
    /// Name of the container.
    pub name: Option<String>,
    /// Pass input on.
    pub interactive: bool,
    /// Give it a terminal.
    pub terminal: bool,
    /// Keep it when its program ends.
    pub keep: bool,
    /// User to run as, instead of the image's.
    pub user: Option<String>,
    /// Directory to start in, instead of the image's.
    pub directory: Option<String>,
    /// Variables added to those of the image.
    pub environment: BTreeMap<String, String>,
    /// Publish all the ports that the image names.
    pub publishes: bool,
    /// Download the image even if it is here.
    pub pull: bool,
    /// How to make it. Folders with a relative path are volumes, by name.
    pub settings: Settings,
    /// Do not check its health, even if the image says how.
    pub unchecked: bool,
    /// See [`Record::recipe`].
    pub recipe: Option<String>,
}

impl Default for Request {
    fn default() -> Self {
        Self {
            image: String::new(),
            arguments: Vec::new(),
            entrypoint: None,
            name: None,
            interactive: false,
            terminal: false,
            keep: false,
            user: None,
            directory: None,
            environment: BTreeMap::new(),
            settings: Settings {
                network: true,
                ..Settings::default()
            },
            unchecked: false,
            publishes: false,
            pull: false,
            recipe: None,
        }
    }
}

impl Home {
    /// Runs a container to its end, with the terminal attached.
    pub fn run(&self, request: &Request) -> Result<ExitCode, Failure> {
        let using = self.using()?;
        let record = self.prepare(request)?;
        catch_interrupts()?;
        // Taken before anything else, so that nobody takes the container for an abandoned one.
        let _lock = lock_container(&self.container(&record.id))?;
        self.register(&record)?;
        drop(using);
        let id = record.id.clone();
        let in_use = match self.open_volumes(&record) {
            Ok(in_use) => in_use,
            Err(why) => {
                self.discard(&id)?;
                return Err(why);
            }
        };
        if self.os == Os::Linux {
            let terminal = request.terminal.then(Terminal::take).transpose()?;
            let ended = Session::new(self, record, Output::Here, terminal).turn_linux();
            drop(in_use);
            self.discard(&id)?;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            self.thin_if_alone();
            return Ok(ExitCode::from(ended?.code as u8));
        }
        let result = self.run_registered(record, request.terminal);
        if result.is_err() || self.container(&id).with_extension("json").exists() {
            // If the container is still there, somebody else is on it.
            if !self.container(&id).is_dir() {
                let discarded = self.discard(&id);
                // Why it did not run matters more.
                result.as_ref().map_or(Ok(()), |_| discarded)?;
            }
        }
        result
    }

    fn run_registered(&self, record: Record, terminal: bool) -> Result<ExitCode, Failure> {
        let terminal = terminal.then(Terminal::take).transpose()?;
        let id = record.id.clone();
        let quick = record.settings.ports.is_empty();
        let scratch = Scratch::create(&self.container(&id), &record.layers)?;
        let session = Session::new(self, record, Output::Here, terminal);
        let turn = session.turn(&scratch)?;
        if turn.stopped && interrupted() {
            // What a shell reports for Ctrl+C.
            return Ok(ExitCode::from(130));
        }
        // Windows takes over a second to take a network adapter away. Nobody needs to wait for
        // that, except for a published port to be free again.
        if quick && !turn.stopped && start_hidden(&["discard", self.os.name(), &id]).is_ok() {
            turn.system.leave();
            if let Some(connection) = turn.connection {
                connection.leave();
            }
            scratch.leave();
            mark("leave");
        }
        Ok(exit_code(turn.exit))
    }

    /// Starts a container that goes on by itself, and returns its identifier once its program
    /// is running.
    pub fn run_behind(&self, request: &Request) -> Result<String, Failure> {
        let _using = self.using()?;
        if self.os == Os::Windows && (request.interactive || request.terminal) {
            return Err("in Windows images, -d does not go with -i or -t".into());
        }
        let record = self.prepare(request)?;
        self.register(&record)?;
        let started = self.start_behind(&record.id);
        if started.is_err() {
            let path = self.container(&record.id);
            if let Ok(_lock) = lock_container(&path) {
                self.discard(&record.id)?;
            }
        }
        started?;
        Ok(record.id)
    }

    /// Makes a container without starting it, and returns its identifier.
    pub fn create(&self, request: &Request) -> Result<String, Failure> {
        let _using = self.using()?;
        if self.os == Os::Windows && (request.interactive || request.terminal) {
            return Err("in Windows images, create does not go with -i or -t".into());
        }
        let mut record = self.prepare(request)?;
        record.keep = true;
        self.register(&record)?;
        Ok(record.id)
    }

    /// Starts again a container that has ended.
    pub fn start(&self, record: &Record) -> Result<(), Failure> {
        let path = self.container(&record.id);
        if self.is_going_on(record)? {
            return Ok(());
        }
        let _ = fs::remove_file(path.with_extension("stop"));
        Record {
            state: State::default(),
            ..record.clone()
        }
        .save(&path)?;
        self.start_behind(&record.id)
    }

    fn start_behind(&self, id: &str) -> Result<(), Failure> {
        let mut child = start_hidden(&["supervise", self.os.name(), id])?;
        let path = self.container(id);
        loop {
            let ended = child.try_wait()?;
            match Record::load(&path)? {
                Some(record) => {
                    if let Some(error) = record.state.error {
                        // It must let go of the container first.
                        child.wait()?;
                        return Err(error.into());
                    }
                    if record.state.status != Status::Created {
                        return Ok(());
                    }
                }
                // Already over, and not to be kept.
                None => return Ok(()),
            }
            if let Some(status) = ended {
                return Err(format!("the container's own silobox ended with {status}").into());
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Looks after the container `id` until it ends for good. `again` tells that another silobox
    /// did before, and has left it in use.
    pub fn supervise(&self, id: &str, again: bool) -> Result<(), Failure> {
        number(id)?;
        let path = self.container(id);
        let mut lock = if again {
            None
        } else {
            Some(lock_container(&path)?)
        };
        let record = Record::load(&path)?.ok_or("no such container")?;
        catch_interrupts()?;
        let keep = record.keep;
        let log = Output::Log(Arc::new(Log::open(&path.with_extension("log"))?));
        let session = Session::new(self, record, log, None);
        let in_use = self.open_volumes(&session.record().clone());
        let result = match (&in_use, self.os) {
            (Err(why), _) => Err(why.to_string().into()),
            (_, Os::Windows) => self.supervise_session(&session).map(|()| true),
            (_, Os::Linux) => self.supervise_linux(&session, &mut lock),
        };
        if let Ok(false) = result {
            // Another one goes on with it, and with its volumes.
            std::mem::forget(in_use);
            return Ok(());
        }
        drop(in_use);
        if let Err(error) = result {
            session.change(|state| {
                state.status = Status::Exited;
                state.finished = Some(now());
                state.error = Some(error.to_string());
            })?;
            // Left for whoever is waiting to know, or for the next `run` to delete.
            return Err(error);
        }
        if !keep {
            self.discard(id)?;
        }
        Ok(())
    }

    /// The same for Linux, where each run needs a process of its own. Tells whether it is over.
    fn supervise_linux(
        &self,
        session: &Session,
        lock: &mut Option<fs::File>,
    ) -> Result<bool, Failure> {
        let began = Instant::now();
        let ended = session.turn_linux()?;
        if !session.goes_again(ended.code != 0, ended.stopped) {
            session.change(|state| state.status = Status::Exited)?;
            return Ok(true);
        }
        let mut quick = session.record().state.quick;
        if began.elapsed() > Duration::from_secs(10) {
            quick = 0;
        }
        session.change(|state| {
            state.status = Status::Restarting;
            state.quick = quick + 1;
        })?;
        let wait = FIRST_WAIT * 2_u32.pow(quick.min(10));
        if session.rest(wait.min(Duration::from_secs(60))) {
            session.change(|state| state.status = Status::Exited)?;
            return Ok(true);
        }
        session.change(|state| state.restarts += 1)?;
        if let Some(lock) = lock.take() {
            hand_down(lock)?;
        }
        start_hidden(&["supervise", self.os.name(), &session.record().id, "again"])?;
        Ok(false)
    }

    fn supervise_session(&self, session: &Session) -> Result<(), Failure> {
        let (id, layers, keep) = {
            let record = session.record();
            (record.id.clone(), record.layers.clone(), record.keep)
        };
        let mut scratch = if session.path.is_dir() {
            self.recover(&id)?;
            Scratch::open(&session.path, &layers)?
        } else {
            Scratch::create(&session.path, &layers)?
        };
        if keep {
            scratch.keep();
        }
        let mut wait = FIRST_WAIT;
        loop {
            let began = Instant::now();
            let turn = session.turn(&scratch)?;
            let again = session.goes_again(turn.exit.code != 0, turn.stopped);
            // The next turn needs the ports free.
            drop(turn);
            if !again {
                break;
            }
            if began.elapsed() > Duration::from_secs(10) {
                wait = FIRST_WAIT;
            }
            session.change(|state| state.status = Status::Restarting)?;
            if session.rest(wait) {
                break;
            }
            wait = (wait * 2).min(Duration::from_secs(60));
            session.change(|state| state.restarts += 1)?;
        }
        session.change(|state| state.status = Status::Exited)
    }

    /// Works out how to run what is asked, with the image and its layers in place.
    fn prepare(&self, request: &Request) -> Result<Record, Failure> {
        mark("setup");
        let reference: Reference = request.image.parse()?;
        let image = if request.pull {
            self.pull(&reference)?
        } else {
            self.image(&reference)?
        };
        mark("image");
        let layers = self.ground(&image.manifest.layers)?;
        mark("layers");
        self.sweep()?;
        mark("sweep");
        let mut record = record(request, &image)?;
        record.image = reference.to_string();
        record.layers = layers;
        if self.os == Os::Linux {
            linux::fill(&mut record, request, &image)?;
        }
        if request.publishes {
            let named = image.config.config.exposed_ports.iter().flatten();
            for (port, _) in named {
                record.settings.ports.extend(parse_ports(port)?);
            }
        }
        if self.is_inside(&record.settings)? {
            if !std::mem::take(&mut record.settings.ports).is_empty() {
                eprintln!("silobox: its networks are internal, so its ports are not published");
            }
        } else if record.settings.extra.sandbox && record.settings.network {
            return Err("--sandbox only goes with networks made with --internal".into());
        }
        if self.os == Os::Windows && record.settings.address.is_some() {
            return Err("--ip is only for Linux images".into());
        }
        let card = self.card_of(&record.settings)?;
        if card.is_some() && !std::mem::take(&mut record.settings.ports).is_empty() {
            eprintln!(
                "silobox: it has an address in the network of the card, so its ports are not published"
            );
        }
        if card.is_none()
            && let Some(ip) = record.settings.address
            // This computer, and who knows the names, have the first ones.
            && !matches!(ip.octets(), [172, 30, 0, 3..=254])
        {
            let why = "containers have the addresses from 172.30.0.3 to 172.30.0.254";
            return Err(format!("{ip}: {why}").into());
        }
        ports::choose(&mut record.settings.ports)?;
        if self.os == Os::Windows {
            if record.settings.extra.sandbox {
                // They have a folder of their own for that.
                record.settings.empty.retain(|path| path != "/tmp");
                let mut folders = record.settings.resources.folders.iter();
                if let Some(f) =
                    folders.find(|f| !f.read_only && Path::new(&f.host_path).is_absolute())
                {
                    let path = &f.host_path;
                    return Err(format!("{path}: with --sandbox, Windows images only get folders with :ro, and volumes").into());
                }
            }
            if !record.settings.empty.is_empty() {
                return Err("--tmpfs is only for Linux images".into());
            }
            if record.settings.extra.audit.is_some() {
                return Err("--audit is only for Linux images".into());
            }
            if record.settings.screen {
                return Err("--screen is only for Linux images".into());
            }
            if record.settings.extra.profile.is_some() {
                return Err("--profile is only for Linux images".into());
            }
            let extra = &record.settings.extra;
            let alone = !extra.sandbox;
            for (is_wanted, name) in [
                (extra.isolated, "isolation kernel"),
                (extra.machine, "isolation vm"),
                (extra.no_host, "no-host"),
                (extra.same_network, "network host"),
                (extra.read_only, "read-only"),
                (extra.settled, "security-opt"),
                (extra.processes.is_some(), "pids-limit"),
            ] {
                if is_wanted && alone {
                    return Err(format!("--{name} is only for Linux images").into());
                }
            }
            for (is_said, name) in [
                (!extra.add.is_empty(), "cap-add"),
                (!extra.drop.is_empty(), "cap-drop"),
                (extra.privileged, "privileged"),
                (extra.first, "init"),
                (extra.shared.is_some(), "shm-size"),
                (!extra.limits.is_empty(), "ulimit"),
                (!extra.settings.is_empty(), "sysctl"),
                (!extra.groups.is_empty(), "group-add"),
                (!extra.looks.is_empty(), "dns-option"),
                (!extra.processors.is_empty(), "cpuset-cpus"),
            ] {
                if is_said {
                    eprintln!("silobox: --{name} is only for Linux images and is ignored");
                }
            }
            if record.settings.ports.iter().any(|p| p.address.is_some()) {
                return Err(
                    "Windows publishes the ports of its containers on every address".into(),
                );
            }
        }
        for folder in &record.settings.resources.folders {
            if folder.container_path.starts_with('/') != (self.os == Os::Linux) {
                let path = &folder.container_path;
                return Err(format!("{path}: not a path of the system of the image").into());
            }
        }
        let folders = record.settings.resources.folders.iter_mut();
        for (i, folder) in folders.enumerate() {
            if folder.host_path.is_empty() {
                folder.host_path = format!("{}-{i}", record.id);
            }
            if !Path::new(&folder.host_path).is_absolute() {
                folder.host_path = self
                    .volume(&folder.host_path)?
                    .into_os_string()
                    .into_string()
                    .map_err(|_| "the path of the volume is not valid Unicode")?;
            }
        }
        Ok(record)
    }

    /// Writes the container down, if nobody has its name.
    fn register(&self, record: &Record) -> Result<(), Failure> {
        let _lock = self.lock()?;
        if let Some(name) = &record.name
            && self
                .records()?
                .iter()
                .any(|r| r.name.as_ref() == Some(name) && !r.is_leaving())
        {
            return Err(format!("there is already a container called {name}").into());
        }
        record.save(&self.container(&record.id))?;
        self.tell_of(record, "create", None);
        Ok(())
    }
}

/// Time before a program that ended is started again. It doubles each time.
const FIRST_WAIT: Duration = Duration::from_millis(100);

/// A container being looked after by this process.
pub struct Session<'a> {
    pub home: &'a Home,
    /// Where the container is.
    pub path: PathBuf,
    record: Mutex<Record>,
    /// Where its output goes.
    pub output: Output,
    /// The terminal that it has.
    pub terminal: Option<Terminal>,
}

/// One run of the program of a container, just ended. Dropped in this order.
struct Turn {
    system: System,
    connection: Option<Connection>,
    exit: Exit,
    stopped: bool,
}

impl<'a> Session<'a> {
    fn new(home: &'a Home, record: Record, output: Output, terminal: Option<Terminal>) -> Self {
        Self {
            home,
            path: home.container(&record.id),
            record: Mutex::new(record),
            output,
            terminal,
        }
    }

    /// What is written down about it.
    pub fn record(&self) -> MutexGuard<'_, Record> {
        self.record.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the state and writes it down.
    pub fn change(&self, f: impl FnOnce(&mut State)) -> Result<(), Failure> {
        let mut record = self.record();
        let before = record.state.clone();
        f(&mut record.state);
        record.save(&self.path)?;
        self.home.tell_change(&record, &before);
        Ok(())
    }

    /// Whether somebody wants it to end. This is looked at all the time, so if what somebody
    /// wants is to give it another name, it gets it here.
    pub fn stop_asked(&self) -> bool {
        let asked = self.path.with_extension("name");
        if let Ok(name) = fs::read_to_string(&asked) {
            let mut record = self.record();
            record.name = Some(name);
            // If it could not be written down, whoever asks sees that the file is still there.
            if record.save(&self.path).is_ok() {
                self.home.tell_of(&record, "rename", None);
                let _ = fs::remove_file(&asked);
            }
        }
        interrupted() || self.path.with_extension("stop").exists()
    }

    /// Whether its program has to be started again.
    fn goes_again(&self, failed: bool, stopped: bool) -> bool {
        let record = self.record();
        !stopped
            && match record.settings.restart {
                Restart::No => false,
                Restart::Always => true,
                Restart::OnFailure(limit) => {
                    failed && limit.is_none_or(|limit| record.state.restarts < limit)
                }
            }
    }

    /// Waits between two runs. Tells whether somebody has asked meanwhile for it to end.
    fn rest(&self, time: Duration) -> bool {
        let until = Instant::now() + time;
        while Instant::now() < until && !self.stop_asked() {
            thread::sleep(Duration::from_millis(50).min(time));
        }
        self.stop_asked()
    }

    /// Runs the program of the container once, to its end.
    fn turn(&self, scratch: &Scratch) -> Result<Turn, Failure> {
        let record = self.record().clone();
        let settings = &record.settings;
        // Declared in this order so that they are dropped in the opposite one.
        let connection = if settings.network {
            // The network is shared, and created by the first that needs it.
            let _lock = self.home.lock()?;
            let told = Network {
                names: settings.extra.names.clone(),
                itself: settings.extra.is_led(),
                search: settings.extra.search.clone(),
            };
            Some(Connection::new(
                number(&record.id)?,
                &settings.ports,
                &told,
            )?)
        } else {
            None
        };
        let inside = self.home.is_inside(settings)?;
        let near = self.around()?.1;
        let mut resources = settings.resources.clone();
        let mut lead = match &connection {
            Some(connection) if settings.extra.is_led() => {
                let lead = Lead::new(self.home, &record, connection, inside)?;
                lead.add_to(&mut resources)?;
                Some(lead)
            }
            _ => None,
        };
        let reach = |near: Option<&[Near]>| Reach {
            near: near.map(addresses),
            inside,
            led: settings.extra.proxy.is_some(),
        };
        // Before it runs, for it to never reach the others.
        if let Some(connection) = &connection
            && (near.is_some() || settings.extra.proxy.is_some())
        {
            connection.fence(&reach(near.as_deref()))?;
        }
        let _handed = if resources.gpus {
            let handed = Handed::new(self.home, &resources.only_gpus)?;
            resources.folders.push(handed.folder()?);
            resources.registry = handed.registry();
            Some(handed)
        } else {
            None
        };
        let _inside = if settings.extra.sandbox {
            let inside = closed::Inside::new(self.home)?;
            resources.folders.push(inside.folder()?);
            Some(inside)
        } else {
            None
        };
        resources.classes = crate::usb::classes(&settings.extra)?;
        let system = System::create(
            &record.id,
            &settings.host_name,
            scratch,
            connection.as_ref(),
            &resources,
        )?;
        thread::scope(|scope| {
            let attached = connection.as_ref().map(|c| scope.spawn(|| c.attach()));
            system.start(LONGEST_START)?;
            match attached.map(|thread| thread.join()) {
                Some(Ok(result)) => result,
                Some(Err(panic)) => std::panic::resume_unwind(panic),
                None => Ok(()),
            }
        })?;
        mark("attached");
        let address = connection.as_ref().map(|c| c.address()).transpose()?;
        if let Some(address) = address {
            // Written down already, for the others of its group.
            self.record().state.address = Some(address.to_string());
        }
        if let (Some(lead), Some(connection)) = (&mut lead, &connection) {
            lead.start(&system, connection)?;
        }
        // Now with its own.
        let known = (self.hosts()?, near);
        let gate = lead.as_ref().and_then(Lead::host);
        if !known.0.is_empty() || gate.is_some() {
            write_hosts(&system, &known.0, gate)?;
        }

        let mut spec = record.process.clone();
        spec.command_line = through(settings, &spec.command_line);
        if settings.extra.sandbox {
            open_to_closed(&system, settings)?;
        }
        if self.terminal.is_some() {
            spec.console_size = Terminal::size();
        }
        let mut process = system.spawn(&spec)?;
        let health = settings.health.as_ref();
        self.change(|state| {
            state.status = Status::Running;
            state.pid = Some(process.id);
            state.started = Some(now());
            state.finished = None;
            state.exit_code = None;
            state.health = health.map(|_| Health::Starting);
        })?;

        let over = AtomicBool::new(false);
        let mut stopped = false;
        let result = thread::scope(|scope| {
            if let Some(health) = health {
                scope.spawn(|| self.check_windows(&system, health, &over));
            }
            if let Some(connection) = &connection {
                scope.spawn(|| self.follow_group(&system, connection, known, &reach, gate, &over));
            }
            let result = attend(
                &mut process,
                &self.output,
                self.terminal.as_ref(),
                || self.stop_asked(),
                || {
                    stopped = true;
                    self.stop(&system);
                },
            );
            over.store(true, Ordering::Relaxed);
            result
        });
        mark("process");
        let (exit, whole) = match result {
            Ok(end) => end,
            Err(e) => {
                system.terminate();
                return Err(e);
            }
        };
        if !whole {
            // This closes the pipes, and with them the readers.
            system.terminate();
        }
        self.change(|state| {
            state.status = Status::Exited;
            state.finished = Some(now());
            state.exit_code = Some(exit.code);
            state.pid = None;
            state.address = None;
            state.health = None;
        })?;
        Ok(Turn {
            system,
            connection,
            exit,
            stopped: stopped || self.stop_asked(),
        })
    }

    /// Ends what runs in the container: at once after Ctrl+C, and otherwise giving it the time
    /// that the request says.
    fn stop(&self, system: &System) {
        let seconds = fs::read_to_string(self.path.with_extension("stop"))
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(0);
        if interrupted() || seconds == 0 || system.shut_down(Duration::from_secs(seconds)).is_err()
        {
            system.terminate();
        }
    }

    /// The names the container has to know, with their addresses.
    pub fn hosts(&self) -> Result<Vec<(String, String)>, Failure> {
        Ok(self.around()?.0)
    }

    /// Keeps up to date in the container the addresses of those of its networks, and who may reach it.
    fn follow_group(
        &self,
        system: &System,
        connection: &Connection,
        mut known: Around,
        reach: &dyn Fn(Option<&[Near]>) -> Reach,
        gate: Option<Ipv4Addr>,
        over: &AtomicBool,
    ) {
        // The records are files of this folder, and each change is another file.
        let changed = || fs::metadata(self.path.parent()?).ok()?.modified().ok();
        let mut last = None;
        while !pause(Duration::from_millis(100), over) {
            let now = changed();
            if std::mem::replace(&mut last, now) == now {
                continue;
            }
            let moved = self.take_networks();
            let Ok((hosts, near)) = self.around() else {
                last = None;
                continue;
            };
            if known.1 != near {
                if connection.fence(&reach(near.as_deref())).is_err() {
                    last = None;
                    continue;
                }
                known.1 = near;
            }
            if hosts != known.0 && write_hosts(system, &hosts, gate).is_ok() {
                known.0 = hosts;
            }
            if moved {
                self.networks_are_done();
            }
        }
    }

    fn check_windows(&self, system: &System, check: &Healthcheck, over: &AtomicBool) {
        let Some(command_line) = health_line(check) else {
            return;
        };
        let command_line = through(&self.record().settings, &command_line);
        let spec = ProcessSpec {
            command_line,
            create_std_in_pipe: false,
            create_std_out_pipe: false,
            create_std_err_pipe: false,
            emulate_console: false,
            console_size: None,
            ..self.record().process.clone()
        };
        self.check_health(check, over, |timeout| {
            run_in(system, &spec, timeout, over).is_ok_and(|code| code == Some(0))
        });
    }

    /// Runs the health check from time to time, and writes down what it says. `run` runs it once,
    /// and tells whether it went well.
    pub fn check_health(
        &self,
        check: &Healthcheck,
        over: &AtomicBool,
        run: impl Fn(Duration) -> bool,
    ) {
        let time = |n: u64, default| {
            if n == 0 {
                Duration::from_secs(default)
            } else {
                Duration::from_nanos(n)
            }
        };
        let interval = time(check.interval, 30);
        let timeout = time(check.timeout, 30);
        let retries = if check.retries == 0 { 3 } else { check.retries };
        let grace = Instant::now() + Duration::from_nanos(check.start_period);
        let mut failures = 0;
        while !pause(interval, over) {
            let passed = run(timeout);
            if over.load(Ordering::Relaxed) {
                return;
            }
            let new = if passed {
                failures = 0;
                Some(Health::Healthy)
            } else {
                let started = self.record().state.health != Some(Health::Starting);
                if started || Instant::now() >= grace {
                    failures += 1;
                }
                (failures >= retries).then_some(Health::Unhealthy)
            };
            if new.is_some() && new != self.record().state.health {
                // Tried again with the next check.
                let _ = self.change(|state| state.health = new);
            }
        }
    }
}

/// Waits for `time`, or until it is `over`, and tells whether it is.
fn pause(time: Duration, over: &AtomicBool) -> bool {
    let until = Instant::now() + time;
    while Instant::now() < until && !over.load(Ordering::Relaxed) {
        // Whoever says that it is over may wake this thread.
        thread::park_timeout(Duration::from_millis(50).min(time));
    }
    over.load(Ordering::Relaxed)
}

/// Runs a command in the container without its output. Its exit code is `None` if it had to
/// be ended.
fn run_in(
    system: &System,
    spec: &ProcessSpec,
    timeout: Duration,
    over: &AtomicBool,
) -> Result<Option<u32>, Failure> {
    let process = system.spawn(spec)?;
    let until = Instant::now() + timeout;
    while Instant::now() < until && !over.load(Ordering::Relaxed) {
        if let Some(exit) = process.wait(Duration::from_millis(50))? {
            return Ok(Some(exit.code));
        }
    }
    process.terminate()?;
    Ok(None)
}

/// The command line that a program of a Windows image needs for what its container has.
pub fn through(settings: &Settings, command_line: &str) -> String {
    if settings.extra.sandbox {
        closed::through(settings, command_line)
    } else if settings.resources.gpus {
        cards::through(command_line)
    } else {
        command_line.into()
    }
}

/// Lets the programs of a closed container write in its volumes and in a folder of their own.
fn open_to_closed(system: &System, settings: &Settings) -> Result<(), Failure> {
    let spec = ProcessSpec {
        command_line: closed::opening(settings),
        user: ADMINISTRATOR.into(),
        ..ProcessSpec::default()
    };
    // A volume may have many files.
    let limit = Duration::from_secs(600);
    match run_in(system, &spec, limit, &AtomicBool::new(false))? {
        Some(0) => Ok(()),
        _ => Err("the container cannot be closed: its volumes could not be prepared".into()),
    }
}

/// The addresses of those that are near.
fn addresses(near: &[Near]) -> Vec<Ipv4Addr> {
    let mut all: Vec<_> = near.iter().map(|(ip, _)| *ip).collect();
    all.dedup();
    all
}

/// Replaces the file of names of the container, with this computer at `gate` if it says so. Done from
/// inside, because a path in it seen from outside could lead to the host's own files.
fn write_hosts(
    system: &System,
    hosts: &[(String, String)],
    gate: Option<Ipv4Addr>,
) -> Result<(), Failure> {
    let gate = gate.map(|ip| ("host.docker.internal".to_owned(), ip.to_string()));
    let lines: Vec<_> = hosts
        .iter()
        .chain(&gate)
        .map(|(name, address)| format!("echo {address} {name}"))
        .collect();
    let spec = ProcessSpec {
        command_line: format!(
            r#"cmd /d /s /c "({})>%SystemRoot%\System32\drivers\etc\hosts""#,
            lines.join("&")
        ),
        user: ADMINISTRATOR.into(),
        ..ProcessSpec::default()
    };
    let limit = Duration::from_secs(20);
    match run_in(system, &spec, limit, &AtomicBool::new(false))? {
        Some(0) => Ok(()),
        _ => Err("the names of other containers could not be written".into()),
    }
}

/// How long Windows may take to start a container. Some hundreds of milliseconds are usual.
pub const LONGEST_START: Duration = Duration::from_secs(180);

/// Starts another silobox with no window, which goes on when this one ends.
fn start_hidden(arguments: &[&str]) -> std::io::Result<Child> {
    keep_console_private();
    let mut process = Command::new(std::env::current_exe()?);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        process.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: the call is good between `fork` and `exec`. It leaves the terminal, for its
        // signals not to come. It can only fail if it is already so.
        unsafe {
            process.pre_exec(|| {
                libc::setsid();
                Ok(())
            })
        };
    }
    process
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

/// A Windows exit code has 32 bits; what does not fit in 8 is still a failure.
pub fn exit_code(exit: Exit) -> ExitCode {
    match u8::try_from(exit.code) {
        Ok(code) => code.into(),
        Err(_) => {
            eprintln!("silobox: exit code {:#x}", exit.code);
            ExitCode::from(255)
        }
    }
}

/// 32 hexadecimal digits. Unique, not secret. The first 12 are also unique in practice,
/// because they are the name of the container for people.
pub fn new_id() -> String {
    // The standard library seeds this from the system's random numbers.
    let random = || RandomState::new().hash_one(std::process::id());
    format!("{:016x}{:016x}", random(), random())
}

/// The container that `request` asks for. The image's layers and name are still to be filled.
fn record(request: &Request, image: &Image) -> Result<Record, Failure> {
    let config = &image.config.config;
    let id = new_id();
    let mut settings = request.settings.clone();
    if settings.host_name.is_empty() {
        settings.host_name = id[..12].into();
    }
    if let Some(name) = &request.name
        && !is_name(name)
    {
        return Err(format!("not a name for a container: {name}").into());
    }
    for (name, value) in config.labels.iter().flatten() {
        let label = settings.labels.entry(name.clone());
        label.or_insert_with(|| value.clone());
    }
    if settings.group.is_none() && !settings.named_networks().is_empty() {
        // As Docker does in the networks that people make.
        let names = [request.name.as_deref(), Some(&id[..12])];
        let names = names.into_iter().flatten().map(String::from);
        settings.aliases.extend(names);
    }
    if request.unchecked {
        settings.health = None;
    } else if settings.health.is_none() {
        settings.health.clone_from(&config.healthcheck);
    }
    if image.config.os != "linux"
        && let Some(health) = &mut settings.health
    {
        if let ("CMD-SHELL", [_, text]) = (
            health.test.first().map_or("", String::as_str),
            health.test.as_slice(),
        ) {
            // Settled now, because the image may be gone later.
            health.test = vec!["LINE".into(), shell_line(config, text)];
        }
        if health_line(health).is_none() {
            settings.health = None;
        }
    }
    let process = if image.config.os == "linux" {
        // It has its own.
        ProcessSpec::default()
    } else {
        process_spec(config, request)?
    };
    Ok(Record {
        id,
        name: request.name.clone(),
        created: now(),
        keep: request.keep,
        recipe: request.recipe.clone(),
        process,
        settings,
        ..Record::default()
    })
}

/// The command line of a health check, if there is one.
fn health_line(check: &Healthcheck) -> Option<String> {
    match check.test.split_first()? {
        (kind, [line]) if kind == "LINE" => Some(line.clone()),
        (kind, arguments) if kind == "CMD" && !arguments.is_empty() => Some(quote::join(arguments)),
        _ => None,
    }
}

/// A command line that has the shell of the image run `text`.
pub fn shell_line(config: &RunConfig, text: &str) -> String {
    match &config.shell {
        // `cmd` takes everything between the first quote and the last one as it is.
        None => format!(r#"cmd /S /C "{text}""#),
        Some(shell) if shell.first().is_some_and(|s| is_cmd(s)) => {
            format!(r#"{} "{text}""#, quote::join(shell))
        }
        Some(shell) => {
            let mut line = shell.clone();
            line.push(text.into());
            quote::join(&line)
        }
    }
}

fn is_cmd(program: &str) -> bool {
    let name = program.rsplit(['\\', '/']).next().unwrap_or(program);
    name.eq_ignore_ascii_case("cmd") || name.eq_ignore_ascii_case("cmd.exe")
}

fn process_spec(config: &RunConfig, request: &Request) -> Result<ProcessSpec, Failure> {
    let mut command = match &request.entrypoint {
        Some(entrypoint) => entrypoint.clone(),
        None => config.entrypoint.clone().unwrap_or_default(),
    };
    if !request.arguments.is_empty() {
        command.extend_from_slice(&request.arguments);
    } else if request.entrypoint.is_none() {
        command.extend(config.cmd.clone().unwrap_or_default());
    }
    if command.is_empty() {
        return Err("the image has no default command; give one".into());
    }
    let mut environment: BTreeMap<String, String> = config
        .env
        .iter()
        .flatten()
        .filter_map(|pair| pair.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    for (name, value) in &request.environment {
        // Windows does not tell capital letters apart in these names.
        environment.retain(|old, _| !old.eq_ignore_ascii_case(name));
        environment.insert(name.clone(), value.clone());
    }
    Ok(ProcessSpec {
        command_line: quote::join(&command),
        user: request.user.clone().unwrap_or_else(|| config.user.clone()),
        working_directory: request
            .directory
            .clone()
            .unwrap_or_else(|| config.working_dir.clone()),
        environment,
        create_std_in_pipe: request.interactive,
        create_std_out_pipe: true,
        // A terminal has only one output.
        create_std_err_pipe: !request.terminal,
        emulate_console: request.terminal,
        console_size: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> Image {
        serde_json::from_str::<silobox_oci::ImageConfig>(
            r#"{"os":"windows","config":{"Entrypoint":["app"],"Cmd":["default"],"Env":["A=1=2","Path=x"],
                "Healthcheck":{"Test":["CMD-SHELL","curl \"x\""]}}}"#,
        )
        .map(|config| Image {
            manifest: serde_json::from_str(
                r#"{"config":{"mediaType":"","size":0,"digest":"sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"},"layers":[]}"#,
            )
            .unwrap(),
            config,
        })
        .unwrap()
    }

    #[test]
    fn arguments_replace_the_command_but_not_the_entrypoint() {
        let line = |request: Request| {
            record(&request, &image())
                .map(|r| r.process.command_line)
                .unwrap_or_default()
        };
        assert_eq!(line(Request::default()), "app default");
        let request = Request {
            arguments: vec!["x y".into()],
            ..Request::default()
        };
        assert_eq!(line(request.clone()), r#"app "x y""#);
        let entrypoint = |entrypoint: &[&str], request: Request| {
            line(Request {
                entrypoint: Some(entrypoint.iter().map(|&s| s.into()).collect()),
                ..request
            })
        };
        assert_eq!(entrypoint(&["other"], request), r#"other "x y""#);
        assert_eq!(entrypoint(&["other"], Request::default()), "other");
        assert_eq!(entrypoint(&[], Request::default()), "");
    }

    #[test]
    fn variables_are_replaced_whatever_their_letters() {
        let request = Request {
            environment: [("PATH".into(), "y".into())].into(),
            ..Request::default()
        };
        let environment = record(&request, &image()).unwrap().process.environment;
        assert_eq!(environment.len(), 2);
        assert_eq!((&*environment["A"], &*environment["PATH"]), ("1=2", "y"));
    }

    #[test]
    fn the_health_check_comes_from_the_image_unless_refused() {
        let made = record(&Request::default(), &image()).unwrap();
        let health = made.settings.health.unwrap();
        assert_eq!(health_line(&health).unwrap(), r#"cmd /S /C "curl "x"""#);
        let request = Request {
            unchecked: true,
            ..Request::default()
        };
        assert!(
            record(&request, &image())
                .unwrap()
                .settings
                .health
                .is_none()
        );
    }

    #[test]
    fn identifiers_differ_from_the_start() {
        let (a, b) = (new_id(), new_id());
        assert_eq!(a.len(), 32);
        assert_ne!(a[..12], b[..12]);
    }

    #[test]
    fn other_shells_get_one_argument() {
        let config = RunConfig {
            shell: Some(vec!["powershell".into(), "-Command".into()]),
            ..RunConfig::default()
        };
        assert_eq!(
            shell_line(&config, r#"echo "a""#),
            r#"powershell -Command "echo \"a\"""#
        );
    }
}
