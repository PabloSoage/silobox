//! `silobox compose`: several containers described in one file.
//!
//! The containers of a project are the group of its name, and those that share a network find each
//! other by the name of their service. Each has the network `PROJECT_default` if it says no other.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use serde_json::{Map, Value};
use silobox_engine_linux::Extra;
use silobox_engine_windows::{Folder, catch_interrupts, interrupted};
use silobox_oci::{Digest, Healthcheck, Reference};

use crate::Failure;
use crate::arguments::{
    Options, UsageError, add_extra, add_variable, add_variables, is_isolated, is_known,
    parse_cards, parse_empty, parse_folder, parse_host, parse_memory, parse_own_address,
    parse_platform, parse_processors, parse_restart, parse_seconds, parse_time, settle_extra,
};
use crate::attach::raw;
use crate::builder::Build;
use crate::container::Request;
use crate::dockerfile::expand;
use crate::git::Repository;
use crate::home::{Home, Os, Wanted, is_attended, is_name};
use crate::lan::{Card, Said};
use crate::log;
use crate::manage::{Exec, print_line};
use crate::networks::{self, Definition};
use crate::ports::parse_ports;
use crate::record::{Health, Record, Status};
use crate::volumes;

/// What to wait for in a service another one depends on.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Condition {
    Started,
    Healthy,
    Completed,
}

/// A service, ready to run.
#[derive(Debug)]
struct Service {
    request: Request,
    build: Option<Build>,
    platform: Option<Wanted>,
    after: BTreeMap<String, Condition>,
}

/// A whole file.
#[derive(Debug)]
struct Project {
    name: String,
    services: BTreeMap<String, Service>,
    /// The volumes it owns, by their full names, and what is said of them.
    volumes: BTreeMap<String, volumes::Definition>,
    /// The networks that it says something of: what people call them, and what they are. Nothing for
    /// those that it does not own.
    networks: BTreeMap<String, Option<Definition>>,
}

/// Does what follows `compose`.
pub fn compose(arguments: &[String]) -> Result<ExitCode, Failure> {
    // Up to the subcommand, options are of `compose` itself.
    let mut start = 0;
    while arguments.get(start).is_some_and(|a| a.starts_with('-')) {
        start += if arguments[start].contains('=') { 1 } else { 2 };
    }
    let (own, rest) = arguments.split_at(start.min(arguments.len()));
    let own = Options::parse(own, &[], &["-f", "--file", "-p", "--project-name"])?;
    let (command, rest) = rest
        .split_first()
        .ok_or_else(|| UsageError("compose needs up, down, ps, logs...".into()))?;
    let file = own.value("-f").or(own.value("--file"));
    let name = own.value("-p").or(own.value("--project-name"));
    let project = Project::open(file.map(Path::new), name)?;

    if command == "exec" {
        let mut exec = crate::arguments::parse_exec(rest)?;
        let home = project.home()?;
        exec.container = project.container(&home, &exec.container)?.id;
        return home.exec(&exec as &Exec);
    }
    let (flags, values): (&[&str], &[&str]) = match command.as_str() {
        "up" => (&["-d", "--detach", "--build"], &[]),
        "down" => (&["-v", "--volumes"], &["-t"]),
        "logs" => (&["-f", "--follow"], &[]),
        "ps" | "build" | "start" | "config" | "pause" | "unpause" => (&[], &[]),
        "stop" | "restart" => (&[], &["-t"]),
        other => return Err(UsageError(format!("unknown command: compose {other}")).into()),
    };
    let options = Options::parse(rest, flags, values)?;
    let chosen = project.choose(options.names(0..=usize::MAX)?)?;
    let seconds = options.value("-t").map(parse_seconds).transpose()?;
    if command == "config" {
        for name in &chosen {
            print_line(&format!("{name}: {:#?}", project.services[name]));
        }
        return Ok(ExitCode::SUCCESS);
    }
    let home = project.home()?;
    match command.as_str() {
        "build" => project.build(&home, &chosen, true)?,
        "up" => {
            let chosen = project.with_needed(&chosen);
            project.build(&home, &chosen, options.has("--build"))?;
            let behind = options.has("-d") || options.has("--detach");
            if !behind {
                catch_interrupts()?;
            }
            project.up(&home, &chosen)?;
            if !behind {
                project.logs(&home, &chosen, true)?;
                project.stop(&home, &chosen, seconds)?;
                if interrupted() {
                    return Ok(ExitCode::from(130));
                }
            }
        }
        "down" => {
            let with_volumes = options.has("-v") || options.has("--volumes");
            let all: BTreeSet<_> = project.services.keys().cloned().collect();
            project.stop(&home, &all, seconds)?;
            // Also those of services that are no longer in the file.
            for record in project.containers(&home)? {
                home.remove(&record, true)?;
                eprintln!("{} deleted", record.title());
                if with_volumes {
                    home.discard_volumes(&record)?;
                }
            }
            for (network, _) in project.networks.iter().filter(|(_, own)| own.is_some()) {
                match home.remove_network(network) {
                    Ok(true) => eprintln!("network {network} deleted"),
                    Ok(false) => {}
                    Err(e) => eprintln!("silobox: network {network}: {e}"),
                }
            }
            if with_volumes {
                let existing = home.volumes()?;
                for volume in project.volumes.keys().filter(|v| existing.contains(v)) {
                    home.remove_volume(volume)?;
                    eprintln!("volume {volume} deleted");
                }
            }
        }
        "stop" => project.stop(&home, &chosen, seconds)?,
        "restart" => {
            project.stop(&home, &chosen, seconds)?;
            project.up(&home, &chosen)?;
        }
        "start" => project.up(&home, &chosen)?,
        "pause" | "unpause" => {
            for name in &chosen {
                home.pause(&project.container(&home, name)?, command == "pause")?;
            }
        }
        "logs" => {
            catch_interrupts()?;
            let follow = options.has("-f") || options.has("--follow");
            project.logs(&home, &chosen, follow)?;
        }
        _ => home.ps_of(Some(&project.name))?,
    }
    Ok(ExitCode::SUCCESS)
}

impl Project {
    /// Reads `file`, or the usual one of the current directory.
    fn open(file: Option<&Path>, name: Option<&str>) -> Result<Self, Failure> {
        let file = match file {
            Some(file) => std::path::absolute(file)?,
            None => [
                "compose.yaml",
                "compose.yml",
                "docker-compose.yml",
                "docker-compose.yaml",
            ]
            .iter()
            .map(PathBuf::from)
            .find(|f| f.is_file())
            .map(std::path::absolute)
            .ok_or("there is no compose.yaml here; choose one with -f")??,
        };
        let text = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let folder = file.parent().ok_or("a file without a folder")?;
        let mut variables = BTreeMap::new();
        match fs::read_to_string(folder.join(".env")) {
            Ok(text) => add_variables(&mut variables, &text)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!(".env: {e}").into()),
        }
        // Those of the terminal win.
        let variable = |name: &str| {
            std::env::var(name)
                .ok()
                .or_else(|| variables.get(name).cloned())
        };
        Self::read(&text, folder, name, &variable)
            .map_err(|e| format!("{}: {e}", file.display()).into())
    }

    fn read(
        text: &str,
        folder: &Path,
        name: Option<&str>,
        variable: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, Failure> {
        let mut document: Value = serde_saphyr::from_str(text).map_err(|e| e.to_string())?;
        replace_variables(&mut document, variable)?;
        let mut top = Fields::new("the file", &document)?;
        let name = match (name, top.take("name")) {
            (Some(name), _) => name.to_owned(),
            (None, Some(name)) => scalar("name", name)?,
            (None, None) => folder
                .file_name()
                .map_or("project".into(), |n| n.to_string_lossy().to_lowercase()),
        };
        let name: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || "-_".contains(*c))
            .collect();
        if !is_name(&name) {
            return Err(format!("not a name for a project: {name}; choose one with -p").into());
        }

        // The name in the file, the full name, and what it is if it is of this project.
        let mut volumes = BTreeMap::new();
        for (volume, settings) in entries("volumes", top.take("volumes"))? {
            let empty = Value::Object(Map::new());
            let settings = if settings.is_null() { &empty } else { settings };
            let mut settings = Fields::new(volume, settings)?;
            let external = settings
                .take("external")
                .is_some_and(|v| *v == Value::Bool(true));
            let full = match settings.take("name") {
                Some(name) => scalar("name", name)?,
                None if external => volume.clone(),
                None => format!("{name}_{volume}"),
            };
            if let Some(driver) = settings.text("driver")?.filter(|d| d != "local") {
                return Err(format!("volume {volume}: driver {driver}: not supported").into());
            }
            let mut wanted = BTreeMap::new();
            for pair in pairs("driver_opts", settings.take("driver_opts"), '=')? {
                let (option, value) = pair.split_once('=').unwrap_or((&pair, ""));
                wanted.insert(option.to_owned(), value.to_owned());
            }
            if let Some(device) = wanted.get_mut("device")
                && device.starts_with('.')
            {
                *device = folder.join(&*device).to_string_lossy().into_owned();
            }
            let mut definition = volumes::Definition::with_options(&wanted)
                .map_err(|e| format!("volume {volume}: {}", e.0))?;
            for pair in pairs("labels", settings.take("labels"), '=')? {
                let (label, value) = pair.split_once('=').unwrap_or((&pair, ""));
                definition.labels.insert(label.into(), value.into());
            }
            settings.finish(&[]);
            volumes.insert(volume.clone(), (full, (!external).then_some(definition)));
        }
        let mut networks = Networks::new();
        let default = (format!("{name}_default"), Some(Definition::default()));
        networks.insert("default".into(), default);
        for (network, settings) in entries("networks", top.take("networks"))? {
            let nothing = Value::Object(Map::new());
            let settings = if settings.is_null() {
                &nothing
            } else {
                settings
            };
            let mut settings = Fields::new(network, settings)?;
            let mut is_so = |what: &str| settings.take(what) == Some(&Value::Bool(true));
            let (external, internal) = (is_so("external"), is_so("internal"));
            let full = match settings.take("name") {
                Some(name) => scalar("name", name)?,
                None if external => network.clone(),
                None => format!("{name}_{network}"),
            };
            if !is_name(&full) {
                return Err(format!("not a name for a network: {full}").into());
            }
            let driver = settings.text("driver")?.unwrap_or("bridge".into());
            let card = match driver.as_str() {
                "macvlan" | "ipvlan" => Some(read_card(network, &driver, &mut settings)?),
                "bridge" => None,
                _ => {
                    return Err(format!("network {network}: driver {driver}: not supported").into());
                }
            };
            settings.finish(&["labels", "attachable"]);
            let definition = (!external).then_some(Definition { internal, card });
            networks.insert(network.clone(), (full, definition));
        }
        let mut files = Files::new();
        for kind in ["secrets", "configs"] {
            for (name, settings) in entries(kind, top.take(kind))? {
                let mut settings = Fields::new(name, settings)?;
                let file = settings.text("file")?.map(|file| folder.join(file));
                settings.finish(&["labels"]);
                files.insert((kind, name.clone()), file);
            }
        }
        let mut services = BTreeMap::new();
        for (service, settings) in entries("services", top.take("services"))? {
            if !is_name(service) {
                return Err(format!("not a name for a service: {service}").into());
            }
            let read = read_service(
                &name,
                service,
                settings,
                folder,
                (&volumes, &files, &networks),
                variable,
            )
            .map_err(|e| format!("{service}: {e}"))?;
            services.insert(service.clone(), read);
        }
        if services.is_empty() {
            return Err("it has no services".into());
        }
        for (name, service) in &services {
            if let Some(missing) = service.after.keys().find(|n| !services.contains_key(*n)) {
                return Err(format!("{name}: depends on {missing}, which is not there").into());
            }
        }
        top.finish(&["version"]);
        let used = |name: &String| {
            let key = networks::key(name);
            let mut all = services.values();
            all.any(|s: &Service| s.request.settings.networks.contains(&key))
        };
        let project = Self {
            networks: networks
                .into_values()
                .filter(|(name, _)| used(name))
                .collect(),
            name,
            services,
            volumes: volumes
                .into_values()
                .filter_map(|(full, own)| Some((full, own?)))
                .collect(),
        };
        project.waves(&project.services.keys().cloned().collect())?;
        Ok(project)
    }

    /// The services called `names`, or all.
    fn choose(&self, names: &[String]) -> Result<BTreeSet<String>, Failure> {
        if names.is_empty() {
            return Ok(self.services.keys().cloned().collect());
        }
        match names.iter().find(|n| !self.services.contains_key(*n)) {
            Some(name) => Err(UsageError(format!("no such service: {name}")).into()),
            None => Ok(names.iter().cloned().collect()),
        }
    }

    /// Adds the services that those need.
    fn with_needed(&self, chosen: &BTreeSet<String>) -> BTreeSet<String> {
        let mut all = chosen.clone();
        let mut pending: Vec<_> = chosen.iter().collect();
        while let Some(name) = pending.pop() {
            for needed in self.services[name].after.keys() {
                if all.insert(needed.clone()) {
                    pending.push(needed);
                }
            }
        }
        all
    }

    /// Splits services into groups to start one after another, each needing only earlier ones.
    fn waves(&self, chosen: &BTreeSet<String>) -> Result<Vec<Vec<String>>, Failure> {
        let mut left = chosen.clone();
        let mut waves = Vec::new();
        while !left.is_empty() {
            let wave: Vec<_> = left
                .iter()
                .filter(|name| !self.services[*name].after.keys().any(|n| left.contains(n)))
                .cloned()
                .collect();
            if wave.is_empty() {
                let left: Vec<_> = left.into_iter().collect();
                return Err(format!("these depend on each other: {}", left.join(", ")).into());
            }
            left.retain(|name| !wave.contains(name));
            waves.push(wave);
        }
        Ok(waves)
    }

    /// The home of its containers, which can only be of one kind: that of those that there are,
    /// or that of its images.
    fn home(&self) -> Result<Home, Failure> {
        for home in Home::all()? {
            if !self.containers(&home)?.is_empty() {
                return Ok(home);
            }
        }
        let mut first = None;
        for service in self.services.values() {
            let os = match (&service.build, service.platform) {
                (_, Some(platform)) => Some(platform.os),
                (Some(build), None) => Some(Home::for_build(build)?.os),
                (None, None) => None,
            };
            if os.is_some() {
                first = os;
                break;
            }
        }
        let image = self.services.values().find(|s| s.build.is_none());
        match (first, image) {
            (Some(os), _) => Home::of(os),
            (None, Some(service)) => Home::for_image(&service.request.image.parse()?, None),
            (None, None) => Home::linux(),
        }
    }

    /// Records of the containers of the project.
    fn containers(&self, home: &Home) -> Result<Vec<Record>, Failure> {
        let mut records = home.records()?;
        records.retain(|r| r.settings.group.as_ref() == Some(&self.name));
        Ok(records)
    }

    fn container(&self, home: &Home, service: &str) -> Result<Record, Failure> {
        self.containers(home)?
            .into_iter()
            .find(|r| r.settings.aliases.first().is_some_and(|a| a == service))
            .ok_or_else(|| format!("{service} has no container").into())
    }

    /// Builds the images of the services that say how: all, or only the missing ones.
    fn build(&self, home: &Home, chosen: &BTreeSet<String>, all: bool) -> Result<(), Failure> {
        for name in chosen {
            if let Some(build) = &self.services[name].build {
                let reference: Reference = build.name.parse()?;
                if all || home.store()?.image(&reference)?.is_none() {
                    eprintln!("building {name}");
                    let mut build = build.clone();
                    build.platform = Some(Wanted {
                        os: home.os,
                        processor: self.services[name].platform.and_then(|p| p.processor),
                    });
                    Home::build_image(&build)?;
                }
            }
        }
        Ok(())
    }

    /// Brings services up, waiting for what each one needs.
    fn up(&self, home: &Home, chosen: &BTreeSet<String>) -> Result<(), Failure> {
        // The others are made when a container has them.
        let empty = volumes::Definition::default();
        for (name, definition) in self.volumes.iter().filter(|v| *v.1 != empty) {
            home.define_volume(name, definition)?;
        }
        for (name, definition) in &self.networks {
            match definition {
                Some(definition) => home.define_network(name, definition)?,
                None if home.network(name)?.is_none() && home.uses_network(name)?.is_none() => {
                    let why = format!("there is no network {name}; see silobox network create");
                    return Err(why.into());
                }
                None => {}
            }
        }
        for wave in self.waves(chosen)? {
            thread::scope(|scope| {
                let started: Vec<_> = wave
                    .iter()
                    .map(|name| {
                        // The error becomes text because it has to change threads.
                        scope.spawn(move || {
                            self.up_one(home, name).map_err(|e| format!("{name}: {e}"))
                        })
                    })
                    .collect();
                started.into_iter().try_for_each(|thread| {
                    thread
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                })
            })?;
        }
        Ok(())
    }

    fn up_one(&self, home: &Home, name: &str) -> Result<(), Failure> {
        let service = &self.services[name];
        let mut home = home.clone();
        home.processor = service.platform.and_then(|p| p.processor);
        let home = &home;
        for (other, condition) in &service.after {
            self.wait_for(home, other, *condition)?;
        }
        let mut request = service.request.clone();
        // It is another container if the file or the image have changed.
        let image = home.image(&request.image.parse()?)?;
        let recipe = format!("{request:?} {}", image.manifest.config.digest);
        let recipe = Digest::of(recipe.as_bytes()).to_string();
        if let Ok(record) = self.container(home, name) {
            if record.recipe.as_ref() == Some(&recipe) {
                if !is_attended(&home.container(&record.id)) {
                    home.start(&record)?;
                    eprintln!("{} started", record.title());
                }
                return Ok(());
            }
            home.stop(&record, None)?;
            home.remove(&record, true)?;
            // The new one goes on with the volumes without a name of the old one.
            for path in home.own_volumes(&record) {
                let mut old = record.settings.resources.folders.iter();
                let old = old.find(|f| Path::new(&f.host_path) == path);
                for new in &mut request.settings.resources.folders {
                    if new.host_path.is_empty()
                        && old.is_some_and(|o| o.container_path == new.container_path)
                    {
                        new.host_path = path.to_string_lossy().into_owned();
                    }
                }
            }
        }
        for folder in &request.settings.resources.folders {
            let path = Path::new(&folder.host_path);
            if path.is_absolute() && !path.exists() {
                fs::create_dir_all(path)?;
            }
        }
        request.recipe = Some(recipe);
        if home.os == Os::Windows {
            // Nobody would be at the other side.
            (request.interactive, request.terminal) = (false, false);
        }
        home.run_behind(&request)?;
        eprintln!("{} started", request.name.as_deref().unwrap_or(name));
        Ok(())
    }

    fn wait_for(&self, home: &Home, name: &str, condition: Condition) -> Result<(), Failure> {
        loop {
            if interrupted() {
                return Err("interrupted".into());
            }
            let record = self.container(home, name)?;
            let attended = is_attended(&home.container(&record.id));
            let state = &record.state;
            let ended = state.status == Status::Exited && !attended;
            match condition {
                Condition::Started => return Ok(()),
                Condition::Completed if ended && state.exit_code == Some(0) => return Ok(()),
                Condition::Healthy if state.health == Some(Health::Healthy) => return Ok(()),
                Condition::Healthy if record.settings.health.is_none() => {
                    return Err(format!("{name} has no health check").into());
                }
                Condition::Healthy if state.health == Some(Health::Unhealthy) => {
                    return Err(format!("{name} is unhealthy").into());
                }
                _ if ended || !attended => {
                    return Err(match state.exit_code {
                        Some(code) => format!("{name} ended with code {code}"),
                        None => format!("{name} is not running"),
                    }
                    .into());
                }
                _ => thread::sleep(Duration::from_millis(100)),
            }
        }
    }

    /// Stops services, the ones that need others first.
    fn stop(
        &self,
        home: &Home,
        chosen: &BTreeSet<String>,
        seconds: Option<u64>,
    ) -> Result<(), Failure> {
        for wave in self.waves(chosen)?.into_iter().rev() {
            thread::scope(|scope| {
                let stopped: Vec<_> = wave
                    .iter()
                    .filter_map(|name| self.container(home, name).ok())
                    .filter(|record| is_attended(&home.container(&record.id)))
                    .map(|record| {
                        scope.spawn(move || {
                            home.stop(&record, seconds).map_err(|e| e.to_string())?;
                            eprintln!("{} stopped", record.title());
                            Ok::<_, String>(())
                        })
                    })
                    .collect();
                stopped.into_iter().try_for_each(|thread| {
                    thread
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                })
            })?;
        }
        Ok(())
    }

    /// Prints what services have written, each line with the name of its service.
    fn logs(&self, home: &Home, chosen: &BTreeSet<String>, follow: bool) -> Result<(), Failure> {
        let width = chosen.iter().map(String::len).max().unwrap_or(0);
        let out = Mutex::new(raw(false)?);
        thread::scope(|scope| {
            for name in chosen {
                let Ok(record) = self.container(home, name) else {
                    continue;
                };
                let path = home.container(&record.id);
                let out = &out;
                scope.spawn(move || {
                    let prefix = format!("{name:<width$} | ");
                    let mut lines = [Prefixed::new(&prefix, out), Prefixed::new(&prefix, out)];
                    let [output, errors] = &mut lines;
                    let follow = || follow && !interrupted() && is_attended(&path);
                    let log = path.with_extension("log");
                    if let Err(e) =
                        log::print(&log, log::Part::default(), false, output, errors, follow)
                    {
                        eprintln!("silobox: {name}: {e}");
                    }
                });
            }
        });
        Ok(())
    }
}

/// Writes whole lines, each after a prefix.
struct Prefixed<'a, W: Write> {
    prefix: &'a str,
    to: &'a Mutex<W>,
    line: Vec<u8>,
}

impl<'a, W: Write> Prefixed<'a, W> {
    fn new(prefix: &'a str, to: &'a Mutex<W>) -> Self {
        Self {
            prefix,
            to,
            line: Vec::new(),
        }
    }

    fn put(&mut self) -> io::Result<()> {
        let mut whole = self.prefix.as_bytes().to_vec();
        whole.append(&mut self.line);
        if !whole.ends_with(b"\n") {
            whole.push(b'\n');
        }
        self.to
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .write_all(&whole)
    }
}

impl<W: Write> Write for Prefixed<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        for piece in bytes.split_inclusive(|&b| b == b'\n') {
            self.line.extend_from_slice(piece);
            if piece.ends_with(b"\n") {
                self.put()?;
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<W: Write> Drop for Prefixed<'_, W> {
    fn drop(&mut self) {
        if !self.line.is_empty() {
            let _ = self.put();
        }
    }
}

/// The fields of a part of the file. Those nobody takes are reported, because leaving them out
/// in silence would run something other than what was asked.
struct Fields<'a> {
    of: String,
    left: BTreeMap<&'a str, &'a Value>,
}

impl<'a> Fields<'a> {
    fn new(of: &str, value: &'a Value) -> Result<Self, Failure> {
        let fields = value
            .as_object()
            .ok_or_else(|| format!("{of}: not a map"))?;
        Ok(Self {
            of: of.into(),
            left: fields.iter().map(|(k, v)| (k.as_str(), v)).collect(),
        })
    }

    fn take(&mut self, name: &str) -> Option<&'a Value> {
        self.left.remove(name).filter(|v| !v.is_null())
    }

    fn text(&mut self, name: &str) -> Result<Option<String>, Failure> {
        self.take(name).map(|v| scalar(name, v)).transpose()
    }

    /// Those in `harmless` can be left out without a word.
    fn finish(self, harmless: &[&str]) {
        for name in self.left.keys() {
            if !harmless.contains(name) && !name.starts_with("x-") {
                eprintln!(
                    "silobox: {}: {name} is not supported and is ignored",
                    self.of
                );
            }
        }
    }
}

fn scalar(name: &str, value: &Value) -> Result<String, Failure> {
    Ok(match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(value) => value.to_string(),
        _ => return Err(format!("{name}: not a simple value").into()),
    })
}

fn entries<'a>(
    name: &str,
    value: Option<&'a Value>,
) -> Result<Vec<(&'a String, &'a Value)>, Failure> {
    match value {
        None => Ok(Vec::new()),
        Some(Value::Object(map)) => Ok(map.iter().collect()),
        Some(_) => Err(format!("{name}: not a map").into()),
    }
}

/// A list, or one value alone.
fn list(value: Option<&Value>) -> &[Value] {
    match value {
        None => &[],
        Some(Value::Array(list)) => list,
        Some(one) => std::slice::from_ref(one),
    }
}

/// `NAME: value` or `- NAME=value`, as `NAME=value`; a name without a value stays alone.
fn pairs(name: &str, value: Option<&Value>, separator: char) -> Result<Vec<String>, Failure> {
    match value {
        Some(Value::Object(map)) => map
            .iter()
            .map(|(key, value)| match value {
                Value::Null => Ok(key.clone()),
                value => Ok(format!("{key}{separator}{}", scalar(key, value)?)),
            })
            .collect(),
        other => list(other).iter().map(|v| scalar(name, v)).collect(),
    }
}

/// A command, split like a shell would if it is text.
fn command(name: &str, value: &Value) -> Result<Vec<String>, Failure> {
    match value {
        Value::Array(words) => words.iter().map(|w| scalar(name, w)).collect(),
        text => split(&scalar(name, text)?),
    }
}

/// Splits at spaces outside quotes. Backslashes are left alone: here they are for paths.
fn split(text: &str) -> Result<Vec<String>, Failure> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    for c in text.chars() {
        if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && (c == '"' || c == '\'') {
            quote = Some(c);
            word.get_or_insert_default();
        } else if quote.is_none() && c.is_whitespace() {
            words.extend(word.take());
        } else {
            word.get_or_insert_default().push(c);
        }
    }
    if quote.is_some() {
        return Err(format!("a quote is not closed: {text}").into());
    }
    words.extend(word);
    Ok(words)
}

/// Replaces variables in every text; `$$` is a `$`.
fn replace_variables(
    value: &mut Value,
    variable: &dyn Fn(&str) -> Option<String>,
) -> Result<(), Failure> {
    match value {
        Value::String(text) if text.contains('$') => {
            let parts = text
                .split("$$")
                // No character escapes here, so one that cannot come before a `$`.
                .map(|part| expand(part, '\0', variable))
                .collect::<Result<Vec<_>, _>>()?;
            *text = parts.join("$");
        }
        Value::Array(list) => {
            for value in list {
                replace_variables(value, variable)?;
            }
        }
        Value::Object(map) => {
            for value in map.values_mut() {
                replace_variables(value, variable)?;
            }
        }
        _ => {}
    }
    Ok(())
}

type Volumes = BTreeMap<String, (String, Option<volumes::Definition>)>;
/// What a file says of the network of a card.
fn read_card(name: &str, driver: &str, settings: &mut Fields) -> Result<Card, Failure> {
    let mut options = BTreeMap::new();
    for (option, value) in entries("driver_opts", settings.take("driver_opts"))? {
        options.insert(option.clone(), scalar("driver_opts", value)?);
    }
    let config = settings.take("ipam").map(|i| list(i.get("config")));
    let config = config.unwrap_or_default();
    let first = config.first();
    let text = |what: &str| first.and_then(|c| c.get(what)).and_then(Value::as_str);
    let said = Said {
        driver,
        options,
        subnet: text("subnet"),
        gateway: text("gateway"),
        range: text("ip_range"),
    };
    Ok(Card::read(&said).map_err(|e| format!("network {name}: {}", e.0))?)
}

/// The networks of a file, by the name that they have in it, with what people call them.
type Networks = BTreeMap<String, (String, Option<Definition>)>;

/// The secrets and the configurations, by kind and name, with their files.
type Files = BTreeMap<(&'static str, String), Option<PathBuf>>;

/// What a service, or a build, asks for of them: where it goes, and the file.
fn read_files(
    kind: &'static str,
    value: Option<&Value>,
    files: &Files,
) -> Result<Vec<(String, PathBuf)>, Failure> {
    let mut all = Vec::new();
    for one in list(value) {
        let (name, target) = match one {
            Value::Object(_) => {
                let mut one = Fields::new(kind, one)?;
                let name = one.text("source")?.unwrap_or_default();
                let target = one.text("target")?;
                one.finish(&["uid", "gid", "mode"]);
                (name, target)
            }
            simple => (scalar(kind, simple)?, None),
        };
        let file = files
            .get(&(kind, name.clone()))
            .ok_or_else(|| format!("{kind}: {name} is not declared"))?;
        let file = file.as_ref().ok_or_else(|| {
            format!("{kind}: {name} is not from a file, and only those are supported")
        })?;
        all.push((target.unwrap_or(name), std::path::absolute(file)?));
    }
    Ok(all)
}

fn read_service(
    project: &str,
    service: &str,
    settings: &Value,
    folder: &Path,
    (volumes, files, networks): (&Volumes, &Files, &Networks),
    variable: &dyn Fn(&str) -> Option<String>,
) -> Result<Service, Failure> {
    let mut fields = Fields::new(service, settings)?;
    let mut request = Request {
        keep: true,
        ..Request::default()
    };
    let name = fields
        .text("container_name")?
        .unwrap_or_else(|| format!("{project}-{service}-1"));
    let settings = &mut request.settings;
    settings.group = Some(project.into());
    settings.aliases = vec![service.into()];
    if is_name(&name) && name != service {
        settings.aliases.push(name.clone());
    }
    request.name = Some(name);

    let image = fields.text("image")?;
    let build = fields
        .take("build")
        .map(|build| {
            let name = image.clone().unwrap_or(format!("{project}-{service}"));
            read_build(build, folder, name, files, variable)
        })
        .transpose()?;
    request.image = match (&build, image) {
        (Some(build), _) => build.name.clone(),
        (None, Some(image)) => image,
        (None, None) => return Err("it needs an image or a build".into()),
    };
    if let Some(value) = fields.take("command") {
        request.arguments = command("command", value)?;
    }
    if let Some(value) = fields.take("entrypoint") {
        request.entrypoint = Some(command("entrypoint", value)?);
    }
    request.user = fields.text("user")?;
    request.directory = fields.text("working_dir")?;
    if let Some(name) = fields.text("hostname")? {
        if !is_name(&name) {
            return Err(format!("not a name for a computer: {name}").into());
        }
        settings.host_name = name;
    }
    for file in list(fields.take("env_file")) {
        let path = folder.join(scalar("env_file", file)?);
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        add_variables(&mut request.environment, &text)?;
    }
    for pair in pairs("environment", fields.take("environment"), '=')? {
        // One alone takes its value from here, where `.env` counts too.
        match (pair.contains('='), variable(&pair)) {
            (false, Some(value)) => {
                request.environment.insert(pair, value);
            }
            (false, None) => {}
            (true, _) => add_variable(&mut request.environment, &pair)?,
        }
    }
    for host in pairs("extra_hosts", fields.take("extra_hosts"), ':')? {
        let (name, address) = host
            .split_once([':', '='])
            .ok_or_else(|| format!("not NAME:IP: {host}"))?;
        let address: std::net::IpAddr = address
            .parse()
            .map_err(|_| format!("not an address: {address}"))?;
        if !is_name(name) {
            return Err(format!("not a name for a computer: {name}").into());
        }
        settings.hosts.push((name.into(), address.to_string()));
    }
    for port in list(fields.take("ports")) {
        let text = match port {
            Value::Object(_) => {
                let mut port = Fields::new("ports", port)?;
                let [host, inside] =
                    [port.text("published")?, port.text("target")?].map(Option::unwrap_or_default);
                let protocol = port.text("protocol")?.unwrap_or("tcp".into());
                let address = port.text("host_ip")?;
                port.finish(&["mode", "name", "app_protocol"]);
                match address {
                    Some(address) => format!("{address}:{host}:{inside}/{protocol}"),
                    None => format!("{host}:{inside}/{protocol}"),
                }
            }
            simple => scalar("ports", simple)?,
        };
        settings.ports.extend(parse_ports(&text)?);
    }
    for volume in list(fields.take("volumes")) {
        let text = match volume {
            Value::Object(_) => {
                let mut volume = Fields::new("volumes", volume)?;
                let kind = volume.text("type")?.unwrap_or("volume".into());
                let source = volume.text("source")?.unwrap_or_default();
                let target = volume.text("target")?.unwrap_or_default();
                let read_only = volume.take("read_only") == Some(&Value::Bool(true));
                volume.finish(&["bind", "volume"]);
                let text = match kind.as_str() {
                    "volume" if source.is_empty() => target,
                    // Only a path tells a folder from a volume.
                    "bind" if is_name(&source) => format!("./{source}:{target}"),
                    "bind" | "volume" => format!("{source}:{target}"),
                    other => return Err(format!("volumes of type {other}: not supported").into()),
                };
                text + if read_only { ":ro" } else { "" }
            }
            simple => scalar("volumes", simple)?,
        };
        let mut shared = parse_folder(&text, Some(folder))?;
        if is_name(&shared.host_path) {
            let (full, _) = volumes
                .get(&shared.host_path)
                .ok_or_else(|| format!("the volume {} is not declared", shared.host_path))?;
            shared.host_path.clone_from(full);
        }
        settings.resources.folders.push(shared);
    }
    for (kind, root) in [("secrets", "/run/secrets/"), ("configs", "/")] {
        for (target, file) in read_files(kind, fields.take(kind), files)? {
            if !file.is_file() {
                return Err(format!("{kind}: {}: not a file", file.display()).into());
            }
            settings.resources.folders.push(Folder {
                host_path: file.to_string_lossy().into_owned(),
                container_path: match target.starts_with('/') {
                    true => target,
                    false => format!("{root}{target}"),
                },
                read_only: true,
            });
        }
    }
    settings.stop_signal = fields.text("stop_signal")?;
    if let Some(time) = fields.text("stop_grace_period")? {
        settings.stop_seconds = Some(parse_time(&time)?.div_ceil(1_000_000_000));
    }
    if let Some(text) = fields.text("restart")? {
        settings.restart = parse_restart(&text)?;
    }
    if let Some(check) = fields.take("healthcheck") {
        let mut check = Fields::new("healthcheck", check)?;
        let mut time = |name: &str| -> Result<u64, Failure> {
            Ok(check.text(name)?.map_or(Ok(0), |text| parse_time(&text))?)
        };
        let mut health = Healthcheck {
            interval: time("interval")?,
            timeout: time("timeout")?,
            start_period: time("start_period")?,
            ..Healthcheck::default()
        };
        if let Some(retries) = check.text("retries")? {
            health.retries = retries.parse().map_err(|_| "retries: not a number")?;
        }
        health.test = match check.take("test") {
            Some(Value::Array(words)) => words
                .iter()
                .map(|w| scalar("test", w))
                .collect::<Result<_, _>>()?,
            Some(line) => vec!["CMD-SHELL".into(), scalar("test", line)?],
            None => Vec::new(),
        };
        request.unchecked = check.take("disable") == Some(&Value::Bool(true))
            || health.test.first().is_some_and(|t| t == "NONE");
        check.finish(&[]);
        if health.test.is_empty() && !request.unchecked {
            return Err("healthcheck: it needs a test".into());
        }
        settings.health = Some(health);
    }

    let mut memory = fields.text("mem_limit")?;
    let mut processors = fields.text("cpus")?;
    match fields.text("gpus")?.as_deref() {
        None => {}
        Some(which) => {
            settings.resources.only_gpus = parse_cards(which)?;
            settings.resources.gpus = true;
        }
    }
    if let Some(deploy) = fields.take("deploy") {
        let mut deploy = Fields::new("deploy", deploy)?;
        if let Some(resources) = deploy.take("resources") {
            let mut resources = Fields::new("resources", resources)?;
            if let Some(limits) = resources.take("limits") {
                let mut limits = Fields::new("limits", limits)?;
                memory = limits.text("memory")?.or(memory);
                processors = limits.text("cpus")?.or(processors);
                limits.finish(&[]);
            }
            if let Some(reserved) = resources.take("reservations") {
                let mut reserved = Fields::new("reservations", reserved)?;
                // As Docker's own guide asks for graphics cards.
                for device in list(reserved.take("devices")) {
                    let all = list(device.get("capabilities"));
                    if !all.iter().any(|c| c.as_str() == Some("gpu")) {
                        continue;
                    }
                    let ids = list(device.get("device_ids")).iter();
                    let ids: Vec<_> = ids
                        .map(|id| scalar("device_ids", id))
                        .collect::<Result<_, _>>()?;
                    let which = match device.get("count") {
                        _ if !ids.is_empty() => format!("device={}", ids.join(",")),
                        Some(count) => scalar("count", count)?,
                        None => "all".into(),
                    };
                    settings.resources.only_gpus = parse_cards(&which)?;
                    settings.resources.gpus = true;
                }
                reserved.finish(&["cpus", "memory"]);
            }
            resources.finish(&[]);
        }
        if deploy.text("replicas")?.is_some_and(|n| n != "1") {
            return Err("replicas: only 1 is supported".into());
        }
        deploy.finish(&[]);
    }
    settings.resources.memory_mb = memory.as_deref().map(parse_memory).transpose()?;
    settings.resources.processor = processors.as_deref().map(parse_processors).transpose()?;

    match fields.text("network_mode")?.as_deref() {
        None | Some("nat" | "bridge" | "default") => {}
        Some("none") => settings.network = false,
        Some("host") if cfg!(any(target_os = "linux", target_os = "android")) => {
            settings.extra.same_network = true
        }
        Some(other) => return Err(format!("network_mode {other}: not supported").into()),
    }
    let nothing = Value::Null;
    settings.extra.sandbox = fields.take("x-sandbox") == Some(&Value::Bool(true));
    let wanted: Vec<(String, &Value)> = match fields.take("networks") {
        // Its own is open, so this one has none if it does not say which.
        None if settings.extra.sandbox => Vec::new(),
        Some(Value::Object(all)) => all.iter().map(|(name, v)| (name.clone(), v)).collect(),
        None => vec![("default".into(), &nothing)],
        some => list(some)
            .iter()
            .map(|name| Ok((scalar("networks", name)?, &nothing)))
            .collect::<Result<_, Failure>>()?,
    };
    for (name, about) in wanted {
        let Some((full, _)) = networks.get(&name) else {
            return Err(format!("network {name}: the file does not say what it is").into());
        };
        if settings.network && !settings.extra.same_network {
            settings.networks.push(networks::key(full));
        }
        for alias in list(about.get("aliases")) {
            settings
                .aliases
                .push(parse_host(&scalar("aliases", alias)?)?);
        }
        if let Some(address) = about.get("ipv4_address") {
            let address = scalar("ipv4_address", address)?;
            settings.address = Some(parse_own_address(&address)?);
        }
    }
    if let Some(value) = fields.take("isolation") {
        settings.extra.isolated = is_isolated(&scalar("isolation", value)?)?;
    }
    settings.extra.no_host = fields.take("x-no-host") == Some(&Value::Bool(true));
    read_extra(&mut fields, &mut settings.extra)?;
    for value in list(fields.take("x-usb")) {
        add_extra(&mut settings.extra, "usb", &scalar("x-usb", value)?)?;
    }
    for value in list(fields.take("x-hardware")) {
        let value = scalar("x-hardware", value)?;
        add_extra(&mut settings.extra, "hardware", &value)?;
    }
    settle_extra(settings)?;
    if !settings.network && !settings.ports.is_empty() {
        return Err("ports need a network".into());
    }

    let mut after = BTreeMap::new();
    match fields.take("depends_on") {
        Some(Value::Object(map)) => {
            for (name, settings) in map {
                let condition = match settings.get("condition").and_then(Value::as_str) {
                    None | Some("service_started") => Condition::Started,
                    Some("service_healthy") => Condition::Healthy,
                    Some("service_completed_successfully") => Condition::Completed,
                    Some(other) => return Err(format!("unknown condition: {other}").into()),
                };
                after.insert(name.clone(), condition);
            }
        }
        simple => {
            for name in list(simple) {
                after.insert(scalar("depends_on", name)?, Condition::Started);
            }
        }
    }
    for pair in pairs("labels", fields.take("labels"), '=')? {
        let (name, value) = pair.split_once('=').unwrap_or((&pair, ""));
        settings.labels.insert(name.into(), value.into());
    }
    for path in list(fields.take("tmpfs")) {
        settings.empty.push(parse_empty(&scalar("tmpfs", path)?)?);
    }
    let is_on = |value: Option<&Value>| value == Some(&Value::Bool(true));
    request.interactive = is_on(fields.take("stdin_open"));
    request.terminal = is_on(fields.take("tty"));
    let platform = fields.text("platform")?;
    let platform = platform.map(|p| parse_platform(&p)).transpose()?;
    fields.finish(&["expose", "init", "links", "networks", "pull_policy"]);
    Ok(Service {
        request,
        build,
        platform,
        after,
    })
}

/// Reads what only Linux can do, and what of it the other systems also can. The rest stays there, to be
/// told.
fn read_extra(fields: &mut Fields, extra: &mut Extra) -> Result<(), Failure> {
    let is_linux = cfg!(any(target_os = "linux", target_os = "android"));
    if fields.take("read_only") == Some(&Value::Bool(true)) {
        add_extra(extra, "read-only", "true")?;
    }
    if fields.take("init") == Some(&Value::Bool(true)) {
        add_extra(extra, "init", "true")?;
    }
    if !is_linux {
        for (name, option) in [
            ("cap_add", "cap-add"),
            ("cap_drop", "cap-drop"),
            ("security_opt", "security-opt"),
            ("devices", "device"),
            ("pids_limit", "pids-limit"),
        ] {
            for value in list(fields.take(name)) {
                let value = scalar(name, value)?;
                if is_known(option, &value) {
                    add_extra(extra, option, &value)?;
                } else {
                    eprintln!("silobox: {name}: {value} is not supported and is ignored");
                }
            }
        }
        return Ok(());
    }
    if fields.take("privileged") == Some(&Value::Bool(true)) {
        add_extra(extra, "privileged", "true")?;
    }
    for (name, option) in [
        ("cap_add", "cap-add"),
        ("cap_drop", "cap-drop"),
        ("security_opt", "security-opt"),
        ("shm_size", "shm-size"),
        ("devices", "device"),
        ("dns", "dns"),
        ("memswap_limit", "memory-swap"),
        ("pids_limit", "pids-limit"),
        ("cpuset", "cpuset-cpus"),
        ("group_add", "group-add"),
    ] {
        for value in list(fields.take(name)) {
            add_extra(extra, option, &scalar(name, value)?)?;
        }
    }
    for pair in pairs("sysctls", fields.take("sysctls"), '=')? {
        add_extra(extra, "sysctl", &pair)?;
    }
    for (name, value) in entries("ulimits", fields.take("ulimits"))? {
        let amounts = match value {
            Value::Object(_) => {
                let mut both = Fields::new("ulimits", value)?;
                let soft = both.text("soft")?.ok_or("ulimits: soft is missing")?;
                let hard = both.text("hard")?.ok_or("ulimits: hard is missing")?;
                both.finish(&[]);
                format!("{soft}:{hard}")
            }
            one => scalar("ulimits", one)?,
        };
        add_extra(extra, "ulimit", &format!("{name}={amounts}"))?;
    }
    Ok(())
}

fn read_build(
    value: &Value,
    folder: &Path,
    name: String,
    files: &Files,
    variable: &dyn Fn(&str) -> Option<String>,
) -> Result<Build, Failure> {
    let mut build = Build {
        name,
        ..Build::default()
    };
    let place = |text: String| match Repository::parse(&text) {
        Some(_) => text.into(),
        None => folder.join(text),
    };
    let Value::Object(_) = value else {
        build.context = place(scalar("build", value)?);
        return Ok(build);
    };
    let mut fields = Fields::new("build", value)?;
    build.context = place(fields.text("context")?.unwrap_or(".".into()));
    // Unlike with `build -f`, it starts at the context. In a repository, silobox does the same.
    let is_far = Repository::parse(&build.context.to_string_lossy()).is_some();
    let file = fields.text("dockerfile")?;
    build.file = file.map(|f| {
        if is_far {
            f.into()
        } else {
            build.context.join(f)
        }
    });
    build.target = fields.text("target")?.map(|t| t.to_lowercase());
    for pair in pairs("args", fields.take("args"), '=')? {
        match pair.split_once('=') {
            Some((name, value)) => {
                build.arguments.insert(name.into(), value.into());
            }
            None => {
                if let Some(value) = variable(&pair) {
                    build.arguments.insert(pair, value);
                }
            }
        }
    }
    build.secrets = read_files("secrets", fields.take("secrets"), files)?
        .into_iter()
        .collect();
    fields.finish(&["labels"]);
    Ok(build)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::Restart;

    fn read(text: &str) -> Result<Project, Failure> {
        let variable = |name: &str| (name == "PORT").then(|| "8080".to_owned());
        Project::read(text, Path::new(BASE), None, &variable)
    }

    /// A folder that there is, one in it, and a file.
    #[cfg(windows)]
    const BASE: &str = r"C:\Windows";
    #[cfg(windows)]
    const INSIDE: [&str; 2] = ["System32", "win.ini"];
    #[cfg(not(windows))]
    const BASE: &str = "/etc";
    #[cfg(not(windows))]
    const INSIDE: [&str; 2] = ["ssl", "passwd"];

    fn sample() -> Result<Project, Failure> {
        read(
            &SAMPLE
                .replace("FOLDER", INSIDE[0])
                .replace("FILE", INSIDE[1]),
        )
    }

    const SAMPLE: &str = r#"
name: shop
services:
  db:
    image: nanoserver:ltsc2025
    environment: {A: 1, B: "x y", PORT: }
    volumes:
      - data:C:\data
      - ./FOLDER:C:\host:ro
    healthcheck: {test: exit 0, interval: 5s, retries: 2}
    mem_limit: 256m
  web:
    build: {context: app, args: [V=2]}
    command: serve --name "a b"
    ports: ["${PORT}:80", {published: 53, target: 53, protocol: udp}]
    depends_on:
      db: {condition: service_healthy}
    restart: unless-stopped
    environment: ["COST=5$$"]
    secrets: [key, {source: key, target: other}]
    configs: [{source: conf, target: /etc/conf}]
    stop_grace_period: 1m30s
    networks: {front: {aliases: [www]}}
    deploy:
      resources:
        reservations:
          devices: [{driver: nvidia, count: all, capabilities: [gpu]}]
volumes:
  data:
secrets:
  key: {file: FILE}
configs:
  conf: {file: ./FILE}
networks:
  front:
"#;

    #[test]
    fn a_whole_file_is_understood() {
        let project = sample().unwrap();
        assert_eq!(project.name, "shop");
        assert_eq!(project.volumes.keys().collect::<Vec<_>>(), ["shop_data"]);
        assert_eq!(
            project.networks.keys().collect::<Vec<_>>(),
            ["shop_default", "shop_front"]
        );
        let db = &project.services["db"].request;
        assert_eq!(db.name.as_deref(), Some("shop-db-1"));
        assert_eq!(db.environment["A"], "1");
        assert_eq!(db.environment["PORT"], "8080");
        let folders = &db.settings.resources.folders;
        assert_eq!(folders[0].host_path, "shop_data");
        assert_eq!(
            Path::new(&folders[1].host_path),
            Path::new(BASE).join(INSIDE[0])
        );
        assert!(folders[1].read_only);
        assert_eq!(db.settings.resources.memory_mb, Some(256));
        let health = db.settings.health.as_ref().unwrap();
        assert_eq!(health.test, ["CMD-SHELL", "exit 0"]);

        assert_eq!(db.settings.networks, ["network/shop_default"]);

        let web = &project.services["web"];
        assert_eq!(web.request.settings.networks, ["network/shop_front"]);
        assert_eq!(web.request.image, "shop-web");
        assert_eq!(web.request.arguments, ["serve", "--name", "a b"]);
        assert_eq!(web.request.environment["COST"], "5$");
        assert_eq!(web.request.settings.ports[0].host, 8080);
        assert_eq!(web.request.settings.ports.len(), 2);
        assert_eq!(web.request.settings.restart, Restart::Always);
        assert_eq!(web.request.settings.aliases, ["web", "shop-web-1", "www"]);
        assert!(web.request.settings.resources.gpus);
        let folders = web.request.settings.resources.folders.iter();
        assert!(
            folders
                .clone()
                .all(|f| f.host_path.ends_with(INSIDE[1]) && f.read_only)
        );
        let targets: Vec<_> = folders.map(|f| &f.container_path[..]).collect();
        assert_eq!(
            targets,
            ["/run/secrets/key", "/run/secrets/other", "/etc/conf"]
        );
        assert_eq!(web.request.settings.stop_seconds, Some(90));
        let build = web.build.as_ref().unwrap();
        assert_eq!(build.context, Path::new(BASE).join("app"));
        assert_eq!(build.arguments["V"], "2");
    }

    #[test]
    fn services_start_after_those_they_need() {
        let project = sample().unwrap();
        let web = project.choose(&["web".into()]).unwrap();
        let all = project.with_needed(&web);
        assert_eq!(project.waves(&all).unwrap(), [["db"], ["web"]]);
        assert!(project.choose(&["other".into()]).is_err());
    }

    #[test]
    fn what_cannot_be_done_is_refused() {
        let service = |text: &str| read(&format!("services: {{a: {{image: x, {text}}}}}"));
        assert!(service("restart: always").is_ok());
        for bad in [
            "depends_on: [b]",
            "depends_on: [a]",
            "ports: [none]",
            r"volumes: ['data:C:\data']",
            "deploy: {replicas: 2}",
            "network_mode: other",
            "x-sandbox: true, cap_add: [SYS_ADMIN]",
            "x-sandbox: true, ports: ['80:80']",
            "healthcheck: {interval: 5s}",
            "restart: sometimes",
        ] {
            assert!(service(bad).is_err(), "{bad}");
        }
        assert!(read("services: {}").is_err());
        assert!(read("services: {a: {}}").is_err());
        assert!(read("- a").is_err());
    }

    #[test]
    fn lines_keep_their_owner() {
        let out = Mutex::new(Vec::new());
        let mut one = Prefixed::new("a | ", &out);
        one.write_all(b"x\ny").unwrap();
        one.write_all(b"z\nend").unwrap();
        drop(one);
        assert_eq!(out.into_inner().unwrap(), b"a | x\na | yz\na | end\n");
    }
}
