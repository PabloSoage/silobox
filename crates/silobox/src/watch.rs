//! How everything is, for the interfaces for people and for whatever wants to watch.

use std::io::Write;
use std::thread;
use std::time::{Duration, Instant};

use silobox_engine_windows::System;
use silobox_panel::{Container, Image, Network, Snapshot, Usage, Volume};

use crate::Failure;
use crate::describe::state_name;
use crate::home::{Home, Os, is_attended};
use crate::log::milliseconds;
use crate::manage::status;
use crate::networks::{NETWORK, shown};
use crate::record::{Record, now};
use crate::{control, interrupted};

/// How often to look.
pub const EACH: Duration = Duration::from_secs(1);

/// A volume: its system, its name and where it is.
type Place = (Os, String, String);

/// Looks at everything again and again.
pub struct Watcher {
    /// Images and volumes, which take longer and seldom change.
    slow: Option<(Instant, Vec<Image>, Vec<Place>)>,
}

impl Watcher {
    /// One that has not looked yet.
    pub fn new() -> Self {
        Self { slow: None }
    }

    /// Looks at the images and the volumes again the next time.
    pub fn hurry(&mut self) {
        self.slow = None;
    }

    /// How everything is now.
    pub fn look(&mut self) -> Result<Snapshot, Failure> {
        const SLOW: Duration = Duration::from_secs(5);
        let homes = Home::all()?;
        let mut all = Snapshot {
            time: milliseconds(),
            processors: thread::available_parallelism().map_or(1, |n| n.get()) as u32,
            memory: silobox_host::memory(),
            ..Snapshot::default()
        };
        let mut used = Vec::new();
        let mut networks = vec![("nat".to_owned(), Vec::new())];
        for home in &homes {
            for name in home.networks()? {
                if !networks.iter().any(|(n, _)| *n == name) {
                    networks.push((name, Vec::new()));
                }
            }
            for record in home.records()? {
                let attended = is_attended(&home.container(&record.id));
                // As in `ps`: one that is being deleted is as good as gone.
                if record.is_leaving() || !attended && !record.keep {
                    continue;
                }
                let container = describe(home, &record, attended);
                for name in record.settings.networks().into_iter().map(shown) {
                    let member = (container.name.clone(), container.address.clone());
                    match networks.iter_mut().find(|(n, _)| n == name) {
                        Some((_, members)) => members.push(member),
                        None => networks.push((name.to_owned(), vec![member])),
                    }
                }
                let folders = &record.settings.resources.folders;
                used.extend(
                    folders
                        .iter()
                        .map(|f| (f.host_path.clone(), container.name.clone())),
                );
                all.containers.push(container);
            }
        }
        // First the ones that are up, as those are looked for more often.
        all.containers
            .sort_by(|a, b| (b.is_up(), &a.name).cmp(&(a.is_up(), &b.name)));
        if self.slow.as_ref().is_none_or(|s| s.0.elapsed() > SLOW) {
            let mut images = Vec::new();
            let mut volumes = Vec::new();
            for home in &homes {
                images.extend(home.store()?.images()?.iter().map(|i| image(home.os(), i)));
                for name in home.volumes()? {
                    let device = home.volume_settings(&name).unwrap_or_default().device;
                    let path = device.unwrap_or_else(|| home.folder("volumes").join(&name));
                    volumes.push((home.os(), name, path.to_string_lossy().into_owned()));
                }
            }
            self.slow = Some((Instant::now(), images, volumes));
        }
        if let Some((_, images, volumes)) = &self.slow {
            all.images.clone_from(images);
            all.volumes = volumes
                .iter()
                .map(|(os, name, path)| Volume {
                    name: name.clone(),
                    system: os.name().into(),
                    path: path.clone(),
                    used_by: of(&used, path),
                })
                .collect();
        }
        for image in &mut all.images {
            let made = all.containers.iter();
            let made = made.filter(|c| c.image == image.name && c.system == image.system);
            image.used_by = made.map(|c| c.name.clone()).collect();
        }
        let network = |(name, containers)| Network { name, containers };
        all.networks = networks.into_iter().map(network).collect();
        Ok(all)
    }
}

/// The containers that have a folder.
fn of(used: &[(String, String)], path: &str) -> Vec<String> {
    let names = used
        .iter()
        .filter(|(folder, _)| folder.eq_ignore_ascii_case(path));
    names.map(|(_, name)| name.clone()).collect()
}

fn image(os: Os, stored: &silobox_oci::Stored) -> Image {
    let manifest = &stored.image.manifest;
    let since = stored.since.duration_since(std::time::UNIX_EPOCH);
    Image {
        name: stored.name.clone(),
        id: manifest.config.digest.hex()[..12].into(),
        system: os.name().into(),
        size: manifest.layers.iter().map(|l| l.size).sum(),
        since: since.map_or(0, |d| d.as_secs()),
        used_by: Vec::new(),
    }
}

fn describe(home: &Home, record: &Record, attended: bool) -> Container {
    let settings = &record.settings;
    let project = settings.group.as_ref().filter(|g| !g.starts_with(NETWORK));
    let folders = settings.resources.folders.iter().map(|f| {
        let how = if f.read_only { " (read only)" } else { "" };
        format!("{}: {}{how}", f.container_path, f.host_path)
    });
    let environment = match &record.linux {
        Some(linux) => linux.environment.clone(),
        None => {
            let all = record.process.environment.iter();
            all.map(|(n, v)| format!("{n}={v}")).collect()
        }
    };
    let health = record.state.health.filter(|_| home.is_running(record));
    Container {
        id: record.id.clone(),
        name: record.title().to_owned(),
        image: record.image.clone(),
        command: record.process.command_line.clone(),
        system: home.os().name().into(),
        state: state_name(home, record).into(),
        status: status(record, attended, now()),
        health: health.map(|h| h.name().to_owned()),
        exit_code: record.state.exit_code,
        project: project.map(|p| {
            let service = settings.aliases.first().cloned();
            (
                p.clone(),
                service.unwrap_or_else(|| record.title().to_owned()),
            )
        }),
        ports: settings.ports.iter().map(ToString::to_string).collect(),
        network: match settings.networks() {
            _ if !settings.network => "none".into(),
            all if all.is_empty() => "host".into(),
            all => all.into_iter().map(shown).collect::<Vec<_>>().join(", "),
        },
        address: record.state.address.clone().filter(|_| attended),
        folders: folders.collect(),
        environment,
        created: record.created,
        usage: usage(home, record),
        screen: settings.screen,
    }
}

/// What a container uses, if it is running and tells.
fn usage(home: &Home, record: &Record) -> Option<Usage> {
    if !home.is_running(record) {
        return None;
    }
    let (uptime, processor, memory) = match home.os() {
        Os::Linux => {
            let usage = control::usage(&record.id).ok()?;
            (usage.uptime, usage.processor, usage.memory)
        }
        Os::Windows => {
            let usage = System::open(&record.id).ok()?.usage().ok()?;
            (usage.uptime, usage.processor, usage.memory)
        }
    };
    Some(Usage {
        uptime: uptime.as_nanos() as u64,
        processor: processor.as_nanos() as u64,
        memory,
    })
}

/// Writes how everything is, a line of JSON each time, until it is interrupted or nobody reads.
pub fn watch(once: bool) -> Result<(), Failure> {
    let mut watcher = Watcher::new();
    let mut out = std::io::stdout();
    loop {
        let start = Instant::now();
        let mut line = serde_json::to_string(&watcher.look()?)?;
        line.push('\n');
        if out
            .write_all(line.as_bytes())
            .and_then(|()| out.flush())
            .is_err()
            || once
        {
            return Ok(());
        }
        while start.elapsed() < EACH {
            if interrupted() {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}
