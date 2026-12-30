//! Reads the command line.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::ops::RangeInclusive;
use std::path::Path;
use std::time::Duration;

use silobox_common::way::{Proxy, Rule};
use silobox_engine_linux::{Extra, limit, rights};
use silobox_engine_windows::Folder;
use silobox_host::hardware::HardwareWanted;
use silobox_host::usb::UsbWanted;

use crate::ports::parse_ports;
use silobox_oci::Healthcheck;

use crate::builder::Build;
use crate::container::Request;
use crate::home::{Os, Wanted, is_name};
use crate::log::milliseconds;
use crate::manage::Exec;
use crate::networks;
use crate::record::{Restart, Settings};

/// The command line cannot be understood.
#[derive(Debug)]
pub struct UsageError(pub String);

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for UsageError {}

impl From<&str> for UsageError {
    fn from(text: &str) -> Self {
        Self(text.into())
    }
}

impl From<String> for UsageError {
    fn from(text: String) -> Self {
        Self(text)
    }
}

/// Options before the first plain word, one at a time. `-it` counts as `-i -t`, and
/// `--name=x` as `--name x`.
struct Reader<'a> {
    rest: &'a [String],
    /// Letters left of a group.
    letters: &'a str,
    /// Value given with `=`.
    value: Option<&'a str>,
    option: String,
}

impl<'a> Reader<'a> {
    fn new(rest: &'a [String]) -> Self {
        Self {
            rest,
            letters: "",
            value: None,
            option: String::new(),
        }
    }

    /// The next option, or `None` when the plain words begin.
    fn next(&mut self) -> Result<Option<String>, UsageError> {
        if self.value.is_some() {
            return Err(UsageError(format!("{} takes no value", self.option)));
        }
        if let Some(letter) = self.letters.chars().next() {
            self.letters = &self.letters[letter.len_utf8()..];
            self.option = format!("-{letter}");
            return Ok(Some(self.option.clone()));
        }
        let Some((first, rest)) = self.rest.split_first() else {
            return Ok(None);
        };
        if !first.starts_with('-') || first == "-" {
            return Ok(None);
        }
        self.rest = rest;
        if first == "--" {
            return Ok(None);
        }
        if first.starts_with("--") {
            let (name, value) = match first.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (first.as_str(), None),
            };
            self.value = value;
            self.option = name.into();
        } else {
            self.letters = &first[1..];
            return self.next();
        }
        Ok(Some(self.option.clone()))
    }

    /// The value of the option just read.
    fn value(&mut self) -> Result<&'a str, UsageError> {
        if let Some(value) = self.value.take() {
            return Ok(value);
        }
        if !self.letters.is_empty() {
            // As in `-p80:80`.
            return Ok(std::mem::take(&mut self.letters));
        }
        let (value, rest) = self
            .rest
            .split_first()
            .ok_or_else(|| UsageError(format!("{} needs a value", self.option)))?;
        self.rest = rest;
        Ok(value)
    }

    /// Tells that the option just read does nothing.
    fn leave_out(&self) {
        eprintln!("silobox: {} is not supported and is ignored", self.option);
    }

    fn unknown(&self) -> UsageError {
        UsageError(format!("unknown option: {}", self.option))
    }
}

/// Reads the time that a container has to end.
pub fn parse_seconds(text: &str) -> Result<u64, UsageError> {
    text.parse()
        .map_err(|_| UsageError(format!("not a number of seconds: {text}")))
}

/// The options of the simpler commands, which may also come after the names.
pub struct Options {
    flags: HashSet<String>,
    values: HashMap<String, Vec<String>>,
    names: Vec<String>,
}

impl Options {
    /// Reads `arguments`, where `flags` may appear, and `values` followed by one.
    pub fn parse(
        arguments: &[String],
        flags: &[&str],
        values: &[&str],
    ) -> Result<Self, UsageError> {
        let mut options = Self {
            flags: HashSet::new(),
            values: HashMap::new(),
            names: Vec::new(),
        };
        let mut reader = Reader::new(arguments);
        loop {
            match reader.next()? {
                Some(option) if flags.contains(&option.as_str()) => {
                    options.flags.insert(option);
                }
                Some(option) if values.contains(&option.as_str()) => {
                    let value = reader.value()?.into();
                    options.values.entry(option).or_default().push(value);
                }
                Some(_) => return Err(reader.unknown()),
                None => match reader.rest.split_first() {
                    Some((name, rest)) => {
                        options.names.push(name.clone());
                        reader.rest = rest;
                    }
                    None => return Ok(options),
                },
            }
        }
    }

    /// Whether a flag was given.
    pub fn has(&self, flag: &str) -> bool {
        self.flags.contains(flag)
    }

    /// The value of an option, if it was given.
    pub fn value(&self, option: &str) -> Option<&str> {
        self.all(option).last().map(String::as_str)
    }

    /// All the values of an option that can be given several times.
    pub fn all(&self, option: &str) -> &[String] {
        self.values.get(option).map_or(&[], Vec::as_slice)
    }

    /// Whether any of these was given a value.
    pub fn has_value(&self, options: &[&str]) -> bool {
        options.iter().any(|o| self.values.contains_key(*o))
    }

    /// The plain words, if there are as many as they should.
    pub fn names(&self, count: RangeInclusive<usize>) -> Result<&[String], UsageError> {
        if self.names.len() < *count.start() {
            return Err(UsageError("a name is missing".into()));
        }
        if let Some(extra) = self.names.get(*count.end()) {
            return Err(UsageError(format!("not expected: {extra}")));
        }
        Ok(&self.names)
    }
}

/// What follows `run`.
#[derive(Debug)]
pub struct Run {
    /// Leave it running.
    pub behind: bool,
    /// Whether it is one more program of who runs it.
    pub mine: bool,
    /// The kind of image, if it was said.
    pub platform: Option<Wanted>,
    /// What to run.
    pub request: Request,
}

/// Reads the kind of an image.
pub fn parse_os(text: &str) -> Result<Os, UsageError> {
    Os::parse(text).ok_or_else(|| UsageError(format!("not linux or windows: {text}")))
}

/// The same, with the processor if it is said.
pub fn parse_platform(text: &str) -> Result<Wanted, UsageError> {
    Wanted::parse(text)
        .ok_or_else(|| UsageError(format!("not something that this computer runs: {text}")))
}

/// Reads what follows `run`.
pub fn parse_run(arguments: &[String]) -> Result<Run, UsageError> {
    let mut reader = Reader::new(arguments);
    let mut request = Request::default();
    let (mut behind, mut delete, mut platform) = (false, false, None);
    let mut mine = false;
    let mut health = Healthcheck::default();
    while let Some(option) = reader.next()? {
        let settings = &mut request.settings;
        match option.as_str() {
            "-d" | "--detach" => behind = true,
            "--rm" => delete = true,
            "--mine" => mine = true,
            "--platform" => platform = Some(parse_platform(reader.value()?)?),
            "-i" | "--interactive" => request.interactive = true,
            "-t" | "--tty" => request.terminal = true,
            "--name" => {
                let name = reader.value()?;
                if !is_name(name) {
                    return Err(UsageError(format!("not a name for a container: {name}")));
                }
                request.name = Some(name.into());
            }
            "-e" | "--env" => add_variable(&mut request.environment, reader.value()?)?,
            "--env-file" => {
                let file = reader.value()?;
                let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
                add_variables(&mut request.environment, &text)?;
            }
            "-u" | "--user" => request.user = Some(reader.value()?.into()),
            "-w" | "--workdir" => request.directory = Some(reader.value()?.into()),
            "--entrypoint" => request.entrypoint = Some(vec![reader.value()?.into()]),
            "-h" | "--hostname" => settings.host_name = parse_host(reader.value()?)?,
            "--add-host" => {
                let text = reader.value()?;
                let (name, address) = text
                    .split_once(':')
                    .ok_or_else(|| format!("not NAME:IP: {text}"))?;
                let address: std::net::IpAddr = address
                    .parse()
                    .map_err(|_| format!("not an address: {address}"))?;
                settings
                    .hosts
                    .push((parse_host(name)?, address.to_string()));
            }
            "-v" | "--volume" => settings
                .resources
                .folders
                .push(parse_folder(reader.value()?, None)?),
            "-p" | "--publish" => settings.ports.extend(parse_ports(reader.value()?)?),
            "-P" | "--publish-all" => request.publishes = true,
            "-l" | "--label" => {
                let text = reader.value()?;
                let (name, value) = text.split_once('=').unwrap_or((text, ""));
                settings.labels.insert(name.into(), value.into());
            }
            "--mount" => match parse_mount(reader.value()?)? {
                Mounted::Folder(folder) => settings.resources.folders.push(folder),
                Mounted::Empty(path) => settings.empty.push(path),
            },
            "--tmpfs" => settings.empty.push(parse_empty(reader.value()?)?),
            "--network" | "--net" => match reader.value()? {
                "none" => settings.network = false,
                "host" => settings.extra.same_network = true,
                name if is_name(name) => {
                    let key = networks::key(name);
                    if !settings.networks.contains(&key) {
                        settings.networks.push(key);
                    }
                }
                other => return Err(UsageError(format!("unknown network: {other}"))),
            },
            "--ip" => settings.address = Some(parse_own_address(reader.value()?)?),
            "--network-alias" => settings.aliases.push(parse_host(reader.value()?)?),
            "--pull" => {
                request.pull = match reader.value()? {
                    "always" => true,
                    "missing" => false,
                    other => return Err(UsageError(format!("--pull {other}: not supported"))),
                }
            }
            // What most people write them for is already so, or has no place here.
            "--ipc" | "--pid" | "--userns" | "--log-driver" | "--log-opt" => {
                reader.value()?;
                reader.leave_out();
            }
            "--screen" => settings.screen = true,
            "--no-host" => settings.extra.no_host = true,
            name @ ("--dns-rule" | "--proxy" | "--no-proxy") => {
                add_extra(&mut settings.extra, &name[2..], reader.value()?)?;
            }
            "--sandbox" => settings.extra.sandbox = true,
            "--isolation" => isolate(&mut settings.extra, reader.value()?)?,
            "--profile" => {
                let file = reader.value()?;
                crate::profile::format_of(file)?;
                // Another program, that starts elsewhere, may be the one that writes it.
                let path = std::path::absolute(file).map_err(|e| format!("{file}: {e}"))?;
                settings.extra.profile = Some(path);
            }
            "--audit" => {
                let file = reader.value()?;
                let path = std::path::absolute(file).map_err(|e| format!("{file}: {e}"))?;
                settings.extra.audit = Some(path);
            }
            "--usb-only-read" if cfg!(any(target_os = "linux", target_os = "android")) => {
                let why = "--usb-only-read is not in Linux yet: there programs talk to its kernel";
                return Err(UsageError(why.into()));
            }
            "--usb-only-read" => settings.extra.usb_only_read = true,
            "--usb" => add_extra(&mut settings.extra, "usb", reader.value()?)?,
            "--hardware" => add_extra(&mut settings.extra, "hardware", reader.value()?)?,
            "--read-only" => settings.extra.read_only = true,
            "--init" => settings.extra.first = true,
            "--privileged" => settings.extra.privileged = true,
            name @ ("--cap-add" | "--cap-drop" | "--security-opt" | "--ulimit" | "--shm-size"
            | "--device" | "--dns" | "--dns-search" | "--dns-option" | "--memory-swap"
            | "--pids-limit" | "--cpuset-cpus" | "--sysctl" | "--group-add") => {
                let (name, value) = (name[2..].to_owned(), reader.value()?.to_owned());
                if cfg!(any(target_os = "linux", target_os = "android")) || is_known(&name, &value)
                {
                    add_extra(&mut settings.extra, &name, &value)?;
                } else {
                    reader.leave_out();
                }
            }
            "-m" | "--memory" => {
                settings.resources.memory_mb = Some(parse_memory(reader.value()?)?);
            }
            "--cpus" => settings.resources.processor = Some(parse_processors(reader.value()?)?),
            "--gpus" => {
                settings.resources.only_gpus = parse_cards(reader.value()?)?;
                settings.resources.gpus = true;
            }
            "--stop-signal" => settings.stop_signal = Some(reader.value()?.into()),
            "--stop-timeout" => settings.stop_seconds = Some(parse_seconds(reader.value()?)?),
            "--restart" => settings.restart = parse_restart(reader.value()?)?,
            "--health-cmd" => health.test = vec!["CMD-SHELL".into(), reader.value()?.into()],
            "--health-interval" => health.interval = parse_time(reader.value()?)?,
            "--health-timeout" => health.timeout = parse_time(reader.value()?)?,
            "--health-start-period" => health.start_period = parse_time(reader.value()?)?,
            "--health-retries" => {
                let text = reader.value()?;
                health.retries = text
                    .parse()
                    .map_err(|_| format!("not a number of failures: {text}"))?;
            }
            "--no-healthcheck" => request.unchecked = true,
            _ => return Err(reader.unknown()),
        }
    }
    let Some((image, arguments)) = reader.rest.split_first() else {
        return Err(UsageError("run needs an image".into()));
    };
    request.image.clone_from(image);
    request.arguments = arguments.into();
    if !health.test.is_empty() {
        request.settings.health = Some(health);
    } else if health != Healthcheck::default() {
        return Err(UsageError("the health options need --health-cmd".into()));
    }
    if !request.settings.network && !request.settings.ports.is_empty() {
        return Err(UsageError("ports need a network".into()));
    }
    settle_extra(&mut request.settings)?;
    if !request.settings.network && !request.settings.networks.is_empty() {
        return Err(UsageError("one network, or none".into()));
    }
    if request.settings.address.is_some() && request.settings.networks().is_empty() {
        return Err(UsageError("--ip needs a network".into()));
    }
    if request.settings.named_networks().is_empty() && !request.settings.aliases.is_empty() {
        return Err(UsageError("--network-alias needs --network NAME".into()));
    }
    if behind && delete && request.settings.restart != Restart::No {
        return Err(UsageError("--restart does not go with --rm".into()));
    }
    request.keep = behind && !delete;
    Ok(Run {
        behind,
        mine,
        platform,
        request,
    })
}

/// An address for a container. Whether it can have it depends on its network.
pub fn parse_own_address(text: &str) -> Result<Ipv4Addr, UsageError> {
    let bad = |_| UsageError(format!("{text}: not an address for a container"));
    text.parse::<Ipv4Addr>().map_err(bad)
}

/// Whether every engine does something with this option, called without its dashes.
pub fn is_known(name: &str, value: &str) -> bool {
    match name {
        "device" => is_for_all(value),
        // What a container has on the disk is for Windows and macOS to say.
        "memory-swap" => false,
        _ => true,
    }
}

/// Whether every engine can give this device: those of USB, and serial ports.
fn is_for_all(device: &str) -> bool {
    let from = device.split(':').next().unwrap_or_default();
    let starts: &[&str] = &["/dev/cu.", "/dev/tty."];
    from == "/dev/bus/usb" || is_port(from) || starts.iter().any(|s| from.starts_with(s))
}

/// Whether this is how Windows calls a serial port.
fn is_port(name: &str) -> bool {
    port_number(name).is_some()
}

fn port_number(name: &str) -> Option<u8> {
    let number = name.strip_prefix("COM")?.parse().ok();
    number.filter(|n| *n > 0)
}

/// Notes one of the options about what Linux programs have, called without its dashes.
pub fn add_extra(extra: &mut Extra, name: &str, value: &str) -> Result<(), UsageError> {
    let wrong = || UsageError(format!("--{name} {value}: not understood"));
    match name {
        "init" => extra.first = true,
        "privileged" => extra.privileged = true,
        "read-only" => extra.read_only = true,
        "cap-add" | "cap-drop" => {
            rights(value).ok_or_else(|| format!("no such right: {value}"))?;
            let list = if name == "cap-add" {
                &mut extra.add
            } else {
                &mut extra.drop
            };
            list.push(value.into());
        }
        "security-opt" => match value.replace(':', "=").as_str() {
            "no-new-privileges" | "no-new-privileges=true" => extra.settled = true,
            "seccomp=unconfined" => extra.unfiltered = true,
            "mitigations=off" => extra.unmitigated = true,
            // There is no more to take off.
            "no-new-privileges=false" | "apparmor=unconfined" | "label=disable" => {}
            _ => return Err(UsageError(format!("--security-opt {value}: not supported"))),
        },
        "ulimit" => {
            let (kind, amounts) = value.split_once('=').ok_or_else(wrong)?;
            let kind = limit(kind).ok_or_else(wrong)?;
            let (soft, hard) = amounts.split_once(':').unwrap_or((amounts, amounts));
            let number = |text: &str| match text {
                "-1" | "unlimited" => Ok(u64::MAX),
                text => text.parse().map_err(|_| wrong()),
            };
            let (soft, hard) = (number(soft)?, number(hard)?);
            if soft > hard {
                return Err(wrong());
            }
            extra.limits.retain(|l| l.0 != kind);
            extra.limits.push((kind, soft, hard));
        }
        "shm-size" => extra.shared = Some(parse_bytes(value)?),
        // Together with the other memory, until that one is known.
        "memory-swap" if value == "-1" => extra.swap = Some(u64::MAX),
        "memory-swap" => extra.swap = Some(parse_bytes(value)?),
        "pids-limit" if value == "-1" || value == "0" => extra.processes = None,
        "pids-limit" => extra.processes = Some(value.parse().map_err(|_| wrong())?),
        "usb" => {
            let wanted: UsbWanted = value.parse().map_err(UsageError)?;
            extra.usb.push(wanted.to_string());
        }
        // What is written for Docker to give all of them.
        "hardware" => {
            if !cfg!(any(target_os = "linux", target_os = "android")) {
                let why = "--hardware is only where silobox runs in Linux; there are --usb and --device COM1";
                return Err(UsageError(why.into()));
            }
            let wanted: HardwareWanted = value.parse().map_err(UsageError)?;
            extra.hardware.push(wanted.to_string());
        }
        "device" if value.split(':').next() == Some("/dev/bus/usb") => {
            extra.usb.push(UsbWanted::All.to_string());
        }
        "device" => {
            let mut parts = value.split(':');
            let from = parts.next().unwrap_or_default();
            let to = match parts.next() {
                Some(to) if to.starts_with('/') => to.to_owned(),
                // The first one of Linux is 0.
                _ => match port_number(from) {
                    Some(number) => format!("/dev/ttyS{}", number - 1),
                    None => from.to_owned(),
                },
            };
            let is_there = Path::new(from).exists() || cfg!(windows) && is_port(from);
            if !is_there || !to.starts_with('/') {
                return Err(UsageError(format!(
                    "--device {value}: there is no such device"
                )));
            }
            extra.devices.push((from.into(), to));
        }
        "dns" => {
            let address: std::net::IpAddr = value.parse().map_err(|_| wrong())?;
            extra.names.push(address.to_string());
        }
        "dns-search" | "dns-option" => {
            // They go to a file where each line says something.
            if value.is_empty() || value.contains(|c: char| c.is_whitespace() || c.is_control()) {
                return Err(wrong());
            }
            let to = match name {
                "dns-search" => &mut extra.search,
                _ => &mut extra.looks,
            };
            to.push(value.into());
        }
        "dns-rule" => {
            Rule::parse(value)?;
            extra.rules.push(value.into());
        }
        "proxy" => {
            // In a file it is not seen by whoever looks at the programs that run.
            let text = match value.strip_prefix('@') {
                Some(file) => std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?,
                None => value.into(),
            };
            Proxy::parse(text.trim())?;
            extra.proxy = Some(text.trim().into());
        }
        "no-proxy" => {
            let all = value.split(',').map(str::trim).filter(|p| !p.is_empty());
            extra.direct.extend(all.map(String::from));
        }
        "cpuset-cpus" => {
            for part in value.split(',') {
                let (first, last) = part.split_once('-').unwrap_or((part, part));
                let number = |text: &str| text.trim().parse::<u32>().map_err(|_| wrong());
                let (first, last) = (number(first)?, number(last)?);
                if first > last || last >= 1024 {
                    return Err(wrong());
                }
                extra.processors.extend(first..=last);
            }
        }
        "sysctl" => {
            let (name, value) = value.split_once('=').ok_or_else(wrong)?;
            const OWN: [&str; 5] = [
                "net.",
                "kernel.shm",
                "kernel.msg",
                "kernel.sem",
                "fs.mqueue.",
            ];
            let is_own = OWN.iter().any(|o| name.starts_with(o));
            if !is_own || name.contains(['/', '\\']) || name.contains("..") {
                let why = format!("{name} is of the whole computer, and not of a container");
                return Err(UsageError(why));
            }
            extra.settings.push((name.into(), value.into()));
        }
        "group-add" => extra.groups.push(value.into()),
        _ => return Err(wrong()),
    }
    Ok(())
}

/// Does what `--isolation` says.
pub fn isolate(extra: &mut Extra, text: &str) -> Result<(), UsageError> {
    (extra.isolated, extra.machine) = match text {
        "kernel" => (true, false),
        // The other name is the one of Docker in Windows.
        "vm" | "hyperv" => (false, true),
        "default" | "process" => (false, false),
        other => return Err(UsageError(format!("--isolation {other}: not supported"))),
    };
    Ok(())
}

/// Checks that what has been asked for goes together.
pub fn settle_extra(settings: &mut Settings) -> Result<(), UsageError> {
    let extra = &mut settings.extra;
    if let Some(swap) = extra.swap.filter(|s| *s != u64::MAX) {
        let memory = settings.resources.memory_mb.map(|mb| mb << 20);
        let memory = memory.ok_or("--memory-swap needs --memory")?;
        // It is said together with the memory.
        extra.swap = Some(
            swap.checked_sub(memory)
                .ok_or("--memory-swap is less than --memory")?,
        );
    }
    if extra.no_host && (extra.same_network || cfg!(target_os = "android")) {
        let why = "--no-host cannot be with the network of the computer, nor in Android";
        return Err(UsageError(why.into()));
    }
    if !extra.direct.is_empty() && extra.proxy.is_none() {
        return Err("--no-proxy says what does not go by --proxy, and there is none".into());
    }
    if settings.screen
        && (extra.same_network
            || !settings.network
            || extra.sandbox && settings.networks.is_empty())
    {
        let why = "--screen needs a network of silobox: programs go to it through there";
        return Err(UsageError(why.into()));
    }
    if extra.unmitigated && !extra.machine {
        let why = "--security-opt mitigations=off is only for --isolation vm: elsewhere it is of the computer";
        return Err(UsageError(why.into()));
    }
    if extra.machine {
        for (is_wanted, name) in [
            (settings.resources.gpus, "--gpus"),
            (!extra.usb.is_empty(), "--usb"),
            (!extra.hardware.is_empty(), "--hardware"),
            (!extra.devices.is_empty(), "--device"),
            (extra.audit.is_some(), "--audit"),
            (extra.profile.is_some(), "--profile"),
            (settings.screen, "--screen"),
            (extra.is_led(), "--proxy and --dns-rule"),
            (extra.same_network, "--network host"),
        ] {
            if is_wanted {
                return Err(UsageError(format!(
                    "--isolation vm does not go with {name} yet"
                )));
            }
        }
    }
    if extra.audit.is_some() && cfg!(any(target_os = "linux", target_os = "android")) {
        // It is who serves its calls that sees all that it does.
        extra.isolated = true;
    }
    if extra.isolated && cfg!(any(target_os = "linux", target_os = "android")) {
        let opens = !extra.devices.is_empty()
            || !extra.usb.is_empty()
            || !extra.hardware.is_empty()
            || settings.resources.gpus;
        if opens {
            let why = "--isolation kernel does not go with what is of the kernel: devices and graphics cards";
            return Err(UsageError(why.into()));
        }
    }
    if extra.sandbox {
        let opens = extra.privileged
            || extra.unfiltered
            || extra.same_network
            || !extra.add.is_empty()
            || !extra.devices.is_empty()
            // Elsewhere silobox is who talks with the device, and the program only gets that.
            || !extra.usb.is_empty() && cfg!(any(target_os = "linux", target_os = "android"))
            || !extra.hardware.is_empty()
            || settings.resources.gpus;
        if opens {
            let why = "--sandbox does not go with what opens it: more rights, devices, graphics cards, \
                       or the network of the computer";
            return Err(UsageError(why.into()));
        }
        (extra.read_only, extra.settled, extra.no_host) = (true, true, true);
        extra.processes = extra.processes.or(Some(512));
        settings.network &= !settings.networks.is_empty();
        if !settings.network && !settings.ports.is_empty() {
            return Err(UsageError("--sandbox has no ports".into()));
        }
        // Most programs need some place to write.
        if !settings.empty.iter().any(|path| path == "/tmp") {
            settings.empty.push("/tmp".into());
        }
    }
    if extra.same_network {
        if !settings.networks.is_empty() || !settings.ports.is_empty() {
            let why = "--network host has all the ports, and no names of others";
            return Err(UsageError(why.into()));
        }
        if extra.settings.iter().any(|s| s.0.starts_with("net.")) {
            let why = "--sysctl net... with --network host would be of the whole computer";
            return Err(UsageError(why.into()));
        }
    }
    Ok(())
}

/// Reads what follows `exec`.
pub fn parse_exec(arguments: &[String]) -> Result<Exec, UsageError> {
    let mut reader = Reader::new(arguments);
    let mut exec = Exec::default();
    while let Some(option) = reader.next()? {
        match option.as_str() {
            "-d" | "--detach" => exec.behind = true,
            "-i" | "--interactive" => exec.interactive = true,
            "-t" | "--tty" => exec.terminal = true,
            "-e" | "--env" => add_variable(&mut exec.environment, reader.value()?)?,
            "-u" | "--user" => exec.user = Some(reader.value()?.into()),
            "-w" | "--workdir" => exec.directory = Some(reader.value()?.into()),
            _ => return Err(reader.unknown()),
        }
    }
    match reader.rest {
        [container, command @ ..] if !command.is_empty() => {
            if exec.behind {
                // Nobody would be at the other side.
                (exec.interactive, exec.terminal) = (false, false);
            }
            exec.container.clone_from(container);
            exec.command = command.into();
            Ok(exec)
        }
        _ => Err(UsageError("exec needs a container and a command".into())),
    }
}

/// Reads what follows `build`.
pub fn parse_build(arguments: &[String]) -> Result<Build, UsageError> {
    let mut reader = Reader::new(arguments);
    let mut build = Build::default();
    let mut contexts = Vec::new();
    loop {
        let Some(option) = reader.next()? else {
            match reader.rest.split_first() {
                Some((context, rest)) => {
                    contexts.push(context);
                    reader.rest = rest;
                    continue;
                }
                None => break,
            }
        };
        match option.as_str() {
            "-t" | "--tag" => build.name = reader.value()?.into(),
            "-f" | "--file" => build.file = Some(reader.value()?.into()),
            "--build-arg" => add_variable(&mut build.arguments, reader.value()?)?,
            "--platform" => build.platform = Some(parse_platform(reader.value()?)?),
            "--secret" => {
                let text = reader.value()?;
                let part = |names: &[&str]| {
                    let mut parts = text.split(',').filter_map(|p| p.split_once('='));
                    parts.find(|p| names.contains(&p.0)).map(|p| p.1)
                };
                let (Some(id), Some(file)) = (part(&["id"]), part(&["src", "source"])) else {
                    return Err(UsageError(format!("not id=NAME,src=FILE: {text}")));
                };
                build.secrets.insert(id.into(), file.into());
            }
            "--target" => build.target = Some(reader.value()?.to_lowercase()),
            "--no-cache" => build.no_cache = true,
            "-q" | "--quiet" => build.quiet = true,
            "--network" => {
                build.offline = match reader.value()? {
                    "nat" => false,
                    "none" => true,
                    other => return Err(UsageError(format!("unknown network: {other}"))),
                }
            }
            _ => return Err(reader.unknown()),
        }
    }
    let [context] = contexts[..] else {
        return Err(UsageError("build needs one folder".into()));
    };
    build.context = context.into();
    if build.name.is_empty() {
        return Err(UsageError("build needs a name: -t NAME".into()));
    }
    Ok(build)
}

/// `NAME=VALUE`, or `NAME` to copy it from here if it is set.
pub fn add_variable(to: &mut BTreeMap<String, String>, text: &str) -> Result<(), UsageError> {
    let (name, value) = match text.split_once('=') {
        Some((name, value)) => (name, Some(value.to_owned())),
        None => (text, std::env::var(text).ok()),
    };
    if name.is_empty() {
        return Err(UsageError(format!("not NAME=VALUE: {text}")));
    }
    if let Some(value) = value {
        to.insert(name.into(), value);
    }
    Ok(())
}

/// Variables one per line, with empty lines and lines that start with `#` left out.
pub fn add_variables(to: &mut BTreeMap<String, String>, text: &str) -> Result<(), UsageError> {
    text.trim_start_matches('\u{feff}')
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .try_for_each(|line| add_variable(to, line))
}

pub fn parse_host(text: &str) -> Result<String, UsageError> {
    if is_name(text) {
        Ok(text.into())
    } else {
        Err(UsageError(format!("not a name for a computer: {text}")))
    }
}

/// The two paths of a shared folder.
fn split_paths(paths: &str) -> Option<(&str, &str)> {
    // The one of a container of Linux starts with a slash.
    if let Some((host, _)) = paths.rsplit_once(":/")
        && !matches!(host.as_bytes(), [] | [.., b':', b'a'..=b'z' | b'A'..=b'Z'])
        && !matches!(host.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z'])
    {
        return Some((host, &paths[host.len() + 1..])).filter(|(_, container)| container.len() > 1);
    }
    // The one of Windows starts at the last drive letter, so the colon before it separates.
    let colon = paths.rfind(":\\").max(paths.rfind(":/"))?;
    let separator = colon.checked_sub(2)?;
    if paths.as_bytes()[separator] != b':' {
        return None;
    }
    let (host, container) = (&paths[..separator], &paths[separator + 1..]);
    let good =
        !host.is_empty() && container.as_bytes()[0].is_ascii_alphabetic() && container.len() > 3;
    good.then_some((host, container))
}

/// Reads `FOLDER:PATH` or `VOLUME:PATH`, with `:ro` after it to make it read-only. A relative
/// folder starts at `base`, or at the current directory. A volume keeps its bare name. A path of
/// Linux alone is for a volume of this container only, with no name. In what a compose file says,
/// which has a `base`, the folder may still have to be made.
pub fn parse_folder(text: &str, base: Option<&Path>) -> Result<Folder, UsageError> {
    let (paths, read_only) = match text.strip_suffix(":ro") {
        Some(paths) => (paths, true),
        None => (text.strip_suffix(":rw").unwrap_or(text), false),
    };
    if paths.len() > 1 && paths.starts_with('/') && !paths.contains(':') {
        return Ok(Folder {
            host_path: String::new(),
            container_path: paths.into(),
            read_only,
        });
    }
    let (host, container) =
        split_paths(paths).ok_or_else(|| format!(r"not FOLDER:C:\PATH or FOLDER:/PATH: {text}"))?;
    let is_linux = container.starts_with('/');
    let host_path = if is_name(host) {
        host.into()
    } else {
        // One such as `/var/run/x` is of a computer with Linux, and is not to be made in Windows.
        let may_make = base.is_some() && (cfg!(unix) || !host.starts_with(['/', '\\']));
        let own = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        let own = std::env::var(own).unwrap_or_default();
        let joined = match (host.strip_prefix('~'), base) {
            (Some(rest), Some(_)) if rest.is_empty() || rest.starts_with(['/', '\\']) => {
                (own + rest).into()
            }
            _ => base.unwrap_or(Path::new("")).join(host),
        };
        let host = std::path::absolute(&joined).map_err(|e| format!("{host}: {e}"))?;
        // Linux can also have a single file.
        if !(host.is_dir() || is_linux && host.exists() || may_make && !host.exists()) {
            return Err(UsageError(format!("{}: not a folder", host.display())));
        }
        host.to_str()
            .ok_or_else(|| UsageError("the folder's name is not valid Unicode".into()))?
            .into()
    };
    Ok(Folder {
        host_path,
        container_path: if is_linux {
            container.into()
        } else {
            container.replace('/', "\\")
        },
        read_only,
    })
}

/// What `--mount` puts.
enum Mounted {
    Folder(Folder),
    /// An empty directory.
    Empty(String),
}

fn parse_mount(text: &str) -> Result<Mounted, UsageError> {
    let wrong = |why: &str| UsageError(format!("--mount {text}: {why}"));
    let (mut kind, mut source, mut target, mut end) = ("volume", "", "", "");
    for part in text.split(',') {
        match part.split_once('=').unwrap_or((part, "true")) {
            ("type", value) => kind = value,
            ("source" | "src", value) => source = value,
            ("target" | "dst" | "destination", value) => target = value,
            ("readonly" | "ro", "true" | "1") => end = ":ro",
            ("readonly" | "ro", _) => {}
            (name, _) => {
                eprintln!("silobox: --mount {name} is not supported and is ignored");
            }
        }
    }
    if target.is_empty() {
        return Err(wrong("it needs a target"));
    }
    let paths = match kind {
        "tmpfs" => return Ok(Mounted::Empty(parse_empty(target)?)),
        "volume" if source.is_empty() => format!("{target}{end}"),
        "volume" if !is_name(source) => return Err(wrong("not a name for a volume")),
        "bind" if source.is_empty() => return Err(wrong("it needs a source")),
        // Only a path tells a folder from a volume.
        "bind" if is_name(source) => format!(".\\{source}:{target}{end}"),
        "bind" | "volume" => format!("{source}:{target}{end}"),
        _ => return Err(wrong("that type is not supported")),
    };
    Ok(Mounted::Folder(parse_folder(&paths, None)?))
}

/// Reads what follows `--tmpfs`: a path, and options that do not matter here.
pub fn parse_empty(text: &str) -> Result<String, UsageError> {
    let path = text.split(':').next().unwrap_or(text);
    if path.starts_with('/') && !path.trim_matches('/').is_empty() {
        Ok(path.into())
    } else {
        Err(UsageError(format!("not a path of Linux: {text}")))
    }
}

/// Reads a size such as `512m` into MB. A plain number is bytes, as in Docker.
pub fn parse_memory(text: &str) -> Result<u64, UsageError> {
    parse_bytes(text)
        .ok()
        .map(|bytes| bytes >> 20)
        .filter(|&mb| mb > 0)
        .ok_or_else(|| UsageError(format!("not an amount of memory of at least 1m: {text}")))
}

/// Reads a size such as `512m`.
fn parse_bytes(text: &str) -> Result<u64, UsageError> {
    let lower = text.to_ascii_lowercase();
    let short = lower
        .strip_suffix("ib")
        .or(lower.strip_suffix('b'))
        .unwrap_or(&lower);
    let (number, unit) = match short.char_indices().next_back() {
        Some((i, 'k')) => (&short[..i], 1 << 10),
        Some((i, 'm')) => (&short[..i], 1 << 20),
        Some((i, 'g')) => (&short[..i], 1 << 30),
        _ => (short, 1),
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(unit))
        .filter(|&bytes| bytes > 0)
        .ok_or_else(|| UsageError(format!("not an amount of memory: {text}")))
}

/// Reads a number of processors into hundredths of a percent of those of this computer.
pub fn parse_processors(text: &str) -> Result<u32, UsageError> {
    let all = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
    text.parse::<f64>()
        .ok()
        .filter(|n| *n > 0.0 && *n <= all)
        .map(|n| ((n * 10_000.0 / all).round() as u32).max(1))
        .ok_or_else(|| UsageError(format!("not a number of processors up to {all}: {text}")))
}

/// Reads a restart policy.
pub fn parse_restart(text: &str) -> Result<Restart, UsageError> {
    Ok(match text.split_once(':') {
        None if text == "no" => Restart::No,
        // silobox has nothing that starts containers with Windows, so they mean the same.
        None if text == "always" || text == "unless-stopped" => Restart::Always,
        None if text == "on-failure" => Restart::OnFailure(None),
        Some(("on-failure", times)) => Restart::OnFailure(Some(
            times
                .parse()
                .map_err(|_| format!("not a number of times: {times}"))?,
        )),
        _ => return Err(UsageError(format!("unknown restart policy: {text}"))),
    })
}

/// Reads a moment into milliseconds since 1970. It can be how long ago, such as `10m`; seconds
/// since 1970; or a date such as `2026-12-25T10:30:00`, in universal time if it does not say.
pub fn parse_moment(text: &str) -> Result<u64, UsageError> {
    let wrong = || {
        UsageError(format!(
            "not a time such as 10m or 2026-12-25T10:30:00: {text}"
        ))
    };
    if let Ok(time) = parse_time(text)
        && !text.is_empty()
    {
        return Ok(milliseconds().saturating_sub(time / 1_000_000));
    }
    if let Ok(seconds) = text.parse::<f64>()
        && seconds >= 0.0
    {
        return Ok((seconds * 1000.0) as u64);
    }
    let (date, time) = text.split_once(['T', ' ']).unwrap_or((text, ""));
    let numbers = |text: &str, mark: char| -> Result<Vec<f64>, UsageError> {
        let all = text.split(mark).map(|n| n.parse().map_err(|_| wrong()));
        all.collect()
    };
    let [year, month, day] = numbers(date, '-')?[..] else {
        return Err(wrong());
    };
    // Up to here universal time, and after it how far from it that is.
    let end = time.find(['Z', '+', '-']).unwrap_or(time.len());
    let (time, zone) = time.split_at(end);
    let seconds = |text: &str| -> Result<f64, UsageError> {
        let parts = numbers(text, ':')?;
        if !(2..=3).contains(&parts.len()) {
            return Err(wrong());
        }
        let last = parts.get(2).unwrap_or(&0.0);
        Ok(parts[0] * 3600.0 + parts[1] * 60.0 + last)
    };
    let mut total = if time.is_empty() { 0.0 } else { seconds(time)? };
    total -= match zone.split_at_checked(1) {
        Some(("+", zone)) => seconds(zone)?,
        Some(("-", zone)) => -seconds(zone)?,
        _ => 0.0,
    };
    if !(1..=12).contains(&(month as u32)) || !(1..=31).contains(&(day as u32)) || year < 1970.0 {
        return Err(wrong());
    }
    // Years that start in March, so that the leap day is the last.
    let (year, month) = if month > 2.0 {
        (year as u64, month as u64 - 3)
    } else {
        (year as u64 - 1, month as u64 + 9)
    };
    let days = year * 365 + year / 4 - year / 100 + year / 400 + (month * 153 + 2) / 5 + day as u64;
    let days = days as f64 - 719_469.0;
    Ok(((days * 86_400.0 + total) * 1000.0).max(0.0) as u64)
}

/// Reads a time such as `1m30s` into nanoseconds.
pub fn parse_time(text: &str) -> Result<u64, UsageError> {
    let wrong = || UsageError(format!("not a time such as 30s: {text}"));
    let mut rest = text;
    let mut total = Duration::ZERO;
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .filter(|&i| i > 0)
            .ok_or_else(wrong)?;
        let number: u64 = rest[..digits].parse().map_err(|_| wrong())?;
        let end = rest[digits..]
            .find(|c: char| c.is_ascii_digit())
            .map_or(rest.len(), |i| digits + i);
        total += match &rest[digits..end] {
            "ms" => Duration::from_millis(number),
            "s" => Duration::from_secs(number),
            "m" => Duration::from_secs(number.checked_mul(60).ok_or_else(wrong)?),
            "h" => Duration::from_secs(number.checked_mul(3600).ok_or_else(wrong)?),
            _ => return Err(wrong()),
        };
        rest = &rest[end..];
    }
    u64::try_from(total.as_nanos()).map_err(|_| wrong())
}

/// Which graphics cards: `all`, how many, or `device=0,1`. Nothing for all of them.
pub fn parse_cards(text: &str) -> Result<Vec<u32>, UsageError> {
    let bad = || {
        UsageError(format!(
            "--gpus takes all, how many, or device=0,1, not {text}"
        ))
    };
    // Docker needs quotes in it when there is a comma.
    let text = text.trim_matches('"');
    if text == "all" {
        return Ok(Vec::new());
    }
    let cards: Vec<u32> = match text.strip_prefix("device=") {
        Some(list) => list
            .split(',')
            .map(|n| n.parse().map_err(|_| bad()))
            .collect::<Result<_, _>>()?,
        None => (0..text.parse().map_err(|_| bad())?).collect(),
    };
    if cards.is_empty() {
        return Err(bad());
    }
    Ok(cards)
}

#[cfg(test)]
mod tests {
    use silobox_engine_windows::Protocol;

    use super::*;

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(Into::into).collect()
    }

    #[test]
    fn moments_are_read() {
        for (text, milliseconds) in [
            ("2000-02-29", 951_782_400_000),
            ("2026-12-31T23:59:59Z", 1_798_761_599_000),
            ("2026-12-31T23:59:59.5", 1_798_761_599_500),
            ("2027-01-01T01:59:59+02:00", 1_798_761_599_000),
            ("1970-01-01", 0),
            ("12", 12_000),
        ] {
            assert_eq!(parse_moment(text).unwrap(), milliseconds, "{text}");
        }
        let ago = crate::log::milliseconds() - parse_moment("1m").unwrap();
        assert!((59_000..61_000).contains(&ago));
        for text in ["", "yesterday", "2026-13-01", "2026-12-25T10"] {
            assert!(parse_moment(text).is_err(), "{text}");
        }
    }

    #[test]
    fn options_end_at_the_image() {
        let line = args("-it -p 8080:80 -p53:53/udp --user=me image cmd -p x");
        let request = parse_run(&line).unwrap().request;
        assert!(request.interactive && request.terminal && request.settings.network);
        assert_eq!(request.settings.ports.len(), 2);
        assert_eq!(request.settings.ports[1].protocol, Protocol::Udp);
        assert_eq!(request.user.as_deref(), Some("me"));
        assert_eq!(request.image, "image");
        assert_eq!(request.arguments, args("cmd -p x"));
    }

    #[test]
    fn what_docker_has_is_understood() {
        let line = args(
            "-dit -l a=b --label c -h host --network lan --network-alias other --tmpfs /run:size=1m \
             --mount type=volume,source=data,target=/data,readonly --mount type=tmpfs,target=/tmp \
             -p 127.0.0.1:0:80 --init image",
        );
        let settings = parse_run(&line).unwrap().request.settings;
        assert_eq!(settings.labels["a"], "b");
        assert_eq!(settings.labels["c"], "");
        assert_eq!(settings.host_name, "host");
        assert_eq!(settings.networks, ["network/lan"]);
        assert_eq!(settings.aliases, ["other"]);
        assert_eq!(settings.empty, ["/run", "/tmp"]);
        let folder = &settings.resources.folders[0];
        assert_eq!(
            (&*folder.host_path, &*folder.container_path),
            ("data", "/data")
        );
        assert!(folder.read_only);
    }

    #[test]
    fn only_a_container_left_alone_is_kept() {
        let keep = |line: &str| parse_run(&args(line)).unwrap().request.keep;
        assert!(keep("-d image"));
        assert!(!keep("-d --rm image") && !keep("image") && !keep("--rm image"));
    }

    #[test]
    fn exec_leaves_the_command_alone() {
        let exec = parse_exec(&args("-i web cmd -i")).unwrap();
        assert!(exec.interactive && !exec.terminal);
        assert_eq!((&*exec.container, exec.command), ("web", args("cmd -i")));
        assert!(parse_exec(&args("web")).is_err());
    }

    #[test]
    fn build_needs_a_name_and_a_folder() {
        let build = parse_build(&args("-t x . --build-arg A=1 --no-cache")).unwrap();
        assert_eq!((&*build.name, build.context.to_str()), ("x", Some(".")));
        assert_eq!(build.arguments["A"], "1");
        assert!(build.no_cache);
        for bad in ["-t x", ".", "-t x . ."] {
            assert!(parse_build(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn simple_commands_take_options_anywhere() {
        let options = Options::parse(&args("a -f b -t 5"), &["-f"], &["-t"]).unwrap();
        assert!(options.has("-f"));
        assert_eq!(options.value("-t"), Some("5"));
        assert_eq!(options.names(1..=2).unwrap(), args("a b"));
        assert!(options.names(0..=1).is_err() && options.names(3..=3).is_err());
        assert!(Options::parse(&args("-x"), &["-f"], &[]).is_err());
        assert!(Options::parse(&args("--f=1"), &["--f"], &[]).is_err());
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn folders_and_files_go_where_they_are_told() {
        let base = Some(Path::new("/usr"));
        for (text, host, read_only) in [
            ("/usr/bin:/app", "/usr/bin", false),
            ("/etc/passwd:/app:ro", "/etc/passwd", true),
            ("./bin:/app", "/usr/bin", false),
            ("/not/there/yet:/app", "/not/there/yet", false),
            ("data:/app", "data", false),
        ] {
            let folder = parse_folder(text, base).unwrap();
            assert_eq!((&*folder.host_path, folder.read_only), (host, read_only));
            assert_eq!(folder.container_path, "/app");
        }
        for bad in ["/usr", "/usr:app", "/not/there:/app", ""] {
            let read = parse_folder(bad, None);
            assert!(read.is_err() || read.unwrap().host_path.is_empty(), "{bad}");
        }
    }

    #[test]
    #[cfg(windows)]
    fn folders_are_split_at_the_right_colon() {
        let folder = parse_folder(r"C:\Windows:C:\data:ro", None).unwrap();
        assert_eq!(folder.host_path, r"C:\Windows");
        assert_eq!(folder.container_path, r"C:\data");
        assert!(folder.read_only);
        // Relative to the current directory, or to another.
        let folder = parse_folder(r".\src:D:\a\b", None).unwrap();
        assert!(folder.host_path.ends_with(r"\src") && !folder.read_only);
        let base = Path::new(r"C:\Windows");
        let folder = parse_folder("./System32:C:/x/y", Some(base)).unwrap();
        assert_eq!(folder.host_path, r"C:\Windows\System32");
        assert_eq!(folder.container_path, r"C:\x\y");
        // A bare name is a volume.
        let folder = parse_folder(r"data:C:\data", None).unwrap();
        assert_eq!(folder.host_path, "data");
        for (text, host, container) in [
            ("data:/var/lib/x", "data", "/var/lib/x"),
            (r"C:\Windows:/app", r"C:\Windows", "/app"),
            ("C:/Windows:/app", r"C:\Windows", "/app"),
            ("/app/data", "", "/app/data"),
            (
                r"C:\Windows\win.ini:/etc/w",
                r"C:\Windows\win.ini",
                "/etc/w",
            ),
        ] {
            let folder = parse_folder(text, None).unwrap();
            assert_eq!(folder.host_path, host);
            assert_eq!(folder.container_path, container);
        }
        let here = parse_folder(".:/app", Some(base)).unwrap();
        assert_eq!(here.host_path, r"C:\Windows");
        assert!(parse_folder("./not yet:/app", Some(base)).is_ok());
        assert!(parse_folder("/var/run/docker.sock:/app", Some(base)).is_err());
        for bad in [
            "C:/Windows",
            "/",
            "a:/app",
            "data:/",
            r"C:\Windows",
            r"C:\Windows:data",
            r"C:\Windows:C:\",
            r":C:\data",
            r"C:\no such folder:C:\data",
            "",
        ] {
            assert!(parse_folder(bad, None).is_err(), "{bad}");
        }
    }

    #[test]
    fn amounts_are_read() {
        assert_eq!(parse_memory("512m").unwrap(), 512);
        assert_eq!(parse_memory("2GiB").unwrap(), 2048);
        assert_eq!(parse_memory("1048576").unwrap(), 1);
        assert_eq!(parse_time("1m30s").unwrap(), 90_000_000_000);
        assert_eq!(parse_time("500ms").unwrap(), 500_000_000);
        for bad in ["", "5", "s", "5x", "-1s", "99999999999999999999h"] {
            assert!(parse_time(bad).is_err() || bad.is_empty(), "{bad}");
            assert!(parse_memory(bad).is_err(), "{bad}");
        }
        let all = std::thread::available_parallelism().unwrap().get();
        assert_eq!(parse_processors(&all.to_string()).unwrap(), 10_000);
        assert!(parse_processors("0").is_err() && parse_processors("99999").is_err());
        assert_eq!(
            parse_restart("on-failure:3").unwrap(),
            Restart::OnFailure(Some(3))
        );
    }

    #[test]
    fn variables_are_read_from_a_file() {
        let mut variables = BTreeMap::new();
        add_variables(&mut variables, "\u{feff}A=1\r\n# no\n\nB=x=y\n").unwrap();
        assert_eq!(variables.len(), 2);
        assert_eq!(variables["B"], "x=y");
        assert!(add_variable(&mut variables, "=x").is_err());
    }

    #[test]
    fn graphics_cards_are_chosen() {
        assert!(parse_cards("all").unwrap().is_empty());
        assert_eq!(parse_cards("2").unwrap(), [0, 1]);
        assert_eq!(parse_cards("device=1").unwrap(), [1]);
        assert_eq!(parse_cards("\"device=0,2\"").unwrap(), [0, 2]);
    }

    #[test]
    fn wrong_options_are_refused() {
        for bad in [
            "-i",
            "-p",
            "-x image",
            "-p 80:81:x image",
            "-p 1:70000 image",
            "-p 1:1/x image",
            "--network host -p 1:1 image",
            "--gpus 0 image",
            "--gpus device=GPU-1 image",
            "--network none -p 1:1 image",
            "--network a --network none image",
            "--mount type=x,target=/a image",
            "--mount type=bind,target=/a image",
            "-d --rm --restart always image",
            "--name a/b image",
            "--add-host a:b image",
            "--add-host a&b:1.1.1.1 image",
            "--health-retries 3 image",
            "--rm=1 image",
        ] {
            assert!(parse_run(&args(bad)).is_err(), "{bad}");
        }
    }
}
