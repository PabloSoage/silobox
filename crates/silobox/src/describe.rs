//! Containers and images as Docker describes them, for `inspect` and `--format`: what reads one
//! can read the other.

use serde_json::{Value, json};
use silobox_engine_windows::Protocol;

use crate::Failure;
use crate::home::{Home, Os, is_attended};
use crate::log::utc;
use crate::manage::{size, span, status};
use crate::networks::{DEFAULT, shown};
use crate::record::{Record, Restart, Status, now};
use silobox_oci::Stored;

/// What Docker says when there is no time.
const NEVER: &str = "0001-01-01T00:00:00Z";

/// The parts of the name of an image: without the version, and the version.
fn split(name: &str) -> (&str, &str) {
    let short = name.strip_prefix("docker.io/library/");
    let short = short.or(name.strip_prefix("docker.io/")).unwrap_or(name);
    match short.rsplit_once(':') {
        Some((repository, tag)) if !tag.contains('/') => (repository, tag),
        _ => (short, "latest"),
    }
}

/// Where a container really is: its silobox may have been killed.
fn state_of(home: &Home, record: &Record) -> Status {
    let attended = is_attended(&home.container(&record.id));
    match record.state.status {
        Status::Running | Status::Restarting if !attended => Status::Exited,
        status => status,
    }
}

/// The same in a word, as Docker does.
pub fn state_name(home: &Home, record: &Record) -> &'static str {
    match state_of(home, record) {
        Status::Running if record.state.paused => "paused",
        status => status.name(),
    }
}

/// Everything about a container.
pub fn container(home: &Home, record: &Record) -> Value {
    let (settings, state) = (&record.settings, &record.state);
    let now_is = state_of(home, record);
    let time = |t: Option<u64>| t.map_or(NEVER.into(), |t| utc(t * 1000));
    let mut ports = json!({});
    for port in &settings.ports {
        let protocol = match port.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        };
        let inside = &mut ports[format!("{}/{protocol}", port.container)];
        let address = port.address.map_or("0.0.0.0".into(), |a| a.to_string());
        let place = json!({"HostIp": address, "HostPort": port.host.to_string()});
        match inside.as_array_mut() {
            Some(all) => all.push(place),
            None => *inside = json!([place]),
        }
    }
    let address = state.address.clone().unwrap_or_default();
    let (network, networks) = if settings.network {
        let mut all = json!({});
        for key in settings.networks() {
            all[shown(key)] = json!({"IPAddress": address, "Aliases": settings.aliases});
        }
        ("nat", all)
    } else {
        ("none", json!({}))
    };
    let arguments = match &record.linux {
        Some(linux) => linux.arguments.clone(),
        None => vec![record.process.command_line.clone()],
    };
    let environment = match &record.linux {
        Some(linux) => linux.environment.clone(),
        None => {
            let all = record.process.environment.iter();
            all.map(|(n, v)| format!("{n}={v}")).collect()
        }
    };
    let (policy, times) = match settings.restart {
        Restart::No => ("no", 0),
        Restart::Always => ("always", 0),
        Restart::OnFailure(times) => ("on-failure", times.unwrap_or(0)),
    };
    let mounts: Vec<_> = settings
        .resources
        .folders
        .iter()
        .map(|folder| {
            let path = std::path::Path::new(&folder.host_path);
            let is_volume = home.is_volume(path);
            let name = path.file_name().filter(|_| is_volume);
            json!({
                "Type": if is_volume { "volume" } else { "bind" },
                "Name": name.unwrap_or_default().to_string_lossy(),
                "Source": folder.host_path,
                "Destination": folder.container_path,
                "RW": !folder.read_only,
            })
        })
        .collect();
    let processors = std::thread::available_parallelism().map_or(1, |n| n.get()) as u64;
    let nanos = |rate: u32| u64::from(rate) * processors * 100_000;
    let mut value = json!({
        "Id": record.id,
        "Name": format!("/{}", record.name.as_deref().unwrap_or_default()),
        "Created": utc(record.created * 1000),
        "Path": arguments.first(),
        "Args": arguments.get(1..),
        "Image": record.image,
        "Platform": home.os().name(),
        "RestartCount": state.restarts,
        "State": {
            "Status": state_name(home, record),
            "Running": now_is == Status::Running,
            "Restarting": now_is == Status::Restarting,
            "Paused": now_is == Status::Running && state.paused,
            "Pid": state.pid.filter(|_| now_is == Status::Running).unwrap_or(0),
            "ExitCode": state.exit_code.unwrap_or(0),
            "Error": state.error.as_deref().unwrap_or_default(),
            "StartedAt": time(state.started),
            "FinishedAt": time(state.finished),
        },
        "Config": {
            "Image": record.image,
            "Hostname": settings.host_name,
            "User": record.process.user,
            "WorkingDir": record.process.working_directory,
            "Env": environment,
            "Cmd": arguments,
            "Tty": record.process.emulate_console,
            "OpenStdin": record.process.create_std_in_pipe,
            "Healthcheck": settings.health,
            "Labels": settings.labels,
            "StopSignal": settings.stop_signal,
            "StopTimeout": settings.stop_seconds,
        },
        "HostConfig": {
            "NetworkMode": network,
            "AutoRemove": !record.keep,
            "Memory": settings.resources.memory_mb.map_or(0, |mb| mb << 20),
            "NanoCpus": settings.resources.processor.map_or(0, nanos),
            "RestartPolicy": {"Name": policy, "MaximumRetryCount": times},
        },
        "Mounts": mounts,
        "NetworkSettings": {
            "IPAddress": address,
            "Ports": ports,
            "Networks": networks,
        },
    });
    if let Some(health) = state.health.filter(|_| now_is == Status::Running) {
        value["State"]["Health"] = json!({"Status": health.name()});
    }
    value
}

/// A container in a line of `ps`.
pub fn row(home: &Home, record: &Record) -> Value {
    let attended = is_attended(&home.container(&record.id));
    let ports: Vec<_> = record
        .settings
        .ports
        .iter()
        .map(ToString::to_string)
        .collect();
    let folders = record.settings.resources.folders.iter();
    let mounts: Vec<_> = folders.map(|f| f.host_path.clone()).collect();
    let labels = record.settings.labels.iter();
    let labels: Vec<_> = labels.map(|(n, v)| format!("{n}={v}")).collect();
    json!({
        "ID": record.id[..12],
        "Names": record.name.as_deref().unwrap_or_default(),
        "Image": record.image,
        "Command": record.process.command_line,
        "CreatedAt": utc(record.created * 1000),
        "RunningFor": format!("{} ago", span(now().saturating_sub(record.created))),
        "Status": status(record, attended, now()),
        "State": state_name(home, record),
        "Ports": ports.join(", "),
        "Mounts": mounts.join(","),
        "Labels": labels.join(","),
    })
}

/// An image in a line of `images`.
pub fn image_row(os: Os, stored: &Stored) -> Value {
    let (repository, tag) = split(&stored.name);
    let manifest = &stored.image.manifest;
    let since = stored.since.duration_since(std::time::UNIX_EPOCH);
    let since = since.map_or(0, |d| d.as_secs());
    json!({
        "Repository": repository,
        "Tag": tag,
        "ID": manifest.config.digest.hex()[..12],
        "Platform": os.name(),
        "CreatedAt": utc(since * 1000),
        "CreatedSince": format!("{} ago", span(now().saturating_sub(since))),
        "Size": size(manifest.layers.iter().map(|l| l.size).sum()),
    })
}

/// Everything about a volume.
pub fn volume(home: &Home, name: &str) -> Result<Value, Failure> {
    let path = home.existing_volume(name)?;
    let settings = home.volume_settings(name)?;
    let facts = path.metadata()?;
    // Not all systems keep when something was made.
    let made = facts.created().or_else(|_| facts.modified())?;
    let made = made.duration_since(std::time::UNIX_EPOCH);
    Ok(json!({
        "Name": name,
        "Driver": "local",
        "Mountpoint": settings.device.as_ref().unwrap_or(&path),
        "CreatedAt": utc(made.map_or(0, |d| d.as_millis() as u64)),
        "Labels": settings.labels,
        "Options": settings.options(),
        "Scope": "local",
    }))
}

/// Everything about a network, which is there while some container has it.
pub fn network(homes: &[Home], name: &str) -> Result<Value, Failure> {
    let mut containers = json!({});
    let mut is_there = matches!(name, DEFAULT | "none");
    let mut is_internal = false;
    let mut card = None;
    for home in homes {
        if let Some(definition) = home.network(name)? {
            is_there = true;
            is_internal |= definition.internal;
            card = card.or(definition.card);
        }
        for record in home.records()? {
            let is_in = match name {
                "none" => !record.settings.network,
                name => record.settings.networks().iter().any(|n| shown(n) == name),
            };
            if !is_in {
                continue;
            }
            is_there = true;
            if state_of(home, &record) == Status::Running {
                containers[&record.id] = json!({
                    "Name": record.title(),
                    "IPv4Address": record.state.address,
                });
            }
        }
    }
    if !is_there {
        return Err(format!("no such network: {name}").into());
    }
    let mut all = json!({
        "Name": name,
        "Driver": if name == "none" { "null" } else { "nat" },
        "Scope": "local",
        "Internal": is_internal,
        "Containers": containers,
    });
    if let Some(card) = card {
        let lan = card.lan;
        let vlan = lan.vlan.map_or(String::new(), |v| format!(".{v}"));
        all["Driver"] = json!(if lan.shares_address {
            "ipvlan"
        } else {
            "macvlan"
        });
        all["Options"] = json!({"parent": format!("{}{vlan}", lan.parent)});
        all["IPAM"] = json!({"Config": [{
            "Subnet": format!("{}/{}", card.subnet, lan.bits),
            "IPRange": format!("{}/{}", card.range.0, card.range.1),
            "Gateway": lan.gateway,
        }]});
    }
    Ok(all)
}

/// Everything about an image.
pub fn image(home: &Home, name: &str) -> Result<Value, Failure> {
    let reference = name.parse()?;
    let store = home.store()?;
    let image = store.image(&reference)?;
    let image = image.ok_or_else(|| format!("no such image: {reference}"))?;
    let digest = &image.manifest.config.digest;
    let document: Value = serde_json::from_slice(&std::fs::read(store.path(digest))?)?;
    let full = reference.to_string();
    let (short, tag) = split(&full);
    Ok(json!({
        "Id": format!("sha256:{}", digest.hex()),
        "RepoTags": [format!("{short}:{tag}")],
        "Created": document["created"],
        "Architecture": document["architecture"],
        "Os": document["os"],
        "OsVersion": document["os.version"],
        "Size": image.manifest.layers.iter().map(|l| l.size).sum::<u64>(),
        "Config": document["config"],
        "RootFS": {"Type": "layers", "Layers": document["rootfs"]["diff_ids"]},
        "History": document["history"],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_images_are_short() {
        for (name, short) in [
            ("docker.io/library/nginx:1.29", ("nginx", "1.29")),
            ("docker.io/a/b:c", ("a/b", "c")),
            ("localhost:5000/x", ("localhost:5000/x", "latest")),
            ("ghcr.io/a/b:v1", ("ghcr.io/a/b", "v1")),
        ] {
            assert_eq!(split(name), short);
        }
    }
}
