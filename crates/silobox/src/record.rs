//! What silobox writes down about each container, so that every silobox knows about all of them.
//!
//! A container called `ID` is the directory `containers/ID`, its writable layer, and beside it:
//! `ID.json`, this record; `ID.lock`, there while a silobox looks after it; `ID.log`, its
//! output if it runs in the background; `ID.stop`, a request to stop it; `ID.name`,
//! another one to call it something else; and `ID.networks`, one to put it in others.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use silobox_engine_linux::Extra;
use silobox_engine_windows::{Port, ProcessSpec, Resources};
use silobox_oci::Healthcheck;

use crate::Failure;
use crate::linux::Linux;

/// What to do when the program of a container ends by itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Restart {
    /// Nothing.
    #[default]
    No,
    /// Start it again if it failed, at most so many times if there is a number.
    OnFailure(Option<u32>),
    /// Start it again.
    Always,
}

/// How a container is made. It does not change afterwards.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Name of the computer the container believes it is.
    pub host_name: String,
    /// What it may use of the host.
    pub resources: Resources,
    /// Whether it has network.
    pub network: bool,
    /// Its published ports.
    pub ports: Vec<Port>,
    /// What to do when its program ends.
    pub restart: Restart,
    /// How to know whether its program is well.
    pub health: Option<Healthcheck>,
    /// The project of compose that it is of.
    pub group: Option<String>,
    /// The networks where it is. Nothing for the one that all have by default.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    /// The address that it has to have.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<Ipv4Addr>,
    /// Names the group knows it by.
    pub aliases: Vec<String>,
    /// Free text for people and tools: that of the image, and its own.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// Directories that are empty each time it starts.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub empty: Vec<String>,
    /// More names, with their addresses.
    pub hosts: Vec<(String, String)>,
    /// The signal that asks its program to end, instead of the one of the image.
    pub stop_signal: Option<String>,
    /// Seconds that it has to end by itself, if they are not the usual ones.
    pub stop_seconds: Option<u64>,
    /// Whether it has a screen of its own, that is there also when nobody looks.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub screen: bool,
    /// What only Linux itself can do.
    #[serde(skip_serializing_if = "is_usual")]
    pub extra: Extra,
}

fn is_usual(extra: &Extra) -> bool {
    *extra == Extra::default()
}

/// Where a container is in its life.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// It has not started yet.
    #[default]
    Created,
    /// Its program is running.
    Running,
    /// Its program ended and will be started again.
    Restarting,
    /// Its program ended.
    Exited,
}

impl Status {
    /// The word for people.
    pub fn name(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Running => "running",
            Self::Restarting => "restarting",
            Self::Exited => "exited",
        }
    }
}

/// What the health checks say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Health {
    /// Nothing yet.
    Starting,
    /// The last one went well.
    Healthy,
    /// Several in a row went wrong.
    Unhealthy,
}

impl Health {
    /// The word for people.
    pub fn name(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Healthy => "healthy",
            Self::Unhealthy => "unhealthy",
        }
    }
}

/// What changes in a container's life. Times are seconds since 1970.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Where it is.
    pub status: Status,
    /// Process number of its program.
    pub pid: Option<u32>,
    /// When its program last started.
    pub started: Option<u64>,
    /// When it last ended.
    pub finished: Option<u64>,
    /// Its exit code.
    pub exit_code: Option<u32>,
    /// Times it was started again.
    pub restarts: u32,
    /// How many of them came soon after the one before.
    pub quick: u32,
    /// What the health checks say, if there are any.
    pub health: Option<Health>,
    /// Its programs are stopped where they were.
    pub paused: bool,
    /// Whether it began with its volumes for itself, and so has to be told when they are not.
    pub alone: bool,
    /// Its address in the network.
    pub address: Option<String>,
    /// Why silobox could not run it.
    pub error: Option<String>,
}

/// Everything about a container.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    /// 32 hexadecimal digits.
    pub id: String,
    /// Its name, if it was given one.
    pub name: Option<String>,
    /// The image it was made from.
    pub image: String,
    /// When it was made, in seconds since 1970.
    pub created: u64,
    /// What a compose file made it from, to know whether that has changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipe: Option<String>,
    /// Whether it stays when its program ends.
    pub keep: bool,
    /// Directories of the layers of the image, nearest first.
    pub layers: Vec<PathBuf>,
    /// Its program.
    pub process: ProcessSpec,
    /// Set if it is of a Linux image.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linux: Option<Linux>,
    /// How it was made.
    pub settings: Settings,
    /// How it is.
    pub state: State,
}

impl Record {
    /// Its name, or the start of its identifier.
    pub fn title(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.id[..12])
    }

    /// Whether one of these is its name, or how its identifier starts.
    pub fn is_one_of(&self, names: &[String]) -> bool {
        names.iter().any(|name| {
            self.name.as_ref() == Some(name) || !name.is_empty() && self.id.starts_with(name)
        })
    }

    /// Whether it has ended and is about to be deleted, so its name and volumes are free.
    pub fn is_leaving(&self) -> bool {
        !self.keep && self.state.status == Status::Exited
    }

    /// Writes it beside the container in `path`, all at once.
    pub fn save(&self, path: &Path) -> Result<(), Failure> {
        let partial = path.with_extension("json.partial");
        fs::write(&partial, serde_json::to_vec_pretty(self)?)?;
        // Whoever is reading the old one is done in a moment.
        retry(|| fs::rename(&partial, path.with_extension("json")))?;
        Ok(())
    }

    /// Reads that of the container in `path`; `None` if there is none.
    pub fn load(path: &Path) -> Result<Option<Self>, Failure> {
        match retry(|| fs::read(path.with_extension("json"))) {
            Ok(text) => {
                let record: Self = serde_json::from_slice(&text)?;
                if record.id.len() != 32 || !record.id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("{}: damaged", path.display()).into());
                }
                Ok(Some(record))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

/// Repeats what may clash with another silobox for an instant.
fn retry<T>(f: impl Fn() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..50 {
        match f() {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                std::thread::sleep(Duration::from_millis(5));
            }
            result => return result,
        }
    }
    f()
}

/// Seconds since 1970.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_saved_is_read() {
        let path = std::env::temp_dir().join(format!("silobox-record-{}", std::process::id()));
        assert!(Record::load(&path).unwrap().is_none());
        let mut record = Record {
            id: "0123456789abcdef0123456789abcdef".into(),
            settings: Settings {
                restart: Restart::OnFailure(Some(3)),
                ..Settings::default()
            },
            ..Record::default()
        };
        assert_eq!(record.title(), "0123456789ab");
        record.name = Some("web".into());
        assert_eq!(record.title(), "web");
        record.save(&path).unwrap();
        record.save(&path).unwrap();
        assert_eq!(Record::load(&path).unwrap(), Some(record));
        fs::remove_file(path.with_extension("json")).unwrap();
    }
}
