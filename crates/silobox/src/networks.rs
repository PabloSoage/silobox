//! The networks of the containers: which there are, who is in each, and who comes and goes.
//!
//! A network is there while some container has its name, and nobody has to make it before. What is written
//! down, in `networks/NAME.json`, is what somebody wanted to say of it: that it is internal.

use std::fs;
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use silobox_engine_linux::Near;

use crate::Failure;
use crate::container::Session;
use crate::control;
use crate::home::{Home, Os, is_attended, is_name, lock_container};
use crate::lan::{self, Card};
use crate::record::{Record, Settings};

/// How the names of networks start, for nobody to take them for that of a project of compose.
pub const NETWORK: &str = "network/";
/// The one that all have if they do not say another.
pub const DEFAULT: &str = "nat";

/// How the network that people call `name` is written down in the containers.
pub fn key(name: &str) -> String {
    match name {
        DEFAULT | "bridge" | "default" => DEFAULT.into(),
        name => format!("{NETWORK}{name}"),
    }
}

/// What people call it.
pub fn shown(key: &str) -> &str {
    key.strip_prefix(NETWORK).unwrap_or(key)
}

impl Settings {
    /// The networks where it is, if it has any.
    pub fn networks(&self) -> Vec<&str> {
        if !self.network || self.extra.same_network {
            Vec::new()
        } else if self.networks.is_empty() {
            // Older ones only had the group.
            vec![self.group.as_deref().unwrap_or(DEFAULT)]
        } else {
            self.networks.iter().map(String::as_str).collect()
        }
    }

    /// Those where the others can find it by its name.
    pub fn named_networks(&self) -> Vec<&str> {
        let mut all = self.networks();
        all.retain(|&n| n != DEFAULT);
        all
    }
}

/// What is written down of a network.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Definition {
    /// Whether it has no way out: neither to the internet nor to this computer.
    pub internal: bool,
    /// If it is the network of a card of this computer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card: Option<Card>,
}

/// What somebody wants of a container that is running.
#[derive(Debug, Serialize, Deserialize)]
struct Wanted {
    networks: Vec<String>,
    aliases: Vec<String>,
}

impl Home {
    fn definition_path(&self, name: &str) -> Result<PathBuf, Failure> {
        if !is_name(name) || matches!(name, "nat" | "none" | "bridge" | "default" | "host") {
            return Err(format!("not a name for a network: {name}").into());
        }
        Ok(self.root().join("networks").join(format!("{name}.json")))
    }

    /// What was said of the network that people call `name`, if anything was.
    pub fn network(&self, name: &str) -> Result<Option<Definition>, Failure> {
        let Ok(path) = self.definition_path(name) else {
            return Ok(None);
        };
        // One that cannot be read may be internal: it is not to be taken for an open one.
        match fs::read(&path) {
            Ok(text) => Ok(Some(
                serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", path.display()))?,
            )),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", path.display()).into()),
        }
    }

    /// The names of those that somebody has made.
    pub fn networks(&self) -> Result<Vec<String>, Failure> {
        let mut names = Vec::new();
        for entry in fs::read_dir(self.root().join("networks"))? {
            let name = entry?.file_name().into_string().unwrap_or_default();
            names.extend(name.strip_suffix(".json").map(String::from));
        }
        names.sort();
        Ok(names)
    }

    /// Writes down what a network is. Who is in one that changes has to have ended.
    pub fn define_network(&self, name: &str, wanted: &Definition) -> Result<(), Failure> {
        let path = self.definition_path(name)?;
        let _lock = self.lock()?;
        let now = self.network(name)?;
        if now.as_ref() == Some(wanted) {
            return Ok(());
        }
        if now.clone().unwrap_or_default() != *wanted {
            let key = key(name);
            let mut all = self.records()?.into_iter();
            let uses = |r: &Record| {
                r.settings.networks().contains(&key.as_str()) && is_attended(&self.container(&r.id))
            };
            if let Some(one) = all.find(uses) {
                let who = one.title();
                return Err(
                    format!("{who} is running in the network {name}: stop it first").into(),
                );
            }
        }
        let partial = path.with_extension("partial");
        fs::write(&partial, serde_json::to_vec(wanted)?)?;
        fs::rename(&partial, &path)?;
        if now.is_none() {
            self.tell("network", "create", name, []);
        }
        Ok(())
    }

    /// Whether some container has it.
    pub fn uses_network(&self, name: &str) -> Result<Option<Record>, Failure> {
        let key = key(name);
        let mut all = self.records()?.into_iter();
        Ok(all.find(|r| !r.is_leaving() && r.settings.networks().contains(&key.as_str())))
    }

    /// Forgets a network that no container has. Returns whether it was there.
    pub fn remove_network(&self, name: &str) -> Result<bool, Failure> {
        let _lock = self.lock()?;
        if let Some(record) = self.uses_network(name)? {
            return Err(format!("{name} is used by {}", record.title()).into());
        }
        let Ok(path) = self.definition_path(name) else {
            return Err(format!("{name} is always there").into());
        };
        #[cfg(target_os = "linux")]
        if let Some(card) = self.network(name)?.and_then(|n| n.card) {
            silobox_engine_linux::forget_vlan(&card.lan)?;
        }
        match fs::remove_file(path) {
            Ok(()) => {
                self.tell("network", "destroy", name, []);
                Ok(true)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// The card whose network a container is in, if it is in one. It is then the only one that it has.
    pub fn card_of(&self, settings: &Settings) -> Result<Option<Card>, Failure> {
        let networks = settings.networks();
        for key in &networks {
            let Some(card) = self.network(shown(key))?.and_then(|n| n.card) else {
                continue;
            };
            let name = shown(key);
            if networks.len() > 1 {
                return Err(format!("{name} is of a card, and does not go with others").into());
            }
            if let Some(why) = lan::refusal() {
                return Err(why.into());
            }
            return Ok(Some(card));
        }
        Ok(None)
    }

    /// Whether a container has no way out, as all its networks are internal.
    pub fn is_inside(&self, settings: &Settings) -> Result<bool, Failure> {
        let networks = settings.networks();
        for key in &networks {
            if !self.network(shown(key))?.is_some_and(|n| n.internal) {
                return Ok(false);
            }
        }
        Ok(!networks.is_empty())
    }

    /// Puts a container in one more network, where it also has these names.
    pub fn connect(&self, record: &Record, name: &str, more: &[String]) -> Result<(), Failure> {
        let key = key(name);
        if key != DEFAULT {
            self.definition_path(name)?;
        }
        let mut names = more.to_vec();
        if key != DEFAULT {
            names.extend(record.name.clone());
            names.push(record.id[..12].into());
        }
        self.change_networks(record, |networks| {
            if networks.contains(&key) {
                return Err(format!("{} is already in {name}", record.title()).into());
            }
            networks.push(key);
            Ok(names)
        })
    }

    /// Takes a container out of a network.
    pub fn disconnect(&self, record: &Record, name: &str) -> Result<(), Failure> {
        let key = key(name);
        self.change_networks(record, |networks| {
            if !networks.contains(&key) {
                return Err(format!("{} is not in {name}", record.title()).into());
            }
            if networks.len() == 1 {
                let why = "it is its only network; make it with --network none to have no one";
                return Err(why.into());
            }
            networks.retain(|n| *n != key);
            Ok(Vec::new())
        })
    }

    fn change_networks(
        &self,
        record: &Record,
        change: impl FnOnce(&mut Vec<String>) -> Result<Vec<String>, Failure>,
    ) -> Result<(), Failure> {
        if self.os() == Os::Windows {
            return Err("the network of a container of a Windows image cannot change".into());
        }
        let mut settings = record.settings.clone();
        let before = settings.networks().join(" ");
        settings.networks = settings.networks().into_iter().map(String::from).collect();
        if settings.networks.is_empty() {
            return Err(format!("{} has no network of its own", record.title()).into());
        }
        let was_inside = self.is_inside(&settings)?;
        let had_card = self.card_of(&settings)?;
        for name in change(&mut settings.networks)? {
            if !settings.aliases.contains(&name) {
                settings.aliases.push(name);
            }
        }
        if settings.extra.sandbox && !self.is_inside(&settings)? {
            let why = "--sandbox only goes with networks made with --internal";
            return Err(format!("{}: {why}", record.title()).into());
        }
        if self.card_of(&settings)? != had_card {
            let why = "the network of a card is only given when a container is made";
            return Err(format!("{}: {why}", record.title()).into());
        }
        let path = self.container(&record.id);
        let request = path.with_extension("networks");
        let wanted = Wanted {
            networks: settings.networks.clone(),
            aliases: settings.aliases.clone(),
        };
        // As with its name: whoever looks after it has the record.
        for n in 0..500 {
            if let Ok(_mine) = lock_container(&path) {
                let _ = fs::remove_file(&request);
                let mut record = Record::load(&path)?.ok_or("no such container")?;
                record.settings.networks = wanted.networks;
                record.settings.aliases = wanted.aliases;
                record.save(&path)?;
                return Ok(());
            }
            if self.is_inside(&settings)? != was_inside {
                let title = record.title();
                let why = "this opens or closes its way out, which is only done when it starts";
                return Err(format!("{title} is running: {why}; stop it first").into());
            }
            if !request.exists() {
                if n > 0 && self.find(&record.id)?.settings.networks == wanted.networks {
                    // Those that lose it have to know it too.
                    self.tell_networks(&record.id, &before);
                    self.tell_networks(&record.id, &wanted.networks.join(" "));
                    return Ok(());
                }
                let partial = path.with_extension("networks.partial");
                fs::write(&partial, serde_json::to_vec(&wanted)?)?;
                fs::rename(&partial, &request)?;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = fs::remove_file(&request);
        Err(format!("{} does not answer", record.title()).into())
    }

    /// Tells all those of some networks to look again at who is there.
    fn tell_networks(&self, except: &str, networks: &str) {
        let networks: Vec<_> = networks.split(' ').collect();
        for record in self.others(except, &networks).unwrap_or_default() {
            if !record.state.paused {
                control::tell_names(&record.id);
            }
        }
    }

    /// The containers that are up and share some of these networks, but one.
    pub fn others(&self, except: &str, networks: &[&str]) -> Result<Vec<Record>, Failure> {
        let mut all = self.records()?;
        all.retain(|r| {
            r.id != except
                && r.state.address.is_some()
                && r.settings.networks().iter().any(|n| networks.contains(n))
                // What was left by one that was killed is not there, and another may have its address.
                && is_attended(&self.container(&r.id))
        });
        Ok(all)
    }
}

/// Who is around a container: names with their addresses, and which addresses are for it.
pub type Around = (Vec<(String, String)>, Option<Vec<Near>>);

impl Session<'_> {
    /// Looks at who shares its networks.
    pub fn around(&self) -> Result<Around, Failure> {
        let record = self.record().clone();
        let settings = &record.settings;
        let mut hosts = settings.hosts.clone();
        let mut networks = settings.networks();
        // Both ends have to choose the same one if they share more than one.
        networks.sort_unstable();
        if networks.is_empty() || networks == [DEFAULT] {
            hosts.sort();
            return Ok((hosts, None));
        }
        let mut near = Vec::new();
        for other in self.home.others(&record.id, &networks)? {
            let theirs = other.settings.networks();
            let mut shared = networks.iter().filter(|n| theirs.contains(n)).peekable();
            let Some(address) = &other.state.address else {
                continue;
            };
            if let (Some(first), Ok(ip)) = (shared.peek(), address.parse::<Ipv4Addr>()) {
                near.push((ip, first.to_string()));
            }
            if shared.any(|&n| n != DEFAULT) {
                let names = other.settings.aliases.iter();
                hosts.extend(names.map(|name| (name.clone(), address.clone())));
            }
        }
        // It may be not written down yet the first time.
        if let Some(own) = &record.state.address
            && !settings.named_networks().is_empty()
        {
            hosts.extend(settings.aliases.iter().map(|n| (n.clone(), own.clone())));
        }
        hosts.sort();
        hosts.dedup();
        near.sort();
        Ok((hosts, Some(near)))
    }

    /// Takes what somebody wants of its networks while it runs, and says whether there was anything.
    pub fn take_networks(&self) -> bool {
        let Ok(text) = fs::read(self.path.with_extension("networks")) else {
            return false;
        };
        let Ok(wanted) = serde_json::from_slice::<Wanted>(&text) else {
            return false;
        };
        let mut record = self.record();
        record.settings.networks = wanted.networks;
        record.settings.aliases = wanted.aliases;
        true
    }

    /// Writes down what [`Self::take_networks`] took, once it is so.
    pub fn networks_are_done(&self) {
        if self.record().save(&self.path).is_ok() {
            let _ = fs::remove_file(self.path.with_extension("networks"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_container_is_in_the_networks_that_it_says() {
        let mut settings = Settings::default();
        assert!(settings.networks().is_empty());
        settings.network = true;
        assert_eq!(settings.networks(), [DEFAULT]);
        settings.group = Some("shop".into());
        assert_eq!(settings.networks(), ["shop"]);
        settings.networks = vec![key("nat"), key("lan")];
        assert_eq!(settings.networks(), ["nat", "network/lan"]);
        assert_eq!(settings.named_networks(), ["network/lan"]);
        assert_eq!(shown("network/lan"), "lan");
        settings.extra.same_network = true;
        assert!(settings.networks().is_empty());
    }
}
