//! What only Linux itself can give to a container, or take from it.

use std::path::PathBuf;

use crate::way::{Proxy, Rule, Way};
use serde::{Deserialize, Serialize};

/// The names of the rights that the root of Linux is made of, by their number.
const RIGHTS: [&str; 41] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "FOWNER",
    "FSETID",
    "KILL",
    "SETGID",
    "SETUID",
    "SETPCAP",
    "LINUX_IMMUTABLE",
    "NET_BIND_SERVICE",
    "NET_BROADCAST",
    "NET_ADMIN",
    "NET_RAW",
    "IPC_LOCK",
    "IPC_OWNER",
    "SYS_MODULE",
    "SYS_RAWIO",
    "SYS_CHROOT",
    "SYS_PTRACE",
    "SYS_PACCT",
    "SYS_ADMIN",
    "SYS_BOOT",
    "SYS_NICE",
    "SYS_RESOURCE",
    "SYS_TIME",
    "SYS_TTY_CONFIG",
    "MKNOD",
    "LEASE",
    "AUDIT_WRITE",
    "AUDIT_CONTROL",
    "SETFCAP",
    "MAC_OVERRIDE",
    "MAC_ADMIN",
    "SYSLOG",
    "WAKE_ALARM",
    "BLOCK_SUSPEND",
    "AUDIT_READ",
    "PERFMON",
    "BPF",
    "CHECKPOINT_RESTORE",
];

/// The ones that a container has, which are those of Docker: `CHOWN`, `DAC_OVERRIDE`, `FOWNER`,
/// `FSETID`, `KILL`, `SETGID`, `SETUID`, `SETPCAP`, `NET_BIND_SERVICE`, `NET_RAW`, `SYS_CHROOT`,
/// `MKNOD`, `AUDIT_WRITE` and `SETFCAP`.
const USUAL: u64 = 0xa804_25fb;
/// `SYS_ADMIN`, that among other things may mount.
pub const MOUNTS: u64 = 1 << 21;
const ALL: u64 = (1 << RIGHTS.len()) - 1;

/// The names of the limits of a process, by their number.
const LIMITS: [&str; 16] = [
    "cpu",
    "fsize",
    "data",
    "stack",
    "core",
    "rss",
    "nproc",
    "nofile",
    "memlock",
    "as",
    "locks",
    "sigpending",
    "msgqueue",
    "nice",
    "rtprio",
    "rttime",
];

/// The rights that a name is: one of them, or all.
pub fn rights(name: &str) -> Option<u64> {
    let name = name.to_ascii_uppercase();
    let name = name.strip_prefix("CAP_").unwrap_or(&name);
    if name == "ALL" {
        return Some(ALL);
    }
    let place = RIGHTS.iter().position(|r| *r == name)?;
    Some(1 << place)
}

/// The number of the limit with this name.
pub fn limit(name: &str) -> Option<u32> {
    let place = LIMITS.iter().position(|l| *l == name)?;
    Some(place as u32)
}

/// Who runs a container that is one more program of theirs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Mine {
    /// Their number.
    pub user: u32,
    /// The one of their group.
    pub group: u32,
    /// How they are called.
    pub name: String,
    /// Their folder.
    pub home: String,
}

/// What a container has apart from the usual.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Extra {
    /// Rights that its root also has.
    pub add: Vec<String>,
    /// Rights that it does not have.
    pub drop: Vec<String>,
    /// Whether it can do all that silobox can.
    pub privileged: bool,
    /// Whether its files cannot be changed, apart from the folders put in it.
    pub read_only: bool,
    /// The most that can be in `/dev/shm`, in bytes.
    pub shared: Option<u64>,
    /// The most processes that it can have.
    pub processes: Option<u64>,
    /// The number of a limit of each process, how much, and up to where they can raise it.
    pub limits: Vec<(u32, u64, u64)>,
    /// Whether another program goes first, that takes care of those that nobody waits for.
    pub first: bool,
    /// Devices of the computer, and where they go.
    pub devices: Vec<(PathBuf, String)>,
    /// Which devices of USB it gets, as [`crate::UsbWanted`] reads them.
    pub usb: Vec<String>,
    /// Whether those can only be asked and read: nothing that changes them, or that is not known.
    pub usb_only_read: bool,
    /// What else of the computer it gets, such as `gpio` or `fpga=0`.
    pub hardware: Vec<String>,
    /// Folders of `/sys` that it can change. They are found out at each start.
    pub knobs: Vec<PathBuf>,
    /// Whether it can ask Linux for anything.
    pub unfiltered: bool,
    /// Whether no program can have more rights than who starts it.
    pub settled: bool,
    /// Settings of Linux that are only for it.
    pub settings: Vec<(String, String)>,
    /// More groups for its user.
    pub groups: Vec<String>,
    /// The processors that it uses. Nothing for all.
    pub processors: Vec<u32>,
    /// The most memory that it may have in the disk, in bytes, apart from the other.
    pub swap: Option<u64>,
    /// Who it asks for names.
    pub names: Vec<String>,
    /// Where it looks for names that are not whole, instead of where this computer does.
    pub search: Vec<String>,
    /// How it looks for them, as in `/etc/resolv.conf`.
    pub looks: Vec<String>,
    /// What is said of some names, as [`crate::way::Rule`] reads it.
    pub rules: Vec<String>,
    /// The proxy that it goes out by without knowing it, as [`crate::way::Proxy`] reads it.
    pub proxy: Option<String>,
    /// Where that one is. It is found out at each start.
    pub proxy_at: Option<std::net::SocketAddr>,
    /// Names, addresses and networks that do not go by it.
    pub direct: Vec<String>,
    /// Whether it has the network of the computer, and not one of its own.
    pub same_network: bool,
    /// Whether it is closed as much as it can be.
    pub sandbox: bool,
    /// Whether its programs do not reach the kernel of the computer. In the systems where that is always so
    /// it changes nothing.
    pub isolated: bool,
    /// Whether it has a kernel of its own, in a small machine.
    pub machine: bool,
    /// Whether that kernel does without what keeps programs from guessing its memory by how long the processor takes.
    pub unmitigated: bool,
    /// Whether it cannot come to what only listens inside the computer.
    pub no_host: bool,
    /// Where to tell, when it ends, what its programs did with their time.
    pub profile: Option<PathBuf>,
    /// Where to tell all that it does with the network, the devices and the files of the computer.
    pub audit: Option<PathBuf>,
    /// Who its programs are, if they are who runs it and not a root of its own.
    pub mine: Option<Mine>,
}

impl Extra {
    /// Whether something stands between it and the outside: rules for names, or a proxy.
    pub fn is_led(&self) -> bool {
        !self.rules.is_empty() || self.proxy.is_some()
    }

    /// The text of `/etc/resolv.conf`, with what has been said of how names are looked for.
    pub fn resolver(&self, text: &str) -> String {
        let has = [("search", &self.search), ("options", &self.looks)];
        let mut out = String::new();
        for line in text.lines() {
            let first = line.split_whitespace().next().unwrap_or_default();
            if !has
                .iter()
                .any(|(name, all)| *name == first && !all.is_empty())
            {
                out += &format!("{line}\n");
            }
        }
        for (name, all) in has {
            // A point alone is nowhere.
            let all: Vec<_> = all
                .iter()
                .map(String::as_str)
                .filter(|s| *s != ".")
                .collect();
            if !all.is_empty() {
                out += &format!("{name} {}\n", all.join(" "));
            }
        }
        out
    }

    /// What it is told about names, and by where it goes out.
    pub fn way(&self) -> Result<Way, String> {
        let rules = self.rules.iter().map(|r| Rule::parse(r));
        let rules = rules.collect::<Result<_, _>>()?;
        let proxy = self.proxy.as_deref().map(Proxy::parse).transpose()?;
        Ok(Way::new(rules, proxy, &self.direct))
    }

    /// The rights that its root has.
    pub fn rights(&self) -> u64 {
        if self.sandbox {
            return 0;
        }
        if self.privileged {
            return ALL;
        }
        let sum = |all: &[String]| all.iter().filter_map(|r| rights(r)).fold(0, |a, b| a | b);
        // What is said of one alone wins over what is said of all.
        let (added, dropped) = (sum(&self.add), sum(&self.drop));
        let added = if added == ALL { ALL & !dropped } else { added };
        let base = if dropped == ALL { 0 } else { USUAL & !dropped };
        base | added
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_are_added_and_dropped() {
        let extra = |add: &[&str], drop: &[&str]| Extra {
            add: add.iter().map(|&r| r.into()).collect(),
            drop: drop.iter().map(|&r| r.into()).collect(),
            ..Extra::default()
        };
        assert_eq!(extra(&[], &[]).rights(), USUAL);
        assert_eq!(extra(&["net_admin"], &["ALL"]).rights(), 1 << 12);
        assert_eq!(extra(&["ALL"], &["CAP_CHOWN"]).rights(), ALL & !1);
        assert_eq!(extra(&[], &["CHOWN"]).rights(), USUAL & !1);
        assert_eq!(rights("NOTHING"), None);
        assert_eq!(limit("nofile"), Some(7));
    }
}
