//! What there is to know of a computer with Linux.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustix::process::getuid;

use crate::{Check, Verdict};

/// Where silobox leaves what is only for while the computer is on. Nobody else can enter.
pub fn runtime() -> io::Result<PathBuf> {
    let user = outer_user();
    let folder = match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(base) if user != 0 && Path::new(&base).is_dir() => Path::new(&base).join("silobox"),
        _ if user == 0 => "/run/silobox".into(),
        // Android has nowhere for all.
        _ if cfg!(target_os = "android") => std::env::temp_dir().join(format!("silobox-{user}")),
        _ => format!("/tmp/silobox-{user}").into(),
    };
    match fs::DirBuilder::new().mode(0o700).create(&folder) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let found = fs::symlink_metadata(&folder)?;
    if !found.is_dir()
        || found.uid() != getuid().as_raw()
        || found.permissions().mode() & 0o077 != 0
    {
        let why = format!("{} is not only of this user", folder.display());
        return Err(io::Error::other(why));
    }
    Ok(folder)
}

/// The number of the user for the computer, as the engine may have made this process root of its
/// own users.
fn outer_user() -> u32 {
    let own = getuid().as_raw();
    let map = fs::read_to_string("/proc/self/uid_map").unwrap_or_default();
    let ranges = map.lines().filter_map(|line| {
        let mut numbers = line
            .split_whitespace()
            .filter_map(|n| n.parse::<u32>().ok());
        Some((numbers.next()?, numbers.next()?, numbers.next()?))
    });
    ranges
        .filter(|&(inside, _, count)| own >= inside && own - inside < count)
        .map(|(inside, outside, _)| outside + (own - inside))
        .next()
        .unwrap_or(own)
}

/// Whether it is the root of the computer who runs silobox.
pub fn is_root() -> bool {
    outer_user() == 0
}

/// A snapshot of the host.
#[derive(Debug, Clone)]
pub struct Host {
    /// The version of Linux.
    pub kernel: String,
    /// Whether containers are made without anything of the kernel, as in Android.
    pub plain: bool,
    /// Whether it is root who runs silobox.
    pub root: bool,
    /// Whether anybody can make namespaces of users, if Linux says so.
    pub user_namespaces: bool,
    /// Whether AppArmor takes from them all that they are for.
    pub apparmor: bool,
    /// Whether AppArmor knows silobox.
    pub known: bool,
    /// Whether the version of control groups is the second one.
    pub groups: bool,
    /// Whether they limit memory, which some computers turn off to have a little more.
    memory: bool,
    /// Whether the user has more numbers for the users of the containers.
    pub numbers: bool,
    /// The programs that are missing.
    pub missing: Vec<&'static str>,
    /// Where silobox is.
    pub program: PathBuf,
}

impl Host {
    /// Reads the machine.
    pub fn probe() -> Self {
        let read = |path: &str| {
            fs::read_to_string(path)
                .unwrap_or_default()
                .trim()
                .to_owned()
        };
        let user = outer_user();
        let name = std::env::var("USER").unwrap_or_default();
        let has = |path: &str| {
            let is_mine = |line: &str| {
                let owner = line.split(':').next().unwrap_or_default();
                owner == name || owner == user.to_string()
            };
            read(path).lines().any(is_mine)
        };
        let is_there = |program: &str| {
            let path = std::env::var_os("PATH").unwrap_or_default();
            let mut all = std::env::split_paths(&path).chain(["/usr/sbin".into(), "/sbin".into()]);
            all.any(|folder| folder.join(program).is_file())
        };
        let root = user == 0;
        let mut needed = vec!["pasta"];
        if !root {
            needed.extend(["newuidmap", "newgidmap"]);
        }
        needed.retain(|program| !is_there(program));
        // Android does not let it be read in `/proc`.
        let kernel = rustix::system::uname();
        let kernel = kernel.release().to_string_lossy().into_owned();
        Self {
            plain: cfg!(target_os = "android")
                || std::env::var_os("SILOBOX_PLAIN").is_some()
                || version(&kernel) < (5, 12),
            kernel,
            root,
            user_namespaces: read("/proc/sys/user/max_user_namespaces") != "0"
                && read("/proc/sys/kernel/unprivileged_userns_clone") != "0",
            apparmor: read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") == "1",
            known: Path::new("/etc/apparmor.d/silobox").exists(),
            groups: Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),
            memory: read("/sys/fs/cgroup/cgroup.controllers")
                .split_whitespace()
                .any(|name| name == "memory"),
            numbers: root || has("/etc/subuid") && has("/etc/subgid"),
            missing: needed,
            program: std::env::current_exe().unwrap_or_else(|_| "silobox".into()),
        }
    }

    /// Only the build number of Windows: there is none.
    pub fn build_number() -> u32 {
        0
    }

    /// The version of Linux as two numbers.
    fn version(&self) -> (u32, u32) {
        version(&self.kernel)
    }
}

fn version(kernel: &str) -> (u32, u32) {
    let mut numbers = kernel.split(['.', '-']).map_while(|n| n.parse().ok());
    (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0))
}

/// The memory of the computer, in bytes, or 0 if Linux does not tell.
pub fn memory() -> u64 {
    let text = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let line = text.lines().find_map(|l| l.strip_prefix("MemTotal:"));
    let number = line.and_then(|l| l.split_whitespace().next()?.parse::<u64>().ok());
    number.unwrap_or(0) * 1024
}

/// Judges whether `host` can run containers.
pub fn checks(host: &Host) -> Vec<Check> {
    let mut out = Vec::new();
    let mut add = |name, verdict, detail: String| {
        out.push(Check {
            name,
            verdict,
            detail,
        });
    };
    let is_beside = |names: [&str; 2]| {
        names
            .iter()
            .any(|n| host.program.with_file_name(n).is_file())
    };
    if cfg!(target_arch = "aarch64") {
        if is_beside(["silobox-arm", "libsilobox-arm.so"]) {
            add("silobox-arm", Verdict::Ok, "beside silobox".into());
        } else {
            let why =
                "missing: without it, images for linux/arm/v7 need a processor that runs them";
            add("silobox-arm", Verdict::Warn, why.into());
        }
    }
    if host.plain {
        if host.version() >= (4, 18) {
            add("linux", Verdict::Ok, host.kernel.clone());
        } else {
            let why = format!("{}: not tried before 4.18", host.kernel);
            add("linux", Verdict::Warn, why);
        }
        if is_beside(["silobox-guest", "libsilobox-guest.so"]) {
            add("silobox-guest", Verdict::Ok, "beside silobox".into());
        } else if option_env!("SILOBOX_GUEST").is_some() {
            add("silobox-guest", Verdict::Ok, "inside silobox".into());
        } else {
            let why = "missing: it has to be beside silobox".into();
            add("silobox-guest", Verdict::Fail, why);
        }
        add(
            "isolation",
            Verdict::Warn,
            if !cfg!(target_os = "android") && host.user_namespaces {
                "only containers with --read-only are closed: the programs of others can do all that silobox can"
            } else {
                "containers are not closed: their programs can do all that silobox can"
            }
            .into(),
        );
        return out;
    }
    if host.version() >= (5, 13) {
        add("linux", Verdict::Ok, host.kernel.clone());
    } else {
        let why = format!(
            "{}: 5.13 or newer is required, or SILOBOX_PLAIN=1 for containers that are not closed",
            host.kernel
        );
        add("linux", Verdict::Fail, why);
    }
    if host.root {
        add("user", Verdict::Ok, "root".into());
    } else if !host.user_namespaces {
        add(
            "user namespaces",
            Verdict::Fail,
            "not for everybody; as root: sysctl user.max_user_namespaces=65536 \
             kernel.unprivileged_userns_clone=1"
                .into(),
        );
    } else if host.apparmor && !host.known {
        add(
            "user namespaces",
            Verdict::Fail,
            format!(
                "AppArmor stops them. As root, write this in /etc/apparmor.d/silobox and run \
                 apparmor_parser -r on it:\n\
                 abi <abi/4.0>,\n\
                 include <tunables/global>\n\
                 profile silobox {} flags=(unconfined) {{\n  userns,\n}}",
                host.program.display()
            ),
        );
    } else {
        add("user namespaces", Verdict::Ok, "for everybody".into());
    }
    if host.numbers {
        add("users of containers", Verdict::Ok, "available".into());
    } else {
        add(
            "users of containers",
            Verdict::Warn,
            "only root, as /etc/subuid and /etc/subgid do not have this user; as root: \
             usermod --add-subuids 100000-165535 --add-subgids 100000-165535 USER"
                .into(),
        );
    }
    if host.groups && !host.memory {
        add(
            "control groups",
            Verdict::Warn,
            "without the one of memory: -m does nothing, and a container can leave the computer without \
             any. A Raspberry Pi turns it on with cgroup_enable=memory in /boot/firmware/cmdline.txt"
                .into(),
        );
    } else if host.groups {
        add("control groups", Verdict::Ok, "version 2".into());
    } else {
        add(
            "control groups",
            Verdict::Warn,
            "version 1: there are no limits".into(),
        );
    }
    for program in &host.missing {
        let (what, package) = match *program {
            "pasta" => ("the network of containers", "passt"),
            _ => ("the users of containers", "uidmap"),
        };
        add(
            program,
            Verdict::Fail,
            format!("missing, for {what}; in Debian and Ubuntu: apt install {package}"),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready() -> Host {
        Host {
            kernel: "6.18.58-generic".into(),
            plain: false,
            root: false,
            user_namespaces: true,
            apparmor: true,
            known: true,
            groups: true,
            memory: true,
            numbers: true,
            missing: Vec::new(),
            program: "/usr/bin/silobox".into(),
        }
    }

    fn fails(host: &Host) -> bool {
        checks(host).iter().any(|c| c.verdict == Verdict::Fail)
    }

    #[test]
    fn what_is_missing_is_told() {
        // That one is really looked for, and nobody needs it but in ARM.
        let is_good = |c: &Check| c.verdict == Verdict::Ok || c.name == "silobox-arm";
        assert!(checks(&ready()).iter().all(is_good));
        for wrong in [
            Host {
                kernel: "5.4.0".into(),
                ..ready()
            },
            Host {
                known: false,
                ..ready()
            },
            Host {
                user_namespaces: false,
                ..ready()
            },
            Host {
                missing: vec!["pasta"],
                ..ready()
            },
        ] {
            assert!(fails(&wrong));
        }
        // Root needs nothing from AppArmor.
        assert!(!fails(&Host {
            root: true,
            known: false,
            ..ready()
        }));
    }
}
