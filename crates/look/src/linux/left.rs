//! What runs by itself in the computer and whom it trusts, to compare it before and after.

use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::Path;

use silobox_audit::Level::{self, Care};
use silobox_audit::linux as known;

/// Each file, with what it has now.
pub type State = BTreeMap<String, (u64, u64)>;

const FILES: [&str; 13] = [
    "/etc/crontab",
    "/etc/anacrontab",
    "/etc/hosts",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/sudoers",
    "/etc/ld.so.preload",
    "/etc/rc.local",
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/default/grub",
    "/etc/modules",
];
const FOLDERS: [&str; 22] = [
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/var/spool/cron",
    "/var/spool/at",
    "/etc/systemd",
    "/run/systemd/system",
    "/run/systemd/transient",
    "/etc/init.d",
    "/etc/profile.d",
    "/etc/sudoers.d",
    "/etc/pam.d",
    "/etc/udev/rules.d",
    "/etc/modules-load.d",
    "/etc/modprobe.d",
    "/etc/ld.so.conf.d",
    "/etc/ssh",
    "/etc/ssl/certs",
    "/etc/xdg/autostart",
    "/usr/local/share/ca-certificates",
];
/// In the folder of the user.
const OWN: [&str; 12] = [
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".xprofile",
    ".ssh",
    ".config/autostart",
    ".config/systemd",
    ".config/fish",
];

fn add(all: &mut State, at: &Path, deep: usize) {
    /// The largest that is read.
    const LARGEST: u64 = 4 << 20;
    let Ok(about) = at.symlink_metadata() else {
        return;
    };
    if about.is_dir() {
        for entry in at.read_dir().into_iter().flatten().flatten() {
            if deep > 0 {
                add(all, &entry.path(), deep - 1);
            }
        }
        return;
    }
    let mut sum = DefaultHasher::new();
    if about.is_symlink() {
        at.read_link().ok().hash(&mut sum);
    } else if about.is_file() && about.len() <= LARGEST {
        std::fs::read(at).ok().hash(&mut sum);
    }
    let what = (about.len(), sum.finish());
    all.insert(at.to_string_lossy().into_owned(), what);
}

/// How it is now.
pub fn read(home: &Path) -> State {
    let mut all = State::new();
    for path in FILES.iter().chain(&FOLDERS) {
        add(&mut all, Path::new(path), 4);
    }
    for name in OWN {
        add(&mut all, &home.join(name), 4);
    }
    all
}

/// What is not as it was: how much it matters, what, and how.
pub fn compare(before: &State, after: &State) -> Vec<(Level, String, String)> {
    let mut out = Vec::new();
    let meaning = |path: &str| known::placed(path).unwrap_or((Care, "it was not so before"));
    for (path, now) in after {
        let what = match before.get(path) {
            Some(old) if old == now => continue,
            Some(_) => "has something else",
            None => "is new",
        };
        let (level, why) = meaning(path);
        out.push((level, path.clone(), format!("{what}: {why}")));
    }
    for path in before.keys().filter(|path| !after.contains_key(*path)) {
        out.push((
            meaning(path).0,
            path.clone(),
            "is not there any more".into(),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_changes_is_told() {
        let home = std::env::temp_dir().join(format!("silobox-left-{}", std::process::id()));
        std::fs::create_dir_all(home.join(".config/autostart")).unwrap();
        std::fs::write(home.join(".bashrc"), "a").unwrap();
        let before = read(&home);
        assert!(compare(&before, &read(&home)).is_empty());
        std::fs::write(home.join(".bashrc"), "b").unwrap();
        std::fs::write(home.join(".config/autostart/x.desktop"), "x").unwrap();
        let all = compare(&before, &read(&home));
        std::fs::remove_dir_all(&home).unwrap();
        assert_eq!(all.len(), 2, "{all:?}");
        assert!(all.iter().all(|(level, ..)| *level == Care));
    }
}
