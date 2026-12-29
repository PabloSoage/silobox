//! What runs by itself in the computer and whom it trusts, to compare it before and after.

use std::collections::BTreeMap;
use std::path::Path;

use silobox_audit::Level::{self, Care, Danger};
use silobox_audit::windows as known;

use super::registry::Key;

/// Each thing, with what it has now.
pub type State = BTreeMap<String, String>;

const WINDOWS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
const NARROW: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion";
const NT: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const CONTROL: &str = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet";

fn all_values(all: &mut State, path: &str) {
    for (name, value) in Key::open(path).map(|key| key.values()).unwrap_or_default() {
        all.insert(format!(r"{path}\{name}"), value);
    }
}

fn some_values(all: &mut State, path: &str, names: &[&str]) {
    if let Some(key) = Key::open(path) {
        for name in names {
            if let Some(value) = key.value(name) {
                all.insert(format!(r"{path}\{name}"), value);
            }
        }
    }
}

fn files(all: &mut State, at: &Path, deep: usize) {
    for entry in std::fs::read_dir(at).into_iter().flatten().flatten() {
        let path = entry.path();
        match entry.metadata() {
            Ok(about) if about.is_dir() && deep > 0 => files(all, &path, deep - 1),
            Ok(about) if about.is_file() => {
                let time = about.modified().ok();
                let time = time.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
                let what = format!(
                    "{} bytes, of {}",
                    about.len(),
                    time.unwrap_or_default().as_secs()
                );
                all.insert(path.to_string_lossy().into_owned(), what);
            }
            _ => {}
        }
    }
}

/// How it is now.
pub fn read() -> State {
    let mut all = State::new();
    for root in ["HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER"] {
        for base in [WINDOWS, NARROW] {
            for key in ["Run", "RunOnce", "RunServices", r"Policies\Explorer\Run"] {
                all_values(&mut all, &format!(r"{root}\{base}\{key}"));
            }
        }
        for store in ["Root", "AuthRoot"] {
            let path =
                format!(r"{root}\SOFTWARE\Microsoft\SystemCertificates\{store}\Certificates");
            for key in Key::open(&path).map(|key| key.keys()).unwrap_or_default() {
                all.insert(format!(r"{path}\{key}"), "a certificate".into());
            }
        }
        let proxy = format!(r"{root}\{WINDOWS}\Internet Settings");
        some_values(
            &mut all,
            &proxy,
            &["ProxyServer", "ProxyEnable", "AutoConfigURL"],
        );
    }
    let policies = format!(r"HKEY_LOCAL_MACHINE\{WINDOWS}\Policies\System");
    some_values(
        &mut all,
        &policies,
        &["EnableLUA", "ConsentPromptBehaviorAdmin"],
    );
    some_values(&mut all, &format!(r"{NT}\Winlogon"), &["Shell", "Userinit"]);
    some_values(
        &mut all,
        &format!(r"{NT}\Windows"),
        &["AppInit_DLLs", "LoadAppInit_DLLs"],
    );
    let lsa = [
        "Security Packages",
        "Authentication Packages",
        "Notification Packages",
    ];
    some_values(&mut all, &format!(r"{CONTROL}\Control\Lsa"), &lsa);
    some_values(
        &mut all,
        &format!(r"{CONTROL}\Control\Session Manager"),
        &["BootExecute"],
    );
    let options = format!(r"{NT}\Image File Execution Options");
    for key in Key::open(&options)
        .map(|key| key.keys())
        .unwrap_or_default()
    {
        some_values(
            &mut all,
            &format!(r"{options}\{key}"),
            &["Debugger", "VerifierDlls"],
        );
    }
    let services = format!(r"{CONTROL}\Services");
    for key in Key::open(&services)
        .map(|key| key.keys())
        .unwrap_or_default()
    {
        some_values(&mut all, &format!(r"{services}\{key}"), &["ImagePath"]);
        some_values(
            &mut all,
            &format!(r"{services}\{key}\Parameters"),
            &["ServiceDll"],
        );
    }
    let var = |name| {
        std::env::var_os(name)
            .map(std::path::PathBuf::from)
            .unwrap_or_default()
    };
    let menu = r"Microsoft\Windows\Start Menu\Programs\Startup";
    files(&mut all, &var("APPDATA").join(menu), 0);
    files(&mut all, &var("ProgramData").join(menu), 0);
    files(&mut all, &var("SystemRoot").join(r"System32\Tasks"), 8);
    let hosts = var("SystemRoot").join(r"System32\drivers\etc\hosts");
    if let Ok(text) = std::fs::read_to_string(&hosts) {
        let lines = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        let lines: Vec<_> = lines.collect();
        all.insert(hosts.to_string_lossy().into_owned(), lines.join(", "));
    }
    all
}

/// What is not as it was, and how much it matters.
pub fn compare(before: &State, after: &State) -> Vec<(Level, String, String)> {
    let mut out = Vec::new();
    let mut add = |path: &str, what: String| {
        let is_key = path.starts_with("HKEY_");
        let found = if is_key {
            Some(known::setting(path))
        } else {
            known::placed(path)
        };
        let (level, meaning) = found.unwrap_or((Care, ""));
        let what = if meaning.is_empty() {
            what
        } else {
            format!("{what}: {meaning}")
        };
        out.push((level.max(Care), path.to_owned(), what));
    };
    for (path, now) in after {
        match before.get(path) {
            None => add(path, format!("is new ({now})")),
            // When each task will run again is written in it, by Windows itself.
            Some(old) if old != now => add(path, format!("was {old}, and is {now}")),
            Some(_) => {}
        }
    }
    for path in before.keys().filter(|path| !after.contains_key(*path)) {
        add(path, "is not there any more".into());
    }
    out.sort_by_key(|(level, ..)| std::cmp::Reverse(*level == Danger));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_changes_is_told() {
        let run = format!(r"HKEY_CURRENT_USER\{WINDOWS}\Run\word");
        let hosts = r"C:\Windows\System32\drivers\etc\hosts";
        let before = State::from([(hosts.into(), String::new()), ("same".into(), "1".into())]);
        let mut after = before.clone();
        after.insert(hosts.into(), "1.2.3.4 bank".into());
        after.insert(run.clone(), r"C:\a.exe".into());
        let told = compare(&before, &after);
        assert_eq!(told.len(), 2);
        assert_eq!((told[0].0, &told[0].1[..]), (Danger, hosts));
        assert_eq!((told[1].0, &told[1].1), (Care, &run));
        assert_eq!(compare(&after, &after), []);
        assert!(
            compare(&after, &before)
                .iter()
                .any(|t| t.2.contains("any more"))
        );
    }

    #[test]
    fn this_computer_has_services() {
        let all = read();
        assert!(all.keys().filter(|k| k.contains(r"\Services\")).count() > 50);
    }
}
