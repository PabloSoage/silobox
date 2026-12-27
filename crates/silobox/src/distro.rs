//! `silobox linux`: commands of Linux from any terminal, in a container that stays, with the disks
//! of the computer.
//!
//! It is one more container, with a program that only waits, and each command is an `exec` in it.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use silobox_engine_windows::Folder;

use crate::Failure;
use crate::arguments::{Options, add_variable};
use crate::container::Request;
use crate::home::Home;
use crate::manage::{Exec, print_line};

/// How it is used.
pub const USAGE: &str = "\
Run a command of Linux in the current folder, or a shell

Usage: silobox linux [OPTION...] [COMMAND [ARGUMENT...]]

It is a container that stays: what is installed in it is there the next time, and it goes on until
the computer is turned off or it is stopped. It sees all the disks of the computer, as /mnt/c and
so on, or your folder if it is not Windows, with your rights: it is not to try what you do not
trust.

      --distro IMAGE   Its system, debian:stable-slim if nothing is said. Each has its own
                       container, called silobox-linux- and the image: delete it to start again
  -u USER              Run as this user, instead of root
  -e NAME=VALUE        Set a variable";

/// The one of those who do not say another.
const USUAL: &str = "debian:stable-slim";
/// What keeps it up. It is of all distributions.
const WAIT: [&str; 3] = ["/bin/sh", "-c", "while sleep 1000000; do :; done"];
/// The best shell that there is.
const SHELL: [&str; 3] = [
    "/bin/sh",
    "-c",
    "if command -v bash >/dev/null; then exec bash -l; else exec sh -l; fi",
];

/// The folders of the computer that it sees, and where.
fn shared() -> Vec<(PathBuf, String)> {
    if cfg!(windows) {
        let letters = ('a'..='z').map(|l| {
            let disk = format!("{}:\\", l.to_ascii_uppercase());
            (PathBuf::from(disk), format!("/mnt/{l}"))
        });
        return letters.filter(|(disk, _)| disk.is_dir()).collect();
    }
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let home = home.filter(|h| h.is_absolute() && h.parent().is_some());
    home.into_iter()
        .filter_map(|h| Some((h.clone(), h.to_str()?.to_owned())))
        .collect()
}

/// Where it has a folder of the computer.
fn inside(folder: &Path, shared: &[Folder]) -> Option<String> {
    shared.iter().find_map(|one| {
        let rest = folder.strip_prefix(&one.host_path).ok()?;
        let mut path = one.container_path.clone();
        for part in rest.components() {
            path = path + "/" + part.as_os_str().to_str()?;
        }
        Some(path)
    })
}

/// The name of the container for an image.
fn name_of(image: &str) -> String {
    let safe = |c: char| if c.is_ascii_alphanumeric() { c } else { '-' };
    format!(
        "silobox-linux-{}",
        image.chars().map(safe).collect::<String>()
    )
}

/// Runs what `arguments` say.
pub fn linux(arguments: &[String]) -> Result<ExitCode, Failure> {
    const VALUES: [&str; 3] = ["--distro", "-u", "-e"];
    // What goes after the command is of it.
    let mut at = 0;
    while let Some(option) = arguments.get(at).filter(|a| a.starts_with('-')) {
        at += if VALUES.contains(&option.as_str()) {
            2
        } else {
            1
        };
    }
    let (own, command) = arguments.split_at(at.min(arguments.len()));
    let options = Options::parse(own, &["--help"], &VALUES)?;
    if options.has("--help") {
        print_line(USAGE);
        return Ok(ExitCode::SUCCESS);
    }
    let image = options.value("--distro").unwrap_or(USUAL);
    let mut exec = Exec {
        container: name_of(image),
        command: command.to_vec(),
        interactive: true,
        terminal: std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        user: options.value("-u").map(String::from),
        ..Exec::default()
    };
    for variable in options.all("-e") {
        add_variable(&mut exec.environment, variable)?;
    }
    if exec.terminal
        && let Ok(kind) = std::env::var("TERM")
    {
        exec.environment.entry("TERM".into()).or_insert(kind);
    }
    if exec.command.is_empty() {
        exec.command = SHELL.map(String::from).to_vec();
    }
    let home = Home::linux()?;
    let folders = up(&home, image, &exec.container)?;
    let here = std::env::current_dir()?;
    exec.directory = Some(inside(&here, &folders).unwrap_or_else(|| "/".into()));
    home.exec(&exec)
}

/// Has the container running. Returns what it sees of the computer.
fn up(home: &Home, image: &str, name: &str) -> Result<Vec<Folder>, Failure> {
    /// Another command may be starting it.
    const LONGEST: Duration = Duration::from_secs(30);
    let start = Instant::now();
    loop {
        let known = home.records()?;
        let known = known.into_iter().find(|r| r.name.as_deref() == Some(name));
        let done = match &known {
            Some(record) if home.is_running(record) => {
                return Ok(record.settings.resources.folders.clone());
            }
            Some(record) => home.start(record),
            None => {
                eprintln!("silobox: preparing {image}, only this time");
                home.run_behind(&request(image, name)).map(drop)
            }
        };
        if let Err(error) = done
            && start.elapsed() > LONGEST
        {
            return Err(error);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn request(image: &str, name: &str) -> Request {
    let mut request = Request {
        image: image.into(),
        entrypoint: Some(WAIT.map(String::from).to_vec()),
        name: Some(name.into()),
        keep: true,
        unchecked: true,
        ..Request::default()
    };
    let settings = &mut request.settings;
    settings.host_name = "linux".into();
    settings.extra.first = cfg!(target_os = "linux");
    let folders = shared().into_iter().map(|(host, container)| Folder {
        host_path: host.to_string_lossy().into_owned(),
        container_path: container,
        read_only: false,
    });
    settings.resources.folders.extend(folders);
    request
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_has_its_place() {
        let root = if cfg!(windows) { "C:\\" } else { "/" };
        let shared = [Folder {
            host_path: root.into(),
            container_path: "/mnt/c".into(),
            read_only: false,
        }];
        let folder = Path::new(root).join("a b").join("c");
        assert_eq!(inside(&folder, &shared).unwrap(), "/mnt/c/a b/c");
        assert_eq!(inside(Path::new(root), &shared).unwrap(), "/mnt/c");
        assert!(inside(Path::new("other"), &shared).is_none());
    }

    #[test]
    fn an_image_has_its_name() {
        assert_eq!(
            name_of("debian:stable-slim"),
            "silobox-linux-debian-stable-slim"
        );
        assert_eq!(name_of("a.b/c:1"), "silobox-linux-a-b-c-1");
    }
}
