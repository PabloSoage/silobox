//! A group of the kernel (cgroup) with the program and all those that it starts, that are looked at as one.
//!
//! What is listened of a process ends when it runs a program with the rights of another user, as `sudo`.
//! What is listened of a group does not.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

const ALL: &str = "/sys/fs/cgroup";

const START: &str = "run-r";
const END: &str = ".scope";

/// Takes away the group of one that was killed, if nobody is in it.
fn clean(folder: &Path) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let number = name
            .to_str()
            .and_then(|n| n.strip_prefix(START)?.strip_suffix(END));
        if let Some(number) = number.filter(|n| n.len() == 8)
            && let Ok(id) = u32::from_str_radix(number, 16)
            && !Path::new(&format!("/proc/{id}")).exists()
        {
            let _ = fs::remove_dir(entry.path());
        }
    }
}

/// It goes away with this, once nobody is in it.
pub struct Group {
    at: PathBuf,
    /// How `/proc` tells it.
    name: String,
}

/// Where a process is, of the groups that matter: those of the second version, or that of `perf`.
fn place(process: &str, is_new: bool) -> Option<String> {
    let text = fs::read_to_string(format!("/proc/{process}/cgroup")).ok()?;
    let mut all = text.lines().filter_map(|line| {
        let (_, rest) = line.split_once(':')?;
        rest.split_once(':')
    });
    let is_it = |kinds: &str| match is_new {
        true => kinds.is_empty(),
        false => kinds.split(',').any(|k| k == "perf_event"),
    };
    let found = all.find(|(kinds, _)| is_it(kinds))?;
    Some(found.1.to_owned())
}

fn is_new() -> bool {
    Path::new(ALL).join("cgroup.controllers").exists()
}

impl Group {
    /// Makes one inside of that of this process, so that nothing else changes for the program.
    pub fn new() -> io::Result<Self> {
        let is_new = is_new();
        let base = match is_new {
            true => PathBuf::from(ALL),
            false => Path::new(ALL).join("perf_event"),
        };
        let here = place("self", is_new).ok_or(io::ErrorKind::NotFound)?;
        // As systemd calls those that it makes.
        let last = format!("{START}{:08x}{END}", std::process::id());
        let mut error = io::Error::from(io::ErrorKind::NotFound);
        for above in [here.as_str(), "/"] {
            let name = format!("{}/{last}", above.trim_end_matches('/'));
            let at = base.join(name.trim_start_matches('/'));
            at.parent().map(clean);
            match fs::create_dir(&at) {
                Ok(()) => return Ok(Self { at, name }),
                Err(e) => error = e,
            }
        }
        Err(error)
    }

    /// Puts a process in it.
    pub fn take(&self, process: u32) -> io::Result<()> {
        fs::write(self.at.join("cgroup.procs"), process.to_string())
    }

    /// To listen to it.
    pub fn open(&self) -> io::Result<File> {
        File::open(&self.at)
    }

    /// Whether a process that goes on has been taken out of it.
    pub fn is_out(&self, process: u32) -> bool {
        let now = place(&process.to_string(), is_new());
        now.is_some_and(|now| {
            let rest = now.strip_prefix(&self.name);
            !rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        // The last one may still be going away.
        for _ in 0..50 {
            if fs::remove_dir(&self.at).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}
