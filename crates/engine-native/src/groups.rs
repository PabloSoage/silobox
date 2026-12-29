//! The control group of a container: what it uses, and how much it can.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use silobox_common::Program;

use crate::bus::{Value, attach, start_unit, stop_unit};

/// Where all of them are.
const ALL: &str = "/sys/fs/cgroup";

/// The group of a container.
pub struct Group {
    path: PathBuf,
    unit: String,
    /// Whether nobody else is going to delete it.
    is_ours: bool,
}

/// The group where a process is.
fn group_of(process: i32) -> io::Result<String> {
    let text = fs::read_to_string(format!("/proc/{process}/cgroup"))?;
    let line = text.lines().find_map(|l| l.strip_prefix("0::"));
    Ok(line.unwrap_or_default().to_owned())
}

/// Whether nothing is left of a process but its code.
fn has_ended(process: i32) -> bool {
    let text = fs::read_to_string(format!("/proc/{process}/stat")).unwrap_or_default();
    let state = text.rsplit_once(") ").map(|t| t.1);
    state.is_none_or(|s| s.starts_with(['Z', 'X']))
}

/// Who the user of this process is for the computer.
fn outer_user() -> u32 {
    let map = fs::read_to_string("/proc/self/uid_map").unwrap_or_default();
    let number = map.split_whitespace().nth(1);
    number.and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// How much of a tenth of a second all the processors work, for the hundredths of a percent of the
/// computer that a container can use.
fn processors(part: u32) -> u64 {
    let count = std::thread::available_parallelism().map_or(1, |n| n.get()) as u64;
    (u64::from(part) * count * 10).max(1000)
}

/// Whether this Linux can limit memory. Some computers have it turned off.
fn limits_memory() -> bool {
    let all = fs::read_to_string(Path::new(ALL).join("cgroup.controllers"));
    all.is_ok_and(|all| all.split_whitespace().any(|name| name == "memory"))
}

impl Group {
    /// Makes one for a process, with the limits of the program.
    pub fn new(process: i32, name: &str, program: &Program) -> Result<Self, String> {
        let unit = format!("silobox-{name}.scope");
        let mut properties = vec![
            ("Description", Value::Text(format!("silobox {name}"))),
            ("PIDs", Value::Numbers(vec![process as u32])),
            ("Delegate", Value::Flag(true)),
            ("CPUAccounting", Value::Flag(true)),
            ("MemoryAccounting", Value::Flag(true)),
            ("CollectMode", Value::Text("inactive-or-failed".into())),
        ];
        if let Some(memory) = program.memory {
            properties.push(("MemoryMax", Value::Number(memory)));
            // As in Docker, it can have the same again in the disk.
            let swap = program.extra.swap.unwrap_or(memory);
            properties.push(("MemorySwapMax", Value::Number(swap)));
        }
        if let Some(part) = program.processor {
            properties.push(("CPUQuotaPerSecUSec", Value::Number(processors(part) * 10)));
        }
        if let Some(processes) = program.extra.processes {
            properties.push(("TasksMax", Value::Number(processes)));
        }
        if program.memory.is_some() && !limits_memory() {
            // systemd would say nothing.
            eprintln!(
                "silobox: this Linux does not limit the memory of containers, and this one can use all of it; \
                 see silobox doctor"
            );
        }
        let asked = start_unit(outer_user(), &unit, &properties, || !has_ended(process));
        if asked.is_err() && has_ended(process) {
            // It may have been too late to put it there, and nobody would take it away.
            let _ = stop_unit(outer_user(), &unit);
            return Err("the container has ended".into());
        }
        if asked.is_ok() {
            // It answers before it is done.
            let until = Instant::now() + Duration::from_secs(5);
            while Instant::now() < until {
                let group = group_of(process).map_err(|e| e.to_string())?;
                if group.ends_with(&unit) {
                    return Ok(Self {
                        path: Path::new(ALL).join(group.trim_start_matches('/')),
                        unit,
                        is_ours: false,
                    });
                }
                if has_ended(process) {
                    let _ = stop_unit(outer_user(), &unit);
                    return Err("the container has ended".into());
                }
                std::thread::sleep(Duration::from_micros(200));
            }
        }
        Self::by_hand(process, &unit, program).map_err(|e| {
            let why = asked.err().unwrap_or(e);
            format!("there is no control group for the container: {why}")
        })
    }

    /// The same without `systemd`, which only root can.
    fn by_hand(process: i32, unit: &str, program: &Program) -> io::Result<Self> {
        let above = Path::new(ALL).join("silobox");
        let path = above.join(unit);
        fs::create_dir_all(&path)?;
        let group = Self {
            path,
            unit: unit.to_owned(),
            is_ours: true,
        };
        for folder in [Path::new(ALL), &above] {
            // Those that are already on, or that there are not, are no trouble.
            for name in ["+cpu", "+memory", "+pids"] {
                let _ = fs::write(folder.join("cgroup.subtree_control"), name);
            }
        }
        if let Some(memory) = program.memory {
            if limits_memory() {
                group.write("memory.max", &memory.to_string())?;
            }
            let swap = program.extra.swap.unwrap_or(memory);
            let _ = group.write("memory.swap.max", &swap.to_string());
        }
        if let Some(part) = program.processor {
            group.write("cpu.max", &format!("{} 100000", processors(part)))?;
        }
        if let Some(processes) = program.extra.processes {
            group.write("pids.max", &processes.to_string())?;
        }
        group.add(process)?;
        Ok(group)
    }

    fn write(&self, name: &str, text: &str) -> io::Result<()> {
        fs::write(self.path.join(name), text)
    }

    fn read(&self, name: &str) -> io::Result<String> {
        fs::read_to_string(self.path.join(name))
    }

    /// Puts another process in it.
    pub fn add(&self, process: i32) -> io::Result<()> {
        match self.write("cgroup.procs", &process.to_string()) {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                attach(outer_user(), &self.unit, process)
            }
            done => done,
        }
    }

    /// Stops all its processes where they are, or lets them go on.
    pub fn freeze(&self, frozen: bool) -> io::Result<()> {
        self.write("cgroup.freeze", if frozen { "1" } else { "0" })?;
        let wanted = format!("frozen {}", u8::from(frozen));
        let until = Instant::now() + Duration::from_secs(10);
        while Instant::now() < until {
            if self.read("cgroup.events")?.lines().any(|l| l == wanted) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    /// The time of the processors and the memory that it has used. That of the files that are only
    /// kept in case somebody reads them again does not count.
    pub fn usage(&self) -> io::Result<(Duration, u64)> {
        let find = |text: &str, name: &str| {
            let line = text.lines().find_map(|l| l.strip_prefix(name));
            line.and_then(|l| l.trim().parse::<u64>().ok()).unwrap_or(0)
        };
        let time = find(&self.read("cpu.stat")?, "usage_usec ");
        let memory = self.read("memory.current").unwrap_or_default();
        let memory: u64 = memory.trim().parse().unwrap_or(0);
        let files = find(
            &self.read("memory.stat").unwrap_or_default(),
            "inactive_file ",
        );
        Ok((Duration::from_micros(time), memory.saturating_sub(files)))
    }

    /// Whether Linux has ended something in it for using too much memory.
    pub fn was_full(&self) -> bool {
        let events = self.read("memory.events").unwrap_or_default();
        let line = events.lines().find_map(|l| l.strip_prefix("oom_kill "));
        line.is_some_and(|n| n.trim() != "0")
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        if self.is_ours {
            // It has to be empty, and the last ones may be ending.
            for _ in 0..100 {
                match fs::remove_dir(&self.path) {
                    Err(e) if e.kind() == io::ErrorKind::ResourceBusy => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    _ => return,
                }
            }
        }
    }
}
