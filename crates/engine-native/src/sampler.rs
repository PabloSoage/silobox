//! Takes samples of what the programs of the container are doing, for `silobox profile`.
//!
//! Linux does it by itself where it [lets](perf) anybody ask for that. Where not, which is what Ubuntu
//! does, threads are [stopped](trace) for some microseconds, as a debugger would.

mod perf;
mod trace;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use silobox_profile::{Collector, Map, Place, Profile, Registers, Session};

/// Who looks now.
pub static SESSION: Session = Session::new();

/// The most of a stack that is copied. Linux wants less than 64 KiB, and a multiple of 8.
const STACK: usize = 32 << 10;
/// How often it is looked which threads there are.
const LIST: Duration = Duration::from_millis(5);
/// The same in a Linux that does not tell the children of a process, which takes much longer.
const SLOW_LIST: Duration = Duration::from_millis(50);
/// How often the code of a process is looked at again, if a thread is where there was none.
const AGAIN: Duration = Duration::from_millis(20);
/// The largest file whose names are read.
const LARGEST: u64 = 512 << 20;

/// Where a thread was.
struct Sample<'a> {
    registers: Registers,
    stack: &'a [u8],
    /// What Linux was doing for it, if it was not its own code.
    inside: Option<&'static str>,
    /// When, in microseconds from the start.
    moment: u64,
}

/// A thread that is there.
struct Known {
    process: i32,
    /// Its number for the collector.
    thread: u32,
    /// The time that it had used, in nanoseconds, when it was last seen.
    used: u64,
}

/// A program: what a process is until it becomes another one.
struct Program {
    number: u64,
    looked: Instant,
}

struct Looker {
    collector: Collector,
    /// If the container has no namespaces, where its files are. Then all that come from this
    /// process are of it.
    roots: Option<Vec<PathBuf>>,
    first: i32,
    began: Instant,
    /// Each thread, by its number in the computer.
    threads: BTreeMap<i32, Known>,
    /// Each program that has been seen: the process, and which file it runs.
    programs: HashMap<(i32, u64), Program>,
    /// Which one each process is now.
    current: HashMap<i32, (i32, u64)>,
    /// The numbers of the processes as they see them.
    inside: HashMap<i32, u32>,
    files: HashMap<(u64, u64), u64>,
}

/// Looks until it is time to end, and tells what it has seen.
pub fn look(
    first: i32,
    roots: Option<Vec<PathBuf>>,
    rate: u32,
    time: Option<Duration>,
    session: &Session,
) -> Result<Profile, String> {
    let began = Instant::now();
    let goes_on = || !session.is_over() && time.is_none_or(|t| began.elapsed() < t);
    let mut it = Looker {
        collector: Collector::new(
            rate,
            std::thread::available_parallelism().map_or(1, std::num::NonZero::get),
        ),
        roots,
        first,
        began,
        threads: BTreeMap::new(),
        programs: HashMap::new(),
        current: HashMap::new(),
        inside: HashMap::new(),
        files: HashMap::new(),
    };
    // To look for mistakes in the other way.
    let wanted = std::env::var("SILOBOX_PROFILE").unwrap_or_default();
    let may = if wanted == "ptrace" {
        Err(io::ErrorKind::Unsupported.into())
    } else {
        perf::may(first)
    };
    match may {
        Ok(kernel) => perf::look(&mut it, rate, kernel, goes_on),
        Err(why) if trace::may(first) => {
            if wanted.is_empty() {
                it.collector.note(&format!(
                    "Linux does not let its own counters be used here ({why}), so threads were stopped to look at them"
                ));
            }
            trace::look(&mut it, rate, goes_on);
        }
        Err(why) => {
            return Err(format!(
                "this Linux does not let programs be looked at: {why}"
            ));
        }
    }
    let took = it.began.elapsed().as_micros() as u64;
    it.count_time();
    it.look_for_written();
    Ok(it.collector.finish(took))
}

/// A file of `/proc`, if the process is still there.
fn told(path: &str) -> Option<String> {
    fs::read(path)
        .ok()
        .map(|t| String::from_utf8_lossy(&t).into_owned())
}

/// The time that a thread has used, in nanoseconds.
fn used(process: i32, thread: i32) -> Option<u64> {
    let text = told(&format!("/proc/{process}/task/{thread}/schedstat"))?;
    text.split_whitespace().next()?.parse().ok()
}

impl Looker {
    /// The processes of the container.
    fn processes(&self) -> Vec<i32> {
        let mut all = Vec::new();
        let mut rest = if self.roots.is_some() {
            let own = std::process::id() as i32;
            children(own)
        } else {
            vec![self.first]
        };
        while let Some(one) = rest.pop() {
            rest.extend(children(one));
            all.push(one);
        }
        all
    }

    /// Finds the threads that are there. Those that are new go to `new`, and `gone` gets the rest.
    fn list(&mut self, mut new: impl FnMut(i32) -> bool, mut gone: impl FnMut(i32)) {
        let mut here = HashSet::new();
        for process in self.processes() {
            let Ok(tasks) = fs::read_dir(format!("/proc/{process}/task")) else {
                continue;
            };
            let numbers = tasks
                .flatten()
                .filter_map(|t| t.file_name().to_str()?.parse().ok());
            for number in numbers {
                here.insert(number);
                if self.threads.contains_key(&number) {
                    continue;
                }
                let Some(used) = used(process, number) else {
                    continue;
                };
                if !new(number) {
                    continue;
                }
                let thread = self.thread(process, number);
                let known = Known {
                    process,
                    thread,
                    used,
                };
                self.threads.insert(number, known);
            }
        }
        let left: Vec<_> = self
            .threads
            .keys()
            .filter(|t| !here.contains(t))
            .copied()
            .collect();
        for number in left {
            self.threads.remove(&number);
            gone(number);
        }
        self.count_time();
    }

    fn thread(&mut self, process: i32, number: i32) -> u32 {
        // The last number is the one that it has inside.
        let inside = |path: String| {
            let status = told(&path)?;
            let line = status.lines().find_map(|l| l.strip_prefix("NSpid:"))?;
            line.split_whitespace().last()?.parse::<u32>().ok()
        };
        let own = *self
            .inside
            .entry(process)
            .or_insert_with(|| inside(format!("/proc/{process}/status")).unwrap_or(process as u32));
        let task = format!("/proc/{process}/task/{number}");
        let inside = inside(format!("{task}/status")).unwrap_or(number as u32);
        let name = |path: &str| {
            told(path)
                .map(|t| t.trim_end().to_owned())
                .unwrap_or_default()
        };
        self.collector.thread(own, inside, || {
            let (all, one) = (
                name(&format!("/proc/{process}/comm")),
                name(&format!("{task}/comm")),
            );
            if all == one {
                all
            } else {
                format!("{all} ({one})")
            }
        })
    }

    /// Takes note of the time that each thread has used.
    fn count_time(&mut self) {
        for (&number, known) in &mut self.threads {
            if let Some(now) = used(known.process, number) {
                let more = now.saturating_sub(std::mem::replace(&mut known.used, now));
                // What is left goes with the next.
                known.used -= more % 1000;
                self.collector.add_time(known.thread, more / 1000);
            }
        }
    }

    /// Takes a sample of a thread.
    fn take(&mut self, number: i32, sample: &Sample<'_>) {
        let Some(&Known {
            process, thread, ..
        }) = self.threads.get(&number)
        else {
            return;
        };
        let Some(program) = self.program(process, sample.registers.at) else {
            return;
        };
        let which = (program, thread);
        self.collector.sample(
            which,
            sample.moment,
            sample.registers,
            sample.stack,
            sample.inside,
            |at| at,
        );
        if self.collector.is_full() {
            self.look_for_written();
            self.collector.name_all();
        }
    }

    /// The number of the program that a process runs, whose code is known at least for `at`.
    fn program(&mut self, process: i32, at: u64) -> Option<u64> {
        let last = self.current.get(&process).copied();
        let known = last.and_then(|l| self.programs.get(&l));
        if let Some(known) = known
            && (self.collector.has_code(known.number, at) || known.looked.elapsed() < AGAIN)
        {
            return Some(known.number);
        }
        let file = fs::metadata(format!("/proc/{process}/exe"));
        let key = (process, file.map_or(0, |f| f.ino()));
        let next = self.programs.len() as u64;
        let number = self.programs.get(&key).map_or(next, |p| p.number);
        let (maps, is_narrow) = self.maps(process)?;
        self.collector.set_maps(number, maps, is_narrow);
        let looked = Instant::now();
        self.programs.insert(key, Program { number, looked });
        self.current.insert(process, key);
        Some(number)
    }

    /// The code that a process has, and whether it is of 32 bits.
    fn maps(&mut self, process: i32) -> Option<(Vec<Map>, bool)> {
        let text = told(&format!("/proc/{process}/maps"))?;
        let mut maps = Vec::new();
        let mut is_narrow = true;
        for line in text.lines() {
            let mut words = line.splitn(6, ' ');
            let (range, rights) = (words.next()?, words.next()?);
            let number = |t: &str| u64::from_str_radix(t, 16).ok();
            let (offset, _device, _inode) = (number(words.next()?)?, words.next()?, words.next()?);
            let path = words.next().unwrap_or_default().trim_start();
            let (start, end) = range.split_once('-')?;
            let range = number(start)?..number(end)?;
            if path != "[vsyscall]" && range.end > 1 << 32 {
                is_narrow = false;
            }
            if !rights.contains('x') {
                continue;
            }
            let place = match path {
                "[vdso]" => Place::Other("[vdso]"),
                "[vsyscall]" => Place::Other("[vsyscall]"),
                _ if path.starts_with('/') => match self.file(process, path) {
                    Some(file) => Place::File(file, offset),
                    None => Place::Written,
                },
                _ => Place::Written,
            };
            maps.push(Map { range, place });
        }
        (!maps.is_empty()).then_some((maps, is_narrow))
    }

    /// The path that a file has in the container, out of where silobox keeps it.
    fn shown<'a>(&self, path: &'a str) -> &'a str {
        let roots = self.roots.iter().flatten();
        let own = roots.filter_map(|r| path.strip_prefix(r.to_str()?));
        own.filter(|p| p.starts_with('/'))
            .min_by_key(|p| p.len())
            .unwrap_or(path)
    }

    /// Whether what has been lost is enough to say it.
    fn is_many(&self, lost: u64, rate: u32) -> bool {
        lost as f64 * 20.0 > self.began.elapsed().as_secs_f64() * f64::from(rate)
    }

    /// The number of a file, which is read the first time.
    fn file(&mut self, process: i32, path: &str) -> Option<u64> {
        // Without namespaces it is where Linux says. With them, where the process sees it.
        let there = if self.roots.is_some() {
            path.to_owned()
        } else {
            format!("/proc/{process}/root{path}")
        };
        let about = fs::metadata(&there).ok()?;
        let next = self.files.len() as u64;
        let number = *self.files.entry((about.dev(), about.ino())).or_insert(next);
        if !self.collector.has_file(number) {
            let small = about.is_file() && about.len() < LARGEST;
            let bytes = if small {
                fs::read(&there).unwrap_or_default()
            } else {
                Vec::new()
            };
            let name = self.shown(path);
            self.collector
                .add_file(number, name.to_owned(), Box::new(bytes));
        }
        Some(number)
    }

    /// Takes the names that programs give to the code that they write.
    fn look_for_written(&mut self) {
        for (&(process, _), program) in &self.programs {
            let own = self.inside.get(&process).copied().unwrap_or(process as u32);
            let path = format!("/tmp/perf-{own}.map");
            // That process may have ended, but the first one sees the same files.
            let all = [process, self.first].map(|p| format!("/proc/{p}/root{path}"));
            if let Some(text) = all.iter().find_map(|p| told(p)) {
                self.collector.set_written(program.number, &text);
            }
        }
    }
}

/// The processes that another one has started.
fn children(process: i32) -> Vec<i32> {
    let tasks = fs::read_dir(format!("/proc/{process}/task"))
        .into_iter()
        .flatten()
        .flatten();
    let all = tasks.filter_map(|t| fs::read_to_string(t.path().join("children")).ok());
    let all = all.collect::<Vec<_>>().join(" ");
    all.split_whitespace()
        .filter_map(|n| n.parse().ok())
        .collect()
}

/// How long to wait until it is looked again which threads there are.
fn list_time() -> Duration {
    let own = "/proc/thread-self/children";
    if fs::exists(own).unwrap_or(false) {
        LIST
    } else {
        SLOW_LIST
    }
}
