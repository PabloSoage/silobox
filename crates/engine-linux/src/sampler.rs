//! Takes samples of what the programs of the container are doing, for `silobox profile`.
//!
//! Only this process does something for that: programs run as always, and are stopped for some
//! microseconds in each sample. Nothing here may wait for the lock of the container while one of them
//! is stopped, as it may be the one that has it.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::ops::{Deref, Range};
use std::time::{Duration, Instant};

use silobox_profile::{Collector, Map, Place, Profile, Registers, Session};

use crate::data::Data;
use crate::kernel::{Kernel, Process};
use crate::shared::{self, kernel};
use crate::tree::{Kind, ROOT};
use crate::wire;

#[cfg_attr(windows, path = "windows/probe.rs")]
#[cfg_attr(target_os = "macos", path = "mac/probe.rs")]
#[cfg_attr(target_os = "linux", path = "linux/probe.rs")]
mod probe;

use probe::Probe;
pub use probe::real_here;

/// The most of a stack that is copied.
const STACK: usize = 64 << 10;
/// How often the code of a process is looked at again, if a thread is where there was none.
const AGAIN: Duration = Duration::from_millis(20);
/// How often it is looked which threads there are.
const LIST: Duration = Duration::from_millis(5);
/// The largest file whose names are read.
const LARGEST: u64 = 1 << 30;
/// What the code that this engine puts in programs is called.
const OURS: &str = "[silobox]";
/// The most that goes in each piece of the answer.
const PIECE: usize = 1 << 20;

/// Who looks now.
pub static SESSION: Session = Session::new();

/// Starts to look before there is any program.
pub fn start_first(rate: u32) {
    SESSION.begin_first(rate, look);
}

/// Answers with what is seen in that time, or until somebody says that it is enough. Without a rate,
/// with what has been seen since the start.
pub fn answer(rate: u32, time: Option<Duration>, mut to: File) {
    let rate = (rate != 0).then_some(rate);
    SESSION.take(rate, time, look, |made| {
        // If nobody listens, nobody wanted it.
        let _ = match made {
            Ok(made) => send(&mut to, &made.bytes()),
            Err(error) => wire::send(&mut to, &wire::Reply::Failed(error)),
        };
    });
}

fn send(to: &mut File, bytes: &[u8]) -> std::io::Result<()> {
    wire::send(to, &wire::Reply::Done)?;
    for piece in bytes.chunks(PIECE).chain([&[][..]]) {
        wire::send_bytes(to, piece)?;
    }
    to.flush()
}
/// A file of the container that stays while its names are needed.
struct Kept(Option<Data>);

impl Deref for Kept {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.0.as_deref().unwrap_or_default()
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        kernel(|_| drop(self.0.take()));
    }
}

/// A thread that is there, and where.
struct Seen {
    process: u32,
    number: u32,
    /// What changes when the process becomes another program.
    program: usize,
    place: probe::Known,
}

/// What is known of a program that has been seen.
struct Known {
    /// Its number for the collector.
    number: u64,
    /// Its memory: all, and the code that this engine has put there.
    all: Vec<Range<u64>>,
    ours: Vec<Range<u64>>,
    looked: Instant,
    /// Where each address of that code was before.
    real: HashMap<u64, u64>,
}

fn has(ranges: &[Range<u64>], at: u64) -> bool {
    ranges.iter().any(|r| r.contains(&at))
}

fn list(k: &Kernel) -> Vec<Seen> {
    let mut all = Vec::new();
    for (&process, p) in k.processes.iter().filter(|(_, p)| p.ended.is_none()) {
        for (&number, thread) in p.threads.iter().filter(|(_, t)| t.handle != 0) {
            all.push(Seen {
                process,
                number,
                program: std::rc::Rc::as_ptr(&p.info).addr(),
                place: probe::Known::of(&k.slots[p.slot], p, thread),
            });
        }
    }
    all
}

/// The memory of a process: all, the code that this engine has put there, and that of the program with
/// the files that it comes from.
type Code = (
    Vec<Range<u64>>,
    Vec<Range<u64>>,
    Vec<Map>,
    Vec<(u64, usize, String)>,
);

fn code(k: &Kernel, process: &Process) -> Code {
    const RUNS: u32 = 4;
    let (mut all, mut ours, mut maps, mut files) = Code::default();
    for (range, rights, _) in process.memory.regions() {
        all.push(range.clone());
        if rights & RUNS == 0 {
            continue;
        }
        if process.memory.is_detour(range.start) {
            ours.push(range.clone());
            let place = Place::Other(OURS);
            maps.push(Map { range, place });
            continue;
        }
        let mut at = range.start;
        for (part, file) in process.memory.files_in(&range) {
            // One that is gone leaves its place to others.
            if k.tree.node(file.id).number != file.number || part.start < at {
                continue;
            }
            if at < part.start {
                let range = at..part.start;
                maps.push(Map {
                    range,
                    place: Place::Written,
                });
            }
            at = part.end;
            let path = match k.tree.place_of(file.id) {
                Some((above, name)) => {
                    format!("{}/{name}", k.tree.path(above).trim_end_matches('/'))
                }
                None => "[deleted]".into(),
            };
            files.push((file.number, file.id, path));
            let place = Place::File(file.number, file.offset);
            maps.push(Map { range: part, place });
        }
        if at < range.end {
            let range = at..range.end;
            maps.push(Map {
                range,
                place: Place::Written,
            });
        }
    }
    if let Some(range) = probe::clock_code() {
        let place = Place::Other("[vdso]");
        maps.push(Map { range, place });
    }
    files.sort();
    files.dedup();
    (all, ours, maps, files)
}

struct Looker {
    collector: Collector,
    known: HashMap<(u32, usize), Known>,
    probes: HashMap<(u32, u32), (probe::Known, Probe, u64, u32)>,
    /// What each thread has used, as the processor counts it.
    used: HashMap<u32, u64>,
    stack: Vec<u8>,
}

/// Looks until it is time to end, and tells what it has seen.
fn look(rate: u32, time: Option<Duration>, session: &Session) -> Result<Profile, String> {
    let mut it = Looker {
        collector: Collector::new(rate, crate::proc::processors()),
        known: HashMap::new(),
        probes: HashMap::new(),
        used: HashMap::new(),
        stack: vec![0; STACK],
    };
    let clock = probe::Clock::start();
    let begun = Instant::now();
    let step = Duration::from_secs(1) / rate;
    let (mut next, mut lost) = (begun + step, 0);
    let (mut all, mut listed) = (Vec::new(), None::<Instant>);
    while !session.is_over() && time.is_none_or(|t| begun.elapsed() < t) {
        let now = Instant::now();
        if now < next {
            std::thread::sleep(next - now);
        } else if now > next + step * 4 {
            // What has been lost is lost.
            lost += ((now - next).as_nanos() / step.as_nanos().max(1)) as u64;
            next = now;
        }
        next += step;
        if listed.is_none_or(|t| t.elapsed() >= LIST) {
            listed = Some(Instant::now());
            all = kernel(|k| shared::privately(|| list(k)));
        }
        it.look_at(&all, begun);
    }
    let took = begun.elapsed().as_micros() as u64;
    let wanted = took * u64::from(rate) / 1_000_000;
    if lost * 20 > wanted {
        let part = (lost * 100 / wanted.max(1)).min(100);
        it.collector.note(&format!(
            "{part} % of the samples could not be taken: there are too many threads, or a lower -r is needed"
        ));
    }
    it.look_for_written();
    for (thread, used) in std::mem::take(&mut it.used) {
        it.collector.add_time(thread, clock.micros(used));
    }
    Ok(it.collector.finish(took))
}

impl Looker {
    fn look_at(&mut self, all: &[Seen], begun: Instant) {
        for one in all {
            let key = (one.process, one.number);
            if self.probes.get(&key).is_none_or(|p| p.0 != one.place) {
                let Some(probe) = Probe::open(&one.place) else {
                    self.probes.remove(&key);
                    continue;
                };
                let process = one.process;
                let name = || kernel(|k| shared::privately(|| name(k, process, one.number)));
                let thread = self.collector.thread(process, one.number, name);
                let used = probe.used();
                self.probes
                    .insert(key, (one.place.clone(), probe, used, thread));
                continue;
            }
            self.look_at_one(one, begun);
        }
        if self.probes.len() > all.len() {
            let here: HashSet<_> = all.iter().map(|s| (s.process, s.number)).collect();
            self.probes.retain(|k, _| here.contains(k));
        }
    }

    fn look_at_one(&mut self, one: &Seen, begun: Instant) {
        let Some((_, probe, last, thread)) = self.probes.get_mut(&(one.process, one.number)) else {
            return;
        };
        let used = probe.used();
        let more = used.saturating_sub(std::mem::replace(last, used));
        if more == 0 {
            // It sleeps.
            return;
        }
        *self.used.entry(*thread).or_default() += more;
        let key = (one.process, one.program);
        if !self.known.contains_key(&key) && !read_code(&mut self.known, &mut self.collector, key) {
            return;
        }
        let Some(known) = self.known.get_mut(&key) else {
            return;
        };
        let room = |at: u64| {
            known
                .all
                .iter()
                .find(|r| r.contains(&at))
                .map_or(0, |r| r.end - at)
        };
        let Some(view) = probe.look(&mut self.stack, room) else {
            return;
        };
        let at = view.registers.at;
        let is_new = !self.collector.has_code(known.number, at) && known.looked.elapsed() > AGAIN;
        if is_new && !read_code(&mut self.known, &mut self.collector, key) {
            return;
        }
        let Some(known) = self.known.get_mut(&key) else {
            return;
        };
        let (ours, moved) = (&known.ours, std::cell::RefCell::new(&mut known.real));
        let real = |at: u64| {
            if !has(ours, at) {
                return at;
            }
            *moved
                .borrow_mut()
                .entry(at)
                .or_insert_with(|| probe.real(at, |to| has(ours, to)))
        };
        let moment = begun.elapsed().as_micros() as u64;
        let stack = &self.stack[..view.size];
        let which = (known.number, *thread);
        self.collector
            .sample(which, moment, view.registers, stack, view.inside, real);
        if self.collector.is_full() {
            self.look_for_written();
            self.collector.name_all();
        }
    }

    /// Takes the names that programs give to the code that they write.
    fn look_for_written(&mut self) {
        for (&(process, _), known) in &self.known {
            let text = kernel(|k| {
                let id = k
                    .tree
                    .find(ROOT, &format!("/tmp/perf-{process}.map"), true)
                    .ok()?;
                match &k.tree.node(id).kind {
                    Kind::File(data) if data.size() < LARGEST => {
                        shared::privately(|| Some(data.to_vec()))
                    }
                    _ => None,
                }
            });
            if let Some(text) = text {
                self.collector
                    .set_written(known.number, &String::from_utf8_lossy(&text));
            }
        }
    }
}

fn name(k: &Kernel, process: u32, number: u32) -> String {
    let Some(process) = k.processes.get(&process) else {
        return String::new();
    };
    let own = process.threads.get(&number).and_then(|t| t.name.clone());
    let program = process.info.path.rsplit('/').next().unwrap_or_default();
    match own {
        Some(own) if own != program => format!("{program} ({own})"),
        _ => program.to_owned(),
    }
}

/// Finds out which code a process has. Returns whether it is still there.
fn read_code(
    all: &mut HashMap<(u32, usize), Known>,
    collector: &mut Collector,
    key: (u32, usize),
) -> bool {
    let found = kernel(|k| {
        let process = k.processes.get(&key.0).filter(|p| p.ended.is_none())?;
        let is_same = std::rc::Rc::as_ptr(&process.info).addr() == key.1;
        is_same.then(|| shared::privately(|| code(k, process)))
    });
    let Some((ranges, ours, maps, files)) = found else {
        return false;
    };
    for (number, id, path) in files {
        if collector.has_file(number) {
            continue;
        }
        let data = kernel(|k| {
            let node = k.tree.node(id);
            match &node.kind {
                Kind::File(data) if node.number == number && data.size() < LARGEST => {
                    Some(data.same())
                }
                _ => None,
            }
        });
        collector.add_file(number, path, Box::new(Kept(data)));
    }
    let next = all.len() as u64;
    let number = all.get(&key).map_or(next, |k| k.number);
    collector.set_maps(number, maps, crate::memory::is_for_narrow());
    let known = Known {
        number,
        all: ranges,
        ours,
        looked: Instant::now(),
        real: HashMap::new(),
    };
    all.insert(key, known);
    true
}

/// Where a thread was.
struct View {
    registers: Registers,
    /// How much of its stack has been copied.
    size: usize,
    /// If it was not in its own code, what it was in.
    inside: Option<&'static str>,
}
