//! Finds out which function of a program has made a call, for [`crate::audit`].
//!
//! The process of the program only leaves its registers and a copy of its stack, which takes some
//! microseconds. The [inner](crate::inner) half does the rest, which needs the files.

use std::collections::HashMap;
use std::ops::{Deref, Range};

use silobox_audit::Record;
use silobox_profile::{Collector, Map, Place, Registers};

use crate::data::Data;
use crate::kernel::{Kernel, Process};
use crate::processes;
use crate::shared::{self, kernel};
use crate::tree::Kind;

/// The most of a stack that is copied.
const STACK: u64 = 24 << 10;
/// The most of the code that a program writes that is kept each time.
const DUMP: u64 = 4 << 20;
/// The largest file whose names are read.
const LARGEST: u64 = 1 << 30;

/// Where the code at some place comes from.
#[derive(Debug, Clone, Copy)]
enum From {
    /// The number of a file, and from where in it.
    File(u64, u64),
    /// This engine.
    Engine,
    /// The program has written it.
    Written,
}

/// Where a program was when it made a call. In the state of the container.
#[derive(Debug)]
pub struct Called {
    time: u64,
    process: u32,
    what: String,
    /// The next instruction, the stack, the frame, and in ARM where the function goes back to.
    registers: [u64; 4],
    stack: Vec<u8>,
    code: Vec<(Range<u64>, From)>,
    /// Those files, that may not be in the tree any more.
    files: Vec<(u64, String, Data)>,
    is_narrow: bool,
}

impl Called {
    /// Looks at the thread that asks. With the lock.
    pub fn of(k: &Kernel, what: &str, registers: [u64; 4], time: u64) -> Option<Self> {
        let number = processes::current();
        let process = k.processes.get(&number)?;
        let (code, files) = code(k, process);
        let [at, end, frame, link] = registers;
        let is_ours = |at: u64| process.memory.is_detour(at);
        // Some instructions of the program are not where they were, and it goes back to them.
        let real = |at: u64| {
            if is_ours(at) {
                crate::sampler::real_here(at, is_ours)
            } else {
                at
            }
        };
        let mut stack = Vec::new();
        for (range, ..) in process.memory.regions() {
            if range.contains(&end) {
                let size = (range.end - end).min(STACK);
                stack = process.memory.read(end, size).unwrap_or_default().to_vec();
            }
        }
        let ours: Vec<_> = code
            .iter()
            .filter(|c| matches!(c.1, From::Engine))
            .map(|c| c.0.clone())
            .collect();
        if let (Some(first), Some(last)) = (
            ours.iter().map(|r| r.start).min(),
            ours.iter().map(|r| r.end).max(),
        ) {
            for word in stack.as_chunks_mut::<8>().0 {
                let at = u64::from_le_bytes(*word);
                if (first..last).contains(&at) && ours.iter().any(|r| r.contains(&at)) {
                    *word = real(at).to_le_bytes();
                }
            }
        }
        Some(Self {
            time,
            process: number,
            what: what.to_owned(),
            registers: [real(at), end, frame, real(link)],
            stack,
            code,
            files,
            is_narrow: crate::memory::is_for_narrow(),
        })
    }

    /// About how much it takes.
    pub fn size(&self) -> usize {
        self.stack.len() + self.code.len() * 48 + self.files.len() * 100
    }
}

type Code = (Vec<(Range<u64>, From)>, Vec<(u64, String, Data)>);

/// The code that a process has.
fn code(k: &Kernel, process: &Process) -> Code {
    const RUNS: u32 = 4;
    let (mut all, mut files) = Code::default();
    for (range, rights, _) in process.memory.regions() {
        if rights & RUNS == 0 {
            continue;
        }
        if process.memory.is_detour(range.start) {
            all.push((range, From::Engine));
            continue;
        }
        let mut at = range.start;
        for (part, file) in process.memory.files_in(&range) {
            let node = k.tree.node(file.id);
            // One that is gone leaves its place to others.
            if node.number != file.number || part.start < at {
                continue;
            }
            if at < part.start {
                all.push((at..part.start, From::Written));
            }
            at = part.end;
            all.push((part, From::File(file.number, file.offset)));
            if files
                .iter()
                .any(|f: &(u64, String, Data)| f.0 == file.number)
            {
                continue;
            }
            let path = match k.tree.place_of(file.id) {
                Some((above, name)) => {
                    format!("{}/{name}", k.tree.path(above).trim_end_matches('/'))
                }
                None => "[deleted]".into(),
            };
            if let Kind::File(data) = &node.kind
                && data.size() < LARGEST
            {
                files.push((file.number, path, data.same()));
            }
        }
        if at < range.end {
            all.push((at..range.end, From::Written));
        }
    }
    (all, files)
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

/// Memory of the program that has code which is in no file, if there is any there.
pub fn written(k: &Kernel, wanted: &Range<u64>) -> Option<Vec<u8>> {
    let process = k.processes.get(&processes::current())?;
    let (all, _) = code(k, process);
    let is_there = |r: &Range<u64>| r.start < wanted.end && wanted.start < r.end;
    let one = all
        .into_iter()
        .find(|(r, from)| matches!(from, From::Written) && is_there(r))?;
    let range = one.0.start.max(wanted.start)..one.0.end.min(wanted.end);
    let size = (range.end - range.start).min(DUMP);
    process
        .memory
        .read(range.start, size)
        .ok()
        .map(<[u8]>::to_vec)
}

/// Gives names to the functions.
pub struct Finder(Collector);

impl Finder {
    pub fn new() -> Self {
        Self(Collector::new(0, 1))
    }

    /// Takes one from the state of the container, and tells who made the call.
    pub fn find(&mut self, called: Called) -> (u64, Record) {
        let mut new: HashMap<u64, (String, Data)> = HashMap::new();
        let known = |number| self.0.has_file(number);
        // What it has was made there, and has to end there.
        let (time, process, what, registers, stack, code, is_narrow) = kernel(|_| {
            let Called {
                time,
                process,
                what,
                registers,
                stack,
                code,
                files,
                is_narrow,
            } = called;
            for (number, path, data) in files {
                if !known(number) {
                    shared::privately(|| new.insert(number, (path.clone(), data)));
                }
            }
            let copy = shared::privately(|| (what.clone(), stack.clone(), code.clone()));
            (time, process, copy.0, registers, copy.1, copy.2, is_narrow)
        });
        for (number, (path, data)) in new {
            self.0.add_file(number, path, Box::new(Kept(Some(data))));
        }
        let maps = code.into_iter().map(|(range, from)| Map {
            range,
            place: match from {
                From::File(number, offset) => Place::File(number, offset),
                From::Engine => Place::Other("[silobox]"),
                From::Written => Place::Written,
            },
        });
        let [at, end, frame, link] = registers;
        let registers = Registers {
            at,
            stack: end,
            frame,
            link,
        };
        let frames = self.0.who(maps.collect(), is_narrow, registers, &stack);
        (time, Record::Calls(process, what, frames))
    }
}
