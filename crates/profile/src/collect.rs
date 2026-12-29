//! Makes a profile from what the engines see.

use std::collections::HashMap;
use std::ops::{Deref, Range};
use std::sync::Arc;

use framehop::{CacheNative, FrameAddress, UnwindRegsNative, UnwinderNative};

use serde::{Deserialize, Serialize};

use crate::code::{around, ends_with_call, slot, target, through};
use crate::elf::{File, Names};
use crate::{Counter, DEEPEST, Profile, Thread};

/// With how many stacks that have no names yet they get them, for memory not to grow without end.
const MANY: usize = 100_000;
/// The most samples whose moment is kept.
const MOMENTS: usize = 4_000_000;
/// The most different stacks. After that, what is new only counts for its innermost function.
const STACKS: usize = 1_000_000;

/// A piece of memory of a process with code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Map {
    /// Where it is.
    pub range: Range<u64>,
    /// Where it comes from.
    pub place: Place,
}

/// Where the code in memory comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// A file, by the number that whoever collects has given to it, and from where in it.
    File(u64, u64),
    /// Something else, with a name.
    Other(&'static str),
    /// The program has written it.
    Written,
}

/// The registers that tell where a thread is.
#[derive(Debug, Default, Clone, Copy)]
pub struct Registers {
    /// The next instruction.
    pub at: u64,
    /// The end of the stack.
    pub stack: u64,
    /// The one that programs may use for the start of a frame.
    pub frame: u64,
    /// In ARM, where the function goes back to.
    pub link: u64,
}

struct Known {
    name: String,
    how: File,
    bytes: Box<dyn Deref<Target = [u8]>>,
    names: Option<Names>,
}

/// The code of a process at some moment.
struct Process {
    /// The number that whoever collects gives to it.
    number: u64,
    maps: Vec<Map>,
    unwinder: UnwinderNative<Arc<[u8]>>,
    cache: CacheNative,
    is_narrow: bool,
}

/// A function that was running, or had called another one.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Frame {
    /// The file that it is in.
    pub file: String,
    /// Its name, if it is known.
    pub function: String,
    /// Where it goes on, as the file tells its addresses.
    pub address: u64,
    /// Whether it is only likely that it was there: something that looks so was in the stack.
    pub is_guess: bool,
    /// The instructions around, for the first one that is not of the system.
    pub code: Vec<String>,
}

/// Puts numbers to things.
#[derive(Default)]
struct Numbers<T>(HashMap<T, u32>, Vec<T>);

impl<T: Clone + Eq + std::hash::Hash> Numbers<T> {
    fn of(&mut self, what: T) -> u32 {
        if let Some(&number) = self.0.get(&what) {
            return number;
        }
        let number = self.1.len() as u32;
        self.1.push(what.clone());
        self.0.insert(what, number);
        number
    }
}

/// A sample without names: thread, moment, what goes inside, and addresses from the innermost.
struct Raw {
    thread: u32,
    /// Its place among the processes.
    process: usize,
    moment: u64,
    inside: Option<&'static str>,
    stack: Vec<u64>,
}

/// Puts samples together.
#[derive(Default)]
pub struct Collector {
    known: HashMap<u64, Known>,
    /// All that there have been, as each was with each of its maps.
    processes: Vec<Process>,
    /// Which one each is now.
    current: HashMap<u64, usize>,
    /// The names of what programs have written, if they tell them.
    written: HashMap<u64, Vec<(u64, u64, String)>>,
    threads: HashMap<(u32, u32), u32>,
    raw: Vec<Raw>,
    files: Numbers<String>,
    functions: Numbers<(String, u32)>,
    stacks: Numbers<Vec<u32>>,
    counts: HashMap<(u32, u32), u64>,
    profile: Profile,
}

impl Collector {
    /// To take so many samples per second, in a computer with these processors.
    pub fn new(rate: u32, processors: usize) -> Self {
        let mut it = Self::default();
        it.profile.rate = rate;
        it.profile.processors = processors as u32;
        it
    }

    /// Whether it already has a file.
    pub fn has_file(&self, number: u64) -> bool {
        self.known.contains_key(&number)
    }

    /// Takes a file, with its number.
    pub fn add_file(&mut self, number: u64, name: String, bytes: Box<dyn Deref<Target = [u8]>>) {
        let known = Known {
            name,
            how: File::read(&bytes),
            bytes,
            names: None,
        };
        self.known.insert(number, known);
    }

    /// Tells the code that a process has. Whoever collects gives it a number, which has to be another
    /// one when it becomes another program.
    pub fn set_maps(&mut self, process: u64, maps: Vec<Map>, is_narrow: bool) {
        if self.now(process).is_some_and(|p| p.maps == maps) {
            return;
        }
        let mut unwinder = UnwinderNative::new();
        for map in &maps {
            if let Place::File(number, offset) = map.place
                && let Some(known) = self.known.get(&number)
                && let Some(module) = known.how.module(map.range.clone(), offset)
            {
                unwinder.add_module(module);
            }
        }
        if let Some(&old) = self.current.get(&process) {
            // Only its names are needed.
            self.processes[old].unwinder = UnwinderNative::new();
        }
        self.current.insert(process, self.processes.len());
        self.processes.push(Process {
            number: process,
            maps,
            unwinder,
            cache: CacheNative::new(),
            is_narrow,
        });
    }

    /// Takes the text where a program tells the names of the code that it writes, as `perf` wants it
    /// in `/tmp/perf-PROCESS.map`.
    pub fn set_written(&mut self, process: u64, text: &str) {
        let one = |line: &str| {
            let mut words = line.splitn(3, ' ');
            let mut number =
                || u64::from_str_radix(words.next()?.trim_start_matches("0x"), 16).ok();
            let (start, size) = (number()?, number()?);
            Some((
                start,
                start.checked_add(size)?,
                words.next()?.trim().to_owned(),
            ))
        };
        // The last one is the one that counts, if the program uses the same memory again.
        let mut all: Vec<_> = text.lines().rev().filter_map(one).collect();
        all.sort_by_key(|w| w.0);
        all.dedup_by_key(|w| w.0);
        self.written.insert(process, all);
    }

    /// Whether a process has code at an address that it has told about.
    pub fn has_code(&self, process: u64, at: u64) -> bool {
        self.now(process).is_some_and(|p| p.find(at).is_some())
    }

    fn now(&self, process: u64) -> Option<&Process> {
        self.processes.get(*self.current.get(&process)?)
    }

    /// The number of a thread here.
    pub fn thread(&mut self, process: u32, number: u32, name: impl FnOnce() -> String) -> u32 {
        let threads = &mut self.profile.threads;
        *self.threads.entry((process, number)).or_insert_with(|| {
            threads.push(Thread {
                process,
                number,
                name: name(),
                used: 0,
            });
            threads.len() as u32 - 1
        })
    }

    /// Tells how a thread is called now, and how much more time it has used, in microseconds.
    pub fn add_time(&mut self, thread: u32, used: u64) {
        if let Some(thread) = self.profile.threads.get_mut(thread as usize) {
            thread.used += used;
        }
    }

    /// Takes a sample of a thread: the moment, in microseconds, its registers, and a copy of its stack
    /// from [`Registers::stack`] on. `inside` is what was running in its name, if it was not its own
    /// code, and `real` gives the address that some code had before anybody moved it.
    pub fn sample(
        &mut self,
        (process, thread): (u64, u32),
        moment: u64,
        registers: Registers,
        stack: &[u8],
        inside: Option<&'static str>,
        real: impl Fn(u64) -> u64,
    ) {
        let Some(&process) = self.current.get(&process) else {
            return;
        };
        let known = &mut self.processes[process];
        self.raw.push(Raw {
            thread,
            process,
            moment,
            inside,
            stack: known.unwind(registers, stack, real),
        });
    }

    /// Whether there are so many samples without names that it is time to [give them](Self::name_all).
    pub fn is_full(&self) -> bool {
        self.raw.len() >= MANY
    }

    /// Gives names to what has none, once whoever collects has told those of the code that programs
    /// [have written](Self::set_written).
    pub fn name_all(&mut self) {
        let mut seen = HashMap::new();
        for raw in std::mem::take(&mut self.raw) {
            let mut stack = Vec::with_capacity(raw.stack.len() + 1);
            for (i, &at) in raw.stack.iter().enumerate().rev() {
                // The ones of who called are where it goes on after that.
                let at = if i == 0 && raw.inside.is_none() {
                    at
                } else {
                    at.wrapping_sub(1)
                };
                let number = *seen
                    .entry((raw.process, at))
                    .or_insert_with(|| self.function(raw.process, at));
                stack.push(number);
            }
            if let Some(inside) = raw.inside {
                let file = self.files.of("[silobox]".into());
                stack.push(self.functions.of((inside.into(), file)));
            }
            if stack.is_empty() {
                let file = self.files.of("[unknown]".into());
                stack.push(self.functions.of(("[unknown]".into(), file)));
            }
            if self.stacks.1.len() >= STACKS && !self.stacks.0.contains_key(&stack) {
                stack.drain(..stack.len() - 1);
            }
            let stack = self.stacks.of(stack);
            *self.counts.entry((raw.thread, stack)).or_default() += 1;
            if self.profile.samples.len() < MOMENTS {
                self.profile.samples.push((raw.moment, raw.thread, stack));
            }
        }
    }

    /// The functions that a thread was in when it made a call, from the innermost. Every address has to
    /// be where the code was before anybody moved it.
    pub fn who(
        &mut self,
        maps: Vec<Map>,
        is_narrow: bool,
        registers: Registers,
        stack: &[u8],
    ) -> Vec<Frame> {
        const NOBODY: u64 = u64::MAX;
        self.set_maps(NOBODY, maps, is_narrow);
        self.current.remove(&NOBODY);
        let Some(process) = self.processes.len().checked_sub(1) else {
            return Vec::new();
        };
        let stack = self.processes[process].search(&mut self.known, registers, stack);
        let mut has_code = false;
        let mut frames = Vec::with_capacity(stack.len());
        for (at, is_guess) in stack {
            let (file, function) = self.name(process, at.wrapping_sub(1));
            let base = file.rsplit('/').next().unwrap_or_default();
            // What all programs use to call the system says nothing.
            let is_of_all = [
                "libc.",
                "libc-",
                "ld-",
                "ld.",
                "libpthread",
                "[vdso]",
                "[silobox]",
            ]
            .iter()
            .any(|s| base.starts_with(s));
            let (mut address, mut code) = (at, Vec::new());
            let map = self.processes[process].find(at.wrapping_sub(1));
            if let Some((map, &Place::File(number, offset))) = map.map(|m| (m, &m.place))
                && let Some(known) = self.known.get(&number)
            {
                let place = (at - map.range.start).wrapping_add(offset);
                address = known.how.address(place - 1).map_or(place, |a| a + 1);
                if !is_of_all && !has_code {
                    const BEFORE: u64 = 96;
                    let first = place.saturating_sub(BEFORE);
                    let last = (place + BEFORE).min(known.bytes.len() as u64);
                    let bytes = known.bytes.get(first as usize..last as usize);
                    let start = address.wrapping_sub(place - first);
                    code = around(
                        bytes.unwrap_or_default(),
                        start,
                        (place - first) as usize,
                        is_narrow,
                    );
                    has_code = true;
                }
            }
            frames.push(Frame {
                file,
                function: function.unwrap_or_default(),
                address,
                is_guess,
                code,
            });
        }
        // Nothing of it is needed any more.
        self.processes.pop();
        frames
    }

    /// The number of the function at an address.
    fn function(&mut self, process: usize, at: u64) -> u32 {
        let (file, name) = self.name(process, at);
        let file = self.files.of(file);
        self.functions
            .of((name.unwrap_or_else(|| "[unknown]".into()), file))
    }

    /// The file and the function at an address.
    fn name(&mut self, process: usize, at: u64) -> (String, Option<String>) {
        let known = &self.processes[process];
        let map = known.find(at);
        match map.map(|m| (m, &m.place)) {
            Some((map, &Place::File(number, offset))) => match self.known.get_mut(&number) {
                Some(file) => {
                    let names = file.names.get_or_insert_with(|| Names::read(&file.bytes));
                    let address = file
                        .how
                        .address((at - map.range.start).wrapping_add(offset));
                    let name = address.and_then(|a| names.find(a));
                    (file.name.clone(), name)
                }
                None => ("[unknown]".into(), None),
            },
            Some((_, Place::Other(name))) => ((*name).into(), Some((*name).into())),
            Some((_, Place::Written)) => {
                let all = self
                    .written
                    .get(&known.number)
                    .map_or(&[][..], Vec::as_slice);
                let after = all.partition_point(|w| w.0 <= at);
                let name = after.checked_sub(1).map(|i| &all[i]).filter(|w| at < w.1);
                ("[written by the program]".into(), name.map(|w| w.2.clone()))
            }
            None => ("[unknown]".into(), None),
        }
    }

    /// The profile of all that has been seen, that took `time` microseconds.
    pub fn finish(mut self, time: u64) -> Profile {
        self.name_all();
        if self.profile.samples.len() == MOMENTS {
            self.profile
                .notes
                .push("only the first samples have their moment".into());
        }
        let mut counts: Vec<_> = self
            .counts
            .into_iter()
            .map(|((t, s), n)| (t, s, n))
            .collect();
        counts.sort_unstable();
        Profile {
            time,
            files: self.files.1,
            functions: self.functions.1,
            stacks: self.stacks.1,
            counts,
            ..self.profile
        }
    }

    /// Adds what the processor has counted.
    pub fn add_counter(&mut self, which: Counter, more: u64) {
        let all = &mut self.profile.counters;
        match all.iter_mut().find(|c| c.0 == which) {
            Some(one) => one.1 = one.1.saturating_add(more),
            None => all.push((which, more)),
        }
    }

    /// Something that whoever reads the profile has to know.
    pub fn note(&mut self, what: &str) {
        if !self.profile.notes.iter().any(|n| n == what) {
            self.profile.notes.push(what.into());
        }
    }
}

/// Whether something may have called a function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fits {
    /// It is the one that it calls.
    Yes,
    /// Nobody knows which one it calls.
    Maybe,
    /// It calls another one, which may have left its place to this.
    No,
}

/// Whether what is before a place of a file may have called the function that has the other one. Each is
/// the number of the file, and where it is there.
fn calls(files: &mut HashMap<u64, Known>, caller: (u64, u64), callee: Option<(u64, u64)>) -> Fits {
    /// The most that a function is supposed to have, if nobody knows where it starts.
    const LONG: u64 = 32 << 10;
    let Some(callee) = callee else {
        return Fits::Maybe;
    };
    let (address, start) = {
        let Some(file) = files.get_mut(&callee.0) else {
            return Fits::Maybe;
        };
        let names = file.names.get_or_insert_with(|| Names::read(&file.bytes));
        let Some(address) = file.how.address(callee.1 - 1) else {
            return Fits::Maybe;
        };
        (address, names.start(address))
    };
    let Some(file) = files.get_mut(&caller.0) else {
        return Fits::Maybe;
    };
    let names = file.names.get_or_insert_with(|| Names::read(&file.bytes));
    let Some(after) = file.how.address(caller.1 - 1).map(|a| a + 1) else {
        return Fits::Maybe;
    };
    let before = &file.bytes[caller.1.saturating_sub(8) as usize..caller.1 as usize];
    let mut name = through(before, after).and_then(|slot| names.at_slot(slot).map(str::to_owned));
    // It may go through a register, and then nobody knows where.
    let to = match target(before, after) {
        Some(to) => to,
        None if name.is_some() => 0,
        None => return Fits::Maybe,
    };
    if name.is_none() && names.is_link(to) {
        let code = file
            .bytes
            .get((caller.1.wrapping_add(to).wrapping_sub(after)) as usize..);
        name = code
            .and_then(|code| slot(code, to))
            .and_then(|slot| names.at_slot(slot))
            .map(str::to_owned);
        if name.is_none() {
            return Fits::Maybe;
        }
    }
    let to = match name {
        Some(name) => {
            let names = files.get(&callee.0).and_then(|f| f.names.as_ref());
            match names.and_then(|n| n.place(&name)) {
                Some(to) => to,
                None => return Fits::No,
            }
        }
        None if caller.0 != callee.0 => return Fits::No,
        None => to,
    };
    let fits = match start {
        Some(start) => start == to,
        None => (address.saturating_sub(LONG)..=address).contains(&to),
    };
    if fits { Fits::Yes } else { Fits::No }
}

impl Process {
    fn find(&self, at: u64) -> Option<&Map> {
        self.maps.iter().find(|m| m.range.contains(&at))
    }

    /// The addresses of the functions that a thread is in, from the innermost.
    fn unwind(&mut self, from: Registers, stack: &[u8], real: impl Fn(u64) -> u64) -> Vec<u64> {
        let at = real(from.at);
        if self.is_narrow {
            return self.unwind_narrow(Registers { at, ..from }, stack, real);
        }
        let mut read = |at: u64| {
            let start = usize::try_from(at.wrapping_sub(from.stack)).map_err(|_| ())?;
            let bytes = stack.get(start..).and_then(|s| s.first_chunk()).ok_or(())?;
            Ok(u64::from_le_bytes(*bytes))
        };
        #[cfg(target_arch = "x86_64")]
        let mut registers = UnwindRegsNative::new(at, from.stack, from.frame);
        #[cfg(target_arch = "aarch64")]
        let mut registers = UnwindRegsNative::new(real(from.link), from.stack, from.frame);
        let mut address = FrameAddress::from_instruction_pointer(at);
        let mut out = Vec::new();
        while out.len() < DEEPEST {
            let here = real(address.address());
            if !out.is_empty() && self.find(here.wrapping_sub(1)).is_none() {
                break;
            }
            out.push(here);
            address = match address {
                FrameAddress::InstructionPointer(_) => FrameAddress::from_instruction_pointer(here),
                FrameAddress::ReturnAddress(_) => match FrameAddress::from_return_address(here) {
                    Some(address) => address,
                    None => break,
                },
            };
            let next =
                self.unwinder
                    .unwind_frame(address, &mut registers, &mut self.cache, &mut read);
            match next {
                Ok(Some(next)) => address = next,
                _ => break,
            }
        }
        out
    }

    /// The same as [`Self::unwind`] when all the code is where it was. Where nothing tells who called, it
    /// looks in the stack for what seems to be where a call goes back to, and says so.
    fn search(
        &mut self,
        files: &mut HashMap<u64, Known>,
        from: Registers,
        stack: &[u8],
    ) -> Vec<(u64, bool)> {
        /// How far it looks, in words, and how many it finds so at most.
        const FAR: usize = 2048;
        const GUESSES: usize = 24;
        let size = if self.is_narrow { 4 } else { 8 };
        let word = |at: u64| -> Result<u64, ()> {
            let start = usize::try_from(at.wrapping_sub(from.stack)).map_err(|_| ())?;
            let bytes = stack.get(start..).and_then(|s| s.get(..size)).ok_or(())?;
            let mut all = [0; 8];
            all[..size].copy_from_slice(bytes);
            Ok(u64::from_le_bytes(all))
        };
        let file = |at: u64| {
            let map = self
                .maps
                .iter()
                .find(|m| m.range.contains(&at.wrapping_sub(1)))?;
            let Place::File(number, offset) = map.place else {
                return Some((map, None));
            };
            let place = (at - map.range.start).wrapping_add(offset);
            Some((map, Some((number, place))))
        };
        #[cfg(target_arch = "x86_64")]
        let mut registers = UnwindRegsNative::new(from.at, from.stack, from.frame);
        #[cfg(target_arch = "aarch64")]
        let mut registers = UnwindRegsNative::new(from.link, from.stack, from.frame);
        let mut address = FrameAddress::from_instruction_pointer(from.at);
        let (mut out, mut guesses) = (vec![(from.at, false)], 0);
        while out.len() < DEEPEST {
            let here = address.address();
            let known = file(here).and_then(|f| files.get(&f.1?.0));
            if known.is_some_and(|f| f.how.tells_frames()) {
                let next = self.unwinder.unwind_frame(
                    address,
                    &mut registers,
                    &mut self.cache,
                    &mut |at| word(at),
                );
                match next {
                    // It is the last one.
                    Ok(None) => break,
                    Ok(Some(next)) if file(next.address()).is_some() => {
                        address = next;
                        out.push((next.address(), false));
                        continue;
                    }
                    _ => {}
                }
            }
            guesses += 1;
            if guesses > GUESSES {
                break;
            }
            // In ARM the innermost one may not have left it in the stack.
            let is_link = |at: u64| match file(at) {
                Some((_, Some((number, place)))) => files.get(&number).is_some_and(|f| {
                    let before = f
                        .bytes
                        .get(place.saturating_sub(8) as usize..place as usize);
                    before.is_some_and(ends_with_call)
                }),
                _ => false,
            };
            #[cfg(target_arch = "aarch64")]
            if out.len() == 1 && is_link(from.link) {
                out.push((from.link, true));
                address = FrameAddress::from_instruction_pointer(from.link);
                continue;
            }
            let start = registers.sp().next_multiple_of(size as u64);
            let places = (0..FAR).map(|i| start + (i * size) as u64);
            let all = places.map_while(|at| Some((at, word(at).ok()?)));
            let all: Vec<_> = all.filter(|&(_, value)| is_link(value)).collect();
            // What is left of calls that are over says that it called something else.
            let callee = file(here).and_then(|f| f.1);
            let mut how = |sure| {
                all.iter().find(|&&(_, value)| {
                    let caller = file(value).and_then(|f| f.1);
                    let fits = caller.map(|caller| calls(files, caller, callee));
                    fits == Some(sure)
                })
            };
            let found = how(Fits::Yes).or_else(|| how(Fits::Maybe)).or(all.first());
            let Some(&(at, value)) = found else { break };
            out.push((value, true));
            let Some(next) = FrameAddress::from_return_address(value) else {
                break;
            };
            address = next;
            #[cfg(target_arch = "x86_64")]
            {
                registers = UnwindRegsNative::new(value, at + size as u64, registers.bp());
            }
            #[cfg(target_arch = "aarch64")]
            {
                registers = UnwindRegsNative::new(value, at + size as u64, registers.fp());
            }
        }
        out
    }

    /// The same for a program of 32 bits, which only works if it keeps where its frames start.
    fn unwind_narrow(&self, from: Registers, stack: &[u8], real: impl Fn(u64) -> u64) -> Vec<u64> {
        let word = |at: u64| {
            let start = usize::try_from(at.checked_sub(from.stack)?).ok()?;
            Some(u64::from(u32::from_le_bytes(
                *stack.get(start..)?.first_chunk()?,
            )))
        };
        let mut out = vec![from.at];
        let mut frame = from.frame;
        while out.len() < DEEPEST {
            let (Some(next), Some(back)) = (word(frame), word(frame + 4)) else {
                break;
            };
            let back = real(back);
            if self.find(back.wrapping_sub(1)).is_none() {
                break;
            }
            out.push(back);
            if next <= frame {
                break;
            }
            frame = next;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A process whose code has no file: only frames that are linked tell who called.
    fn collector(is_narrow: bool) -> Collector {
        let mut it = Collector::new(100, 1);
        let map = |range, place| Map { range, place };
        let maps = vec![
            map(0x1000..0x2000, Place::Written),
            map(0x3000..0x4000, Place::Other("[vdso]")),
        ];
        it.set_maps(7, maps, is_narrow);
        it.set_written(
            7,
            "1000 100 one\n1100 100 two words\nwrong\n1100 80 newer\n",
        );
        it
    }

    #[test]
    fn frames_that_are_linked() {
        for size in [8, 4] {
            let mut it = collector(size == 4);
            let thread = it.thread(1, 2, || "t".into());
            let mut stack = vec![0_u8; 64];
            let mut put = |at: usize, value: u64| {
                stack[at..at + size].copy_from_slice(&value.to_le_bytes()[..size]);
            };
            // A frame at 16, whose caller has its own at 32, that goes back to nowhere.
            put(16, 0x8000 + 32);
            put(16 + size, 0x1010);
            put(32, 0);
            put(32 + size, 0x9999);
            let registers = Registers {
                at: 0x5000,
                stack: 0x8000,
                frame: 0x8010,
                link: 0x1010,
            };
            for moment in 0..3 {
                let real = |at| if at == 0x5000 { 0x1110 } else { at };
                it.sample((7, thread), moment, registers, &stack, None, real);
            }
            it.sample((7, thread), 9, registers, &[], Some("[a call]"), |_| {
                0x3000 + 1
            });
            let made = it.finish(10);
            assert_eq!(made.count(), 4);
            let named = |s: &[u32]| -> Vec<&str> {
                s.iter()
                    .map(|&f| made.functions[f as usize].0.as_str())
                    .collect()
            };
            let all: Vec<_> = made
                .counts
                .iter()
                .map(|c| (named(&made.stacks[c.1 as usize]), c.2))
                .collect();
            assert!(all.contains(&(vec!["one", "newer"], 3)), "{all:?}");
            assert_eq!(all.last().unwrap().0.last(), Some(&"[a call]"));
            assert_eq!(made.samples.len(), 4);
        }
    }
}
