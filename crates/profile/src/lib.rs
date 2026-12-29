//! Tells where programs spend their time, from samples of their stacks.
//!
//! The engines look at the registers and at the stack of each thread that is running, some times per
//! second. [`Collector`] finds out from that who had called whom, and gives names to it with what the
//! files of the programs say. What comes out is a [`Profile`], that can be written in the formats that
//! other tools read, compared with another one, or told in a few lines.
//!
//! What it reads is of the programs of a container, which may lie: no address, size or name of them
//! is trusted.

mod calls;
mod code;
mod collect;
mod elf;
mod report;
mod session;

use serde::{Deserialize, Serialize};

pub use calls::call_name;
pub use code::around;
pub use collect::{Collector, Frame, Map, Place, Registers};
pub use report::{Format, compare, summary, write};

pub use session::Session;

/// How many samples per second, if nobody says. Not a round number, for them not to go in step with
/// what a program does each hundredth of a second.
pub const RATE: u32 = 997;
/// The most that can be asked for.
pub const FASTEST: u32 = 10_000;
/// The most frames of a stack.
const DEEPEST: usize = 256;

/// Where some programs spent their time.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    /// How many samples per second were asked for.
    pub rate: u32,
    /// How long it took, in microseconds.
    pub time: u64,
    /// How many processors there are.
    pub processors: u32,
    /// The files where functions are.
    pub files: Vec<String>,
    /// The functions, and in which file each is.
    pub functions: Vec<(String, u32)>,
    /// The stacks: functions by their number, from the outermost to the innermost.
    pub stacks: Vec<Vec<u32>>,
    /// The threads.
    pub threads: Vec<Thread>,
    /// How many times each stack was seen in each thread: thread, stack and times.
    pub counts: Vec<(u32, u32, u64)>,
    /// When each sample was taken, in microseconds, and its thread and stack. There may be fewer than
    /// there were.
    pub samples: Vec<(u64, u32, u32)>,
    /// What the processor counted while the threads ran, where the system lets it be read.
    #[serde(default)]
    pub counters: Vec<(Counter, u64)>,
    /// What whoever reads it has to know.
    pub notes: Vec<String>,
}

/// What processors count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Counter {
    /// Turns of its clock.
    Cycles,
    /// Instructions that were done.
    Instructions,
    /// Times that the last cache was asked for something.
    CacheUses,
    /// Those in which it did not have it, so the memory had to give it.
    CacheMisses,
    /// Jumps.
    Branches,
    /// Those that it had not guessed.
    BranchMisses,
}

/// A thread that was seen running.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Thread {
    /// The process.
    pub process: u32,
    /// Its own number.
    pub number: u32,
    /// How it is called.
    pub name: String,
    /// The time of processor that it used meanwhile, in microseconds, if it is known.
    pub used: u64,
}

impl Profile {
    /// Reads one that has been kept, or that comes from who may lie.
    pub fn read(bytes: &[u8]) -> Result<Self, String> {
        let mut it: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let is_right = it.functions.iter().all(|f| (f.1 as usize) < it.files.len())
            && it.stacks.iter().all(|s| {
                s.len() <= DEEPEST + 1 && s.iter().all(|&f| (f as usize) < it.functions.len())
            })
            && it.counts.iter().all(|&(t, s, _)| it.has(t, s))
            && it.samples.iter().all(|&(_, t, s)| it.has(t, s));
        if !is_right {
            return Err("it speaks of things that are not there".into());
        }
        it.files.iter_mut().for_each(clean);
        it.functions.iter_mut().for_each(|f| clean(&mut f.0));
        it.threads.iter_mut().for_each(|t| clean(&mut t.name));
        it.notes.iter_mut().for_each(clean);
        // For sums not to be too large.
        it.counts.iter_mut().for_each(|c| c.2 = c.2.min(1 << 40));
        it.threads
            .iter_mut()
            .for_each(|t| t.used = t.used.min(1 << 50));
        Ok(it)
    }

    /// What a counter had, if it was read.
    pub fn counter(&self, which: Counter) -> Option<u64> {
        let found = self.counters.iter().find(|c| c.0 == which);
        found.map(|c| c.1)
    }

    fn has(&self, thread: u32, stack: u32) -> bool {
        (thread as usize) < self.threads.len() && (stack as usize) < self.stacks.len()
    }

    /// As [`Self::read`] wants it.
    pub fn bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// How many samples there are.
    pub fn count(&self) -> u64 {
        self.counts.iter().map(|c| c.2).sum()
    }
}

/// Takes out of a name what a terminal would obey, or could hide something.
fn clean(name: &mut String) {
    let is_bad = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    if name.contains(is_bad) {
        *name = name.replace(is_bad, "?");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_lies_is_not_read() {
        let mut one = Profile {
            files: vec!["a".into()],
            functions: vec![("f\u{1b}[2J".into(), 0)],
            stacks: vec![vec![0]],
            threads: vec![Thread::default()],
            counts: vec![(0, 0, 3)],
            ..Profile::default()
        };
        let read = Profile::read(&one.bytes()).unwrap();
        assert_eq!(read.functions[0].0, "f?[2J");
        assert_eq!(read.count(), 3);
        one.counts.push((0, 1, 1));
        assert!(Profile::read(&one.bytes()).is_err());
        one.counts.pop();
        one.stacks.push(vec![1]);
        assert!(Profile::read(&one.bytes()).is_err());
        assert!(Profile::read(b"{").is_err());
    }
}
