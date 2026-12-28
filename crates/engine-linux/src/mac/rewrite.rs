//! Changes the instructions that programs cannot use here: the calls to the system, which would be
//! made to macOS, and those that use the register with the address of what belongs to the thread,
//! which macOS forgets. Each one becomes a jump to a detour that does its work.
//!
//! All the instructions of arm64 have the same size, so each can be changed alone.

use std::ops::Range;

pub use crate::codes::*;
use crate::{low, thread};

/// Changes when code made by another silobox cannot be used.
pub const VERSION: u32 = 1006;

/// The size of a detour. None is in two pages, nor in two pieces of this size.
pub const DETOUR: usize = 32;

/// Lines of 64 bytes, and code that has to be told when it changes. It is never less than what the
/// processor needs.
const CACHES: u64 = 0x8444_c004;

const NOTHING: u32 = 0xd503_201f;

/// `svc #0`
pub const CALL: u32 = 0xd400_0001;
/// What stops a program where somebody who looks at it has written an instruction that would have to
/// be changed.
pub const STOP: u32 = 0xd420_b620;

/// What an instruction that has to be changed does.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Work {
    /// `svc #0`
    Call,
    /// The same, for a thread to end. Its stack may already be of another: Go does it.
    End,
    /// `mrs xN, tpidr_el0`
    Get(u32),
    /// `msr tpidr_el0, xN`
    Set(u32),
    /// `mrs xN, ctr_el0`, how the caches are, which macOS does not let programs know.
    Caches(u32),
    /// One that may lead to a program that is [below 4 GB](low).
    Leave(u32),
}

impl Work {
    fn of(word: u32) -> Option<Self> {
        match word {
            CALL => Some(Self::Call),
            // To the register that is always zero, it does nothing.
            0xd53b_d040..=0xd53b_d05e => Some(Self::Get(word & 31)),
            0xd51b_d040..=0xd51b_d05f => Some(Self::Set(word & 31)),
            0xd53b_0020..=0xd53b_003e => Some(Self::Caches(word & 31)),
            _ => None,
        }
    }

    /// The same for the code of libraries.
    fn of_library(word: u32, is_low: bool) -> Option<Self> {
        let leaves = is_low && low::from_library(word, 0, 0).is_some();
        Self::of(word).or(leaves.then_some(Self::Leave(word)))
    }

    /// What does it, but for the jump back.
    fn words(self, site: u64, detour: u64) -> Vec<u32> {
        match self {
            Self::Call => thread::call_code(),
            Self::End => thread::end_code(),
            Self::Get(register) => thread::get_pointer_code(register),
            Self::Set(register) => thread::set_pointer_code(register),
            Self::Caches(register) => low::load(register, CACHES),
            Self::Leave(word) => low::from_library(word, site, detour).unwrap_or_default(),
        }
    }
}

/// Whether an instruction is the call that ends a thread, by the one `before` it.
fn ends(word: u32, before: Option<u32>) -> bool {
    /// `mov x8, #93`
    const NUMBER: u32 = 0xd280_0ba8;
    Work::of(word) == Some(Work::Call) && before == Some(NUMBER)
}

/// Whether an instruction has to be changed in every program.
pub fn changes(word: u32) -> bool {
    Work::of(word).is_some()
}

/// Does the work of one of those with the registers of this thread, but for calls. Returns whether it
/// was one.
pub fn does(word: u32, registers: &mut [u64]) -> bool {
    let mut set = |to: u32, value| registers[to as usize] = value;
    match Work::of(word) {
        Some(Work::Get(to)) => set(to, thread::own_pointer()),
        Some(Work::Caches(to)) => set(to, CACHES),
        Some(Work::Set(31)) => thread::set_own_pointer(0),
        Some(Work::Set(from)) => thread::set_own_pointer(registers[from as usize]),
        _ => return false,
    }
    true
}

/// Which instruction, at `site`, has a detour at `detour` with these words. Nothing if it is not one.
pub fn original(words: &[u32], site: u64, detour: u64) -> Option<u32> {
    let own = [CALL].into_iter().map(|w| (w, Work::Call));
    let own = own.chain([(CALL, Work::End)]);
    let others =
        (0..32).flat_map(|register| [0xd53b_d040, 0xd51b_d040, 0xd53b_0020].map(|w| w | register));
    let others = others.filter_map(|w| Some((w, Work::of(w)?)));
    // `br`, `blr` and `ret`
    let leaves = (0..32)
        .flat_map(|register| [0xd61f_0000, 0xd63f_0000, 0xd65f_0000].map(|w| w | register << 5));
    let leaves = leaves.map(|w| (w, Work::Leave(w)));
    let mut all = own.chain(others).chain(leaves);
    all.find_map(|(word, work)| {
        let does = work.words(site, detour);
        (!does.is_empty() && words.starts_with(&does)).then_some(word)
    })
}

/// What does the work of an instruction that has to be changed, but for the jump back. It is after
/// another one.
pub fn instead(word: u32, before: Option<u32>) -> Option<Vec<u32>> {
    let work = Work::of(word)?;
    let work = if ends(word, before) { Work::End } else { work };
    Some(work.words(0, 0))
}

/// What has to be changed in some code.
pub struct Plan {
    /// Where it is.
    base: u64,
    /// The place of each instruction.
    works: Vec<(usize, Work)>,
}

/// Looks for what has to be changed in `code`, which is at `base`. `parts` tells where there are
/// instructions, if that is known. Where functions are does not matter.
pub fn plan(
    code: &[u8],
    base: u64,
    _is_narrow: bool,
    parts: Option<Vec<Range<usize>>>,
    _functions: impl FnOnce() -> Vec<Range<usize>>,
) -> Option<Plan> {
    let mut works = Vec::new();
    let is_low = low::is_active();
    let all = 0..code.len();
    for part in parts.unwrap_or_else(|| vec![all]) {
        let start = part.start.next_multiple_of(4).min(code.len());
        let part = &code[start..part.end.clamp(start, code.len())];
        let mut before = None;
        for (i, word) in part.as_chunks::<4>().0.iter().enumerate() {
            let word = u32::from_le_bytes(*word);
            if let Some(work) = Work::of_library(word, is_low) {
                let work = if ends(word, before) { Work::End } else { work };
                works.push((start + i * 4, work));
            }
            before = Some(word);
        }
    }
    works.sort_unstable_by_key(|w| w.0);
    works.dedup_by_key(|w| w.0);
    (!works.is_empty()).then_some(Plan { base, works })
}

/// Where a `b` at an address leads.
pub fn target(from: u64, word: u32) -> u64 {
    let distance = i64::from((word << 6).cast_signed() >> 6) << 2;
    from.wrapping_add_signed(distance)
}

impl Plan {
    /// How many bytes the detours take.
    pub fn room(&self) -> usize {
        self.works.len() * DETOUR
    }

    /// Changes the code. Returns the detours, that have to be at `detours`.
    pub fn apply(&self, code: &mut [u8], detours: u64) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(self.room());
        for &(at, work) in &self.works {
            let (site, detour) = (self.base + at as u64, detours + out.len() as u64);
            let mut words = work.words(site, detour);
            words.push(low::jump(detour + words.len() as u64 * 4, site + 4)?);
            words.resize(DETOUR / 4, NOTHING);
            if matches!(work, Work::Leave(_)) {
                // A thread cannot be stopped in the middle.
                words[DETOUR / 4 - 1] = low::MARK;
            }
            out.extend(words.iter().flat_map(|w| w.to_le_bytes()));
            code[at..at + 4].copy_from_slice(&low::jump(site, detour)?.to_le_bytes());
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jumps_lead_where_they_say() {
        for (from, to) in [(0x1000, 0x2000), (0x800_0000, 0x1000), (4, 4)] {
            assert_eq!(target(from, low::jump(from, to).unwrap()), to);
        }
        assert!(low::jump(0, 1 << 28).is_none());
    }

    #[test]
    fn only_some_instructions_change() {
        thread::take_slots().unwrap();
        let words = [
            0xd280_0ba8_u32, // mov x8, #93
            0xd400_0001,     // svc #0
            0xd53b_d053,     // mrs x19, tpidr_el0
            0xd51b_d040,     // msr tpidr_el0, x0
            0xd65f_03c0,     // ret
        ];
        let mut code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let plan = plan(&code, 0x10_0000, false, None, Vec::new).unwrap();
        assert_eq!(plan.room(), 3 * DETOUR);
        let detours = plan.apply(&mut code, 0x20_0000).unwrap();
        assert_eq!(detours.len(), plan.room());
        let word = |i: usize| u32::from_le_bytes(code[i * 4..][..4].try_into().unwrap());
        assert_eq!((word(0), word(4)), (words[0], words[4]));
        assert_eq!(target(0x10_0004, word(1)), 0x20_0000);
        assert_eq!(target(0x10_000c, word(3)), 0x20_0040);
        for (i, detour) in detours.as_chunks::<DETOUR>().0.iter().enumerate() {
            let detour: Vec<u32> = detour
                .as_chunks()
                .0
                .iter()
                .map(|w| u32::from_le_bytes(*w))
                .collect();
            let (site, at) = (0x10_0004 + i as u64 * 4, 0x20_0000 + (i * DETOUR) as u64);
            assert_eq!(original(&detour, site, at), Some(words[i + 1]));
        }
        assert_eq!(original(&words, 0x10_0000, 0x20_0000), None);
    }
}
