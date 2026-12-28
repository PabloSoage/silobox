//! Programs that can only be at the addresses that they say, below 4 GB, where macOS lets nobody
//! have anything.
//!
//! The program always sees those addresses: in its registers, in its memory and in its stack. What
//! it has there is really [`DATA`] bytes further on.
//!
//! What runs is a copy of its code, [`CODE`] bytes further on, made page by page the first time
//! that each one runs. In it, the instructions that depend on where they are, and those that jump
//! to an address in a register, go to a detour that does the same with the addresses of the
//! program. The memory without a file, where programs write their own code, is done in the same
//! way: so they find there just what they wrote. Libraries are where that bit is already set and
//! run where they are: to set it is always right.
//!
//! The instructions that read or write are left as they are until one of them does it below 4 GB,
//! which macOS tells as an exception. From then on it goes to a detour that adds what is missing,
//! if it is missing: the rest of the memory of the program has bit 44, which tells which is which.
//!
//! This file only makes the code. [`Memory`](crate::memory::Memory) puts it where it goes.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};

/// Where the addresses that macOS does not give end.
pub const END: u64 = 1 << 32;
/// What there is from one of them to where its contents are.
pub const DATA: u64 = 1 << DATA_BIT;
/// What there is from an address to where its code runs, unless it is already there.
pub const CODE: u64 = 1 << CODE_BIT;
const DATA_BIT: u32 = 41;
const CODE_BIT: u32 = 42;
/// The bit that all the other addresses of the program have.
const HIGH_BIT: u32 = 44;
/// Where the memory without a file is, and where the files are. Not up to where the bits change,
/// as programs also have the addresses of what is before or after something of theirs.
pub const HIGH: Range<u64> = 0x1001_0000_0000..0x13ff_0000_0000;
pub const FILES: Range<u64> = 0x1c01_0000_0000..0x1fff_0000_0000;
/// How far a jump can go, with some room.
pub const REACH: u64 = 127 << 20;
/// The most instructions that a detour has.
pub const LONGEST: usize = 12;
/// What the pages with detours start with. Programs do not have it: `mrs xzr, tpidrro_el0`.
pub const MARK: u32 = 0xd53b_d07f;

/// Whether the program of this process is one of these, for the handlers of signals.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Says whether it is.
pub fn set(is: bool) {
    ACTIVE.store(is, Ordering::Relaxed);
}

/// Whether it is.
pub fn is_active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// Whether what the program has at an address runs in another place.
pub fn is_apart(address: u64) -> bool {
    is_active() && (address < END || HIGH.contains(&address))
}

/// Where the contents of an address of the program are.
pub fn there(address: u64) -> u64 {
    if address < END {
        address | DATA
    } else {
        address
    }
}

/// Whether there is a word at an address, if it can be known without asking for the lock.
pub fn is_there(_address: u64) -> bool {
    false
}

/// The address of the program whose contents are at one.
pub fn from_there(place: u64) -> u64 {
    match place.checked_sub(DATA) {
        Some(low) if low < END => low,
        _ => place,
    }
}

/// Where the program believes that an instruction is.
pub fn to_program(place: u64) -> u64 {
    let address = place & !CODE;
    if place != address && is_apart(address) {
        address
    } else {
        place
    }
}

/// The same for a program that may be another one: here it is not known whether it runs so.
pub fn to_other(place: u64) -> u64 {
    let address = place & !CODE;
    if address < END || HIGH.contains(&address) {
        address
    } else {
        place
    }
}

/// Where it really is.
pub fn to_real(address: u64) -> u64 {
    if is_active() { address | CODE } else { address }
}

/// How many instructions a page has.
pub const WORDS: usize = 4096;
/// The instructions of a page, a bit for each one.
pub type Marks = [u64; WORDS / 64];

/// The pages that have run in this container or in others with the same image, and which of their
/// instructions read or write below [`END`]: so that they are right from the start in the next
/// process. A mistake here only makes something slower.
#[derive(Default)]
pub struct Known {
    /// What others have left: for each page what tells it, in order, and its marks.
    old: &'static [u8],
    /// What this container has seen, with the old marks of the same pages.
    new: HashMap<u64, Box<Marks>>,
    /// Whether there is something in it that the others did not know.
    is_new: bool,
}

impl Known {
    /// Of a page.
    const SIZE: usize = 8 + WORDS / 8;
    /// The most pages.
    const MOST: usize = 16 << 10;

    /// What tells a page from any other: where it is, and what it has.
    pub fn key(page: u64, words: &[u32]) -> u64 {
        const ODD: u64 = 0x9e37_79b9_7f4a_7c15;
        let mix = |a: u64, b: u64| (a ^ b).wrapping_mul(ODD).rotate_left(29);
        // Four at once, which the processor can do.
        let mut parts = [page, 1, 2, 3];
        for some in words.as_chunks::<8>().0 {
            for (i, part) in parts.iter_mut().enumerate() {
                let two = u64::from(some[i * 2]) | u64::from(some[i * 2 + 1]) << 32;
                *part = mix(*part, two);
            }
        }
        parts.into_iter().fold(0, mix)
    }

    /// Takes what others have left.
    pub fn load(&mut self, bytes: &'static [u8]) {
        if bytes.len().is_multiple_of(Self::SIZE) {
            self.old = bytes;
        }
    }

    fn all_old(&self) -> impl Iterator<Item = (u64, Marks)> {
        self.old.as_chunks::<{ Self::SIZE }>().0.iter().map(|one| {
            let mut words = one.as_chunks().0.iter().map(|w| u64::from_le_bytes(*w));
            let key = words.next().unwrap_or_default();
            (
                key,
                std::array::from_fn(|_| words.next().unwrap_or_default()),
            )
        })
    }

    /// What is known of a page, if it has ever run.
    pub fn find(&self, key: u64) -> Option<Marks> {
        if let Some(marks) = self.new.get(&key) {
            return Some(**marks);
        }
        let (mut from, mut to) = (0, self.old.len() / Self::SIZE);
        while from < to {
            let middle = usize::midpoint(from, to);
            let one = &self.old[middle * Self::SIZE..][..Self::SIZE];
            let (found, marks) = one.split_at(8);
            match u64::from_le_bytes(found.try_into().ok()?).cmp(&key) {
                std::cmp::Ordering::Less => from = middle + 1,
                std::cmp::Ordering::Greater => to = middle,
                std::cmp::Ordering::Equal => {
                    let marks = marks.as_chunks().0;
                    return Some(std::array::from_fn(|i| u64::from_le_bytes(marks[i])));
                }
            }
        }
        None
    }

    /// Notes that a page runs, and maybe that one of its instructions uses those addresses.
    pub fn note(&mut self, key: u64, word: Option<usize>) {
        let old = self.find(key);
        let mut marks = old.unwrap_or([0; _]);
        if let Some(word) = word {
            marks[word / 64] |= 1 << (word % 64);
        }
        if old != Some(marks) && (self.new.len() < Self::MOST || self.new.contains_key(&key)) {
            self.new.insert(key, Box::new(marks));
            self.is_new = true;
        }
    }

    /// All of it, for others, and whether there is something new.
    pub fn save(&self) -> (Vec<u8>, bool) {
        let mut all: Vec<_> = self
            .new
            .iter()
            .map(|(&key, marks)| (key, **marks))
            .collect();
        let old = self
            .all_old()
            .filter(|(key, _)| !self.new.contains_key(key));
        all.extend(old.take(Self::MOST));
        all.sort_unstable_by_key(|one| one.0);
        let words = all
            .iter()
            .flat_map(|(key, marks)| [key].into_iter().chain(marks));
        (words.flat_map(|w| w.to_le_bytes()).collect(), self.is_new)
    }
}

/// Whether an instruction is marked.
pub fn is_marked(marks: &Marks, word: usize) -> bool {
    marks[word / 64] >> (word % 64) & 1 != 0
}

/// `movz xTO, #part, lsl #(16 * place)`, and `movk`.
fn movz(to: u32, part: u64, place: u32) -> u32 {
    0xd280_0000 | place << 21 | (part as u32 & 0xffff) << 5 | to
}

fn movk(to: u32, part: u64, place: u32) -> u32 {
    movz(to, part, place) | 0x2000_0000
}

/// Puts an address of the program in a register, with as few instructions as possible.
pub fn load(to: u32, address: u64) -> Vec<u32> {
    let parts = (0..4).map(|i| (i, address >> (16 * i) & 0xffff));
    let mut out = Vec::with_capacity(4);
    for (place, part) in parts.filter(|p| p.1 != 0) {
        out.push(if out.is_empty() {
            movz(to, part, place)
        } else {
            movk(to, part, place)
        });
    }
    if out.is_empty() {
        out.push(movz(to, 0, 0));
    }
    out
}

/// `orr xTO, xFROM, #(1 << bit)`
fn set_bit(to: u32, from: u32, bit: u32) -> u32 {
    0xb240_0000 | (64 - bit) << 16 | from << 5 | to
}

/// `and xTO, xFROM, #!(1 << bit)`
fn clear_bit(to: u32, from: u32, bit: u32) -> u32 {
    0x9240_0000 | (63 - bit) << 16 | 62 << 10 | from << 5 | to
}

/// `tbnz xREGISTER, #44, .+(4 * words)`: jumps if it is not an address below [`END`].
fn if_high(register: u32, words: u32) -> u32 {
    0xb700_0000 | (HIGH_BIT - 32) << 19 | words << 5 | register
}

/// How far below the stack detours leave what they have to give back. Go has something of its own
/// nearer when it starts a thread, also during a call.
pub const BELOW: u64 = 64;

/// `stur xREGISTER, [sp, #-64]`, and `ldur`.
pub fn save(register: u32) -> u32 {
    0xf81c_03e0 | register
}

pub fn recover(register: u32) -> u32 {
    0xf85c_03e0 | register
}

/// `br xREGISTER`
fn branch(register: u32) -> u32 {
    0xd61f_0000 | register << 5
}

/// `b`, from an address to another one, if it can go so far.
pub fn jump(from: u64, to: u64) -> Option<u32> {
    let distance = to.wrapping_sub(from).cast_signed();
    let reach = 1 << 27;
    (-reach..reach)
        .contains(&distance)
        .then_some(0x1400_0000 | (distance >> 2) as u32 & 0x03ff_ffff)
}

/// Whether an instruction is one of those.
pub fn is_jump(word: u32) -> bool {
    word >> 26 == 0b00_0101
}

/// The number with sign that is in some bits of an instruction.
fn signed(word: u32, first: u32, size: u32) -> i64 {
    i64::from((word << (32 - first - size)).cast_signed() >> (32 - size))
}

/// An instruction that depends on where it is, or that goes to an address in a register.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Work {
    /// `bl`, and where to.
    Call(u64),
    /// `br`, `blr` and `ret`, with their registers.
    Jump(u32),
    CallTo(u32),
    Return(u32),
    /// `adr` and `adrp`: the register, and what it gets.
    Address(u32, u64),
    /// Reads from an address that is told by how far it is.
    Read(u64),
}

impl Work {
    fn of(word: u32, at: u64) -> Option<Self> {
        let register = word >> 5 & 31;
        if word >> 26 == 0b10_0101 {
            return Some(Self::Call(at.wrapping_add_signed(signed(word, 0, 26) * 4)));
        }
        match word & 0xffff_fc1f {
            0xd61f_0000 => return Some(Self::Jump(register)),
            0xd63f_0000 => return Some(Self::CallTo(register)),
            0xd65f_0000 => return Some(Self::Return(register)),
            _ => {}
        }
        if word & 0x1f00_0000 == 0x1000_0000 {
            let far = signed(word, 5, 19) << 2 | i64::from(word >> 29 & 3);
            let value = if word >> 31 == 0 {
                at.wrapping_add_signed(far)
            } else {
                (at & !0xfff).wrapping_add_signed(far << 12)
            };
            return Some(Self::Address(word & 31, value));
        }
        (word & 0x3b00_0000 == 0x1800_0000)
            .then(|| Self::Read(at.wrapping_add_signed(signed(word, 5, 19) * 4)))
    }
}

/// What has to be in the copy instead of an instruction.
#[derive(Debug, PartialEq)]
pub enum Change {
    /// The same.
    Stay,
    /// Another one.
    Word(u32),
    /// A jump to these.
    Detour(Vec<u32>),
}

/// Whether an instruction is the same in the copy, wherever what it uses is.
pub fn stays(word: u32) -> bool {
    matches!(Work::of(word, 0), None | Some(Work::Read(_)))
}

/// Whether an instruction reads what is at some distance, and where, from `at`.
pub fn reads(word: u32, at: u64) -> Option<u64> {
    match Work::of(word, at) {
        Some(Work::Read(from)) => Some(from),
        _ => None,
    }
}

/// What has to be in the copy instead of the instruction at `at`, which has `next` after it, if
/// its detour is at `detour`. `is_same` tells whether the 16 bytes at an address are in the copy
/// as they are. Nothing if there is no way.
pub fn change(
    word: u32,
    next: Option<u32>,
    at: u64,
    detour: u64,
    is_same: impl Fn(u64) -> bool,
) -> Option<Change> {
    // How many instructions it does, if it goes on after them.
    let (count, words) = match Work::of(word, at) {
        None | Some(Work::Address(31, _)) => return Some(Change::Stay),
        Some(Work::Address(to, value)) => address(to, value, next.unwrap_or_default()),
        Some(Work::Read(from)) if is_same(from) => return Some(Change::Stay),
        Some(Work::Read(from)) => match read_far(word, from) {
            Some(words) => (1, words),
            None => return Some(Change::Stay),
        },
        Some(Work::Call(to)) => {
            let mut words = load(30, at + 4);
            match jump(detour + words.len() as u64 * 4, to | CODE) {
                Some(jump) => words.push(jump),
                None => {
                    words.extend(load(17, to | CODE));
                    words.push(branch(17));
                }
            }
            return Some(Change::Detour(words));
        }
        Some(Work::Jump(register)) => return Some(Change::Detour(jump_to(register))),
        Some(Work::Return(register)) => {
            let real = set_bit(register, register, CODE_BIT);
            return Some(Change::Detour(vec![real, branch(register)]));
        }
        Some(Work::CallTo(register)) => {
            let mut words = Vec::with_capacity(6);
            if register == 30 {
                words.push(MOVE_BACK);
            }
            words.extend(load(30, at + 4));
            words.extend(call_to(if register == 30 { 17 } else { register }));
            return Some(Change::Detour(words));
        }
    };
    if let [word] = words[..]
        && count == 1
    {
        return Some(Change::Word(word));
    }
    end_detour(words, detour, (at | CODE) + count * 4).map(Change::Detour)
}

/// Adds the jump back to a detour.
pub fn end_detour(mut words: Vec<u32>, detour: u64, back: u64) -> Option<Vec<u32>> {
    words.push(jump(detour + words.len() as u64 * 4, back)?);
    Some(words)
}

/// What puts an address in a register, with what the next instruction does with it if that is
/// better. Returns how many it does. The next one stays, as something may jump to it.
fn address(to: u32, value: u64, next: u32) -> (u64, Vec<u32>) {
    // add xTO, xTO, #imm
    if next & 0xffc0_0000 == 0x9100_0000 && next >> 5 & 31 == to && next & 31 == to {
        return (2, load(to, value + u64::from(next >> 10 & 0xfff)));
    }
    // A read or a write at some bytes from there, but `prfm`.
    let is_access = next & 0x3b00_0000 == 0x3900_0000 && next & 0xffc0_0000 != 0xf980_0000;
    if !is_access || next >> 5 & 31 != to {
        return (1, load(to, value));
    }
    let is_general = next & 1 << 26 == 0;
    let (is_same, reads) = (is_general && next & 31 == to, next >> 22 & 3 != 0);
    if is_same && !reads {
        return (1, load(to, value));
    }
    let mut words = load(to, value);
    if value >= END {
        words.push(next);
        return (2, words);
    }
    words.extend([movk(to, DATA >> 32, 2), next]);
    if !is_same {
        words.push(movk(to, 0, 2));
    }
    (2, words)
}

/// `ldr` of what is at an address, in the contents of the program.
fn read_far(word: u32, from: u64) -> Option<Vec<u32>> {
    let to = word & 31;
    let read = match (word >> 30, word >> 26 & 1) {
        (0, 0) => 0xb940_0000,
        (1, 0) => 0xf940_0000,
        (2, 0) => 0xb980_0000,
        (0, 1) => 0xbd40_0000,
        (1, 1) => 0xfd40_0000,
        (2, 1) => 0x3dc0_0000,
        // It only gets things ready.
        _ => return None,
    };
    if word >> 26 & 1 == 0 {
        if to == 31 {
            return None;
        }
        let mut words = load(to, there(from));
        words.push(read | to << 5 | to);
        return Some(words);
    }
    let mut words = vec![save(16)];
    words.extend(load(16, there(from)));
    words.extend([read | 16 << 5 | to, recover(16)]);
    Some(words)
}

/// `br` to an address of the program. No other register is free: it may be in the middle of a
/// function. If this one is still used, it only goes to the same place.
fn jump_to(register: u32) -> Vec<u32> {
    vec![set_bit(register, register, CODE_BIT), branch(register)]
}

/// The same for functions, which do not expect anything in x17.
fn call_to(register: u32) -> [u32; 2] {
    [set_bit(17, register, CODE_BIT), branch(17)]
}

/// `mov x17, x30`
const MOVE_BACK: u32 = 0xaa1e_03f1;

/// What the code of a library has to do instead of an instruction that may lead to code that is
/// in another place, for it to be in a detour. Nothing if it is not one.
pub fn from_library(word: u32, at: u64, detour: u64) -> Option<Vec<u32>> {
    match Work::of(word, at)? {
        Work::Jump(register) => Some(jump_to(register)),
        // The processor knows where a `ret` goes, if there was a `bl` before.
        Work::Return(register) => Some(vec![
            0xb700_0000 | (CODE_BIT - 32) << 19 | 3 << 5 | register,
            set_bit(register, register, CODE_BIT),
            branch(register),
            word,
        ]),
        Work::CallTo(register) => {
            let mut words = Vec::with_capacity(5);
            if register == 30 {
                words.push(MOVE_BACK);
            }
            // `adrp` and `add`: the code may be somewhere else next time.
            let from = detour + words.len() as u64 * 4;
            let next = at + 4;
            let pages = (next >> 12).wrapping_sub(from >> 12) as u32;
            words.push(0x9000_001e | (pages & 3) << 29 | (pages >> 2 & 0x7_ffff) << 5);
            words.push(0x9100_03de | (next as u32 & 0xfff) << 10);
            words.extend(call_to(if register == 30 { 17 } else { register }));
            Some(words)
        }
        _ => None,
    }
}

/// How a detour for a read or a write leaves the registers, if it fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The address is in this register, maybe with [`DATA`].
    Same(u32),
    /// It is in this other one, whose contents are below the stack.
    Other(u32),
}

/// What an instruction that reads or writes memory has to do instead, to do it where the contents
/// really are, but for the jump back. Nothing if it is not one, or if it does it in the stack.
pub fn access(word: u32) -> Option<(Vec<u32>, Kind)> {
    /// Of the caches, the ones that take an address: `dc` and `ic`.
    const CACHES: [u32; 6] = [
        0xd50b_7420,
        0xd50b_7520,
        0xd50b_7a20,
        0xd50b_7b20,
        0xd50b_7c20,
        0xd50b_7e20,
    ];
    let (base, first) = (word >> 5 & 31, word & 31);
    if CACHES.contains(&(word & !31)) {
        if first == 31 {
            return None;
        }
        let other = if first == 16 { 17 } else { 16 };
        let words = through(other, 0xaa00_03e0 | first << 16 | other, word & !31 | other);
        return Some((words, Kind::Other(other)));
    }
    // Reads and writes, but for those that say how far it is.
    if word >> 25 & 5 != 4 || word & 0x3b00_0000 == 0x1800_0000 {
        return None;
    }
    let is_single = word & 0x3b20_0000 == 0x3800_0000;
    let is_pair = word & 0x3a00_0000 == 0x2800_0000;
    let is_structure = word & 0xbe00_0000 == 0x0c00_0000;
    // The register changes as it reads: then it cannot be another of those that it uses.
    let changes =
        is_single && word & 1 << 10 != 0 || (is_pair || is_structure) && word & 1 << 23 != 0;
    if word & 0x3b20_0c00 == 0x3820_0800 {
        // The address is the sum of two.
        let more = word >> 16 & 31;
        let other = *[16, 17, 15, 14]
            .iter()
            .find(|&&r| ![base, more, first].contains(&r))?;
        let size = match word >> 30 {
            0 if word & 0x0480_0000 == 0x0480_0000 => 4,
            size => size,
        };
        let shift = if word & 1 << 12 == 0 { 0 } else { size };
        let kind = word >> 13 & 7;
        let sum = 0x8b20_0000 | more << 16 | kind << 13 | shift << 10 | base << 5 | other;
        let there = word & 0xfcc0_001f | 0x0100_0000 | other << 5;
        return Some((through(other, sum, there), Kind::Other(other)));
    }
    if base == 31 {
        return None;
    }
    // The other registers, where the instruction has them instead of a number.
    let is_general = word & 1 << 26 == 0;
    let is_exclusive = word & 0x3f00_0000 == 0x0800_0000;
    let is_atomic = word & 0x3b20_0c00 == 0x3820_0000;
    let used = [
        (is_general, first),
        (is_general && (is_pair || is_exclusive), word >> 10 & 31),
        (is_exclusive || is_atomic, word >> 16 & 31),
    ];
    let used = used.map(|(is, register)| if is { register } else { 31 });
    if !changes && used.contains(&base) {
        let other = *[16, 17, 15, 14, 13]
            .iter()
            .find(|&&r| r != base && !used.contains(&r))?;
        let copy = 0xaa00_03e0 | base << 16 | other;
        let there = word & !(31 << 5) | other << 5;
        return Some((through(other, copy, there), Kind::Other(other)));
    }
    let words = vec![
        // Where to jump is not known yet.
        if_high(base, 0),
        set_bit(base, base, DATA_BIT),
        word,
        clear_bit(base, base, DATA_BIT),
    ];
    Some((words, Kind::Same(base)))
}

/// Does something with the address in another register, which `first` puts there.
fn through(other: u32, first: u32, there: u32) -> Vec<u32> {
    vec![
        save(other),
        first,
        if_high(other, 2),
        set_bit(other, other, DATA_BIT),
        there,
        recover(other),
    ]
}

/// Adds to the detour of an [access] that is at `detour` how to go back to after `at`.
pub fn end_access(words: Vec<u32>, kind: Kind, detour: u64, at: u64) -> Option<Vec<u32>> {
    let word = words[2];
    let mut words = end_detour(words, detour, at + 4)?;
    if let Kind::Same(base) = kind {
        words[0] = if_high(base, words.len() as u32);
        words.push(word);
        words = end_detour(words, detour, at + 4)?;
    }
    Some(words)
}

/// What a detour had done to a register when one of its instructions could not read or write.
#[derive(Debug, PartialEq)]
pub struct Undo {
    /// The register with the address, and whether what it had is below the stack.
    pub register: Option<(u32, bool)>,
    /// Where the instruction of the program is.
    pub place: u64,
}

/// The same, for the one at `place`, from which on the detour has `words`.
pub fn undo(words: &[u32], place: u64) -> Option<Undo> {
    let word = *words.first()?;
    let (after, back) = words.iter().enumerate().find(|(_, w)| is_jump(**w))?;
    let is_cache = word >> 24 == 0xd5;
    let base = if is_cache { word } else { word >> 5 } & 31;
    let was_kept = words.get(1) == Some(&recover(base));
    let from = place + after as u64 * 4;
    Some(Undo {
        register: (base != 31).then_some((base, was_kept)),
        place: from.wrapping_add_signed(signed(*back, 0, 26) * 4) - 4,
    })
}

/// Whether an instruction reads or writes in the stack.
pub fn is_in_stack(word: u32) -> bool {
    word >> 25 & 5 == 4 && word >> 5 & 31 == 31
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: u64 = 0x40_0000;
    const DETOUR: u64 = CODE + 0x100_0000;

    fn changed(word: u32, next: u32) -> Change {
        change(word, Some(next), AT, DETOUR, |_| false).unwrap()
    }

    #[test]
    fn what_is_known_is_kept() {
        let mut known = Known::default();
        let pages: Vec<Vec<u32>> = (0..5).map(|i| vec![i; WORDS]).collect();
        let keys: Vec<u64> = pages.iter().map(|p| Known::key(0x10000, p)).collect();
        assert_ne!(keys[0], Known::key(0x14000, &pages[0]));
        assert_eq!(known.find(keys[0]), None);
        for (i, &key) in keys.iter().enumerate() {
            known.note(key, None);
            known.note(key, Some(i * 1000));
        }
        let (bytes, is_new) = known.save();
        assert!(is_new);
        let mut next = Known::default();
        next.load(bytes.leak());
        for (i, &key) in keys.iter().enumerate() {
            let marks = next.find(key).unwrap();
            assert!(is_marked(&marks, i * 1000) && !is_marked(&marks, 7));
            next.note(key, Some(i * 1000));
        }
        assert!(!next.save().1);
        next.note(keys[2], Some(7));
        let (bytes, is_new) = next.save();
        assert!(is_new && bytes.len() == 5 * Known::SIZE);
    }

    #[test]
    fn numbers_are_loaded() {
        assert_eq!(load(3, 0), [0xd280_0003]);
        assert_eq!(load(3, 0x12_0000), [0xd2a0_0243]);
        assert_eq!(load(0, 0x1_2345), [0xd284_68a0, 0xf2a0_0020]);
        assert_eq!(set_bit(1, 2, 41), 0xb257_0041);
        assert_eq!(clear_bit(1, 2, 41), 0x9256_f841);
        assert_eq!(if_high(3, 2), 0xb760_0043);
    }

    #[test]
    fn most_instructions_stay() {
        // add, ldr, b.eq, cbz, b
        for word in [
            0x8b00_0020,
            0xf940_0020,
            0x5400_0040,
            0xb400_0040,
            0x1400_0002,
        ] {
            assert_eq!(changed(word, 0), Change::Stay);
            assert!(stays(word));
        }
    }

    #[test]
    fn calls_leave_the_address_of_the_program() {
        // bl .+0x1000
        let to = jump(DETOUR + 8, CODE + AT + 0x1000).unwrap();
        let words = vec![0xd280_009e, 0xf2a0_081e, to];
        assert_eq!(changed(0x9400_0400, 0), Change::Detour(words));
        // ret
        let words = vec![0xb256_03de, 0xd61f_03c0];
        assert_eq!(changed(0xd65f_03c0, 0), Change::Detour(words));
    }

    #[test]
    fn addresses_are_those_of_the_program() {
        // adrp x0, .+0x13000; add x0, x0, #0x345
        let Change::Detour(words) = changed(0xf000_0080, 0x910d_1400) else {
            panic!("it needs more than one");
        };
        assert_eq!((words.len(), &words[..2]), (3, &load(0, 0x41_3345)[..]));
        assert_eq!(words[2], jump(DETOUR + 8, CODE + AT + 8).unwrap());
        // adrp x1, .+0x10000, whose low half is zero
        let one = load(1, AT + 0x1_0000)[0];
        assert_eq!(changed(0x9000_0081, 0), Change::Word(one));
    }

    #[test]
    fn accesses_keep_what_they_use() {
        // ldr x0, [x1, #8]
        let (words, kind) = access(0xf940_0420).unwrap();
        assert_eq!(kind, Kind::Same(1));
        let words = end_access(words, kind, 0x1000, 0x2000).unwrap();
        assert_eq!(
            (words[2], words[5], words.len()),
            (0xf940_0420, 0xf940_0420, 7)
        );
        assert_eq!(words[0], if_high(1, 5));
        assert_eq!(words[4], jump(0x1010, 0x2004).unwrap());
        assert_eq!(words[6], jump(0x1018, 0x2004).unwrap());
        for at in [2, 5] {
            let undo = undo(&words[at..], 0x1000 + at as u64 * 4).unwrap();
            assert_eq!((undo.register, undo.place), (Some((1, false)), 0x2000));
        }
        // ldr x1, [x1]: the register gets something else
        let (words, kind) = access(0xf940_0021).unwrap();
        assert_eq!((kind, words[4]), (Kind::Other(16), 0xf940_0201));
        let words = end_access(words, kind, 0x1000, 0x2000).unwrap();
        let undo = undo(&words[4..], 0x1010).unwrap();
        assert_eq!((undo.register, undo.place), (Some((16, true)), 0x2000));
        // ldp x1, x2, [x1]; ldaxr w1, [x1]; ldadd x1, x2, [x1]; ldr q1, [x1]
        assert_eq!(access(0xa940_0821).unwrap().1, Kind::Other(16));
        assert_eq!(access(0x885f_fc21).unwrap().1, Kind::Other(16));
        assert_eq!(access(0xf821_0022).unwrap().1, Kind::Other(16));
        assert_eq!(access(0x3dc0_0021).unwrap().1, Kind::Same(1));
        // str x2, [x1, x3, lsl #3]: the sum of both, whichever is the address
        let (words, kind) = access(0xf823_7822).unwrap();
        assert_eq!(kind, Kind::Other(16));
        assert_eq!((words[1], words[4]), (0x8b23_6c30, 0xf900_0202));
        // ldr q0, [x1, x16, lsl #4]
        let (words, kind) = access(0x3cf0_7820).unwrap();
        assert_eq!(kind, Kind::Other(17));
        assert_eq!((words[1], words[4]), (0x8b30_7031, 0x3dc0_0220));
        // ldr x2, [x1], #8 changes its own
        assert_eq!(access(0xf840_8422).unwrap().1, Kind::Same(1));
        // The stack, and what is not an access
        assert!(access(0xf940_03e0).is_none() && access(0x8b00_0020).is_none());
        assert!(access(0x5800_0040).is_none());
        assert!(is_in_stack(0xf940_03e0) && !is_in_stack(0xf940_0020));
    }
}
