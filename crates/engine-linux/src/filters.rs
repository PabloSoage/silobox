//! The filters with which a program limits which calls it and its children can make: `seccomp`.
//!
//! They are short programs for a processor that does not exist, which look at each call and say
//! what to do with it.

use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::Answer;
use crate::errno::Errno;
use crate::frame::PC;
use crate::kernel::{End, Process};
use crate::memory::Memory;
use crate::processes::{self, Then, me, split, thread};
use crate::shared::kernel;
use crate::signals::Info;
use crate::thread::Block;
use crate::users::right;

/// Whether some thread of this process of Windows may have filters. Almost none has, and then
/// calls cost nothing more.
static ANY: AtomicBool = AtomicBool::new(false);

/// How the i386 is called here.
pub const NARROW: u32 = 0x4000_0003;

const KILLED: u32 = 9;
const BAD_CALL: u32 = 31;

const KILL_PROCESS: u32 = 0x8000_0000;
const KILL_THREAD: u32 = 0;
const TRAP: u32 = 0x3_0000;
const ERRNO: u32 = 0x5_0000;
const TRACE: u32 = 0x7ff0_0000;
const LOG: u32 = 0x7ffc_0000;
const ALLOW: u32 = 0x7fff_0000;

/// One step of a filter.
#[derive(Debug, Clone, Copy)]
struct Step {
    code: u16,
    yes: u8,
    no: u8,
    value: u32,
}

/// What a thread has forbidden to itself.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    /// Whether no program that it runs gives it more rights than it has.
    pub no_more_rights: bool,
    /// Whether it can only read, write and end.
    strict: bool,
    filters: Vec<Rc<Vec<Step>>>,
}

impl Rules {
    /// For the first program of all.
    pub fn new(no_more_rights: bool) -> Self {
        Self {
            no_more_rights,
            ..Self::default()
        }
    }

    /// What `/proc` says: the way, and how many filters.
    pub fn kind(&self) -> (u32, usize) {
        let way = match (self.strict, self.filters.is_empty()) {
            (true, _) => 1,
            (_, false) => 2,
            _ => 0,
        };
        (way, self.filters.len())
    }

    /// Whether these are the first ones of `others`.
    fn are_before(&self, others: &Self) -> bool {
        self.strict == others.strict
            && self.filters.len() <= others.filters.len()
            && (self.filters.iter().zip(&others.filters)).all(|(a, b)| Rc::ptr_eq(a, b))
    }

    /// What to do with a call: of what its filters say, the worst.
    fn judge(&self, call: &[u32; 16]) -> u32 {
        if self.strict {
            // read, write, exit, and to go back from a handler
            let is_good = match call[1] == NARROW {
                true => matches!(call[0], 1 | 3 | 4 | 119 | 173),
                false => matches!(call[0], 0 | 1 | 15 | 60),
            };
            return if is_good { ALLOW } else { KILL_PROCESS };
        }
        // The last one goes first, and wins if others say the same.
        let all = self.filters.iter().rev().map(|f| run(f, call));
        all.min_by_key(|&say| (say & 0xffff_0000).cast_signed())
            .unwrap_or(ALLOW)
    }
}

/// Takes a filter from the memory of a program, and makes sure that it ends and stays in place.
fn read(memory: &Memory, at: u64) -> Result<Vec<Step>, Errno> {
    let count = memory.read(at, 16)?[..2].iter().rev();
    let count = count.fold(0, |all, &b| all << 8 | u64::from(b));
    if count == 0 || count > 4096 {
        return Err(Errno::INVAL);
    }
    let bytes = memory.read(memory.number(at + 8)?, count * 8)?;
    let steps: Vec<_> = bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|b| Step {
            code: u16::from_le_bytes([b[0], b[1]]),
            yes: b[2],
            no: b[3],
            value: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        })
        .collect();
    let is_good = |(i, step): (usize, &Step)| {
        // Jumps only go forward.
        let left = steps.len() - i - 1;
        match step.code {
            0x20 => step.value < 64 && step.value.is_multiple_of(4),
            0x60 | 0x61 | 0x02 | 0x03 => step.value < 16,
            0x34 => step.value != 0,
            0x64 | 0x74 => step.value < 32,
            0x05 => (step.value as usize) < left,
            0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x45 | 0x4d => {
                usize::from(step.yes.max(step.no)) < left
            }
            0x00 | 0x01 | 0x80 | 0x81 | 0x06 | 0x16 | 0x07 | 0x87 => true,
            0x04 | 0x0c | 0x14 | 0x1c | 0x24 | 0x2c | 0x3c | 0x44 | 0x4c => true,
            0x54 | 0x5c | 0x6c | 0x7c | 0x84 | 0xa4 | 0xac => true,
            _ => false,
        }
    };
    let ends = matches!(steps.last(), Some(s) if matches!(s.code, 0x06 | 0x16));
    if !ends || !steps.iter().enumerate().all(is_good) {
        return Err(Errno::INVAL);
    }
    Ok(steps)
}

/// Runs a filter on a call.
fn run(steps: &[Step], call: &[u32; 16]) -> u32 {
    let (mut a, mut x, mut kept, mut at) = (0_u32, 0_u32, [0_u32; 16], 0);
    while let Some(&Step {
        code,
        yes,
        no,
        value,
    }) = steps.get(at)
    {
        at += 1;
        // Where the second number of an operation comes from.
        let other = if code & 8 != 0 { x } else { value };
        let jump = |is_so: bool| usize::from(if is_so { yes } else { no });
        match code {
            0x20 => a = call[value as usize / 4],
            0x00 => a = value,
            0x01 => x = value,
            0x80 => a = 64,
            0x81 => x = 64,
            0x60 => a = kept[value as usize],
            0x61 => x = kept[value as usize],
            0x02 => kept[value as usize] = a,
            0x03 => kept[value as usize] = x,
            0x04 | 0x0c => a = a.wrapping_add(other),
            0x14 | 0x1c => a = a.wrapping_sub(other),
            0x24 | 0x2c => a = a.wrapping_mul(other),
            0x34 | 0x3c => match a.checked_div(other) {
                Some(result) => a = result,
                None => return KILL_THREAD,
            },
            0x44 | 0x4c => a |= other,
            0x54 | 0x5c => a &= other,
            0xa4 | 0xac => a ^= other,
            0x64 | 0x6c => a = a.wrapping_shl(other),
            0x74 | 0x7c => a = a.wrapping_shr(other),
            0x84 => a = a.wrapping_neg(),
            0x07 => x = a,
            0x87 => a = x,
            0x05 => at += value as usize,
            0x15 | 0x1d => at += jump(a == other),
            0x25 | 0x2d => at += jump(a > other),
            0x35 | 0x3d => at += jump(a >= other),
            0x45 | 0x4d => at += jump(a & other != 0),
            0x06 => return value,
            0x16 => return a,
            _ => break,
        }
    }
    KILL_THREAD
}

/// Tells that another process starts here.
pub fn forget() {
    ANY.store(false, Ordering::Relaxed);
}

/// Tells that a thread with these rules starts here.
pub fn begin(rules: &Rules) {
    if rules.kind().0 != 0 {
        ANY.store(true, Ordering::Relaxed);
    }
}

/// What a filter has decided about a call.
pub enum Verdict {
    /// To go on.
    Go,
    /// To answer this instead.
    Answer(Errno),
    /// Nothing else: all is already done.
    Done,
}

/// Asks the filters of this thread about the call that it makes.
pub fn look(block: &mut Block, a: [u64; 6]) -> Verdict {
    if !ANY.load(Ordering::Relaxed) {
        return Verdict::Go;
    }
    judge(block, a)
}

#[cold]
fn judge(block: &mut Block, a: [u64; 6]) -> Verdict {
    let place = block.registers.place();
    let mut call = [0; 16];
    let arch = crate::frame::arch(block);
    (call[0], call[1]) = (block.registers.number() as u32, arch);
    for (i, value) in [place].into_iter().chain(a).enumerate() {
        call[2 + 2 * i] = value as u32;
        call[3 + 2 * i] = (value >> 32) as u32;
    }
    let (say, is_strict, is_alone) = kernel(|k| {
        me(k, |p| {
            let is_alone = p.threads.len() == 1;
            let rules = &split(p).0.rules;
            (rules.judge(&call), rules.strict, is_alone)
        })
    });
    let data = say & 0xffff;
    match say & 0xffff_0000 {
        ALLOW | LOG => return Verdict::Go,
        ERRNO => return Verdict::Answer(Errno(data.min(4095).cast_signed())),
        // Nobody watches this program.
        TRACE => return Verdict::Answer(Errno::NOSYS),
        TRAP => {
            let info = Info {
                signal: BAD_CALL,
                error: data.cast_signed(),
                code: 1,
                address: place,
                value: block.registers.number() & 0xffff_ffff | u64::from(arch) << 32,
            };
            let mut state = block.state();
            debug_assert_eq!(state.words[PC], place);
            match processes::fault(&mut state, info) {
                Then::End => processes::after_end(block),
                _ => block.restore(&state),
            }
        }
        KILL_THREAD if !is_alone => processes::end_thread(block, 0),
        _ => {
            let signal = if is_strict { KILLED } else { BAD_CALL };
            processes::finish(block, End::Signal(signal));
        }
    }
    Verdict::Done
}

/// `prctl` for this, and `seccomp`. `None` if it is another call.
pub fn serve(p: &mut Process, number: u64, a: [u64; 6]) -> Option<Answer> {
    let rules = &mut split(p).0.rules;
    Some(match (number, a[0]) {
        (157, 38) if a[1] == 1 && a[2..5] == [0; 3] => {
            rules.no_more_rights = true;
            Ok(0)
        }
        (157, 39) if a[1..5] == [0; 4] => Ok(rules.no_more_rights.into()),
        (157, 38 | 39) => Err(Errno::INVAL),
        (157, 21) => Ok(rules.kind().0.into()),
        (157, 22) => match a[1] {
            1 => be_strict(rules),
            2 => add(p, a[2], 0),
            _ => Err(Errno::INVAL),
        },
        (317, 0) if a[1] == 0 && a[2] == 0 => be_strict(rules),
        (317, 1) => add(p, a[2], a[1]),
        (317, 2) if a[1] == 0 => match p.memory.read(a[2], 4).map(|b| [b[0], b[1], b[2], b[3]]) {
            Ok(action) => match u32::from_le_bytes(action) {
                KILL_PROCESS | KILL_THREAD | TRAP | ERRNO | TRACE | LOG | ALLOW => Ok(0),
                _ => Err(Errno::OPNOTSUPP),
            },
            Err(error) => Err(error),
        },
        (317, _) => Err(Errno::INVAL),
        _ => return None,
    })
}

fn be_strict(rules: &mut Rules) -> Answer {
    if !rules.filters.is_empty() {
        return Err(Errno::INVAL);
    }
    rules.strict = true;
    ANY.store(true, Ordering::Relaxed);
    Ok(0)
}

fn add(p: &mut Process, at: u64, flags: u64) -> Answer {
    /// All the threads get it. The others are to tell the log of the system, and about flaws of
    /// processors.
    const ALL: u64 = 1;
    const NO_NUMBER: u64 = 16;
    if flags & !(ALL | 2 | 4 | NO_NUMBER) != 0 {
        return Err(Errno::INVAL);
    }
    let filter = read(&p.memory, at)?;
    let is_root = p.user.has(right::ALL);
    let mine = split(p).0;
    if !mine.rules.no_more_rights && !is_root {
        return Err(Errno::ACCES);
    }
    if mine.rules.strict {
        return Err(Errno::INVAL);
    }
    let size = |f: &Vec<Step>| f.len() + 4;
    if (mine.rules.filters.iter()).map(|f| size(f)).sum::<usize>() + size(&filter) > 1 << 15 {
        return Err(Errno::NOMEM);
    }
    let mut new = mine.rules.clone();
    if flags & ALL != 0 {
        let differs = |r: &Rules| !r.are_before(&new);
        if let Some((&other, _)) = p.threads.iter().find(|(_, t)| differs(&t.rules)) {
            return match flags & NO_NUMBER {
                0 => Ok(other.into()),
                _ => Err(Errno::SRCH),
            };
        }
    }
    new.filters.push(Rc::new(filter));
    let me = thread();
    for (&number, other) in &mut p.threads {
        if number == me || flags & ALL != 0 {
            other.rules = new.clone();
        }
    }
    ANY.store(true, Ordering::Relaxed);
    Ok(0)
}
