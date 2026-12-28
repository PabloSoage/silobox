//! What `ptrace` tells and changes of a thread, and of the code of its program, in arm64.
//!
//! macOS lets no thread stop after an instruction by itself. So each one that has to be done alone
//! is done here if it depends on where it is, and if not in a [place](crate::memory::Memory::put_step)
//! of its own with a stop after it: the other threads never see it.

use std::ops::Range;

use crate::Answer;
use crate::errno::Errno;
use crate::facts;
use crate::frame::{ANSWER, FLAGS, OWN_FLAGS, PC, SP, State};
use crate::kernel::{Kernel, Process};
use crate::memory::{Code, Memory};
use crate::processes::body::Other;
use crate::processes::{self, me, split};
use crate::rewrite::{self, CALL};
use crate::shared::kernel;
use crate::signals::Info;
use crate::trace::requests::other;
use crate::trace::{self, INTERRUPTED, Moment, NO_CALL, Stop, TRAP};

/// What is told of a thread that has done one instruction.
pub const STEPPED: i32 = 2;
/// Where the number of a call is, in [`State::words`].
const NUMBER: usize = 8;
/// The bytes of the vector registers, with their two of control and what is after them.
const VECTORS: usize = 528;

/// The registers of the kind that a set has.
pub fn set_of(stop: &Stop, kind: u64) -> Result<Vec<u8>, Errno> {
    const GENERAL: u64 = 1;
    const FLOATS: u64 = 2;
    const POINTER: u64 = 0x401;
    const BREAKS: u64 = 0x402;
    const WATCHES: u64 = 0x403;
    const SYSTEM_CALL: u64 = 0x404;
    /// The version of what the processor has for that, and that there is none.
    const NONE: u64 = 6 << 8;
    Ok(match kind {
        GENERAL => stop.state.words.map(u64::to_le_bytes).concat(),
        FLOATS => {
            let mut all = stop.state.vectors.clone();
            all.resize(VECTORS, 0);
            all
        }
        POINTER => stop.bases[0].to_le_bytes().to_vec(),
        BREAKS | WATCHES => NONE.to_le_bytes().to_vec(),
        SYSTEM_CALL => {
            let number = match stop.call {
                NO_CALL => -1,
                _ => stop.state.words[NUMBER] as i32,
            };
            number.to_le_bytes().to_vec()
        }
        _ => return Err(Errno::INVAL),
    })
}

pub fn change_set(stop: &mut Stop, kind: u64, bytes: &[u8]) -> Result<(), Errno> {
    let mut all = set_of(stop, kind)?;
    let size = bytes.len().min(all.len());
    all[..size].copy_from_slice(&bytes[..size]);
    match kind {
        1 => {
            for (word, new) in stop.state.words.iter_mut().zip(all.as_chunks().0) {
                *word = u64::from_le_bytes(*new);
            }
            stop.state.words[FLAGS] &= OWN_FLAGS;
        }
        2 => {
            all.truncate(VECTORS - 8);
            stop.state.vectors = all;
        }
        0x401 => {
            stop.bases[0] = all.first_chunk().map_or(0, |b| u64::from_le_bytes(*b));
        }
        0x404 => {
            let number = all.first_chunk().map_or(-1, |b| i32::from_le_bytes(*b));
            if stop.moment == Moment::CallStarts {
                stop.state.words[NUMBER] = i64::from(number).cast_unsigned();
            }
            if number == -1 {
                stop.call = NO_CALL;
            }
        }
        _ => return Err(Errno::INVAL),
    }
    stop.is_changed = true;
    Ok(())
}

/// The requests that only these processors have: none.
pub fn serve(_all: [u64; 6]) -> Option<Answer> {
    None
}

/// What `PTRACE_GET_SYSCALL_INFO` tells.
pub fn call_info(stop: &Stop) -> Vec<u8> {
    let words = &stop.state.words;
    let kind = match stop.moment {
        Moment::CallStarts => 1_u32,
        Moment::CallEnds => 2,
        Moment::Other => 0,
    };
    let mut out = [kind.to_le_bytes(), facts::FILTERS.to_le_bytes()].concat();
    out.extend(words[PC].to_le_bytes());
    out.extend(words[SP].to_le_bytes());
    match stop.moment {
        Moment::CallStarts => {
            out.extend(words[NUMBER].to_le_bytes());
            out.extend(words[..6].iter().flat_map(|w| w.to_le_bytes()));
        }
        Moment::CallEnds => {
            let answer = words[ANSWER].cast_signed();
            out.extend(answer.to_le_bytes());
            out.push(u8::from((-4095..0).contains(&answer)));
            out.resize(out.len() + 7, 0);
        }
        Moment::Other => {}
    }
    out
}

/// Makes sure that a thread finds what it expects where it goes on, which here is always so.
#[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
pub fn settle_place(_k: &mut Kernel, _number: u32) -> Result<(), Errno> {
    Ok(())
}

/// There is nothing here that is not of the program.
pub fn read_more(_at: u64, _bytes: &mut [u8]) -> Option<u64> {
    None
}

/// Shows a call that a signal interrupted as Linux does: at the call, to be made again, or if it is
/// its end what is told, with a number that no program sees.
pub fn show_again(state: &mut State, moment: Moment) {
    if moment == Moment::CallEnds {
        state.words[ANSWER] = INTERRUPTED;
    } else {
        state.words[ANSWER] = state.first;
        state.words[PC] -= 4;
    }
}

/// Undoes it. `answer` and `place` are what there was. Returns whether the call still has to be made
/// again.
pub fn hide_again(state: &mut State, answer: u64, place: Option<u64>, is_changed: bool) -> bool {
    if state.words[ANSWER] == INTERRUPTED {
        state.words[ANSWER] = match is_changed {
            true => i64::from(-Errno::INTR.0).cast_unsigned(),
            false => answer,
        };
        return true;
    }
    match place {
        Some(place) if state.words[PC] == place - 4 => {
            state.first = state.words[ANSWER];
            (state.words[ANSWER], state.words[PC]) = (answer, place);
            true
        }
        _ => false,
    }
}

/// Leaves what a call that is made again takes in the first place, where its answer was.
pub fn ready_again(state: &mut State) {
    state.words[ANSWER] = state.first;
}

/// What a debugger sees of a word of the code, if there is `real` at `at`.
fn shown(memory: &Memory, from: &Other, at: u64, real: u32) -> u32 {
    match memory.code.breaks.get(&at) {
        Some(&(_, wanted)) => wanted,
        None => original(memory, from, at, real),
    }
}

/// What the program had there.
fn original(memory: &Memory, from: &Other, at: u64, real: u32) -> u32 {
    let to = rewrite::target(at, real);
    if !crate::low::is_jump(real) || !memory.is_detour(to) {
        return real;
    }
    let mut bytes = [0; rewrite::DETOUR];
    match from.read(to, &mut bytes) {
        Ok(()) => rewrite::original(&words_of(&bytes), at, to).unwrap_or(real),
        Err(_) => real,
    }
}

fn words_of(bytes: &[u8]) -> Vec<u32> {
    let all = bytes.as_chunks().0.iter();
    all.map(|w| u32::from_le_bytes(*w)).collect()
}

/// The whole words where a range is.
fn around(range: &Range<u64>) -> Range<u64> {
    range.start & !3..range.end.next_multiple_of(4)
}

/// Leaves in `part`, which has what there is in `range`, what the program had there.
pub fn show_code(
    _k: &Kernel,
    process: &Process,
    from: &Other,
    range: &Range<u64>,
    part: &mut [u8],
) -> Result<(), Errno> {
    let all = around(range);
    let mut bytes = vec![0; (all.end - all.start) as usize];
    from.read(all.start, &mut bytes)?;
    let words = words_of(&bytes).into_iter().zip((all.start..).step_by(4));
    let words = words.map(|(word, at)| shown(&process.memory, from, at, word));
    let bytes: Vec<u8> = words.flat_map(u32::to_le_bytes).collect();
    part.copy_from_slice(&bytes[(range.start - all.start) as usize..][..part.len()]);
    Ok(())
}

pub fn change_code(
    k: &mut Kernel,
    number: u32,
    range: &Range<u64>,
    new: &[u8],
) -> Result<(), Errno> {
    let all = around(range);
    let (to, process) = other(k, number)?;
    let mut bytes = vec![0; (all.end - all.start) as usize];
    to.read(all.start, &mut bytes)?;
    let real = words_of(&bytes);
    let mut wanted = bytes;
    show_code(k, process, &to, &all, &mut wanted)?;
    let before = words_of(&wanted);
    wanted[(range.start - all.start) as usize..][..new.len()].copy_from_slice(new);
    let wanted = words_of(&wanted);
    let kind = process.memory.code_at(all.start);
    let process = k.processes.get_mut(&number).ok_or(Errno::SRCH)?;
    let memory = &mut process.memory;
    let mut out = real.clone();
    for (i, &word) in wanted.iter().enumerate() {
        let at = all.start + i as u64 * 4;
        if word == before[i] {
            continue;
        }
        if kind != Code::Ready {
            // It is made ready again before it runs.
            out[i] = word;
            continue;
        }
        let own = memory.code.breaks.get(&at).map_or(real[i], |b| b.0);
        out[i] = if word == original(memory, &to, at, own) {
            memory.code.breaks.remove(&at);
            own
        } else {
            memory.code.breaks.insert(at, (own, word));
            // Real ones would be of macOS.
            match rewrite::changes(word) {
                true => rewrite::STOP,
                false => word,
            }
        };
    }
    if out == real {
        return Ok(());
    }
    memory.code.touch(all.start);
    let bytes: Vec<u8> = out.into_iter().flat_map(u32::to_le_bytes).collect();
    to.force(all.start, &bytes)?;
    match kind {
        Code::Ready => Ok(()),
        Code::Either => to.let_write(all.start),
        Code::Apart => memory.outdate(all.start, |page| to.close(page)),
    }
}

/// What a processor does with an instruction that depends on where it is.
enum Done {
    /// It is done.
    Yes,
    /// It does not depend on that.
    Any,
    /// Only the thread can do it, where it is.
    There,
}

fn does(state: &mut State, word: u32, memory: &Memory) -> Done {
    let at = state.words[PC];
    let signed = |first: u32, size: u32| {
        i64::from((word << (32 - first - size)).cast_signed() >> (32 - size))
    };
    let far = |first: u32, size: u32| at.wrapping_add_signed(signed(first, size) * 4);
    // The last one is always zero in all of these.
    let get = |state: &State, i: u32| match i {
        31 => 0,
        _ => state.words[i as usize],
    };
    let register = word & 31;
    let mut next = at + 4;
    if word >> 26 & 31 == 0b0_0101 {
        next = far(0, 26);
        if word >> 31 != 0 {
            state.words[30] = at + 4;
        }
    } else if word >> 24 == 0x54 {
        if holds(word & 15, state.words[FLAGS]) {
            next = far(5, 19);
        }
    } else if word >> 25 & 0x3f == 0x1a {
        let value = get(state, register);
        let is_zero = value & (u64::MAX >> (32 * (!word >> 31))) == 0;
        if is_zero == (word >> 24 & 1 == 0) {
            next = far(5, 19);
        }
    } else if word >> 25 & 0x3f == 0x1b {
        let bit = word >> 31 << 5 | word >> 19 & 31;
        if get(state, register) >> bit & 1 == u64::from(word >> 24 & 1) {
            next = far(5, 14);
        }
    } else if word & 0xfe9f_0000 == 0xd61f_0000 {
        let kind = word >> 21 & 3;
        // Those that also check a signature: macOS has that off for these programs.
        let from = match kind {
            2 if word >> 11 & 1 != 0 => 30,
            _ => word >> 5 & 31,
        };
        next = get(state, from);
        if kind == 1 {
            state.words[30] = at + 4;
        }
    } else if word & 0x1f00_0000 == 0x1000_0000 {
        let far = signed(5, 19) << 2 | i64::from(word >> 29 & 3);
        let value = match word >> 31 {
            0 => at.wrapping_add_signed(far),
            _ => (at & !0xfff).wrapping_add_signed(far << 12),
        };
        if register != 31 {
            state.words[register as usize] = value;
        }
    } else if word & 0x3b00_0000 == 0x1800_0000 {
        let (size, is_vector) = (word >> 30, word >> 26 & 1 != 0);
        let bytes = match (size, is_vector) {
            (3, _) => 0,
            (0, _) | (2, false) => 4,
            (1, _) => 8,
            _ => 16,
        };
        let Ok(found) = memory.read(far(5, 19), bytes) else {
            return Done::There;
        };
        let mut value = [0; 16];
        value[..found.len()].copy_from_slice(found);
        let whole = u128::from_le_bytes(value) as u64;
        if is_vector {
            let to = register as usize * 16;
            let Some(to) = state.vectors.get_mut(to..to + 16) else {
                return Done::There;
            };
            to.copy_from_slice(&value);
        } else if size != 3 && register != 31 {
            state.words[register as usize] = match size {
                2 => i64::from(whole as i32).cast_unsigned(),
                _ => whole,
            };
        }
    } else if !rewrite::does(word, &mut state.words) {
        return Done::Any;
    }
    state.words[PC] = next;
    Done::Yes
}

/// Whether a condition holds.
fn holds(condition: u32, flags: u64) -> bool {
    let flag = |bit: u32| flags >> bit & 1 != 0;
    let (negative, zero, carry, overflow) = (flag(31), flag(30), flag(29), flag(28));
    let is = match condition >> 1 {
        0 => zero,
        1 => carry,
        2 => negative,
        3 => overflow,
        4 => carry && !zero,
        5 => negative == overflow,
        6 => negative == overflow && !zero,
        _ => return true,
    };
    is != (condition & 1 != 0)
}

/// Makes the thread stop after one instruction, if it has to. With `again`, that is a call that a
/// signal interrupted. Returns whether it is already done.
pub fn step(state: &mut State, steps: bool, again: bool) -> bool {
    if !steps || again {
        return false;
    }
    kernel(|k| {
        me(k, |p| {
            let at = state.words[PC];
            if !p.memory.allows(at, 4, false) {
                return false;
            }
            let own = Other::own();
            let mut bytes = [0; 4];
            if own.read(at, &mut bytes).is_err() {
                return false;
            }
            let word = shown(&p.memory, &own, at, u32::from_le_bytes(bytes));
            if word == CALL {
                // Its end tells.
                if p.memory.is_way_back(at.wrapping_sub(4)) {
                    state.words[PC] = at - 4;
                }
                return false;
            }
            match does(state, word, &p.memory) {
                Done::Yes => {
                    trace::has_stepped(split(p).0);
                    return true;
                }
                Done::There => return false,
                Done::Any => {}
            }
            // If there is no room it goes on, as if nobody had asked.
            if let Ok(place) = p.memory.put_step(at, word) {
                state.words[PC] = place;
            }
            false
        })
    })
}

/// What something wrong that the program has done really was, when somebody may be looking.
pub enum Wrong {
    /// What it seems.
    As(Info),
    /// Nothing: it goes on.
    Nothing,
    /// A call.
    Call(u64),
}

/// Finds it out, and leaves the registers as they have to be.
pub fn explain(state: &mut State, mut info: Info) -> Wrong {
    let at = state.words[PC];
    let (step, instead, steps) = kernel(|k| {
        me(k, |p| {
            let instead = p.memory.code.breaks.get(&at).map(|b| b.1);
            let step = p.memory.take_step(at);
            (step, instead, trace::steps(processes::split(p).0))
        })
    });
    if let Some((from, is_end)) = step {
        let is_end = is_end && info.signal == TRAP;
        state.words[PC] = if is_end { from + 4 } else { from };
        if info.address == at {
            info.address = state.words[PC];
        }
        if is_end {
            if !steps {
                return Wrong::Nothing;
            }
            info.code = STEPPED;
        }
    } else if info.signal == TRAP
        && let Some(word) = instead.filter(|&w| rewrite::changes(w))
    {
        state.words[PC] = at + 4;
        if word == CALL {
            return Wrong::Call(state.words[NUMBER]);
        }
        rewrite::does(word, &mut state.words);
        return Wrong::Nothing;
    }
    Wrong::As(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn after(word: u32, change: impl Fn(&mut State)) -> State {
        let mut state = State::default();
        state.words[PC] = 0x1000;
        change(&mut state);
        assert!(matches!(
            does(&mut state, word, &Memory::new(false, false)),
            Done::Yes
        ));
        state
    }

    #[test]
    fn jumps_go_where_they_say() {
        let place = |word, change: &dyn Fn(&mut State)| after(word, change).words[PC];
        // b .+8, b .-4
        assert_eq!(place(0x1400_0002, &|_| ()), 0x1008);
        assert_eq!(place(0x17ff_ffff, &|_| ()), 0xffc);
        // bl .+0x1000
        let state = after(0x9400_0400, |_| ());
        assert_eq!((state.words[PC], state.words[30]), (0x2000, 0x1004));
        // b.eq .+8 and b.ne .+8, with and without the flag
        assert_eq!(place(0x5400_0040, &|s| s.words[FLAGS] = 1 << 30), 0x1008);
        assert_eq!(place(0x5400_0040, &|_| ()), 0x1004);
        assert_eq!(place(0x5400_0041, &|_| ()), 0x1008);
        // cbz x0, .+8; cbz w0, .+8; cbnz x0, .+8, with only the high half
        let high = |s: &mut State| s.words[0] = 1 << 32;
        assert_eq!(place(0xb400_0040, &high), 0x1004);
        assert_eq!(place(0x3400_0040, &high), 0x1008);
        assert_eq!(place(0xb500_0040, &high), 0x1008);
        // tbz x0, #32, .+8 and tbnz x0, #32, .+8
        assert_eq!(place(0xb600_0040, &high), 0x1004);
        assert_eq!(place(0xb700_0040, &high), 0x1008);
        // br x0, blr x0, ret
        let to = |s: &mut State| (s.words[0], s.words[30]) = (0x5000, 0x6000);
        assert_eq!(place(0xd61f_0000, &to), 0x5000);
        assert_eq!(after(0xd63f_0000, to).words[30], 0x1004);
        assert_eq!(place(0xd65f_03c0, &to), 0x6000);
        // retaa
        assert_eq!(place(0xd65f_0bff, &to), 0x6000);
    }

    #[test]
    fn addresses_are_from_where_the_instruction_is() {
        // adr x1, .+8; adrp x1, .+0x1000
        assert_eq!(after(0x1000_0041, |_| ()).words[1], 0x1008);
        assert_eq!(
            after(0xb000_0001, |s| s.words[PC] = 0x1234).words[1],
            0x2000
        );
    }

    #[test]
    fn the_others_do_not_depend_on_that() {
        // add, ldr, str, nop, brk, ldxr
        for word in [
            0x8b00_0020,
            0xf940_0020,
            0xf900_0020,
            0xd503_201f,
            0xd420_0000,
            0xc85f_7c20,
        ] {
            let mut state = State::default();
            let memory = Memory::new(false, false);
            assert!(matches!(does(&mut state, word, &memory), Done::Any));
        }
    }
}
