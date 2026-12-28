//! Changes the code of a program so that its system calls come to silobox.
//!
//! A `syscall` has two bytes and a jump needs five, so the instructions around it move with it
//! to a detour near the code, which ends by jumping back. Where not even that is possible the
//! `syscall` becomes an `int3`, a hundred times slower, that also leads to a detour.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use iced_x86::{
    BlockEncoder, BlockEncoderOptions, Code, Decoder, DecoderOptions, FlowControl, Instruction,
    InstructionBlock, InstructionInfoFactory, MemoryOperand, Mnemonic, OpKind, Register,
};

pub use crate::codes::*;
use crate::memory::{has_libraries, is_apart};
use crate::{memory, thread};

const JUMP: usize = 5;
/// How many instructions at each side of a call may be needed for a jump to fit.
const AROUND: usize = 4;
/// How many to look at before a call that is in no function that is known.
const LOOK: usize = 12;
/// To be changed each time that this file makes code in another way.
pub const VERSION: u32 = 26;
/// The most a detour can take: a few instructions, larger when they move, and the way out.
const DETOUR: usize = 160;

/// A system call and what moves with it.
struct Site {
    /// Whether it is of 32 bits.
    is_narrow: bool,
    /// Moved to before the call.
    before: Vec<Instruction>,
    call: Instruction,
    /// Moved to after it.
    after: Vec<Instruction>,
}

impl Site {
    fn start(&self) -> u64 {
        self.before.first().unwrap_or(&self.call).ip()
    }

    fn end(&self) -> u64 {
        self.after.last().unwrap_or(&self.call).next_ip()
    }
}

/// What has to change in a piece of code.
pub struct Plan {
    base: u64,
    /// Code of 32 bits uses `gs` for what is of the thread, and here that is of Windows. If it gets to
    /// what Windows has there, it finds the address in a [slot](thread::pointer_slot), as code of 64
    /// bits. If not, it uses `fs`. This is where a byte changes, and to what.
    segments: Vec<(u64, u8)>,
    sites: Vec<Site>,
    /// Loads of the thread pointer, which are changed in their place.
    pointers: Vec<u64>,
    /// The same for the number that watches over the stack.
    canaries: Vec<u64>,
    /// Calls and jumps to what is in a place of `gs`.
    leaps: Vec<Leap>,
    /// Whether calls are to be exceptions, so that nothing else has to move.
    is_plain: bool,
}

/// A call, or a jump, to where a place of `gs` says.
#[derive(Clone, Copy)]
struct Leap {
    at: u64,
    size: usize,
    place: u32,
    is_call: bool,
}

/// The most that what does the work of one takes.
const LEAP: usize = 64;

/// Finds what has to change in `code`, which is at `base`. Nothing if it can run as it is.
///
/// `parts` are the places where there is code, if they are known: in many libraries there are tables
/// between it, which may look like it. `functions` tells the ones that are known. Out of them only
/// what is surely code changes.
pub fn plan(
    code: &[u8],
    base: u64,
    is_narrow: bool,
    parts: Option<Vec<Range<usize>>>,
    functions: impl FnOnce() -> Vec<Range<usize>>,
) -> Option<Plan> {
    let all = 0..code.len();
    let mut parts = parts.unwrap_or_else(|| Vec::from([all]));
    // Reading a whole program is slow, and much of what is mapped to run has nothing to change.
    // `e` is in all texts, but not before these.
    let is_other = |w: &[u8]| w[0] == 0x65 && (w[1] >= 0x80 || w[1] >> 4 == 4);
    // With an address of 32 bits.
    let is_short = |w: &[u8]| w[0] == 0x65 && w[1] == 0x67 && (w[2] >= 0x80 || w[2] >> 4 == 4);
    let suspicious =
        |w: &[u8]| w[0] == 0x0f && matches!(w[1], 0x05 | 0xae) || w[0] == 0x64 || is_other(w);
    parts.retain_mut(|part| {
        *part = part.start.min(code.len())..part.end.min(code.len());
        let code = &code[part.clone()];
        match is_narrow {
            true => code.windows(2).any(narrow_suspicious),
            false => code.windows(2).any(suspicious) || code.windows(3).any(is_short),
        }
    });
    if parts.is_empty() {
        return None;
    }
    let functions = functions();
    // Some files only tell a few, those that are not in C.
    let length = |all: &[Range<usize>]| all.iter().map(|r| r.len()).sum::<usize>();
    let tells_all = length(&functions) > length(&parts) / 2;
    let reader = Reader {
        code,
        base,
        is_narrow,
        functions,
        tells_all,
        targets: (0..code.len().div_ceil(64))
            .map(|_| AtomicU64::new(0))
            .collect(),
    };
    // Others may get to where a function starts.
    for start in reader.functions.iter().map(|f| f.start) {
        if let Some(bits) = reader.targets.get(start / 64) {
            bits.fetch_or(1 << (start % 64), Ordering::Relaxed);
        }
    }
    let Found {
        calls,
        pointers,
        mut canaries,
        leaps,
        mut segments,
        ..
    } = reader.read_all(&parts);
    let targets = &reader.targets;
    // What a function puts is what it finds at its end. If one of them may stay as it was, all do.
    if canaries.iter().any(Option::is_none) {
        canaries.clear();
    }
    let canaries: Vec<_> = canaries.into_iter().flatten().collect();
    if calls.is_empty()
        && pointers.is_empty()
        && canaries.is_empty()
        && leaps.is_empty()
        && segments.is_empty()
    {
        return None;
    }
    let is_target = |i: &Instruction| {
        let at = (i.ip() - base) as usize;
        targets[at / 64].load(Ordering::Relaxed) >> (at % 64) & 1 != 0
    };
    // The start of the code is where others may enter it.
    let mut taken = base;
    let sites = calls
        .into_iter()
        .filter_map(|(list, at)| {
            let mut site = surround(&list, at, taken, &is_target);
            site.is_narrow = is_narrow;
            // Too short to change. The processor does it, as long as Windows does not forget. And a
            // call of 32 bits is an exception.
            let has_trap = site.call.code() == Code::Syscall
                || is_narrow && memory::is_for_narrow() && !is_narrow_call(&site.call);
            if !has_trap && ((site.end() - site.start()) as usize) < JUMP {
                let place = (site.call.ip() - base) as usize;
                segments.extend(
                    is_narrow
                        .then(|| segment(&site.call, &code[place..]))
                        .flatten(),
                );
                return None;
            }
            taken = site.end();
            Some(site)
        })
        .collect();
    Some(Plan {
        base,
        segments,
        sites,
        pointers,
        canaries,
        leaps,
        is_plain: false,
    })
}

/// Instructions that are to be changed, with those around them, and which one it is.
type Calls = Vec<(Vec<Instruction>, usize)>;

/// Some instructions in a row, by their addresses. If two readers that started at different places
/// have seen the same ones, all that follows is the same too.
type Edge = Vec<u64>;

/// Reads code to find what has to change.
struct Reader<'a> {
    code: &'a [u8],
    base: u64,
    is_narrow: bool,
    /// The functions that are known, in order.
    functions: Vec<Range<usize>>,
    /// Whether those are almost all that there are.
    tells_all: bool,
    /// Where jumps lead: a bit for each byte.
    targets: Vec<AtomicU64>,
}

/// What there is in a piece of the code.
#[derive(Default)]
struct Found {
    calls: Calls,
    pointers: Vec<u64>,
    /// `None` for one that cannot be changed.
    canaries: Vec<Option<u64>>,
    leaps: Vec<Leap>,
    segments: Vec<(u64, u8)>,
    /// What was read just before and after its two ends.
    start: Edge,
    end: Edge,
}

impl Reader<'_> {
    /// How much each thread reads at once.
    const PIECE: usize = 2 << 20;
    /// How much before a piece it starts: it takes a few instructions to find where they are.
    const BEFORE: usize = 1 << 10;

    /// Reads all the parts, large ones with several threads.
    fn read_all(&self, parts: &[Range<usize>]) -> Found {
        let pieces: Vec<_> = parts
            .iter()
            .flat_map(|part| {
                let pieces = part.clone().step_by(Self::PIECE);
                pieces.map(move |start| (part, start..part.end.min(start + Self::PIECE)))
            })
            .collect();
        let count = std::thread::available_parallelism().map_or(1, |n| n.get());
        let (next, found) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
        let work = || {
            while let Some((part, piece)) = pieces.get(next.fetch_add(1, Ordering::Relaxed)) {
                let new = (piece.start, self.read(part, piece));
                found
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(new);
            }
        };
        std::thread::scope(|scope| {
            for _ in 1..count.min(pieces.len()).min(16) {
                // If there cannot be more, the others do it.
                let _ = std::thread::Builder::new()
                    .stack_size(256 << 10)
                    .spawn_scoped(scope, work);
            }
            work();
        });
        let mut found = found.into_inner().unwrap_or_else(PoisonError::into_inner);
        found.sort_unstable_by_key(|f| f.0);
        let mut found: Vec<_> = found.into_iter().map(|f| f.1).collect();
        let agree = |i: usize| pieces[i].0 != pieces[i + 1].0 || found[i].end == found[i + 1].start;
        if !(0..pieces.len().saturating_sub(1)).all(agree) {
            // One started in the middle of an instruction, and did not notice.
            found = parts.iter().map(|part| self.read(part, part)).collect();
        }
        let mut all = Found::default();
        for mut piece in found {
            all.calls.append(&mut piece.calls);
            all.pointers.append(&mut piece.pointers);
            all.canaries.append(&mut piece.canaries);
            all.leaps.append(&mut piece.leaps);
            all.segments.append(&mut piece.segments);
        }
        all
    }

    /// Whether what is at `at` is in a function that is known.
    fn is_known(&self, at: usize) -> bool {
        let next = self.functions.partition_point(|f| f.start <= at);
        next > 0 && at < self.functions[next - 1].end
    }

    /// Whether there is code around an instruction, and not a table that looks like it. `before`
    /// has what was read until there.
    fn is_sure(&self, i: &Instruction, before: &VecDeque<Instruction>) -> bool {
        let at = (i.ip() - self.base) as usize;
        if self.is_known(at) {
            return true;
        }
        let is_call = i.code() == Code::Syscall;
        // Nor are there others like these.
        if moves_pointer(i) {
            return true;
        }
        if !is_call {
            let far = i.memory_displacement64().cast_signed();
            let is_near = (-0x10_0000..0x2000).contains(&far);
            let is_whole = i.memory_size().size() == 8;
            // A fixed place in `gs`: nothing else has these bytes, and it is wrong to leave it.
            if is_near && i.memory_base() == Register::None && is_other(i) {
                return true;
            }
            // `dLite`, among the names that the libraries of Windows have next to their code, is
            // one too.
            let bytes = &self.code[at..at + i.len()];
            let is_text = bytes.iter().all(|b| matches!(b, 0 | b' '..=b'~'));
            // Without changing it, it only is slower. So if the file tells its functions, that is
            // all that counts.
            if self.tells_all
                || is_text
                || !is_near
                || i.memory_base() != Register::None && !is_whole
                || !self.may_be(i)
            {
                return false;
            }
        }
        for previous in before
            .iter()
            .rev()
            .take(if is_call { LOOK } else { AROUND })
        {
            // A function may start after these.
            if !self.may_be(previous) {
                return false;
            }
            if matches!(
                previous.flow_control(),
                FlowControl::Return | FlowControl::UnconditionalBranch
            ) {
                break;
            }
            // The number of the call: what follows may then be anything.
            if is_call
                && matches!(previous.op0_register(), Register::EAX | Register::RAX)
                && matches!(
                    previous.mnemonic(),
                    Mnemonic::Mov | Mnemonic::Xor | Mnemonic::Lea | Mnemonic::Pop
                )
            {
                return true;
            }
        }
        let rest = &self.code[at + i.len()..];
        let next = Decoder::with_ip(64, rest, i.next_ip(), DecoderOptions::NONE);
        next.into_iter().take(2).all(|n| self.may_be(&n))
    }

    /// [`Reader::is_sure`] for code of 32 bits. Leaving one of these as it was is wrong, and so is
    /// changing what is not one, so it has to be among others that somebody would write.
    fn is_sure_narrow(&self, i: &Instruction, before: &VecDeque<Instruction>) -> bool {
        let at = (i.ip() - self.base) as usize;
        if self.is_known(at) {
            return true;
        }
        if self.tells_all && !is_narrow_call(i) && i.memory_base() != Register::None {
            return false;
        }
        for previous in before.iter().rev().take(AROUND) {
            if !may_be_narrow(previous) {
                return false;
            }
            if matches!(
                previous.flow_control(),
                FlowControl::Return | FlowControl::UnconditionalBranch
            ) {
                break;
            }
        }
        let rest = &self.code[at + i.len()..];
        let next = Decoder::with_ip(32, rest, i.next_ip(), DecoderOptions::NONE);
        next.into_iter().take(2).all(|n| may_be_narrow(&n))
    }

    /// Whether a compiler, or a person, would write an instruction.
    fn may_be(&self, i: &Instruction) -> bool {
        let at = (i.ip() - self.base) as usize;
        let bytes = &self.code[at..(at + i.len()).min(self.code.len())];
        if i.is_invalid() || bytes.starts_with(&[0, 0]) {
            return false;
        }
        // The ones that change how the next is read: none twice, and not those for little else.
        let is_prefix = |b: &u8| matches!(b, 0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0..=0xf3);
        let prefixes: Vec<_> = bytes.iter().copied().take_while(is_prefix).collect();
        let is_nop = matches!(i.mnemonic(), Mnemonic::Nop | Mnemonic::Endbr64);
        let is_twice = |(n, p): (usize, &u8)| prefixes[..n].contains(p);
        if !is_nop
            && (prefixes.iter().enumerate().any(is_twice)
                || prefixes
                    .iter()
                    .any(|p| matches!(p, 0x26 | 0x36) || matches!(p, 0x65 | 0x67) && !is_other(i)))
        {
            return false;
        }
        // Nor what is for the oldest processors, near what these are.
        let is_old = bytes
            .get(prefixes.len())
            .is_some_and(|b| (0xd8..=0xdf).contains(b));
        let halves = Register::AH..=Register::BH;
        let is_half =
            |n: u32| i.op_kind(n) == OpKind::Register && halves.contains(&i.op_register(n));
        if is_old || (0..i.op_count()).any(is_half) {
            return false;
        }
        let has_memory = (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory);
        // With addresses of 64 bits, nobody writes one of 32 alone.
        if has_memory
            && !is_nop
            && i.memory_base() == Register::None
            && i.memory_index() == Register::None
            && i.segment_prefix() == Register::None
        {
            return false;
        }
        if i.code() == Code::Syscall {
            return true;
        }
        match i.flow_control() {
            FlowControl::ConditionalBranch
            | FlowControl::Call
            | FlowControl::UnconditionalBranch => {
                // Of the libraries of Windows there may be only a page here.
                const REACH: u64 = 16 << 20;
                let to = i.near_branch64();
                i.op0_kind() == OpKind::NearBranch64
                    && ((to.wrapping_sub(self.base) as usize) < self.code.len()
                        || is_apart(self.base) && to.abs_diff(i.ip()) < REACH)
            }
            FlowControl::Next | FlowControl::Return => {
                !i.is_privileged() || i.mnemonic() == Mnemonic::Hlt
            }
            FlowControl::IndirectBranch | FlowControl::IndirectCall => true,
            FlowControl::Interrupt => i.mnemonic() == Mnemonic::Int3,
            _ => i.mnemonic() == Mnemonic::Ud2,
        }
    }

    /// Reads a piece of a part.
    fn read(&self, part: &Range<usize>, piece: &Range<usize>) -> Found {
        let from = piece.start.saturating_sub(Self::BEFORE).max(part.start);
        let address = |at: usize| self.base + at as u64;
        let mine = address(piece.start)..address(piece.end);
        let code = &self.code[from..part.end];
        let mut out = Found::default();
        // The last ones, and how many of the next ones the last call still wants.
        let mut last: VecDeque<Instruction> = VecDeque::with_capacity(LOOK + 1);
        let mut missing = 0;
        let edge = |last: &VecDeque<Instruction>, next: &Instruction| {
            let all = last.iter().chain([next]);
            all.map(Instruction::ip).collect()
        };
        let bits = if self.is_narrow { 32 } else { 64 };
        let mut decoder = Decoder::with_ip(bits, code, address(from), DecoderOptions::NONE);
        let mut starts = self.functions.iter().map(|f| f.start).peekable();
        while decoder.can_decode() {
            let instruction = decoder.decode();
            let here = instruction.ip();
            // After a table, reading goes on in the middle of anything until a function starts.
            let at = (here - self.base) as usize;
            while starts.next_if(|&s| s <= at).is_some() {}
            if let Some(&start) = starts.peek()
                && start < at + instruction.len()
                && decoder.set_position(start - from).is_ok()
            {
                decoder.set_ip(address(start));
                continue;
            }
            if here >= mine.start && out.start.is_empty() {
                out.start = edge(&last, &instruction);
            }
            if here >= mine.end && out.end.is_empty() {
                out.end = edge(&last, &instruction);
            }
            if missing > 0
                && let Some((list, _)) = out.calls.last_mut()
            {
                missing -= 1;
                list.push(instruction);
            } else if here >= mine.end {
                break;
            }
            if mine.contains(&here) {
                if matches!(
                    instruction.op0_kind(),
                    OpKind::NearBranch64 | OpKind::NearBranch32
                ) {
                    let at = instruction.near_branch_target().wrapping_sub(self.base) as usize;
                    if at < self.code.len() {
                        self.targets[at / 64].fetch_or(1 << (at % 64), Ordering::Relaxed);
                    }
                }
                if self.is_narrow {
                    if is_narrow_call(&instruction) {
                        if self.is_sure_narrow(&instruction, &last) {
                            let near = last.len().saturating_sub(AROUND);
                            let mut list: Vec<_> = last.iter().skip(near).copied().collect();
                            list.push(instruction);
                            out.calls.push((list, last.len() - near));
                            missing = AROUND;
                        }
                    } else if let Some(change) = segment(&instruction, &self.code[at..])
                        && (is_fixed(&instruction) || self.is_sure_narrow(&instruction, &last))
                    {
                        let code = &self.code[at..at + instruction.len()];
                        if !memory::is_for_narrow() {
                            out.segments.push(change);
                        } else if let Some(changes) = in_slot(&instruction, code) {
                            out.segments.extend(changes);
                        } else if without_segment_narrow(&instruction, self.base).is_some() {
                            let near = last.len().saturating_sub(AROUND);
                            let mut list: Vec<_> = last.iter().skip(near).copied().collect();
                            list.push(instruction);
                            out.calls.push((list, last.len() - near));
                            missing = AROUND;
                        } else {
                            out.segments.push(change);
                        }
                    }
                } else if instruction.code() == Code::Syscall || uses_thread(&instruction) {
                    if self.is_sure(&instruction, &last) {
                        let near = last.len().saturating_sub(AROUND);
                        let mut list: Vec<_> = last.iter().skip(near).copied().collect();
                        list.push(instruction);
                        out.calls.push((list, last.len() - near));
                        missing = AROUND;
                    }
                } else if loads_pointer(&instruction) && self.is_sure(&instruction, &last) {
                    out.pointers.push(here);
                } else if let Some(leap) = leap(&instruction)
                    && self.is_sure(&instruction, &last)
                {
                    out.leaps.push(leap);
                } else if instruction.segment_prefix() == Register::FS
                    && loads_canary(&instruction)
                    && !instruction.is_invalid()
                    // The library of C puts the one that Linux gives. It can.
                    && !(instruction.mnemonic() == Mnemonic::Mov
                        && instruction.op0_kind() == OpKind::Memory)
                {
                    let is_good = self.is_known(at) && can_have_canary(&instruction);
                    out.canaries.push(is_good.then_some(here));
                }
            }
            if last.len() == LOOK {
                last.pop_front();
            }
            last.push_back(instruction);
        }
        out
    }
}

/// Whether something in code of 32 bits may have to change, by two bytes: `int 0x80`, what uses
/// `gs`, and what loads it or keeps it.
fn narrow_suspicious(w: &[u8]) -> bool {
    w == [0xcd, 0x80]
        || w[0] == 0x65
        || matches!(w[0], 0x8c | 0x8e) && w[1] >> 3 & 7 == 5
        || w[0] == 0x0f && matches!(w[1], 0xa8 | 0xa9)
}

fn is_narrow_call(i: &Instruction) -> bool {
    i.code() == Code::Int_imm8 && i.immediate8() == 0x80
}

/// Whether there is a call of 32 bits at an address.
///
/// # Safety
/// There has to be an instruction.
pub unsafe fn is_narrow_call_at(at: u64) -> bool {
    // SAFETY: as here.
    is_narrow_call(&unsafe { instruction_at(at, true) })
}

/// Where to write what in the instruction at an address, of 32 bits, for it to use `fs` and not
/// `gs`. `None` if it does not use it.
///
/// # Safety
/// There has to be an instruction.
pub unsafe fn segment_at(at: u64) -> Option<(u64, u8)> {
    // SAFETY: as here.
    let instruction = unsafe { instruction_at(at, true) };
    // SAFETY: it was just read.
    let code = unsafe { std::slice::from_raw_parts(at as *const u8, instruction.len()) };
    segment(&instruction, code)
}

/// Where the byte that tells `gs` is in an instruction of 32 bits, `code` from its start on, and
/// what it has to be for `fs`.
fn segment(i: &Instruction, code: &[u8]) -> Option<(u64, u8)> {
    let bytes = code.get(..i.len())?;
    let is_prefix = |b: &&u8| {
        matches!(
            b,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3
        )
    };
    let prefixes = bytes.iter().take_while(is_prefix).count();
    if i.segment_prefix() == Register::GS {
        // Not those for texts, that nobody writes like this: they are in tables.
        let has_memory = (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory);
        let at = bytes[..prefixes].iter().rposition(|&b| b == 0x65)?;
        return has_memory.then_some((i.ip() + at as u64, 0x64));
    }
    let at = |place: usize| i.ip() + (prefixes + place) as u64;
    match i.code() {
        // `mov` has it in the middle of its second byte, from 0 to 5.
        Code::Mov_Sreg_rm16 | Code::Mov_Sreg_r32m16 if i.op0_register() == Register::GS => {
            // Where `fs` is for something else, it is an [instruction](load_of_gs) that there is not.
            let to = if memory::is_for_narrow() { 1 } else { 4 };
            Some((at(1), bytes[prefixes + 1] & !0x38 | to << 3))
        }
        Code::Mov_rm16_Sreg | Code::Mov_r32m16_Sreg | Code::Pushw_GS | Code::Pushd_GS
            if memory::is_for_narrow() =>
        {
            // It is always the same number.
            None
        }
        Code::Mov_rm16_Sreg | Code::Mov_r32m16_Sreg if i.op1_register() == Register::GS => {
            Some((at(1), bytes[prefixes + 1] & !0x38 | 4 << 3))
        }
        Code::Pushw_GS | Code::Pushd_GS => Some((at(1), 0xa0)),
        Code::Popw_GS | Code::Popd_GS => Some((at(1), 0xa1)),
        _ => None,
    }
}

/// Whether it uses a place of `gs`, near its start, that is always the same. No text has these bytes.
fn is_fixed(i: &Instruction) -> bool {
    let far = i.memory_displacement32().cast_signed();
    i.segment_prefix() == Register::GS
        && i.memory_base() == Register::None
        && i.memory_index() == Register::None
        && (-0x10_0000..0x2000).contains(&far)
        && !i.is_invalid()
}

/// What changes in an instruction of 32 bits for it to find in what Windows has of the thread the
/// same that the program has in its own: the address of that, which has to be its first word, or
/// what makes system calls. `code` is the instruction.
fn in_slot(i: &Instruction, code: &[u8]) -> Option<Vec<(u64, u8)>> {
    const DOOR: u32 = 0x10;
    if i.memory_base() != Register::None || i.memory_index() != Register::None {
        return None;
    }
    let place = i.memory_displacement32();
    let is_load = place == 0
        && i.op_count() == 2
        && i.op0_register().is_gpr32()
        && i.op1_kind() == OpKind::Memory
        && !matches!(i.mnemonic(), Mnemonic::Xchg | Mnemonic::Bound);
    let is_door = place == DOOR && matches!(i.code(), Code::Call_rm32 | Code::Jmp_rm32);
    let to = if is_load {
        thread::pointer_slot()
    } else if is_door {
        thread::door_place()
    } else {
        return None;
    };
    // The address is what there is at the end.
    let start = i.len().checked_sub(4)?;
    if code.get(start..)? != place.to_le_bytes() {
        return None;
    }
    let at = |n: usize| i.ip() + n as u64;
    let mut out: Vec<_> = (0..4)
        .map(|n| (at(start + n), to.to_le_bytes()[n]))
        .collect();
    if is_door {
        // That one is not in `gs`.
        out.push((segment(i, code)?.0, 0x3e));
    }
    Some(out)
}

/// The same instruction of 32 bits, with the address of the thread from its slot. Neither the flags
/// nor the stack can change.
fn without_segment_narrow(i: &Instruction, address: u64) -> Option<Vec<u8>> {
    if i.segment_prefix() != Register::GS
        || i.flow_control() != FlowControl::Next
        || i.is_vsib()
        || (0..i.op_count()).all(|n| i.op_kind(n) != OpKind::Memory)
        || i.memory_displ_size() == 2
        || i.memory_base().is_gpr16()
    {
        return None;
    }
    let mut factory = InstructionInfoFactory::new();
    let info = factory.info(i);
    let used: Vec<_> = info
        .used_registers()
        .iter()
        .map(|r| r.register().full_register32())
        .collect();
    let free = [
        Register::EAX,
        Register::ECX,
        Register::EDX,
        Register::EBX,
        Register::ESI,
        Register::EDI,
    ]
    .into_iter()
    .find(|r| !used.contains(r))?;
    let slot = |out: &mut Vec<u8>, operation: u8, place: u32| {
        out.extend([0x65, operation, 0x05 | (free.number() as u8) << 3]);
        out.extend(place.to_le_bytes());
    };
    let mut out = Vec::new();
    slot(&mut out, 0x89, thread::scratch_slot());
    slot(&mut out, 0x8b, thread::pointer_slot());
    let mut list = Vec::new();
    let mut new = *i;
    new.set_segment_prefix(Register::None);
    // The short ones have only an address.
    new.set_code(match i.code() {
        Code::Mov_AL_moffs8 => Code::Mov_r8_rm8,
        Code::Mov_AX_moffs16 => Code::Mov_r16_rm16,
        Code::Mov_EAX_moffs32 => Code::Mov_r32_rm32,
        Code::Mov_moffs8_AL => Code::Mov_rm8_r8,
        Code::Mov_moffs16_AX => Code::Mov_rm16_r16,
        Code::Mov_moffs32_EAX => Code::Mov_rm32_r32,
        code => code,
    });
    let base = i.memory_base();
    if base == Register::None {
        new.set_memory_base(free);
    } else if i.memory_index() == Register::None {
        new.set_memory_index(free);
        new.set_memory_index_scale(1);
    } else {
        let both = MemoryOperand::with_base_index(base, free);
        list.push(Instruction::with2(Code::Lea_r32_m, free, both).ok()?);
        new.set_memory_base(free);
    }
    new.set_memory_displ_size(4);
    // The one of the thread is not in another segment, whatever the base is.
    list.push(new);
    out.extend(moved(&list, address + out.len() as u64, true)?);
    slot(&mut out, 0x8b, thread::scratch_slot());
    Some(out)
}

/// Whether a compiler, or a person, would write an instruction of 32 bits.
fn may_be_narrow(i: &Instruction) -> bool {
    if i.is_invalid() || i.is_privileged() && i.mnemonic() != Mnemonic::Hlt {
        return false;
    }
    // Those that are left from older processors.
    let is_old = matches!(
        i.mnemonic(),
        Mnemonic::Aaa
            | Mnemonic::Aas
            | Mnemonic::Aad
            | Mnemonic::Aam
            | Mnemonic::Daa
            | Mnemonic::Das
            | Mnemonic::Arpl
            | Mnemonic::Bound
            | Mnemonic::Into
            | Mnemonic::Les
            | Mnemonic::Lds
            | Mnemonic::Salc
            | Mnemonic::Enter
    );
    let is_far = matches!(
        i.op0_kind(),
        OpKind::FarBranch16 | OpKind::FarBranch32 | OpKind::NearBranch16
    );
    // `add [eax], al` is what a row of zeros is.
    let is_zeros = i.code() == Code::Add_rm8_r8
        && i.memory_base() == Register::EAX
        && i.memory_index() == Register::None
        && i.memory_displacement32() == 0;
    !is_old && !is_far && !is_zeros
}

/// `mov REGISTER, fs:0`, how programs get the address of what belongs to their thread. The
/// system interface says that the first word there is that same address.
fn loads_pointer(i: &Instruction) -> bool {
    i.code() == Code::Mov_r64_rm64
        && i.segment_prefix() == Register::FS
        && i.op1_kind() == OpKind::Memory
        && i.memory_base() == Register::None
        && i.memory_index() == Register::None
        && i.memory_displacement64() == 0
        && i.len() == 9
}

/// Whether it asks the processor itself for the address of the thread, or changes it: Wine does it
/// each time that it goes from the code of Windows to its own, if the program is of 32 bits.
fn moves_pointer(i: &Instruction) -> bool {
    matches!(i.code(), Code::Rdfsbase_r64 | Code::Wrfsbase_r64)
}

/// Whether it only looks at `fs:0x28`, the number with which compilers of C watch over the stack.
fn loads_canary(i: &Instruction) -> bool {
    i.memory_base() == Register::None
        && i.memory_index() == Register::None
        && i.memory_displacement64() == 0x28
}

/// The call or jump that it is, if it goes where a fixed place of `gs` says. The machine for Java of
/// Android has there what its code calls.
fn leap(i: &Instruction) -> Option<Leap> {
    let is_call = match i.code() {
        Code::Call_rm64 => true,
        Code::Jmp_rm64 => false,
        _ => return None,
    };
    let is_fixed = i.memory_base() == Register::None && i.memory_index() == Register::None;
    let is_one = i.op0_kind() == OpKind::Memory && is_fixed && is_other(i) && i.len() >= 8;
    // The libraries of Windows have what is of Windows there.
    (is_one && !has_libraries(i.ip())).then(|| Leap {
        at: i.ip(),
        size: i.len(),
        place: i.memory_displacement32(),
        is_call,
    })
}

/// Whether that is a load or a comparison, of the size that all of them have.
fn can_have_canary(i: &Instruction) -> bool {
    i.len() == 9
        && i.op0_register().is_gpr64()
        && i.op1_kind() == OpKind::Memory
        && matches!(
            i.mnemonic(),
            Mnemonic::Mov | Mnemonic::Sub | Mnemonic::Cmp | Mnemonic::Xor
        )
}

/// Whether it uses what is in `gs`, that programs of Linux leave alone. Those with code of
/// Windows inside, such as SQL Server, do not. What silobox has put there does not count. It never
/// does it among those libraries, which may have the same numbers for things of their own.
fn is_other(i: &Instruction) -> bool {
    /// What .NET puts in its code until it knows which one to use. It looks at what is there before
    /// it changes it.
    const NOT_YET: u64 = 0x1480;
    let at = i.memory_displacement64();
    i.segment_prefix() == Register::GS
        && !(i.memory_base() == Register::None
            && i.memory_index() == Register::None
            && (at == NOT_YET || !has_libraries(i.ip()) && thread::is_slot(at)))
}

/// Where there are instructions that use a fixed place of `gs`, found by their bytes alone. For
/// memory with data among the code, where nothing else can be told apart: hardly anything that is
/// not one of these looks like it.
pub fn fixed_places(code: &[u8]) -> Vec<Range<usize>> {
    /// All the places that Windows has there for a thread.
    const PLACES: u32 = 0x2000;
    /// `TlsSlots`.
    const NUMBERED: Range<u32> = 0x1480..0x1680;
    const LOAD: u8 = 0x8b;
    const LEA: u8 = 0x8d;
    let one = |at: usize| {
        let rest = &code[at + 1..];
        let mut next = 0;
        while matches!(rest.get(next)?, 0x66 | 0x40..=0x4f) {
            next += 1;
        }
        let operation = *rest.get(next)?;
        next += if operation == 0x0f { 2 } else { 1 };
        let place = u32::from_le_bytes(*rest.get(next + 2..)?.first_chunk()?);
        // An address that is alone. With an index, only to load one of the numbered places: the first
        // byte may be the last of the instruction before.
        let is_fixed = match *rest.get(next + 1)? {
            0x25 => operation != LEA,
            index => index & 7 == 5 && operation == LOAD && NUMBERED.contains(&place),
        };
        if rest.get(next)? & 0xc7 != 4 || !is_fixed || place >= PLACES || next > 4 {
            return None;
        }
        let i = Decoder::new(64, &code[at..], DecoderOptions::NONE).decode();
        (!i.is_invalid()).then(|| at..at + i.len())
    };
    let starts = code.iter().enumerate().filter(|(_, b)| **b == 0x65);
    starts.filter_map(|(at, _)| one(at)).collect()
}

/// Makes the code of libraries of Windows use the page that is instead of the one that Windows
/// [keeps](crate::memory::real). They have its address alone in an instruction, or load it in a
/// register. Returns whether there was any.
pub fn use_page_apart(code: &mut [u8]) -> bool {
    const HIGH_HALF: [u8; 2] = [0xfe, 0x7f];
    let mut found = false;
    for at in 2..code.len().saturating_sub(4) {
        if code[at + 3..at + 5] != HIGH_HALF {
            continue;
        }
        // `[ADDRESS]`, or `mov REGISTER, ADDRESS`, which can only be the start.
        let is_alone = code[at] == 0x25 && code[at - 1] & 0xc7 == 4;
        let is_loaded = code[at] & 0xf8 == 0xb8 && code[at + 1..at + 3] == [0, 0];
        if is_alone || is_loaded {
            let address = u32::from_le_bytes([code[at + 1], code[at + 2], 0xfe, 0x7f]);
            let real = crate::memory::real(address.into()) as u32;
            code[at + 1..at + 5].copy_from_slice(&real.to_le_bytes());
            found = true;
        }
    }
    found
}

/// The instruction to put in the place of one of a library of Windows that loads something of the
/// thread: a call, of the same size, that finds where to go in `gs`. Nothing has to be near it,
/// which matters because who loads these libraries gives addresses around them without asking. In
/// Windows nobody has anything below the stack, so there is room for where to come back.
fn direct(i: &Instruction) -> Option<Vec<u8>> {
    let size = match i.code() {
        Code::Mov_r64_rm64 => 8,
        Code::Mov_r32_rm32 => 4,
        _ => return None,
    };
    let is_load = i.op1_kind() == OpKind::Memory
        && i.memory_base() == Register::None
        && i.memory_index() == Register::None
        && is_other(i)
        && has_libraries(i.ip());
    if !is_load {
        return None;
    }
    let slot = thread::load_slot(i.memory_displacement64(), size, i.op0_register().number())?;
    // What is before the operation does nothing in a call.
    let start: &[u8] = match i.len() {
        8 => &[0x65],
        9 => &[0x65, 0x48],
        _ => return None,
    };
    Some([start, &[0xff, 0x14, 0x25], &slot.to_le_bytes()].concat())
}

/// Whether it uses the memory of the thread, in a way that can be changed. Windows forgets where
/// that is each time that another thread has its turn. The fault that follows would be enough to
/// put it right, but Windows writes some kilobytes on the stack for it, and programs in Go have
/// stacks with less than that.
fn uses_thread(i: &Instruction) -> bool {
    let is_wide = |r: Register| r == Register::None || r.is_gpr64() || r.is_gpr32();
    if moves_pointer(i) {
        return true;
    }
    (i.segment_prefix() == Register::FS && !loads_pointer(i) && !loads_canary(i) || is_other(i))
        && (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory)
        && i.flow_control() == FlowControl::Next
        && is_wide(i.memory_base())
        && is_wide(i.memory_index())
        && !i.is_vsib()
}

/// The same instruction, with the address of the thread from where Windows does not touch it.
/// Neither the flags nor the stack can change.
fn without_segment(i: &Instruction, address: u64) -> Option<Vec<u8>> {
    let mut factory = InstructionInfoFactory::new();
    let info = factory.info(i);
    let used: Vec<_> = info
        .used_registers()
        .iter()
        .map(|r| r.register().full_register())
        .collect();
    let mut free = [
        Register::RAX,
        Register::RCX,
        Register::RDX,
        Register::RSI,
        Register::RDI,
        Register::R8,
        Register::R9,
        Register::R10,
        Register::R11,
    ]
    .into_iter()
    .filter(|r| !used.contains(r));
    let (free, other) = (free.next()?, free.next()?);
    let slot = |out: &mut Vec<u8>, register: Register, operation: u8, place: u32| {
        let number = register.number() as u8;
        out.extend([0x65, 0x48 | (number >> 3) << 2, operation]);
        out.extend([0x04 | (number & 7) << 3, 0x25]);
        out.extend(place.to_le_bytes());
    };
    let mut out = Vec::new();
    slot(&mut out, free, 0x89, thread::scratch_slot());
    let from = match i.segment_prefix() {
        Register::GS => thread::other_slot(),
        _ => thread::pointer_slot(),
    };
    slot(&mut out, free, 0x8b, from);
    let mut list = Vec::new();
    let mut new = *i;
    new.set_segment_prefix(Register::None);
    let base = i.memory_base();
    // An address of 32 bits, which is over when it gets to 4 GB. Only then is it added.
    let is_narrow = base.is_gpr32() || i.memory_index().is_gpr32();
    if is_narrow {
        slot(&mut out, other, 0x89, thread::second_slot());
        let place = MemoryOperand::new(
            base,
            i.memory_index(),
            i.memory_index_scale(),
            i.memory_displacement64() as i64,
            i.memory_displ_size(),
            false,
            Register::None,
        );
        let short = other.full_register32();
        list.push(Instruction::with2(Code::Lea_r32_m, short, place).ok()?);
        new.set_memory_index(other);
        new.set_memory_index_scale(1);
        new.set_memory_displacement64(0);
    } else if base != Register::None {
        let both = MemoryOperand::with_base_index(free, base);
        let both = if base == Register::RSP {
            MemoryOperand::with_base_index(base, free)
        } else {
            both
        };
        list.push(Instruction::with2(Code::Lea_r64_m, free, both).ok()?);
    }
    new.set_memory_base(free);
    // In 64 bits this means a displacement of 32.
    new.set_memory_displ_size(8);
    list.push(new);
    // Relative addresses are not possible with this segment, so the place does not matter.
    out.extend(moved(&list, address + out.len() as u64, false)?);
    if is_narrow {
        slot(&mut out, other, 0x8b, thread::second_slot());
    }
    slot(&mut out, free, 0x8b, thread::scratch_slot());
    Some(out)
}

/// Whether the instruction does the same somewhere else and lets the next one run.
fn can_move(i: &Instruction) -> bool {
    !i.is_invalid()
        && i.flow_control() == FlowControl::Next
        && !matches!(i.code(), Code::Syscall | Code::Int_imm8)
        && i.segment_prefix() != Register::FS
        && !is_other(i)
        && (0..i.op_count()).all(|n| i.op_register(n) != Register::GS)
        && !matches!(
            i.code(),
            Code::Pushw_GS | Code::Pushd_GS | Code::Popw_GS | Code::Popd_GS
        )
}

/// Takes instructions around the call until a jump fits. No jump may lead to the middle.
fn surround(
    list: &[Instruction],
    at: usize,
    taken: u64,
    is_target: &impl Fn(&Instruction) -> bool,
) -> Site {
    let call = list[at];
    let (mut first, mut last) = (at, at);
    let size = |first: usize, last: usize| (list[last].next_ip() - list[first].ip()) as usize;
    // Before it there is usually the number of the call: five bytes, and enough.
    while size(first, last) < JUMP && first > 0 && !is_target(&list[first]) {
        let previous = &list[first - 1];
        // What fills the room before a function that is not known does nothing.
        let is_room = previous.mnemonic() == Mnemonic::Nop;
        if is_room || !can_move(previous) || previous.ip() < taken {
            break;
        }
        first -= 1;
    }
    while size(first, last) < JUMP {
        match list.get(last + 1) {
            Some(next) if can_move(next) && !is_target(next) => last += 1,
            _ => break,
        }
    }
    if size(first, last) < JUMP {
        (first, last) = (at, at);
    }
    Site {
        is_narrow: false,
        before: list[first..at].to_vec(),
        call,
        after: list[at + 1..=last].to_vec(),
    }
}

/// The same instructions, to run from `address`.
fn moved(list: &[Instruction], address: u64, is_narrow: bool) -> Option<Vec<u8>> {
    if list.is_empty() {
        return Some(Vec::new());
    }
    let block = InstructionBlock::new(list, address);
    let options = BlockEncoderOptions::DONT_FIX_BRANCHES;
    let bits = if is_narrow { 32 } else { 64 };
    Some(BlockEncoder::encode(bits, block, options).ok()?.code_buffer)
}

impl Plan {
    /// The least that has to change for the program to run, though slower, and with nothing out of its
    /// place: for who looks at it.
    pub fn plain(mut self) -> Self {
        self.is_plain = true;
        self.pointers.clear();
        self.canaries.clear();
        self.leaps.clear();
        self.sites.retain_mut(|site| {
            site.before.clear();
            site.after.clear();
            let is_call = site.call.code() == Code::Syscall;
            match site.is_narrow {
                // What is of Windows would be found there. The calls are exceptions already.
                true => !is_narrow_call(&site.call),
                false => is_call || moves_pointer(&site.call),
            }
        });
        self
    }

    /// Room to give to the detours, if there are any.
    pub fn room(&self) -> usize {
        let is_call = |s: &Site| self.is_plain && s.call.code() == Code::Syscall;
        let is_far = |s: &&Site| direct(&s.call).is_none() && !is_call(s);
        let places: BTreeSet<_> = self.leaps.iter().map(|l| l.place).collect();
        self.sites.iter().filter(is_far).count() * DETOUR + places.len() * LEAP
    }

    /// Changes `code`, and returns the detours, to be put at `detours`. `None` if they are out
    /// of reach.
    pub fn apply(&self, code: &mut [u8], detours: u64) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(self.room());
        for site in &self.sites {
            if let Some(new) = direct(&site.call) {
                let offset = (site.call.ip() - self.base) as usize;
                code[offset..offset + new.len()].copy_from_slice(&new);
                continue;
            }
            let start = detours + out.len() as u64;
            let is_call = site.call.code() == Code::Syscall;
            if is_call && self.is_plain {
                let offset = (site.start() - self.base) as usize;
                code[offset..offset + 2].copy_from_slice(&[0xcc, 0x90]);
                let mut traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
                traps.get_or_insert_default().insert(site.start(), CALL);
                continue;
            }
            // It would find what is of Windows.
            let is_needed = site.is_narrow && !is_narrow_call(&site.call);
            let mut site = site;
            let alone;
            let mut detour = site.detour(start);
            if detour.is_none() && (is_call || is_needed) {
                // What is around it cannot be moved: it is not code, or not what it seems.
                alone = Site {
                    is_narrow: site.is_narrow,
                    before: Vec::new(),
                    call: site.call,
                    after: Vec::new(),
                };
                site = &alone;
                detour = site.detour(start);
            }
            match detour {
                Some(detour) => out.extend(detour),
                None if is_call || is_needed => return None,
                // The processor does it, as long as Windows does not forget.
                None => continue,
            }

            let offset = (site.start() - self.base) as usize;
            let size = (site.end() - site.start()) as usize;
            let place = &mut code[offset..offset + size];
            if size >= JUMP {
                place.fill(0x90);
                place[0] = 0xe9;
                place[1..JUMP].copy_from_slice(&distance(site.start() + 5, start)?);
            } else {
                place.fill(0x90);
                place[0] = 0xcc;
                let mut traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
                traps.get_or_insert_default().insert(site.start(), start);
            }
        }
        for &(at, value) in &self.segments {
            code[(at - self.base) as usize] = value;
        }
        for &pointer in &self.pointers {
            let offset = (pointer - self.base) as usize;
            // From fs:0 to gs:SLOT. The register does not change.
            code[offset] = 0x65;
            code[offset + 5..offset + 9].copy_from_slice(&thread::pointer_slot().to_le_bytes());
        }
        let mut leaps = BTreeMap::new();
        for leap in &self.leaps {
            // All those to the same place share it.
            let to = *leaps.entry(leap.place).or_insert_with(|| {
                let start = detours + out.len() as u64;
                thread::write_leap(&mut out, leap.place);
                start
            });
            let offset = (leap.at - self.base) as usize;
            let place = &mut code[offset..offset + leap.size];
            place.fill(0x90);
            // A call goes at the end, for whoever looks at where it goes back to: it is the same.
            let start = if leap.is_call { leap.size - JUMP } else { 0 };
            place[start] = if leap.is_call { 0xe8 } else { 0xe9 };
            let end = leap.at + (start + JUMP) as u64;
            place[start + 1..start + JUMP].copy_from_slice(&distance(end, to)?);
        }
        for &canary in &self.canaries {
            let offset = (canary - self.base) as usize;
            code[offset] = 0x65;
            code[offset + 5..offset + 9].copy_from_slice(&thread::canary_slot().to_le_bytes());
        }
        Some(out)
    }
}

/// In place of where an exception leads: that it is a call, and nothing else.
pub const CALL: u64 = 0;

/// Where the code of a detour goes back to, and the size of what is left of it before that. `at` is
/// where it is, and `is_ours` tells whether an address is in one.
pub fn way_out(code: &[u8], at: u64, is_ours: impl Fn(u64) -> bool) -> Option<(u64, u64)> {
    let mut all = Decoder::with_ip(64, code, at, DecoderOptions::NONE).into_iter();
    all.by_ref()
        .take_while(|i| !i.is_invalid())
        .find(|i| i.code() == Code::Jmp_rel32_64 && !is_ours(i.near_branch_target()))
        .map(|i| (i.near_branch_target(), i.ip() - at))
}

/// Where there is a call in `code`, that is at `at` and starts with an instruction.
pub fn call_in(code: &[u8], at: u64) -> Option<u64> {
    let mut all = Decoder::with_ip(64, code, at, DecoderOptions::NONE).into_iter();
    all.find(|i| i.code() == Code::Syscall).map(|i| i.ip())
}

impl Site {
    /// The code to run instead of it, from `start`. `None` if some of it cannot be there.
    fn detour(&self, start: u64) -> Option<Vec<u8>> {
        let mut out = moved(&self.before, start, self.is_narrow)?;
        if self.is_narrow && is_narrow_call(&self.call) {
            out.extend(thread::call_door());
        } else if self.is_narrow {
            out.extend(without_segment_narrow(
                &self.call,
                start + out.len() as u64,
            )?);
        } else if self.call.code() == Code::Syscall {
            thread::write_call(&mut out);
        } else if moves_pointer(&self.call) {
            let changes = self.call.code() == Code::Wrfsbase_r64;
            thread::write_pointer(&mut out, self.call.op0_register().number() as u8, changes);
        } else {
            out.extend(without_segment(&self.call, start + out.len() as u64)?);
        }
        let after = moved(&self.after, start + out.len() as u64, self.is_narrow)?;
        out.extend(after);
        let end = start + out.len() as u64 + JUMP as u64;
        out.push(0xe9);
        out.extend(distance(end, self.end())?);
        Some(out)
    }
}

fn distance(from: u64, to: u64) -> Option<[u8; 4]> {
    let distance = i32::try_from(to.wrapping_sub(from).cast_signed()).ok()?;
    Some(distance.to_le_bytes())
}

/// The instruction at an address, of 32 bits or of 64.
///
/// # Safety
/// There has to be one there.
pub unsafe fn instruction_at(at: u64, is_narrow: bool) -> Instruction {
    const LONGEST: usize = 15;
    let bits = if is_narrow { 32 } else { 64 };
    let read = |size: usize| {
        // SAFETY: the instruction has at least one byte in its page, and the rest of that page is
        // there too. It is only read further if it does not end in it.
        let code = unsafe { std::slice::from_raw_parts(at as *const u8, size) };
        Decoder::with_ip(bits, code, at, DecoderOptions::NONE).decode()
    };
    let here = read(LONGEST.min(4096 - (at % 4096) as usize));
    if here.is_invalid() {
        read(LONGEST)
    } else {
        here
    }
}

/// What loads `gs` in 32 bits, if that was at an address before [`segment`] changed it to what would
/// load `cs`.
///
/// # Safety
/// There has to be one there.
pub unsafe fn load_of_gs(at: u64) -> Option<Instruction> {
    const LONGEST: usize = 15;
    let mut code = [0; LONGEST];
    let mut start = 0;
    let mut end = LONGEST;
    while start < end {
        // SAFETY: only what is before the end of the instruction, which was running.
        code[start] = unsafe { *((at + start as u64) as *const u8) };
        let is_prefix = |b| matches!(b, 0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66);
        if end == LONGEST && !is_prefix(code[start]) {
            if code[start] != 0x8e {
                return None;
            }
            // SAFETY: as above, for the one that tells how long the rest is.
            let form = unsafe { *((at + start as u64 + 1) as *const u8) };
            if form >> 3 & 7 != 1 {
                return None;
            }
            code[start + 1] = form | 5 << 3;
            let has_more = form >> 6 != 3 && form & 7 == 4;
            // SAFETY: as above.
            let more = has_more.then(|| unsafe { *((at + start as u64 + 2) as *const u8) });
            let address = match (form >> 6, form & 7, more.map(|m| m & 7)) {
                (3, ..) => 0,
                (0, 5, _) | (0, _, Some(5)) | (2, ..) => 4,
                (1, ..) => 1,
                _ => 0,
            };
            end = start + 2 + usize::from(has_more) + address;
            start += 1;
        }
        start += 1;
    }
    let decoded = Decoder::with_ip(32, &code[..end], at, DecoderOptions::NONE).decode();
    (decoded.op0_register() == Register::GS).then_some(decoded)
}

/// Whether the instruction at an address uses the register of the thread, `fs`.
///
/// # Safety
/// There has to be one there.
pub unsafe fn is_with_pointer(mut at: u64) -> bool {
    loop {
        // SAFETY: as every one before is a prefix, this one is of the same instruction.
        match unsafe { *(at as *const u8) } {
            0x64 => return true,
            0x26 | 0x2e | 0x36 | 0x3e | 0x40..=0x4f | 0x65..=0x67 | 0xf0 | 0xf2 | 0xf3 => at += 1,
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1000;

    fn site(code: &[u8]) -> (u64, u64) {
        let plan = plan(code, BASE, false, None, Vec::new).unwrap();
        (plan.sites[0].start() - BASE, plan.sites[0].end() - BASE)
    }

    fn read_narrow(code: &[u8], at: u64) -> Instruction {
        Decoder::with_ip(32, code, at, DecoderOptions::NONE).decode()
    }

    /// An instruction of 32 bits, with the changes for it to use a slot.
    fn changed(code: &[u8]) -> Option<Instruction> {
        let mut new = code.to_vec();
        for (at, byte) in in_slot(&read_narrow(code, BASE), code)? {
            new[(at - BASE) as usize] = byte;
        }
        Some(read_narrow(&new, BASE))
    }

    #[test]
    fn the_address_of_the_thread_is_in_a_slot() {
        // mov eax, gs:0; mov ecx, gs:0; add edx, gs:0
        for code in [
            &[0x65, 0xa1, 0, 0, 0, 0][..],
            &[0x65, 0x8b, 0x0d, 0, 0, 0, 0],
            &[0x65, 3, 0x15, 0, 0, 0, 0],
        ] {
            let new = changed(code).unwrap();
            assert_eq!(new.segment_prefix(), Register::GS);
            assert_eq!(new.memory_displacement32(), thread::pointer_slot());
        }
        // call gs:[0x10]
        let new = changed(&[0x65, 0xff, 0x15, 0x10, 0, 0, 0]).unwrap();
        assert_eq!(new.memory_segment(), Register::DS);
        assert_eq!(new.memory_displacement32(), thread::door_place());
        // mov eax, gs:0x14; mov gs:0, eax; mov eax, gs:[eax]
        for code in [
            &[0x65, 0xa1, 0x14, 0, 0, 0][..],
            &[0x65, 0xa3, 0, 0, 0, 0],
            &[0x65, 0x8b, 0],
        ] {
            assert!(changed(code).is_none());
        }
    }

    #[test]
    fn what_is_of_the_thread_is_found_without_a_segment() {
        // mov eax, gs:0x14; mov gs:0x18, eax; sub eax, gs:0x14; mov gs:[ecx], eax; mov eax, gs:[eax+ecx*4-8]
        for (code, count) in [
            (&[0x65, 0xa1, 0x14, 0, 0, 0][..], 4),
            (&[0x65, 0xa3, 0x18, 0, 0, 0], 4),
            (&[0x65, 0x2b, 5, 0x14, 0, 0, 0], 4),
            (&[0x65, 0x89, 1], 4),
            (&[0x65, 0x8b, 0x44, 0x88, 0xf8], 5),
        ] {
            let old = read_narrow(code, BASE);
            let new = without_segment_narrow(&old, BASE).unwrap();
            let decoder = Decoder::with_ip(32, &new, BASE, DecoderOptions::NONE);
            let all: Vec<_> = decoder.into_iter().collect();
            assert_eq!(all.len(), count);
            // One register that it does not use is kept, and comes back.
            let free = all[1].op0_register();
            assert_eq!(
                [all[0].op1_register(), all[count - 1].op0_register()],
                [free; 2]
            );
            for slot in [0, count - 1] {
                assert_eq!(all[slot].memory_displacement32(), thread::scratch_slot());
            }
            let it = all[count - 2];
            assert_eq!(it.mnemonic(), old.mnemonic());
            assert_eq!(it.segment_prefix(), Register::None);
            assert_eq!(it.memory_displacement32(), old.memory_displacement32());
            assert!([it.memory_base(), it.memory_index()].contains(&free));
        }
        // jmp gs:[eax]
        assert!(without_segment_narrow(&read_narrow(&[0x65, 0xff, 0x20], BASE), BASE).is_none());
    }

    #[test]
    fn code_of_32_bits_uses_another_segment_beside_that_of_64() {
        // mov eax, gs:0x14; mov eax, 20; int 0x80; ret
        let mut code = [
            0x65, 0xa1, 0x14, 0, 0, 0, 0xb8, 20, 0, 0, 0, 0xcd, 0x80, 0xc3,
        ];
        let plan = plan(&code, BASE, true, None, Vec::new).unwrap();
        plan.apply(&mut code, 0x2000).unwrap();
        assert_eq!(code[..6], [0x64, 0xa1, 0x14, 0, 0, 0]);
        // The number of the call goes with it.
        assert_eq!((code[6], code[13]), (0xe9, 0xc3));
    }

    #[test]
    fn many_threads_find_the_same_as_one() {
        // mov eax, 39; syscall; mov rax, fs:0; and then instructions of all sizes.
        let one = [
            0xb8, 39, 0, 0, 0, 0x0f, 5, 0x64, 0x48, 0x8b, 4, 0x25, 0, 0, 0, 0, 0x90, 0x48, 0xb8, 1,
            2, 3, 4, 5, 6, 7, 8, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0, 0x74, 0x10,
        ];
        let code = one.repeat((5 << 20) / one.len());
        let part = 0..code.len();
        let reader = Reader {
            code: &code,
            base: BASE,
            is_narrow: false,
            functions: Vec::new(),
            tells_all: false,
            targets: (0..code.len().div_ceil(64))
                .map(|_| AtomicU64::new(0))
                .collect(),
        };
        let one = reader.read(&part, &part);
        let all = reader.read_all(std::slice::from_ref(&part));
        assert!(all.calls.len() > 100_000 && all.calls == one.calls);
        assert_eq!(all.pointers, one.pointers);
    }

    #[test]
    fn the_number_of_the_call_moves_with_it() {
        // nop; mov eax, 39; syscall; ret
        assert_eq!(site(&[0x90, 0xb8, 39, 0, 0, 0, 0x0f, 5, 0xc3]), (1, 8));
    }

    #[test]
    fn a_call_that_is_jumped_to_takes_what_follows() {
        // jmp +5; mov eax, 39; syscall; cmp rax, -4095; ret
        let code = [
            0xeb, 5, 0xb8, 39, 0, 0, 0, 0x0f, 5, 0x48, 0x3d, 1, 0xf0, 0xff, 0xff, 0xc3,
        ];
        assert_eq!(site(&code), (7, 15));
    }

    #[test]
    fn without_room_it_is_a_trap() {
        // syscall; ret
        let mut code = [0x0f, 5, 0xc3];
        let plan = plan(&code, BASE, false, None, Vec::new).unwrap();
        plan.apply(&mut code, 0x2000).unwrap();
        assert_eq!(code, [0xcc, 0x90, 0xc3]);
        assert_eq!(trap(BASE), Some(0x2000));
    }

    #[test]
    fn what_looks_like_a_call_inside_another_instruction_stays() {
        // mov eax, 0x050f; ret
        assert!(plan(&[0xb8, 0x0f, 5, 0, 0, 0xc3], BASE, false, None, Vec::new).is_none());
    }

    #[test]
    fn tables_among_the_code_stay() {
        // Of the ones of AES, of the curve P-256, and a text, all in `.text` of OpenSSL.
        for table in [
            &[
                0x56, 0x64, 0x32, 0x32, 0x56, 0x74, 0x3a, 0x3a, 0x4e, 0x74, 0x3a, 0x3a, 0x4e,
            ][..],
            &[0x28, 0xaa, 0x3f, 7, 0x1f, 2, 0x0f, 5, 9, 0xe6, 0x92, 0, 0],
            &[
                0xe7, 0x65, 0x4e, 0x2e, 0x64, 9, 0x41, 0xf2, 0x1f, 0xff, 0xa2,
            ],
            b"expand 32-byte k",
            &[
                0x85, 0x86, 0x85, 0x64, 0x8b, 0x5b, 0x48, 0x54, 0x69, 0x57, 0xaa,
            ],
        ] {
            let sure = plan(table, BASE, false, None, Vec::new);
            assert!(sure.is_none_or(|p| p.sites.is_empty()), "{table:x?}");
        }
    }

    #[test]
    fn the_page_of_windows_is_elsewhere() {
        // test byte [0x7ffe0308], 1; call [0x7ffe1000]; mov eax, 0x7ffe0000; mov eax, 0x7ffe0001
        let mut code = [
            &[0xf6, 0x04, 0x25, 0x08, 0x03, 0xfe, 0x7f, 1][..],
            &[0xff, 0x14, 0x25, 0x00, 0x10, 0xfe, 0x7f],
            &[0xb8, 0, 0, 0xfe, 0x7f, 0xb8, 1, 0, 0xfe, 0x7f],
        ]
        .concat();
        assert!(use_page_apart(&mut code));
        assert_eq!(code[3..7], 0x6fff_0308_u32.to_le_bytes());
        assert_eq!(code[11..15], 0x6fff_1000_u32.to_le_bytes());
        assert_eq!(code[16..20], 0x6fff_0000_u32.to_le_bytes());
        assert_eq!(code[21..25], 0x7ffe_0001_u32.to_le_bytes());
        assert!(!use_page_apart(&mut code));
    }

    #[test]
    fn only_fixed_places_of_gs_are_found() {
        // mov r11, gs:[0x58]; its name; mov eax, gs:[0x7fffffff]; movzx eax, byte gs:[0x10]
        let code = b"\x90\x65\x4c\x8b\x1c\x25\x58\0\0\0elet%\x65\x8b\x04\x25\xff\xff\xff\x7f\
            \x65\x0f\xb6\x04\x25\x10\0\0\0\x65\x48";
        assert_eq!(fixed_places(code), [1..10, 23..32]);
        // mov rax, gs:[rcx*8 + 0x1480]; and what is `lea rax, [rcx*8]` after another byte
        let code = b"\x65\x48\x8b\x04\xcd\x80\x14\0\0\x65\x48\x8d\x04\xcd\0\0\0\0";
        assert_eq!(fixed_places(code), [Range { start: 0, end: 9 }]);
    }

    #[test]
    fn names_among_the_code_stay() {
        let names = b"SharedLite\0ExLocalTimeToSystemTime\0ExMaximum\0";
        // From where `dLite` starts.
        for start in 0..12 {
            let sure = plan(&names[start..], BASE, false, None, Vec::new);
            assert!(sure.is_none_or(|p| p.sites.is_empty()), "{start}");
        }
        // mov rax, gs:[0x30]; mov [rsp+8], rax; ret
        let code = [
            0x65, 0x48, 0x8b, 4, 0x25, 0x30, 0, 0, 0, 0x48, 0x89, 0x44, 0x24, 8, 0xc3,
        ];
        let sure = plan(&code, BASE, false, None, Vec::new);
        assert_eq!(sure.map(|p| p.sites.len()), Some(1));
    }

    #[test]
    fn what_follows_a_sure_call_may_be_anything() {
        for code in [
            // Go: mov eax, 60; syscall; int 3; jmp to itself
            &[0xb8, 60, 0, 0, 0, 0x0f, 5, 0xcd, 3, 0xeb, 0xfe][..],
            // musl: mov eax, 72; syscall; test ah, 4
            &[0xb8, 72, 0, 0, 0, 0x0f, 5, 0xf6, 0xc4, 4, 0x75, 0x12],
        ] {
            assert_eq!(
                plan(code, BASE, false, None, Vec::new).unwrap().sites.len(),
                1
            );
        }
    }

    #[test]
    fn a_function_is_read_from_its_start() {
        // A byte of a table that would take the first ones of: mov eax, 39; syscall; ret
        let code = [0xe8, 0xb8, 39, 0, 0, 0, 0x0f, 5, 0xc3, 0, 0];
        let plan = plan(&code, BASE, false, None, || std::iter::once(1..9).collect()).unwrap();
        let site = &plan.sites[0];
        assert_eq!((site.start(), site.end()), (BASE + 1, BASE + 8));
    }

    #[test]
    fn addresses_relative_to_the_code_are_corrected() {
        // lea rsi, [rip+0x10]; syscall; ret
        let mut code = [0x48, 0x8d, 0x35, 0x10, 0, 0, 0, 0x0f, 5, 0xc3];
        let plan = plan(&code, BASE, false, None, Vec::new).unwrap();
        let out = plan.apply(&mut code, 0x5000).unwrap();
        let moved = Decoder::with_ip(64, &out, 0x5000, DecoderOptions::NONE).decode();
        assert_eq!(moved.memory_displacement64(), BASE + 7 + 0x10);
    }

    #[test]
    fn what_belongs_to_the_thread_goes_through_a_detour() {
        // mov rcx, fs:[-8]; add [fs:rax+0x10], ecx; ret
        let mut code = [
            0x64, 0x48, 0x8b, 0x0c, 0x25, 0xf8, 0xff, 0xff, 0xff, 0x64, 1, 0x48, 0x10, 0xc3,
        ];
        let plan = plan(&code, BASE, false, None, Vec::new).unwrap();
        // The second is too short, and what follows it cannot move.
        assert_eq!(plan.sites.len(), 1);
        let out = plan.apply(&mut code, 0x5000).unwrap();
        let list: Vec<_> = Decoder::with_ip(64, &out, 0x5000, DecoderOptions::NONE)
            .iter()
            .collect();
        assert_eq!(list.len(), 5);
        assert_eq!(list[2].memory_base(), Register::RAX);
        assert_eq!(list[2].memory_displacement64(), -8_i64 as u64);
        assert_eq!(list[2].op0_register(), Register::RCX);
        assert_eq!(list[4].near_branch64(), BASE + 9);
    }

    #[test]
    fn calls_to_what_is_in_the_other_segment_go_back_to_the_same_place() {
        // call gs:[0x1d8]; call gs:[0x1d8]; jmp gs:[0x1e0]
        let mut code = [
            0x65, 0xff, 0x14, 0x25, 0xd8, 1, 0, 0, 0x65, 0xff, 0x14, 0x25, 0xd8, 1, 0, 0, 0x65,
            0xff, 0x24, 0x25, 0xe0, 1, 0, 0,
        ];
        let base = 0x50_0000;
        let plan = plan(&code, base, false, None, Vec::new).unwrap();
        let out = plan.apply(&mut code, base + 0x4000).unwrap();
        assert!(out.len() <= plan.room() && plan.room() == 2 * LEAP);
        let list: Vec<_> = Decoder::with_ip(64, &code, base, DecoderOptions::NONE)
            .iter()
            .filter(|i| i.code() != Code::Nopd && i.mnemonic() != Mnemonic::Nop)
            .collect();
        assert_eq!(
            (list[0].next_ip(), list[1].next_ip()),
            (base + 8, base + 16)
        );
        assert_eq!(list[0].near_branch64(), base + 0x4000);
        assert_eq!(list[1].near_branch64(), base + 0x4000);
        assert_eq!(list[2].ip(), base + 16);
        assert_eq!(
            list[2].near_branch64(),
            base + 0x4000 + out.len() as u64 / 2
        );
    }

    #[test]
    fn the_canary_changes_in_whole_functions() {
        // mov rax, fs:0x28; sub rdx, fs:0x28; ret
        let code = [
            0x64, 0x48, 0x8b, 4, 0x25, 0x28, 0, 0, 0, 0x64, 0x48, 0x2b, 0x14, 0x25, 0x28, 0, 0, 0,
            0xc3,
        ];
        let known = |end| {
            plan(&code, BASE, false, None, || {
                std::iter::once(0..end).collect()
            })
        };
        let mut new = code;
        assert!(
            known(19)
                .unwrap()
                .apply(&mut new, 0x5000)
                .unwrap()
                .is_empty()
        );
        assert_eq!((new[0], new[9]), (0x65, 0x65));
        assert_eq!(new[5..9], new[14..18]);
        // The second may be something else.
        assert!(known(9).is_none());
    }

    #[test]
    fn an_address_of_32_bits_does_not_take_what_is_over() {
        // mov r10, gs:[r10d]; cmp rbx, r10; ret
        let mut code = [0x65, 0x67, 0x4d, 0x8b, 0x12, 0x4c, 0x39, 0xd3, 0xc3];
        let plan = plan(&code, BASE, false, None, || std::iter::once(0..9).collect()).unwrap();
        let out = plan.apply(&mut code, 0x5000).unwrap();
        assert_eq!(code[0], 0xe9);
        let list: Vec<_> = Decoder::with_ip(64, &out, 0x5000, DecoderOptions::NONE)
            .iter()
            .collect();
        // Two are kept and one is loaded, and then:
        assert_eq!(list[3].code(), Code::Lea_r32_m);
        assert_eq!(list[3].memory_base(), Register::R10D);
        assert_eq!(list[4].memory_base(), Register::RAX);
        assert_eq!(
            list[4].memory_index(),
            list[3].op0_register().full_register()
        );
        assert_eq!(list[4].op0_register(), Register::R10);
        assert_eq!(list[4].segment_prefix(), Register::None);
    }

    #[test]
    fn the_engine_knows_when_the_thread_pointer_changes() {
        // wrfsbase r9; ret
        let mut code = [0xf3, 0x49, 0x0f, 0xae, 0xd1, 0xc3];
        let plan = plan(&code, BASE, false, None, Vec::new).unwrap();
        let out = plan.apply(&mut code, 0x5000).unwrap();
        assert_eq!((code[0], code[5]), (0xe9, 0xc3));
        let list: Vec<_> = Decoder::with_ip(64, &out, 0x5000, DecoderOptions::NONE)
            .iter()
            .collect();
        assert_eq!(list.len(), 7);
        for i in &list[2..4] {
            assert_eq!(i.op0_kind(), OpKind::Memory);
            assert_eq!(i.op1_register(), Register::R9);
        }
        assert_eq!(list[5].code(), Code::Wrfsbase_r64);
        assert_eq!(list[5].op0_register(), Register::R9);
        assert_eq!(list[6].near_branch64(), BASE + 5);
    }

    #[test]
    fn the_thread_pointer_comes_from_the_other_segment() {
        // mov rax, fs:0
        let mut code = [0x64, 0x48, 0x8b, 4, 0x25, 0, 0, 0, 0];
        plan(&code, BASE, false, None, Vec::new)
            .unwrap()
            .apply(&mut code, 0x5000)
            .unwrap();
        let new = Decoder::with_ip(64, &code, BASE, DecoderOptions::NONE).decode();
        assert_eq!(new.segment_prefix(), Register::GS);
        assert_eq!(new.op0_register(), Register::RAX);
    }
}
