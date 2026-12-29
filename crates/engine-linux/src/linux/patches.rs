//! Shorter ways for the calls that programs make most.
//!
//! That Linux tells of each call with a signal takes about a thousand nanoseconds. When a program
//! has made a call from the same place some times, it gets to have a long jump to a piece of code of
//! this engine, that goes [where the signal would](crate::thread::enter). An instruction that makes a
//! call has two bytes and the jump five, so it goes in one of two places:
//!
//! - In that of the instruction just before, which most times puts the number of the call. The new code
//!   does the same first.
//! - In a hole: the bytes that compilers leave after the end of a function for the next one to be well
//!   placed. The instruction that made the call becomes a short jump to there.
//!
//! In both cases whoever jumps to any of the instructions gets the same as before. Where neither can be,
//! the call goes on as at first.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};

use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction};

use crate::kernel::{Kernel, Process};
use crate::memory::PAGE;
use crate::processes::me;
use crate::shared::kernel;
use crate::thread::Registers;
use crate::{thread, trace};

/// What a `syscall` is.
const CALL: [u8; 2] = [0x0f, 0x05];
/// The size of a long jump.
const JUMP: usize = 5;
/// The furthest that a short one gets, from its end.
const REACH: usize = 127;
/// How many times a call is made from a place before it is worth it.
const TIMES: u64 = 16;

/// The last places that have called, with how many times in the low bits.
static PLACES: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];

/// What has been put in a program.
#[derive(Default, Clone)]
pub struct Added {
    /// The pages for [`Door`]s, and how many each has.
    pages: BTreeMap<u64, u64>,
    /// What there was where there are jumps now.
    old: BTreeMap<u64, Vec<u8>>,
}

impl Added {
    /// Whether an address is in one of its doors.
    pub fn has(&self, address: u64) -> bool {
        self.pages.contains_key(&(address & !(PAGE - 1)))
    }

    /// To be told that there is something else in some addresses.
    pub fn forget(&mut self, range: &Range<u64>) {
        // Another program may call from the same ones.
        for place in &PLACES {
            if range.contains(&(place.load(Ordering::Relaxed) >> 16)) {
                place.store(0, Ordering::Relaxed);
            }
        }
        if !self.pages.is_empty() {
            self.pages.retain(|at, _| !range.contains(at));
            self.old.retain(|at, _| !range.contains(at));
        }
    }
}

/// What a long jump leads to.
///
/// It does what the instruction that was in the place of the jump did, if there was any, leaves its own
/// address in `rcx`, which any call changes, and goes to the engine. If the program has taken `gs` for
/// itself, the engine cannot know which thread it is, and goes to [`Door::SLOW`], which calls as the
/// program did.
struct Door;

impl Door {
    const SIZE: u64 = 40;
    /// Where the address is that `rcx` gets. That instruction is before.
    const START: u64 = 8;
    /// From there, where the call is.
    const SLOW: u64 = 13;
    /// And where the address to go back to is.
    const BACK: u64 = 24;

    /// The one at `at`, of the page that starts at `page`, for a call that goes back to `back`. Where it
    /// starts too.
    fn bytes(page: u64, at: u64, back: u64, before: &[u8]) -> (u64, [u8; Self::SIZE as usize]) {
        let mut all = [0xcc; Self::SIZE as usize];
        let start = Self::START as usize - before.len();
        all[start..Self::START as usize].copy_from_slice(before);
        let out = &mut all[Self::START as usize..];
        // lea rcx, [rip - 7]
        out[..7].copy_from_slice(&[0x48, 0x8d, 0x0d, 0xf9, 0xff, 0xff, 0xff]);
        // jmp [page]
        out[7..9].copy_from_slice(&[0xff, 0x25]);
        let far = page.wrapping_sub(at + Self::START + 13) as u32;
        out[9..13].copy_from_slice(&far.to_le_bytes());
        out[13..15].copy_from_slice(&CALL);
        // jmp [back]
        out[15..17].copy_from_slice(&[0xff, 0x25]);
        out[17..21].copy_from_slice(&3_u32.to_le_bytes());
        out[24..].copy_from_slice(&back.to_le_bytes());
        (at + start as u64, all)
    }
}

/// How far the call of a [`Door`] is from what it leaves in `rcx`, and the address to go back to.
pub const SLOW: u64 = Door::SLOW;
pub const BACK: u64 = Door::BACK;

/// The size of the instruction at the end of `code`, just before a call, if it is one that puts a
/// number in a register that the call still has: then it is not by chance. Or one that the library of
/// Alpine always has there.
fn before_call(code: &[u8], registers: &Registers) -> Option<usize> {
    const MUSL: [u8; 10] = [0x4c, 0x8b, 0x4c, 0x24, 0x10, 0x4c, 0x89, 0x5c, 0x24, 0x08];
    if code.ends_with(&MUSL) {
        return Some(JUMP);
    }
    let (rest, number) = code.split_last_chunk::<4>()?;
    let number = i32::from_le_bytes(*number);
    let (low, whole) = (
        u64::from(number.cast_unsigned()),
        i64::from(number).cast_unsigned(),
    );
    let r = registers;
    // mov r64, i32
    let wide = match rest {
        [.., 0x48, 0xc7, 0xc0] => Some(r.rax),
        [.., 0x48, 0xc7, 0xc2] => Some(r.rdx),
        [.., 0x48, 0xc7, 0xc6] => Some(r.rsi),
        [.., 0x48, 0xc7, 0xc7] => Some(r.rdi),
        [.., 0x49, 0xc7, 0xc2] => Some(r.r10),
        _ => None,
    };
    if wide == Some(whole) {
        return Some(7);
    }
    // mov r32, i32
    let (value, size) = match rest {
        [.., 0x41, 0xb8] => (r.r8, 6),
        [.., 0x41, 0xb9] => (r.r9, 6),
        [.., 0x41, 0xba] => (r.r10, 6),
        // The same bytes are for these if they come after others.
        [.., 0x40..=0x4f, 0xb8..=0xbf] => return None,
        [.., 0xb8] => (r.rax, 5),
        [.., 0xba] => (r.rdx, 5),
        [.., 0xbe] => (r.rsi, 5),
        [.., 0xbf] => (r.rdi, 5),
        _ => return None,
    };
    (value == low).then_some(size)
}

/// Whether an instruction only fills room.
fn is_filling(i: &Instruction) -> bool {
    matches!(
        i.code(),
        Code::Int3
            | Code::Nopd
            | Code::Nopw
            | Code::Nopq
            | Code::Nop_rm16
            | Code::Nop_rm32
            | Code::Nop_rm64
    )
}

/// The first hole where a long jump fits in the code that goes after a call, whose first bytes are at
/// `base`. Read from there on each instruction is where it seems.
fn find_hole(code: &[u8], base: u64) -> Option<Range<usize>> {
    const TOGETHER: u64 = 16;
    let mut decoder = Decoder::with_ip(64, code, base, DecoderOptions::NONE);
    let mut hole: Option<usize> = None;
    // Whether what comes next is only for whoever jumps there.
    let mut is_apart = false;
    while decoder.can_decode() {
        let at = decoder.position();
        let i = decoder.decode();
        if i.is_invalid() {
            return None;
        }
        if !is_filling(&i) {
            is_apart = matches!(
                i.flow_control(),
                FlowControl::Return
                    | FlowControl::UnconditionalBranch
                    | FlowControl::IndirectBranch
            ) || matches!(i.code(), Code::Ud2 | Code::Hlt);
            hole = None;
            continue;
        }
        if !is_apart {
            continue;
        }
        let start = *hole.get_or_insert(at);
        if start + JUMP > REACH {
            return None;
        }
        let end = decoder.position();
        // Only if it is for the next function to be well placed: then nobody goes to the middle.
        if end - start >= JUMP && (base + end as u64).is_multiple_of(TOGETHER) {
            return Some(start..end);
        }
    }
    None
}

/// Notes that the program has made a call, with these registers. Looks for a shorter way when it is
/// worth it.
pub fn note(registers: &Registers) {
    let back = registers.rcx;
    let place = &PLACES[(back ^ back >> 8) as usize % PLACES.len()];
    let was = place.load(Ordering::Relaxed);
    if was >> 16 != back {
        place.store(back << 16 | 1, Ordering::Relaxed);
        return;
    }
    let times = was & 0xffff;
    if times > TIMES {
        return;
    }
    place.store(was + 1, Ordering::Relaxed);
    if times == TIMES && !trace::is_traced() {
        kernel(|k| me(k, |p| shorten(p, registers)));
    }
}

/// Puts a jump for the call that is before where the program goes on. If it cannot be, nothing changes.
fn shorten(p: &mut Process, registers: &Registers) -> Option<()> {
    let back = registers.rcx;
    let call = back - CALL.len() as u64;
    let is_looked_at = p.threads.values().any(|t| t.traced.is_some());
    if is_looked_at || !p.memory.is_own_code(call..back) || p.memory.read(call, 2).ok()? != CALL {
        return None;
    }
    instead_of_last(p, registers, call, back).or_else(|| in_hole(p, call, back))
}

/// Puts it in the place of the instruction before the call.
fn instead_of_last(p: &mut Process, registers: &Registers, call: u64, back: u64) -> Option<()> {
    const LOOK: u64 = 10;
    let all = call.checked_sub(LOOK)?..call;
    if !p.memory.is_own_code(all.clone()) {
        return None;
    }
    let code = p.memory.read(all.start, LOOK).ok()?.to_vec();
    let size = before_call(&code, registers)?;
    let at = call - size as u64;
    // Others could see half of it, if the processor does not write it at once.
    if p.threads.len() > 1 && at / 8 != (at + JUMP as u64 - 1) / 8 {
        return None;
    }
    let door = add_door(p, back, &code[LOOK as usize - size..])?;
    put(p, at, &jump(at, door)?)
}

/// Puts it in a hole.
fn in_hole(p: &mut Process, call: u64, back: u64) -> Option<()> {
    // The processor reads code by lines: in two of them others could see half of it.
    if call % 64 == 63 && p.threads.len() > 1 {
        return None;
    }
    // Up to where there is something.
    let most = (REACH + 64) as u64;
    let size = if p.memory.is_own_code(back..back + most) {
        most
    } else {
        (PAGE - back % PAGE).min(most)
    };
    let hole = find_hole(p.memory.read(back, size).ok()?, back)?;
    let hole = back + hole.start as u64..back + hole.end as u64;
    if !p.memory.is_own_code(hole.clone()) {
        return None;
    }
    let door = add_door(p, back, &[])?;
    let far = i8::try_from(hole.start - back).ok()?;
    // Nobody goes to the hole until there is something that leads there.
    let long = jump(hole.start, door)?;
    p.memory.write_code(hole.start, &long).then_some(())?;
    put(p, call, &[0xeb, far as u8])
}

/// A long one.
fn jump(at: u64, to: u64) -> Option<[u8; JUMP]> {
    let far = i32::try_from(to.wrapping_sub(at + JUMP as u64).cast_signed()).ok()?;
    let [a, b, c, d] = far.to_le_bytes();
    Some([0xe9, a, b, c, d])
}

/// Changes some code, and keeps what there was.
fn put(p: &mut Process, at: u64, new: &[u8]) -> Option<()> {
    let old = p.memory.read(at, new.len() as u64).ok()?.to_vec();
    p.memory.write_code(at, new).then_some(())?;
    p.memory.added.old.insert(at, old);
    Some(())
}

/// Puts a [`Door`] near enough to a place, and tells where it starts.
fn add_door(p: &mut Process, back: u64, before: &[u8]) -> Option<u64> {
    const NEAR: u64 = 1 << 30;
    const MOST: u64 = PAGE / Door::SIZE;
    let found = p.memory.added.pages.iter_mut().find_map(|(&at, count)| {
        let is_good = at.abs_diff(back) < NEAR && *count < MOST;
        is_good.then(|| (at, std::mem::replace(count, *count + 1)))
    });
    let (page, number) = if let Some(found) = found {
        found
    } else {
        let page = p.memory.map_code_near(back, NEAR).ok()?;
        // The first one is not for a door: it has where they all go.
        let engine = thread::enter as *const () as u64;
        p.memory
            .write_code(page, &engine.to_le_bytes())
            .then_some(())?;
        p.memory.added.pages.insert(page, 2);
        (page, 1)
    };
    let at = page + number * Door::SIZE;
    let (start, bytes) = Door::bytes(page, at, back, before);
    p.memory.write_code(at, &bytes).then_some(start)
}

/// Leaves the calls as they were, for somebody to look at the program.
pub fn undo(k: &mut Kernel) {
    me(k, |p| {
        for (at, code) in std::mem::take(&mut p.memory.added.old) {
            p.memory.write_code(at, &code);
        }
    });
}

/// Writes some code: at once if it is in the same eight bytes, for others that may be running it.
///
/// # Safety
///
/// There have to be so many bytes there, that can be written.
pub unsafe fn write(at: u64, bytes: &[u8]) {
    let (word, from) = (at & !7, (at % 8) as usize);
    // SAFETY: whoever calls it knows it, and the rest of the eight bytes is in the same page. Nobody has a
    // reference to them.
    unsafe {
        if from + bytes.len() <= 8 {
            let word = AtomicU64::from_ptr(word as *mut u64);
            let mut all = word.load(Ordering::Relaxed).to_le_bytes();
            all[from..from + bytes.len()].copy_from_slice(bytes);
            word.store(u64::from_le_bytes(all), Ordering::Release);
        } else if let &[a, b] = bytes {
            let new = u16::from_le_bytes([a, b]);
            std::arch::asm!("mov word ptr [{}], {:x}", in(reg) at, in(reg) new, options(nostack));
        } else {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), at as *mut u8, bytes.len());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holes_are_after_the_end_of_a_function() {
        let nops: &[u8] = &[0x66, 0x2e, 0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0];
        // ret, and ten bytes until the next function.
        let mut code = vec![0x48, 0x89, 0xc3, 0x48, 0x01, 0xc3, 0xc3];
        code.extend(nops);
        let base = 0x1000 - code.len() as u64;
        assert_eq!(find_hole(&code, base), Some(7..17));
        // The end of the addition is not the end of a function.
        assert_eq!(find_hole(&code[..6], base), None);
        let mut code = vec![0x48, 0x01, 0xc3];
        code.extend(nops);
        assert_eq!(find_hole(&code, 0x1000 - code.len() as u64), None);
        // Nor is there anything for sure where it does not end in a round address.
        let mut code = vec![0xc3];
        code.extend(nops);
        assert_eq!(find_hole(&code, 0x1003), None);
    }

    #[test]
    fn a_door_leads_where_it_says() {
        let (page, at, back) = (0x7000, 0x7028, 0x1234_5678);
        // mov eax, 1
        let before = [0xb8, 1, 0, 0, 0];
        let (start, bytes) = Door::bytes(page, at, back, &before);
        assert_eq!(start, at + 3);
        let mut decoder = Decoder::with_ip(64, &bytes[3..], start, DecoderOptions::NONE);
        assert_eq!(decoder.decode().immediate32(), 1);
        assert_eq!(decoder.decode().memory_displacement64(), at + 8);
        assert_eq!(decoder.decode().memory_displacement64(), page);
        assert_eq!(decoder.ip(), at + 8 + SLOW);
        assert_eq!(decoder.decode().code(), Code::Syscall);
        assert_eq!(decoder.decode().memory_displacement64(), at + 8 + BACK);
        assert_eq!(bytes[8 + BACK as usize..], back.to_le_bytes());
    }

    #[test]
    fn only_what_the_call_has_is_the_instruction_before_it() {
        let mut registers = Registers::default();
        (registers.rax, registers.r10) = (1, 8);
        let size = |code: &[u8]| before_call(code, &registers);
        assert_eq!(size(&[0x90, 0xb8, 1, 0, 0, 0]), Some(5));
        assert_eq!(size(&[0x90, 0xb8, 2, 0, 0, 0]), None);
        assert_eq!(size(&[0x90, 0x41, 0xba, 8, 0, 0, 0]), Some(6));
        assert_eq!(size(&[0x48, 0xc7, 0xc0, 1, 0, 0, 0]), Some(7));
        assert_eq!(size(&[0x89, 0xd0]), None);
    }
}
