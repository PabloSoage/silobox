//! Changes the code of a program so that its system calls come to silobox.
//!
//! A `syscall` has two bytes and a jump needs five, so the instructions around it move with it
//! to a detour near the code, which ends by jumping back. Where not even that is possible the
//! `syscall` becomes an `int3`, a hundred times slower, that also leads to a detour.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use iced_x86::{
    BlockEncoder, BlockEncoderOptions, Code, Decoder, DecoderOptions, FlowControl, Instruction,
    InstructionBlock, InstructionInfoFactory, MemoryOperand, OpKind, Register,
};

use crate::memory::PAGE;
use crate::thread;

const JUMP: usize = 5;
/// The most a detour can take: a few instructions, larger when they move, and the way out.
const DETOUR: usize = 160;

/// Where each `int3` leads.
static TRAPS: Mutex<Option<HashMap<u64, u64>>> = Mutex::new(None);

/// All the traps, for a child to have them.
pub fn traps() -> Vec<(u64, u64)> {
    let traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
    let all = traps.iter().flatten();
    all.map(|(&from, &to)| (from, to)).collect()
}

/// Changes all the traps. Not to be called with the lock of the container: they are only for
/// this process.
pub fn set_traps(new: &[(u64, u64)]) {
    let mut traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
    let traps = traps.get_or_insert_default();
    traps.clear();
    traps.extend(new.iter().copied());
}

/// The detour for the `int3` at `address`, if it is one of ours.
pub fn trap(address: u64) -> Option<u64> {
    let traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
    traps.as_ref()?.get(&address).copied()
}

/// Where code comes from: the place in the section of the files, the size, and what tells the
/// contents from the ones that there have been there before.
pub type Origin = (u64, usize, u64);

/// Code that has already been changed, for the next process that has the same.
struct Ready {
    origin: Option<Origin>,
    /// As it was. Not needed for what has an origin.
    before: Vec<u8>,
    /// Where it changes, and what goes there.
    patches: Vec<(u32, Vec<u8>)>,
    detours: Vec<u8>,
    /// From the code to its detours.
    distance: u64,
    /// From the start of the code.
    traps: Vec<(u64, u64)>,
}

impl Ready {
    fn patch(&self, code: &mut [u8]) {
        for (at, bytes) in &self.patches {
            let at = *at as usize;
            code[at..at + bytes.len()].copy_from_slice(bytes);
        }
    }

    /// The pages with changes.
    fn pages(&self, base: u64) -> Vec<u64> {
        let of = |at: u64| (base + at) & !(PAGE - 1);
        let mut out: Vec<_> = self
            .patches
            .iter()
            .flat_map(|(at, bytes)| {
                let at = u64::from(*at);
                [of(at), of(at + bytes.len() as u64 - 1)]
            })
            .collect();
        out.dedup();
        out
    }
}

/// All the code already changed in a container. All of it is the same wherever it is, if the
/// detours are at the same distance.
#[derive(Default)]
pub struct Codes {
    ready: Vec<Ready>,
    size: usize,
}

impl Codes {
    /// Too little to be worth it, and the most to keep.
    const LEAST: usize = 16 << 10;
    const MOST: usize = 256 << 20;

    /// Changes `code`, which is at `base`, if it was seen before. `room` tells whether the
    /// detours can be at an address, and gets them. Returns the pages that have changed.
    pub fn reuse(
        &self,
        code: &mut [u8],
        origin: Option<Origin>,
        base: u64,
        mut room: impl FnMut(u64, &[u8]) -> bool,
    ) -> Option<Vec<u64>> {
        for ready in &self.ready {
            if ready.origin != origin || origin.is_none() && ready.before != code {
                continue;
            }
            if ready.patches.is_empty() {
                return Some(Vec::new());
            }
            if room(base.wrapping_add(ready.distance), &ready.detours) {
                ready.patch(code);
                let mut traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
                let new = ready.traps.iter();
                traps.get_or_insert_default().extend(
                    new.map(|&(from, to)| (base.wrapping_add(from), base.wrapping_add(to))),
                );
                return Some(ready.pages(base));
            }
        }
        None
    }

    /// Keeps code to use it again. Returns the pages that have changed.
    pub fn keep(
        &mut self,
        before: &[u8],
        code: &[u8],
        origin: Option<Origin>,
        base: u64,
        detours: (u64, &[u8]),
    ) -> Vec<u64> {
        let mut patches: Vec<(u32, Vec<u8>)> = Vec::new();
        for (i, (old, new)) in before.chunks(16).zip(code.chunks(16)).enumerate() {
            if old != new {
                patches.push(((i * 16) as u32, new.to_vec()));
            }
        }
        let end = base + code.len() as u64;
        let traps = traps()
            .into_iter()
            .filter(|(from, _)| (base..end).contains(from))
            .map(|(from, to)| (from - base, to.wrapping_sub(base)))
            .collect();
        let ready = Ready {
            origin,
            before: Vec::new(),
            patches,
            detours: detours.1.to_vec(),
            distance: detours.0.wrapping_sub(base),
            traps,
        };
        let pages = ready.pages(base);
        let size = detours.1.len() + if origin.is_none() { before.len() } else { 0 };
        if code.len() >= Self::LEAST && self.size + size <= Self::MOST {
            self.size += size;
            self.ready.push(Ready {
                before: if origin.is_none() {
                    before.to_vec()
                } else {
                    Vec::new()
                },
                ..ready
            });
        }
        pages
    }
}

/// A system call and what moves with it.
struct Site {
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
    sites: Vec<Site>,
    /// Loads of the thread pointer, which are changed in their place.
    pointers: Vec<u64>,
}

/// Finds what has to change in `code`, which is at `base`. Nothing if it can run as it is.
pub fn plan(code: &[u8], base: u64) -> Option<Plan> {
    // Reading a whole program is slow, and much of what is mapped to run has nothing to change.
    let suspicious = |w: &[u8]| w[0] == 0x0f && w[1] == 0x05 || w[0] == 0x64;
    if !code.windows(2).any(suspicious) {
        return None;
    }
    let mut targets = Vec::new();
    let mut calls = Vec::new();
    let mut pointers = Vec::new();
    let mut list: Vec<Instruction> = Vec::with_capacity(code.len() / 4);
    for instruction in Decoder::with_ip(64, code, base, DecoderOptions::NONE) {
        if instruction.op0_kind() == OpKind::NearBranch64 {
            targets.push(instruction.near_branch64());
        }
        if instruction.code() == Code::Syscall || uses_thread(&instruction) {
            calls.push(list.len());
        } else if loads_pointer(&instruction) {
            pointers.push(instruction.ip());
        }
        list.push(instruction);
    }
    if calls.is_empty() && pointers.is_empty() {
        return None;
    }
    targets.sort_unstable();
    let is_target = |i: &Instruction| targets.binary_search(&i.ip()).is_ok();
    // The start of the code is where others may enter it.
    let mut taken = base;
    let sites = calls
        .into_iter()
        .filter_map(|at| {
            let site = surround(&list, at, taken, &is_target);
            // Too short to change. The processor does it, as long as Windows does not forget.
            if site.call.code() != Code::Syscall && ((site.end() - site.start()) as usize) < JUMP {
                return None;
            }
            taken = site.end();
            Some(site)
        })
        .collect();
    Some(Plan {
        base,
        sites,
        pointers,
    })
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

/// Whether it uses the memory of the thread, in a way that can be changed. Windows forgets where
/// that is each time that another thread has its turn. The fault that follows would be enough to
/// put it right, but Windows writes some kilobytes on the stack for it, and programs in Go have
/// stacks with less than that.
fn uses_thread(i: &Instruction) -> bool {
    let is_wide = |r: Register| r == Register::None || r.is_gpr64();
    i.segment_prefix() == Register::FS
        && !loads_pointer(i)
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
    let free = [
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
    .find(|r| !used.contains(r))?;
    let slot = |out: &mut Vec<u8>, operation: u8, place: u32| {
        let number = free.number() as u8;
        out.extend([0x65, 0x48 | (number >> 3) << 2, operation]);
        out.extend([0x04 | (number & 7) << 3, 0x25]);
        out.extend(place.to_le_bytes());
    };
    let mut out = Vec::new();
    slot(&mut out, 0x89, thread::scratch_slot());
    slot(&mut out, 0x8b, thread::pointer_slot());
    let mut list = Vec::new();
    let mut new = *i;
    new.set_segment_prefix(Register::None);
    let base = i.memory_base();
    if base != Register::None {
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
    out.extend(moved(&list, address + out.len() as u64)?);
    slot(&mut out, 0x8b, thread::scratch_slot());
    Some(out)
}

/// Whether the instruction does the same somewhere else and lets the next one run.
fn can_move(i: &Instruction) -> bool {
    !i.is_invalid()
        && i.flow_control() == FlowControl::Next
        && i.code() != Code::Syscall
        && i.segment_prefix() != Register::FS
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
        if !can_move(previous) || previous.ip() < taken {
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
        before: list[first..at].to_vec(),
        call,
        after: list[at + 1..=last].to_vec(),
    }
}

/// The same instructions, to run from `address`.
fn moved(list: &[Instruction], address: u64) -> Option<Vec<u8>> {
    if list.is_empty() {
        return Some(Vec::new());
    }
    let block = InstructionBlock::new(list, address);
    let options = BlockEncoderOptions::DONT_FIX_BRANCHES;
    Some(BlockEncoder::encode(64, block, options).ok()?.code_buffer)
}

impl Plan {
    /// Room to give to the detours.
    pub fn room(&self) -> usize {
        self.sites.len().max(1) * DETOUR
    }

    /// Changes `code`, and returns the detours, to be put at `detours`. `None` if they are out
    /// of reach.
    pub fn apply(&self, code: &mut [u8], detours: u64) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(self.room());
        for site in &self.sites {
            let start = detours + out.len() as u64;
            out.extend(moved(&site.before, start)?);
            if site.call.code() == Code::Syscall {
                thread::write_call(&mut out);
            } else {
                let here = detours + out.len() as u64;
                out.extend(without_segment(&site.call, here)?);
            }
            let after = detours + out.len() as u64;
            out.extend(moved(&site.after, after)?);
            let here = detours + out.len() as u64;
            out.push(0xe9);
            out.extend(distance(here + 5, site.end())?);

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
        for &pointer in &self.pointers {
            let offset = (pointer - self.base) as usize;
            // From fs:0 to gs:SLOT. The register does not change.
            code[offset] = 0x65;
            code[offset + 5..offset + 9].copy_from_slice(&thread::pointer_slot().to_le_bytes());
        }
        Some(out)
    }
}

fn distance(from: u64, to: u64) -> Option<[u8; 4]> {
    let distance = i32::try_from(to.wrapping_sub(from).cast_signed()).ok()?;
    Some(distance.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1000;

    fn site(code: &[u8]) -> (u64, u64) {
        let plan = plan(code, BASE).unwrap();
        (plan.sites[0].start() - BASE, plan.sites[0].end() - BASE)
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
        let plan = plan(&code, BASE).unwrap();
        plan.apply(&mut code, 0x2000).unwrap();
        assert_eq!(code, [0xcc, 0x90, 0xc3]);
        assert_eq!(trap(BASE), Some(0x2000));
    }

    #[test]
    fn what_looks_like_a_call_inside_another_instruction_stays() {
        // mov eax, 0x050f; ret
        assert!(plan(&[0xb8, 0x0f, 5, 0, 0, 0xc3], BASE).is_none());
    }

    #[test]
    fn addresses_relative_to_the_code_are_corrected() {
        // lea rsi, [rip+0x10]; syscall; ret
        let mut code = [0x48, 0x8d, 0x35, 0x10, 0, 0, 0, 0x0f, 5, 0xc3];
        let plan = plan(&code, BASE).unwrap();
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
        let plan = plan(&code, BASE).unwrap();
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
    fn the_thread_pointer_comes_from_the_other_segment() {
        // mov rax, fs:0
        let mut code = [0x64, 0x48, 0x8b, 4, 0x25, 0, 0, 0, 0];
        plan(&code, BASE).unwrap().apply(&mut code, 0x5000).unwrap();
        let new = Decoder::with_ip(64, &code, BASE, DecoderOptions::NONE).decode();
        assert_eq!(new.segment_prefix(), Register::GS);
        assert_eq!(new.op0_register(), Register::RAX);
    }
}
