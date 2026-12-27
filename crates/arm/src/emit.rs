//! Turns pieces of the program into code of 64 bits.
//!
//! Each register of the program is always in the same one of the processor, as are its flags, and
//! its memory is at the same addresses. So most instructions are only one here too.

use crate::asm::{Out, Two as Pair, X, ZERO};
use crate::decode;
use crate::flags::{self, C, N, V, Z};
use crate::op::*;
use crate::state::place;

/// Registers of here, for something that is needed at once.
const A: X = 16;
const B: X = 17;
const D: X = 15;
const E: X = 19;
const F: X = 20;
const G: X = 21;
/// Where the code of all starts.
pub const CODE: X = 26;
/// Where to find the code of an address.
pub const TABLE: X = 27;
/// What the thread has: [`State`](crate::state::State).
pub const STATE: X = 28;
/// The first vector of here: those before are of the program, two of its registers in each.
const VECTOR: u32 = 16;

/// The most instructions of the program in one piece.
pub const MOST: usize = 64;
/// The bits of an address that say where its code is in the [table](TABLE).
pub const TABLE_BITS: u32 = 15;

/// Where the code that is the same for all is, from the start of the code, in instructions.
#[derive(Debug, Clone, Copy, Default)]
pub struct Stubs {
    /// To a place that is always the same. After the call goes its address, and the call can become
    /// a jump to its code.
    pub link: u32,
    /// To the address in the register [`A`].
    pub find: u32,
    /// A system call. In [`A`], where the program goes on.
    pub system: u32,
    /// What is rare is done by a function of here. In [`A`], where the instruction is.
    pub slow: u32,
    /// It cannot be done: the same, and in [`B`] the number of the signal.
    pub trap: u32,
    /// This code is no longer right.
    pub stale: u32,
}

/// Where a piece goes: its first instruction, and where the code of each one of the program starts.
pub struct Piece {
    /// The instructions.
    pub all: [Instruction; MOST],
    /// How many there are.
    pub count: usize,
    /// Where the code of each one starts, from that of the first one, and where the last one ends.
    pub starts: [u16; MOST + 1],
    /// How many instructions it has here.
    pub size: usize,
    /// What was left of the last `it` before each one.
    pub blocks: [u8; MOST],
    /// How the code of each one ends.
    pub ends: [End; MOST],
}

/// How the code of an instruction ends, to know what to do if a signal stops it in the middle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum End {
    /// It goes on to the next.
    Goes,
    /// Nothing changes until it leaves, so it can start again.
    Again,
    /// The last [`LEAVES`] go to an address that is known.
    Leaves,
}

/// How many instructions there are to go to an address that is in a register.
pub const LEAVES: usize = 7;

struct Maker<'a> {
    out: Out<'a>,
    /// Where `out` starts in the code of all.
    base: u32,
    stubs: Stubs,
    /// Whether the program is in Thumb.
    thumb: u32,
    /// See [`write`].
    is_strict: bool,
    /// The jumps that go out if a condition holds, and where to.
    leaves: [(usize, u32); MOST],
    count: usize,
    end: End,
}

/// Reads the instructions of a piece, until one that never goes on to the next.
pub fn read(start: u32, block: u8, fetch: &dyn Fn(u32) -> Option<u16>) -> Piece {
    let nothing = Instruction {
        at: 0,
        size: 0,
        when: ALWAYS,
        op: Op::Nothing,
    };
    let mut piece = Piece {
        all: [nothing; MOST],
        count: 0,
        starts: [0; MOST + 1],
        size: 0,
        blocks: [0; MOST],
        ends: [End::Goes; MOST],
    };
    let mut walk = Walk::new(start);
    walk.block = block;
    while piece.count < MOST {
        piece.blocks[piece.count] = walk.block;
        let Some(next) = walk.next(fetch) else {
            break;
        };
        piece.all[piece.count] = next;
        piece.count += 1;
        if next.when == ALWAYS && is_end(&next.op) {
            break;
        }
    }
    piece
}

/// Goes through instructions one after another.
struct Walk {
    at: u32,
    thumb: bool,
    /// What is left of the last `it`.
    block: u8,
}

impl Walk {
    fn new(start: u32) -> Self {
        Self {
            at: start & !1,
            thumb: start & 1 != 0,
            block: 0,
        }
    }

    fn next(&mut self, fetch: &dyn Fn(u32) -> Option<u16>) -> Option<Instruction> {
        let at = self.at;
        let first = fetch(at)?;
        let mut out = if self.thumb {
            let is_long = decode::is_long(first);
            let second = if is_long {
                fetch(at.wrapping_add(2))?
            } else {
                0
            };
            let in_block = self.block & 15 != 0;
            let own = match is_long {
                true => decode::thumb_long_when(first, second),
                false => decode::thumb_when(first),
            };
            let when = match in_block {
                true => self.block >> 4,
                false => own.unwrap_or(ALWAYS),
            };
            let op = match decode::when_block(first) {
                Some(block) if !is_long => {
                    self.block = block;
                    Op::Nothing
                }
                _ => {
                    if in_block {
                        self.block = next_block(self.block);
                    }
                    decode::thumb(at, first, second, in_block)
                }
            };
            Instruction {
                at,
                size: if is_long { 4 } else { 2 },
                when: if when == 15 { ALWAYS } else { when },
                op,
            }
        } else {
            let second = fetch(at.wrapping_add(2))?;
            decode::wide(at, u32::from(second) << 16 | u32::from(first))
        };
        if matches!(out.op, Op::Nothing) {
            out.when = ALWAYS;
        }
        self.at = at.wrapping_add(out.size.into());
        Some(out)
    }
}

/// What is left of an `it` after one of its instructions. The next condition is the same but for its
/// last bit.
pub fn next_block(block: u8) -> u8 {
    if block & 7 == 0 {
        0
    } else {
        block & 0xe0 | (block & 31) << 1 & 31
    }
}

/// Whether the program does not go on after an instruction, if it is done.
fn is_end(op: &Op) -> bool {
    match op {
        Op::Jump(_)
        | Op::Call(_)
        | Op::JumpTo(..)
        | Op::Table(..)
        | Op::System(_)
        | Op::Break
        | Op::Bad
        | Op::Barrier(true) => true,
        Op::Data(what, _, d, ..) => *d == PC && !what.only_looks(),
        Op::Load(_, _, t, _) => *t == PC,
        Op::LoadMany(many) => many.list >> PC != 0,
        _ => false,
    }
}

/// Which flags the code at an address needs, as far as can be seen soon.
fn needed(at: u32, fetch: &dyn Fn(u32) -> Option<u16>) -> u8 {
    const FAR: usize = 8;
    let (mut unknown, mut needs) = (flags::ALL, 0);
    let mut walk = Walk::new(at);
    for _ in 0..FAR {
        let Some(next) = walk.next(fetch) else {
            break;
        };
        needs |= flags::before(&next, 0) & unknown;
        if next.when == ALWAYS {
            unknown &= !flags::written(&next.op);
            if is_end(&next.op) {
                break;
            }
        }
        if unknown == 0 {
            break;
        }
    }
    needs | unknown
}

/// Writes the code of a piece in `code`, that is so far from the start of all. `false` if there is no
/// room.
///
/// Vectors of 32 bits do not care about how the program wants its numbers rounded. If that is not the
/// usual way, `is_strict`, each operation has to change it.
pub fn write(
    piece: &mut Piece,
    code: &mut [u32],
    base: u32,
    stubs: Stubs,
    start: u32,
    is_strict: bool,
    fetch: &dyn Fn(u32) -> Option<u16>,
) -> bool {
    let count = piece.count;
    let last = piece.all[count - 1];
    let next = last.at.wrapping_add(last.size.into()) | start & 1;
    // From the end: which ones have to be right after each one.
    let mut after = [flags::ALL; MOST];
    let mut live = match last.op {
        Op::Jump(to) | Op::Call(to) if last.when == ALWAYS => needed(to, fetch),
        _ if is_end(&last.op) && last.when == ALWAYS => flags::ALL,
        _ => needed(next, fetch),
    };
    for i in (0..count).rev() {
        let instruction = &piece.all[i];
        // Where it may go meanwhile.
        live |= match instruction.op {
            Op::Jump(to) | Op::JumpIf(_, _, to) | Op::Call(to)
                if i + 1 < count || instruction.when != ALWAYS =>
            {
                needed(to, fetch)
            }
            ref op if is_end(op) => flags::ALL,
            _ => 0,
        };
        after[i] = live;
        live = flags::before(instruction, live);
    }
    let mut maker = Maker {
        out: Out {
            code,
            size: 0,
            is_full: false,
        },
        base,
        stubs,
        thumb: start & 1,
        is_strict,
        leaves: [(0, 0); MOST],
        count: 0,
        end: End::Goes,
    };
    // A jump over those that are not done, and its condition.
    let mut open: Option<(u8, usize)> = None;
    let mut is_done = false;
    for i in 0..count {
        let instruction = piece.all[i];
        let before = i.checked_sub(1).map(|i| &piece.all[i]);
        let is_same = open.is_some_and(|(when, _)| when == instruction.when)
            && before.is_some_and(|b| !changes_flags(&b.op));
        if !is_same && let Some((_, place)) = open.take() {
            maker.out.land(place);
        }
        piece.starts[i] = maker.out.size as u16;
        if is_done {
            // With the one before.
            is_done = false;
            continue;
        }
        // Back to somewhere in this same piece.
        let inside = |to: u32| {
            let at = piece.all[..=i].iter().position(|p| p.at == to & !1)?;
            (to & 1 == start & 1).then_some(piece.starts[at] as i32)
        };
        if let Op::Jump(to) = instruction.op {
            let place = maker.out.size as i32;
            match (instruction.when, inside(to)) {
                (ALWAYS, Some(at)) => maker.out.jump(at - place),
                (ALWAYS, None) => {
                    maker.link(to);
                    piece.ends[i] = End::Again;
                }
                (when, Some(at)) => maker.out.jump_when(when, at - place),
                (when, None) => maker.leave(to, |o| o.jump_when(when, 0)),
            }
            continue;
        }
        if let Op::JumpIf(zero, n, to) = instruction.op {
            maker.leave(to, |o| o.jump_if(zero, n.into(), 0));
            continue;
        }
        if instruction.when != ALWAYS && open.is_none() {
            open = Some((instruction.when, maker.out.size));
            maker.out.jump_when(instruction.when ^ 1, 0);
        }
        let following = piece.all.get(i + 1).filter(|_| i + 1 < count);
        maker.end = End::Goes;
        is_done = maker.one(&instruction, after[i], following);
        piece.ends[i] = maker.end;
    }
    if let Some((_, place)) = open {
        maker.out.land(place);
    }
    piece.starts[count] = maker.out.size as u16;
    if last.when != ALWAYS || !is_end(&last.op) {
        maker.link(next);
    }
    for i in 0..maker.count {
        let (place, to) = maker.leaves[i];
        maker.out.land(place);
        maker.link(to);
    }
    piece.size = maker.out.size;
    !maker.out.is_full
}

/// Whether something that looks at the flags after an instruction may not find those of before.
fn changes_flags(op: &Op) -> bool {
    flags::written(op) != 0 || matches!(op, Op::FloatCompare(..) | Op::Msr(..))
}

/// The second number of an operation, ready.
enum Ready {
    Number(u32),
    Reg(X, Shift, u32),
}

/// Where the carry comes from.
enum Carry {
    /// It stays.
    Same,
    Always(bool),
    /// The first bit of a register.
    Bit(X),
}

impl Maker<'_> {
    /// Goes to an address of the program that is always the same.
    fn link(&mut self, to: u32) {
        self.call(self.stubs.link);
        self.out.put(to);
        self.end = End::Again;
    }

    /// Goes out if `jump`, which is written with nowhere to go, does.
    fn leave(&mut self, to: u32, jump: impl FnOnce(&mut Out<'_>)) {
        self.leaves[self.count] = (self.out.size, to);
        self.count += 1;
        jump(&mut self.out);
    }

    fn far(&self, stub: u32) -> u32 {
        let here = self.base.wrapping_add(self.out.size as u32);
        stub.wrapping_sub(here) & 0x3ff_ffff
    }

    fn call(&mut self, stub: u32) {
        let far = self.far(stub);
        self.out.put(0x9400_0000 | far);
    }

    /// Goes to the address that is in [`A`].
    fn go(&mut self) {
        // The code of the address, if it is the one that is there: half of what there is is the
        // address, and the other half how far its code is.
        self.out.take(B, A, 1, TABLE_BITS);
        // ldr x17, [TABLE, x17, lsl #3]
        self.out.put(0xf860_7800 | B << 16 | TABLE << 5 | B);
        self.out.simple(Pair::Eor, D, B, A);
        self.out.jump_if(false, D, 3);
        // add x17, CODE, x17, lsr #32
        self.out.put(0x8b40_8000 | B << 16 | CODE << 5 | B);
        // br x17
        self.out.put(0xd61f_0000 | B << 5);
        let far = self.far(self.stubs.find);
        self.out.put(0x1400_0000 | far);
        self.end = End::Leaves;
    }

    /// Leaves an instruction for a function of here.
    fn slow(&mut self, at: u32) {
        self.out.number(A, at | self.thumb);
        self.call(self.stubs.slow);
        self.end = End::Again;
    }

    fn trap(&mut self, at: u32, signal: u32) {
        self.out.number(A, at | self.thumb);
        self.out.number(B, signal);
        self.call(self.stubs.trap);
        self.end = End::Again;
    }

    /// What an instruction sees as its own address.
    fn here(&self, at: u32) -> u32 {
        at.wrapping_add(if self.thumb != 0 { 4 } else { 8 })
    }

    /// A register of the program: the last one is written to `free`.
    fn reg(&mut self, m: Reg, at: u32, free: X) -> X {
        if m == PC {
            let here = self.here(at);
            self.out.number(free, here);
            return free;
        }
        m.into()
    }

    fn ready(&mut self, value: Value, at: u32) -> Ready {
        match value {
            Value::Number(value, _) => Ready::Number(value),
            Value::Reg(PC, Shift::Lsl, 0) => Ready::Number(self.here(at)),
            Value::Reg(_, Shift::Lsr, 32) => Ready::Number(0),
            Value::Reg(m, Shift::Asr, 32) => Ready::Reg(self.reg(m, at, B), Shift::Asr, 31),
            Value::Reg(m, shift, count) => Ready::Reg(self.reg(m, at, B), shift, count.into()),
            Value::Rrx(m) => {
                let m = self.reg(m, at, B);
                // cset w15, cs; extr w17, w15, m, #1
                self.out.put(0x1a9f_37e0 | D);
                self.out.put(0x1380_0400 | m << 16 | D << 5 | B);
                Ready::Reg(B, Shift::Lsl, 0)
            }
            Value::ByReg(m, shift, s) => {
                let (m, s) = (self.reg(m, at, B), self.reg(s, at, D));
                let code = 0x1ac0_2000 | (shift as u32) << 10;
                if shift == Shift::Ror {
                    self.out.put(code | s << 16 | m << 5 | B);
                    return Ready::Reg(B, Shift::Lsl, 0);
                }
                // The processor only looks at 5 bits of the count, and the program at 8.
                self.out.take(E, s, 5, 3);
                self.out.put(code | s << 16 | m << 5 | A);
                self.out.jump_if(true, E, 2);
                match shift {
                    Shift::Asr => self.out.shift(A, m, Shift::Asr, 31),
                    _ => self.out.mov(A, ZERO),
                }
                Ready::Reg(A, Shift::Lsl, 0)
            }
        }
    }

    /// The same, in a register.
    fn in_reg(&mut self, value: Value, at: u32) -> X {
        match self.ready(value, at) {
            Ready::Number(0) => ZERO,
            Ready::Number(value) => {
                self.out.number(B, value);
                B
            }
            Ready::Reg(m, _, 0) => m,
            Ready::Reg(m, shift, count) => {
                self.out.shift(B, m, shift, count);
                B
            }
        }
    }

    fn two(&mut self, what: Pair, d: X, n: X, value: Ready) {
        match value {
            Ready::Number(value) => self.out.with_number(what, d, n, value, B),
            Ready::Reg(m, Shift::Ror, count) if what.is_sum() && count != 0 => {
                self.out.shift(B, m, Shift::Ror, count);
                self.out.simple(what, d, n, B);
            }
            Ready::Reg(m, shift, count) => self.out.two(what, d, n, m, shift, count),
        }
    }

    fn data(&mut self, i: &Instruction, live: u8) {
        let Op::Data(what, says, d, n, value) = i.op else {
            return;
        };
        let live = if says { live & flags::ALL } else { 0 };
        if live == 0 && what.only_looks() {
            return;
        }
        let is_jump = d == PC && !what.only_looks();
        let to = match d {
            PC => A,
            d => d.into(),
        };
        if what.is_logical() {
            let carry = live & (C | V) != 0;
            if carry && matches!(value, Value::ByReg(..)) || is_jump && says {
                return self.slow(i.at);
            }
            return self.logical(i, live, to, is_jump);
        }
        if is_jump && says {
            return self.slow(i.at);
        }
        let to = if what.only_looks() { ZERO } else { to };
        let (plain, with) = match what {
            Alu::Add | Alu::Cmn => (Pair::Add, Pair::Adds),
            Alu::Adc => (Pair::Adc, Pair::Adcs),
            Alu::Sbc | Alu::Rsc => (Pair::Sbc, Pair::Sbcs),
            _ => (Pair::Sub, Pair::Subs),
        };
        let kind = if live != 0 { with } else { plain };
        match what {
            Alu::Rsb | Alu::Rsc => {
                let value = self.in_reg(value, i.at);
                let n = self.reg(n, i.at, D);
                self.out.simple(kind, to, value, n);
            }
            Alu::Adc | Alu::Sbc => {
                let value = self.in_reg(value, i.at);
                let n = self.reg(n, i.at, D);
                self.out.simple(kind, to, n, value);
            }
            _ => {
                if let (PC, Value::Number(value, _), 0) = (n, value, live) {
                    let here = self.here(i.at);
                    let whole = match what {
                        Alu::Add => here.wrapping_add(value),
                        _ => here.wrapping_sub(value),
                    };
                    self.out.number(to, whole);
                } else {
                    let value = self.ready(value, i.at);
                    let n = self.reg(n, i.at, D);
                    self.two(kind, to, n, value);
                }
            }
        }
        if is_jump {
            self.jump_with_state();
        }
    }

    /// To what is in [`A`], as an operation leaves it: in Thumb it goes on in Thumb.
    fn jump_with_state(&mut self) {
        if self.thumb != 0 {
            self.out.with_number(Pair::Orr, A, A, 1, B);
        }
        self.go();
    }

    fn logical(&mut self, i: &Instruction, live: u8, to: X, is_jump: bool) {
        let Op::Data(what, _, _, n, value) = i.op else {
            return;
        };
        let only_result = live & (C | V) == 0;
        let mut carry = Carry::Same;
        if !only_result {
            carry = self.carry(value, i.at);
            self.out.read_flags(F);
        }
        let to = if what.only_looks() { A } else { to };
        let sets = live & (N | Z) != 0 && only_result;
        let mut is_set = false;
        let value = self.ready(value, i.at);
        let n = match what.is_alone() {
            true => ZERO,
            false => self.reg(n, i.at, D),
        };
        match what {
            Alu::Mov => match value {
                Ready::Number(value) => self.out.number(to, value),
                Ready::Reg(m, shift, count) => {
                    if m != to || count != 0 {
                        self.out.shift(to, m, shift, count);
                    }
                }
            },
            Alu::Mvn => match value {
                Ready::Number(value) => self.out.number(to, !value),
                value => self.two(Pair::Orn, to, ZERO, value),
            },
            Alu::And | Alu::Tst => {
                is_set = sets;
                let to = if sets && what == Alu::Tst { ZERO } else { to };
                self.two(if sets { Pair::Ands } else { Pair::And }, to, n, value);
            }
            Alu::Bic => {
                is_set = sets;
                self.two(if sets { Pair::Bics } else { Pair::Bic }, to, n, value);
            }
            Alu::Orr => self.two(Pair::Orr, to, n, value),
            Alu::Orn => self.two(Pair::Orn, to, n, value),
            _ => self.two(Pair::Eor, to, n, value),
        }
        if sets && !is_set {
            self.out.simple(Pair::Ands, ZERO, to, to);
        }
        if !only_result {
            self.flags_of(to, carry);
        }
        if is_jump {
            match what {
                // As a jump does.
                Alu::Mov if self.thumb == 0 => self.go(),
                _ => self.jump_with_state(),
            }
        }
    }

    /// The carry that a value leaves, which has to be read before anything changes.
    fn carry(&mut self, value: Value, at: u32) -> Carry {
        let (m, first) = match value {
            Value::Number(_, None) | Value::Reg(_, Shift::Lsl, 0) => return Carry::Same,
            Value::Number(_, Some(carry)) => return Carry::Always(carry),
            Value::Reg(m, Shift::Lsl, count) => (m, 32 - count),
            Value::Reg(m, _, count) => (m, count - 1),
            Value::Rrx(m) | Value::ByReg(m, ..) => (m, 0),
        };
        let m = self.reg(m, at, B);
        self.out.take(E, m, first.into(), 1);
        Carry::Bit(E)
    }

    /// Sets the flags from a result, with those of before in [`F`].
    fn flags_of(&mut self, result: X, carry: Carry) {
        const CARRY: u32 = 29;
        self.out.simple(Pair::Ands, ZERO, result, result);
        self.out.read_flags(G);
        let kept = match carry {
            Carry::Same => 3 << 28,
            _ => 1 << 28,
        };
        self.out.with_number(Pair::And, F, F, kept, B);
        self.out.simple(Pair::Orr, G, G, F);
        match carry {
            Carry::Same | Carry::Always(false) => {}
            Carry::Always(true) => self.out.with_number(Pair::Orr, G, G, 1 << CARRY, B),
            Carry::Bit(bit) => self.out.two(Pair::Orr, G, G, bit, Shift::Lsl, CARRY),
        }
        self.out.write_flags(G);
    }

    /// The flags of a result where the carry stays.
    fn only_result(&mut self, d: X, live: u8) {
        if live & (N | Z) == 0 {
            return;
        }
        if live & (C | V) == 0 {
            return self.out.simple(Pair::Ands, ZERO, d, d);
        }
        self.out.read_flags(F);
        self.flags_of(d, Carry::Same);
    }

    /// The register with an address and how far it is from it, and what the base has to have at the
    /// end if that is not done yet.
    fn address(&mut self, place: Place, at: u32) -> (X, i32) {
        if place.base == PC {
            let here = self.here(at) & !3;
            if let Offset::Number(far) = place.offset {
                self.out.number(A, here.wrapping_add_signed(far));
                return (A, 0);
            }
            self.out.number(E, here);
        }
        let base = if place.base == PC {
            E
        } else {
            place.base.into()
        };
        match (place.offset, place.before) {
            (_, false) => (base, 0),
            (Offset::Number(far), _) => (base, far),
            (Offset::Reg(value, minus), _) => {
                let value = self.ready(value, at);
                self.two(if minus { Pair::Sub } else { Pair::Add }, A, base, value);
                (A, 0)
            }
        }
    }

    /// Changes the base, once memory has been used.
    fn keep(&mut self, place: Place, at: u32) {
        if !place.keeps || place.base == PC {
            return;
        }
        let base = place.base.into();
        match place.offset {
            Offset::Number(far) => {
                self.out
                    .with_number(Pair::Add, base, base, far.cast_unsigned(), B);
            }
            Offset::Reg(..) if place.before => self.out.mov(base, A),
            Offset::Reg(value, minus) => {
                let value = self.ready(value, at);
                self.two(if minus { Pair::Sub } else { Pair::Add }, base, base, value);
            }
        }
    }

    /// One that reads or writes a register, `t`, of so many bytes. `code` is that of the way with a
    /// number of 9 bits, without anything else.
    fn memory(&mut self, code: u32, log: u32, t: u32, base: X, far: i32) {
        let size = 1 << log;
        let whole = far.cast_unsigned() >> log;
        if far >= 0 && far & (size - 1) == 0 && whole < 1 << 12 {
            self.out.put(code | 1 << 24 | whole << 10 | base << 5 | t);
        } else if (-256..256).contains(&far) {
            self.out
                .put(code | (far.cast_unsigned() & 0x1ff) << 12 | base << 5 | t);
        } else {
            self.out
                .with_number(Pair::Add, A, base, far.cast_unsigned(), A);
            self.out.put(code | 1 << 24 | A << 5 | t);
        }
    }

    /// The code of [`memory`](Self::memory) for registers.
    fn code_of(size: Size, signed: bool, reads: bool) -> u32 {
        let how = match (reads, signed && size != Size::Word) {
            (false, _) => 0,
            (true, false) => 1,
            (true, true) => 3,
        };
        0x3800_0000 | size.log() << 30 | how << 22
    }

    fn single(
        &mut self,
        i: &Instruction,
        size: Size,
        signed: bool,
        reads: bool,
        t: Reg,
        to: Place,
    ) {
        let code = Self::code_of(size, signed, reads);
        let log = size.log();
        let own = match (t, reads) {
            (PC, true) => A,
            (PC, false) => {
                let here = self.here(i.at);
                self.out.number(F, here);
                F
            }
            _ => t.into(),
        };
        // With the change of the base, if it is near.
        if let (Offset::Number(far @ -256..256), true, true) = (
            to.offset,
            to.keeps,
            to.base != PC && t != to.base && t != PC,
        ) {
            let how = if to.before { 0xc00 } else { 0x400 };
            let far = (far.cast_unsigned() & 0x1ff) << 12;
            self.out
                .put(code | how | far | u32::from(to.base) << 5 | own);
            return;
        }
        let (base, far) = self.address(to, i.at);
        // The base changes after it is known that the address is good.
        let is_base = reads && t == to.base && to.keeps;
        let into = if is_base { F } else { own };
        self.memory(code, log, into, base, far);
        if t == PC && reads {
            // The address may be in the same register.
            if to.keeps {
                self.out.mov(F, A);
                let again = Place { before: true, ..to };
                match to.offset {
                    Offset::Number(_) => self.keep(to, i.at),
                    Offset::Reg(..) => {
                        self.address(again, i.at);
                        self.keep(again, i.at);
                    }
                }
                self.out.mov(A, F);
            }
            return self.go();
        }
        self.keep(to, i.at);
        if is_base {
            self.out.mov(t.into(), F);
        }
    }

    fn pair(&mut self, i: &Instruction, reads: bool, t: Reg, t2: Reg, to: Place) {
        let (mut base, mut far) = self.address(to, i.at);
        if !(-256..256).contains(&far) || far & 3 != 0 {
            self.out
                .with_number(Pair::Add, A, base, far.cast_unsigned(), A);
            (base, far) = (A, 0);
        }
        self.two_words(reads, t.into(), t2.into(), base, far);
        // The address of one that changes the base is there only if it had a register.
        self.keep(to, i.at);
    }

    /// Two words at a time.
    fn two_words(&mut self, reads: bool, t: X, t2: X, base: X, far: i32) {
        let code = if reads { 0x2940_0000 } else { 0x2900_0000 };
        let far = (far.cast_unsigned() >> 2 & 0x7f) << 15;
        self.out.put(code | far | t2 << 10 | base << 5 | t);
    }

    fn many(&mut self, i: &Instruction, many: Many, reads: bool) {
        let count = many.list.count_ones().cast_signed();
        let base: X = many.base.into();
        let first = match (many.up, many.before) {
            (true, false) => 0,
            (true, true) => 4,
            (false, false) => 4 - 4 * count,
            (false, true) => -4 * count,
        };
        let has_base = many.list >> many.base & 1 != 0;
        if !reads && many.list >> PC != 0 {
            let here = self.here(i.at);
            self.out.number(A, here);
        }
        let own = |r: u32| match r {
            15 => A,
            r if reads && r == base => B,
            r => r,
        };
        let mut all = (0..16).filter(|r| many.list >> r & 1 != 0).map(own);
        let mut far = first;
        while let Some(t) = all.next() {
            match all.next() {
                Some(t2) => self.two_words(reads, t, t2, base, far),
                None => self.memory(Self::code_of(Size::Word, false, reads), 2, t, base, far),
            }
            far += 8;
        }
        if many.keeps && !(reads && has_base) {
            let far = if many.up { 4 * count } else { -4 * count };
            self.out
                .with_number(Pair::Add, base, base, far.cast_unsigned(), B);
        }
        if reads && has_base {
            self.out.mov(base, B);
        }
        if reads && many.list >> PC != 0 {
            self.go();
        }
    }

    /// Notes that something did not fit if two registers of 64 bits are not the same.
    fn stick(&mut self, one: X, other: X) {
        // eor x, x, x
        self.out.put(0xca00_0000 | other << 16 | one << 5 | D);
        // cbz x, +3
        self.out.put(0xb400_0000 | 3 << 5 | D);
        self.out.number(D, 1);
        self.out
            .put(0xb900_0000 | (place::STICKY / 4) << 10 | STATE << 5 | D);
    }

    /// Reads or writes a word of the state.
    fn own_word(&mut self, reads: bool, t: X, at: u32) {
        let code = if reads { 0xb940_0000 } else { 0xb900_0000 };
        self.out.put(code | (at / 4) << 10 | STATE << 5 | t);
    }

    fn part_product(&mut self, i: &Instruction) -> bool {
        let Op::MulPart(how, d, n, m, a) = i.op else {
            return false;
        };
        let (d, n, m) = (X::from(d), X::from(n), X::from(m));
        let half = |o: &mut Out<'_>, to, from, top: bool| {
            o.take_signed(to, from, if top { 16 } else { 0 }, 16);
        };
        match how {
            Times::Halves(first, second) => {
                half(&mut self.out, A, n, first);
                half(&mut self.out, B, m, second);
                match a {
                    None => self.out.multiply(d, A, B, ZERO, false),
                    Some(a) => {
                        // sxtw x, a; smaddl x16, w16, w17, x; sxtw x17, w16
                        self.out.put(0x9340_7c00 | X::from(a) << 5 | E);
                        self.out.multiply_long(true, A, A, B, E);
                        self.out.put(0x9340_7c00 | A << 5 | B);
                        self.stick(A, B);
                        self.out.mov(d, A);
                    }
                }
            }
            Times::WordHalf(second) => {
                half(&mut self.out, B, m, second);
                self.out.multiply_long(true, A, n, B, ZERO);
                // asr x16, x16, #16
                self.out.put(0x9350_fc00 | A << 5 | A);
                match a {
                    None => self.out.mov(d, A),
                    Some(a) => {
                        // add x16, x16, a, sxtw; sxtw x17, w16
                        self.out.put(0x8b20_c000 | X::from(a) << 16 | A << 5 | A);
                        self.out.put(0x9340_7c00 | A << 5 | B);
                        self.stick(A, B);
                        self.out.mov(d, A);
                    }
                }
            }
            Times::High(rounds, minus) => {
                let a = a.map_or(ZERO, X::from);
                // lsl x17, a, #32
                self.out.put(0xd360_7c00 | a << 5 | B);
                let code = if minus { 0x9b20_8000 } else { 0x9b20_0000 };
                self.out.put(code | m << 16 | B << 10 | n << 5 | A);
                if rounds {
                    // mov x17, #0x80000000; add x16, x16, x17
                    self.out.put(0xd2b0_0000 | B);
                    self.out.put(0x8b00_0000 | B << 16 | A << 5 | A);
                }
                // lsr x, x16, #32
                self.out.put(0xd360_fc00 | A << 5 | d);
            }
            Times::Dual(..) => {
                self.halves(how, n, m, ZERO);
                if let Some(a) = a {
                    self.out.put(0x8b20_c000 | X::from(a) << 16 | A << 5 | A);
                }
                self.out.put(0x9340_7c00 | A << 5 | B);
                self.stick(A, B);
                self.out.mov(d, A);
            }
        }
        true
    }

    /// `x16` = the products of two halves, or of both, and what `a` has, that is [`D`] or zero.
    fn halves(&mut self, how: Times, n: X, m: X, a: X) {
        let place = |top: bool| if top { 16 } else { 0 };
        let (first, second, minus) = match how {
            Times::Halves(first, second) => (first, second, None),
            Times::Dual(swaps, minus) => (false, swaps, Some(minus)),
            _ => return,
        };
        self.out.take_signed(A, n, place(first), 16);
        self.out.take_signed(B, m, place(second), 16);
        self.out.multiply_long(true, A, A, B, a);
        if let Some(minus) = minus {
            self.out.take_signed(E, n, 16, 16);
            self.out.take_signed(F, m, place(!second), 16);
            let code = if minus { 0x9b20_8000 } else { 0x9b20_0000 };
            self.out.put(code | F << 16 | A << 10 | E << 5 | A);
        }
    }

    /// The flags of the parts, all ones or none in each: from a vector.
    fn tell_parts(&mut self, from: u32) {
        // str s, [state]
        self.out
            .put(0xbd00_0000 | (place::PARTS / 4) << 10 | STATE << 5 | from);
    }

    fn saturate(&mut self, i: &Instruction, signed: bool, d: Reg, size: u8, value: Value) {
        let from = self.in_reg(value, i.at);
        self.out.put(0x9340_7c00 | from << 5 | A);
        self.fit(signed, d, size.into());
    }

    /// `d` = the nearest number of so many bits to the one of 64 that is in [`A`].
    fn fit(&mut self, signed: bool, d: Reg, size: u32) {
        let (low, high) = match signed {
            true => (-1_i64 << (size - 1), (1_i64 << (size - 1)) - 1),
            false => (0, (1_i64 << size) - 1),
        };
        // What is over: x15 = high - x; if it is less than zero, high.
        self.out.number(E, high as u32);
        self.out.put(0xcb00_0000 | A << 16 | E << 5 | D);
        // tbz x15, #63, +2; mov x17, x19
        self.out.put(0xaa00_03e0 | A << 16 | B);
        self.out.put(0xb6f8_0000 | 2 << 5 | D);
        self.out.put(0xaa00_03e0 | E << 16 | B);
        self.out.number(E, low as u32);
        self.out.put(0x9340_7c00 | E << 5 | E);
        // x15 = x - low
        self.out.put(0xcb00_0000 | E << 16 | A << 5 | D);
        self.out.put(0xb6f8_0000 | 2 << 5 | D);
        self.out.put(0xaa00_03e0 | E << 16 | B);
        self.stick(A, B);
        self.out.mov(d.into(), B);
    }

    /// Operations of parts that the vectors have, but for those that leave flags.
    fn parallel(&mut self, parts: Parts, signed: bool, over: Over, d: Reg, n: Reg, m: Reg) -> bool {
        let (size, minus) = match parts {
            Parts::Add16 => (1, false),
            Parts::Sub16 => (1, true),
            Parts::Add8 => (0, false),
            Parts::Sub8 => (0, true),
            Parts::Asx | Parts::Sax => return false,
        };
        let code = match (over, minus) {
            (Over::Wraps, false) => 0x0e20_8400,
            (Over::Wraps, true) => 0x2e20_8400,
            // Twice as wide, for the processor not to note that it did not fit.
            (Over::Stays, false) => 0x0e20_0000,
            (Over::Stays, true) => 0x0e20_2000,
            (Over::Halves, false) => 0x0e20_0400,
            (Over::Halves, true) => 0x0e20_2400,
        };
        let wraps = over == Over::Wraps;
        let mark = if signed || wraps { 0 } else { 1 << 29 };
        // fmov s, w
        self.out.put(0x1e27_0000 | X::from(n) << 5 | VECTOR);
        self.out.put(0x1e27_0000 | X::from(m) << 5 | (VECTOR + 1));
        let regs = size << 22 | (VECTOR + 1) << 16 | VECTOR << 5;
        self.out.put(code | mark | regs | (VECTOR + 2));
        if over == Over::Stays {
            const LEAST: u32 = VECTOR + 3;
            const WHOLE: u32 = VECTOR + 2;
            let limit = |unsigned: bool| match (size, unsigned) {
                (0, true) => 0x4f07_87e0,
                (0, false) => 0x4f03_87e0,
                (_, true) => 0x4f07_c7e0,
                (_, false) => 0x4f03_c7e0,
            };
            let wide = (size + 1) << 22 | LEAST << 16 | WHOLE << 5 | WHOLE;
            match (signed, minus) {
                (true, _) => {
                    // The most, and then the least, that has the opposite bits.
                    self.out.put(limit(false) | LEAST);
                    self.out.put(0x4e20_6c00 | wide);
                    self.out.put(limit(false) | 1 << 29 | LEAST);
                    self.out.put(0x4e20_6400 | wide);
                }
                (false, false) => {
                    self.out.put(limit(true) | LEAST);
                    self.out.put(0x6e20_6c00 | wide);
                }
                (false, true) => {
                    self.out.put(0x6f00_e400 | LEAST);
                    self.out.put(0x4e20_6400 | wide);
                }
            }
            self.out.put(0x0e21_2800 | size << 22 | WHOLE << 5 | WHOLE);
        }
        if wraps {
            const TOLD: u32 = VECTOR + 3;
            match (signed, minus) {
                // Whether the half of the whole result is not less than zero.
                (true, _) => {
                    let code = if minus { 0x0e20_2400 } else { 0x0e20_0400 };
                    self.out.put(code | regs | TOLD);
                    self.out.put(0x2e20_8800 | size << 22 | TOLD << 5 | TOLD);
                }
                // Whether the first one is over the result.
                (false, false) => self
                    .out
                    .put(0x2e20_3400 | size << 22 | (VECTOR + 2) << 16 | VECTOR << 5 | TOLD),
                (false, true) => self.out.put(0x2e20_3c00 | regs | TOLD),
            }
            self.tell_parts(TOLD);
        }
        self.out.put(0x1e26_0000 | (VECTOR + 2) << 5 | X::from(d));
        true
    }

    /// Writes the code of an instruction. Tells whether that of the next one is in it.
    fn one(&mut self, i: &Instruction, live: u8, next: Option<&Instruction>) -> bool {
        let at = i.at;
        let x = X::from;
        match i.op {
            Op::Data(..) => self.data(i, live),
            Op::MovTop(d, value) => self.out.put(0x72a0_0000 | u32::from(value) << 5 | x(d)),
            Op::Mul {
                flags,
                d,
                n,
                m,
                a,
                minus,
            } => {
                let a = a.map_or(ZERO, x);
                self.out.multiply(x(d), x(n), x(m), a, minus);
                if flags {
                    self.only_result(x(d), live);
                }
            }
            Op::MulLong { flags: true, .. } if live & (N | Z) != 0 => self.slow(at),
            Op::MulLong {
                signed,
                adds,
                low,
                high,
                n,
                m,
                ..
            } => {
                let mut added = ZERO;
                if adds {
                    self.out.mov(A, x(low));
                    // bfi x16, high, #32, #32
                    self.out.put(0xb360_7c00 | x(high) << 5 | A);
                    added = A;
                }
                self.out.multiply_long(signed, A, x(n), x(m), added);
                self.out.mov(x(low), A);
                self.out.put(0xd360_fc00 | A << 5 | x(high));
            }
            Op::Umaal(low, high, n, m) => {
                // umaddl x16, n, m, low; add x16, x16, high
                self.out.multiply_long(false, A, x(n), x(m), x(low));
                self.out.put(0x8b00_0000 | x(high) << 16 | A << 5 | A);
                self.out.mov(x(low), A);
                self.out.put(0xd360_fc00 | A << 5 | x(high));
            }
            Op::MulPart(..) if self.part_product(i) => {}
            Op::MulPartLong(how, low, high, n, m) => {
                self.out.mov(D, x(low));
                self.out.put(0xb360_7c00 | x(high) << 5 | D);
                self.halves(how, x(n), x(m), D);
                self.out.mov(x(low), A);
                self.out.put(0xd360_fc00 | A << 5 | x(high));
            }
            Op::Div(signed, d, n, m) => {
                let code = if signed { 0x1ac0_0c00 } else { 0x1ac0_0800 };
                self.out.put(code | x(m) << 16 | x(n) << 5 | x(d));
            }
            Op::Sat(signed, d, size, value) if size > 0 => {
                self.saturate(i, signed, d, size, value);
            }
            Op::Qadd {
                d,
                m,
                n,
                minus,
                doubles: false,
            } => {
                // sxtw x16, m; add x16, x16, n, sxtw
                self.out.put(0x9340_7c00 | x(m) << 5 | A);
                let code = if minus { 0xcb20_c000 } else { 0x8b20_c000 };
                self.out.put(code | x(n) << 16 | A << 5 | A);
                self.fit(true, d, 32);
            }
            Op::Parallel(parts, signed, over, d, n, m)
                if self.parallel(parts, signed, over, d, n, m) => {}
            Op::Sel(d, n, m) => {
                self.own_word(true, A, place::PARTS);
                self.out.simple(Pair::And, B, x(n), A);
                self.out.simple(Pair::Bic, A, x(m), A);
                self.out.simple(Pair::Orr, x(d), A, B);
            }
            Op::Extend {
                signed,
                size,
                two: false,
                d,
                n,
                m,
                turn,
            } => {
                let count = 8 << size.log();
                let turn = u32::from(turn);
                let to = if n.is_some() { A } else { x(d) };
                let mut from = x(m);
                let mut first = turn;
                if turn + count > 32 {
                    self.out.shift(A, from, Shift::Ror, turn);
                    (from, first) = (A, 0);
                }
                match signed {
                    true => self.out.take_signed(to, from, first, count),
                    false => self.out.take(to, from, first, count),
                }
                if let Some(n) = n {
                    self.out.simple(Pair::Add, x(d), x(n), A);
                }
            }
            Op::Pkh(top, d, n, value) => {
                let value = self.in_reg(value, at);
                self.out.mov(A, value);
                // The other half is of the first one.
                match top {
                    false => self.out.insert(A, x(n), 0, 16),
                    true => {
                        self.out.take(B, x(n), 16, 16);
                        self.out.insert(A, B, 16, 16);
                    }
                }
                self.out.mov(x(d), A);
            }
            Op::Rev(d, m) => self.out.put(0x5ac0_0800 | x(m) << 5 | x(d)),
            Op::Rev16(d, m) => self.out.put(0x5ac0_0400 | x(m) << 5 | x(d)),
            Op::Revsh(d, m) => {
                self.out.put(0x5ac0_0400 | x(m) << 5 | A);
                self.out.take_signed(x(d), A, 0, 16);
            }
            Op::Rbit(d, m) => self.out.put(0x5ac0_0000 | x(m) << 5 | x(d)),
            Op::Clz(d, m) => self.out.put(0x5ac0_1000 | x(m) << 5 | x(d)),
            Op::Bfi(d, n, first, count) => {
                let n = n.map_or(ZERO, x);
                self.out.insert(x(d), n, first.into(), count.into());
            }
            Op::Bfx(signed, d, n, first, count) => {
                let (first, count) = (
                    u32::from(first),
                    u32::from(count).min(32 - u32::from(first)),
                );
                match signed {
                    true => self.out.take_signed(x(d), x(n), first, count),
                    false => self.out.take(x(d), x(n), first, count),
                }
            }
            Op::Load(size, signed, t, to) => self.single(i, size, signed, true, t, to),
            Op::Store(size, t, to) => self.single(i, size, false, false, t, to),
            Op::LoadTwo(t, t2, to) => {
                // The base changes at the end, so it cannot be one of them.
                match to.keeps && (t == to.base || t2 == to.base) || t == t2 {
                    true => self.trap(at, 4),
                    false => self.pair(i, true, t, t2, to),
                }
            }
            Op::StoreTwo(t, t2, to) => self.pair(i, false, t, t2, to),
            Op::LoadMany(many) => self.many(i, many, true),
            Op::StoreMany(many) => self.many(i, many, false),
            Op::LoadAlone(size, first, t, t2, n, far) => {
                let base = self.near(n, far);
                let first = u32::from(first) << 15;
                match size {
                    Size::Double => self
                        .out
                        .put(0x887f_0000 | first | x(t2) << 10 | base << 5 | x(t)),
                    _ => self
                        .out
                        .put(0x085f_7c00 | size.log() << 30 | first | base << 5 | x(t)),
                }
            }
            Op::StoreAlone(size, last, d, t, t2, n, far) => {
                let base = self.near(n, far);
                let last = u32::from(last) << 15;
                match size {
                    Size::Double => self
                        .out
                        .put(0x8820_0000 | last | x(d) << 16 | x(t2) << 10 | base << 5 | x(t)),
                    _ => self
                        .out
                        .put(0x0800_7c00 | size.log() << 30 | last | x(d) << 16 | base << 5 | x(t)),
                }
            }
            Op::Clear => self.out.put(0xd503_3f5f),
            Op::LoadFirst(size, t, n) => self
                .out
                .put(0x08df_fc00 | size.log() << 30 | x(n) << 5 | x(t)),
            Op::StoreLast(size, t, n) => self
                .out
                .put(0x089f_fc00 | size.log() << 30 | x(n) << 5 | x(t)),
            Op::Swap(byte, t, t2, n) => {
                let log = if byte { 0 } else { 2 };
                // The one that is written may be the one that is read.
                self.out.put(0x085f_fc00 | log << 30 | x(n) << 5 | A);
                self.out
                    .put(0x0800_fc00 | log << 30 | B << 16 | x(n) << 5 | x(t2));
                self.out.jump_if(false, B, -2);
                self.out.mov(x(t), A);
            }
            Op::Jump(to) => self.link(to),
            Op::Call(to) => {
                let next = at.wrapping_add(i.size.into()) | self.thumb;
                self.out.number(x(LR), next);
                self.link(to);
            }
            Op::JumpTo(m, calls) => {
                let m = self.reg(m, at, A);
                self.out.mov(A, m);
                if calls {
                    let next = at.wrapping_add(i.size.into()) | self.thumb;
                    self.out.number(x(LR), next);
                }
                self.go();
            }
            Op::JumpIf(..) => {}
            Op::Table(half, n, m) => {
                let base = self.reg(n, at, A);
                let shift = u32::from(half);
                self.out.two(Pair::Add, A, base, x(m), Shift::Lsl, shift);
                let size = if half { Size::Half } else { Size::Byte };
                self.memory(Self::code_of(size, false, true), shift, B, A, 0);
                let here = self.here(at) | 1;
                self.out.number(A, here);
                self.out.two(Pair::Add, A, A, B, Shift::Lsl, 1);
                self.go();
            }
            Op::System(_) => {
                let next = at.wrapping_add(i.size.into()) | self.thumb;
                self.out.number(A, next);
                self.call(self.stubs.system);
                self.end = End::Again;
            }
            Op::Break => self.trap(at, 5),
            Op::Bad => self.trap(at, 4),
            Op::Tls(own, t) => {
                let from = if own { place::TLS_OWN } else { place::TLS };
                self.own_word(true, x(t), from);
            }
            Op::SetTls(t) => self.own_word(false, x(t), place::TLS_OWN),
            Op::Barrier(false) => self.out.put(0xd503_3bbf),
            Op::Barrier(true) => {
                self.out.put(0xd503_3fdf);
                let next = at.wrapping_add(i.size.into()) | self.thumb;
                self.link(next);
            }
            Op::Yield => self.out.put(0xd503_203f),
            Op::Nothing => {}
            Op::FloatCompare(double, says, d, m) => {
                let is_read = next.is_some_and(|n| n.op == Op::FloatFlags && n.when == i.when);
                let keeps = !is_read && live != 0;
                if keeps {
                    self.out.read_flags(F);
                }
                let one = self.scalar(double, d, 1);
                let mut code = 0x1e20_2000 | u32::from(double) << 22 | u32::from(says) << 4;
                match m {
                    Some(m) => code |= self.scalar(double, m, 2) << 16,
                    None => code |= 8,
                }
                self.out.put(code | one << 5);
                self.out.read_flags(A);
                self.own_word(false, A, place::COMPARE);
                if keeps {
                    self.out.write_flags(F);
                }
                return is_read;
            }
            Op::FloatFlags => {
                self.own_word(true, A, place::COMPARE);
                self.out.write_flags(A);
            }
            Op::Same(_)
            | Op::ByPart { .. }
            | Op::VectorShift { .. }
            | Op::One { .. }
            | Op::Fixed { to_float: true, .. }
                if self.is_strict =>
            {
                const OLD: X = 22;
                // The way of vectors: what is almost zero is zero, and there is only one NaN.
                self.out.number(A, 0x0300_0000);
                self.out.put(0xd53b_4400 | OLD);
                self.out.put(0xd51b_4400 | A);
                if !self.float(i) {
                    self.vector(i);
                }
                if self.end == End::Goes {
                    self.out.put(0xd51b_4400 | OLD);
                }
            }
            _ if self.float(i) || self.vector(i) => {}
            _ => self.slow(at),
        }
        false
    }

    /// A register with an address that is so far from the one of another.
    fn near(&mut self, n: Reg, far: u32) -> X {
        if far == 0 {
            return n.into();
        }
        self.out.with_number(Pair::Add, A, n.into(), far, B);
        A
    }

    /// The register that has a float, alone at its start: `which` is the one of here to use if it is
    /// not so.
    fn scalar(&mut self, double: bool, n: u8, which: u32) -> u32 {
        let log = if double { 3 } else { 2 };
        let each = if double { 1 } else { 2 };
        let (v, lane) = (u32::from(n) >> each, u32::from(n) & ((1 << each) - 1));
        if lane == 0 {
            return v;
        }
        self.out.lane_alone(VECTOR + which, v, lane, log);
        VECTOR + which
    }

    /// Puts what is at the start of a vector of here in its place. The rest stays.
    fn settle(&mut self, double: bool, d: u8, from: u32) {
        let log = if double { 3 } else { 2 };
        let each = if double { 1 } else { 2 };
        let (v, lane) = (u32::from(d) >> each, u32::from(d) & ((1 << each) - 1));
        self.out.lane(v, lane, from, 0, log);
    }

    /// From a register to one of the singles, or to a double.
    fn settle_reg(&mut self, double: bool, d: u8, from: X) {
        let log = if double { 3 } else { 2 };
        let each = if double { 1 } else { 2 };
        let (v, lane) = (u32::from(d) >> each, u32::from(d) & ((1 << each) - 1));
        self.out.lane_from(v, from, log, lane);
    }

    /// A number of 64 bits.
    fn long_number(&mut self, d: X, value: u64) {
        let mut code = 0xd280_0000;
        for i in 0..4 {
            let part = (value >> (i * 16)) as u32 & 0xffff;
            if part != 0 {
                self.out.put(code | i << 21 | part << 5 | d);
                code = 0xf280_0000;
            }
        }
        if value == 0 {
            self.out.put(code | d);
        }
    }

    fn float(&mut self, i: &Instruction) -> bool {
        let x = X::from;
        let kind = |double: bool| u32::from(double) << 22;
        match i.op {
            Op::Float(what, double, d, n, m) => {
                let kind = kind(double);
                let m = self.scalar(double, m, 2);
                let one = match what {
                    Float::Mov => {
                        self.settle(double, d, m);
                        return true;
                    }
                    Float::Abs => Some(0x1e20_c000),
                    Float::Neg => Some(0x1e21_4000),
                    Float::Sqrt => Some(0x1e21_c000),
                    Float::Round(how) => Some(
                        [
                            0x1e24_4000,
                            0x1e24_c000,
                            0x1e25_4000,
                            0x1e25_c000,
                            0x1e26_4000,
                            0x1e27_c000,
                            0x1e27_4000,
                        ][how as usize],
                    ),
                    _ => None,
                };
                if let Some(code) = one {
                    self.out.put(code | kind | m << 5 | VECTOR);
                    self.settle(double, d, VECTOR);
                    return true;
                }
                let n = self.scalar(double, n, 1);
                let two = |code: u32| code | kind | m << 16 | n << 5 | VECTOR;
                let alone = match what {
                    Float::Add => Some(0x1e20_2800),
                    Float::Sub => Some(0x1e20_3800),
                    Float::Mul => Some(0x1e20_0800),
                    Float::Nmul => Some(0x1e20_8800),
                    Float::Div => Some(0x1e20_1800),
                    Float::MaxNum => Some(0x1e20_6800),
                    Float::MinNum => Some(0x1e20_7800),
                    _ => None,
                };
                if let Some(code) = alone {
                    self.out.put(two(code));
                    self.settle(double, d, VECTOR);
                    return true;
                }
                let old = self.scalar(double, d, 3);
                let once = match what {
                    Float::Fma => Some(0x1f00_0000),
                    Float::Fms => Some(0x1f00_8000),
                    Float::Fnma => Some(0x1f20_0000),
                    Float::Fnms => Some(0x1f20_8000),
                    _ => None,
                };
                if let Some(code) = once {
                    self.out.put(two(code) | old << 10);
                    self.settle(double, d, VECTOR);
                    return true;
                }
                let minus = matches!(what, Float::Mls | Float::Nmla);
                self.out
                    .put(two(if minus { 0x1e20_8800 } else { 0x1e20_0800 }));
                let mut first = old;
                if matches!(what, Float::Nmla | Float::Nmls) {
                    self.out.put(0x1e21_4000 | kind | old << 5 | (VECTOR + 3));
                    first = VECTOR + 3;
                }
                self.out
                    .put(0x1e20_2800 | kind | VECTOR << 16 | first << 5 | VECTOR);
                self.settle(double, d, VECTOR);
            }
            Op::FloatNumber(double, d, value) => {
                self.long_number(A, value);
                self.settle_reg(double, d, A);
            }
            Op::FloatSelect(when, double, d, n, m) => {
                let (n, m) = (self.scalar(double, n, 1), self.scalar(double, m, 2));
                let when = u32::from(when) << 12;
                self.out
                    .put(0x1e20_0c00 | kind(double) | m << 16 | when | n << 5 | VECTOR);
                self.settle(double, d, VECTOR);
            }
            Op::FloatResize(from_double, d, m) => {
                let m = self.scalar(from_double, m, 2);
                let code = if from_double {
                    0x1e62_4000
                } else {
                    0x1e22_c000
                };
                self.out.put(code | m << 5 | VECTOR);
                self.settle(!from_double, d, VECTOR);
            }
            Op::FloatHalf {
                to,
                top,
                double,
                d,
                m,
            } => {
                let single = if to { d } else { m };
                let (v, lane) = (
                    u32::from(single) >> 2,
                    (u32::from(single) & 3) * 2 + u32::from(top),
                );
                if to {
                    let m = self.scalar(double, m, 2);
                    let code = if double { 0x1e63_c000 } else { 0x1e23_c000 };
                    self.out.put(code | m << 5 | VECTOR);
                    self.out.lane(v, lane, VECTOR, 0, 1);
                } else {
                    self.out.lane_alone(VECTOR + 1, v, lane, 1);
                    let code = if double { 0x1ee2_c000 } else { 0x1ee2_4000 };
                    self.out.put(code | (VECTOR + 1) << 5 | VECTOR);
                    self.settle(double, d, VECTOR);
                }
            }
            Op::FloatToInt(signed, how, double, d, m) => {
                let mut m = self.scalar(double, m, 2);
                if how == 5 {
                    // As the program has asked for.
                    self.out
                        .put(0x1e27_c000 | kind(double) | m << 5 | (VECTOR + 2));
                    m = VECTOR + 2;
                }
                let way = match how {
                    0 => 0,
                    1 => 1 << 19,
                    2 => 2 << 19,
                    4 => 4 << 16,
                    _ => 3 << 19,
                };
                let unsigned = u32::from(!signed) << 16;
                self.out
                    .put(0x1e20_0000 | kind(double) | way | unsigned | m << 5 | A);
                self.settle_reg(false, d, A);
            }
            Op::IntToFloat(signed, double, d, m) => {
                let unsigned = u32::from(!signed);
                if double {
                    self.out
                        .lane_to(A, u32::from(m) >> 2, 2, u32::from(m) & 3, false);
                    self.out.put(0x1e62_0000 | unsigned << 16 | A << 5 | VECTOR);
                } else {
                    let m = self.scalar(false, m, 2);
                    self.out.put(0x5e21_d800 | unsigned << 29 | m << 5 | VECTOR);
                }
                self.settle(double, d, VECTOR);
            }
            Op::Fixed {
                to_float,
                signed,
                double,
                is_word,
                bits,
                d,
            } => {
                let v = self.scalar(double, d, 2);
                let unsigned = u32::from(!signed) << 16;
                let point = (64 - u32::from(bits)) << 10;
                if to_float {
                    match is_word {
                        true => self.out.lane_to(A, v, 2, 0, false),
                        false => self.out.lane_to(A, v, 1, 0, signed),
                    }
                    let code = match bits {
                        0 => 0x1e22_0000,
                        _ => 0x1e02_0000 | point,
                    };
                    self.out
                        .put(code | kind(double) | unsigned | A << 5 | VECTOR);
                    self.settle(double, d, VECTOR);
                    return true;
                }
                let code = match bits {
                    0 => 0x1e38_0000,
                    _ => 0x1e18_0000 | point,
                };
                self.out.put(code | kind(double) | unsigned | v << 5 | A);
                if !is_word {
                    // fmov s16, w16; and the nearest that fits in 16 bits, without noting it
                    const LIMIT: u32 = VECTOR + 1;
                    let regs = LIMIT << 16 | VECTOR << 5 | VECTOR;
                    self.out.put(0x1e27_0000 | A << 5 | VECTOR);
                    if signed {
                        self.out.put(0x4f03_c7e0 | LIMIT);
                        self.out.put(0x4ea0_6c00 | regs);
                        self.out.put(0x6f03_c7e0 | LIMIT);
                        self.out.put(0x4ea0_6400 | regs);
                    } else {
                        self.out.put(0x4f07_c7e0 | LIMIT);
                        self.out.put(0x6ea0_6c00 | regs);
                    }
                    self.out.lane_to(A, VECTOR, 1, 0, signed);
                }
                if signed && double {
                    self.out.put(0x9340_7c00 | A << 5 | A);
                }
                self.settle_reg(double, d, A);
            }
            Op::FloatMove(to, s, t) => {
                if t == PC {
                    return false;
                }
                match to {
                    true => self.settle_reg(false, s, x(t)),
                    false => {
                        self.out
                            .lane_to(x(t), u32::from(s) >> 2, 2, u32::from(s) & 3, false);
                    }
                }
            }
            Op::FloatMoveTwo {
                to,
                double,
                m,
                t,
                t2,
            } => {
                let first = if double { m * 2 } else { m };
                for (s, t) in [(u32::from(first), t), (u32::from(first) + 1, t2)] {
                    let (v, lane) = (s >> 2 & 15, s & 3);
                    match to {
                        true => self.out.lane_from(v, x(t), 2, lane),
                        false => self.out.lane_to(x(t), v, 2, lane, false),
                    }
                }
            }
            Op::PartFrom(size, signed, t, n, part) => {
                let (v, lane) = lane_of(size.log(), n, part);
                self.out
                    .lane_to(x(t), v, size.log(), lane, signed && size != Size::Word);
            }
            Op::PartTo(size, d, part, t) => {
                let (v, lane) = lane_of(size.log(), d, part);
                self.out.lane_from(v, x(t), size.log(), lane);
            }
            Op::DupReg(size, quad, d, t) => {
                let code = 0x4e00_0c00 | (1 << size.log()) << 16 | x(t) << 5;
                self.spread(code, quad, d);
            }
            Op::FloatLoad(double, d, to) => self.float_memory(i.at, true, double, d, to),
            Op::FloatStore(double, d, to) => self.float_memory(i.at, false, double, d, to),
            Op::FloatMany {
                writes,
                double,
                first,
                count,
                base,
                start,
                end,
            } => {
                let base = self.reg(base, i.at, E);
                let singles = if double { 2 } else { 1 };
                self.run(
                    writes,
                    u32::from(first) * singles,
                    u32::from(count) * singles,
                    base,
                    start,
                );
                if let Some(end) = end {
                    self.out
                        .with_number(Pair::Add, base, base, end.cast_unsigned(), B);
                }
            }
            _ => return false,
        }
        true
    }

    /// The same in all the parts. `code` is for 16 bytes, and has no result yet.
    fn spread(&mut self, code: u32, quad: bool, d: u8) {
        if quad {
            return self.out.put(code | u32::from(d) >> 1);
        }
        self.out.put(code | VECTOR);
        self.settle(true, d, VECTOR);
    }

    /// Singles one after another, as many at a time as there can be.
    fn run(&mut self, writes: bool, first: u32, count: u32, base: X, start: i32) {
        let (mut base, mut far) = (base, start);
        if start < -256 || start + (count * 4).cast_signed() > 240 {
            self.out
                .with_number(Pair::Add, A, base, start.cast_unsigned(), A);
            (base, far) = (A, 0);
        }
        let (mut at, end) = (first, first + count);
        while at < end {
            let left = end - at;
            let (v, lane) = (at >> 2, at & 3);
            let how = if writes { 0 } else { 1 << 22 };
            let size = if lane == 0 && left >= 4 {
                self.memory(0x3c80_0000 | how, 4, v, base, far);
                4
            } else if lane & 1 == 0 && left >= 2 {
                self.part(writes, v, lane / 2, 3, base, far);
                2
            } else {
                self.part(writes, v, lane, 2, base, far);
                1
            };
            at += size;
            far += (size * 4).cast_signed();
        }
    }

    /// A single or a double to its place, or from it.
    fn part(&mut self, writes: bool, v: u32, lane: u32, log: u32, base: X, far: i32) {
        let code = if log == 3 { 0xfc00_0000 } else { 0xbc00_0000 };
        if writes {
            let from = match lane {
                0 => v,
                _ => {
                    self.out.lane_alone(VECTOR, v, lane, log);
                    VECTOR
                }
            };
            return self.memory(code, log, from, base, far);
        }
        if far == 0 {
            // ld1 {v.d}[lane], [base]
            return self.lane_memory(false, v, lane, log, base);
        }
        self.memory(code | 1 << 22, log, VECTOR, base, far);
        self.out.lane(v, lane, VECTOR, 0, log);
    }

    /// One part of a vector, where the rest stays.
    fn lane_memory(&mut self, writes: bool, v: u32, lane: u32, log: u32, base: X) {
        let code = if writes { 0x0d00_0000 } else { 0x0d40_0000 };
        let which = match log {
            0 => (lane >> 3) << 30 | (lane & 7) << 10,
            1 => (lane >> 2) << 30 | (lane & 3) << 11 | 0x4000,
            2 => (lane >> 1) << 30 | (lane & 1) << 12 | 0x8000,
            _ => lane << 30 | 0x8400,
        };
        self.out.put(code | which | base << 5 | v);
    }

    fn float_memory(&mut self, at: u32, reads: bool, double: bool, d: u8, to: Place) {
        let (base, far) = self.address(to, at);
        let (log, each) = if double { (3, 1) } else { (2, 2) };
        let (v, lane) = (u32::from(d) >> each, u32::from(d) & ((1 << each) - 1));
        self.part(!reads, v, lane, log, base, far);
    }

    /// A double alone at the start of a vector.
    fn half(&mut self, n: u8, which: u32) -> u32 {
        self.scalar(true, n, which)
    }

    /// `v16` = a vector.
    fn copy(&mut self, d: u32, n: u32) {
        self.out.put(0x4ea0_1c00 | n << 16 | n << 5 | d);
    }

    fn vector(&mut self, i: &Instruction) -> bool {
        const WHOLE: u32 = 1 << 30;
        const ALONE: u32 = 5 << 28;
        let odd = |r: u8| r & 1 != 0;
        let v = |r: u8| u32::from(r) >> 1;
        match i.op {
            Op::Same(s) => {
                if s.quad {
                    if odd(s.d) || odd(s.n) || odd(s.m) {
                        self.trap(i.at, 4);
                        return true;
                    }
                    let regs = v(s.m) << 16 | v(s.n) << 5;
                    match s.first {
                        None => self.out.put(s.code | WHOLE | regs | v(s.d)),
                        Some(first) => {
                            self.out.put(first | WHOLE | regs | VECTOR);
                            self.out
                                .put(s.code | WHOLE | VECTOR << 16 | v(s.d) << 5 | v(s.d));
                        }
                    }
                    return true;
                }
                // The three in the same half: that half of the whole operation.
                let half = u32::from(s.d & 1);
                if s.is_apart && odd(s.d) == odd(s.n) && odd(s.d) == odd(s.m) {
                    let regs = WHOLE | v(s.m) << 16 | v(s.n) << 5;
                    if let Some(first) = s.first {
                        self.out.put(first | regs | VECTOR);
                        self.out
                            .put(s.code | WHOLE | VECTOR << 16 | v(s.d) << 5 | VECTOR);
                    } else {
                        if s.adds {
                            self.copy(VECTOR, v(s.d));
                        }
                        self.out.put(s.code | regs | VECTOR);
                    }
                    self.out.lane(v(s.d), half, VECTOR, half, 3);
                    return true;
                }
                let (n, m) = (self.half(s.n, 1), self.half(s.m, 2));
                // One of 64 bits alone is a number, and not a vector.
                let alone = if s.code >> 22 & 3 == 3 && s.code >> 11 & 31 != 3 {
                    ALONE
                } else {
                    0
                };
                let regs = alone | m << 16 | n << 5;
                if let Some(first) = s.first {
                    self.out.put(first | regs | VECTOR);
                    let d = self.half(s.d, 3);
                    self.out.put(s.code | VECTOR << 16 | d << 5 | VECTOR);
                } else {
                    if s.adds {
                        self.out.lane_alone(VECTOR, v(s.d), half, 3);
                    }
                    self.out.put(s.code | regs | VECTOR);
                }
                self.settle(true, s.d, VECTOR);
            }
            Op::ByPart {
                code,
                quad,
                wide,
                size,
                d,
                n,
                m,
                part,
            } => {
                let is_bad = quad && (odd(d) || odd(n)) || wide && odd(d);
                if is_bad {
                    self.trap(i.at, 4);
                    return true;
                }
                let lane = u32::from(part) + u32::from(m & 1) * (8 >> size);
                let which = match size {
                    1 => (lane >> 2) << 11 | (lane >> 1 & 1) << 21 | (lane & 1) << 20,
                    _ => (lane >> 1) << 11 | (lane & 1) << 21,
                };
                let which = which | v(m) << 16;
                let kind = code >> 12 & 15;
                if wide {
                    let whole = u32::from(n & 1) << 30;
                    self.out.put(code | whole | which | v(n) << 5 | v(d));
                    return true;
                }
                // The one of 64 bits rounds once, and this one twice.
                let twice = matches!(kind, 1 | 5);
                let adds = matches!(kind, 0 | 4);
                let first = if twice { 0x0f80_9000 } else { code };
                let then = if kind == 5 { 0x4ea0_d400 } else { 0x4e20_d400 };
                let into = if quad && !twice { v(d) } else { VECTOR };
                let is_noted = matches!(kind, 12 | 13);
                if quad || odd(d) == odd(n) && !is_noted {
                    if adds && !quad {
                        self.copy(VECTOR, v(d));
                    }
                    self.out.put(first | WHOLE | which | v(n) << 5 | into);
                    if twice {
                        let to = if quad { v(d) } else { VECTOR };
                        self.out.put(then | VECTOR << 16 | v(d) << 5 | to);
                    }
                    if !quad {
                        let half = u32::from(d & 1);
                        self.out.lane(v(d), half, VECTOR, half, 3);
                    }
                    return true;
                }
                let n = self.half(n, 1);
                if adds {
                    self.out.lane_alone(VECTOR, v(d), u32::from(d & 1), 3);
                }
                self.out.put(first | which | n << 5 | VECTOR);
                if twice {
                    let old = self.half(d, 3);
                    self.out.put(then | VECTOR << 16 | old << 5 | VECTOR);
                }
                self.settle(true, d, VECTOR);
            }
            Op::Wide {
                code, how, d, n, m, ..
            } => match how {
                Wide::Uses => {
                    if odd(n) || odd(m) {
                        self.trap(i.at, 4);
                        return true;
                    }
                    self.narrow(code | v(m) << 16 | v(n) << 5, d);
                }
                _ if odd(d) || how == Wide::First && odd(n) => self.trap(i.at, 4),
                Wide::First => {
                    let whole = u32::from(m & 1) << 30;
                    self.out.put(code | whole | v(m) << 16 | v(n) << 5 | v(d));
                }
                _ if odd(n) == odd(m) => {
                    let whole = u32::from(n & 1) << 30;
                    self.out.put(code | whole | v(m) << 16 | v(n) << 5 | v(d));
                }
                _ => {
                    let (n, m) = (self.half(n, 1), self.half(m, 2));
                    self.out.put(code | m << 16 | n << 5 | v(d));
                }
            },
            Op::VectorShift {
                code,
                quad,
                how,
                d,
                m,
            } => {
                let which = code >> 11 & 31;
                let adds = matches!(which, 2 | 6 | 8) || which == 10 && code >> 29 & 1 != 0;
                self.alone(i.at, code, quad, how, adds, d, m);
            }
            Op::One {
                code,
                quad,
                how,
                adds,
                d,
                m,
            } => self.alone(i.at, code, quad, how, adds, d, m),
            Op::Two(what, size, quad, d, m) => {
                if quad && (odd(d) || odd(m)) || size == 3 && what != Two::Swap {
                    self.trap(i.at, 4);
                    return true;
                }
                let (one, other) = match quad {
                    true => (v(d), v(m)),
                    false => (self.half(d, 1), self.half(m, 2)),
                };
                if what == Two::Swap {
                    self.copy(VECTOR, one);
                    self.copy(VECTOR + 3, other);
                } else {
                    let code = match what {
                        Two::Trn => 0x0e00_2800,
                        Two::Uzp => 0x0e00_1800,
                        _ => 0x0e00_3800,
                    };
                    let whole = u32::from(quad) << 30 | u32::from(size) << 22;
                    let regs = whole | other << 16 | one << 5;
                    self.out.put(code | regs | (VECTOR + 3));
                    self.out.put(code | 0x4000 | regs | VECTOR);
                }
                if quad {
                    self.copy(v(d), VECTOR + 3);
                    self.copy(v(m), VECTOR);
                } else {
                    self.settle(true, d, VECTOR + 3);
                    self.settle(true, m, VECTOR);
                }
            }
            Op::VectorNumber(put, quad, d, value) => {
                if quad && odd(d) {
                    self.trap(i.at, 4);
                    return true;
                }
                if value == 0 && put == Put::Whole {
                    // movi v.2d, #0
                    return match quad {
                        true => {
                            self.out.put(0x6f00_e400 | v(d));
                            true
                        }
                        false => {
                            self.settle_reg(true, d, ZERO);
                            true
                        }
                    };
                }
                self.long_number(A, value);
                match (put, quad) {
                    (Put::Whole, false) => self.settle_reg(true, d, A),
                    // dup v.2d, x16
                    (Put::Whole, true) => self.out.put(0x4e08_0c00 | A << 5 | v(d)),
                    _ => {
                        let code = match put {
                            Put::Or => 0x4ea0_1c00,
                            _ => 0x4e60_1c00,
                        };
                        self.out.put(0x4e08_0c00 | A << 5 | (VECTOR + 1));
                        self.out.put(code | (VECTOR + 1) << 16 | v(d) << 5 | VECTOR);
                        match quad {
                            true => self.copy(v(d), VECTOR),
                            false => {
                                let half = u32::from(d & 1);
                                self.out.lane(v(d), half, VECTOR, half, 3);
                            }
                        }
                    }
                }
            }
            Op::Ext(quad, d, n, m, first) => {
                if quad && (odd(d) || odd(n) || odd(m)) || !quad && first > 7 {
                    self.trap(i.at, 4);
                    return true;
                }
                let first = u32::from(first) << 11;
                if quad {
                    self.out
                        .put(0x6e00_0000 | v(m) << 16 | first | v(n) << 5 | v(d));
                } else {
                    let (n, m) = (self.half(n, 1), self.half(m, 2));
                    self.out
                        .put(0x2e00_0000 | m << 16 | first | n << 5 | VECTOR);
                    self.settle(true, d, VECTOR);
                }
            }
            Op::Lookup(keeps, count, d, n, m) => {
                if u32::from(n) + u32::from(count) > 32 {
                    self.trap(i.at, 4);
                    return true;
                }
                // The table, in vectors of here that go one after another, with zeros at the end.
                self.out.put(0x6f00_e400 | (VECTOR + 5));
                for i in 0..count {
                    let (from, to) = (n + i, VECTOR + 4 + u32::from(i) / 2);
                    let (from, lane) = (v(from), u32::from(from & 1));
                    match i & 1 {
                        0 => self.out.lane_alone(to, from, lane, 3),
                        _ => self.out.lane(to, 1, from, lane, 3),
                    }
                }
                let mut m = self.half(m, 2);
                let two = u32::from(count > 2) << 13;
                let regs = |m: u32| two | m << 16 | (VECTOR + 4) << 5 | VECTOR;
                if keeps {
                    if count & 1 != 0 {
                        // Those over the last one would find zeros, and what was there has to stay.
                        self.out.number(A, u32::from(count) * 8);
                        // dup v19.8b, w16; cmhs v19.8b, m, v19; orr v18, m, v19
                        self.out.put(0x0e01_0c00 | A << 5 | (VECTOR + 3));
                        self.out
                            .put(0x2e20_3c00 | (VECTOR + 3) << 16 | m << 5 | (VECTOR + 3));
                        self.out
                            .put(0x0ea0_1c00 | (VECTOR + 3) << 16 | m << 5 | (VECTOR + 2));
                        m = VECTOR + 2;
                    }
                    self.out.lane_alone(VECTOR, v(d), u32::from(d & 1), 3);
                    self.out.put(0x0e00_1000 | regs(m));
                } else {
                    self.out.put(0x0e00_0000 | regs(m));
                }
                self.settle(true, d, VECTOR);
            }
            Op::DupPart(size, part, quad, d, m) => {
                if quad && odd(d) {
                    self.trap(i.at, 4);
                    return true;
                }
                let (from, lane) = lane_of(size.log(), m, part);
                let which = (lane * 2 + 1) << size.log();
                self.spread(0x4e00_0400 | which << 16 | from << 5, quad, d);
            }
            Op::VectorMemory(memory) => self.vector_memory(memory),
            _ => return false,
        }
        true
    }

    /// A result half as wide.
    fn narrow(&mut self, code: u32, d: u8) {
        if d & 1 != 0 {
            // The one for the second half does not touch the first.
            return self.out.put(code | 1 << 30 | u32::from(d) >> 1);
        }
        self.out.put(code | VECTOR);
        self.settle(true, d, VECTOR);
    }

    /// From one vector to another.
    #[allow(
        clippy::too_many_arguments,
        reason = "all of them are of the instruction"
    )]
    fn alone(&mut self, at: u32, code: u32, quad: bool, how: Wide, adds: bool, d: u8, m: u8) {
        const WHOLE: u32 = 1 << 30;
        let v = |r: u8| u32::from(r) >> 1;
        let (odd_d, odd_m) = (d & 1 != 0, m & 1 != 0);
        match how {
            Wide::Uses if odd_m => self.trap(at, 4),
            Wide::Uses => self.narrow(code | v(m) << 5, d),
            Wide::Result if odd_d => self.trap(at, 4),
            Wide::Result => {
                let whole = u32::from(m & 1) << 30;
                self.out.put(code | whole | v(m) << 5 | v(d));
            }
            _ if quad && (odd_d || odd_m) => self.trap(at, 4),
            _ if quad => self.out.put(code | WHOLE | v(m) << 5 | v(d)),
            // The other half would tell that it does not fit.
            _ if odd_d == odd_m && !saturates(code) => {
                if adds {
                    self.copy(VECTOR, v(d));
                }
                self.out.put(code | WHOLE | v(m) << 5 | VECTOR);
                let half = u32::from(d & 1);
                self.out.lane(v(d), half, VECTOR, half, 3);
            }
            _ => {
                let m = self.half(m, 2);
                if adds {
                    self.out.lane_alone(VECTOR, v(d), u32::from(d & 1), 3);
                }
                // One of 64 bits alone is a number, and not a vector.
                let is_shift = code >> 24 & 15 == 15;
                let alone = if is_shift && code >> 22 & 1 != 0 {
                    5 << 28
                } else {
                    0
                };
                self.out.put(code | alone | m << 5 | VECTOR);
                self.settle(true, d, VECTOR);
            }
        }
    }

    fn vector_memory(&mut self, m: VectorMemory) {
        let base: X = m.base.into();
        let (first, each, step) = (u32::from(m.first), u32::from(m.each), u32::from(m.step));
        let log = u32::from(m.size);
        let total = match m.what {
            What::Whole(times) => {
                let times = u32::from(times);
                if each == 1 {
                    self.run(m.writes, first * 2, times * 2, base, 0);
                } else {
                    self.woven(&m, times);
                }
                each * times * 8
            }
            What::One(part) => {
                for i in 0..each {
                    let from = self.after(base, i << log);
                    let (v, lane) = lane_of(log, (first + i * step) as u8, part);
                    self.lane_memory(m.writes, v, lane, log, from);
                }
                each << log
            }
            What::All(two) => {
                for i in 0..each {
                    let from = self.after(base, i << log);
                    // ld1r {v16.8b}, [from]
                    self.out.put(0x0d40_c000 | log << 10 | from << 5 | VECTOR);
                    let d = (first + i * step) as u8;
                    self.settle(true, d, VECTOR);
                    if two {
                        self.settle(true, d + 1, VECTOR);
                    }
                }
                each << log
            }
        };
        match m.adds {
            PC => {}
            SP => self.out.with_number(Pair::Add, base, base, total, B),
            by => self.out.simple(Pair::Add, base, base, by.into()),
        }
    }

    /// A register with an address so many bytes after another.
    fn after(&mut self, base: X, far: u32) -> X {
        if far == 0 {
            return base;
        }
        self.out.with_number(Pair::Add, A, base, far, B);
        A
    }

    /// Several registers whose parts are one after another in memory.
    fn woven(&mut self, m: &VectorMemory, times: u32) {
        const FIRST: u32 = VECTOR + 4;
        let base: X = m.base.into();
        let (first, each, step) = (u32::from(m.first), u32::from(m.each), u32::from(m.step));
        let kind = match each {
            2 => 0x8000,
            3 => 0x4000,
            _ => 0,
        };
        let reads = u32::from(!m.writes) << 22;
        let code = 0x0c00_0000 | kind | reads | u32::from(m.size) << 10;
        if times == 2 && first & 1 == 0 && step == 2 {
            // The whole vectors, as they are.
            return self.out.put(code | 1 << 30 | base << 5 | first >> 1);
        }
        for time in 0..times {
            let from = self.after(base, time * each * 8);
            let which = |i: u32| (first + time + i * step) as u8;
            if m.writes {
                for i in 0..each {
                    let d = which(i);
                    let lane = u32::from(d & 1);
                    self.out.lane_alone(FIRST + i, u32::from(d) >> 1, lane, 3);
                }
            }
            self.out.put(code | from << 5 | FIRST);
            if !m.writes {
                for i in 0..each {
                    self.settle(true, which(i), FIRST + i);
                }
            }
        }
    }
}

/// Whether an instruction with only one vector notes that something does not fit.
fn saturates(code: u32) -> bool {
    match code >> 24 & 15 {
        15 => matches!(code >> 11 & 31, 12..=15),
        _ => code >> 12 & 31 == 7,
    }
}

/// The vector and the part of it where a part of a double is.
fn lane_of(log: u32, d: u8, part: u8) -> (u32, u32) {
    (
        u32::from(d) >> 1,
        u32::from(part) + u32::from(d & 1) * (8 >> log),
    )
}
