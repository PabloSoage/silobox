//! Reads the instructions of 32 bits: those of 4 bytes, and those of Thumb, of 2 or 4.

use crate::op::*;

/// Some bits of a number, from one on.
pub fn bits(w: u32, first: u32, count: u32) -> u32 {
    w >> first & ((1 << count) - 1)
}

fn has(w: u32, bit: u32) -> bool {
    w >> bit & 1 != 0
}

fn reg(w: u32, first: u32) -> Reg {
    bits(w, first, 4) as Reg
}

/// A number with a sign, of so many bits.
fn signed(value: u32, size: u32) -> i32 {
    (value << (32 - size)).cast_signed() >> (32 - size)
}

const SHIFTS: [Shift; 4] = [Shift::Lsl, Shift::Lsr, Shift::Asr, Shift::Ror];
const ALL: [Alu; 16] = [
    Alu::And,
    Alu::Eor,
    Alu::Sub,
    Alu::Rsb,
    Alu::Add,
    Alu::Adc,
    Alu::Sbc,
    Alu::Rsc,
    Alu::Tst,
    Alu::Teq,
    Alu::Cmp,
    Alu::Cmn,
    Alu::Orr,
    Alu::Mov,
    Alu::Bic,
    Alu::Mvn,
];

/// A register moved by a number, as instructions have it: zero is something else in some.
fn moved(m: Reg, kind: u32, count: u32) -> Value {
    match (SHIFTS[kind as usize & 3], count) {
        (Shift::Lsr | Shift::Asr, 0) => Value::Reg(m, SHIFTS[kind as usize & 3], 32),
        (Shift::Ror, 0) => Value::Rrx(m),
        (shift, count) => Value::Reg(m, shift, count as u8),
    }
}

fn plain(m: Reg) -> Value {
    Value::Reg(m, Shift::Lsl, 0)
}

fn number(value: u32) -> Value {
    Value::Number(value, None)
}

fn place(base: Reg, offset: i32) -> Place {
    Place {
        base,
        offset: Offset::Number(offset),
        before: true,
        keeps: false,
    }
}

/// With a sign, if it is true.
fn towards(up: bool, value: u32) -> i32 {
    if up {
        value.cast_signed()
    } else {
        -value.cast_signed()
    }
}

const SIZES: [Size; 4] = [Size::Byte, Size::Half, Size::Word, Size::Double];

/// One of 4 bytes that is not of Thumb.
pub fn wide(at: u32, w: u32) -> Instruction {
    let when = (w >> 28) as u8;
    let (when, op) = match when {
        15 => (ALWAYS, always(at, w)),
        _ => match usual(at, w) {
            // Processors do not even look at the condition.
            Op::Bad => (ALWAYS, Op::Bad),
            op => (when, op),
        },
    };
    Instruction {
        at,
        size: 4,
        when,
        op,
    }
}

/// Those that have no condition.
fn always(at: u32, w: u32) -> Op {
    match bits(w, 24, 4) {
        0b1010 | 0b1011 => {
            let far = signed(bits(w, 0, 24), 24) * 4 + (bits(w, 24, 1) * 2).cast_signed();
            Op::Call(at.wrapping_add(8).wrapping_add_signed(far) | 1)
        }
        0b0010 | 0b0011 => vector(w),
        0b0100 if !has(w, 20) => vector_memory(w),
        0b0100 | 0b0101 | 0b0110 | 0b0111 if w & 0xffff_ff00 == 0xf57f_f000 => {
            match bits(w, 4, 4) {
                1 => Op::Clear,
                4 | 5 => Op::Barrier(false),
                6 => Op::Barrier(true),
                _ => Op::Bad,
            }
        }
        // It may be needed soon.
        0b0101 | 0b0111 if bits(w, 20, 2) == 1 => Op::Nothing,
        0b0100 | 0b0110 if bits(w, 20, 3) == 5 => Op::Nothing,
        0b1110 if bits(w, 9, 3) == 5 => float(w, true),
        // `cps`, which does nothing for a program.
        0b0001 if w & 0x0ff1_0020 == 0x0100_0000 => Op::Nothing,
        _ => Op::Bad,
    }
}

fn usual(at: u32, w: u32) -> Op {
    let is_misc = bits(w, 23, 2) == 2 && !has(w, 20);
    match bits(w, 25, 3) {
        0 if has(w, 7) && has(w, 4) => match bits(w, 5, 2) {
            0 => products(w),
            _ => halves(w),
        },
        0 if is_misc => misc(w),
        0 => {
            let (kind, m) = (bits(w, 5, 2), reg(w, 0));
            let value = match has(w, 4) {
                true => Value::ByReg(m, SHIFTS[kind as usize], reg(w, 8)),
                false => moved(m, kind, bits(w, 7, 5)),
            };
            data(w, value)
        }
        1 if is_misc => match bits(w, 21, 2) {
            0 => Op::Data(
                Alu::Mov,
                false,
                reg(w, 12),
                0,
                number(bits(w, 16, 4) << 12 | bits(w, 0, 12)),
            ),
            2 => Op::MovTop(reg(w, 12), (bits(w, 16, 4) << 12 | bits(w, 0, 12)) as u16),
            1 if bits(w, 16, 4) == 0 => match bits(w, 0, 8) {
                1 => Op::Yield,
                _ => Op::Nothing,
            },
            1 => Op::Msr(has(w, 19), has(w, 18), turned(w)),
            _ => Op::Bad,
        },
        1 => data(w, turned(w)),
        3 if has(w, 4) => media(w),
        2 | 3 => {
            let offset = match has(w, 25) {
                false => Offset::Number(towards(has(w, 23), bits(w, 0, 12))),
                true => Offset::Reg(moved(reg(w, 0), bits(w, 5, 2), bits(w, 7, 5)), !has(w, 23)),
            };
            let place = Place {
                base: reg(w, 16),
                offset,
                before: has(w, 24),
                keeps: !has(w, 24) || has(w, 21),
            };
            let size = if has(w, 22) { Size::Byte } else { Size::Word };
            match has(w, 20) {
                true => Op::Load(size, false, reg(w, 12), place),
                false => Op::Store(size, reg(w, 12), place),
            }
        }
        4 if has(w, 22) => Op::Bad,
        4 => {
            let many = Many {
                base: reg(w, 16),
                list: bits(w, 0, 16) as u16,
                up: has(w, 23),
                before: has(w, 24),
                keeps: has(w, 21),
            };
            match has(w, 20) {
                _ if many.list == 0 => Op::Bad,
                true => Op::LoadMany(many),
                false => Op::StoreMany(many),
            }
        }
        5 => {
            let to = at
                .wrapping_add(8)
                .wrapping_add_signed(signed(bits(w, 0, 24), 24) * 4);
            if has(w, 24) {
                Op::Call(to)
            } else {
                Op::Jump(to)
            }
        }
        _ if bits(w, 24, 4) == 15 => Op::System(bits(w, 0, 24)),
        _ => others(w),
    }
}

/// A number of 8 bits, turned.
fn turned(w: u32) -> Value {
    let count = bits(w, 8, 4) * 2;
    let value = bits(w, 0, 8).rotate_right(count);
    Value::Number(value, (count != 0).then_some(value >> 31 != 0))
}

fn data(w: u32, value: Value) -> Op {
    let what = ALL[bits(w, 21, 4) as usize];
    Op::Data(what, has(w, 20), reg(w, 12), reg(w, 16), value)
}

/// Products, and what is done with nobody else.
fn products(w: u32) -> Op {
    let (d, a, s, m) = (reg(w, 16), reg(w, 12), reg(w, 8), reg(w, 0));
    let flags = has(w, 20);
    if !has(w, 24) {
        return match bits(w, 21, 3) {
            0 | 1 | 3 => Op::Mul {
                flags,
                d,
                n: m,
                m: s,
                a: has(w, 21).then_some(a),
                minus: has(w, 22),
            },
            2 => Op::Umaal(a, d, m, s),
            4..=7 => Op::MulLong {
                flags,
                signed: has(w, 22),
                adds: has(w, 21),
                low: a,
                high: d,
                n: m,
                m: s,
            },
            _ => Op::Bad,
        };
    }
    let (n, t) = (reg(w, 16), reg(w, 12));
    if !has(w, 23) {
        return match bits(w, 20, 2) {
            0 => Op::Swap(has(w, 22), t, m, n),
            _ => Op::Bad,
        };
    }
    let size = [Size::Word, Size::Double, Size::Byte, Size::Half][bits(w, 21, 2) as usize];
    // Whether its order counts, and whether it needs that nobody else has written.
    let (is_ordered, is_alone) = (!has(w, 8), has(w, 9));
    match (flags, is_alone) {
        (true, false) => Op::LoadFirst(size, t, n),
        (false, false) => Op::StoreLast(size, m, n),
        (true, true) => Op::LoadAlone(size, is_ordered, t, (t + 1) & 15, n, 0),
        (false, true) => Op::StoreAlone(size, is_ordered, t, m, (m + 1) & 15, n, 0),
    }
}

/// To memory and back, halves and pairs.
fn halves(w: u32) -> Op {
    let offset = match has(w, 22) {
        true => Offset::Number(towards(has(w, 23), bits(w, 8, 4) << 4 | bits(w, 0, 4))),
        false => Offset::Reg(plain(reg(w, 0)), !has(w, 23)),
    };
    let place = Place {
        base: reg(w, 16),
        offset,
        before: has(w, 24),
        keeps: !has(w, 24) || has(w, 21),
    };
    let t = reg(w, 12);
    match (has(w, 20), bits(w, 5, 2)) {
        (true, 1) => Op::Load(Size::Half, false, t, place),
        (true, 2) => Op::Load(Size::Byte, true, t, place),
        (true, _) => Op::Load(Size::Half, true, t, place),
        (false, 1) => Op::Store(Size::Half, t, place),
        (false, _) if t & 1 != 0 || t == 14 => Op::Bad,
        (false, 2) => Op::LoadTwo(t, t + 1, place),
        (false, _) => Op::StoreTwo(t, t + 1, place),
    }
}

fn misc(w: u32) -> Op {
    let (d, n, m) = (reg(w, 12), reg(w, 16), reg(w, 0));
    let which = bits(w, 21, 2);
    if has(w, 7) {
        let (d, a, s) = (reg(w, 16), reg(w, 12), reg(w, 8));
        let halves = Times::Halves(has(w, 5), has(w, 6));
        return match which {
            0 => Op::MulPart(halves, d, m, s, Some(a)),
            1 if has(w, 5) => Op::MulPart(Times::WordHalf(has(w, 6)), d, m, s, None),
            1 => Op::MulPart(Times::WordHalf(has(w, 6)), d, m, s, Some(a)),
            2 => Op::MulPartLong(halves, a, d, m, s),
            _ => Op::MulPart(halves, d, m, s, None),
        };
    }
    match (bits(w, 4, 3), which) {
        (0, 0) => Op::Mrs(d),
        (0, 1) => Op::Msr(has(w, 19), has(w, 18), plain(m)),
        // The second one is for a processor of Java that nobody has.
        (1 | 2, 1) => Op::JumpTo(m, false),
        (1, 3) => Op::Clz(d, m),
        (3, 1) => Op::JumpTo(m, true),
        (5, _) => Op::Qadd {
            d,
            m,
            n,
            minus: has(w, 21),
            doubles: has(w, 22),
        },
        (7, 1) => Op::Break,
        _ => Op::Bad,
    }
}

const PARTS: [Option<Parts>; 8] = [
    Some(Parts::Add16),
    Some(Parts::Asx),
    Some(Parts::Sax),
    Some(Parts::Sub16),
    Some(Parts::Add8),
    None,
    None,
    Some(Parts::Sub8),
];

fn media(w: u32) -> Op {
    let (d, n, m) = (reg(w, 12), reg(w, 16), reg(w, 0));
    let kind = bits(w, 5, 3);
    let over = |which| match which {
        1 => Some(Over::Wraps),
        2 => Some(Over::Stays),
        3 => Some(Over::Halves),
        _ => None,
    };
    match bits(w, 20, 5) {
        which @ 0..=7 => match (over(which & 3), PARTS[kind as usize]) {
            (Some(over), Some(parts)) => Op::Parallel(parts, which < 4, over, d, n, m),
            _ => Op::Bad,
        },
        8 if kind & 1 == 0 => Op::Pkh(has(w, 6), d, n, moved(m, bits(w, 5, 2), bits(w, 7, 5))),
        8 if kind == 5 => Op::Sel(d, n, m),
        10 if kind == 1 => Op::Sat16(true, d, bits(w, 16, 4) as u8 + 1, m),
        14 if kind == 1 => Op::Sat16(false, d, bits(w, 16, 4) as u8, m),
        10 | 11 if kind & 1 == 0 => Op::Sat(
            true,
            d,
            bits(w, 16, 5) as u8 + 1,
            moved(m, bits(w, 5, 2), bits(w, 7, 5)),
        ),
        14 | 15 if kind & 1 == 0 => Op::Sat(
            false,
            d,
            bits(w, 16, 5) as u8,
            moved(m, bits(w, 5, 2), bits(w, 7, 5)),
        ),
        which @ (8 | 10 | 11 | 12 | 14 | 15) if kind == 3 => Op::Extend {
            signed: which < 12,
            size: if which & 1 != 0 {
                Size::Half
            } else {
                Size::Byte
            },
            two: which & 3 == 0,
            d,
            n: (n != 15).then_some(n),
            m,
            turn: bits(w, 10, 2) as u8 * 8,
        },
        11 if kind == 1 => Op::Rev(d, m),
        11 if kind == 5 => Op::Rev16(d, m),
        15 if kind == 1 => Op::Rbit(d, m),
        15 if kind == 5 => Op::Revsh(d, m),
        which @ (16 | 17 | 19 | 20 | 21 | 24) => {
            let (d, a, s) = (reg(w, 16), reg(w, 12), reg(w, 8));
            let added = (a != 15).then_some(a);
            match (which, kind) {
                (16, 0..=3) => Op::MulPart(Times::Dual(has(w, 5), has(w, 6)), d, m, s, added),
                (17, 0) => Op::Div(true, d, m, s),
                (19, 0) => Op::Div(false, d, m, s),
                (20, 0..=3) => Op::MulPartLong(Times::Dual(has(w, 5), has(w, 6)), a, d, m, s),
                (21, 0 | 1) => Op::MulPart(Times::High(has(w, 5), false), d, m, s, added),
                (21, 6 | 7) if a != 15 => {
                    Op::MulPart(Times::High(has(w, 5), true), d, m, s, Some(a))
                }
                (24, 0) => Op::Usad(d, m, s, added),
                _ => Op::Bad,
            }
        }
        which @ (26 | 27 | 30 | 31) if kind & 3 == 2 => Op::Bfx(
            which < 28,
            d,
            m,
            bits(w, 7, 5) as u8,
            bits(w, 16, 5) as u8 + 1,
        ),
        28 | 29 if kind & 3 == 0 => {
            let (first, last) = (bits(w, 7, 5), bits(w, 16, 5));
            match last.checked_sub(first) {
                Some(more) => Op::Bfi(d, (m != 15).then_some(m), first as u8, more as u8 + 1),
                None => Op::Bad,
            }
        }
        _ => Op::Bad,
    }
}

/// Those that were for other processors, beside the main one.
fn others(w: u32) -> Op {
    match bits(w, 8, 4) {
        10 | 11 => float(w, false),
        15 if bits(w, 24, 4) == 14 && has(w, 4) => {
            let t = reg(w, 12);
            let which = (bits(w, 21, 3), bits(w, 16, 4), bits(w, 0, 4), bits(w, 5, 3));
            match (has(w, 20), which) {
                (true, (0, 13, 0, 3)) => Op::Tls(false, t),
                (true, (0, 13, 0, 2)) => Op::Tls(true, t),
                (false, (0, 13, 0, 2)) => Op::SetTls(t),
                (false, (0, 7, 10, 4 | 5)) => Op::Barrier(false),
                (false, (0, 7, 5, 4)) => Op::Barrier(true),
                _ => Op::Bad,
            }
        }
        _ => Op::Bad,
    }
}

/// A register of floating point numbers: where most of its number is, and where the rest.
fn float_reg(w: u32, first: u32, other: u32, double: bool) -> u8 {
    let (many, one) = (bits(w, first, 4), bits(w, other, 1));
    (if double {
        one << 4 | many
    } else {
        many << 1 | one
    }) as u8
}

/// The number of 8 bits of an instruction, as a float.
fn expand(value: u32, double: bool) -> u64 {
    let (sign, exponent, rest) = (value >> 7, bits(value, 4, 3), u64::from(bits(value, 0, 4)));
    let sign = u64::from(sign);
    let (low, high) = (u64::from(exponent & 3), exponent >> 2 != 0);
    if double {
        let exponent = if high { 0x3fc } else { 0x400 } | low;
        sign << 63 | exponent << 52 | rest << 48
    } else {
        let exponent = if high { 0x7c } else { 0x80 } | low;
        sign << 31 | exponent << 23 | rest << 19
    }
}

fn float(w: u32, is_always: bool) -> Op {
    let double = has(w, 8);
    let d = float_reg(w, 12, 22, double);
    let n = float_reg(w, 16, 7, double);
    let m = float_reg(w, 0, 5, double);
    let one = |what, m| Op::Float(what, double, d, 0, m);
    if is_always {
        // The newest ones.
        let rounds = [4, 0, 1, 2];
        return match (has(w, 23), bits(w, 20, 2), has(w, 6)) {
            _ if has(w, 4) => Op::Bad,
            (false, when, false) => Op::FloatSelect([0, 6, 10, 12][when as usize], double, d, n, m),
            (true, 0, false) => Op::Float(Float::MaxNum, double, d, n, m),
            (true, 0, true) => Op::Float(Float::MinNum, double, d, n, m),
            (true, 3, true) => {
                let how = rounds[bits(w, 16, 2) as usize];
                match bits(w, 18, 2) {
                    2 if !has(w, 7) => one(Float::Round(how), m),
                    3 => {
                        let d = float_reg(w, 12, 22, false);
                        Op::FloatToInt(has(w, 7), how, double, d, m)
                    }
                    _ => Op::Bad,
                }
            }
            _ => Op::Bad,
        };
    }
    if bits(w, 24, 4) != 14 {
        return float_memory(w);
    }
    if has(w, 4) {
        return float_move(w);
    }
    let two = |what| Op::Float(what, double, d, n, m);
    let single = float_reg(w, 12, 22, false);
    match (has(w, 23), bits(w, 20, 2), has(w, 6)) {
        (false, 0, false) => two(Float::Mla),
        (false, 0, true) => two(Float::Mls),
        (false, 1, false) => two(Float::Nmls),
        (false, 1, true) => two(Float::Nmla),
        (false, 2, false) => two(Float::Mul),
        (false, 2, true) => two(Float::Nmul),
        (false, _, false) => two(Float::Add),
        (false, _, true) => two(Float::Sub),
        (true, 0, false) => two(Float::Div),
        (true, 1, false) => two(Float::Fnms),
        (true, 1, true) => two(Float::Fnma),
        (true, 2, false) => two(Float::Fma),
        (true, 2, true) => two(Float::Fms),
        (true, 3, false) => Op::FloatNumber(
            double,
            d,
            expand(bits(w, 16, 4) << 4 | bits(w, 0, 4), double),
        ),
        (true, 3, true) => match (bits(w, 16, 4), has(w, 7)) {
            (0, false) => one(Float::Mov, m),
            (0, true) => one(Float::Abs, m),
            (1, false) => one(Float::Neg, m),
            (1, true) => one(Float::Sqrt, m),
            (which @ (2 | 3), top) => {
                let to = which == 3;
                Op::FloatHalf {
                    to,
                    top,
                    double,
                    d: if to { single } else { d },
                    m: if to { m } else { float_reg(w, 0, 5, false) },
                }
            }
            (4, says) => Op::FloatCompare(double, says, d, Some(m)),
            (5, says) => Op::FloatCompare(double, says, d, None),
            (6, false) => one(Float::Round(5), m),
            (6, true) => one(Float::Round(3), m),
            (7, false) => one(Float::Round(6), m),
            (7, true) => {
                // The other size is the one of the result.
                Op::FloatResize(double, float_reg(w, 12, 22, !double), m)
            }
            (8, signed) => Op::IntToFloat(signed, double, d, float_reg(w, 0, 5, false)),
            (12 | 13, to_zero) => {
                let how = if to_zero { 3 } else { 5 };
                Op::FloatToInt(has(w, 16), how, double, single, m)
            }
            (which @ (10 | 11 | 14 | 15), is_word) => {
                let size: u8 = if is_word { 32 } else { 16 };
                let less = bits(w, 0, 4) << 1 | bits(w, 5, 1);
                match size.checked_sub(less as u8) {
                    Some(bits) => Op::Fixed {
                        to_float: which < 12,
                        signed: which & 1 == 0,
                        double,
                        is_word,
                        bits,
                        d,
                    },
                    None => Op::Bad,
                }
            }
            _ => Op::Bad,
        },
        _ => Op::Bad,
    }
}

/// Between registers of both kinds.
fn float_move(w: u32) -> Op {
    let t = reg(w, 12);
    let from = has(w, 20);
    if !has(w, 8) {
        let which = reg(w, 16);
        return match (bits(w, 21, 3), from) {
            (0, _) => Op::FloatMove(!from, float_reg(w, 16, 7, false), t),
            (7, true) if which == 1 && t == 15 => Op::FloatFlags,
            (7, true) if which == 1 => Op::GetControl(t),
            (7, true) => Op::GetFloatName(t, which),
            (7, false) if which == 1 => Op::SetControl(t),
            (7, false) => Op::Nothing,
            _ => Op::Bad,
        };
    }
    let d = float_reg(w, 16, 7, true);
    let which = bits(w, 21, 2) << 2 | bits(w, 5, 2);
    let (size, part) = match which {
        8.. => (Size::Byte, which & 7),
        _ if which & 1 != 0 => (Size::Half, which >> 1),
        _ if which & 2 != 0 => return Op::Bad,
        _ => (Size::Word, which >> 2),
    };
    match (from, has(w, 23)) {
        (true, true) if size == Size::Word => Op::Bad,
        (true, zero) => Op::PartFrom(size, !zero, t, d, part as u8),
        (false, false) => Op::PartTo(size, d, part as u8, t),
        (false, true) => {
            let size = match (has(w, 22), has(w, 5)) {
                (true, true) => return Op::Bad,
                (true, _) => Size::Byte,
                (_, true) => Size::Half,
                _ => Size::Word,
            };
            match has(w, 21) && d & 1 != 0 {
                true => Op::Bad,
                false => Op::DupReg(size, has(w, 21), d, t),
            }
        }
    }
}

fn float_memory(w: u32) -> Op {
    let double = has(w, 8);
    let d = float_reg(w, 12, 22, double);
    let (base, size) = (reg(w, 16), bits(w, 0, 8));
    let (before, up, keeps, reads) = (has(w, 24), has(w, 23), has(w, 21), has(w, 20));
    if bits(w, 21, 4) == 2 {
        let m = float_reg(w, 0, 5, double);
        let is_right = bits(w, 6, 2) == 0 && has(w, 4);
        return match is_right {
            true => Op::FloatMoveTwo {
                to: !reads,
                double,
                m,
                t: reg(w, 12),
                t2: base,
            },
            false => Op::Bad,
        };
    }
    if before && !keeps {
        let place = place(base, towards(up, size * 4));
        return match reads {
            true => Op::FloatLoad(double, d, place),
            false => Op::FloatStore(double, d, place),
        };
    }
    let count = if double { size / 2 } else { size };
    let end = towards(up, size * 4);
    let is_right = before != up && count > 0 && u32::from(d) + count <= 32;
    if !is_right || before && !keeps {
        return Op::Bad;
    }
    Op::FloatMany {
        writes: !reads,
        double,
        first: d,
        count: count as u8,
        base,
        start: if up { 0 } else { end },
        end: keeps.then_some(end),
    }
}

const SAME: u32 = 0x0e20_0400;
const OTHER: u32 = 1 << 29;

/// Vectors, written as those that are not of Thumb.
fn vector(w: u32) -> Op {
    let quad = has(w, 6);
    let d = float_reg(w, 12, 22, true);
    let n = float_reg(w, 16, 7, true);
    let m = float_reg(w, 0, 5, true);
    let (unsigned, size) = (has(w, 24), bits(w, 20, 2));
    let mark = if unsigned { OTHER } else { 0 };
    let kind = bits(w, 8, 4);
    if !has(w, 23) {
        return same(w, quad, [d, n, m]);
    }
    if has(w, 4) {
        if bits(w, 19, 3) == 0 && !has(w, 7) {
            return vector_number(w, quad, d);
        }
        return vector_shift(w, quad, d, m);
    }
    if size == 3 {
        return match (unsigned, has(w, 11), has(w, 10)) {
            (false, ..) => Op::Ext(quad, d, n, m, kind as u8),
            (true, false, _) => one(w, quad, d, m),
            (true, true, false) => Op::Lookup(has(w, 6), bits(w, 8, 2) as u8 + 1, d, n, m),
            (true, true, true) if bits(w, 7, 3) == 0 => {
                let which = bits(w, 16, 4);
                let log = which.trailing_zeros();
                match log {
                    0..=2 => {
                        Op::DupPart(SIZES[log as usize], (which >> (log + 1)) as u8, quad, d, m)
                    }
                    _ => Op::Bad,
                }
            }
            _ => Op::Bad,
        };
    }
    if !quad {
        let how = match kind {
            0 | 2 | 5 | 7..=14 => Wide::Result,
            1 | 3 => Wide::First,
            4 | 6 => Wide::Uses,
            _ => return Op::Bad,
        };
        return Op::Wide {
            code: 0x0e20_0000 | mark | size << 22 | kind << 12,
            size: size as u8,
            how,
            d,
            n,
            m,
        };
    }
    // By a part. There, what tells both signs is what tells the size here.
    let (m, part) = match size {
        1 => (bits(w, 0, 3), bits(w, 5, 1) << 1 | bits(w, 3, 1)),
        2 => (bits(w, 0, 4), bits(w, 5, 1)),
        _ => return Op::Bad,
    };
    let by = |which: u32, mark: u32, wide: bool| Op::ByPart {
        code: 0x0f00_0000 | mark | size << 22 | which << 12,
        quad: unsigned && !wide,
        wide,
        size: size as u8,
        d,
        n,
        m: m as u8,
        part: part as u8,
    };
    match kind {
        0 | 4 => by(kind, OTHER, false),
        1 | 5 | 9 if size == 2 => by(kind, 0, false),
        2 | 6 | 10 => by(kind, mark, true),
        3 | 7 | 11 if !unsigned => by(kind, 0, true),
        8 | 12 | 13 => by(kind, 0, false),
        _ => Op::Bad,
    }
}

fn same(w: u32, quad: bool, [d, n, m]: [u8; 3]) -> Op {
    let (unsigned, size, kind, more) = (has(w, 24), bits(w, 20, 2), bits(w, 8, 4), has(w, 4));
    let mark = if unsigned { OTHER } else { 0 };
    let which = kind << 1 | u32::from(more);
    let mut out = Same {
        code: SAME | mark | size << 22 | which << 11,
        first: None,
        adds: false,
        quad,
        is_apart: true,
        d,
        n,
        m,
    };
    let is_minus = size & 2 != 0;
    match (kind, more) {
        (0, _) | (2 | 3, _) | (6, _) | (7, false) | (8, _) => {}
        (1, false) => {}
        (1, true) => out.adds = unsigned && size != 0,
        (4 | 5, _) => (out.n, out.m) = (m, n),
        (7, true) | (9, false) => out.adds = true,
        (9, true) | (11, false) => {}
        (10, _) | (11, true) if !quad => out.is_apart = false,
        (12, true) if !unsigned && size & 1 == 0 => out.adds = true,
        // Numbers with a point. Those of 16 bits are newer.
        (13.., _) if size & 1 != 0 => return Op::Bad,
        (13, false) => {
            out.is_apart = !unsigned || is_minus;
            if !out.is_apart && quad {
                return Op::Bad;
            }
        }
        (13, true) if !unsigned => {
            // The one of 64 bits rounds once, and this one twice.
            out.first = Some(0x2e20_dc00);
            out.code = if is_minus { 0x0ea0_d400 } else { 0x0e20_d400 };
            out.adds = true;
        }
        (13, true) if !is_minus => {}
        (14, _) => {}
        (15, false) => {
            out.is_apart = !unsigned;
            if unsigned && quad {
                return Op::Bad;
            }
        }
        (15, true) if unsigned => out.code = 0x0e20_c400 | size << 22,
        (15, true) => {}
        _ => return Op::Bad,
    }
    // Neither bits nor numbers.
    let has_long = matches!(which, 1 | 3 | 5 | 8..=11 | 16);
    // Without rounding there are only a few sizes, and polynomials only have one.
    let is_product = matches!((which, unsigned, size), (19, true, 1..) | (22, _, 0));
    let is_bad = kind < 12 && size == 3 && !has_long || is_product;
    // The other half would tell that it does not fit.
    out.is_apart &= !matches!(which, 1 | 5 | 9 | 11 | 22);
    match is_bad {
        true => Op::Bad,
        false => Op::Same(out),
    }
}

fn vector_shift(w: u32, quad: bool, d: u8, m: u8) -> Op {
    let kind = bits(w, 8, 4);
    let mark = if has(w, 24) { OTHER } else { 0 };
    let count = bits(w, 7, 1) << 6 | bits(w, 16, 6);
    let code = |which: u32| 0x0f00_0400 | mark | count << 16 | which << 11;
    let out = |which, quad, how| Op::VectorShift {
        code: code(which),
        quad,
        how,
        d,
        m,
    };
    let is_whole = count >> 6 != 0;
    match kind {
        0..=7 => out(kind << 1, quad, Wide::Same),
        8 | 9 if !is_whole => out(kind << 1 | u32::from(quad), false, Wide::Uses),
        10 if !is_whole && !quad => out(20, false, Wide::Result),
        14 if !is_whole && count >> 5 != 0 => out(28, quad, Wide::Same),
        15 if !is_whole && count >> 5 != 0 => out(31, quad, Wide::Same),
        _ => Op::Bad,
    }
}

fn one(w: u32, quad: bool, d: u8, m: u8) -> Op {
    let size = bits(w, 18, 2);
    let kind = bits(w, 7, 4);
    let code = |unsigned: bool, which: u32, size: u32| {
        let mark = if unsigned { OTHER } else { 0 };
        0x0e20_0800 | mark | size << 22 | which << 12
    };
    let make = |code, quad, how, adds| Op::One {
        code,
        quad,
        how,
        adds,
        d,
        m,
    };
    let out = |code| make(code, quad, Wide::Same, false);
    match (bits(w, 16, 2), kind) {
        // Pieces that are not smaller than where they turn, and those that are only of bytes.
        (0, 0..=2) if size + (kind & 3) > 2 => Op::Bad,
        (0, 10 | 11) if size != 0 => Op::Bad,
        (0 | 1, _) if size == 3 => Op::Bad,
        (0, 0) => out(code(false, 0, size)),
        (0, 1) => out(code(true, 0, size)),
        (0, 2) => out(code(false, 1, size)),
        (0, 4 | 5) => out(code(kind == 5, 2, size)),
        (0, 8 | 9) => out(code(kind == 9, 4, size)),
        (0, 10) => out(code(false, 5, 0)),
        (0, 11) => out(code(true, 5, 0)),
        (0, 12 | 13) => make(code(kind == 13, 6, size), quad, Wide::Same, true),
        (0, 14 | 15) => out(code(kind == 15, 7, size)),
        (1, _) => {
            let (unsigned, which) = match kind & 7 {
                0 => (false, 8),
                1 => (true, 8),
                2 => (false, 9),
                3 => (true, 9),
                4 => (false, 10),
                6 => (false, 11),
                7 => (true, 11),
                _ => return Op::Bad,
            };
            match kind >> 3 {
                0 => out(code(unsigned, which, size)),
                _ if size != 2 => Op::Bad,
                _ => out(code(unsigned, which + 4, 2)),
            }
        }
        (2, 0) if size != 0 => Op::Bad,
        (2, 1..=3) if size == 3 || kind > 1 && size == 2 && !quad => Op::Bad,
        (2, 0) => Op::Two(Two::Swap, 0, quad, d, m),
        (2, 1) => Op::Two(Two::Trn, size as u8, quad, d, m),
        (2, 2) => Op::Two(Two::Uzp, size as u8, quad, d, m),
        (2, 3) => Op::Two(Two::Zip, size as u8, quad, d, m),
        (2, 4) => make(code(quad, 18, size), false, Wide::Uses, false),
        (2, 5) => make(code(quad, 20, size), false, Wide::Uses, false),
        (2, 6) if !quad => make(code(true, 19, size), false, Wide::Result, false),
        (2, 8) if size == 2 => out(0x0e21_8800),
        (2, 9) if size == 2 => out(0x2e21_9800),
        (2, 10) if size == 2 => out(0x2e21_8800),
        (2, 11) if size == 2 => out(0x0ea1_9800),
        (2, 13) if size == 2 => out(0x0e21_9800),
        (2, 15) if size == 2 => out(0x0ea1_8800),
        (2, 12) if !quad && size == 1 => make(0x0e21_6800, false, Wide::Uses, false),
        (2, 14) if !quad && size == 1 => make(0x0e21_7800, false, Wide::Result, false),
        (3, _) if size == 2 => {
            let unsigned = if kind & 1 != 0 { OTHER } else { 0 };
            out(match kind {
                0 | 1 => 0x0e21_c800 | unsigned,
                2 | 3 => 0x0e21_a800 | unsigned,
                4 | 5 => 0x0ea1_a800 | unsigned,
                6 | 7 => 0x0e21_b800 | unsigned,
                8 | 9 => 0x0ea1_c800 | unsigned,
                10 | 11 => 0x0ea1_d800 | unsigned,
                12 | 13 => 0x0e21_d800 | unsigned,
                _ => 0x0ea1_b800 | unsigned,
            })
        }
        _ => Op::Bad,
    }
}

fn vector_number(w: u32, quad: bool, d: u8) -> Op {
    let value = u64::from(bits(w, 24, 1) << 7 | bits(w, 16, 3) << 4 | bits(w, 0, 4));
    let (how, other) = (bits(w, 8, 4), has(w, 5));
    let word = |v: u64| v | v << 32;
    let half = |v: u64| word(v | v << 16);
    let whole = match how {
        0..=7 => word(value << (how / 2 * 8)),
        8..=11 => half(value << (how / 2 % 2 * 8)),
        12 => word(value << 8 | 0xff),
        13 => word(value << 16 | 0xffff),
        14 if !other => half(value | value << 8),
        14 => (0..8)
            .filter(|i| value >> i & 1 != 0)
            .fold(0, |all, i| all | 0xff << (i * 8)),
        _ if other => return Op::Bad,
        _ => word(expand(value as u32, false)),
    };
    let put = match (how, other) {
        (1 | 3 | 5 | 7 | 9 | 11, false) => Put::Or,
        (1 | 3 | 5 | 7 | 9 | 11, true) => Put::Clear,
        _ => Put::Whole,
    };
    let whole = match put == Put::Whole && other && how != 14 {
        true => !whole,
        false => whole,
    };
    Op::VectorNumber(put, quad, d, whole)
}

fn vector_memory(w: u32) -> Op {
    let first = float_reg(w, 12, 22, true);
    let mut out = VectorMemory {
        writes: !has(w, 21),
        each: 1,
        what: What::Whole(1),
        size: bits(w, 6, 2) as u8,
        first,
        step: 1,
        base: reg(w, 16),
        adds: reg(w, 0),
    };
    if !has(w, 23) {
        let (each, step, times) = match bits(w, 8, 4) {
            7 => (1, 1, 1),
            10 => (1, 1, 2),
            6 => (1, 1, 3),
            2 => (1, 1, 4),
            8 => (2, 1, 1),
            9 => (2, 2, 1),
            3 => (2, 2, 2),
            4 => (3, 1, 1),
            5 => (3, 2, 1),
            0 => (4, 1, 1),
            1 => (4, 2, 1),
            _ => return Op::Bad,
        };
        (out.each, out.step, out.what) = (each, step, What::Whole(times));
        if each > 1 && out.size == 3 {
            return Op::Bad;
        }
    } else {
        out.each = bits(w, 8, 2) as u8 + 1;
        let size = bits(w, 10, 2);
        if size == 3 {
            let (two, aligned) = (has(w, 5), has(w, 4));
            let is_bad = match out.each {
                1 => out.size == 3 || out.size == 0 && aligned,
                2 => out.size == 3,
                3 => out.size == 3 || aligned,
                _ => out.size == 3 && !aligned,
            };
            if out.writes || is_bad {
                return Op::Bad;
            }
            // The same again, but for alignment.
            out.size = out.size.min(2);
            out.what = What::All(two && out.each == 1);
            out.step = if two && out.each > 1 { 2 } else { 1 };
        } else {
            let align = bits(w, 4, size + 1);
            // How it has to be aligned is told in a few ways.
            let is_bad = match (out.each, size) {
                (1, 0) => align != 0,
                (1, 1) => align & 2 != 0,
                (1, _) => !matches!(align, 0 | 3),
                (2, 2) => align & 2 != 0,
                (3, 0 | 1) => align & 1 != 0,
                (3, _) => align & 3 != 0,
                (4, 2) => align & 3 == 3,
                _ => false,
            };
            if is_bad {
                return Op::Bad;
            }
            out.size = size as u8;
            out.what = What::One(bits(w, 5 + size, 3 - size) as u8);
            let is_far = size > 0 && has(w, 4 + size);
            out.step = if is_far { 2 } else { 1 };
        }
    }
    let times = match out.what {
        What::Whole(times) => times,
        What::All(true) => 2,
        _ => 1,
    };
    let last = match out.each {
        1 => first + times - 1,
        each => first + out.step * (each - 1) + times - 1,
    };
    match last < 32 && out.base != 15 {
        true => Op::VectorMemory(out),
        false => Op::Bad,
    }
}

/// Whether an instruction of Thumb has another half after this one.
pub fn is_long(first: u16) -> bool {
    first >> 11 > 0b11100
}

/// One of Thumb. `in_block` tells whether its condition was said before by another one, `it`.
pub fn thumb(at: u32, first: u16, second: u16, in_block: bool) -> Op {
    if is_long(first) {
        thumb_long(at, u32::from(first) << 16 | u32::from(second))
    } else {
        thumb_short(at, first.into(), !in_block)
    }
}

/// The one that says when the next ones are done: the first condition, and the rest.
pub fn when_block(first: u16) -> Option<u8> {
    (first >> 8 == 0xbf && first & 15 != 0).then_some(first as u8)
}

fn low(w: u32, first: u32) -> Reg {
    bits(w, first, 3) as Reg
}

fn thumb_short(at: u32, w: u32, flags: bool) -> Op {
    let (d, n, m) = (low(w, 0), low(w, 3), low(w, 6));
    let (whole, value) = (low(w, 8), bits(w, 0, 8));
    let far = |value: u32| Offset::Number(value.cast_signed());
    let near = |offset| Place {
        base: n,
        offset,
        before: true,
        keeps: false,
    };
    match w >> 11 {
        0..=2 => {
            let count = bits(w, 6, 5);
            // Not even the flags of a shift, if there is none.
            Op::Data(Alu::Mov, flags, d, 0, moved_low(n, w >> 11, count))
        }
        3 => {
            let value = match has(w, 10) {
                true => number(bits(w, 6, 3)),
                false => plain(m),
            };
            let what = if has(w, 9) { Alu::Sub } else { Alu::Add };
            Op::Data(what, flags, d, n, value)
        }
        4 => Op::Data(Alu::Mov, flags, whole, 0, number(value)),
        5 => Op::Data(Alu::Cmp, true, 0, whole, number(value)),
        6 => Op::Data(Alu::Add, flags, whole, whole, number(value)),
        7 => Op::Data(Alu::Sub, flags, whole, whole, number(value)),
        8 if !has(w, 10) => {
            let by = |shift| Op::Data(Alu::Mov, flags, d, 0, Value::ByReg(d, shift, n));
            let two = |what: Alu| Op::Data(what, flags || what.only_looks(), d, d, plain(n));
            match bits(w, 6, 4) {
                0 => two(Alu::And),
                1 => two(Alu::Eor),
                2 => by(Shift::Lsl),
                3 => by(Shift::Lsr),
                4 => by(Shift::Asr),
                5 => two(Alu::Adc),
                6 => two(Alu::Sbc),
                7 => by(Shift::Ror),
                8 => two(Alu::Tst),
                9 => Op::Data(Alu::Rsb, flags, d, n, number(0)),
                10 => two(Alu::Cmp),
                11 => two(Alu::Cmn),
                12 => two(Alu::Orr),
                13 => Op::Mul {
                    flags,
                    d,
                    n,
                    m: d,
                    a: None,
                    minus: false,
                },
                14 => two(Alu::Bic),
                _ => two(Alu::Mvn),
            }
        }
        8 => {
            let m = reg(w, 3);
            let d = d | (bits(w, 7, 1) << 3) as Reg;
            match bits(w, 8, 2) {
                0 => Op::Data(Alu::Add, false, d, d, plain(m)),
                1 => Op::Data(Alu::Cmp, true, 0, d, plain(m)),
                2 => Op::Data(Alu::Mov, false, d, 0, plain(m)),
                _ => Op::JumpTo(m, has(w, 7)),
            }
        }
        9 => Op::Load(
            Size::Word,
            false,
            whole,
            place(PC, (value * 4).cast_signed()),
        ),
        10 | 11 => {
            let place = near(Offset::Reg(plain(m), false));
            match bits(w, 9, 3) {
                0 => Op::Store(Size::Word, d, place),
                1 => Op::Store(Size::Half, d, place),
                2 => Op::Store(Size::Byte, d, place),
                3 => Op::Load(Size::Byte, true, d, place),
                4 => Op::Load(Size::Word, false, d, place),
                5 => Op::Load(Size::Half, false, d, place),
                6 => Op::Load(Size::Byte, false, d, place),
                _ => Op::Load(Size::Half, true, d, place),
            }
        }
        which @ 12..=17 => {
            let size = match which / 2 {
                6 => Size::Word,
                7 => Size::Byte,
                _ => Size::Half,
            };
            let place = near(far(bits(w, 6, 5) << size.log()));
            match which & 1 {
                0 => Op::Store(size, d, place),
                _ => Op::Load(size, false, d, place),
            }
        }
        18 => Op::Store(Size::Word, whole, place(SP, (value * 4).cast_signed())),
        19 => Op::Load(
            Size::Word,
            false,
            whole,
            place(SP, (value * 4).cast_signed()),
        ),
        20 => {
            let here = at.wrapping_add(4) & !3;
            Op::Data(
                Alu::Mov,
                false,
                whole,
                0,
                number(here.wrapping_add(value * 4)),
            )
        }
        21 => Op::Data(Alu::Add, false, whole, SP, number(value * 4)),
        22 | 23 => thumb_misc(at, w),
        which @ (24 | 25) => {
            let reads = which == 25;
            let list = value as u16;
            let many = Many {
                base: whole,
                list,
                up: true,
                before: false,
                keeps: !reads || list >> whole & 1 == 0,
            };
            match reads {
                _ if list == 0 => Op::Bad,
                true => Op::LoadMany(many),
                false => Op::StoreMany(many),
            }
        }
        26 | 27 => match bits(w, 8, 4) {
            14 => Op::Bad,
            15 => Op::System(value),
            // Who calls this puts the condition.
            _ => Op::Jump(at.wrapping_add(4).wrapping_add_signed(signed(value, 8) * 2) | 1),
        },
        _ => Op::Jump(
            at.wrapping_add(4)
                .wrapping_add_signed(signed(bits(w, 0, 11), 11) * 2)
                | 1,
        ),
    }
}

/// As [`moved`], where the first kind with zero is nothing.
fn moved_low(m: Reg, kind: u32, count: u32) -> Value {
    moved(m, kind, count)
}

/// The condition that is in a short jump of Thumb.
pub fn thumb_when(first: u16) -> Option<u8> {
    let when = (first >> 8 & 15) as u8;
    (first >> 12 == 13 && when < 14).then_some(when)
}

fn thumb_misc(at: u32, w: u32) -> Op {
    let (d, m) = (low(w, 0), low(w, 3));
    let extend = |signed, size| Op::Extend {
        signed,
        size,
        two: false,
        d,
        n: None,
        m,
        turn: 0,
    };
    let list = bits(w, 0, 8) as u16;
    match bits(w, 8, 4) {
        0 => {
            let what = if has(w, 7) { Alu::Sub } else { Alu::Add };
            Op::Data(what, false, SP, SP, number(bits(w, 0, 7) * 4))
        }
        1 | 3 | 9 | 11 => {
            let far = (bits(w, 9, 1) << 5 | bits(w, 3, 5)) * 2;
            Op::JumpIf(!has(w, 11), d, at.wrapping_add(4 + far) | 1)
        }
        2 => match bits(w, 6, 2) {
            0 => extend(true, Size::Half),
            1 => extend(true, Size::Byte),
            2 => extend(false, Size::Half),
            _ => extend(false, Size::Byte),
        },
        4 | 5 if w & 0x1ff != 0 => Op::StoreMany(Many {
            base: SP,
            list: list | (bits(w, 8, 1) << LR) as u16,
            up: false,
            before: true,
            keeps: true,
        }),
        12 | 13 if w & 0x1ff != 0 => Op::LoadMany(Many {
            base: SP,
            list: list | (bits(w, 8, 1) << PC) as u16,
            up: true,
            before: false,
            keeps: true,
        }),
        10 => match bits(w, 6, 2) {
            0 => Op::Rev(d, m),
            1 => Op::Rev16(d, m),
            3 => Op::Revsh(d, m),
            _ => Op::Bad,
        },
        14 => Op::Break,
        15 if bits(w, 4, 4) == 1 => Op::Yield,
        15 | 6 => Op::Nothing,
        _ => Op::Bad,
    }
}

/// The number of an operation of Thumb, which has 12 bits.
fn thumb_number(w: u32) -> Value {
    let all = bits(w, 26, 1) << 11 | bits(w, 12, 3) << 8 | bits(w, 0, 8);
    let value = all & 0xff;
    if all >> 10 == 0 {
        return number(match all >> 8 {
            0 => value,
            1 => value << 16 | value,
            2 => value << 24 | value << 8,
            _ => value * 0x0101_0101,
        });
    }
    let value = (0x80 | all & 0x7f).rotate_right(all >> 7);
    Value::Number(value, Some(value >> 31 != 0))
}

fn thumb_data(w: u32, value: Value) -> Op {
    let (flags, n, d) = (has(w, 20), reg(w, 16), reg(w, 8));
    let looks = flags && d == 15;
    let what = match bits(w, 21, 4) {
        0 if looks => Alu::Tst,
        0 => Alu::And,
        1 => Alu::Bic,
        2 if n == 15 => Alu::Mov,
        2 => Alu::Orr,
        3 if n == 15 => Alu::Mvn,
        3 => Alu::Orn,
        4 if looks => Alu::Teq,
        4 => Alu::Eor,
        8 if looks => Alu::Cmn,
        8 => Alu::Add,
        10 => Alu::Adc,
        11 => Alu::Sbc,
        13 if looks => Alu::Cmp,
        13 => Alu::Sub,
        14 => Alu::Rsb,
        _ => return Op::Bad,
    };
    Op::Data(what, flags, if looks { 0 } else { d }, n, value)
}

fn thumb_long(at: u32, w: u32) -> Op {
    // The same as the others, but for its first bits.
    let as_wide = w & 0x0fff_ffff;
    match bits(w, 27, 2) {
        1 if has(w, 26) => thumb_others(w, as_wide),
        1 if has(w, 25) => {
            let count = bits(w, 12, 3) << 2 | bits(w, 6, 2);
            let value = moved(reg(w, 0), bits(w, 4, 2), count);
            if bits(w, 21, 4) == 6 {
                return Op::Pkh(has(w, 5), reg(w, 8), reg(w, 16), value);
            }
            thumb_data(w, value)
        }
        1 if has(w, 22) => thumb_two(w),
        1 => {
            let many = Many {
                base: reg(w, 16),
                list: bits(w, 0, 16) as u16,
                up: has(w, 23),
                before: has(w, 24),
                keeps: has(w, 21),
            };
            match (many.up != many.before, has(w, 20)) {
                (false, _) => Op::Bad,
                _ if many.list == 0 => Op::Bad,
                (_, true) => Op::LoadMany(many),
                (_, false) => Op::StoreMany(many),
            }
        }
        2 if has(w, 15) => thumb_jump(at, w),
        2 if has(w, 25) => thumb_plain(at, w),
        2 => thumb_data(w, thumb_number(w)),
        _ if has(w, 26) => thumb_others(w, as_wide),
        _ if has(w, 25) => thumb_regs(w),
        _ if bits(w, 24, 1) == 1 && !has(w, 20) => vector_memory(0xf400_0000 | w & 0xff_ffff),
        _ => thumb_memory(w),
    }
}

fn thumb_others(w: u32, as_wide: u32) -> Op {
    if bits(w, 24, 2) == 3 {
        // Vectors, with a bit in another place.
        return vector(0xf200_0000 | bits(w, 28, 1) << 24 | w & 0xff_ffff);
    }
    match (has(w, 28), bits(w, 8, 4)) {
        (true, 10 | 11) if bits(w, 24, 2) == 2 => float(w, true),
        (true, _) => Op::Bad,
        _ => others(as_wide),
    }
}

fn thumb_two(w: u32) -> Op {
    let (n, t, t2, value) = (reg(w, 16), reg(w, 12), reg(w, 8), bits(w, 0, 8));
    let reads = has(w, 20);
    if has(w, 24) || has(w, 21) {
        let place = Place {
            base: n,
            offset: Offset::Number(towards(has(w, 23), value * 4)),
            before: has(w, 24),
            keeps: has(w, 21),
        };
        return match reads {
            true => Op::LoadTwo(t, t2, place),
            false => Op::StoreTwo(t, t2, place),
        };
    }
    if !has(w, 23) {
        return match reads {
            true => Op::LoadAlone(Size::Word, false, t, t, n, value * 4),
            false => Op::StoreAlone(Size::Word, false, t2, t, t, n, value * 4),
        };
    }
    let kind = bits(w, 4, 4);
    let size = SIZES[kind as usize & 3];
    match (kind >> 2, reads) {
        (0, true) if kind < 2 => Op::Table(kind == 1, n, reg(w, 0)),
        (1, true) => Op::LoadAlone(size, false, t, t2, n, 0),
        (1, false) => Op::StoreAlone(size, false, reg(w, 0), t, t2, n, 0),
        (2, true) => Op::LoadFirst(size, t, n),
        (2, false) => Op::StoreLast(size, t, n),
        (3, true) => Op::LoadAlone(size, true, t, t2, n, 0),
        (3, false) => Op::StoreAlone(size, true, reg(w, 0), t, t2, n, 0),
        _ => Op::Bad,
    }
}

fn thumb_jump(at: u32, w: u32) -> Op {
    let here = at.wrapping_add(4);
    let sign = bits(w, 26, 1);
    let (one, two) = (bits(w, 13, 1), bits(w, 11, 1));
    let far = || {
        let turn = |b: u32| b ^ sign ^ 1;
        let all = sign << 24 | turn(one) << 23 | turn(two) << 22 | bits(w, 16, 10) << 12;
        signed(all | bits(w, 0, 11) << 1, 25)
    };
    match (has(w, 14), has(w, 12)) {
        (true, true) => Op::Call(here.wrapping_add_signed(far()) | 1),
        // To code that is not of Thumb.
        (true, false) => Op::Call((here & !3).wrapping_add_signed(far() & !3)),
        (false, true) => Op::Jump(here.wrapping_add_signed(far()) | 1),
        (false, false) if bits(w, 23, 3) != 7 => {
            let all = sign << 20 | two << 19 | one << 18 | bits(w, 16, 6) << 12;
            let far = signed(all | bits(w, 0, 11) << 1, 21);
            // Who calls this puts the condition.
            Op::Jump(here.wrapping_add_signed(far) | 1)
        }
        _ => match (bits(w, 20, 7), bits(w, 4, 4)) {
            (0x38, _) => Op::Msr(has(w, 11), has(w, 10), plain(reg(w, 16))),
            (0x3a, _) if bits(w, 8, 3) == 0 && bits(w, 0, 8) == 1 => Op::Yield,
            (0x3a, _) => Op::Nothing,
            (0x3b, 2) => Op::Clear,
            (0x3b, 4 | 5) => Op::Barrier(false),
            (0x3b, 6) => Op::Barrier(true),
            (0x3c, _) => Op::JumpTo(reg(w, 16), false),
            (0x3e, _) => Op::Mrs(reg(w, 8)),
            _ => Op::Bad,
        },
    }
}

/// The condition that is in a long jump of Thumb.
pub fn thumb_long_when(first: u16, second: u16) -> Option<u8> {
    let is_jump = first >> 11 == 0b11110 && second >> 14 == 2 && second >> 12 & 1 == 0;
    let when = (first >> 6 & 15) as u8;
    (is_jump && when < 14).then_some(when)
}

/// With a number as it is.
fn thumb_plain(at: u32, w: u32) -> Op {
    let (n, d) = (reg(w, 16), reg(w, 8));
    let value = bits(w, 26, 1) << 11 | bits(w, 12, 3) << 8 | bits(w, 0, 8);
    let count = bits(w, 12, 3) << 2 | bits(w, 6, 2);
    let last = bits(w, 0, 5);
    let shift = if has(w, 21) { Shift::Asr } else { Shift::Lsl };
    let here = at.wrapping_add(4) & !3;
    match bits(w, 20, 5) {
        0 | 10 if n == 15 => {
            let to = match has(w, 23) {
                true => here.wrapping_sub(value),
                false => here.wrapping_add(value),
            };
            Op::Data(Alu::Mov, false, d, 0, number(to))
        }
        0 => Op::Data(Alu::Add, false, d, n, number(value)),
        10 => Op::Data(Alu::Sub, false, d, n, number(value)),
        4 => {
            let value = bits(w, 16, 4) << 12 | value;
            Op::Data(Alu::Mov, false, d, 0, number(value))
        }
        12 => Op::MovTop(d, (bits(w, 16, 4) << 12 | value) as u16),
        18 if count == 0 => Op::Sat16(true, d, last as u8 + 1, n),
        26 if count == 0 => Op::Sat16(false, d, last as u8, n),
        16 | 18 => Op::Sat(true, d, last as u8 + 1, thumb_moved(n, shift, count)),
        24 | 26 => Op::Sat(false, d, last as u8, thumb_moved(n, shift, count)),
        20 => Op::Bfx(true, d, n, count as u8, last as u8 + 1),
        28 => Op::Bfx(false, d, n, count as u8, last as u8 + 1),
        22 => match last.checked_sub(count) {
            Some(more) => Op::Bfi(d, (n != 15).then_some(n), count as u8, more as u8 + 1),
            None => Op::Bad,
        },
        _ => Op::Bad,
    }
}

fn thumb_moved(m: Reg, shift: Shift, count: u32) -> Value {
    Value::Reg(m, shift, count as u8)
}

fn thumb_memory(w: u32) -> Op {
    let (n, t) = (reg(w, 16), reg(w, 12));
    let (signed, reads) = (has(w, 24), has(w, 20));
    let size = SIZES[bits(w, 21, 2) as usize];
    let place = if n == 15 {
        place(PC, towards(has(w, 23), bits(w, 0, 12)))
    } else if has(w, 23) {
        place(n, bits(w, 0, 12).cast_signed())
    } else if has(w, 11) {
        Place {
            base: n,
            offset: Offset::Number(towards(has(w, 9), bits(w, 0, 8))),
            before: has(w, 10),
            keeps: has(w, 8),
        }
    } else if bits(w, 6, 5) == 0 {
        Place {
            base: n,
            offset: Offset::Reg(
                Value::Reg(reg(w, 0), Shift::Lsl, bits(w, 4, 2) as u8),
                false,
            ),
            before: true,
            keeps: false,
        }
    } else {
        return Op::Bad;
    };
    match (reads, size) {
        (_, Size::Double) => Op::Bad,
        // It may be needed soon.
        (true, Size::Byte | Size::Half) if t == 15 => Op::Nothing,
        (true, Size::Word) if signed => Op::Bad,
        (true, _) => Op::Load(size, signed, t, place),
        (false, _) if signed || n == 15 => Op::Bad,
        (false, _) => Op::Store(size, t, place),
    }
}

/// With only registers, and products.
fn thumb_regs(w: u32) -> Op {
    let (n, d, m, a) = (reg(w, 16), reg(w, 8), reg(w, 0), reg(w, 12));
    let kind = bits(w, 4, 4);
    if has(w, 24) {
        return thumb_products(w);
    }
    let which = bits(w, 20, 4);
    if which < 8 && kind == 0 {
        let shift = SHIFTS[which as usize >> 1];
        return Op::Data(Alu::Mov, has(w, 20), d, 0, Value::ByReg(n, shift, m));
    }
    if which < 6 && kind >= 8 {
        return Op::Extend {
            signed: which & 1 == 0,
            size: if which < 2 { Size::Half } else { Size::Byte },
            two: matches!(which, 2 | 3),
            d,
            n: (n != 15).then_some(n),
            m,
            turn: (kind as u8 & 3) * 8,
        };
    }
    if which >= 8 && kind < 8 {
        let parts = match which {
            8 => Parts::Add8,
            9 => Parts::Add16,
            10 => Parts::Asx,
            12 => Parts::Sub8,
            13 => Parts::Sub16,
            14 => Parts::Sax,
            _ => return Op::Bad,
        };
        let over = match kind & 3 {
            0 => Over::Wraps,
            1 => Over::Stays,
            2 => Over::Halves,
            _ => return Op::Bad,
        };
        return Op::Parallel(parts, kind < 4, over, d, n, m);
    }
    match (which, kind) {
        (8, 8..=11) => Op::Qadd {
            d,
            m,
            n,
            minus: kind & 2 != 0,
            doubles: kind & 1 != 0,
        },
        (9, 8) => Op::Rev(d, m),
        (9, 9) => Op::Rev16(d, m),
        (9, 10) => Op::Rbit(d, m),
        (9, 11) => Op::Revsh(d, m),
        (10, 8) => Op::Sel(d, n, m),
        (11, 8) => Op::Clz(d, m),
        _ if a != 15 => Op::Bad,
        _ => Op::Bad,
    }
}

fn thumb_products(w: u32) -> Op {
    let (n, a, d, m) = (reg(w, 16), reg(w, 12), reg(w, 8), reg(w, 0));
    let added = (a != 15).then_some(a);
    let kind = bits(w, 4, 4);
    let halves = Times::Halves(has(w, 5), has(w, 4));
    let long = |signed, adds| Op::MulLong {
        flags: false,
        signed,
        adds,
        low: a,
        high: d,
        n,
        m,
    };
    match (bits(w, 20, 4), kind) {
        (0, 0) => Op::Mul {
            flags: false,
            d,
            n,
            m,
            a: added,
            minus: false,
        },
        (0, 1) if a != 15 => Op::Mul {
            flags: false,
            d,
            n,
            m,
            a: Some(a),
            minus: true,
        },
        (1, 0..=3) => Op::MulPart(halves, d, n, m, added),
        (2, 0 | 1) => Op::MulPart(Times::Dual(has(w, 4), false), d, n, m, added),
        (4, 0 | 1) => Op::MulPart(Times::Dual(has(w, 4), true), d, n, m, added),
        (3, 0 | 1) => Op::MulPart(Times::WordHalf(has(w, 4)), d, n, m, added),
        (5, 0 | 1) => Op::MulPart(Times::High(has(w, 4), false), d, n, m, added),
        (6, 0 | 1) if a != 15 => Op::MulPart(Times::High(has(w, 4), true), d, n, m, Some(a)),
        (7, 0) => Op::Usad(d, n, m, added),
        (8, 0) => long(true, false),
        (9, 15) => Op::Div(true, d, n, m),
        (10, 0) => long(false, false),
        (11, 15) => Op::Div(false, d, n, m),
        (12, 0) => long(true, true),
        (12, 8..=11) => Op::MulPartLong(halves, a, d, n, m),
        (12, 12 | 13) => Op::MulPartLong(Times::Dual(has(w, 4), false), a, d, n, m),
        (13, 12 | 13) => Op::MulPartLong(Times::Dual(has(w, 4), true), a, d, n, m),
        (14, 0) => long(false, true),
        (14, 6) => Op::Umaal(a, d, n, m),
        _ => Op::Bad,
    }
}
