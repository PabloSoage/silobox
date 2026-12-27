//! Which flags have to be right after each instruction. Most of them are written again before
//! anybody looks.

use crate::op::*;

/// Less than zero.
pub const N: u8 = 8;
/// Zero.
pub const Z: u8 = 4;
/// The carry.
pub const C: u8 = 2;
/// It did not fit, with a sign.
pub const V: u8 = 1;
/// All.
pub const ALL: u8 = 15;

/// Those that a condition looks at.
pub fn of_condition(when: u8) -> u8 {
    match when >> 1 {
        0 => Z,
        1 => C,
        2 => N,
        3 => V,
        4 => C | Z,
        5 => N | V,
        6 => N | Z | V,
        _ => 0,
    }
}

/// Those that an instruction looks at, but for its condition.
fn used(op: &Op) -> u8 {
    match op {
        Op::Data(what, _, _, _, value) => {
            let through = if matches!(value, Value::Rrx(_)) { C } else { 0 };
            let carry = if what.carries() { C } else { 0 };
            through | carry
        }
        Op::Load(_, _, _, place) | Op::Store(_, _, place) => match place.offset {
            Offset::Reg(Value::Rrx(_), _) => C,
            _ => 0,
        },
        Op::FloatSelect(when, ..) => of_condition(*when),
        Op::Mrs(_) | Op::Msr(..) => ALL,
        // Others may look.
        Op::System(_) | Op::Break | Op::Bad => ALL,
        _ => 0,
    }
}

/// Those that an instruction always writes, if it is done.
pub fn written(op: &Op) -> u8 {
    match op {
        Op::Data(what, true, _, _, value) => match (what.is_logical(), value) {
            (false, _) => ALL,
            (true, Value::Number(_, None) | Value::Reg(_, Shift::Lsl, 0)) => N | Z,
            // If the count is zero, the carry stays.
            (true, Value::ByReg(..)) => N | Z,
            (true, _) => N | Z | C,
        },
        Op::Mul { flags: true, .. } | Op::MulLong { flags: true, .. } => N | Z,
        Op::FloatFlags => ALL,
        Op::Msr(true, ..) => ALL,
        _ => 0,
    }
}

/// Those that have to be right before an instruction, if `after` have to after it.
pub fn before(instruction: &Instruction, after: u8) -> u8 {
    let kept = match instruction.when {
        ALWAYS => after & !written(&instruction.op),
        _ => after,
    };
    kept | used(&instruction.op) | of_condition(instruction.when)
}
