//! What few programs do, or not often: it is done here, one instruction at a time.

use crate::op::*;
use crate::state::State;

/// The flags, where the processor has them.
const N: u32 = 1 << 31;
const Z: u32 = 1 << 30;
const C: u32 = 1 << 29;
const V: u32 = 1 << 28;
/// Something did not fit, of the program.
const Q: u32 = 1 << 27;

/// What floating point numbers need of the processor.
pub trait Floats {
    /// How operations are done.
    fn set_control(&mut self, value: u32);
    /// What has happened since the program last looked.
    fn events(&mut self) -> u32;
    /// The same, to a value.
    fn set_events(&mut self, value: u32);
}

/// The bits of the control register that say how, and those that say what has happened.
const HOW: u32 = 0x07c0_0000;
const EVENTS: u32 = 0x0800_009f;

/// The whole control register.
pub fn control(state: &State, floats: &mut dyn Floats) -> u32 {
    state.control & HOW | floats.events() & EVENTS | state.compare & 0xf000_0000
}

/// Puts it.
pub fn set_control(state: &mut State, floats: &mut dyn Floats, value: u32) {
    state.control = value & HOW;
    state.compare = value & 0xf000_0000;
    floats.set_control(state.control);
    floats.set_events(value & EVENTS);
}

/// The flags as the program sees them, but for how it goes on.
pub fn status(state: &State) -> u32 {
    let parts = (0..4)
        .filter(|i| state.parts >> (i * 8) & 1 != 0)
        .fold(0, |all, i| all | 1 << (16 + i));
    let sticky = if state.sticky != 0 { Q } else { 0 };
    state.flags & 0xf000_0000 | sticky | parts | 0x10
}

/// Puts some of them.
pub fn set_status(state: &mut State, value: u32, numbers: bool, parts: bool) {
    if numbers {
        state.flags = value & 0xf000_0000;
        state.sticky = u32::from(value & Q != 0);
    }
    if parts {
        state.parts = (0..4)
            .filter(|i| value >> (16 + i) & 1 != 0)
            .fold(0, |all, i| all | 0xff << (i * 8));
    }
}

/// A value and the carry that it leaves.
fn value_of(state: &State, value: Value, here: u32) -> (u32, bool) {
    let reg = |r: Reg| {
        if r == PC {
            here
        } else {
            state.regs[usize::from(r)]
        }
    };
    let carry = state.flags & C != 0;
    let (m, shift, count) = match value {
        Value::Number(value, says) => return (value, says.unwrap_or(carry)),
        Value::Rrx(m) => return (reg(m) >> 1 | u32::from(carry) << 31, reg(m) & 1 != 0),
        Value::Reg(m, shift, count) => (reg(m), shift, u32::from(count)),
        Value::ByReg(m, shift, s) => (reg(m), shift, reg(s) & 0xff),
    };
    if count == 0 {
        return (m, carry);
    }
    let long = u64::from(m);
    match shift {
        Shift::Lsl if count > 32 => (0, false),
        Shift::Lsl => ((long << count) as u32, long << count >> 32 & 1 != 0),
        Shift::Lsr if count > 32 => (0, false),
        Shift::Lsr => ((long >> count) as u32, long >> (count - 1) & 1 != 0),
        Shift::Asr => {
            let long = i64::from(m.cast_signed());
            let count = count.min(32);
            ((long >> count) as u32, long >> (count - 1) & 1 != 0)
        }
        Shift::Ror => {
            let out = m.rotate_right(count);
            (out, out >> 31 != 0)
        }
    }
}

fn data(state: &mut State, what: Alu, d: Reg, n: Reg, value: Value, here: u32) -> bool {
    let (m, carry) = value_of(state, value, here);
    let n = if n == PC {
        here
    } else {
        state.regs[usize::from(n)]
    };
    let out = match what {
        Alu::And | Alu::Tst => n & m,
        Alu::Eor | Alu::Teq => n ^ m,
        Alu::Orr => n | m,
        Alu::Orn => n | !m,
        Alu::Bic => n & !m,
        Alu::Mov => m,
        Alu::Mvn => !m,
        _ => return false,
    };
    if !what.only_looks() {
        if d == PC {
            return false;
        }
        state.regs[usize::from(d)] = out;
    }
    let zero = if out == 0 { Z } else { 0 };
    let carry = if carry { C } else { 0 };
    state.flags = out & N | zero | carry | state.flags & V;
    true
}

/// The nearest number of so many bits.
fn fit(state: &mut State, signed: bool, value: i64, size: u32) -> u32 {
    let (low, high) = match signed {
        true => (-1_i64 << (size - 1), (1_i64 << (size - 1)) - 1),
        false => (0, (1_i64 << size) - 1),
    };
    let out = value.clamp(low, high);
    if out != value {
        state.sticky = 1;
    }
    out as u32
}

/// Does an instruction whose condition holds. `false` if it cannot be done.
pub fn step(state: &mut State, i: &Instruction, thumb: bool, floats: &mut dyn Floats) -> bool {
    let here = i.at.wrapping_add(if thumb { 4 } else { 8 });
    let reg = |state: &State, r: Reg| state.regs[usize::from(r)];
    let half = |value: u32, top: bool| i64::from((value >> if top { 16 } else { 0 }) as i16);
    match i.op {
        Op::Data(what, true, d, n, value) => return data(state, what, d, n, value, here),
        Op::MulLong {
            signed,
            adds,
            low,
            high,
            n,
            m,
            ..
        } => {
            let (n, m) = (reg(state, n), reg(state, m));
            let mut out = match signed {
                true => (i64::from(n.cast_signed()) * i64::from(m.cast_signed())).cast_unsigned(),
                false => u64::from(n) * u64::from(m),
            };
            if adds {
                let old = u64::from(reg(state, high)) << 32 | u64::from(reg(state, low));
                out = out.wrapping_add(old);
            }
            state.regs[usize::from(low)] = out as u32;
            state.regs[usize::from(high)] = (out >> 32) as u32;
            let zero = if out == 0 { Z } else { 0 };
            state.flags = (out >> 32) as u32 & N | zero | state.flags & (C | V);
        }
        Op::Sat(signed, d, size, value) => {
            let value = value_of(state, value, here).0.cast_signed();
            state.regs[usize::from(d)] = fit(state, signed, value.into(), size.into());
        }
        Op::Sat16(signed, d, size, n) => {
            let n = reg(state, n);
            let low = fit(state, signed, half(n, false), size.into());
            let high = fit(state, signed, half(n, true), size.into());
            state.regs[usize::from(d)] = low & 0xffff | high << 16;
        }
        Op::Qadd {
            d,
            m,
            n,
            minus,
            doubles,
        } => {
            let long = |value: u32| i64::from(value.cast_signed());
            let mut second = long(reg(state, n));
            if doubles {
                second = long(fit(state, true, second * 2, 32));
            }
            let first = long(reg(state, m));
            let whole = if minus {
                first - second
            } else {
                first + second
            };
            state.regs[usize::from(d)] = fit(state, true, whole, 32);
        }
        Op::Parallel(parts @ (Parts::Asx | Parts::Sax), signed, over, d, n, m) => {
            let (n, m) = (reg(state, n), reg(state, m));
            let part = |value: u32, top: bool| match signed {
                true => half(value, top),
                false => half(value, top) & 0xffff,
            };
            let adds_top = parts == Parts::Asx;
            let one = |top: bool| {
                let (first, second) = (part(n, top), part(m, !top));
                (top == adds_top, first, second)
            };
            let mut out = 0;
            let mut told = 0;
            for top in [false, true] {
                let (adds, first, second) = one(top);
                let whole = if adds { first + second } else { first - second };
                let place = if top { 16 } else { 0 };
                let value = match over {
                    Over::Wraps => {
                        let tells = match (signed, adds) {
                            (false, true) => whole > 0xffff,
                            _ => whole >= 0,
                        };
                        if tells {
                            told |= 0xffff << place;
                        }
                        whole
                    }
                    Over::Halves => whole >> 1,
                    Over::Stays if signed => whole.clamp(-0x8000, 0x7fff),
                    Over::Stays => whole.clamp(0, 0xffff),
                };
                out |= (value as u32 & 0xffff) << place;
            }
            if over == Over::Wraps {
                state.parts = told;
            }
            state.regs[usize::from(d)] = out;
        }
        Op::Usad(d, n, m, a) => {
            let (n, m) = (reg(state, n).to_le_bytes(), reg(state, m).to_le_bytes());
            let all: u32 = (0..4).map(|i| u32::from(n[i].abs_diff(m[i]))).sum();
            let a = a.map_or(0, |a| reg(state, a));
            state.regs[usize::from(d)] = a.wrapping_add(all);
        }
        Op::Extend {
            signed,
            two: true,
            d,
            n,
            m,
            turn,
            ..
        } => {
            let m = reg(state, m).rotate_right(turn.into());
            let n = n.map_or(0, |n| reg(state, n));
            let one = |place: u32| {
                let byte = (m >> place) as u8;
                let value = match signed {
                    true => i32::from(byte.cast_signed()).cast_unsigned(),
                    false => byte.into(),
                };
                ((n >> place).wrapping_add(value) & 0xffff) << place
            };
            state.regs[usize::from(d)] = one(0) | one(16);
        }
        Op::Mrs(d) => state.regs[usize::from(d)] = status(state),
        Op::Msr(numbers, parts, value) => {
            let value = value_of(state, value, here).0;
            set_status(state, value, numbers, parts);
        }
        Op::GetControl(t) => state.regs[usize::from(t)] = control(state, floats),
        Op::SetControl(t) => {
            let value = reg(state, t);
            set_control(state, floats, value);
        }
        // Those of a Cortex-A15, which has all that is here.
        Op::GetFloatName(t, which) => {
            state.regs[usize::from(t)] = match which {
                0 => 0x4103_0f00,
                6 => 0x1111_1111,
                7 => 0x1011_0222,
                _ => 0,
            };
        }
        _ => return false,
    }
    true
}
