//! Writes the instructions of 64 bits.

use crate::op::Shift;

/// A register of the processor: from 0 to 30, and 31 for zero, or for the stack in some places.
pub type X = u32;

/// The one that is always zero.
pub const ZERO: X = 31;

/// Where instructions go.
pub struct Out<'a> {
    /// Room for them.
    pub code: &'a mut [u32],
    /// How many there are.
    pub size: usize,
    /// Whether one did not fit.
    pub is_full: bool,
}

/// The bits of an operation of two registers of 32 bits, with the second one moved.
#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs, reason = "they have the names of ARM")]
#[repr(u32)]
pub enum Two {
    Add = 0x0b00_0000,
    Adds = 0x2b00_0000,
    Sub = 0x4b00_0000,
    Subs = 0x6b00_0000,
    And = 0x0a00_0000,
    Bic = 0x0a20_0000,
    Orr = 0x2a00_0000,
    Orn = 0x2a20_0000,
    Eor = 0x4a00_0000,
    Ands = 0x6a00_0000,
    Bics = 0x6a20_0000,
    Adc = 0x1a00_0000,
    Adcs = 0x3a00_0000,
    Sbc = 0x5a00_0000,
    Sbcs = 0x7a00_0000,
}

impl Two {
    /// Whether the second one is a number of 12 bits, if it is a number.
    pub fn is_sum(self) -> bool {
        matches!(self, Self::Add | Self::Adds | Self::Sub | Self::Subs)
    }

    /// The one that does the same with the opposite number.
    fn other(self) -> Self {
        match self {
            Self::Add => Self::Sub,
            Self::Adds => Self::Subs,
            Self::Sub => Self::Add,
            Self::Subs => Self::Adds,
            other => other,
        }
    }
}

/// How instructions tell a mask of 32 bits, if they can.
pub fn mask(value: u32) -> Option<u32> {
    if value == 0 || value == u32::MAX {
        return None;
    }
    // The smallest piece that is repeated.
    let mut size = 32;
    while size > 2 {
        let half = size / 2;
        let low = value & ((1 << half) - 1);
        if low != value >> half & ((1 << half) - 1) {
            break;
        }
        size = half;
    }
    let all = if size == 32 {
        u32::MAX
    } else {
        (1 << size) - 1
    };
    let piece = value & all;
    // Ones, turned: find where they start.
    let ones = piece.count_ones();
    let line = if ones == 32 {
        u32::MAX
    } else {
        (1 << ones) - 1
    };
    let turn = (0..size).find(|&r| {
        let turned = match r {
            0 => line,
            r => (line >> r | line << (size - r)) & all,
        };
        turned == piece
    })?;
    let sizes = !(size * 2 - 1) & 0x3f;
    Some(turn << 16 | (sizes | (ones - 1)) << 10)
}

impl Out<'_> {
    /// Puts one.
    pub fn put(&mut self, instruction: u32) {
        match self.code.get_mut(self.size) {
            Some(place) => {
                *place = instruction;
                self.size += 1;
            }
            None => self.is_full = true,
        }
    }

    /// `d = n OP (m moved)`.
    pub fn two(&mut self, what: Two, d: X, n: X, m: X, shift: Shift, count: u32) {
        self.put(what as u32 | (shift as u32) << 22 | m << 16 | count << 10 | n << 5 | d);
    }

    /// `d = n OP m`.
    pub fn simple(&mut self, what: Two, d: X, n: X, m: X) {
        self.two(what, d, n, m, Shift::Lsl, 0);
    }

    /// `d = m`.
    pub fn mov(&mut self, d: X, m: X) {
        self.simple(Two::Orr, d, ZERO, m);
    }

    /// `d = value`.
    pub fn number(&mut self, d: X, value: u32) {
        let (low, high) = (value & 0xffff, value >> 16);
        if high == 0 {
            self.put(0x5280_0000 | low << 5 | d);
        } else if low == 0 {
            self.put(0x52a0_0000 | high << 5 | d);
        } else if high == 0xffff {
            self.put(0x1280_0000 | (low ^ 0xffff) << 5 | d);
        } else if low == 0xffff {
            self.put(0x12a0_0000 | (high ^ 0xffff) << 5 | d);
        } else if let Some(mask) = mask(value) {
            self.put(0x3200_0000 | mask | ZERO << 5 | d);
        } else {
            self.put(0x5280_0000 | low << 5 | d);
            self.put(0x72a0_0000 | high << 5 | d);
        }
    }

    /// `d = n OP value`. It may use `free`.
    pub fn with_number(&mut self, what: Two, d: X, n: X, value: u32, free: X) {
        if what.is_sum() {
            let short = |v: u32| match v {
                0..=0xfff => Some(v << 10),
                _ if v & 0xfff == 0 && v >> 24 == 0 => Some(1 << 22 | (v >> 12) << 10),
                _ => None,
            };
            // As numbers, 31 is the stack here.
            if n != ZERO && (d != ZERO || matches!(what, Two::Adds | Two::Subs)) {
                if let Some(bits) = short(value) {
                    self.put(what as u32 & 0xf000_0000 | 0x1100_0000 | bits | n << 5 | d);
                    return;
                }
                // With zero, and with the lowest number, the flags would not be the same.
                let opposite = value.wrapping_neg();
                if value != 1 << 31
                    && let Some(bits) = short(opposite)
                {
                    let what = what.other() as u32;
                    self.put(what & 0xf000_0000 | 0x1100_0000 | bits | n << 5 | d);
                    return;
                }
            }
        } else {
            let (code, value) = match what {
                Two::And => (Some(0x1200_0000), value),
                Two::Bic => (Some(0x1200_0000), !value),
                Two::Orr => (Some(0x3200_0000), value),
                Two::Orn => (Some(0x3200_0000), !value),
                Two::Eor => (Some(0x5200_0000), value),
                Two::Ands => (Some(0x7200_0000), value),
                Two::Bics => (Some(0x7200_0000), !value),
                _ => (None, value),
            };
            // Here it is the stack for the result, but in the one with flags.
            let has_place = d != ZERO || matches!(what, Two::Ands | Two::Bics);
            if let (Some(code), Some(mask), true) = (code, mask(value), has_place) {
                self.put(code | mask | n << 5 | d);
                return;
            }
        }
        if value == 0 {
            return self.simple(what, d, n, ZERO);
        }
        self.number(free, value);
        self.simple(what, d, n, free);
    }

    /// `d = m` moved, where the count is less than 32.
    pub fn shift(&mut self, d: X, m: X, shift: Shift, count: u32) {
        match shift {
            _ if count == 0 => {
                if d != m {
                    self.mov(d, m);
                }
            }
            Shift::Lsl => {
                self.put(0x5300_0000 | (32 - count) << 16 | (31 - count) << 10 | m << 5 | d)
            }
            Shift::Lsr => self.take(d, m, count, 32 - count),
            Shift::Asr => self.take_signed(d, m, count, 32 - count),
            Shift::Ror => self.put(0x1380_0000 | m << 16 | count << 10 | m << 5 | d),
        }
    }

    /// `d` = so many bits of `m`, from one on.
    pub fn take(&mut self, d: X, m: X, first: u32, count: u32) {
        self.put(0x5300_0000 | first << 16 | (first + count - 1) << 10 | m << 5 | d);
    }

    /// The same, with a sign.
    pub fn take_signed(&mut self, d: X, m: X, first: u32, count: u32) {
        self.put(0x1300_0000 | first << 16 | (first + count - 1) << 10 | m << 5 | d);
    }

    /// Puts the first bits of `m` in `d`, from one on. The rest stays.
    pub fn insert(&mut self, d: X, m: X, first: u32, count: u32) {
        self.put(0x3300_0000 | ((32 - first) % 32) << 16 | (count - 1) << 10 | m << 5 | d);
    }

    /// Puts bits of `m`, from one on, at the start of `d`.
    pub fn insert_low(&mut self, d: X, m: X, first: u32, count: u32) {
        self.put(0x3300_0000 | first << 16 | (first + count - 1) << 10 | m << 5 | d);
    }

    /// The flags to a register.
    pub fn read_flags(&mut self, d: X) {
        self.put(0xd53b_4200 | d);
    }

    /// The opposite.
    pub fn write_flags(&mut self, m: X) {
        self.put(0xd51b_4200 | m);
    }

    /// `d = n * m + a`, or less that.
    pub fn multiply(&mut self, d: X, n: X, m: X, a: X, minus: bool) {
        self.put(0x1b00_0000 | u32::from(minus) << 15 | m << 16 | a << 10 | n << 5 | d);
    }

    /// The same with a result of 64 bits.
    pub fn multiply_long(&mut self, signed: bool, d: X, n: X, m: X, a: X) {
        let code = if signed { 0x9b20_0000 } else { 0x9ba0_0000 };
        self.put(code | m << 16 | a << 10 | n << 5 | d);
    }

    /// From one of the registers of vectors: `d = n.s[..]` and so on. `log` is of the size.
    pub fn lane_to(&mut self, d: X, n: u32, log: u32, lane: u32, signed: bool) {
        let which = (lane * 2 + 1) << log;
        let code = match (signed, log) {
            (true, _) => 0x0e00_2c00,
            (false, 3) => 0x4e00_3c00,
            _ => 0x0e00_3c00,
        };
        self.put(code | which << 16 | n << 5 | d);
    }

    /// `d.s[..] = n`, and so on.
    pub fn lane_from(&mut self, d: u32, n: X, log: u32, lane: u32) {
        self.put(0x4e00_1c00 | ((lane * 2 + 1) << log) << 16 | n << 5 | d);
    }

    /// `d.s[..] = n.s[..]`, and so on.
    pub fn lane(&mut self, d: u32, to: u32, n: u32, from: u32, log: u32) {
        self.put(0x6e00_0400 | ((to * 2 + 1) << log) << 16 | (from << log) << 11 | n << 5 | d);
    }

    /// `d = n.s[..]`, with zeros in the rest, and so on.
    pub fn lane_alone(&mut self, d: u32, n: u32, lane: u32, log: u32) {
        self.put(0x5e00_0400 | ((lane * 2 + 1) << log) << 16 | n << 5 | d);
    }

    /// Goes to another instruction of here, counted from this one.
    pub fn jump(&mut self, far: i32) {
        self.put(0x1400_0000 | far.cast_unsigned() & 0x3ff_ffff);
    }

    /// The same if a condition holds.
    pub fn jump_when(&mut self, when: u8, far: i32) {
        self.put(0x5400_0000 | (far.cast_unsigned() & 0x7_ffff) << 5 | u32::from(when));
    }

    /// The same if a register is zero, or if it is not.
    pub fn jump_if(&mut self, zero: bool, n: X, far: i32) {
        let code = if zero { 0x3400_0000 } else { 0x3500_0000 };
        self.put(code | (far.cast_unsigned() & 0x7_ffff) << 5 | n);
    }

    /// Makes a jump of before, that is at `place`, come here.
    pub fn land(&mut self, place: usize) {
        let far = (self.size - place) as u32;
        let Some(jump) = self.code.get_mut(place) else {
            return;
        };
        *jump = match *jump >> 26 {
            0b00_0101 => *jump & 0xfc00_0000 | far & 0x3ff_ffff,
            _ => *jump & 0xff00_001f | (far & 0x7_ffff) << 5,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn written(what: impl Fn(&mut Out<'_>)) -> [u32; 4] {
        let mut code = [0; 4];
        what(&mut Out {
            code: &mut code,
            size: 0,
            is_full: false,
        });
        code
    }

    #[test]
    fn masks_are_those_of_the_processor() {
        // and w0, w1, #0xff; and w0, w1, #0xf0f0f0f0; and w0, w1, #0x80000001
        for (value, code) in [
            (0xff, 0x1200_1c20),
            (0xf0f0_f0f0, 0x1204_cc20),
            (0x8000_0001, 0x1201_0420),
        ] {
            assert_eq!(0x1200_0020 | mask(value).unwrap(), code, "{value:x}");
        }
        assert_eq!([mask(0), mask(u32::MAX), mask(0x1234)], [None; 3]);
    }

    #[test]
    fn numbers_take_few_instructions() {
        assert_eq!(written(|o| o.number(0, 5)), [0x5280_00a0, 0, 0, 0]);
        // mov w0, #-2
        assert_eq!(written(|o| o.number(0, !1)), [0x1280_0020, 0, 0, 0]);
        // add w0, w1, #-1 is sub w0, w1, #1
        let less = written(|o| o.with_number(Two::Add, 0, 1, u32::MAX, 16));
        assert_eq!(less, [0x5100_0420, 0, 0, 0]);
    }

    #[test]
    fn bits_are_taken_and_put() {
        // lsl w0, w1, #3; ubfx w0, w1, #4, #8; bfi w0, w1, #4, #8
        assert_eq!(written(|o| o.shift(0, 1, Shift::Lsl, 3))[0], 0x531d_7020);
        assert_eq!(written(|o| o.take(0, 1, 4, 8))[0], 0x5304_2c20);
        assert_eq!(written(|o| o.insert(0, 1, 4, 8))[0], 0x331c_1c20);
    }
}
