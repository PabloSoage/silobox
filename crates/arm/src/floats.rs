//! Which part of a piece has its floats apart.
//!
//! The program has several floats in each vector of the processor. To write one is to change a part of
//! a vector, which has to wait for what was there. In a loop that is one long chain, of things that
//! have nothing to do with each other. So, where it is worth it, each float has a vector alone, from
//! the start of some instructions to their end: there they go back to where they were.

use crate::emit::MOST;
use crate::op::*;

/// The most floats that are apart at once.
pub const UNITS: usize = 12;
/// How much more often a loop is done than what is around it, for all that is known.
const LOOP: u32 = 8;

/// A float: which one, and whether it is double.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct Unit {
    /// Its number.
    pub n: u8,
    /// Whether it is double.
    pub double: bool,
}

impl Unit {
    /// Its first single, and how many.
    fn singles(self) -> core::ops::Range<u32> {
        let n = u32::from(self.n);
        if self.double {
            n * 2..n * 2 + 2
        } else {
            n..n + 1
        }
    }

    fn meets(self, other: Self) -> bool {
        let (a, b) = (self.singles(), other.singles());
        a.start < b.end && b.start < a.end
    }

    /// Whether it is the first thing of a vector.
    pub fn is_first(self) -> bool {
        self.singles().start.is_multiple_of(4)
    }
}

/// Some instructions and their floats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct Apart {
    /// The first instruction, and the one after the last.
    pub first: u8,
    /// See above.
    pub end: u8,
    /// How many floats.
    pub count: u8,
    /// The floats.
    pub units: [Unit; UNITS],
    /// Which ones are written: a bit for each.
    pub written: u16,
}

impl Apart {
    /// None.
    pub const NONE: Self = Self {
        first: 0,
        end: 0,
        count: 0,
        units: [Unit {
            n: 0,
            double: false,
        }; UNITS],
        written: 0,
    };

    /// Whether an instruction is in it.
    pub fn has(&self, i: usize) -> bool {
        (usize::from(self.first)..self.end.into()).contains(&i)
    }

    /// Those that there are.
    pub fn units(&self) -> &[Unit] {
        &self.units[..self.count.into()]
    }

    /// Which one a float is.
    pub fn find(&self, double: bool, n: u8) -> Option<usize> {
        self.units().iter().position(|&u| u == Unit { n, double })
    }
}

/// The floats of an instruction.
#[derive(Clone, Copy, Default)]
struct Uses {
    reads: [Option<Unit>; 4],
    writes: [Option<Unit>; 4],
}

/// Those of an instruction, or nothing if it cannot have them apart.
fn uses(op: &Op) -> Option<Uses> {
    let unit = |double: bool, n: u8| Some(Unit { n, double });
    let mut out = Uses::default();
    match *op {
        Op::Float(what, double, d, n, m) => {
            out.writes[0] = unit(double, d);
            out.reads[0] = unit(double, m);
            let is_alone = matches!(
                what,
                Float::Mov | Float::Abs | Float::Neg | Float::Sqrt | Float::Round(_)
            );
            if !is_alone {
                out.reads[1] = unit(double, n);
            }
            let is_two = matches!(
                what,
                Float::Add
                    | Float::Sub
                    | Float::Mul
                    | Float::Nmul
                    | Float::Div
                    | Float::MaxNum
                    | Float::MinNum
            );
            if !is_alone && !is_two {
                out.reads[2] = unit(double, d);
            }
        }
        Op::FloatNumber(double, d, _) => out.writes[0] = unit(double, d),
        Op::FloatCompare(double, _, d, m) => {
            out.reads[0] = unit(double, d);
            out.reads[1] = m.and_then(|m| unit(double, m));
        }
        Op::FloatSelect(_, double, d, n, m) => {
            out.writes[0] = unit(double, d);
            out.reads = [unit(double, n), unit(double, m), None, None];
        }
        Op::FloatResize(from_double, d, m) => {
            out.writes[0] = unit(!from_double, d);
            out.reads[0] = unit(from_double, m);
        }
        Op::FloatToInt(_, _, double, d, m) => {
            out.writes[0] = unit(false, d);
            out.reads[0] = unit(double, m);
        }
        Op::IntToFloat(_, double, d, m) => {
            out.writes[0] = unit(double, d);
            out.reads[0] = unit(false, m);
        }
        Op::Fixed { double, d, .. } => {
            out.writes[0] = unit(double, d);
            out.reads[0] = unit(double, d);
        }
        Op::FloatMove(_, _, PC) => return None,
        Op::FloatMove(true, s, _) => out.writes[0] = unit(false, s),
        Op::FloatMove(false, s, _) => out.reads[0] = unit(false, s),
        Op::FloatMoveTwo { to, double, m, .. } => {
            let all = match double {
                true => [unit(true, m), None, None, None],
                false => [unit(false, m), unit(false, (m + 1) & 31), None, None],
            };
            match to {
                true => out.writes = all,
                false => out.reads = all,
            }
        }
        Op::FloatLoad(double, d, _) => out.writes[0] = unit(double, d),
        Op::FloatStore(double, d, _) => out.reads[0] = unit(double, d),
        Op::FloatMany {
            writes,
            double,
            first,
            count,
            ..
        } => {
            let all = if writes {
                &mut out.reads
            } else {
                &mut out.writes
            };
            for (i, one) in (first..first + count).enumerate() {
                *all.get_mut(i)? = unit(double, one);
            }
        }
        Op::FloatHalf { .. }
        | Op::PartFrom(..)
        | Op::PartTo(..)
        | Op::DupReg(..)
        | Op::Same(_)
        | Op::ByPart { .. }
        | Op::Wide { .. }
        | Op::VectorShift { .. }
        | Op::One { .. }
        | Op::Two(..)
        | Op::VectorNumber(..)
        | Op::Ext(..)
        | Op::Lookup(..)
        | Op::DupPart(..)
        | Op::VectorMemory(_) => return None,
        _ => {}
    }
    Some(out)
}

/// The best part of some instructions to have their floats apart. `ends` says which ones never go on,
/// and `jump` where an instruction goes back to, if it does.
pub fn choose(
    all: &[Instruction],
    ends: &dyn Fn(&Op) -> bool,
    jump: &dyn Fn(usize) -> Option<usize>,
) -> Option<Apart> {
    // Nearly no code has them.
    let has_floats = |i: &Instruction| {
        !matches!(
            i.op,
            Op::Data(..)
                | Op::Load(..)
                | Op::Store(..)
                | Op::Jump(_)
                | Op::JumpIf(..)
                | Op::Nothing
        ) && uses(&i.op).is_some_and(|u| u.writes[0].is_some())
    };
    if !all.iter().any(has_floats) {
        return None;
    }
    let mut each = [None; MOST];
    let mut has_any = false;
    for (one, i) in each.iter_mut().zip(all) {
        *one = match i.op {
            Op::Jump(_) => Some(Uses::default()),
            ref op if ends(op) => None,
            ref op => uses(op),
        };
        has_any |= one.is_some_and(|u: Uses| u.writes[0].is_some());
    }
    if !has_any {
        return None;
    }
    let mut best = None;
    let mut most = 0;
    for first in 0..all.len() {
        // From something with floats, or where a loop starts.
        let is_float = each[first].is_some_and(|u| u.writes[0].is_some() || u.reads[0].is_some());
        let is_loop = (first..all.len()).any(|j| jump(j) == Some(first));
        if !is_float && !is_loop {
            continue;
        }
        if let Some((apart, worth)) = from(first, &each[..all.len()], jump)
            && worth > most
        {
            (best, most) = (Some(apart), worth);
        }
    }
    best
}

/// The longest part from an instruction, and how much is won.
fn from(
    first: usize,
    each: &[Option<Uses>],
    jump: &dyn Fn(usize) -> Option<usize>,
) -> Option<(Apart, i32)> {
    let mut out = Apart::default();
    let mut end = first;
    'all: while let Some(Some(uses)) = each.get(end) {
        let mut next = out;
        for (unit, writes) in
            (uses.reads.iter().map(|u| (u, false))).chain(uses.writes.iter().map(|u| (u, true)))
        {
            let Some(unit) = *unit else {
                continue;
            };
            let place = match next.find(unit.double, unit.n) {
                Some(place) => place,
                None if next.count as usize == UNITS => break 'all,
                None if next.units().iter().any(|u| u.meets(unit)) => break 'all,
                None => {
                    next.units[next.count as usize] = unit;
                    next.count += 1;
                    next.count as usize - 1
                }
            };
            next.written |= u16::from(writes) << place;
        }
        out = next;
        end += 1;
    }
    // Nobody can come in after the start, nor go back to before it.
    loop {
        let wrong = (0..each.len()).find_map(|j| {
            let to = jump(j)?;
            let is_in = (first..end).contains(&j);
            if is_in && to < first {
                Some(j)
            } else if !is_in && first < to && to < end {
                Some(to)
            } else {
                None
            }
        });
        match wrong {
            Some(until) => end = until,
            None => break,
        }
    }
    let is_loop = |i: usize, end: usize| (i..end).any(|j| jump(j).is_some_and(|to| to <= i));
    while end > first {
        let last = each[end - 1]?;
        let is_float = last.writes[0].is_some() || last.reads[0].is_some();
        if is_float || is_loop(end - 1, end) {
            break;
        }
        end -= 1;
    }
    // What was only after that does not count.
    let has = |unit: Unit, writes: bool| {
        each[first..end]
            .iter()
            .flatten()
            .any(|u| u.writes.contains(&Some(unit)) || !writes && u.reads.contains(&Some(unit)))
    };
    let mut kept = Apart {
        first: first as u8,
        end: end as u8,
        ..Apart::default()
    };
    for &unit in out.units() {
        if has(unit, false) {
            kept.written |= u16::from(has(unit, true)) << kept.count;
            kept.units[usize::from(kept.count)] = unit;
            kept.count += 1;
        }
    }
    let mut won = 0;
    for (i, one) in (first..end).zip(each[first..end].iter().flatten()) {
        let writes = one.writes.iter().flatten().count();
        let reads = one.reads.iter().flatten().filter(|u| !u.is_first()).count();
        let times = if is_loop(i, end) { LOOP } else { 1 };
        won += (writes + reads) as u32 * times;
    }
    let cost = u32::from(kept.count) + kept.written.count_ones();
    (won > cost).then(|| (kept, (won - cost).cast_signed()))
}
