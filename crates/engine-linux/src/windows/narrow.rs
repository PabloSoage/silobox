//! The system calls of programs of 32 bits, for the i386.
//!
//! They have other numbers, and their structures have other sizes. Everything becomes a call of
//! 64 bits, which goes through the same checks as any other: what a program gives is written again
//! as the other call wants it, out of the reach of the program, and what it tells goes back.

use std::ops::Range;

use crate::errno::Errno;
use crate::memory::PAGE;
use crate::processes::me;
use crate::shared::kernel;
use crate::thread::Block;
use crate::{Answer, calls};

/// The number of the calls that go back from the handler of a signal.
pub const RETURN: u64 = 119;
/// The same for handlers that wanted to know more.
pub const LONG_RETURN: u64 = 173;

/// Who makes the calls.
pub trait Program {
    /// What it has at an address.
    fn read(&mut self, at: u64, size: u64) -> Result<Vec<u8>, Errno>;
    /// Leaves something there.
    fn write(&mut self, at: u64, bytes: &[u8]) -> Result<(), Errno>;
    /// Room for something of 64 bits, until the call is over. It has anything.
    fn room(&mut self, size: u64) -> Result<u64, Errno>;
    /// Makes a call of 64 bits.
    fn call(&mut self, number: u64, a: [u64; 6]) -> Answer;
    /// Gives a segment to the thread: which one, or `u32::MAX` for any, and where it starts.
    fn segment(&mut self, which: u32, start: u32) -> Result<u32, Errno>;
}

/// A number that may be less than zero.
fn signed(value: u64) -> u64 {
    i64::from(value as u32 as i32).cast_unsigned()
}

/// A number in two halves.
fn whole(low: u64, high: u64) -> u64 {
    high << 32 | low & 0xffff_ffff
}

/// An identifier of 16 bits, where the last one is for none.
fn id(value: u64) -> u64 {
    match value & 0xffff {
        0xffff => u64::from(u32::MAX),
        other => other,
    }
}

/// The opposite: those that do not fit are of nobody.
fn short_id(value: u32) -> u16 {
    u16::try_from(value).unwrap_or(65534)
}

fn word(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn long(bytes: &[u8], at: usize) -> u64 {
    whole(word(bytes, at).into(), word(bytes, at + 4).into())
}

/// Numbers, one after another.
#[derive(Default)]
struct Out(Vec<u8>);

impl Out {
    fn u16(mut self, value: u16) -> Self {
        self.0.extend(value.to_le_bytes());
        self
    }
    fn u32(mut self, value: u32) -> Self {
        self.0.extend(value.to_le_bytes());
        self
    }
    fn u64(mut self, value: u64) -> Self {
        self.0.extend(value.to_le_bytes());
        self
    }
}

/// Each number of 32 bits, as one of 64 with the same sign.
fn wider(bytes: &[u8]) -> Vec<u8> {
    let words = bytes.as_chunks::<4>().0.iter();
    words
        .flat_map(|w| i64::from(i32::from_le_bytes(*w)).to_le_bytes())
        .collect()
}

/// The opposite. What does not fit is left as large as it can be.
fn narrower(bytes: &[u8]) -> Vec<u8> {
    let words = bytes.as_chunks::<8>().0.iter();
    words
        .map(|w| i64::from_le_bytes(*w))
        .flat_map(|w| {
            let least = w.clamp(i32::MIN.into(), i32::MAX.into());
            (least as i32).to_le_bytes()
        })
        .collect()
}

/// `siginfo_t`, from the one of 64 bits.
pub fn info(from: &[u8]) -> [u8; 128] {
    let (signal, code) = (word(from, 0), word(from, 8).cast_signed());
    let mut out = [0; 128];
    out[..12].copy_from_slice(&from[..12]);
    let mut put = |at: usize, value: u32| out[at..at + 4].copy_from_slice(&value.to_le_bytes());
    if code > 0 && matches!(signal, 4 | 5 | 7 | 8 | 11 | 31) {
        // The address, and for a call that was not allowed, its number and whose it is.
        put(12, word(from, 16));
        if signal == 31 {
            put(16, word(from, 24));
            put(20, word(from, 28));
        }
    } else {
        // Who sent it, or the number of the clock, and what comes with it. For children, the times
        // follow.
        for (to, at) in [(12, 16), (16, 20), (20, 24), (24, 32), (28, 40)] {
            put(to, word(from, at));
        }
    }
    out
}

/// The opposite, for those that programs send.
pub fn long_info(from: &[u8]) -> Vec<u8> {
    let mut out = from[..12].to_vec();
    out.extend([0; 4]);
    out.extend(&from[12..24]);
    out.resize(128, 0);
    out
}

/// What there is to do with most calls: another number, and which of what it gets may be less than
/// zero. The rest are in [`Narrow::serve`].
fn same(number: u32) -> Option<u64> {
    Some(match number {
        1 => 60,
        2 => 57,
        3 => 0,
        4 => 1,
        5 => 2,
        6 => 3,
        8 => 85,
        9 => 86,
        10 => 87,
        12 => 80,
        14 => 133,
        15 => 90,
        20 => 39,
        21 => 165,
        26 => 101,
        27 => 37,
        29 => 34,
        33 => 21,
        36 => 162,
        37 => 62,
        38 => 82,
        39 => 83,
        40 => 84,
        41 => 32,
        42 => 22,
        45 => 12,
        51 => 163,
        52 => 166,
        57 => 109,
        60 => 95,
        61 => 161,
        63 => 33,
        64 => 110,
        65 => 111,
        66 => 112,
        74 => 170,
        83 => 88,
        85 => 89,
        87 => 167,
        88 => 169,
        91 => 11,
        94 => 91,
        96 => 140,
        97 => 141,
        101 => 173,
        103 => 103,
        110 => 172,
        111 => 153,
        115 => 168,
        118 => 74,
        121 => 171,
        122 => 63,
        125 => 10,
        128 => 175,
        129 => 176,
        132 => 121,
        133 => 81,
        136 => 135,
        143 => 73,
        144 => 26,
        147 => 124,
        148 => 75,
        150..=153 => u64::from(number) - 1,
        154..=157 => u64::from(number) - 12,
        158 => 24,
        159 | 160 => u64::from(number) - 13,
        163 => 25,
        168 => 7,
        175 => 14,
        176 => 127,
        183 => 79,
        184 => 125,
        185 => 126,
        190 => 58,
        // Those of the users, with numbers of 32 bits.
        198 => 94,
        199 => 102,
        200 => 104,
        201 => 107,
        202 => 108,
        203 => 113,
        204 => 114,
        205 => 115,
        206 => 116,
        207 => 93,
        208 => 117,
        209 => 118,
        210 => 119,
        211 => 120,
        212 => 92,
        213 => 105,
        214 => 106,
        215 => 122,
        216 => 123,
        217 => 155,
        218 => 27,
        219 => 28,
        220 => 217,
        224 => 186,
        226..=237 => u64::from(number) - 38,
        238 => 200,
        239 => 40,
        252 => 231,
        254 => 213,
        255 => 233,
        256 => 232,
        258 => 218,
        262 => 225,
        263 => 226,
        270 => 234,
        274 => 237,
        275 => 239,
        276 => 238,
        278 => 241,
        286..=290 => u64::from(number) - 38,
        291..=293 => u64::from(number) - 38,
        295..=298 => u64::from(number) - 38,
        301..=307 => u64::from(number) - 38,
        310 => 272,
        311 => 273,
        312 => 274,
        313 => 275,
        315 => 276,
        318 => 309,
        319 => 281,
        321 => 282,
        322 => 283,
        323 => 284,
        327..=332 => u64::from(number) - 38,
        336 => 298,
        338 => 300,
        340 => 302,
        344 => 306,
        346 => 308,
        349 => 312,
        351..=353 => u64::from(number) - 37,
        355 | 356 => u64::from(number) - 37,
        357 => 321,
        359 => 41,
        360 => 53,
        361 => 49,
        362 => 42,
        363 => 50,
        364 => 288,
        367 => 51,
        368 => 52,
        369 => 44,
        371 => 45,
        373 => 48,
        374..=377 => u64::from(number) - 51,
        380..=383 => u64::from(number) - 51,
        386 => 334,
        393 => 64,
        395 => 29,
        398 => 67,
        399 => 68,
        // What only the calls for times of 32 bits had different. The structures that tell a time
        // are right as they are.
        403 => 228,
        406 => 229,
        408 => 224,
        410 => 287,
        423 => 148,
        425..=434 | 436..=440 | 442..=471 => number.into(),
        _ => return None,
    })
}

/// The number of 64 bits of a call that waits, for those that a signal ends in its own way.
pub fn waits(number: u64) -> u64 {
    match number as u32 {
        29 | 72 | 179 => 130,
        82 | 142 | 308 | 413 => 23,
        162 | 267 | 407 => 35,
        168 | 309 | 414 => 7,
        117 => 65,
        177 | 421 => 128,
        256 | 319 | 441 => 232,
        400 => 69,
        401 => 70,
        420 => 220,
        // It is asked whether it takes a lock, that signals do not end.
        240 | 422 => 202,
        _ => u64::MAX,
    }
}

/// Makes a call of 32 bits.
pub fn serve(program: &mut impl Program, number: u64, a: [u64; 6]) -> Answer {
    let number = number as u32;
    if let Some(number) = same(number) {
        return program.call(number, a);
    }
    Narrow { program }.serve(number, a)
}

/// Where what is of 64 bits goes: each thread has its own.
const DESK: u64 = 128 << 10;

/// The call that a thread is making.
struct Desk<'a> {
    block: &'a mut Block,
    used: u64,
    /// What did not fit.
    more: Vec<Range<u64>>,
}

/// Serves the call in the registers of `block`.
pub fn answer(block: &mut Block, number: u64, a: [u64; 6]) -> Answer {
    const EXIT: u64 = 1;
    const UNMAP: u64 = 91;
    if number == EXIT {
        let left = std::mem::take(&mut block.registers.left);
        if left != 0 {
            let _ = kernel(|k| me(k, |p| p.memory.unmap(left..left + LEFT)));
        }
        let desk = std::mem::take(&mut block.registers.desk);
        if desk != 0 {
            let _ = kernel(|k| me(k, |p| p.memory.unmap(desk..desk + DESK)));
        }
    }
    if number == UNMAP
        && let Some(answer) = unmap_stack(block, a[0], a[1])
    {
        return answer;
    }
    let mut desk = Desk {
        block,
        used: 0,
        more: Vec::new(),
    };
    let answer = serve(&mut desk, number, a);
    for range in std::mem::take(&mut desk.more) {
        // After `execve` nothing of this is there.
        let _ = kernel(|k| me(k, |p| p.memory.unmap(range)));
    }
    answer
}

/// How much of a stack is left, for exceptions to fit.
const LEFT: u64 = 4 * PAGE;

/// Takes away the stack where a thread is, which is the last thing that those of musl do before
/// they end. It does not use it any more, but what has taken the place of its calls does: a part is
/// left until then. Nothing if this is something else.
fn unmap_stack(block: &mut Block, from: u64, size: u64) -> Option<Answer> {
    let end = from.checked_add(size)?.next_multiple_of(PAGE);
    let last = block.registers.rsp.next_multiple_of(PAGE);
    let left = last.saturating_sub(LEFT);
    if !from.is_multiple_of(PAGE) || left < from || last > end || block.registers.left != 0 {
        return None;
    }
    let done = kernel(|k| {
        me(k, |p| {
            for range in [from..left, last..end] {
                if !range.is_empty() {
                    p.memory.unmap(range)?;
                }
            }
            Ok(0)
        })
    });
    block.registers.left = left;
    Some(done)
}

fn new_desk(size: u64) -> Result<u64, Errno> {
    kernel(|k| me(k, |p| p.memory.map_apart(size)))
}

impl Program for Desk<'_> {
    fn read(&mut self, at: u64, size: u64) -> Result<Vec<u8>, Errno> {
        kernel(|k| me(k, |p| p.memory.read(at, size).map(<[u8]>::to_vec)))
    }

    fn write(&mut self, at: u64, bytes: &[u8]) -> Result<(), Errno> {
        kernel(|k| me(k, |p| p.memory.put(at, bytes)))
    }

    fn room(&mut self, size: u64) -> Result<u64, Errno> {
        const ALIGN: u64 = 16;
        let size = size.next_multiple_of(ALIGN);
        if self.used + size > DESK {
            let at = new_desk(size)?;
            self.more.push(at..at + size.next_multiple_of(PAGE));
            return Ok(at);
        }
        if self.block.registers.desk == 0 {
            self.block.registers.desk = new_desk(DESK)?;
        }
        let at = self.block.registers.desk + self.used;
        self.used += size;
        Ok(at)
    }

    fn call(&mut self, number: u64, a: [u64; 6]) -> Answer {
        if crate::audit::is_on() {
            crate::audit::before(number, &a, self.block.registers.caller());
        }
        let answer = calls::ask(self.block, number, a);
        if crate::audit::is_on() {
            let from = self.block.registers.caller();
            crate::audit::served(number, &a, answer.err().map(|e| e.0), from);
        }
        answer
    }

    fn segment(&mut self, which: u32, start: u32) -> Result<u32, Errno> {
        self.block.set_segment(which, start).ok_or(Errno::INVAL)
    }
}

struct Narrow<'a, P> {
    program: &'a mut P,
}

impl<P: Program> Narrow<'_, P> {
    fn read(&mut self, at: u64, size: u64) -> Result<Vec<u8>, Errno> {
        self.program.read(at, size)
    }

    fn write(&mut self, at: u64, bytes: &[u8]) -> Result<(), Errno> {
        self.program.write(at, bytes)
    }

    fn call(&mut self, number: u64, a: [u64; 6]) -> Answer {
        self.program.call(number, a)
    }

    /// Room with this inside.
    fn with(&mut self, bytes: &[u8]) -> Result<u64, Errno> {
        let at = self.program.room(bytes.len() as u64)?;
        self.write(at, bytes)?;
        Ok(at)
    }

    /// Room with what `change` makes of `size` bytes of the program. 0 stays so.
    fn given(
        &mut self,
        at: u64,
        size: u64,
        change: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Result<u64, Errno> {
        if at == 0 {
            return Ok(0);
        }
        let bytes = self.read(at, size)?;
        self.with(&change(&bytes))
    }

    /// Makes a call that tells something of `size` bytes, if the program wants it, and leaves for it
    /// what `change` makes of that. `place` is where in `a` the call has the address.
    fn told(
        &mut self,
        number: u64,
        mut a: [u64; 6],
        place: usize,
        size: u64,
        change: impl FnOnce(&[u8]) -> Result<Vec<u8>, Errno>,
    ) -> Answer {
        let to = a[place];
        if to == 0 {
            return self.call(number, a);
        }
        a[place] = self.program.room(size)?;
        let answer = self.call(number, a)?;
        let bytes = self.read(a[place], size)?;
        self.write(to, &change(&bytes)?)?;
        Ok(answer)
    }

    /// A time, in seconds and the rest. `is_wide` tells that it has numbers of 64 bits, but only
    /// half of the second one counts.
    fn time(&mut self, at: u64, is_wide: bool) -> Result<u64, Errno> {
        self.times(at, 1, is_wide)
    }

    /// Several of them.
    fn times(&mut self, at: u64, count: u64, is_wide: bool) -> Result<u64, Errno> {
        if !is_wide {
            return self.given(at, 8 * count, wider);
        }
        self.given(at, 16 * count, |bytes| {
            let all = bytes.as_chunks::<16>().0.iter();
            all.flat_map(|t| Out::default().u64(long(t, 0)).u64(word(t, 8).into()).0)
                .collect()
        })
    }

    /// The text of a list of pieces of memory.
    fn pieces(&mut self, at: u64, count: u64) -> Result<Vec<u8>, Errno> {
        const MOST: u64 = 1024;
        let count = count & 0xffff_ffff;
        if count > MOST {
            return Err(Errno::INVAL);
        }
        let bytes = self.read(at, count * 8)?;
        let mut out = Out::default();
        for piece in bytes.as_chunks::<8>().0 {
            if word(piece, 4).cast_signed() < 0 {
                return Err(Errno::INVAL);
            }
            let (at, size) = (word(piece, 0), word(piece, 4));
            out = out.u64(at.into()).u64(size.into());
        }
        Ok(out.0)
    }

    fn vector(&mut self, at: u64, count: u64) -> Result<u64, Errno> {
        let pieces = self.pieces(at, count)?;
        self.with(&pieces)
    }

    /// A set of descriptors, which here may end at half a word.
    fn set(&mut self, at: u64, count: u64) -> Result<u64, Errno> {
        let count = (count & 0xffff_ffff).min(1 << 20);
        self.given(at, count.div_ceil(32) * 4, |bytes| {
            let mut out = bytes.to_vec();
            out.resize(out.len().next_multiple_of(8), 0);
            out
        })
    }

    /// `select` and `pselect6`: `a` has the count, the sets and the rest as it is.
    fn select(&mut self, number: u64, a: [u64; 6]) -> Answer {
        let mut new = a;
        for place in 1..4 {
            new[place] = self.set(a[place], a[0])?;
        }
        let answer = self.call(number, new)?;
        let size = (a[0] & 0xffff_ffff).min(1 << 20).div_ceil(32) * 4;
        for place in 1..4 {
            if a[place] != 0 {
                let bytes = self.read(new[place], size)?;
                self.write(a[place], &bytes)?;
            }
        }
        Ok(answer)
    }

    /// `stat` and the like, for the structure with large files or for the first one.
    fn stat(&mut self, number: u64, a: [u64; 6], place: usize, is_large: bool) -> Answer {
        const SIZE: u64 = 144;
        self.told(number, a, place, SIZE, |b| {
            let device = |at: usize| long(b, at);
            let (inode, links) = (long(b, 8), long(b, 16));
            let (mode, user, group) = (word(b, 24), word(b, 28), word(b, 32));
            let (size, block, blocks) = (long(b, 48), long(b, 56), long(b, 64));
            let times = [72, 80, 88, 96, 104, 112].map(|at| long(b, at) as u32);
            let mut out = Out::default();
            if is_large {
                out = out.u64(device(0)).u32(0).u32(inode as u32).u32(mode);
                out = out.u32(links as u32).u32(user).u32(group);
                out = out.u64(device(40)).u32(0).u64(size).u32(block as u32);
                out = out.u64(blocks);
                out = times.into_iter().fold(out, Out::u32).u64(inode);
                return Ok(out.0);
            }
            if size > i32::MAX as u64 {
                return Err(Errno::OVERFLOW);
            }
            out = out.u32(device(0) as u32).u32(inode as u32).u16(mode as u16);
            out = out.u16(links as u16).u16(short_id(user));
            out = out.u16(short_id(group)).u32(device(40) as u32);
            out = out.u32(size as u32).u32(block as u32).u32(blocks as u32);
            Ok(times.into_iter().fold(out, Out::u32).u64(0).0)
        })
    }

    /// `statfs`, for the structure with large disks or for the first one.
    fn statfs(&mut self, number: u64, a: [u64; 6], is_large: bool) -> Answer {
        const SIZE: u64 = 120;
        self.told(number, a, 1, SIZE, |b| {
            let all: Vec<u64> = (0..7).map(|i| long(b, i * 8)).collect();
            let rest = [56, 60, 64, 72, 80].map(|at| word(b, at));
            let mut out = Out::default().u32(all[0] as u32).u32(all[1] as u32);
            for &value in &all[2..] {
                out = if is_large {
                    out.u64(value)
                } else {
                    out.u32(u32::try_from(value).map_err(|_| Errno::OVERFLOW)?)
                };
            }
            out = rest.into_iter().fold(out, Out::u32);
            Ok(out.u64(0).u64(0).0)
        })
    }

    /// `getdents`, in the place where the other one leaves what it tells, which is never shorter.
    fn folder(&mut self, a: [u64; 6]) -> Answer {
        const HEAD: usize = 19;
        let size = self.call(217, a)?;
        let all = self.read(a[1], size)?;
        let (mut at, mut out) = (0, Vec::new());
        while at + HEAD <= all.len() {
            let length = usize::from(u16::from_le_bytes([all[at + 16], all[at + 17]]));
            let Some(one) = all.get(at..at + length).filter(|o| o.len() > HEAD) else {
                break;
            };
            let name = one[HEAD..].split(|&b| b == 0).next().unwrap_or_default();
            let size = (10 + name.len() + 2).next_multiple_of(4);
            let start = out.len();
            out.extend(word(one, 0).to_le_bytes());
            out.extend(word(one, 8).to_le_bytes());
            out.extend((size as u16).to_le_bytes());
            out.extend(name);
            out.resize(start + size - 1, 0);
            out.push(one[18]);
            at += length;
        }
        self.write(a[1], &out)?;
        Ok(out.len() as u64)
    }

    /// A lock of a file, and what the call for 64 bits is.
    fn lock(&mut self, a: [u64; 6], command: u64, is_large: bool) -> Answer {
        const SIZE: u64 = 32;
        let from = if is_large { 24 } else { 16 };
        let lock = self.given(a[2], from, |b| {
            let (start, length, process) = match is_large {
                true => (long(b, 4), long(b, 12), word(b, 20)),
                false => (
                    signed(word(b, 4).into()),
                    signed(word(b, 8).into()),
                    word(b, 12),
                ),
            };
            let out = Out::default().u32(word(b, 0)).u32(0);
            out.u64(start).u64(length).u32(process).u32(0).0
        })?;
        let answer = self.call(72, [a[0], command, lock, 0, 0, 0])?;
        if matches!(command, 5 | 36) {
            let b = self.read(lock, SIZE)?;
            let (start, length, process) = (long(&b, 8), long(&b, 16), word(&b, 24));
            let out = Out::default().u32(word(&b, 0));
            let out = match is_large {
                true => out.u64(start).u64(length).u32(process),
                false => out.u32(start as u32).u32(length as u32).u32(process),
            };
            self.write(a[2], &out.0)?;
        }
        Ok(answer)
    }

    fn fcntl(&mut self, a: [u64; 6]) -> Answer {
        match a[1] {
            5..=7 => self.lock(a, a[1], false),
            12..=14 => self.lock(a, a[1] - 7, true),
            36..=38 => self.lock(a, a[1], true),
            _ => self.call(72, a),
        }
    }

    /// The things that go with a message, for the call of 64 bits.
    fn wide_extras(&mut self, at: u64, size: u64) -> Result<Vec<u8>, Errno> {
        const HEAD: usize = 12;
        let all = self.read(at, size)?;
        let (mut at, mut out) = (0, Vec::new());
        while at + HEAD <= all.len() {
            let length = word(&all, at) as usize;
            let one = all
                .get(at..at.saturating_add(length))
                .filter(|o| o.len() >= HEAD)
                .ok_or(Errno::INVAL)?;
            out.extend((length as u64 + 4).to_le_bytes());
            out.extend(&one[4..]);
            // `sendmsg` wants the last one without anything after it only if it was so.
            at += length.next_multiple_of(4);
            if at < all.len() {
                out.resize(out.len().next_multiple_of(8), 0);
            }
        }
        Ok(out)
    }

    /// The opposite, in at most `room` bytes. Tells whether all of it fits.
    fn narrow_extras(all: &[u8], room: usize) -> (Vec<u8>, bool) {
        const HEAD: usize = 16;
        let (mut at, mut out) = (0, Vec::new());
        while at + HEAD <= all.len() {
            let length = long(all, at) as usize;
            let Some(one) = all
                .get(at..at.saturating_add(length))
                .filter(|o| o.len() >= HEAD)
            else {
                break;
            };
            out.resize(out.len().next_multiple_of(4), 0);
            if out.len() + length - 4 > room {
                return (out, false);
            }
            out.extend((length as u32 - 4).to_le_bytes());
            out.extend(&one[8..]);
            at += length.next_multiple_of(8);
        }
        // Whoever reads looks for the next one after this space.
        let size = out.len().next_multiple_of(4).min(room);
        out.resize(size, 0);
        (out, true)
    }

    /// A message to send, or to fill.
    fn message(&mut self, at: u64, sends: bool) -> Result<u64, Errno> {
        const HEAD: u64 = 28;
        let head = self.read(at, HEAD)?;
        let get = |place: usize| u64::from(word(&head, place));
        let pieces = self.vector(get(8), get(12)).map_err(|e| match e {
            Errno::INVAL => Errno::MSGSIZE,
            other => other,
        })?;
        let (extras, size) = match (get(16), get(20)) {
            (0, _) | (_, 0) => (0, 0),
            (at, size) if sends => {
                let all = self.wide_extras(at, size)?;
                (self.with(&all)?, all.len() as u64)
            }
            // Each thing takes a bit more, but no more things have to fit.
            (_, size) => {
                let size = size + if size < 40 { 4 } else { 12 };
                (self.program.room(size)?, size)
            }
        };
        let out = Out::default().u64(get(0)).u32(word(&head, 4)).u32(0);
        let out = out.u64(pieces).u64(get(12)).u64(extras).u64(size);
        self.with(&out.u32(word(&head, 24)).u32(0).0)
    }

    /// Tells the program about a message that has come.
    fn message_back(&mut self, at: u64, from: u64) -> Result<(), Errno> {
        const SIZE: u64 = 56;
        const CUT: u32 = 8;
        let new = self.read(from, SIZE)?;
        let old = self.read(at, 28)?;
        let mut flags = word(&new, 48);
        let (to, room) = (word(&old, 16), word(&old, 20) as usize);
        let mut extras = Vec::new();
        if to != 0 && long(&new, 40) != 0 {
            let all = self.read(long(&new, 32), long(&new, 40))?;
            let fits;
            (extras, fits) = Self::narrow_extras(&all, room);
            if !fits {
                flags |= CUT;
            }
            self.write(to.into(), &extras)?;
        }
        self.write(at + 4, &word(&new, 8).to_le_bytes())?;
        let rest = Out::default().u32(extras.len() as u32).u32(flags);
        self.write(at + 20, &rest.0)
    }

    /// `sendmmsg` and `recvmmsg`: several messages. `time` is already as the other call wants it.
    fn messages(&mut self, number: u64, a: [u64; 6], time: u64) -> Answer {
        const SMALL: u64 = 32;
        const LARGE: u64 = 64;
        // They may always do fewer.
        let count = (a[2] & 0xffff_ffff).min(64);
        let sends = number == 307;
        let list = self.program.room(count * LARGE)?;
        for i in 0..count {
            let one = self.message(a[1] + i * SMALL, sends)?;
            let one = self.read(one, 56)?;
            self.write(list + i * LARGE, &one)?;
        }
        let done = self.call(number, [a[0], list, count, a[3], time, 0])?;
        for i in 0..done.min(count) {
            let (from, to) = (list + i * LARGE, a[1] + i * SMALL);
            if !sends {
                self.message_back(to, from)?;
            }
            let size = self.read(from + 56, 4)?;
            self.write(to + 28, &size)?;
        }
        Ok(done)
    }

    /// `socketcall`: which one, and where what it gets is.
    fn socket(&mut self, which: u64, at: u64) -> Answer {
        const COUNTS: [u64; 21] = [
            0, 3, 3, 3, 2, 3, 3, 3, 4, 4, 4, 6, 6, 2, 5, 5, 3, 3, 4, 5, 4,
        ];
        /// The same as calls of 32 bits, that came later.
        const CALLS: [u32; 21] = [
            0, 359, 361, 362, 363, 364, 367, 368, 360, 369, 371, 369, 371, 373, 366, 365, 370, 372,
            364, 337, 345,
        ];
        let which = which as usize;
        let Some(&count) = COUNTS.get(which).filter(|&&c| c != 0) else {
            return Err(Errno::INVAL);
        };
        let given = self.read(at, count * 4)?;
        let mut a = [0; 6];
        for (i, value) in a.iter_mut().enumerate().take(count as usize) {
            *value = word(&given, i * 4).into();
        }
        serve(self.program, CALLS[which].into(), a)
    }

    /// `setsockopt` and `getsockopt`.
    fn option(&mut self, a: [u64; 6], changes: bool) -> Answer {
        const TIMES: [u64; 2] = [20, 21];
        const FILTERS: [u64; 2] = [26, 51];
        let is_time = a[1] == 1 && TIMES.contains(&a[2]);
        if changes && is_time {
            if a[4] < 8 {
                return Err(Errno::INVAL);
            }
            let time = self.time(a[3], false)?;
            return self.call(54, [a[0], a[1], a[2], time, 16, 0]);
        }
        if changes && a[1] == 1 && FILTERS.contains(&a[2]) {
            let steps = self.steps(a[3])?;
            return self.call(54, [a[0], a[1], a[2], steps, 16, 0]);
        }
        if changes || !is_time {
            return self.call(if changes { 54 } else { 55 }, a);
        }
        let room = word(&self.read(a[4], 4)?, 0) as usize;
        let size = self.with(&16_u32.to_le_bytes())?;
        let to = self.program.room(16)?;
        self.call(55, [a[0], a[1], a[2], to, size, 0])?;
        let mut time = narrower(&self.read(to, 16)?);
        time.truncate(room);
        self.write(a[3], &time)?;
        self.write(a[4], &(time.len() as u32).to_le_bytes())?;
        Ok(0)
    }

    /// The steps of a filter: how many, and where.
    fn steps(&mut self, at: u64) -> Result<u64, Errno> {
        self.given(at, 8, |b| {
            Out::default()
                .u64(u64::from(word(b, 0) & 0xffff))
                .u64(word(b, 4).into())
                .0
        })
    }

    /// The network cards that `ioctl` tells about: their structure has an address.
    fn cards(&mut self, a: [u64; 6]) -> Answer {
        const SMALL: usize = 32;
        const LARGE: usize = 40;
        if a[1] != 0x8912 {
            let from = self.read(a[2], SMALL as u64)?;
            let to = self.program.room(LARGE as u64)?;
            let mut bytes = from;
            bytes.resize(LARGE, 0);
            self.write(to, &bytes)?;
            let answer = self.call(16, [a[0], a[1], to, 0, 0, 0])?;
            let bytes = self.read(to, SMALL as u64)?;
            self.write(a[2], &bytes)?;
            return Ok(answer);
        }
        let head = self.read(a[2], 8)?;
        let (count, to) = (word(&head, 0) as usize / SMALL, word(&head, 4));
        let wanted = if to == 0 { 0 } else { count * LARGE };
        let list = match wanted {
            0 => 0,
            size => self.program.room(size as u64)?,
        };
        let both = Out::default().u32(wanted as u32).u32(0).u64(list);
        let both = self.with(&both.0)?;
        self.call(16, [a[0], a[1], both, 0, 0, 0])?;
        let size = word(&self.read(both, 4)?, 0) as usize;
        if to != 0 {
            let all = self.read(list, size as u64)?;
            let all = all.as_chunks::<LARGE>().0.iter();
            let all: Vec<u8> = all.flat_map(|c| c[..SMALL].to_vec()).collect();
            self.write(to.into(), &all)?;
        }
        self.write(a[2], &((size / LARGE * SMALL) as u32).to_le_bytes())?;
        Ok(0)
    }

    /// Numbers of 32 bits as a list of 64, until a 0: texts for a new program.
    fn texts(&mut self, at: u64) -> Result<u64, Errno> {
        const STEP: u64 = 1024;
        /// As many as Linux may take.
        const MOST: usize = 8 << 20;
        if at == 0 {
            return Ok(0);
        }
        let mut out = Vec::new();
        let mut at = at;
        loop {
            // Never over the end of a page, as the next may not be there.
            let size = (4096 - at % 4096).min(STEP);
            let size = if size < 4 { 4 } else { size & !3 };
            for one in self.read(at, size)?.as_chunks::<4>().0 {
                let one = u64::from(u32::from_le_bytes(*one));
                out.extend(one.to_le_bytes());
                if one == 0 {
                    return self.with(&out);
                }
            }
            if out.len() > MOST {
                return Err(Errno::TOOBIG);
            }
            at += size;
        }
    }

    /// What `rt_sigaction` and the older ones do. `is_long` tells the newer structure.
    fn action(&mut self, signal: u64, new: u64, old: u64, is_long: bool) -> Answer {
        let size = if is_long { 20 } else { 16 };
        // Who handles it, how, where it goes back to and which ones wait. The order is another.
        let new = self.given(new, size, |b| {
            let get = |at| u64::from(word(b, at));
            let (handler, flags, restorer, blocked) = match is_long {
                true => (get(0), get(4), get(8), long(b, 12)),
                false => (get(0), get(8), get(12), get(4)),
            };
            let out = Out::default().u64(handler).u64(flags);
            out.u64(restorer).u64(blocked).0
        })?;
        self.told(13, [signal, new, old, 8, 0, 0], 2, 32, |b| {
            let [handler, flags, restorer] = [0, 8, 16].map(|at| word(b, at));
            let out = Out::default().u32(handler);
            Ok(match is_long {
                true => out.u32(flags).u32(restorer).u64(long(b, 24)).0,
                false => out.u32(word(b, 24)).u32(flags).u32(restorer).0,
            })
        })
    }

    /// `ipc`: which one, and what it gets.
    fn ipc(&mut self, a: [u64; 6]) -> Answer {
        let (version, which) = (a[0] >> 16 & 0xffff, a[0] & 0xffff);
        let [_, first, second, third, at, fifth] = a;
        match which {
            1 => self.call(65, [first, at, second, 0, 0, 0]),
            4 => {
                let time = self.time(fifth, false)?;
                self.call(220, [first, at, second, time, 0, 0])
            }
            2 => self.call(64, [first, second, third, 0, 0, 0]),
            3 => {
                let value = word(&self.read(at, 4)?, 0);
                self.semaphores(first, second, third, value.into())
            }
            11 => self.send(first, at, second, third),
            12 if version == 0 => {
                let both = self.read(at, 8)?;
                let (at, kind) = (word(&both, 0), word(&both, 4));
                self.receive(first, at.into(), second, signed(kind.into()), third)
            }
            12 => self.receive(first, at, second, signed(fifth), third),
            13 => self.call(68, [first, second, 0, 0, 0, 0]),
            14 => self.queue(first, second, at),
            21 => {
                let place = self.call(30, [first, at, second, 0, 0, 0])?;
                self.write(third, &(place as u32).to_le_bytes())?;
                Ok(0)
            }
            22 => self.call(67, [at, 0, 0, 0, 0, 0]),
            23 => self.call(29, [first, second, third, 0, 0, 0]),
            24 => self.segment(first, second, at),
            _ => Err(Errno::NOSYS),
        }
    }

    /// Sends a message to a queue: its kind has another size.
    fn send(&mut self, queue: u64, at: u64, size: u64, flags: u64) -> Answer {
        let size = u64::from(size as u32);
        if size > 1 << 20 {
            return Err(Errno::INVAL);
        }
        let from = self.read(at, 4 + size)?;
        let mut all = wider(&from[..4]);
        all.extend(&from[4..]);
        let at = self.with(&all)?;
        self.call(69, [queue, at, size, flags, 0, 0])
    }

    fn receive(&mut self, queue: u64, to: u64, size: u64, kind: u64, flags: u64) -> Answer {
        let size = u64::from(size as u32);
        if size > i32::MAX as u64 {
            return Err(Errno::INVAL);
        }
        // No message is larger.
        let room = self.program.room(8 + size.min(1 << 20))?;
        let done = self.call(70, [queue, room, size.min(1 << 20), kind, flags, 0])?;
        let all = self.read(room, 8 + done)?;
        self.write(to, &all[..4])?;
        self.write(to + 4, &all[8..])?;
        Ok(done)
    }

    /// The rights of something shared: 48 bytes that are 36 here.
    fn rights(b: &[u8]) -> Out {
        let out = Out::default().u32(word(b, 0)).u32(word(b, 4));
        let out = out.u32(word(b, 8)).u32(word(b, 12)).u32(word(b, 16));
        out.u32(word(b, 20)).u32(word(b, 24)).u32(0).u32(0)
    }

    /// The opposite. Only the user, the group and the mode count.
    fn wide_rights(b: &[u8]) -> Vec<u8> {
        let mut out = b[..28].to_vec();
        out.resize(48, 0);
        out
    }

    /// `semctl`.
    fn semaphores(&mut self, set: u64, which: u64, command: u64, value: u64) -> Answer {
        const NEW: u64 = 0x100;
        let command = command & !NEW;
        match command {
            // stat, stat of any
            2 | 18 | 20 => self.told(66, [set, which, command, value, 0, 0], 3, 104, |b| {
                let out = Self::rights(b);
                let out = out.u32(word(b, 48)).u32(word(b, 52));
                let out = out.u32(word(b, 64)).u32(word(b, 68));
                Ok(out.u32(word(b, 80)).u32(0).u32(0).0)
            }),
            1 => {
                let new = self.given(value, 36, Self::wide_rights)?;
                self.call(66, [set, which, command, new, 0, 0])
            }
            _ => self.call(66, [set, which, command, value, 0, 0]),
        }
    }

    /// `shmctl`.
    fn segment(&mut self, segment: u64, command: u64, at: u64) -> Answer {
        const NEW: u64 = 0x100;
        let command = command & !NEW;
        match command {
            2 | 13 | 15 => self.told(31, [segment, command, at, 0, 0, 0], 2, 112, |b| {
                let mut out = Self::rights(b).u32(word(b, 48));
                // When it was last used, by whom, and by how many.
                for at in [56, 60, 64, 68, 72, 76, 80, 84, 88, 96, 104] {
                    out = out.u32(word(b, at));
                }
                Ok(out.0)
            }),
            1 => {
                let new = self.given(at, 36, |b| {
                    let mut out = Self::wide_rights(b);
                    out.resize(112, 0);
                    out
                })?;
                self.call(31, [segment, command, new, 0, 0, 0])
            }
            // The limits, and how much there is: words, that here are half.
            3 | 14 => {
                let size = if command == 3 { 72 } else { 48 };
                self.told(31, [segment, command, at, 0, 0, 0], 2, size, |b| {
                    Ok(narrower(b))
                })
            }
            _ => self.call(31, [segment, command, at, 0, 0, 0]),
        }
    }

    /// `msgctl`.
    fn queue(&mut self, queue: u64, command: u64, at: u64) -> Answer {
        const NEW: u64 = 0x100;
        let command = command & !NEW;
        match command {
            2 | 11 | 13 => self.told(71, [queue, command, at, 0, 0, 0], 2, 120, |b| {
                let mut out = Self::rights(b);
                for at in [48, 52, 56, 60, 64, 68, 72, 80, 88, 96, 100] {
                    out = out.u32(word(b, at));
                }
                Ok(out.u32(0).u32(0).0)
            }),
            1 => {
                let new = self.given(at, 88, |b| {
                    let mut out = Self::wide_rights(b);
                    out.resize(88, 0);
                    out.extend(u64::from(word(b, 68)).to_le_bytes());
                    out.resize(120, 0);
                    out
                })?;
                self.call(71, [queue, command, new, 0, 0, 0])
            }
            _ => self.call(71, [queue, command, at, 0, 0, 0]),
        }
    }

    /// Limits of 32 bits, where the largest number is for none.
    fn wide_limit(b: &[u8]) -> Vec<u8> {
        let one = |at| match word(b, at) {
            u32::MAX => u64::MAX,
            other => other.into(),
        };
        Out::default().u64(one(0)).u64(one(4)).0
    }

    fn limit(b: &[u8], most: u32) -> Vec<u8> {
        let one = |at| u32::try_from(long(b, at)).unwrap_or(u32::MAX).min(most);
        Out::default().u32(one(0)).u32(one(8)).0
    }

    /// `sigevent`: the value has another size.
    fn event(&mut self, at: u64) -> Result<u64, Errno> {
        self.given(at, 64, |b| {
            let mut out = u64::from(word(b, 0)).to_le_bytes().to_vec();
            out.extend(&b[4..12]);
            out.extend(u64::from(word(b, 12)).to_le_bytes());
            out.extend(u64::from(word(b, 16)).to_le_bytes());
            out.resize(64, 0);
            out
        })
    }

    /// The mask that `pselect6` gets, with its size.
    fn mask(&mut self, at: u64) -> Result<u64, Errno> {
        self.given(at, 8, |b| {
            let out = Out::default().u64(word(b, 0).into());
            out.u64(word(b, 4).into()).0
        })
    }

    /// Time that is told with numbers of 32 bits.
    #[allow(clippy::unnecessary_wraps, reason = "as the others")]
    fn short(b: &[u8]) -> Result<Vec<u8>, Errno> {
        Ok(narrower(b))
    }

    /// How much of the computer has been used: two times and fourteen numbers.
    const USAGE: u64 = 144;

    fn serve(&mut self, number: u32, a: [u64; 6]) -> Answer {
        match number {
            7 => self.call(61, [a[0], a[1], a[2], 0, 0, 0]),
            11 | 358 => {
                let at = usize::from(number == 358);
                let mut a = a;
                a[at + 1] = self.texts(a[at + 1])?;
                a[at + 2] = self.texts(a[at + 2])?;
                self.call(if at == 0 { 59 } else { 322 }, a)
            }
            13 => self.told(201, a, 0, 8, |b| Ok(b[..4].to_vec())),
            // Users, with numbers of 16 bits.
            16 => self.call(94, [a[0], id(a[1]), id(a[2]), 0, 0, 0]),
            182 => self.call(92, [a[0], id(a[1]), id(a[2]), 0, 0, 0]),
            95 => self.call(93, [a[0], id(a[1]), id(a[2]), 0, 0, 0]),
            23 => self.call(105, [id(a[0]), 0, 0, 0, 0, 0]),
            46 => self.call(106, [id(a[0]), 0, 0, 0, 0, 0]),
            70 => self.call(113, [id(a[0]), id(a[1]), 0, 0, 0, 0]),
            71 => self.call(114, [id(a[0]), id(a[1]), 0, 0, 0, 0]),
            138 => self.call(122, [id(a[0]), 0, 0, 0, 0, 0]),
            139 => self.call(123, [id(a[0]), 0, 0, 0, 0, 0]),
            164 => self.call(117, [id(a[0]), id(a[1]), id(a[2]), 0, 0, 0]),
            170 => self.call(119, [id(a[0]), id(a[1]), id(a[2]), 0, 0, 0]),
            24 | 47 | 49 | 50 => {
                let number = match number {
                    24 => 102,
                    47 => 104,
                    49 => 107,
                    _ => 108,
                };
                let id = self.call(number, a)?;
                Ok(short_id(id as u32).into())
            }
            165 | 171 => {
                let at = self.program.room(12)?;
                let number = if number == 165 { 118 } else { 120 };
                let answer = self.call(number, [at, at + 4, at + 8, 0, 0, 0])?;
                let all = self.read(at, 12)?;
                for (i, &to) in a[..3].iter().enumerate() {
                    self.write(to, &short_id(word(&all, i * 4)).to_le_bytes())?;
                }
                Ok(answer)
            }
            80 => {
                if a[0] == 0 {
                    return self.call(115, a);
                }
                let room = a[0].min(1 << 16);
                let at = self.program.room(room * 4)?;
                let count = self.call(115, [room, at, 0, 0, 0, 0])?;
                let all = self.read(at, count * 4)?;
                let all = all.as_chunks::<4>().0.iter();
                let all: Vec<u8> = all
                    .flat_map(|w| short_id(u32::from_le_bytes(*w)).to_le_bytes())
                    .collect();
                self.write(a[1], &all)?;
                Ok(count)
            }
            81 => {
                if a[0] > 1 << 16 {
                    return Err(Errno::INVAL);
                }
                let all = self.read(a[1], a[0] * 2)?;
                let all = all.as_chunks::<2>().0.iter();
                let all: Vec<u8> = all
                    .flat_map(|w| u32::from(u16::from_le_bytes(*w)).to_le_bytes())
                    .collect();
                let at = self.with(&all)?;
                self.call(116, [a[0], at, 0, 0, 0, 0])
            }
            // lseek, _llseek
            19 => {
                let at = self.call(8, [a[0], signed(a[1]), a[2], 0, 0, 0])?;
                i32::try_from(at).map_err(|_| Errno::OVERFLOW)?;
                Ok(at)
            }
            140 => {
                let at = self.call(8, [a[0], whole(a[2], a[1]), a[4], 0, 0, 0])?;
                self.write(a[3], &at.to_le_bytes())?;
                Ok(0)
            }
            22 => self.call(166, [a[0], 0, 0, 0, 0, 0]),
            30 => {
                let times = self.given(a[1], 8, wider)?;
                self.call(132, [a[0], times, 0, 0, 0, 0])
            }
            271 => {
                let times = self.times(a[1], 2, false)?;
                self.call(235, [a[0], times, 0, 0, 0, 0])
            }
            299 => {
                let times = self.times(a[2], 2, false)?;
                self.call(261, [a[0], a[1], times, 0, 0, 0])
            }
            320 | 412 => {
                let times = self.times(a[2], 2, number == 412)?;
                self.call(280, [a[0], a[1], times, a[3], 0, 0])
            }
            34 => {
                // It is answered from 1 to 40, for the opposite of 19 to -20.
                let now = 20 - self.call(140, [0; 6])?.cast_signed();
                let new = (now + signed(a[0]).cast_signed()).clamp(-20, 19);
                self.call(141, [0, 0, new.cast_unsigned(), 0, 0, 0])
                    .map_err(|e| match e {
                        Errno::ACCES => Errno::PERM,
                        other => other,
                    })
            }
            43 => {
                self.told(100, a, 0, 32, Self::short)
                    // It goes round, as there.
                    .map(|ticks| u64::from(ticks as u32 & 0x7fff_ffff))
            }
            48 => {
                const ONCE_AND_AGAIN: u32 = 0xc000_0000;
                let new = Out::default().u64(a[1]).u64(ONCE_AND_AGAIN.into());
                let new = self.with(&new.u64(0).u64(0).0)?;
                let old = self.program.room(32)?;
                self.call(13, [a[0], new, old, 8, 0, 0])?;
                Ok(word(&self.read(old, 4)?, 0).into())
            }
            67 => self.action(a[0], a[1], a[2], false),
            174 if a[3] != 8 => Err(Errno::INVAL),
            174 => self.action(a[0], a[1], a[2], true),
            72 => {
                let mask = self.with(&a[2].to_le_bytes())?;
                self.call(130, [mask, 8, 0, 0, 0, 0])
            }
            179 => self.call(130, a),
            73 => self.told(127, [a[0], 8, 0, 0, 0, 0], 0, 8, |b| Ok(b[..4].to_vec())),
            126 => {
                let new = self.given(a[1], 4, |b| u64::from(word(b, 0)).to_le_bytes().to_vec())?;
                self.told(
                    14,
                    [a[0], new, a[2], 8, 0, 0],
                    2,
                    8,
                    |b| Ok(b[..4].to_vec()),
                )
            }
            177 | 421 => {
                let time = self.time(a[2], number == 421)?;
                self.told(128, [a[0], a[1], time, a[3], 0, 0], 1, 128, |b| {
                    Ok(info(b).to_vec())
                })
            }
            178 => {
                let what = self.given(a[2], 128, long_info)?;
                self.call(129, [a[0], a[1], what, 0, 0, 0])
            }
            335 => {
                let what = self.given(a[3], 128, long_info)?;
                self.call(297, [a[0], a[1], a[2], what, 0, 0])
            }
            424 => {
                let what = self.given(a[2], 128, long_info)?;
                self.call(424, [a[0], a[1], what, a[3], 0, 0])
            }
            186 => {
                let new = self.given(a[0], 12, |b| {
                    let out = Out::default().u64(word(b, 0).into());
                    out.u32(word(b, 4)).u32(0).u64(word(b, 8).into()).0
                })?;
                self.told(131, [new, a[1], 0, 0, 0, 0], 1, 24, |b| {
                    let out = Out::default().u32(word(b, 0)).u32(word(b, 8));
                    Ok(out.u32(word(b, 16)).0)
                })
            }
            54 if (0x8910..=0x8970).contains(&a[1]) => self.cards(a),
            54 => self.call(16, a),
            55 | 221 => self.fcntl(a),
            75 => {
                let new = self.given(a[1], 8, Self::wide_limit)?;
                self.call(160, [a[0], new, 0, 0, 0, 0])
            }
            76 | 191 => {
                let most = if number == 76 { 0x7fff_ffff } else { u32::MAX };
                self.told(97, a, 1, 16, |b| Ok(Self::limit(b, most)))
            }
            77 => self.told(98, a, 1, Self::USAGE, Self::short),
            78 => self.told(96, a, 0, 16, Self::short),
            79 => {
                let time = self.time(a[0], false)?;
                self.call(164, [time, a[1], 0, 0, 0, 0])
            }
            82 => {
                let all = self.read(a[0], 20)?;
                let mut new = [0; 6];
                for (i, value) in new.iter_mut().enumerate().take(5) {
                    *value = word(&all, i * 4).into();
                }
                self.serve(142, new)
            }
            142 => {
                let time = self.time(a[4], false)?;
                let answer = self.select(23, [a[0], a[1], a[2], a[3], time, 0])?;
                if time != 0 {
                    let left = narrower(&self.read(time, 16)?);
                    self.write(a[4], &left)?;
                }
                Ok(answer)
            }
            308 | 413 => {
                let time = self.time(a[4], number == 413)?;
                let mask = self.mask(a[5])?;
                self.select(270, [a[0], a[1], a[2], a[3], time, mask])
            }
            309 | 414 => {
                let time = self.time(a[2], number == 414)?;
                self.call(271, [a[0], a[1], time, a[3], a[4], 0])
            }
            441 => {
                let time = self.time(a[3], true)?;
                self.call(441, [a[0], a[1], a[2], time, a[4], a[5]])
            }
            // mmap, with everything in memory, and mmap2, which counts pages
            90 => {
                let all = self.read(a[0], 24)?;
                let mut new = [0; 6];
                for (i, value) in new.iter_mut().enumerate() {
                    *value = word(&all, i * 4).into();
                }
                self.call(9, new)
            }
            192 => self.call(9, [a[0], a[1], a[2], a[3], a[4], a[5] << 12]),
            92 => self.call(76, [a[0], signed(a[1]), 0, 0, 0, 0]),
            93 => self.call(77, [a[0], signed(a[1]), 0, 0, 0, 0]),
            193 => self.call(76, [a[0], whole(a[1], a[2]), 0, 0, 0, 0]),
            194 => self.call(77, [a[0], whole(a[1], a[2]), 0, 0, 0, 0]),
            99 => self.statfs(137, a, false),
            100 => self.statfs(138, a, false),
            268 | 269 if a[1] != 84 => Err(Errno::INVAL),
            268 => self.statfs(137, [a[0], a[2], 0, 0, 0, 0], true),
            269 => self.statfs(138, [a[0], a[2], 0, 0, 0, 0], true),
            102 => self.socket(a[0], a[1]),
            104 => {
                let new = self.times(a[1], 2, false)?;
                self.told(38, [a[0], new, a[2], 0, 0, 0], 2, 32, Self::short)
            }
            105 => self.told(36, a, 1, 32, Self::short),
            106 => self.stat(4, a, 1, false),
            107 => self.stat(6, a, 1, false),
            108 => self.stat(5, a, 1, false),
            195 => self.stat(4, a, 1, true),
            196 => self.stat(6, a, 1, true),
            197 => self.stat(5, a, 1, true),
            300 => self.stat(262, a, 2, true),
            114 => self.told(61, a, 3, Self::USAGE, Self::short),
            284 => {
                let to = a[2];
                let room = self.program.room(128)?;
                self.write(room, &[0; 128])?;
                let new = [a[0], a[1], room, a[3], a[4], 0];
                let answer = self.told(247, new, 4, Self::USAGE, Self::short)?;
                if to != 0 {
                    let told = info(&self.read(room, 128)?);
                    self.write(to, &told)?;
                }
                Ok(answer)
            }
            116 => self.told(99, a, 0, 112, |b| {
                // In pages if it does not fit in bytes.
                let all = [32, 40, 48, 56, 64, 72, 88, 96].map(|at| long(b, at));
                let unit = u64::from(word(b, 104)).max(1);
                let (shift, unit) = match all.iter().all(|&v| u32::try_from(v * unit).is_ok()) {
                    true => (0, unit),
                    false => (12, unit << 12),
                };
                let mut out = Out::default().u32(word(b, 0));
                for at in [8, 16, 24] {
                    out = out.u32(word(b, at));
                }
                for &value in &all[..6] {
                    out = out.u32((value >> shift) as u32);
                }
                out = out.u16(word(b, 80) as u16).u16(0);
                for &value in &all[6..] {
                    out = out.u32((value >> shift) as u32);
                }
                Ok(out.u32(unit as u32).u64(0).0)
            }),
            117 => self.ipc(a),
            394 => self.semaphores(a[0], a[1], a[2], a[3]),
            396 => self.segment(a[0], a[1], a[2]),
            397 => self.call(30, a),
            400 => self.send(a[0], a[1], a[2], a[3]),
            401 => self.receive(a[0], a[1], a[2], signed(a[3]), a[4]),
            402 => self.queue(a[0], a[1], a[2]),
            420 => {
                let time = self.time(a[3], true)?;
                self.call(220, [a[0], a[1], a[2], time, 0, 0])
            }
            120 => {
                const SET_POINTER: u64 = 0x8_0000;
                let start = match a[0] & SET_POINTER {
                    0 => 0,
                    _ => word(&self.read(a[3], 16)?, 4),
                };
                self.call(56, [a[0], a[1], a[2], a[4], start.into(), 0])
            }
            435 => {
                const SET_POINTER: u64 = 0x8_0000;
                const POINTER: usize = 56;
                if !(64..=4096).contains(&a[1]) {
                    return self.call(435, a);
                }
                let mut all = self.read(a[0], a[1])?;
                if long(&all, 0) & SET_POINTER != 0 {
                    let start = word(&self.read(long(&all, POINTER), 16)?, 4);
                    all[POINTER..POINTER + 8].copy_from_slice(&u64::from(start).to_le_bytes());
                }
                let at = self.with(&all)?;
                self.call(435, [at, a[1], 0, 0, 0, 0])
            }
            243 => {
                let both = self.read(a[0], 8)?;
                let which = self.program.segment(word(&both, 0), word(&both, 4))?;
                self.write(a[0], &which.to_le_bytes())?;
                Ok(0)
            }
            141 => self.folder(a),
            145 | 146 => {
                let pieces = self.vector(a[1], a[2])?;
                let number = u64::from(number) - 126;
                self.call(number, [a[0], pieces, a[2], 0, 0, 0])
            }
            333 | 334 | 378 | 379 => {
                let pieces = self.vector(a[1], a[2])?;
                let number = u64::from(number) - if number < 340 { 38 } else { 51 };
                self.call(number, [a[0], pieces, a[2], whole(a[3], a[4]), 0, a[5]])
            }
            316 => {
                let pieces = self.vector(a[1], a[2])?;
                self.call(278, [a[0], pieces, a[2], a[3], 0, 0])
            }
            347 | 348 => {
                let (here, there) = (self.vector(a[1], a[2])?, self.vector(a[3], a[4])?);
                let number = u64::from(number) - 37;
                self.call(number, [a[0], here, a[2], there, a[4], a[5]])
            }
            161 => self.told(148, a, 1, 16, Self::short),
            162 => {
                let time = self.time(a[0], false)?;
                self.sleep(35, [time, a[1], 0, 0, 0, 0], 1, false)
            }
            267 | 407 => {
                let is_wide = number == 407;
                let time = self.time(a[2], is_wide)?;
                self.sleep(230, [a[0], a[1], time, a[3], 0, 0], 3, is_wide)
            }
            264 => {
                let time = self.time(a[1], false)?;
                self.call(227, [a[0], time, 0, 0, 0, 0])
            }
            404 => {
                let time = self.time(a[1], true)?;
                self.call(227, [a[0], time, 0, 0, 0, 0])
            }
            265 => self.told(228, a, 1, 16, Self::short),
            266 => self.told(229, a, 1, 16, Self::short),
            259 => {
                let event = self.event(a[1])?;
                self.call(222, [a[0], event, a[2], 0, 0, 0])
            }
            281 => {
                let event = self.event(a[1])?;
                self.call(244, [a[0], event, 0, 0, 0, 0])
            }
            260 | 325 | 409 | 411 => {
                let is_wide = number > 400;
                let new = self.times(a[2], 2, is_wide)?;
                let of_file = matches!(number, 325 | 411);
                let number = if of_file { 286 } else { 223 };
                let a = [a[0], a[1], new, a[3], 0, 0];
                match is_wide {
                    true => self.call(number, a),
                    false => self.told(number, a, 3, 32, Self::short),
                }
            }
            261 => self.told(224, a, 1, 32, Self::short),
            326 => self.told(287, a, 1, 32, Self::short),
            180 | 181 => {
                let number = u64::from(number) - 163;
                self.call(number, [a[0], a[1], a[2], whole(a[3], a[4]), 0, 0])
            }
            187 => {
                let place = self.given(a[2], 4, wider)?;
                let answer = self.call(40, [a[0], a[1], place, a[3], 0, 0])?;
                if place != 0 {
                    let now = narrower(&self.read(place, 8)?);
                    self.write(a[2], &now)?;
                }
                Ok(answer)
            }
            225 => self.call(187, [a[0], whole(a[1], a[2]), a[3], 0, 0, 0]),
            250 => self.call(221, [a[0], whole(a[1], a[2]), a[3], a[4], 0, 0]),
            272 => {
                let (at, size) = (whole(a[1], a[2]), whole(a[3], a[4]));
                self.call(221, [a[0], at, size, a[5], 0, 0])
            }
            314 => {
                let (at, size) = (whole(a[1], a[2]), whole(a[3], a[4]));
                self.call(277, [a[0], at, size, a[5], 0, 0])
            }
            324 => {
                let (at, size) = (whole(a[2], a[3]), whole(a[4], a[5]));
                self.call(285, [a[0], a[1], at, size, 0, 0])
            }
            240 | 422 => {
                // Only when they wait is the fourth a time.
                let waits = matches!(a[1] & 0x7f, 0 | 6 | 9 | 11 | 13);
                let time = match waits {
                    true => self.time(a[3], number == 422)?,
                    false => a[3],
                };
                self.call(202, [a[0], a[1], a[2], time, a[4], a[5]])
            }
            241 => {
                let mask = self.given(a[2], a[1].min(1024), |b| {
                    let mut out = b.to_vec();
                    out.resize(out.len().next_multiple_of(8), 0);
                    out
                })?;
                let size = a[1].min(1024).next_multiple_of(8);
                self.call(203, [a[0], size, mask, 0, 0, 0])
            }
            242 => {
                if a[1] & 3 != 0 {
                    return Err(Errno::INVAL);
                }
                let size = a[1].min(1024).next_multiple_of(8);
                let mask = self.program.room(size)?;
                let done = self.call(204, [a[0], size, mask, 0, 0, 0])?.min(a[1]);
                let bytes = self.read(mask, done)?;
                self.write(a[2], &bytes)?;
                Ok(done)
            }
            277 => {
                let how = self.given(a[3], 32, wider)?;
                self.call(240, [a[0], a[1], a[2], how, 0, 0])
            }
            282 => {
                let new = self.given(a[1], 32, wider)?;
                self.told(245, [a[0], new, a[2], 0, 0, 0], 2, 64, Self::short)
            }
            279 | 280 | 418 | 419 => {
                let time = self.time(a[4], number > 400)?;
                let number = if matches!(number, 279 | 418) {
                    242
                } else {
                    243
                };
                self.call(number, [a[0], a[1], a[2], a[3], time, 0])
            }
            337 | 417 => {
                let time = self.time(a[4], number == 417)?;
                self.messages(299, a, time)
            }
            345 => self.messages(307, a, 0),
            370 => {
                let message = self.message(a[1], true)?;
                self.call(46, [a[0], message, a[2], 0, 0, 0])
            }
            372 => {
                let message = self.message(a[1], false)?;
                let answer = self.call(47, [a[0], message, a[2], 0, 0, 0])?;
                self.message_back(a[1], message)?;
                Ok(answer)
            }
            365 => self.option(a, false),
            366 => self.option(a, true),
            // prctl, to add a filter
            172 if a[0] == 22 && a[1] == 2 => {
                let steps = self.steps(a[2])?;
                self.call(157, [a[0], a[1], steps, 0, 0, 0])
            }
            172 => self.call(157, a),
            354 if a[0] == 1 => {
                let steps = self.steps(a[2])?;
                self.call(317, [a[0], a[1], steps, 0, 0, 0])
            }
            354 => self.call(317, a),
            // Only for its own programs.
            384 => Err(Errno::INVAL),
            _ => Err(Errno::NOSYS),
        }
    }

    /// Waits for some time, and tells how much was left if a signal came. `place` is where in `a` the
    /// address for that is.
    fn sleep(&mut self, number: u64, mut a: [u64; 6], place: usize, is_wide: bool) -> Answer {
        let to = a[place];
        if to != 0 && !is_wide {
            a[place] = self.program.room(16)?;
        }
        let answer = self.call(number, a);
        if answer == Err(Errno::INTR) && to != 0 && !is_wide && a[1] & 1 == 0 {
            let left = narrower(&self.read(a[place], 16)?);
            self.write(to, &left)?;
        }
        answer
    }
}
