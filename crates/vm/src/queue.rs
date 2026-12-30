//! The queues of virtio ("Split Virtqueues" in its specification), that are in the memory of the machine. Nothing of what
//! is in them can be trusted, and it can change at any time, so each thing is read once.

use std::sync::atomic::{Ordering, fence};

use crate::Error;
use crate::memory::Memory;

/// The most that one has.
pub const SIZE: u16 = 256;

const NEXT: u16 = 1;
const WRITE: u16 = 2;
const INDIRECT: u16 = 4;
const NO_INTERRUPT: u16 = 1;

#[derive(Clone)]
pub struct Queue {
    pub size: u16,
    pub message: u16,
    pub on: bool,
    pub table: u64,
    pub given: u64,
    pub used: u64,
    seen: u16,
    told: u16,
}

/// A piece of the memory of the machine, that has been looked at to be all in it.
#[derive(Clone, Copy)]
pub struct Piece {
    pub at: *mut u8,
    pub size: usize,
}

/// What is asked for at once.
pub struct Chain<'a> {
    memory: &'a Memory,
    /// What the device reads.
    pub given: Vec<Piece>,
    /// What it writes.
    pub wanted: Vec<Piece>,
}

impl Queue {
    pub fn new() -> Self {
        Self {
            size: SIZE,
            message: 0xffff,
            on: false,
            table: 0,
            given: 0,
            used: 0,
            seen: 0,
            told: 0,
        }
    }

    /// Goes on where that one is.
    pub fn next(&mut self, other: &Self) {
        (self.seen, self.told) = (other.seen, other.told);
    }

    /// Does all that is in it, until there is nothing to say to who asks, that then goes on waiting. It says whether who
    /// has been answered wants to be told.
    pub fn serve(
        &mut self,
        memory: &Memory,
        mut each: impl FnMut(&Chain) -> Option<u32>,
    ) -> Result<bool, Error> {
        let mut any = false;
        // It is only told if it has not said that it does not want to.
        let end = |any: bool| {
            fence(Ordering::SeqCst);
            let flags: u16 = memory.get(self.given)?;
            Ok(any && flags & NO_INTERRUPT == 0)
        };
        loop {
            let last: u16 = memory.get(self.given.wrapping_add(2))?;
            // What is in the queue was written before that.
            fence(Ordering::Acquire);
            if last == self.seen {
                return end(any);
            }
            if last.wrapping_sub(self.seen) > self.size {
                return Err("a queue with more than fits".into());
            }
            let place = u64::from(self.seen % self.size);
            let first: u16 = memory.get(self.given.wrapping_add(4 + place * 2))?;
            let Some(written) = each(&self.chain(memory, first)?) else {
                return end(any);
            };
            self.seen = self.seen.wrapping_add(1);
            let place = u64::from(self.told % self.size) * 8;
            let place = self.used.wrapping_add(4 + place);
            memory.put(place, u32::from(first))?;
            memory.put(place.wrapping_add(4), written)?;
            self.told = self.told.wrapping_add(1);
            fence(Ordering::Release);
            memory.put(self.used.wrapping_add(2), self.told)?;
            any = true;
        }
    }

    fn chain<'a>(&self, memory: &'a Memory, mut at: u16) -> Result<Chain<'a>, Error> {
        let (mut given, mut wanted) = (Vec::new(), Vec::new());
        // Where the pieces are written: in the queue, or in a place of their own that it says.
        let (mut table, mut count, mut own) = (self.table, u32::from(self.size), false);
        let mut left = u32::from(SIZE) + 2;
        loop {
            left -= 1;
            if left == 0 {
                return Err("a queue that never ends".into());
            }
            if u32::from(at) >= count {
                return Err("a queue that goes out of itself".into());
            }
            let place = table.wrapping_add(u64::from(at) * 16);
            let one: [u8; 16] = memory.get(place)?;
            let from = u64::from_le_bytes(std::array::from_fn(|i| one[i]));
            let size = u32::from_le_bytes(std::array::from_fn(|i| one[8 + i]));
            let flags = u16::from_le_bytes([one[12], one[13]]);
            if flags & INDIRECT != 0 {
                if own || flags & NEXT != 0 {
                    return Err("a queue with a table in another".into());
                }
                (table, count, own, at) = (from, size / 16, true, 0);
                continue;
            }
            let piece = memory.piece(from, size as usize)?;
            if flags & WRITE != 0 {
                wanted.push(piece);
            } else {
                given.push(piece);
            }
            if flags & NEXT == 0 {
                return Ok(Chain {
                    memory,
                    given,
                    wanted,
                });
            }
            at = u16::from_le_bytes([one[14], one[15]]);
        }
    }
}

impl Chain<'_> {
    /// Takes the first bytes of what is given.
    pub fn read<const N: usize>(&self) -> Option<[u8; N]> {
        let first = self.given.first().filter(|p| p.size >= N)?;
        self.memory.get(self.memory.offset(first)).ok()
    }

    /// Takes what is given from there on, and says how much there was.
    pub fn take(&self, from: usize, to: &mut [u8]) -> usize {
        let mut done = 0;
        for (at, size) in parts(&self.given, from, to.len()) {
            // SAFETY: the piece is in the memory of the machine, and `parts` does not give more than what fits.
            unsafe { std::ptr::copy(at, to.as_mut_ptr().add(done), size) };
            done += size;
        }
        done
    }

    /// Writes from there on in what is wanted, and says how much has fitted.
    pub fn put(&self, from: usize, what: &[u8]) -> usize {
        let mut done = 0;
        for (at, size) in parts(&self.wanted, from, what.len()) {
            // SAFETY: the same.
            unsafe { std::ptr::copy(what.as_ptr().add(done), at, size) };
            done += size;
        }
        done
    }

    /// The places of what is given from there on, up to a size.
    pub fn given_from(&self, from: usize, size: usize) -> impl Iterator<Item = (*mut u8, usize)> {
        parts(&self.given, from, size)
    }

    /// The places of what is wanted from there on, up to a size.
    pub fn wanted_from(&self, from: usize, size: usize) -> impl Iterator<Item = (*mut u8, usize)> {
        parts(&self.wanted, from, size)
    }

    /// Writes one byte at the end of what is wanted.
    pub fn last(&self, value: u8) {
        if let Some(last) = self.wanted.last().filter(|p| p.size > 0) {
            let at = self.memory.offset(last) + last.size as u64 - 1;
            let _ = self.memory.put(at, value);
        }
    }
}

/// What there is of some pieces from a place on, up to a size.
fn parts(
    pieces: &[Piece],
    mut from: usize,
    mut size: usize,
) -> impl Iterator<Item = (*mut u8, usize)> {
    pieces.iter().filter_map(move |piece| {
        let skipped = from.min(piece.size);
        from -= skipped;
        let now = size.min(piece.size - skipped);
        size -= now;
        // SAFETY: it is not after the end of the piece.
        (now > 0).then(|| (unsafe { piece.at.add(skipped) }, now))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: u64 = 0x1000;
    const GIVEN: u64 = 0x2000;
    const USED: u64 = 0x3000;

    fn queue() -> Queue {
        Queue {
            size: 4,
            on: true,
            table: TABLE,
            given: GIVEN,
            used: USED,
            ..Queue::new()
        }
    }

    fn describe(memory: &Memory, at: u64, from: u64, size: u32, flags: u16, next: u16) {
        let place = TABLE + at * 16;
        memory.put(place, from).unwrap();
        memory.put(place + 8, size).unwrap();
        memory.put(place + 12, flags).unwrap();
        memory.put(place + 14, next).unwrap();
    }

    fn give(memory: &Memory, first: u16, count: u16) {
        memory.put(GIVEN + 4, first).unwrap();
        memory.put(GIVEN + 2, count).unwrap();
    }

    #[test]
    fn what_is_asked_for_is_done_once() {
        let memory = Memory::new(1 << 16).unwrap();
        describe(&memory, 2, 0x4000, 4, NEXT, 0);
        describe(&memory, 0, 0x5000, 8, WRITE, 0);
        memory.put(0x4000, 0x0403_0201_u32).unwrap();
        give(&memory, 2, 1);
        let mut queue = queue();
        let told = queue.serve(&memory, |chain| {
            assert_eq!(chain.read(), Some([1, 2, 3, 4]));
            assert_eq!(chain.wanted[0].size, 8);
            chain.last(7);
            Some(8)
        });
        assert!(told.unwrap());
        assert_eq!(memory.get::<u8>(0x5007).unwrap(), 7);
        assert_eq!(memory.get::<u16>(USED + 2).unwrap(), 1);
        assert_eq!(memory.get::<u32>(USED + 4).unwrap(), 2);
        assert_eq!(memory.get::<u32>(USED + 8).unwrap(), 8);
        assert!(!queue.serve(&memory, |_| panic!("again")).unwrap());
    }

    #[test]
    fn a_bad_queue_is_refused() {
        let memory = Memory::new(1 << 16).unwrap();
        let bad = |what: &dyn Fn()| {
            what();
            assert!(queue().serve(&memory, |_| Some(0)).is_err());
        };
        // Out of the memory, around the end of the numbers, going around, out of the table, and with too many.
        bad(&|| {
            describe(&memory, 0, 0xfff0, 0x100, 0, 0);
            give(&memory, 0, 1);
        });
        bad(&|| describe(&memory, 0, u64::MAX - 1, 4, 0, 0));
        bad(&|| describe(&memory, 0, 0x4000, 4, NEXT, 0));
        bad(&|| describe(&memory, 0, 0x4000, 4, NEXT, 4));
        bad(&|| {
            describe(&memory, 0, 0x4000, 4, 0, 0);
            give(&memory, 0, 5);
        });
        // A table that is in itself.
        bad(&|| {
            describe(&memory, 0, 0x4000, 16, INDIRECT, 0);
            memory.put(0x4000, [0_u8; 12]).unwrap();
            memory.put(0x400c, INDIRECT).unwrap();
            give(&memory, 0, 1);
        });
        let far = Queue {
            given: u64::MAX,
            ..queue()
        };
        assert!(far.clone().serve(&memory, |_| Some(0)).is_err());
    }

    #[test]
    fn who_is_not_answered_goes_on_waiting() {
        let memory = Memory::new(1 << 16).unwrap();
        describe(&memory, 0, 0x4000, 3, WRITE | NEXT, 1);
        describe(&memory, 1, 0x5000, 8, WRITE, 0);
        give(&memory, 0, 1);
        let mut queue = queue();
        assert!(!queue.serve(&memory, |_| None).unwrap());
        assert_eq!(memory.get::<u16>(USED + 2).unwrap(), 0);
        let told = queue.serve(&memory, |chain| {
            assert_eq!(chain.put(1, &[1, 2, 3, 4]), 4);
            assert_eq!(chain.put(9, &[5, 6, 7]), 2);
            Some(11)
        });
        assert!(told.unwrap());
        assert_eq!(memory.get::<[u8; 3]>(0x4000).unwrap(), [0, 1, 2]);
        assert_eq!(
            memory.get::<[u8; 8]>(0x5000).unwrap(),
            [3, 4, 0, 0, 0, 0, 5, 6]
        );
    }
}
