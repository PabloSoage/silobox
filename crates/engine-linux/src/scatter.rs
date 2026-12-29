//! Where a program has its things, that nobody has to know before: somewhere else each time, as in
//! Linux. Whoever finds a mistake in a program needs those addresses to make something of it.
use std::ops::Range;

use crate::errno::Errno;
use crate::memory::PAGE;

/// How far from the ends of their ranges things start to be given, by chance.
#[derive(Debug, Clone, Copy, Default)]
pub struct Scatter {
    /// What nobody has given a place to, and files. Both are given from the end.
    ranges: [u64; 2],
    /// The heap, from the start of the first.
    pub heap: u64,
    /// The stack from its own end. It moves inside its pages too, or it would always be as far from
    /// other things, and that has a cost in some processors.
    pub stack: u64,
}

impl Scatter {
    pub fn new() -> Result<Self, Errno> {
        /// How far: 1 TB, that with pages of 4 KB is as much luck as in Linux.
        const MOST: u64 = (1 << 40) / PAGE;
        let mut luck = [0; 32];
        crate::files::random(&mut luck)?;
        let [first, second, heap, stack]: [u64; 4] =
            std::array::from_fn(|i| u64::from_le_bytes(std::array::from_fn(|j| luck[i * 8 + j])));
        let far = |luck: u64| luck % MOST * PAGE;
        Ok(Self {
            ranges: [far(first), far(second)],
            heap: far(heap),
            stack: (stack % (8 << 10)) & !15,
        })
    }

    /// The part of a range where to look first.
    pub fn part(&self, which: usize, all: &Range<u64>) -> Range<u64> {
        all.start..all.end - self.ranges[which]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_never_the_same_and_always_fits() {
        let all = 0x1000_0000_0000..0x1400_0000_0000;
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..100 {
            let new = Scatter::new().unwrap();
            for which in 0..2 {
                let part = new.part(which, &all);
                assert!(part.end.is_multiple_of(PAGE) && part.end > 0x1300_0000_0000 - 1);
                assert!(seen.insert(part.end));
            }
            assert!(new.heap.is_multiple_of(PAGE) && new.heap < 1 << 40);
            assert!(new.stack.is_multiple_of(16) && new.stack < 8 << 10);
        }
    }
}
