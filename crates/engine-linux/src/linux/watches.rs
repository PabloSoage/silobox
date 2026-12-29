//! The debug registers, without the ones of the processor: Linux only gives those to who looks at a
//! process from outside. While there is one, the thread goes on instruction by instruction, and after
//! each it is seen whether what is there has changed. It takes much longer, but debuggers do not have
//! to know.

use crate::kernel::Process;
use crate::processes::split;

/// What a debug register looks for: how it is asked for and how much it takes.
const RUNS: u64 = 0;
const WRITES: u64 = 1;

/// The kind and the size of one, if it is on.
fn one(control: u64, i: usize) -> Option<(u64, u64)> {
    if control >> (2 * i) & 3 == 0 {
        return None;
    }
    let bits = control >> (16 + 4 * i);
    let size = [1, 2, 8, 4][(bits >> 2 & 3) as usize];
    Some((bits & 3, size))
}

/// Whether these can be looked for: to know who reads, each instruction would have to be understood.
pub fn are_good(debug: &[u64; 8]) -> bool {
    (0..4).all(|i| one(debug[7], i).is_none_or(|(kind, _)| matches!(kind, RUNS | WRITES)))
}

/// Tells which ones of this thread have found something since the last time, as bits. Nothing if there
/// are none.
pub fn look(process: &mut Process, at: u64) -> Option<u64> {
    let traced = split(process).0.traced.as_ref()?;
    let (debug, before) = (traced.debug, traced.watched);
    if debug[7] & 0xff == 0 {
        return None;
    }
    let (mut found, mut now) = (0, before);
    for i in 0..4 {
        let hit = match one(debug[7], i) {
            None => false,
            Some((RUNS, _)) => debug[i] == at,
            Some((_, size)) => {
                let mut bytes = [0; 8];
                let there = process.memory.read(debug[i], size);
                bytes[..size as usize].copy_from_slice(there.unwrap_or(&[0; 8][..size as usize]));
                now[i] = u64::from_le_bytes(bytes);
                now[i] != before[i]
            }
        };
        found |= u64::from(hit) << i;
    }
    if let Some(traced) = &mut split(process).0.traced {
        traced.watched = now;
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_are_understood() {
        // The first for writing four bytes, and the third for running.
        let control = 1 | 1 << 4 | 0b1101 << 16;
        assert_eq!(one(control, 0), Some((WRITES, 4)));
        assert_eq!((one(control, 1), one(control, 2)), (None, Some((RUNS, 1))));
        let mut debug = [0; 8];
        debug[7] = control;
        assert!(are_good(&debug));
        debug[7] |= 0b11 << 16;
        assert!(!are_good(&debug));
    }
}
