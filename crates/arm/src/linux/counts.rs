//! How many times the code stops, why, and where the most: to know what is worth to be made faster.
//! Only with the feature `counts`.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use linux_raw_sys::general::__NR_write;

use crate::raw::ask;

const PLACES: usize = 1 << 14;
const SHOWN: usize = 12;

static ALL: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];
/// The reason and the address, and how many times.
static KEYS: [AtomicU64; PLACES] = [const { AtomicU64::new(0) }; PLACES];
static TIMES: [AtomicU32; PLACES] = [const { AtomicU32::new(0) }; PLACES];

/// Counts one.
pub fn count(reason: u32, at: u32) {
    ALL[reason as usize & 7].fetch_add(1, Ordering::Relaxed);
    let key = u64::from(reason + 1) << 32 | u64::from(at);
    let mut place = (at.wrapping_mul(0x9e37_79b1) >> 18) as usize;
    for _ in 0..64 {
        let old = KEYS[place].load(Ordering::Relaxed);
        if old == 0 {
            KEYS[place].store(key, Ordering::Relaxed);
        }
        if old == key || old == 0 {
            TIMES[place].fetch_add(1, Ordering::Relaxed);
            return;
        }
        place = (place + 1) % PLACES;
    }
}

/// Tells one number.
pub fn say(name: &str, value: u64, base: u64) {
    let mut text = [b' '; 40];
    text[..name.len()].copy_from_slice(name.as_bytes());
    let mut left = value;
    let mut at = text.len() - 1;
    text[at] = b'\n';
    loop {
        at -= 1;
        text[at] = b"0123456789abcdef"[(left % base) as usize];
        left /= base;
        if left == 0 {
            break;
        }
    }
    // SAFETY: it is there.
    unsafe {
        ask(
            __NR_write,
            [2, text.as_ptr() as u64, text.len() as u64, 0, 0, 0],
        )
    };
}

/// Tells all.
pub fn tell() {
    let names = [
        "find", "link", "system", "slow", "trap", "signal", "stale", "?",
    ];
    for (name, all) in names.iter().zip(&ALL) {
        say(name, all.load(Ordering::Relaxed), 10);
    }
    for _ in 0..SHOWN {
        let most = (0..PLACES).max_by_key(|&i| TIMES[i].load(Ordering::Relaxed));
        let Some(i) = most else {
            return;
        };
        let key = KEYS[i].load(Ordering::Relaxed);
        let name = names[((key >> 32) as usize).wrapping_sub(1) & 7];
        say(name, key & 0xffff_ffff, 16);
        say("  times", TIMES[i].swap(0, Ordering::Relaxed).into(), 10);
    }
}
