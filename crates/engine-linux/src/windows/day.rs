//! The time of day.
//!
//! Asking Windows for it is slow for programs that do it before and after each thing. It goes as fast
//! as the clock that never goes back, so the container notes what time it was at some count of that
//! one, once each millisecond. All its processes look at the same note: what one of them has seen is
//! never later than what another sees after.

use std::hint::spin_loop;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering, fence};

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;

use crate::{facts, shared};

/// How many parts of 100 ns there are in a second: how Windows counts.
const SECOND: i64 = 10_000_000;

/// The time of day at some count.
pub struct Note {
    /// Odd while somebody changes the rest.
    turn: AtomicU32,
    count: AtomicI64,
    time: AtomicI64,
    /// The least that it may be from then on.
    least: AtomicI64,
}

impl Note {
    /// None yet.
    pub const fn new() -> Self {
        Self {
            turn: AtomicU32::new(0),
            count: AtomicI64::new(0),
            time: AtomicI64::new(0),
            least: AtomicI64::new(0),
        }
    }

    /// The time since 1601.
    fn now(&self) -> i64 {
        /// How long a note is good for.
        const LASTS: i64 = 10_000;
        /// How long somebody can be changing it. After that, it has ended in the middle.
        const LOST: i64 = 10 * SECOND;
        /// Few, as whoever is changing it may not be running.
        const TRIES: u32 = 50;
        for _ in 0..TRIES {
            let turn = self.turn.load(Ordering::Acquire);
            let [before, time, least] =
                [&self.count, &self.time, &self.least].map(|n| n.load(Ordering::Relaxed));
            fence(Ordering::Acquire);
            let (count, second) = facts::count();
            if second != SECOND {
                break;
            }
            fence(Ordering::Acquire);
            if self.turn.load(Ordering::Relaxed) != turn {
                continue;
            }
            let passed = count - before;
            let is_whole = turn.is_multiple_of(2);
            if is_whole && (0..LASTS).contains(&passed) {
                return (time + passed).max(least);
            }
            if !is_whole && passed < LOST {
                spin_loop();
                continue;
            }
            let mine = turn.wrapping_add(if is_whole { 1 } else { 2 });
            let (taken, relaxed) = (Ordering::Acquire, Ordering::Relaxed);
            let change = &self.turn;
            if change.compare_exchange(turn, mine, taken, relaxed).is_ok() {
                return self.change(mine, [before, time, least]);
            }
        }
        ask()
    }

    /// Writes a new one, and says the time.
    fn change(&self, turn: u32, [before, time, least]: [i64; 3]) -> i64 {
        /// Going back by less than this is that Windows makes its clock go slower for a while, and not
        /// that somebody has set it.
        const SET: i64 = 1000;
        /// The most between two counts for what was asked in the middle to be of that moment.
        const NEAR: i64 = 10;
        fence(Ordering::Release);
        let mut best = (i64::MAX, 0, 0);
        for _ in 0..4 {
            let count = facts::count().0;
            let new = ask();
            best = best.min((facts::count().0 - count, count, new));
            if best.0 < NEAR {
                break;
            }
        }
        let (_, count, new) = best;
        let old = (time + count - before).max(least);
        let least = match (0..SET).contains(&(old - new)) {
            true => old,
            false => new,
        };
        for (place, value) in [
            (&self.count, count),
            (&self.time, new),
            (&self.least, least),
        ] {
            place.store(value, Ordering::Relaxed);
        }
        self.turn.store(turn.wrapping_add(1), Ordering::Release);
        least
    }
}

/// The time since 1601, as Windows tells it.
fn ask() -> i64 {
    let mut time = FILETIME::default();
    // SAFETY: writes on a structure.
    unsafe { GetSystemTimePreciseAsFileTime(&mut time) };
    i64::from(time.dwHighDateTime) << 32 | i64::from(time.dwLowDateTime)
}

/// The time of day, in seconds since 1970 and nanoseconds.
pub fn of_day() -> (i64, u32) {
    /// From 1601 to 1970.
    const BEFORE: i64 = 11_644_473_600;
    let all = shared::day().map_or_else(ask, Note::now);
    (all / SECOND - BEFORE, (all % SECOND) as u32 * 100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_the_one_of_windows_and_nobody_sees_it_go_back() {
        let note = Note::new();
        let last = AtomicI64::new(0);
        std::thread::scope(|threads| {
            for _ in 0..4 {
                threads.spawn(|| {
                    for _ in 0..200_000 {
                        let before = last.load(Ordering::SeqCst);
                        let now = note.now();
                        // One that has not got to change it may be a bit early.
                        assert!(now >= before - 20, "{now} after {before}");
                        last.fetch_max(now, Ordering::SeqCst);
                    }
                });
            }
        });
        let (before, now, after) = (ask(), note.now(), ask());
        // A millisecond, in case somebody was changing how fast it goes.
        assert!((before - 10_000..after + 10_000).contains(&now));
    }

    #[test]
    fn it_goes_on_if_somebody_ends_while_changing_it() {
        let note = Note::new();
        note.turn.store(7, Ordering::Relaxed);
        note.count.store(facts::count().0, Ordering::Relaxed);
        assert!((ask() - note.now()).abs() < SECOND);
        assert_eq!(note.turn.load(Ordering::Relaxed), 7);
        note.count
            .store(facts::count().0 - 11 * SECOND, Ordering::Relaxed);
        assert!((ask() - note.now()).abs() < SECOND);
        assert_eq!(note.turn.load(Ordering::Relaxed), 10);
    }
}
