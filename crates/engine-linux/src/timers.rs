//! The clocks of a process that send signals: `alarm`, `setitimer` and `timer_create`. The
//! supervisor looks at them.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::Answer;
use crate::errno::Errno;
use crate::kernel::{Kernel, Process, SUPERVISOR};
use crate::processes::{me, signal};
use crate::shared::{self, kernel};
use crate::signals::{ALARM, Info};
use crate::usage::Spent;

/// A clock that sends a signal.
#[derive(Debug, Default)]
pub struct Timer {
    next: Option<Instant>,
    every: Duration,
    /// Nothing if it only counts.
    signal: Option<u32>,
    /// The only thread that gets it, if not any of them.
    thread: Option<u32>,
    /// What the program wants to get with it.
    value: u64,
    /// The clock of Linux that it follows.
    clock: u64,
    /// How many times it has come since the last one was sent.
    late: u32,
}

impl Timer {
    /// Its period, and what is left.
    fn left(&self) -> (Duration, Duration) {
        let now = Instant::now();
        let left = self.next.map_or(Duration::ZERO, |at| {
            // While it has not come, there is something left.
            at.saturating_duration_since(now)
                .max(Duration::from_nanos(1))
        });
        (self.every, left)
    }

    fn set(&mut self, first: Duration, every: Duration) {
        self.next = (!first.is_zero()).then(|| Instant::now() + first);
        self.every = every;
        self.late = 0;
        shared::wake(SUPERVISOR);
    }

    /// Whether its time has come. Gets it ready for the next one.
    fn comes(&mut self, now: Instant) -> bool {
        let Some(at) = self.next.filter(|&at| at <= now) else {
            return false;
        };
        self.next = None;
        if !self.every.is_zero() {
            let passed = (now - at).as_nanos() / self.every.as_nanos();
            let passed = u32::try_from(passed).unwrap_or(u32::MAX);
            self.late = passed.min(i32::MAX as u32);
            // Counting from when it had to be, for the period to be the right one.
            self.next = Some(at + self.every * passed.saturating_add(1));
        }
        true
    }
}

/// A clock that follows the time of the processor that its process uses.
#[derive(Debug, Default)]
struct Counted {
    /// What it will have used when the signal comes.
    at: Option<Duration>,
    every: Duration,
}

/// The signals of those two: with only the time of the program, and with that of the system too.
const COUNTED: [u32; 2] = [26, 27];

impl Counted {
    /// What a process has used, as this clock counts it.
    fn used(which: usize, spent: Spent) -> Duration {
        if which == 0 { spent.user } else { spent.all() }
    }

    fn left(&self, used: Duration) -> (Duration, Duration) {
        let left = self.at.map(|at| at.saturating_sub(used));
        let left = left.map(|l| l.max(Duration::from_micros(1)));
        (self.every, left.unwrap_or_default())
    }

    /// Whether its time has come. Gets it ready for the next one.
    fn comes(&mut self, used: Duration) -> bool {
        let Some(at) = self.at.filter(|&at| at <= used) else {
            return false;
        };
        self.at = (!self.every.is_zero()).then(|| (at + self.every).max(used));
        true
    }

    /// When it is worth looking again: before then, all its threads could not use so much.
    fn next(&self, used: Duration, threads: usize) -> Option<Duration> {
        let left = self.at?.saturating_sub(used) / threads.max(1) as u32;
        Some(left.max(Duration::from_millis(1)))
    }
}

/// All the ones of a process.
#[derive(Debug, Default)]
pub struct Timers {
    /// The one of `alarm` and `setitimer`.
    alarm: Timer,
    counted: [Counted; 2],
    others: BTreeMap<u32, Timer>,
}

impl Timers {
    /// What is left for the next program: only the alarm.
    pub fn exec(&mut self) {
        self.others.clear();
    }
}

/// Sends the signals whose time has come, and tells when the next one is. Only for the
/// supervisor.
pub fn look() -> Option<Instant> {
    kernel(|k| {
        let now = Instant::now();
        let mut due = Vec::new();
        let mut next: Option<Instant> = None;
        for (&process, p) in &mut k.processes {
            if p.timers.alarm.comes(now) {
                due.push((process, None, ALARM, None));
            }
            if p.ended.is_none() && p.timers.counted.iter().any(|c| c.at.is_some()) {
                let (spent, threads) = (p.usage.spent(), p.threads.len());
                for (i, clock) in p.timers.counted.iter_mut().enumerate() {
                    let used = Counted::used(i, spent);
                    if clock.comes(used) {
                        due.push((process, None, COUNTED[i], None));
                    }
                    next = next
                        .into_iter()
                        .chain(clock.next(used, threads).map(|t| now + t))
                        .min();
                }
            }
            for (&number, timer) in &mut p.timers.others {
                if timer.comes(now)
                    && let Some(signal) = timer.signal
                {
                    let info = Info {
                        signal,
                        error: 0,
                        // SI_TIMER
                        code: -2,
                        address: u64::from(number) | u64::from(timer.late) << 32,
                        value: timer.value,
                    };
                    due.push((process, timer.thread, signal, Some(info)));
                }
            }
            let others = p.timers.others.values().filter_map(|t| t.next);
            next = others.chain(p.timers.alarm.next).chain(next).min();
        }
        for (process, thread, number, info) in due {
            if let Some(info) = info
                && let Some(process) = k.processes.get_mut(&process)
            {
                process.signals.explain(info);
            }
            signal(k, process, thread, number);
        }
        next
    })
}

fn mine<T>(f: impl FnOnce(&mut Process) -> T) -> T {
    kernel(|k: &mut Kernel| me(k, f))
}

/// The system calls about these clocks. `None` if it is another one.
pub fn serve(number: u64, a: [u64; 6]) -> Option<Answer> {
    Some(match number {
        // alarm
        37 => mine(|p| {
            let (_, left) = p.timers.alarm.left();
            let first = Duration::from_secs(a[0] & 0xffff_ffff);
            p.timers.alarm.set(first, Duration::ZERO);
            Ok(left.as_secs() + u64::from(left.subsec_nanos() > 0))
        }),
        // getitimer, setitimer
        36 if a[0] == 0 => mine(|p| tell(p, None, a[1], 1000)),
        38 if a[0] == 0 => mine(|p| {
            let (every, first) = times(p, a[1], 1000)?;
            tell(p, None, a[2], 1000)?;
            p.timers.alarm.set(first, every);
            Ok(0)
        }),
        36 | 38 if a[0] <= 2 => mine(|p| {
            let which = a[0] as usize - 1;
            let used = Counted::used(which, p.usage.spent());
            let left = p.timers.counted[which].left(used);
            if number == 36 {
                return write(p, left, a[1], 1000);
            }
            let (every, first) = times(p, a[1], 1000)?;
            write(p, left, a[2], 1000)?;
            let at = (!first.is_zero()).then(|| used + first);
            p.timers.counted[which] = Counted { at, every };
            shared::wake(SUPERVISOR);
            Ok(0)
        }),
        36 | 38 => Err(Errno::INVAL),
        // timer_create
        222 => mine(|p| {
            let new = p.timers.others.keys().last().map_or(0, |n| n + 1);
            // The two of `COARSE` are only to be read.
            match a[0] {
                0..=3 | 7..=9 | 11 => {}
                5 | 6 => return Err(Errno::OPNOTSUPP),
                _ => return Err(Errno::INVAL),
            }
            let mut timer = Timer {
                signal: Some(ALARM),
                value: new.into(),
                clock: a[0],
                ..Timer::default()
            };
            if a[1] != 0 {
                let how = p.memory.number(a[1] + 8)?;
                timer.value = p.memory.number(a[1])?;
                let signal = how as u32;
                match how >> 32 {
                    _ if !(1..=64).contains(&signal) && how >> 32 != 1 => return Err(Errno::INVAL),
                    0 | 2 => timer.signal = Some(signal),
                    1 => timer.signal = None,
                    // To one thread. The C library uses it also to run a function in another.
                    4 => {
                        let thread = p.memory.number(a[1] + 16)? as u32;
                        if !p.threads.contains_key(&thread) {
                            return Err(Errno::INVAL);
                        }
                        (timer.signal, timer.thread) = (Some(signal), Some(thread));
                    }
                    _ => return Err(Errno::INVAL),
                }
            }
            p.memory.put(a[2], &new.to_le_bytes())?;
            p.timers.others.insert(new, timer);
            Ok(0)
        }),
        // timer_settime
        223 if a[2] == 0 => Err(Errno::INVAL),
        223 => {
            let clock = mine(|p| find(p, a[0]).map(|t| t.clock));
            let now = clock.and_then(crate::calls::clock_time);
            now.and_then(|(seconds, rest)| {
                mine(|p| {
                    let (every, mut first) = times(p, a[2], 1)?;
                    if a[1] & 1 != 0 && !first.is_zero() {
                        let now = Duration::new(seconds.cast_unsigned(), rest);
                        first = first.saturating_sub(now).max(Duration::from_nanos(1));
                    }
                    tell(p, Some(a[0]), a[3], 1)?;
                    find(p, a[0])?.set(first, every);
                    Ok(0)
                })
            })
        }
        // timer_gettime, timer_getoverrun, timer_delete
        224 => mine(|p| tell(p, Some(a[0]), a[1], 1)),
        225 => mine(|p| find(p, a[0]).map(|t| t.late.into())),
        226 => mine(|p| {
            let gone = p.timers.others.remove(&(a[0] as u32));
            gone.map(|_| 0).ok_or(Errno::INVAL)
        }),
        _ => return None,
    })
}

fn find(process: &mut Process, number: u64) -> Result<&mut Timer, Errno> {
    let timer = process.timers.others.get_mut(&(number as u32));
    timer.ok_or(Errno::INVAL)
}

/// Reads a period and a first time, whose small part is of `unit` nanoseconds.
fn times(process: &Process, at: u64, unit: u64) -> Result<(Duration, Duration), Errno> {
    let time = |at| {
        let (seconds, rest) = (process.memory.number(at)?, process.memory.number(at + 8)?);
        if seconds > i64::MAX as u64 || rest >= 1_000_000_000 / unit {
            return Err(Errno::INVAL);
        }
        // More than a century is for ever.
        Ok(Duration::new(seconds.min(1 << 32), (rest * unit) as u32))
    };
    Ok((time(at)?, time(at + 16)?))
}

/// Writes the period and what is left of a clock, or of the alarm.
fn tell(process: &mut Process, which: Option<u64>, to: u64, unit: u32) -> Answer {
    let left = match which {
        Some(number) => find(process, number)?.left(),
        None => process.timers.alarm.left(),
    };
    write(process, left, to, unit)
}

/// Writes a period and what is left, if there is where.
fn write(process: &mut Process, times: (Duration, Duration), to: u64, unit: u32) -> Answer {
    if to != 0 {
        let words =
            <[_; 2]>::from(times).map(|t| [t.as_secs(), u64::from(t.subsec_nanos() / unit)]);
        let bytes: Vec<u8> = words
            .as_flattened()
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        process.memory.put(to, &bytes)?;
    }
    Ok(0)
}
