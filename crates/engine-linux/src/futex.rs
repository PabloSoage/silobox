//! `futex`: threads that wait for a word of memory to change.
//!
//! The list of who waits is of this process of Windows, without the lock of the container: this
//! is what threads use to share work, and it has to be quick.

use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::Answer;
use crate::errno::Errno;
use crate::kernel::{Kernel, Key};
use crate::processes;
use crate::shared::{self, kernel};

const LISTS: usize = 256;
/// How many times it looks before it sleeps.
const SPINS: u32 = 200;
const WAITING: u32 = 0;
const WOKEN: u32 = 1;

struct Waiter {
    address: u64,
    bits: u32,
    event: usize,
    /// In the stack of the thread that waits, which stays there until it is out of the list.
    note: *const Note,
}

// SAFETY: the note only has atomics, and is there while the waiter is in a list.
unsafe impl Send for Waiter {}

struct Note {
    state: AtomicU32,
    list: AtomicUsize,
}

static WAITERS: [Mutex<Vec<Waiter>>; LISTS] = [const { Mutex::new(Vec::new()) }; LISTS];

fn place(address: u64) -> usize {
    ((address >> 2 ^ address >> 10) % LISTS as u64) as usize
}

/// All the lists, for a process to be copied while nobody changes them. The copy has to empty them: those
/// threads are not in it.
#[cfg(target_os = "linux")]
pub struct Lists([MutexGuard<'static, Vec<Waiter>>; LISTS]);

#[cfg(target_os = "linux")]
impl Lists {
    /// Takes them, in the order in which others take two.
    pub fn hold() -> Self {
        Self(std::array::from_fn(list))
    }

    /// Leaves nobody in them.
    pub fn clear(mut self) {
        self.0.iter_mut().for_each(|l| l.clear());
    }
}

fn list(place: usize) -> MutexGuard<'static, Vec<Waiter>> {
    WAITERS[place]
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// The word at an address, and its place if several processes share it.
fn find(address: u64) -> Result<(&'static AtomicU32, Option<u64>), Errno> {
    if !address.is_multiple_of(4) {
        return Err(Errno::INVAL);
    }
    let place = kernel(|k| {
        processes::me(k, |p| {
            let allowed = p.memory.allows(address, 4, false);
            allowed.then(|| p.memory.place(address)).ok_or(Errno::FAULT)
        })
    })?;
    // SAFETY: aligned, and the program has it.
    Ok((
        unsafe { &*(crate::memory::there(address) as *const AtomicU32) },
        place,
    ))
}

fn word(address: u64) -> Result<&'static AtomicU32, Errno> {
    Ok(find(address)?.0)
}

/// Waits for a word that other processes may change. The list is then the one of the container.
fn wait_shared(
    word: &AtomicU32,
    place: u64,
    value: u32,
    bits: u32,
    until: Option<Instant>,
) -> Answer {
    let mut started = false;
    let answer = processes::wait(until, Err(Errno::TIMEDOUT), |k| {
        if !started && word.load(Ordering::SeqCst) != value {
            return Err(Errno::AGAIN);
        }
        processes::me(k, |p| {
            let thread = processes::split(p).0;
            if !started {
                started = true;
                thread.words.push((place, bits));
            } else if thread.words.is_empty() {
                return Ok(0);
            }
            thread.waits = vec![Key::Word(place)];
            Err(Errno::WAIT)
        })
    });
    if !started || answer.is_ok() {
        return answer;
    }
    // It may have been woken just now.
    let left = kernel(|k| processes::me(k, |p| std::mem::take(&mut processes::split(p).0.words)));
    if left.is_empty() { Ok(0) } else { answer }
}

/// The same as `move_on`, for a word that several processes share.
fn wake_shared(place: u64, wakes: u32, bits: u32, moves: Option<(u64, u32)>) -> u64 {
    kernel(|k| wake_in(k, place, wakes, bits, moves))
}

/// The same, with the lock of the container.
pub fn wake_in(
    k: &mut Kernel,
    place: u64,
    wakes: u32,
    bits: u32,
    moves: Option<(u64, u32)>,
) -> u64 {
    let (mut woken, mut moved) = (0, 0);
    for thread in k
        .processes
        .values_mut()
        .flat_map(|p| p.threads.values_mut())
    {
        let mut words = thread.words.iter_mut();
        let Some(word) = words.find(|w| w.0 == place && w.1 & bits != 0) else {
            continue;
        };
        if woken < wakes {
            woken += 1;
            thread.words.clear();
            thread.woken = Some(place);
            shared::wake(thread.event);
        } else if let Some((to, most)) = moves
            && moved < most
        {
            moved += 1;
            word.0 = to;
        } else {
            break;
        }
    }
    u64::from(woken + moved)
}

/// The same as [`find`], but it only tells the place if the program says that it is shared.
fn place_of(address: u64, operation: u64) -> Result<Option<u64>, Errno> {
    const PRIVATE: u64 = 128;
    if operation & PRIVATE != 0 {
        return Ok(None);
    }
    Ok(find(address)?.1)
}

fn wait(address: u64, value: u32, bits: u32, until: Option<Instant>) -> Answer {
    // The lock of the container would be one more thing to wait for.
    let word = if address.is_multiple_of(4) && crate::memory::is_there(address) {
        // SAFETY: aligned, and it has just been read.
        unsafe { &*(crate::memory::there(address) as *const AtomicU32) }
    } else {
        word(address)?
    };
    if bits == 0 {
        return Err(Errno::INVAL);
    }
    // Many times the other is about to finish, and sleeping takes longer.
    for _ in 0..SPINS {
        if word.load(Ordering::SeqCst) != value {
            return Err(Errno::AGAIN);
        }
        std::hint::spin_loop();
    }
    let first = place(address);
    let note = Note {
        state: AtomicU32::new(WAITING),
        list: AtomicUsize::new(first),
    };
    let mut waiters = list(first);
    if word.load(Ordering::SeqCst) != value {
        return Err(Errno::AGAIN);
    }
    waiters.push(Waiter {
        address,
        bits,
        event: processes::event(),
        note: &raw const note,
    });
    drop(waiters);
    for _ in 0..SPINS {
        if note.state.load(Ordering::Acquire) == WOKEN {
            return Ok(0);
        }
        std::hint::spin_loop();
    }
    loop {
        processes::pause(until);
        if note.state.load(Ordering::Acquire) == WOKEN {
            return Ok(0);
        }
        let error = if processes::has_signals() {
            Errno::INTR
        } else if until.is_some_and(|u| u <= Instant::now()) {
            Errno::TIMEDOUT
        } else {
            continue;
        };
        // Out of the list, which may be another by now.
        loop {
            let at = note.list.load(Ordering::Acquire);
            let mut waiters = list(at);
            if note.state.load(Ordering::Acquire) == WOKEN {
                return Ok(0);
            }
            if note.list.load(Ordering::Acquire) == at {
                waiters.retain(|w| !std::ptr::eq(w.note, &raw const note));
                return Err(error);
            }
        }
    }
}

/// `futex_waitv`: waits for any of several words, and tells which one it was. `time` tells the one
/// at an address, and `now` the one of a clock.
pub fn wait_any(
    a: [u64; 6],
    time: impl Fn(u64) -> Result<Duration, Errno>,
    now: impl Fn(u64) -> Result<Duration, Errno>,
) -> Answer {
    const MOST: u64 = 128;
    const SIZE: u32 = 2;
    const PRIVATE: u32 = 128;
    let count = a[1];
    if count == 0 || count > MOST || a[2] != 0 || a[0] == 0 || a[3] != 0 && a[4] > 1 {
        return Err(Errno::INVAL);
    }
    let until = match a[3] {
        0 => None,
        at => Some(Instant::now() + time(at)?.saturating_sub(now(a[4])?)),
    };
    let text =
        kernel(|k| processes::me(k, |p| p.memory.read(a[0], count * 24).map(<[u8]>::to_vec)))?;
    let mut all = Vec::new();
    for one in text.as_chunks::<24>().0 {
        let [value, address, how] =
            [0, 8, 16].map(|i| u64::from_le_bytes(std::array::from_fn(|j| one[i + j])));
        // The upper half has to be empty.
        let flags = how as u32;
        if how >> 32 != 0 || flags & !PRIVATE != SIZE {
            return Err(Errno::INVAL);
        }
        let (word, place) = find(address)?;
        let place = place.filter(|_| flags & PRIVATE == 0);
        all.push((word, value as u32, address, place));
    }
    let notes: Vec<Note> = all
        .iter()
        .map(|w| Note {
            state: AtomicU32::new(WAITING),
            list: AtomicUsize::new(place(w.2)),
        })
        .collect();
    let mut answer = Ok(());
    for (w, note) in all.iter().zip(&notes).filter(|(w, _)| w.3.is_none()) {
        let mut waiters = list(place(w.2));
        if w.0.load(Ordering::SeqCst) != w.1 {
            answer = Err(Errno::AGAIN);
            break;
        }
        waiters.push(Waiter {
            address: w.2,
            bits: u32::MAX,
            event: processes::event(),
            note,
        });
    }
    let is_shared = all.iter().any(|w| w.3.is_some());
    if is_shared && answer.is_ok() {
        answer = kernel(|k| {
            let mut shared = all.iter().filter_map(|w| Some((w.0, w.1, w.3?)));
            if shared.clone().any(|w| w.0.load(Ordering::SeqCst) != w.1) {
                return Err(Errno::AGAIN);
            }
            processes::me(k, |p| {
                let thread = processes::split(p).0;
                thread.woken = None;
                thread
                    .words
                    .extend(shared.by_ref().map(|w| (w.2, u32::MAX)));
            });
            Ok(())
        });
    }
    let woken = || {
        let one = notes
            .iter()
            .position(|n| n.state.load(Ordering::Acquire) == WOKEN);
        one.or_else(|| {
            let place = is_shared
                .then(|| kernel(|k| processes::me(k, |p| processes::split(p).0.woken)))
                .flatten()?;
            all.iter().position(|w| w.3 == Some(place))
        })
    };
    while answer.is_ok() && woken().is_none() {
        if processes::has_signals() {
            answer = Err(Errno::INTR);
        } else if until.is_some_and(|u| u <= Instant::now()) {
            answer = Err(Errno::TIMEDOUT);
        } else {
            processes::pause(until);
        }
    }
    // Out of all the lists. One may have come since it looked, and it counts.
    for note in &notes {
        loop {
            let at = note.list.load(Ordering::Acquire);
            let mut waiters = list(at);
            if note.list.load(Ordering::Acquire) == at {
                waiters.retain(|w| !std::ptr::eq(w.note, note));
                break;
            }
        }
    }
    let one = woken();
    if is_shared {
        kernel(|k| {
            processes::me(k, |p| {
                let thread = processes::split(p).0;
                thread.words.clear();
                thread.woken = None;
            });
        });
    }
    match one {
        Some(one) => Ok(one as u64),
        None => Err(answer.err().unwrap_or(Errno::AGAIN)),
    }
}

/// Wakes up to `count` of those that wait for `address`.
pub fn wake(address: u64, count: u32, bits: u32) -> u64 {
    let is_one = |w: &Waiter| w.address == address && w.bits & bits != 0;
    let mut events = [0; 16];
    let (mut most, mut done) = (u64::from(count), 0);
    let mut left = true;
    while left {
        let mut found = 0;
        left = false;
        let mut waiters = list(place(address));
        if done == 0 {
            // Those that are awake may come back to wait before the last ones are, and so for ever.
            let there = waiters.iter().filter(|w| is_one(w)).count();
            most = most.min(there as u64);
        }
        waiters.retain(|w| {
            if done >= most || !is_one(w) {
                return true;
            }
            if found == events.len() {
                left = true;
                return true;
            }
            events[found] = w.event;
            found += 1;
            done += 1;
            // SAFETY: it waits for this, so it is still there.
            unsafe { (*w.note).state.store(WOKEN, Ordering::Release) };
            false
        });
        drop(waiters);
        for &event in &events[..found] {
            shared::wake(event);
        }
    }
    done
}

/// Wakes some, and makes others wait for another address.
fn move_on(from: u64, to: u64, wakes: u32, moves: u32, value: Option<u32>) -> Answer {
    let word = word(from)?;
    let (a, b) = (place(from), place(to));
    let mut first = list(a.min(b));
    let mut second = (a != b).then(|| list(a.max(b)));
    if value.is_some_and(|v| word.load(Ordering::SeqCst) != v) {
        return Err(Errno::AGAIN);
    }
    let (mut woken, mut moved) = (0, Vec::new());
    let mut events = Vec::new();
    let source = if a <= b {
        &mut *first
    } else {
        second.as_mut().map_or(&mut *first, |s| s)
    };
    let mut i = 0;
    while i < source.len() {
        if source[i].address != from {
            i += 1;
        } else if woken < wakes {
            let waiter = source.remove(i);
            woken += 1;
            events.push(waiter.event);
            // SAFETY: as in `wake`.
            unsafe { (*waiter.note).state.store(WOKEN, Ordering::Release) };
        } else if (moved.len() as u32) < moves {
            let waiter = source.remove(i);
            // SAFETY: as in `wake`.
            unsafe { (*waiter.note).list.store(b, Ordering::Release) };
            moved.push(Waiter {
                address: to,
                ..waiter
            });
        } else {
            break;
        }
    }
    let total = u64::from(woken) + moved.len() as u64;
    let target = if b <= a {
        &mut *first
    } else {
        second.as_mut().map_or(&mut *first, |s| s)
    };
    target.append(&mut moved);
    drop((first, second));
    events.into_iter().for_each(shared::wake);
    Ok(total)
}

/// Changes a word as `FUTEX_WAKE_OP` says, and tells whether the old value was as told.
fn change(a: [u64; 6]) -> Result<bool, Errno> {
    let word = word(a[4])?;
    let what = a[5] as u32;
    let mut value = what >> 12 & 0xfff;
    if what >> 28 & 8 != 0 {
        value = 1_u32.checked_shl(value).unwrap_or(0);
    }
    let old = match what >> 28 & 7 {
        0 => word.swap(value, Ordering::SeqCst),
        1 => word.fetch_add(value, Ordering::SeqCst),
        2 => word.fetch_or(value, Ordering::SeqCst),
        3 => word.fetch_and(!value, Ordering::SeqCst),
        4 => word.fetch_xor(value, Ordering::SeqCst),
        _ => return Err(Errno::NOSYS),
    };
    let (old, with) = (old.cast_signed(), (what & 0xfff).cast_signed());
    Ok(match what >> 24 & 0xf {
        0 => old == with,
        1 => old != with,
        2 => old < with,
        3 => old <= with,
        4 => old > with,
        5 => old >= with,
        _ => return Err(Errno::NOSYS),
    })
}

/// Changes a word, wakes those that wait for another and, if the old value was as told, those
/// that wait for the changed one.
fn wake_after_change(a: [u64; 6]) -> Answer {
    let also = change(a)?;
    let mut done = wake(a[0], a[2] as u32, u32::MAX);
    if also {
        done += wake(a[4], a[3] as u32, u32::MAX);
    }
    Ok(done)
}

/// Where a thread has its list of locks (`set_robust_list`), for those that wait for one to know that
/// it ended without leaving it.
#[derive(Debug, Clone, Copy)]
pub struct Locks {
    /// Its address.
    pub at: u64,
    is_narrow: bool,
}

impl Locks {
    /// What the program says, that is only looked at when the thread ends.
    pub fn new(at: u64, size: u64, is_narrow: bool) -> Result<Self, Errno> {
        if size != if is_narrow { 12 } else { 24 } {
            return Err(Errno::INVAL);
        }
        Ok(Self { at, is_narrow })
    }

    /// The addresses of all the locks. `read` reads some bytes of the program that has them.
    pub fn all(self, read: impl Fn(u64, &mut [u8]) -> Option<()>) -> Vec<u64> {
        // The same as Linux: the list may be wrong, and never end.
        const MOST: usize = 2048;
        let size = if self.is_narrow { 4 } else { 8 };
        let number = |at| {
            let mut bytes = [0; 8];
            read(at, &mut bytes[..size])?;
            Some(u64::from_le_bytes(bytes))
        };
        let part = |i| number(self.at.wrapping_add(i * size as u64));
        let mut out = Vec::new();
        let (Some(first), Some(far), Some(last)) = (part(0), part(1), part(2)) else {
            return out;
        };
        let place = |lock: u64| match self.is_narrow {
            true => u64::from((lock as u32 & !1).wrapping_add(far as u32)),
            false => (lock & !1).wrapping_add(far),
        };
        let mut at = first;
        while at & !1 != self.at && out.len() < MOST {
            if at != last {
                out.push(place(at));
            }
            let Some(next) = number(at & !1) else {
                break;
            };
            at = next;
        }
        // The one that it was taking or leaving.
        if last != 0 {
            out.push(place(last));
        }
        out
    }

    /// Leaves all those that the thread `own` of this process still has, and wakes one that waits
    /// for each.
    pub fn leave(self, own: u32) {
        let read = |at, bytes: &mut [u8]| {
            kernel(|k| {
                processes::me(k, |p| {
                    bytes.copy_from_slice(p.memory.read(at, bytes.len() as u64).ok()?);
                    Some(())
                })
            })
        };
        for lock in self.all(read) {
            leave_one(lock, own);
        }
    }
}

/// What a lock says when the thread `own`, that had it, has ended.
pub fn left(old: u32, own: u32) -> Option<u32> {
    (old & !(DIED | WAITED) == own).then_some(old & WAITED | DIED)
}

const DIED: u32 = 0x4000_0000;
/// Somebody waits for the lock.
pub const WAITED: u32 = 0x8000_0000;

/// Says in a lock that the thread `own`, that had it, has ended.
fn leave_one(address: u64, own: u32) {
    let Ok((lock, shared)) = find(address) else {
        return;
    };
    let mut old = lock.load(Ordering::Acquire);
    loop {
        let Some(new) = left(old, own) else {
            return;
        };
        match lock.compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(other) => old = other,
        }
    }
    if old & WAITED != 0 {
        match shared {
            Some(place) => wake_shared(place, 1, u32::MAX, None),
            None => wake(address, 1, u32::MAX),
        };
    }
}

/// The operations for locks that Linux itself gives and takes: `FUTEX_LOCK_PI`, `UNLOCK`, `TRYLOCK` and
/// `LOCK_PI2`. There who has the lock also gets the priority of those that wait. Here all threads
/// have the same, so there is nothing to give.
const LOCK: u64 = 6;
const UNLOCK: u64 = 7;
const TRY_LOCK: u64 = 8;
const LOCK_TOO: u64 = 13;

/// Whether a call takes one of those locks. Signals never end it.
pub fn is_lock(operation: u64) -> bool {
    matches!(operation & 0x7f, LOCK | LOCK_TOO)
}

/// Takes a lock that says which thread has it. `tries` is for not waiting.
fn lock(address: u64, shared: Option<u64>, until: Option<Instant>, tries: bool) -> Answer {
    const OWNER: u32 = !(DIED | WAITED);
    let word = word(address)?;
    let own = processes::own_number() as u32;
    // Others may also be waiting once this one has done so.
    let mut waited = 0;
    loop {
        let old = word.load(Ordering::SeqCst);
        let owner = old & OWNER;
        if owner == 0 {
            let new = own | old & DIED | waited;
            let order = Ordering::SeqCst;
            if word.compare_exchange(old, new, order, order).is_ok() {
                return Ok(0);
            }
            continue;
        }
        if owner == own {
            return Err(Errno::DEADLK);
        }
        if tries {
            return Err(Errno::AGAIN);
        }
        if !processes::has_thread(owner.into()) {
            // It may have left it meanwhile.
            if word.load(Ordering::SeqCst) == old {
                return Err(Errno::SRCH);
            }
            continue;
        }
        let new = old | WAITED;
        let order = Ordering::SeqCst;
        if word.compare_exchange(old, new, order, order).is_err() {
            continue;
        }
        waited = WAITED;
        let answer = match shared {
            Some(place) => wait_shared(word, place, new, u32::MAX, until),
            None => wait(address, new, u32::MAX, until),
        };
        match answer {
            Ok(_) | Err(Errno::AGAIN) => {}
            other => return other,
        }
    }
}

/// Leaves it, and wakes one that waits.
fn unlock(address: u64, shared: Option<u64>) -> Answer {
    let word = word(address)?;
    let own = processes::own_number() as u32;
    let old = word.load(Ordering::SeqCst);
    if old & !(DIED | WAITED) != own {
        return Err(Errno::PERM);
    }
    if word.swap(0, Ordering::SeqCst) & WAITED != 0 {
        match shared {
            Some(place) => wake_shared(place, 1, u32::MAX, None),
            None => wake(address, 1, u32::MAX),
        };
    }
    Ok(0)
}

/// The system call. `time` tells the one at an address, and `now` the one of a clock.
pub fn serve(
    a: [u64; 6],
    time: impl Fn(u64) -> Result<Duration, Errno>,
    now: impl Fn(u64) -> Result<Duration, Errno>,
) -> Answer {
    const REAL_TIME: u64 = 256;
    let operation = a[1] & 0x7f;
    let (count, value) = (a[2] as u32, a[3] as u32);
    let shared = place_of(a[0], a[1])?;
    if matches!(operation, 3 | 4) {
        if (count | value) >> 31 != 0 {
            return Err(Errno::INVAL);
        }
        word(a[4])?;
    }
    match operation {
        0 | 9 => {
            let until = if a[3] == 0 {
                None
            } else if operation == 0 {
                Some(Instant::now() + time(a[3])?)
            } else {
                let clock = u64::from(a[1] & REAL_TIME == 0);
                Some(Instant::now() + time(a[3])?.saturating_sub(now(clock)?))
            };
            let bits = if operation == 0 {
                u32::MAX
            } else {
                a[5] as u32
            };
            match shared {
                Some(place) => wait_shared(word(a[0])?, place, count, bits, until),
                None => wait(a[0], count, bits, until),
            }
        }
        1 if let Some(place) = shared => Ok(wake_shared(place, count, u32::MAX, None)),
        10 if let Some(place) = shared => Ok(wake_shared(place, count, a[5] as u32, None)),
        3 | 4 if let Some(place) = shared => {
            if operation == 4 && word(a[0])?.load(Ordering::SeqCst) != a[5] as u32 {
                return Err(Errno::AGAIN);
            }
            let to = place_of(a[4], a[1])?.ok_or(Errno::INVAL)?;
            Ok(wake_shared(place, count, u32::MAX, Some((to, value))))
        }
        5 if let Some(place) = shared => {
            let second = place_of(a[4], a[1])?;
            let also = change(a)?;
            let mut done = wake_shared(place, count, u32::MAX, None);
            if let Some(second) = second.filter(|_| also) {
                done += wake_shared(second, value, u32::MAX, None);
            }
            Ok(done)
        }
        1 => Ok(wake(a[0], count, u32::MAX)),
        10 => Ok(wake(a[0], count, a[5] as u32)),
        3 => move_on(a[0], a[4], count, value, None),
        4 => move_on(a[0], a[4], count, value, Some(a[5] as u32)),
        5 => wake_after_change(a),
        LOCK | LOCK_TOO => {
            // The first one always goes by the time of the day.
            let clock = u64::from(operation == LOCK_TOO && a[1] & REAL_TIME == 0);
            let until = match a[3] {
                0 => None,
                at => Some(Instant::now() + time(at)?.saturating_sub(now(clock)?)),
            };
            lock(a[0], shared, until, false)
        }
        TRY_LOCK => lock(a[0], shared, None, true),
        UNLOCK => unlock(a[0], shared),
        _ => Err(Errno::NOSYS),
    }
}
