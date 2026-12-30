//! `/dev/ntsync`, for where the kernel does not have it: what programs of Windows wait for (semaphores, mutexes and
//! events) as Wine wants it. Without it each wait goes to another process of Wine and back.
//!
//! What there is of them is in a file that all the processes of the container have in their memory, and is only
//! touched by who has its [lock]. Who has to wait sleeps in a number of its own there, and who lets it go on takes for
//! it what it waited for, so nobody else can get it first.
//!
//! Each of them is a file for the program. All that is known by it is its place, which is how far it has been read:
//! that goes with it to whoever it is sent to. It is also held (`flock`) for as long as somebody has it open, and so the
//! places of those that nobody has can be used again.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

use linux_raw_sys::errno::*;
use linux_raw_sys::general::*;

use crate::path::Path;
use crate::raw::{Result, ask, own, result};
use crate::serve::{Frame, put, read, thread};
use crate::tree::File;

/// What the calls for it have in the second byte.
const LETTER: u64 = 0x4e00;
/// How many there can be, and how many threads can wait at once.
const OBJECTS: usize = 1 << 17;
const SLEEPERS: usize = 4096;
/// The most that a thread waits for, and one more that wakes it up.
const MOST: usize = 65;
/// How far those files have been read, with their place. Nobody reads so far by chance, and all systems of files let it.
const FAR: u64 = 0x2a5 << 32;
/// The place of the device.
const DEVICE: u32 = u32::MAX;
/// Of the lock: somebody waits for it.
const WANTED: u32 = 1 << 31;
/// Of who sleeps: one that it got was of somebody who ended.
const DEAD: u32 = 1 << 30;
/// The same: it has to be woken up, as it does not look any more.
const ASLEEP: u32 = 1 << 29;
/// Who waits looks for a 50th part of a millisecond before sleeping, if the last time was over in four times that.
const LOOKS: u64 = 50;
/// How many are looked at, at least, before looking for those that nobody has.
const FEW: u32 = 1024;

/// What an object is.
const NONE: u32 = 0;
/// Its count, and the most.
const SEMAPHORE: u32 = 1;
/// How many times, and who has it.
const MUTEX: u32 = 2;
/// Whether it is on, and whether it stays so.
const EVENT: u32 = 3;
/// It is being made.
const NEW: u32 = 4;

#[repr(C)]
struct Object {
    kind: AtomicU32,
    a: u32,
    b: u32,
    /// Who had it has ended.
    is_dead: u32,
    /// Who waits, in order, and the next free one if it is of nobody.
    first: u32,
    last: u32,
    next: u32,
    pad: u32,
}

/// A thread that waits.
#[repr(C)]
struct Sleeper {
    thread: u32,
    /// Whether it is there, and which of its waits this is.
    is_on: AtomicU32,
    turn: AtomicU32,
    /// Nothing, or one more than the number of what it got, maybe with [`DEAD`].
    got: AtomicU32,
    count: u32,
    /// Whether it wants all of them.
    all: u32,
    owner: u32,
    /// Whether what it waited for the last time came soon.
    is_soon: AtomicU32,
    /// How far its stack was used.
    stack: u64,
    /// What it waits for, and who is before and after in each one: one more than its number and the place there.
    what: [u32; MOST],
    next: [u32; MOST],
    last: [u32; MOST],
}

#[repr(C)]
struct All {
    lock: AtomicU32,
    /// How many have been used some time, how many to have before looking for free ones, and the first of those.
    used: u32,
    enough: u32,
    free: u32,
    objects: [Object; OBJECTS],
    sleepers: [Sleeper; SLEEPERS],
}

static ALL: AtomicU64 = AtomicU64::new(0);

/// The path of what is kept: `name`, or the file of a place.
fn path(name: core::result::Result<&[u8], u32>) -> Result<Path> {
    let mut path = Path::of(crate::state::state().upper)?;
    path.add(b"/../turns/")?;
    match name {
        Ok(name) => path.add(name)?,
        Err(number) => path.add(crate::state::decimal(number, &mut [0; 10]))?,
    }
    Ok(path)
}

fn open(path: &Path) -> Result<File> {
    File::open(path, O_RDWR | O_CREAT, 0o600)
}

const AT: u64 = AT_FDCWD as i64 as u64;

fn of(file: &File) -> u64 {
    file.0 as u64
}

/// For the program, that closes it itself.
fn give(file: File) -> usize {
    let number = file.0 as usize;
    core::mem::forget(file);
    number
}

/// The file with all, in the memory of this process.
fn all() -> Result<*mut All> {
    let known = ALL.load(Ordering::Acquire);
    if known != 0 {
        return Ok(known as *mut All);
    }
    let file = open_all()?;
    let size = size_of::<All>() as u64;
    let how = u64::from(PROT_READ | PROT_WRITE);
    // SAFETY: new memory of a file that is of this code.
    unsafe {
        own(__NR_ftruncate, [of(&file), size, 0, 0, 0])?;
        let at = ask(__NR_mmap, [0, size, how, MAP_SHARED.into(), of(&file), 0]);
        let at = result(at)? as u64;
        match ALL.compare_exchange(0, at, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => Ok(at as *mut All),
            Err(other) => {
                let _ = own(__NR_munmap, [at, size, 0, 0, 0]);
                Ok(other as *mut All)
            }
        }
    }
}

fn open_all() -> Result<File> {
    let at = path(Ok(b"all"))?;
    if let Ok(file) = open(&at) {
        return Ok(file);
    }
    // SAFETY: the path ends in a zero.
    let _ = unsafe { own(__NR_mkdirat, [AT, path(Ok(b""))?.at(), 0o700, 0, 0]) };
    open(&at)
}

/// Opens the device.
pub fn device(how: u32) -> Result {
    all()?;
    let file = open_all()?;
    place(&file, DEVICE)?;
    if how & O_CLOEXEC == 0 {
        // SAFETY: takes numbers.
        unsafe { own(__NR_fcntl, [of(&file), F_SETFD.into(), 0, 0, 0])? };
    }
    Ok(give(file))
}

fn place(file: &File, at: u32) -> Result {
    // SAFETY: takes numbers.
    unsafe { own(__NR_lseek, [of(file), FAR | u64::from(at), 0, 0, 0]) }
}

/// The place of a file of the program, if it is one of these.
fn known(file: u64) -> Option<u32> {
    // SAFETY: takes numbers.
    let at = unsafe { own(__NR_lseek, [file, 0, SEEK_CUR.into(), 0, 0]) }.ok()? as u64;
    (at & !0xffff_ffff == FAR).then_some(at as u32)
}

fn is_gone(thread: u32) -> bool {
    // SAFETY: the signal 0 is none.
    unsafe { own(__NR_tkill, [thread.into(), 0, 0, 0, 0]) == Err(ESRCH as i32) }
}

fn wake(at: &AtomicU32) {
    // SAFETY: it only takes the address.
    unsafe {
        ask(
            __NR_futex,
            [at.as_ptr() as u64, FUTEX_WAKE.into(), 1, 0, 0, 0],
        )
    };
}

/// All of it, while nobody else changes it.
struct Held {
    all: *mut All,
    /// Who has to be told that it can go on, once this is over.
    woken: [*const AtomicU32; 16],
    count: usize,
}

impl Held {
    fn new(all: *mut All) -> Self {
        // SAFETY: it stays for ever, and this part of it is always used so.
        let lock = unsafe { &(*all).lock };
        let me = thread();
        let mut mine = me;
        let mut tries = 0;
        while let Err(now) =
            lock.compare_exchange_weak(0, mine, Ordering::Acquire, Ordering::Relaxed)
        {
            tries += 1;
            if tries < 100 || now == 0 {
                core::hint::spin_loop();
                continue;
            }
            // From here on there may be others that wait, and who leaves it has to tell them.
            mine = me | WANTED;
            let wanted = now | WANTED;
            if now != wanted
                && lock
                    .compare_exchange(now, wanted, Ordering::Relaxed, Ordering::Relaxed)
                    .is_err()
            {
                continue;
            }
            let time = [0_u64, 20_000_000];
            let how = [
                lock.as_ptr() as u64,
                FUTEX_WAIT.into(),
                wanted.into(),
                &raw const time as u64,
                0,
                0,
            ];
            // SAFETY: both are there until it ends.
            let slept = result(unsafe { ask(__NR_futex, how) });
            // Who had it may have been killed.
            if slept == Err(ETIMEDOUT as i32)
                && is_gone(wanted & !WANTED)
                && lock
                    .compare_exchange(wanted, mine, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                break;
            }
        }
        Self {
            all,
            woken: [core::ptr::null(); 16],
            count: 0,
        }
    }

    fn all(&mut self) -> &mut All {
        // SAFETY: only who has the lock uses it, and this is the only way to it. What others look at meanwhile are atomics.
        unsafe { &mut *self.all }
    }

    fn object(&mut self, number: u32) -> &mut Object {
        &mut self.all().objects[number as usize % OBJECTS]
    }

    /// Who a link is of, and which of its places.
    fn sleeper(&mut self, link: u32) -> (&mut Sleeper, usize) {
        let link = link as usize - 1;
        let sleeper = &mut self.all().sleepers[link / MOST % SLEEPERS];
        (sleeper, link % MOST)
    }

    /// Whether who has this name can have it now.
    fn is_ready(&mut self, number: u32, owner: u32) -> bool {
        let one = self.object(number);
        match one.kind.load(Ordering::Relaxed) {
            MUTEX => one.b == 0 || one.b == owner && one.a < u32::MAX,
            _ => one.a != 0,
        }
    }

    /// Gives it. It says whether who had it before had ended.
    fn take(&mut self, number: u32, owner: u32) -> bool {
        let one = self.object(number);
        match one.kind.load(Ordering::Relaxed) {
            SEMAPHORE => one.a -= 1,
            MUTEX => {
                (one.a, one.b) = (one.a + 1, owner);
                return core::mem::take(&mut one.is_dead) != 0;
            }
            _ if one.b == 0 => one.a = 0,
            _ => {}
        }
        false
    }

    /// Puts somebody the last of those that wait for what it wants.
    fn line_up(&mut self, sleeper: usize) {
        for at in 0..self.all().sleepers[sleeper].count as usize {
            let link = (sleeper * MOST + at + 1) as u32;
            let what = self.all().sleepers[sleeper].what[at];
            let last = core::mem::replace(&mut self.object(what).last, link);
            match last {
                0 => self.object(what).first = link,
                _ => {
                    let (other, place) = self.sleeper(last);
                    other.next[place] = link;
                }
            }
            let own = &mut self.all().sleepers[sleeper];
            (own.last[at], own.next[at]) = (last, 0);
        }
    }

    /// Takes it out of everywhere.
    fn leave(&mut self, sleeper: usize) {
        for at in 0..core::mem::take(&mut self.all().sleepers[sleeper].count) as usize {
            let own = &self.all().sleepers[sleeper];
            let (what, last, next) = (own.what[at], own.last[at], own.next[at]);
            match last {
                0 => self.object(what).first = next,
                _ => {
                    let (other, place) = self.sleeper(last);
                    other.next[place] = next;
                }
            }
            match next {
                0 => self.object(what).last = last,
                _ => {
                    let (other, place) = self.sleeper(next);
                    other.last[place] = last;
                }
            }
        }
    }

    /// Lets go on whoever can now that this one has changed: first those that want all of what they wait for.
    fn settle(&mut self, number: u32) {
        for is_all in [true, false] {
            let mut link = self.object(number).first;
            while link != 0 {
                let one = self.object(number);
                if one.kind.load(Ordering::Relaxed) != MUTEX && one.a == 0 {
                    return;
                }
                let (own, at) = self.sleeper(link);
                let (owner, count, all) = (own.owner, own.count as usize, own.all as usize);
                let next = own.next[at];
                let what = own.what;
                // The last of its places is of what only wakes it up, after those that it wants.
                let wanted = all & 0xff;
                let wants_all = all > 0xff && at < wanted;
                let goes = wants_all == is_all
                    && match wants_all {
                        true => what[..wanted].iter().all(|w| self.is_ready(*w, owner)),
                        false => self.is_ready(number, owner),
                    };
                if !goes || count == 0 {
                    link = next;
                    continue;
                }
                let who = (link as usize - 1) / MOST;
                let thread = self.all().sleepers[who].thread;
                self.leave(who);
                if !is_gone(thread) {
                    let mut got = at as u32 + 1;
                    if wants_all {
                        got = 1;
                        for one in &what[..wanted] {
                            got |= if self.take(*one, owner) { DEAD } else { 0 };
                        }
                    } else if self.take(number, owner) {
                        got |= DEAD;
                    }
                    let own = &self.all().sleepers[who];
                    let is_asleep = own.got.swap(got, Ordering::AcqRel) == ASLEEP;
                    let at = &raw const own.got;
                    if is_asleep {
                        self.tell(at);
                    }
                }
                // It may have been there more than once.
                link = self.object(number).first;
            }
        }
    }

    fn tell(&mut self, who: *const AtomicU32) {
        match self.woken.get_mut(self.count) {
            Some(place) => {
                *place = who;
                self.count += 1;
            }
            // SAFETY: it is in the memory that stays.
            None => wake(unsafe { &*who }),
        }
    }

    /// A place for one more.
    fn find(&mut self) -> Result<u32> {
        let all = self.all();
        if all.free == 0 && all.used >= all.enough.max(FEW).min(OBJECTS as u32) {
            self.sweep()?;
        }
        let all = self.all();
        let number = match all.free {
            0 if all.used as usize == OBJECTS => return Err(ENOMEM as i32),
            0 => {
                all.used += 1;
                all.used - 1
            }
            free => {
                all.free = all.objects[free as usize - 1].next;
                free - 1
            }
        };
        let one = self.object(number);
        (one.first, one.last, one.is_dead) = (0, 0, 0);
        one.kind.store(NEW, Ordering::Relaxed);
        Ok(number)
    }

    /// Looks for those that nobody has open.
    fn sweep(&mut self) -> Result<()> {
        let mut live = 0;
        for number in 0..self.all().used {
            let one = self.object(number);
            let kind = one.kind.load(Ordering::Acquire);
            if kind == NONE {
                continue;
            }
            live += 1;
            if kind == NEW || one.first != 0 {
                continue;
            }
            let file = open(&path(Err(number))?)?;
            // SAFETY: takes numbers.
            if unsafe { own(__NR_flock, [of(&file), (LOCK_EX | LOCK_NB).into(), 0, 0, 0]) }.is_ok()
            {
                let next = self.all().free;
                let one = self.object(number);
                one.kind.store(NONE, Ordering::Relaxed);
                one.next = next;
                self.all().free = number + 1;
                live -= 1;
            }
        }
        self.all().enough = live * 2;
        Ok(())
    }

    /// Where this thread waits.
    fn bed(&mut self, me: u32, stack: u64) -> Result<usize> {
        for i in 0..SLEEPERS {
            let at = (me as usize + i) % SLEEPERS;
            let one = &self.all().sleepers[at];
            let is_on = one.is_on.load(Ordering::Relaxed) != 0;
            let is_free = match one.thread {
                0 => true,
                // If it waits already, this is in a signal that came meanwhile, or that wait was left for good: then
                // what was used of the stack is not any more.
                who if who == me => {
                    !is_on || one.got.load(Ordering::Relaxed) & !ASLEEP == 0 && one.stack <= stack
                }
                who => i >= 4 && is_gone(who),
            };
            if is_free {
                self.leave(at);
                return Ok(at);
            }
        }
        Err(ENOMEM as i32)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // SAFETY: it stays for ever, and this part of it is always used so.
        let lock = unsafe { &(*self.all).lock };
        if lock.swap(0, Ordering::Release) & WANTED != 0 {
            wake(lock);
        }
        for who in &self.woken[..self.count] {
            // SAFETY: they are in that memory too.
            wake(unsafe { &**who });
        }
    }
}

/// Whether a call is for this.
pub fn is_for(what: u64) -> bool {
    what & 0xff80 == LETTER | 0x80
}

/// Answers one of its calls. The numbers and what they do are those of the kernel.
pub fn control(file: u64, what: u64, at: u64, frame: &Frame) -> Result {
    let Some(number) = known(file) else {
        // Of something else that uses the same letter.
        // SAFETY: as the program says.
        return unsafe { own(__NR_ioctl, [file, what, at, 0, 0]) };
    };
    let all = all()?;
    let what = what & 0x7f;
    if number == DEVICE {
        return match what {
            0 | 4 | 7 => make(all, what, at),
            2 | 3 => wait(all, what == 3, at, frame),
            _ => Err(ENOTTY as i32),
        };
    }
    let given = match what {
        // SAFETY: the program says that it is there, as in what follows.
        1 | 5 | 6 => unsafe { read::<u32>(at)? },
        _ => 0,
    };
    if matches!(what, 5 | 6) && given == 0 {
        return Err(EINVAL as i32);
    }
    let mut held = Held::new(all);
    let kind = held.object(number).kind.load(Ordering::Relaxed);
    let one = held.object(number);
    let (a, b) = (one.a, one.b);
    let answer = match (kind, what) {
        (SEMAPHORE, 1) => {
            let more = a.checked_add(given).filter(|all| *all <= b);
            one.a = more.ok_or(EOVERFLOW as i32)?;
            Some(a)
        }
        (MUTEX, 5) => {
            if b != given {
                return Err(EPERM as i32);
            }
            one.a -= 1;
            if one.a == 0 {
                one.b = 0;
            }
            held.settle(number);
            drop(held);
            // SAFETY: the same.
            return unsafe { put(at + 4, a) };
        }
        (MUTEX, 6) => {
            if b != given {
                return Err(EPERM as i32);
            }
            (one.a, one.b, one.is_dead) = (0, 0, 1);
            None
        }
        (EVENT, 8) => {
            one.a = 1;
            Some(a)
        }
        (EVENT, 9) => {
            one.a = 0;
            Some(a)
        }
        (EVENT, 10) => {
            one.a = 1;
            held.settle(number);
            held.object(number).a = 0;
            Some(a)
        }
        (SEMAPHORE, 11) | (MUTEX, 12) | (EVENT, 13) => {
            let is_dead = kind == MUTEX && one.is_dead != 0;
            drop(held);
            // SAFETY: the same.
            unsafe { put(at, if kind == SEMAPHORE { [a, b] } else { [b, a] })? };
            return if is_dead {
                Err(EOWNERDEAD as i32)
            } else {
                Ok(0)
            };
        }
        _ => return Err(ENOTTY as i32),
    };
    if !matches!(what, 9 | 10) {
        held.settle(number);
    }
    drop(held);
    match answer {
        // SAFETY: the same.
        Some(before) => unsafe { put(at, before) },
        None => Ok(0),
    }
}

/// Makes one.
fn make(all: *mut All, what: u64, at: u64) -> Result {
    // SAFETY: the program says that it is there.
    let [first, second] = unsafe { read::<[u32; 2]>(at)? };
    let (kind, a, b) = match what {
        0 => (SEMAPHORE, first, second),
        4 => (MUTEX, second, first),
        _ => (EVENT, u32::from(second != 0), u32::from(first != 0)),
    };
    if kind == SEMAPHORE && a > b || kind == MUTEX && (a == 0) != (b == 0) {
        return Err(EINVAL as i32);
    }
    let mut held = Held::new(all);
    let number = held.find()?;
    let one = held.object(number);
    (one.a, one.b) = (a, b);
    drop(held);
    let made = open(&path(Err(number))?).and_then(|file| {
        // SAFETY: takes numbers.
        unsafe { own(__NR_flock, [of(&file), LOCK_SH.into(), 0, 0, 0])? };
        place(&file, number)?;
        Ok(file)
    });
    let mut held = Held::new(all);
    let is_made = made.is_ok();
    let next = held.all().free;
    let one = held.object(number);
    if is_made {
        one.kind.store(kind, Ordering::Release);
    } else {
        one.kind.store(NONE, Ordering::Relaxed);
        one.next = next;
        held.all().free = number + 1;
    }
    drop(held);
    made.map(give)
}

/// What a wait is told.
#[repr(C)]
#[derive(Clone, Copy)]
struct Wanted {
    until: u64,
    objects: u64,
    count: u32,
    index: u32,
    flags: u32,
    owner: u32,
    alert: u32,
    pad: u32,
}

fn wait(all: *mut All, is_all: bool, at: u64, frame: &Frame) -> Result {
    const INDEX: u64 = core::mem::offset_of!(Wanted, index) as u64;
    const BAD: i32 = EINVAL as i32;
    // SAFETY: the program says that it is there.
    let wanted: Wanted = unsafe { read(at)? };
    let count = wanted.count as usize;
    if count >= MOST || wanted.flags > 1 || wanted.pad != 0 || wanted.owner == 0 {
        return Err(BAD);
    }
    let mut what = [0; MOST];
    let mut size = count;
    for (i, place) in what[..count].iter_mut().enumerate() {
        // SAFETY: the same.
        let file = unsafe { read::<u32>(wanted.objects + i as u64 * 4)? };
        *place = known(file.into()).filter(|n| *n != DEVICE).ok_or(BAD)?;
    }
    if wanted.alert != 0 {
        what[count] = known(wanted.alert.into())
            .filter(|n| *n != DEVICE)
            .ok_or(BAD)?;
        size += 1;
    }
    if is_all {
        for i in 1..size {
            if what[..i].contains(&what[i]) {
                return Err(BAD);
            }
        }
    }
    let end = |index: u32, is_dead: bool| {
        // SAFETY: the same.
        unsafe { put(at + INDEX, index)? };
        if is_dead {
            Err(EOWNERDEAD as i32)
        } else {
            Ok(0)
        }
    };
    let owner = wanted.owner;
    let mut held = Held::new(all);
    if wanted.alert != 0 && held.object(what[count]).kind.load(Ordering::Relaxed) != EVENT {
        return Err(BAD);
    }
    if is_all {
        if (0..count).all(|i| held.is_ready(what[i], owner)) {
            let mut is_dead = false;
            for one in &what[..count] {
                is_dead |= held.take(*one, owner);
            }
            drop(held);
            return end(0, is_dead);
        }
    } else if let Some(i) = (0..count).find(|i| held.is_ready(what[*i], owner)) {
        let is_dead = held.take(what[i], owner);
        drop(held);
        return end(i as u32, is_dead);
    }
    if wanted.alert != 0 && held.is_ready(what[count], owner) {
        held.take(what[count], owner);
        drop(held);
        return end(count as u32, false);
    }
    let clock = if wanted.flags == 1 {
        CLOCK_REALTIME
    } else {
        CLOCK_MONOTONIC
    };
    let is_endless = wanted.until == u64::MAX;
    if !is_endless && now(clock) >= wanted.until {
        return Err(ETIMEDOUT as i32);
    }

    let me = thread();
    let bed = held.bed(me, frame.stack)?;
    let own = &mut held.all().sleepers[bed];
    (own.thread, own.owner, own.stack) = (me, owner, frame.stack);
    own.all = count as u32 | if is_all { 0x100 } else { 0 };
    (own.count, own.what) = (size as u32, what);
    let turn = own.turn.load(Ordering::Relaxed).wrapping_add(1);
    own.turn.store(turn, Ordering::Relaxed);
    own.got.store(0, Ordering::Relaxed);
    own.is_on.store(1, Ordering::Relaxed);
    held.line_up(bed);
    drop(held);
    // SAFETY: it stays for ever, and these parts of it are always used so.
    let (is_on, turns, got, is_soon) = unsafe {
        let own = &raw const (*all).sleepers[bed];
        (&(*own).is_on, &(*own).turn, &(*own).got, &(*own).is_soon)
    };
    let until = [wanted.until / 1_000_000_000, wanted.until % 1_000_000_000];
    let how = FUTEX_WAIT_BITSET
        | if wanted.flags == 1 {
            FUTEX_CLOCK_REALTIME
        } else {
            0
        };
    let until = if is_endless {
        0
    } else {
        &raw const until as u64
    };
    let asked = [
        got.as_ptr() as u64,
        how.into(),
        ASLEEP.into(),
        until,
        0,
        u32::MAX.into(),
    ];
    // To sleep and be woken up takes longer than what many threads of Windows wait for each other.
    let start = ticks();
    let passed = || ticks().wrapping_sub(start);
    let soon = rate() / (1000 * LOOKS);
    if is_soon.load(Ordering::Relaxed) != 0 {
        while got.load(Ordering::Acquire) == 0 && passed() < soon {
            core::hint::spin_loop();
        }
    }
    let _ = got.compare_exchange(0, ASLEEP, Ordering::AcqRel, Ordering::Acquire);
    let why = loop {
        if got.load(Ordering::Acquire) & !ASLEEP != 0 {
            break 0;
        }
        match frame.wait(__NR_futex, asked, None) {
            Err(why) if why == EINTR as i32 || why == ETIMEDOUT as i32 => break why,
            _ => {}
        }
    };
    is_soon.store(u32::from(passed() < soon * 4), Ordering::Relaxed);
    fence(Ordering::Acquire);
    // A signal that came meanwhile may have waited here too.
    let answer = if turns.load(Ordering::Relaxed) != turn {
        return Err(EINTR as i32);
    } else if why == 0 {
        got.load(Ordering::Relaxed)
    } else {
        let mut held = Held::new(all);
        held.leave(bed);
        got.load(Ordering::Relaxed)
    };
    is_on.store(0, Ordering::Release);
    match answer {
        0 | ASLEEP => Err(why),
        got => end((got & !DEAD) - 1, got & DEAD != 0),
    }
}

fn now(clock: u32) -> u64 {
    let mut time = [0_u64; 2];
    // SAFETY: it only writes there.
    let _ = unsafe {
        own(
            __NR_clock_gettime,
            [clock.into(), &raw mut time as u64, 0, 0, 0],
        )
    };
    time[0] * 1_000_000_000 + time[1]
}

/// The clock of the processor, that takes no call to be read.
fn ticks() -> u64 {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: all of them have it.
    unsafe {
        core::arch::x86_64::_rdtsc()
    }
    #[cfg(target_arch = "aarch64")]
    {
        let now: u64;
        // SAFETY: Linux lets it be read.
        unsafe { core::arch::asm!("mrs {}, cntvct_el0", out(reg) now, options(nomem, nostack)) };
        now
    }
}

/// How many there are in a second. In x86-64 it is not worth asking.
fn rate() -> u64 {
    #[cfg(target_arch = "x86_64")]
    return 3_000_000_000;
    #[cfg(target_arch = "aarch64")]
    {
        let all: u64;
        // SAFETY: as above.
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) all, options(nomem, nostack)) };
        all
    }
}
