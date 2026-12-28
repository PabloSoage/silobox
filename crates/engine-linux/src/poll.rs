//! Waiting for several things at once: `poll`, `select`, `epoll`, and what only exists to be
//! waited for.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Weak;
use std::time::{Duration, Instant};

use crate::calls::{Call, Structure};
use crate::errno::Errno;
use crate::files::{NO_WAIT, Open, What};
use crate::kernel::Key;
use crate::pipe::{Common, common, key};
use crate::{Answer, files};

/// There is something to read.
pub const IN: u32 = 1;
/// There is room to write.
pub const OUT: u32 = 4;
/// Something went wrong.
pub const ERROR: u32 = 8;
/// Both ends are closed.
pub const CLOSED: u32 = 0x10;
/// The other end does not write any more.
pub const READ_CLOSED: u32 = 0x2000;
const NOT_OPEN: u32 = 0x20;
const ONE_SHOT: u32 = 1 << 30;
const EDGE: u32 = 1 << 31;

/// How an open file is.
#[derive(Debug, Default)]
pub struct Ready {
    /// What can be done.
    pub events: u32,
    /// Goes up each time that it changes.
    pub changes: u64,
}

/// What waits need to know: what to be woken by, and when.
#[derive(Debug, Default)]
pub struct Waits {
    /// The changes.
    pub keys: Vec<Key>,
    /// The time.
    pub until: Option<Instant>,
    /// The most to wait in all.
    pub limit: Option<Duration>,
    /// Signals that have come to this thread, and are blocked: a bit for each.
    pub signals: u64,
}

/// A counter: `eventfd`.
#[derive(Debug)]
pub struct Counter {
    value: u64,
    /// Reading takes one, and not all.
    one: bool,
    changes: u64,
}

/// A clock: `timerfd`.
#[derive(Debug, Default)]
pub struct Timer {
    next: Option<Instant>,
    every: Duration,
    /// The clock of Linux that it follows.
    clock: u64,
    changes: u64,
}

impl Timer {
    /// One that follows a clock of Linux.
    pub fn of(clock: u64) -> Self {
        Self {
            clock,
            ..Self::default()
        }
    }

    fn passed(&self) -> u64 {
        let Some(next) = self.next else { return 0 };
        let Some(late) = Instant::now().checked_duration_since(next) else {
            return 0;
        };
        match self.every.as_nanos() {
            0 => 1,
            every => 1 + (late.as_nanos() / every) as u64,
        }
    }
}

#[derive(Debug)]
struct Item {
    open: Weak<RefCell<Open>>,
    events: u32,
    data: u64,
    /// The last changes that it told, for those that only want to know once.
    told: Option<u64>,
}

/// A list of open files to wait for: `epoll`.
#[derive(Debug, Default)]
pub struct List {
    items: BTreeMap<(u32, usize), Item>,
    /// Where to start looking, for the first ones not to be always first.
    turn: usize,
}

/// How an open file is. Leaves in `waits` what would change it.
pub fn ready(open: &Open, waits: &mut Waits) -> Ready {
    match &open.what {
        What::Node(_) | What::Text(..) | What::Lent(_) | What::Memory(_) => Ready {
            events: IN | OUT,
            changes: 0,
        },
        What::Notifier(notifier) => {
            waits.keys.push(key(notifier));
            notifier.borrow().ready()
        }
        What::Usb(opened) => {
            waits.keys.push(key(opened));
            opened.borrow().ready()
        }
        What::Reports(reader) => {
            waits.keys.push(key(reader));
            reader.borrow().ready()
        }
        What::Terminal(terminal) => {
            waits.keys.push(key(terminal));
            terminal.borrow().ready()
        }
        What::Master(terminal) => {
            waits.keys.push(key(terminal));
            terminal.borrow().ready_master()
        }
        What::Reader(pipe) => {
            waits.keys.push(key(pipe));
            let p = pipe.borrow();
            let mut events = if p.size() > 0 { IN } else { 0 };
            if p.writers == 0 {
                events |= CLOSED;
            }
            Ready {
                events,
                changes: p.changes,
            }
        }
        What::Writer(pipe) => {
            waits.keys.push(key(pipe));
            let p = pipe.borrow();
            let mut events = if p.can_write() { OUT } else { 0 };
            if p.readers == 0 {
                events |= ERROR;
            }
            Ready {
                events,
                changes: p.freed,
            }
        }
        What::Both(pipe) => {
            waits.keys.push(key(pipe));
            let p = pipe.borrow();
            let some = if p.size() > 0 { IN } else { 0 };
            Ready {
                events: some | if p.can_write() { OUT } else { 0 },
                changes: p.changes + p.freed,
            }
        }
        What::Socket(socket) => {
            waits.keys.push(key(socket));
            socket.borrow().ready(waits)
        }
        What::Counter(counter) => {
            waits.keys.push(key(counter));
            let c = counter.borrow();
            let mut events = if c.value > 0 { IN } else { 0 };
            if c.value < u64::MAX - 1 {
                events |= OUT;
            }
            Ready {
                events,
                changes: c.changes,
            }
        }
        What::Timer(timer) => {
            waits.keys.push(key(timer));
            let t = timer.borrow();
            let passed = t.passed();
            if passed == 0 {
                waits.until = [waits.until, t.next].into_iter().flatten().min();
            }
            Ready {
                events: if passed > 0 { IN } else { 0 },
                changes: t.changes + passed,
            }
        }
        What::Queue(queue) => {
            waits.keys.push(key(queue));
            queue.borrow().ready()
        }
        What::Process(handle) => {
            waits.keys.push(key(handle));
            let ended = handle.borrow().ended;
            Ready {
                events: if ended { IN } else { 0 },
                changes: ended.into(),
            }
        }
        What::Signals(wanted) => {
            waits.keys.push(Key::Signal);
            Ready {
                events: if waits.signals & wanted != 0 { IN } else { 0 },
                changes: waits.signals,
            }
        }
        What::List(list) => {
            waits.keys.push(key(list));
            let l = list.borrow();
            let any = l.items.values().any(|item| {
                let Some(open) = item.open.upgrade() else {
                    return false;
                };
                let wanted = item.events | ERROR | CLOSED;
                ready(&open.borrow(), waits).events & wanted != 0
            });
            Ready {
                events: if any { IN } else { 0 },
                changes: 0,
            }
        }
    }
}

impl Call<'_> {
    /// `poll`.
    pub fn poll(&mut self, list: u64, count: u64) -> Answer {
        if count > files::MOST as u64 {
            return Err(Errno::INVAL);
        }
        let mut found = 0;
        for i in 0..count {
            let entry = self.memory.number(list + i * 8)?;
            let descriptor = entry as u32;
            let wanted = (entry >> 32) as u32 & 0xffff;
            let mut events = 0;
            if descriptor.cast_signed() >= 0 {
                events = match self.files.open_file(u64::from(descriptor)) {
                    Ok(open) => {
                        let ready = ready(&open.borrow(), &mut self.files.waits).events;
                        // The names of 2.4: reading and writing "normal" data.
                        let ready = ready | (ready & IN) << 6 | (ready & OUT) << 6;
                        ready & (wanted | ERROR | CLOSED)
                    }
                    Err(_) => NOT_OPEN,
                };
            }
            found += u64::from(events != 0);
            let events = (events as u16).to_le_bytes();
            self.memory.put(list + i * 8 + 6, &events)?;
        }
        if found == 0 {
            Err(Errno::WAIT)
        } else {
            Ok(found)
        }
    }

    /// `select`. `keep` tells whether there is still time: otherwise the lists are emptied.
    pub fn select(&mut self, count: u64, lists: [u64; 3], keep: bool) -> Answer {
        if count > 1024 {
            return Err(Errno::INVAL);
        }
        let size = count.div_ceil(64) * 8;
        let mut wanted = Vec::new();
        for list in lists {
            wanted.push(if list == 0 {
                vec![0; size as usize]
            } else {
                self.memory.read(list, size)?.to_vec()
            });
        }
        let mut found = 0;
        let mut out = vec![vec![0_u8; size as usize]; 3];
        for i in 0..count as usize {
            let (byte, bit) = (i / 8, 1 << (i % 8));
            if wanted.iter().all(|w| w[byte] & bit == 0) {
                continue;
            }
            let open = self.files.open_file(i as u64)?;
            let events = ready(&open.borrow(), &mut self.files.waits).events;
            for (j, mask) in [IN | CLOSED | ERROR, OUT | ERROR, 2]
                .into_iter()
                .enumerate()
            {
                if wanted[j][byte] & bit != 0 && events & mask != 0 {
                    out[j][byte] |= bit;
                    found += 1;
                }
            }
        }
        if found == 0 && keep {
            return Err(Errno::WAIT);
        }
        for (list, bytes) in lists.into_iter().zip(out) {
            if list != 0 {
                self.memory.put(list, &bytes)?;
            }
        }
        Ok(found)
    }

    /// `epoll_ctl`.
    pub fn change_list(&mut self, list: u64, what: u64, descriptor: u64, event: u64) -> Answer {
        let What::List(list) = self.files.what(list)? else {
            return Err(Errno::INVAL);
        };
        let open = self.files.open_file(descriptor)?;
        match &open.borrow().what {
            What::Node(_) | What::Text(..) => return Err(Errno::PERM),
            What::List(other) if std::rc::Rc::ptr_eq(other, &list) => return Err(Errno::INVAL),
            What::List(other) if what == 1 && depth(other, &list)? >= DEEPEST => {
                return Err(Errno::INVAL);
            }
            _ => {}
        }
        let place = (descriptor as u32, std::rc::Rc::as_ptr(&open) as usize);
        let mut l = list.borrow_mut();
        l.items.retain(|_, item| item.open.strong_count() > 0);
        // 2: take it out.
        if what == 2 {
            return l.items.remove(&place).map(|_| 0).ok_or(Errno::NOENT);
        }
        let bytes = self.memory.read(event, BEFORE_DATA + 8)?;
        let events = u32::from_le_bytes(*bytes.first_chunk().ok_or(Errno::FAULT)?);
        let item = Item {
            open: std::rc::Rc::downgrade(&open),
            events,
            data: self.memory.number(event + BEFORE_DATA)?,
            told: None,
        };
        match (what, l.items.contains_key(&place)) {
            (1, true) => return Err(Errno::EXIST),
            (3, false) => return Err(Errno::NOENT),
            (1 | 3, _) => l.items.insert(place, item),
            _ => return Err(Errno::INVAL),
        };
        drop(l);
        // Another thread may be waiting for this list already.
        self.files.wakes.push(key(&list));
        Ok(0)
    }

    /// `epoll_wait`.
    pub fn wait_list(&mut self, list: u64, events: u64, most: u64) -> Answer {
        let What::List(list) = self.files.what(list)? else {
            return Err(Errno::INVAL);
        };
        if most == 0 || most > 1 << 24 {
            return Err(Errno::INVAL);
        }
        self.files.waits.keys.push(key(&list));
        let mut l = list.borrow_mut();
        let mut out = Structure::default();
        let mut found = 0;
        let count = l.items.len();
        let turn = l.turn % count.max(1);
        // The first ones are not always the first.
        let (before, after): (Vec<_>, Vec<_>) = l
            .items
            .values_mut()
            .enumerate()
            .partition(|(i, _)| *i < turn);
        for (_, item) in after.into_iter().chain(before) {
            if found == most {
                break;
            }
            found += u64::from(look(item, &mut self.files.waits, &mut out));
        }
        if found == 0 {
            return Err(Errno::WAIT);
        }
        if found == most {
            l.turn = turn + found as usize;
        }
        self.memory.put(events, &out.0)?;
        Ok(found)
    }

    /// Makes one of the things that are only waited for.
    pub fn special(&mut self, what: What, flags: u32) -> Answer {
        self.files.add(what, 2 | flags & NO_WAIT, flags)
    }

    /// `eventfd`.
    pub fn counter(&mut self, value: u64, flags: u32) -> Answer {
        let counter = Counter {
            value: u64::from(value as u32),
            one: flags & 1 != 0,
            changes: 0,
        };
        self.special(What::Counter(common(counter)), flags)
    }

    /// `timerfd_settime`. `absolute` tells whether the time is one of its clock, and not from now.
    pub fn set_timer(&mut self, timer: u64, new: u64, old: u64, absolute: bool) -> Answer {
        let What::Timer(timer) = self.files.what(timer)? else {
            return Err(Errno::INVAL);
        };
        let time = |at: u64| {
            let (seconds, rest) = (self.memory.number(at)?, self.memory.number(at + 8)?);
            if rest >= 1_000_000_000 || seconds > i64::MAX as u64 {
                return Err(Errno::INVAL);
            }
            Ok(Duration::new(seconds.min(1 << 32), rest as u32))
        };
        let (every, first) = (time(new)?, time(new + 16)?);
        if old != 0 {
            self.tell_timer(&timer.borrow(), old)?;
        }
        let mut t = timer.borrow_mut();
        let now = if absolute {
            let (seconds, rest) = crate::calls::clock_time(t.clock)?;
            Some(Duration::new(seconds.cast_unsigned(), rest))
        } else {
            None
        };
        t.every = every;
        t.changes += t.passed() + 1;
        t.next = (!first.is_zero())
            .then(|| Instant::now() + now.map_or(first, |now| first.saturating_sub(now)));
        drop(t);
        self.files.wakes.push(key(&timer));
        Ok(0)
    }

    /// `timerfd_gettime`.
    pub fn get_timer(&mut self, timer: u64, to: u64) -> Answer {
        let What::Timer(timer) = self.files.what(timer)? else {
            return Err(Errno::INVAL);
        };
        self.tell_timer(&timer.borrow(), to)
    }

    fn tell_timer(&mut self, timer: &Timer, to: u64) -> Answer {
        let left = timer.next.map_or(Duration::ZERO, |n| {
            let left = n.saturating_duration_since(Instant::now());
            if timer.every.is_zero() || !left.is_zero() {
                left
            } else {
                timer.every
            }
        });
        let mut out = Structure::default();
        for time in [timer.every, left] {
            out = out.u64(time.as_secs()).u64(u64::from(time.subsec_nanos()));
        }
        self.memory.put(to, &out.0).map(|()| 0)
    }
}

/// How many lists there can be one in another.
const DEEPEST: usize = 5;

/// How many lists there are one in another, starting with this one. Fails if `looked` is there.
fn depth(list: &Common<List>, looked: &Common<List>) -> Result<usize, Errno> {
    if std::rc::Rc::ptr_eq(list, looked) {
        return Err(Errno::LOOP);
    }
    let mut most = 0;
    for item in list.borrow().items.values() {
        if let Some(open) = item.open.upgrade()
            && let What::List(other) = &open.borrow().what
        {
            most = most.max(depth(other, looked)?);
        }
    }
    Ok(most + 1)
}

/// What there is in `struct epoll_event` before what the program wants back. Only in x86-64 it has
/// no holes.
const BEFORE_DATA: u64 = if cfg!(target_arch = "x86_64") { 4 } else { 8 };

/// Adds an item to what `epoll_wait` tells, if there is something to tell.
fn look(item: &mut Item, waits: &mut Waits, out: &mut Structure) -> bool {
    let Some(open) = item.open.upgrade() else {
        return false;
    };
    if item.events & !(EDGE | ONE_SHOT) == 0 {
        return false;
    }
    let ready = ready(&open.borrow(), waits);
    let events = ready.events & (item.events | ERROR | CLOSED);
    if events == 0 || item.events & EDGE != 0 && item.told == Some(ready.changes) {
        return false;
    }
    item.told = Some(ready.changes);
    if item.events & ONE_SHOT != 0 {
        item.events &= EDGE | ONE_SHOT;
    }
    let start = out.0.len() + BEFORE_DATA as usize;
    *out = std::mem::take(out).u32(events).zeros(start).u64(item.data);
    true
}

/// Reads from a counter, a timer or `inotify`.
pub fn read(what: &What, buffer: &mut [u8], waits: &mut Waits, wakes: &mut Vec<Key>) -> Answer {
    if let What::Notifier(notifier) = what {
        let answer = notifier.borrow_mut().read(buffer);
        if answer == Err(Errno::WAIT) {
            waits.keys.push(key(notifier));
        }
        return answer;
    }
    if buffer.len() < 8 {
        return Err(Errno::INVAL);
    }
    let value = match what {
        What::Counter(counter) => {
            let mut c = counter.borrow_mut();
            if c.value == 0 {
                waits.keys.push(key(counter));
                return Err(Errno::WAIT);
            }
            let value = if c.one { 1 } else { c.value };
            c.value -= value;
            c.changes += 1;
            wakes.push(key(counter));
            value
        }
        What::Timer(timer) => {
            let mut t = timer.borrow_mut();
            let passed = t.passed();
            if passed == 0 {
                waits.keys.push(key(timer));
                waits.until = t.next;
                return Err(Errno::WAIT);
            }
            t.changes += passed;
            t.next = match t.every {
                Duration::ZERO => None,
                every => t.next.map(|n| n + every * passed as u32),
            };
            passed
        }
        _ => return Err(Errno::INVAL),
    };
    buffer[..8].copy_from_slice(&value.to_le_bytes());
    Ok(8)
}

/// Writes to a counter.
pub fn write(what: &What, bytes: &[u8], waits: &mut Waits, wakes: &mut Vec<Key>) -> Answer {
    let (What::Counter(counter), Some(bytes)) = (what, bytes.first_chunk()) else {
        return Err(Errno::INVAL);
    };
    let more = u64::from_le_bytes(*bytes);
    let mut c = counter.borrow_mut();
    if more == u64::MAX {
        return Err(Errno::INVAL);
    }
    if c.value.checked_add(more).is_none_or(|v| v == u64::MAX) {
        waits.keys.push(key(counter));
        return Err(Errno::WAIT);
    }
    c.value += more;
    c.changes += 1;
    wakes.push(key(counter));
    Ok(8)
}
