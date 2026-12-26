//! Counters and messages by number, as in System V: `semget`, `msgget` and their families.

use std::collections::{BTreeMap, VecDeque};

use crate::Answer;
use crate::calls::{Call, Structure};
use crate::errno::Errno;
use crate::kernel::Key;
use crate::processes::current;
use crate::tree::now;
use crate::users::User;

const CREATE: u64 = 0o1000;
const EXCLUSIVE: u64 = 0o2000;
const NO_WAIT: u64 = 0o4000;
/// The highest value of a counter.
const HIGHEST: i32 = 32_767;
/// Most counters in a set, and most operations at once.
const MOST: u64 = 32_000;
const MOST_AT_ONCE: u64 = 500;
/// The largest message, and what a queue takes.
const LONGEST: u64 = 8192;
const ROOM: u64 = 16_384;

/// Whose something is, and who may use it.
#[derive(Debug, Default, Clone)]
pub struct Owner {
    /// Its key. 0 if it has none.
    pub key: u32,
    user: (u32, u32),
    creator: (u32, u32),
    /// What it lets do.
    pub mode: u32,
    /// When it was changed.
    pub changed: i64,
}

impl Owner {
    /// Whether somebody may use it: 4 to read, 2 to change it. `flags` may ask for more.
    pub fn allows(&self, user: &User, wanted: u64) -> Result<(), Errno> {
        let (mine, group) = user.effective;
        let is_in = |g: u32| g == group || user.groups.contains(&g);
        let shift = if mine == self.user.0 || mine == self.creator.0 {
            6
        } else if is_in(self.user.1) || is_in(self.creator.1) {
            3
        } else {
            0
        };
        let wanted = (wanted >> 6 | wanted >> 3 | wanted) as u32 & 7;
        let can = mine == 0 || wanted & !(self.mode >> shift) == 0;
        can.then_some(()).ok_or(Errno::ACCES)
    }

    /// Whether somebody may change whose it is, or take it away.
    pub fn is_of(&self, user: &User) -> Result<(), Errno> {
        let mine = user.effective.0;
        let can = mine == 0 || mine == self.user.0 || mine == self.creator.0;
        can.then_some(()).ok_or(Errno::PERM)
    }

    /// The four numbers of who it is, as the tables of `/proc` have them.
    pub fn who(&self) -> String {
        let (user, creator) = (self.user, self.creator);
        format!("{:5} {:5} {:5} {:5}", user.0, user.1, creator.0, creator.1)
    }

    /// Its key and its mode, in the same tables.
    pub fn name(&self, number: u32) -> String {
        format!(
            "{:10} {number:10}  {:4o}",
            self.key.cast_signed(),
            self.mode
        )
    }

    pub fn tell(&self) -> Structure {
        let out = Structure::default().u32(self.key);
        let out = out.u32(self.user.0).u32(self.user.1);
        let out = out.u32(self.creator.0).u32(self.creator.1);
        out.u32(self.mode).zeros(48)
    }
}

#[derive(Debug, Default)]
struct Counter {
    value: i32,
    /// The last process that changed it.
    process: u32,
}

/// Counters that go together: `semget`.
#[derive(Debug, Default)]
struct Set {
    owner: Owner,
    all: Vec<Counter>,
    /// What to add when each process ends, by counter.
    undo: BTreeMap<u32, BTreeMap<usize, i32>>,
    /// The threads that wait, with their process, for which counter, and whether for a zero.
    waiting: BTreeMap<u32, (u32, usize, bool)>,
    used: i64,
}

#[derive(Debug)]
struct Message {
    kind: i64,
    bytes: Vec<u8>,
}

/// Messages in a row: `msgget`.
#[derive(Debug, Default)]
struct Row {
    owner: Owner,
    all: VecDeque<Message>,
    size: u64,
    room: u64,
    /// Who sent the last one and who took it, and when.
    last: [(u32, i64); 2],
}

/// Things with a number, and perhaps with a key too.
#[derive(Debug)]
struct Numbered<T> {
    all: BTreeMap<u32, T>,
    last: u32,
}

impl<T> Default for Numbered<T> {
    fn default() -> Self {
        Self {
            all: BTreeMap::new(),
            last: 0,
        }
    }
}

impl<T> Numbered<T> {
    /// The same, for those that cannot have been waiting for it.
    fn known(&mut self, number: u64) -> Result<&mut T, Errno> {
        self.get(number).map_err(|_| Errno::INVAL)
    }

    /// The highest number. 0 if there are none.
    fn highest(&self) -> u64 {
        self.all.keys().last().copied().unwrap_or(0).into()
    }

    /// The one with this number. Those that have been taken away are told from those that have
    /// never been.
    fn get(&mut self, number: u64) -> Result<&mut T, Errno> {
        let number = number as u32;
        let gone = (1..=self.last).contains(&number);
        let error = if gone { Errno::IDRM } else { Errno::INVAL };
        self.all.get_mut(&number).ok_or(error)
    }

    fn add(&mut self, new: T) -> u64 {
        self.last += 1;
        self.all.insert(self.last, new);
        self.last.into()
    }

    /// Looks for a key. Nothing if it has to be made.
    fn find(&self, key: u64, flags: u64, of: fn(&T) -> &Owner) -> Result<Option<u32>, Errno> {
        let key = key as u32;
        let found = self.all.iter().find(|(_, one)| of(one).key == key);
        match found.filter(|_| key != 0) {
            Some(_) if flags & CREATE != 0 && flags & EXCLUSIVE != 0 => Err(Errno::EXIST),
            Some((&number, _)) => Ok(Some(number)),
            None if key != 0 && flags & CREATE == 0 => Err(Errno::NOENT),
            None => Ok(None),
        }
    }
}

/// All of a container.
#[derive(Debug, Default)]
pub struct Counters {
    sets: Numbered<Set>,
    rows: Numbered<Row>,
}

impl Counters {
    /// A thread does not wait any more.
    pub fn gives_up(&mut self, thread: u32) {
        for set in self.sets.all.values_mut() {
            set.waiting.remove(&thread);
        }
    }

    /// What `/proc/sysvipc/sem` says.
    pub fn sets_table(&self) -> String {
        let mut out = String::from(
            "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n",
        );
        for (&number, set) in &self.sets.all {
            let (name, who) = (set.owner.name(number), set.owner.who());
            let (count, changed) = (set.all.len(), set.owner.changed);
            out += &format!("{name} {count:10} {who} {:10} {changed:10}\n", set.used);
        }
        out
    }

    /// What `/proc/sysvipc/msg` says.
    pub fn rows_table(&self) -> String {
        let mut out = String::from(
            "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n",
        );
        for (&number, row) in &self.rows.all {
            let (name, who) = (row.owner.name(number), row.owner.who());
            let (size, count, [sent, taken]) = (row.size, row.all.len(), row.last);
            out += &format!(
                "{name}  {size:10} {count:10} {:5} {:5} {who} {:10} {:10} {:10}\n",
                sent.0, taken.0, sent.1, taken.1, row.owner.changed
            );
        }
        out
    }

    /// A process has ended: what it wanted to be undone is undone. Returns whom to wake.
    pub fn end(&mut self, process: u32) -> Vec<Key> {
        let mut keys = Vec::new();
        for (&number, set) in &mut self.sets.all {
            set.waiting.retain(|_, w| w.0 != process);
            let Some(undo) = set.undo.remove(&process) else {
                continue;
            };
            for (at, change) in undo {
                if let Some(counter) = set.all.get_mut(at) {
                    counter.value = (counter.value + change).clamp(0, HIGHEST);
                    counter.process = process;
                }
            }
            keys.push(Key::Counters(number));
        }
        keys
    }
}

/// Something to do with a counter.
struct Step {
    at: usize,
    change: i32,
    flags: u64,
}

impl Set {
    /// Which of the steps cannot be now.
    fn first<'a>(&self, steps: &'a [Step]) -> &'a Step {
        let mut values: Vec<i32> = self.all.iter().map(|c| c.value).collect();
        let cannot = steps.iter().find(|step| {
            let value = &mut values[step.at];
            let before = *value;
            *value += step.change;
            if step.change == 0 {
                before != 0
            } else {
                *value < 0
            }
        });
        cannot.unwrap_or(&steps[0])
    }

    /// Does everything or nothing. Fails with `WAIT` or `AGAIN` if one of them cannot be now.
    fn operate(&mut self, steps: &[Step], process: u32) -> Result<(), Errno> {
        const UNDO: u64 = 0x1000;
        if steps.iter().any(|s| s.at >= self.all.len()) {
            return Err(Errno::FBIG);
        }
        let mut values: Vec<i32> = self.all.iter().map(|c| c.value).collect();
        for step in steps {
            let value = &mut values[step.at];
            let can = match step.change {
                0 => *value == 0,
                change => *value + change >= 0,
            };
            if !can {
                let waits = step.flags & NO_WAIT == 0;
                return Err(if waits { Errno::WAIT } else { Errno::AGAIN });
            }
            *value += step.change;
            if *value > HIGHEST {
                return Err(Errno::RANGE);
            }
        }
        for (counter, value) in self.all.iter_mut().zip(values) {
            counter.value = value;
        }
        for step in steps {
            self.all[step.at].process = process;
            if step.flags & UNDO != 0 && step.change != 0 {
                let mine = self.undo.entry(process).or_default();
                *mine.entry(step.at).or_default() -= step.change;
            }
        }
        self.used = now().0;
        Ok(())
    }
}

impl Row {
    /// Which message is the first that somebody wants.
    fn look(&self, kind: i64, flags: u64) -> Option<usize> {
        const EXCEPT: u64 = 0o20_000;
        let mut all = self.all.iter();
        match kind {
            0 => (!self.all.is_empty()).then_some(0),
            1.. if flags & EXCEPT != 0 => all.position(|m| m.kind != kind),
            1.. => all.position(|m| m.kind == kind),
            _ => {
                let most = kind.saturating_neg();
                let good = all.enumerate().filter(|(_, m)| m.kind <= most);
                good.min_by_key(|(_, m)| m.kind).map(|(at, _)| at)
            }
        }
    }
}

impl Call<'_> {
    /// Something made now by this process.
    pub fn new_owner(&self, key: u64, flags: u64) -> Owner {
        Owner {
            key: key as u32,
            user: self.user.effective,
            creator: self.user.effective,
            mode: flags as u32 & 0o777,
            changed: now().0,
        }
    }

    /// What `IPC_SET` changes, the same in all: the owner and the mode.
    pub fn set_owner(&self, owner: &Owner, from: u64) -> Result<Owner, Errno> {
        owner.is_of(self.user)?;
        let word = |at| self.memory.number(from + at).map(|n| n as u32);
        Ok(Owner {
            key: owner.key,
            user: (word(4)?, word(8)?),
            creator: owner.creator,
            mode: word(20)? & 0o777,
            changed: now().0,
        })
    }

    fn find_set(&mut self, key: u64, count: u64, flags: u64) -> Answer {
        if count > MOST {
            return Err(Errno::INVAL);
        }
        if let Some(number) = self.counters.sets.find(key, flags, |s| &s.owner)? {
            let set = self.counters.sets.get(number.into())?;
            set.owner.allows(self.user, flags)?;
            let has = set.all.len();
            let enough = count as usize <= has;
            return enough.then_some(number.into()).ok_or(Errno::INVAL);
        }
        if count == 0 {
            return Err(Errno::INVAL);
        }
        let new = Set {
            owner: self.new_owner(key, flags),
            all: (0..count).map(|_| Counter::default()).collect(),
            ..Set::default()
        };
        Ok(self.counters.sets.add(new))
    }

    fn operate(&mut self, number: u64, list: u64, count: u64) -> Answer {
        if count == 0 {
            return Err(Errno::INVAL);
        }
        if count > MOST_AT_ONCE {
            return Err(Errno::TOOBIG);
        }
        let bytes = self.memory.read(list, count * 6)?;
        let steps = bytes.as_chunks::<6>().0.iter().map(|s| Step {
            at: u16::from_le_bytes([s[0], s[1]]).into(),
            change: i16::from_le_bytes([s[2], s[3]]).into(),
            flags: u16::from_le_bytes([s[4], s[5]]).into(),
        });
        let steps: Vec<_> = steps.collect();
        let key = Key::Counters(number as u32);
        let set = self.counters.sets.get(number)?;
        let changes = steps.iter().any(|s| s.change != 0);
        set.owner.allows(self.user, if changes { 2 } else { 4 })?;
        let thread = crate::processes::thread();
        set.waiting.remove(&thread);
        match set.operate(&steps, current()) {
            Ok(()) => {
                if steps.iter().any(|s| s.change != 0) {
                    self.files.wakes.push(key);
                }
                Ok(0)
            }
            Err(error) => {
                if error == Errno::WAIT {
                    let step = set.first(&steps);
                    set.waiting
                        .insert(thread, (current(), step.at, step.change == 0));
                    self.files.waits.keys.push(key);
                }
                Err(error)
            }
        }
    }

    fn control_set(&mut self, number: u64, at: u64, what: u64, value: u64) -> Answer {
        let what = what & 0xff;
        // IPC_INFO, SEM_INFO
        if matches!(what, 3 | 19) {
            let sets = &self.counters.sets;
            let (used, all) = match what {
                3 => (20, HIGHEST as u32),
                _ => {
                    let all: usize = sets.all.values().map(|s| s.all.len()).sum();
                    (sets.all.len() as u32, all as u32)
                }
            };
            let most = MOST as u32;
            let out = Structure::default().u32(0).u32(most).u32(most * most);
            let out = out.u32(most * most).u32(most).u32(MOST_AT_ONCE as u32);
            let out = out.u32(MOST_AT_ONCE as u32).u32(used);
            let highest = sets.highest();
            self.memory
                .put(value, &out.u32(HIGHEST as u32).u32(all).0)?;
            return Ok(highest);
        }
        let key = Key::Counters(number as u32);
        let set = self.counters.sets.known(number)?;
        match what {
            0 | 1 => set.owner.is_of(self.user)?,
            // SEM_STAT_ANY
            20 => {}
            16 | 17 => set.owner.allows(self.user, 2)?,
            _ => set.owner.allows(self.user, 4)?,
        }
        let count = set.all.len();
        let one = set.all.get_mut(at as u32 as usize).ok_or(Errno::INVAL);
        let good = |value: i32| (0..=HIGHEST).contains(&value);
        match what {
            // IPC_RMID
            0 => {
                self.counters.sets.all.remove(&(number as u32));
                self.files.wakes.push(key);
            }
            // IPC_SET
            1 => {
                let old = std::mem::take(&mut set.owner);
                let new = self.set_owner(&old, value);
                let set = self.counters.sets.get(number)?;
                match new {
                    Ok(new) => set.owner = new,
                    Err(error) => {
                        set.owner = old;
                        return Err(error);
                    }
                }
            }
            // IPC_STAT, SEM_STAT and SEM_STAT_ANY
            2 | 18 | 20 => {
                // Only x86-64 has a hole after each time.
                let mut out = set.owner.tell();
                for time in [set.used, set.owner.changed] {
                    out = out.u64(time.cast_unsigned());
                    if cfg!(target_arch = "x86_64") {
                        out = out.u64(0);
                    }
                }
                let out = out.u64(count as u64).u64(0).u64(0);
                self.memory.put(value, &out.0)?;
                return Ok(if what == 2 { 0 } else { number });
            }
            // GETPID, GETVAL
            11 => return Ok(one?.process.into()),
            12 => return Ok(one?.value as u64),
            // GETALL
            13 => {
                let all = set.all.iter().map(|c| (c.value as u16).to_le_bytes());
                let all: Vec<[u8; 2]> = all.collect();
                self.memory.put(value, &all.concat())?;
            }
            // GETNCNT, GETZCNT
            14 | 15 => {
                one?;
                let (at, zero) = (at as u32 as usize, what == 15);
                let waiting = set.waiting.values();
                let waiting = waiting.filter(|w| (w.1, w.2) == (at, zero));
                return Ok(waiting.count() as u64);
            }
            // SETVAL
            16 => {
                let (one, value) = (one?, value as i32);
                if !good(value) {
                    return Err(Errno::RANGE);
                }
                (one.value, one.process) = (value, current());
                for undo in set.undo.values_mut() {
                    undo.remove(&(at as u32 as usize));
                }
                set.owner.changed = now().0;
                self.files.wakes.push(key);
            }
            // SETALL
            17 => {
                let bytes = self.memory.read(value, count as u64 * 2)?;
                let values = bytes.as_chunks::<2>().0.iter();
                let values = values.map(|v| u16::from_le_bytes([v[0], v[1]]).into());
                let values: Vec<i32> = values.collect();
                if !values.iter().all(|&v| good(v)) {
                    return Err(Errno::RANGE);
                }
                for (one, value) in set.all.iter_mut().zip(values) {
                    (one.value, one.process) = (value, current());
                }
                set.undo.clear();
                set.owner.changed = now().0;
                self.files.wakes.push(key);
            }
            _ => return Err(Errno::INVAL),
        }
        Ok(0)
    }

    fn row(&mut self, key: u64, flags: u64) -> Answer {
        if let Some(number) = self.counters.rows.find(key, flags, |r| &r.owner)? {
            let row = self.counters.rows.get(number.into())?;
            row.owner.allows(self.user, flags)?;
            return Ok(number.into());
        }
        let new = Row {
            owner: self.new_owner(key, flags),
            room: ROOM,
            ..Row::default()
        };
        Ok(self.counters.rows.add(new))
    }

    fn leave_message(&mut self, number: u64, from: u64, size: u64, flags: u64) -> Answer {
        if size > LONGEST {
            return Err(Errno::INVAL);
        }
        let kind = self.memory.number(from)?.cast_signed();
        if kind < 1 {
            return Err(Errno::INVAL);
        }
        let key = Key::Messages(number as u32);
        let row = self.counters.rows.get(number)?;
        row.owner.allows(self.user, 2)?;
        // Empty ones count too, for there not to be too many.
        if row.size + size > row.room || row.all.len() as u64 >= row.room {
            if flags & NO_WAIT != 0 {
                return Err(Errno::AGAIN);
            }
            self.files.waits.keys.push(key);
            return Err(Errno::WAIT);
        }
        let bytes = self.memory.read(from + 8, size)?.to_vec();
        row.all.push_back(Message { kind, bytes });
        row.size += size;
        row.last[0] = (current(), now().0);
        self.files.wakes.push(key);
        Ok(0)
    }

    fn take_message(&mut self, a: [u64; 6]) -> Answer {
        const CUT: u64 = 0o10_000;
        let [number, to, room, kind, flags, _] = a;
        const EXCEPT: u64 = 0o20_000;
        const COPY: u64 = 0o40_000;
        let copies = flags & COPY != 0;
        if room > i64::MAX as u64 || copies && (flags & EXCEPT != 0 || flags & NO_WAIT == 0) {
            return Err(Errno::INVAL);
        }
        let key = Key::Messages(number as u32);
        let row = self.counters.rows.get(number)?;
        row.owner.allows(self.user, 4)?;
        let found = match copies {
            // The kind is then its place.
            true => Some(kind as usize).filter(|&at| at < row.all.len()),
            false => row.look(kind.cast_signed(), flags),
        };
        let Some(at) = found else {
            if flags & NO_WAIT != 0 {
                return Err(Errno::NOMSG);
            }
            self.files.waits.keys.push(key);
            return Err(Errno::WAIT);
        };
        let message = &row.all[at];
        if message.bytes.len() as u64 > room && flags & CUT == 0 {
            return Err(Errno::TOOBIG);
        }
        let size = message.bytes.len().min(room as usize);
        self.memory.put(to, &message.kind.to_le_bytes())?;
        self.memory.put(to + 8, &message.bytes[..size])?;
        if copies {
            return Ok(size as u64);
        }
        row.size -= message.bytes.len() as u64;
        row.all.remove(at);
        row.last[1] = (current(), now().0);
        self.files.wakes.push(key);
        Ok(size as u64)
    }

    fn control_row(&mut self, number: u64, what: u64, to: u64) -> Answer {
        let what = what & 0xff;
        // IPC_INFO, MSG_INFO
        if matches!(what, 3 | 12) {
            let rows = &self.counters.rows;
            let [count, messages, bytes] = match what {
                3 => [0; 3],
                _ => {
                    let messages = rows.all.values().map(|r| r.all.len()).sum::<usize>();
                    let bytes = rows.all.values().map(|r| r.size).sum::<u64>();
                    [rows.all.len() as u32, messages as u32, bytes as u32]
                }
            };
            let out = Structure::default().u32(count).u32(messages);
            let out = out.u32(LONGEST as u32).u32(ROOM as u32).u32(MOST as u32);
            let highest = rows.highest();
            self.memory.put(to, &out.u32(16).u32(bytes).u32(0xffff).0)?;
            return Ok(highest);
        }
        let key = Key::Messages(number as u32);
        let row = self.counters.rows.known(number)?;
        match what {
            0 | 1 => row.owner.is_of(self.user)?,
            // MSG_STAT_ANY
            13 => {}
            _ => row.owner.allows(self.user, 4)?,
        }
        match what {
            // IPC_RMID
            0 => {
                self.counters.rows.all.remove(&(number as u32));
                self.files.wakes.push(key);
            }
            // IPC_SET
            1 => {
                let old = std::mem::take(&mut row.owner);
                let new = self.set_owner(&old, to);
                let room = self.memory.number(to + 88);
                let row = self.counters.rows.get(number)?;
                match new.and_then(|new| Ok((new, room?))) {
                    Ok((new, room)) => (row.owner, row.room) = (new, room),
                    Err(error) => {
                        row.owner = old;
                        return Err(error);
                    }
                }
                self.files.wakes.push(key);
            }
            // IPC_STAT, MSG_STAT and MSG_STAT_ANY
            2 | 11 | 13 => {
                let [sent, taken] = row.last;
                let out = row.owner.tell();
                let out = out.u64(sent.1.cast_unsigned()).u64(taken.1.cast_unsigned());
                let out = out.u64(row.owner.changed.cast_unsigned()).u64(row.size);
                let out = out.u64(row.all.len() as u64).u64(row.room);
                let out = out.u32(sent.0).u32(taken.0).u64(0).u64(0);
                self.memory.put(to, &out.0)?;
                return Ok(if what == 2 { 0 } else { number });
            }
            _ => return Err(Errno::INVAL),
        }
        Ok(0)
    }

    /// The system calls of this file. `None` if it is another one.
    pub fn count(&mut self, number: u64, a: [u64; 6]) -> Option<Answer> {
        Some(match number {
            64 => self.find_set(a[0], a[1], a[2]),
            // semop, semtimedop
            65 | 220 => self.operate(a[0], a[1], a[2]),
            66 => self.control_set(a[0], a[1], a[2], a[3]),
            68 => self.row(a[0], a[1]),
            69 => self.leave_message(a[0], a[1], a[2], a[3]),
            70 => self.take_message(a),
            71 => self.control_row(a[0], a[1], a[2]),
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(at: usize, change: i32, flags: u64) -> Step {
        Step { at, change, flags }
    }

    #[test]
    fn all_or_nothing_and_undone_at_the_end() {
        let mut counters = Counters::default();
        let set = Set {
            all: (0..2).map(|_| Counter::default()).collect(),
            ..Set::default()
        };
        let number = counters.sets.add(set);
        let set = counters.sets.get(number).unwrap();
        assert_eq!(set.operate(&[step(0, 3, 0x1000)], 7), Ok(()));
        let both = [step(0, -1, 0), step(1, -1, NO_WAIT)];
        assert_eq!(set.operate(&both, 7), Err(Errno::AGAIN));
        assert_eq!(set.all[0].value, 3);
        assert_eq!(set.operate(&[step(0, 0, 0)], 7), Err(Errno::WAIT));
        assert_eq!(set.operate(&[step(2, 1, 0)], 7), Err(Errno::FBIG));
        assert_eq!(counters.end(7), [Key::Counters(1)]);
        assert_eq!(counters.sets.get(number).unwrap().all[0].value, 0);
        assert_eq!(counters.sets.get(9).err(), Some(Errno::INVAL));
    }

    #[test]
    fn messages_by_their_kind() {
        let kinds = [5, 2, 9, 2];
        let all = kinds.map(|kind| Message {
            kind,
            bytes: Vec::new(),
        });
        let row = Row {
            all: all.into(),
            ..Row::default()
        };
        let looks = [(0, 0), (9, 0), (5, 0o20_000), (-8, 0), (-1, 0), (3, 0)];
        let found = looks.map(|(kind, flags)| row.look(kind, flags));
        let wanted = [Some(0), Some(2), Some(1), Some(1), None, None];
        assert_eq!(found, wanted);
    }
}
