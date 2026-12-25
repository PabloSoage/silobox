//! Counters and messages by number, as in System V: `semget`, `msgget` and their families.

use std::collections::{BTreeMap, VecDeque};

use crate::Answer;
use crate::calls::{Call, Structure};
use crate::errno::Errno;
use crate::kernel::Key;
use crate::processes::current;
use crate::tree::now;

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
#[derive(Debug, Default)]
struct Owner {
    key: u32,
    user: (u32, u32),
    creator: (u32, u32),
    mode: u32,
    changed: i64,
}

impl Owner {
    fn tell(&self) -> Structure {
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
    /// A process has ended: what it wanted to be undone is undone. Returns whom to wake.
    pub fn end(&mut self, process: u32) -> Vec<Key> {
        let mut keys = Vec::new();
        for (&number, set) in &mut self.sets.all {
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
    fn new_owner(&self, key: u64, flags: u64) -> Owner {
        Owner {
            key: key as u32,
            user: self.user.effective,
            creator: self.user.effective,
            mode: flags as u32 & 0o777,
            changed: now().0,
        }
    }

    /// Whether this process may change or take away something of this owner.
    fn owns(&self, user: u32, creator: u32) -> Result<(), Errno> {
        let mine = self.user.effective.0;
        let can = mine == 0 || mine == user || mine == creator;
        can.then_some(()).ok_or(Errno::PERM)
    }

    /// What `IPC_SET` changes, the same in all: the owner and the mode.
    fn set_owner(&self, owner: &Owner, from: u64) -> Result<Owner, Errno> {
        self.owns(owner.user.0, owner.creator.0)?;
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
            let has = self.counters.sets.get(number.into())?.all.len();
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
        match set.operate(&steps, current()) {
            Ok(()) => {
                if steps.iter().any(|s| s.change != 0) {
                    self.files.wakes.push(key);
                }
                Ok(0)
            }
            Err(error) => {
                if error == Errno::WAIT {
                    self.files.waits.keys.push(key);
                }
                Err(error)
            }
        }
    }

    fn control_set(&mut self, number: u64, at: u64, what: u64, value: u64) -> Answer {
        let key = Key::Counters(number as u32);
        let set = self.counters.sets.get(number)?;
        let owner = (set.owner.user.0, set.owner.creator.0);
        let count = set.all.len();
        let one = set.all.get_mut(at as u32 as usize).ok_or(Errno::INVAL);
        let good = |value: i32| (0..=HIGHEST).contains(&value);
        match what & 0xff {
            // IPC_RMID
            0 => {
                self.owns(owner.0, owner.1)?;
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
            // IPC_STAT
            2 => {
                let out = set.owner.tell().u64(set.used.cast_unsigned()).u64(0);
                let out = out.u64(set.owner.changed.cast_unsigned()).u64(0);
                let out = out.u64(count as u64).u64(0).u64(0);
                self.memory.put(value, &out.0)?;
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
            // GETNCNT, GETZCNT: who waits is not told.
            14 | 15 => return one.map(|_| 0),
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
        if room > i64::MAX as u64 {
            return Err(Errno::INVAL);
        }
        let key = Key::Messages(number as u32);
        let row = self.counters.rows.get(number)?;
        let Some(at) = row.look(kind.cast_signed(), flags) else {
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
        row.size -= message.bytes.len() as u64;
        row.all.remove(at);
        row.last[1] = (current(), now().0);
        self.files.wakes.push(key);
        Ok(size as u64)
    }

    fn control_row(&mut self, number: u64, what: u64, to: u64) -> Answer {
        let key = Key::Messages(number as u32);
        let row = self.counters.rows.get(number)?;
        let owner = (row.owner.user.0, row.owner.creator.0);
        match what & 0xff {
            // IPC_RMID
            0 => {
                self.owns(owner.0, owner.1)?;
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
            // IPC_STAT
            2 => {
                let [sent, taken] = row.last;
                let out = row.owner.tell();
                let out = out.u64(sent.1.cast_unsigned()).u64(taken.1.cast_unsigned());
                let out = out.u64(row.owner.changed.cast_unsigned()).u64(row.size);
                let out = out.u64(row.all.len() as u64).u64(row.room);
                let out = out.u32(sent.0).u32(taken.0).u64(0).u64(0);
                self.memory.put(to, &out.0)?;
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
