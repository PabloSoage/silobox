//! Locks on files: `flock` and those of `fcntl`.

use crate::Answer;
use crate::calls::{Call, Structure};
use crate::errno::Errno;
use crate::files::What;
use crate::kernel::Key;
use crate::processes;
use crate::tree::Id;

/// Who has a lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// A process.
    Process(u32),
    /// An open file, and all the descriptors for it. By its address.
    Open(usize),
    /// The same, for `flock`, which has nothing to do with the others.
    Whole(usize),
}

#[derive(Debug)]
struct Lock {
    file: Id,
    owner: Owner,
    /// The last byte is in it.
    range: (u64, u64),
    exclusive: bool,
}

/// All of them.
#[derive(Debug, Default)]
pub struct Locks(Vec<Lock>);

impl Locks {
    fn conflict(
        &self,
        file: Id,
        owner: Owner,
        range: (u64, u64),
        exclusive: bool,
    ) -> Option<&Lock> {
        let whole = |o: Owner| matches!(o, Owner::Whole(_));
        self.0.iter().find(|l| {
            l.file == file
                && l.owner != owner
                && whole(l.owner) == whole(owner)
                && l.range.0 <= range.1
                && range.0 <= l.range.1
                && (l.exclusive || exclusive)
        })
    }

    fn set(&mut self, file: Id, owner: Owner, range: (u64, u64), exclusive: Option<bool>) {
        let mut rest = Vec::new();
        self.0.retain(|l| {
            let mine = l.file == file && l.owner == owner;
            if !mine || l.range.0 > range.1 || range.0 > l.range.1 {
                return true;
            }
            if l.range.0 < range.0 {
                rest.push((l.range.0, range.0 - 1, l.exclusive));
            }
            if l.range.1 > range.1 {
                rest.push((range.1 + 1, l.range.1, l.exclusive));
            }
            false
        });
        rest.extend(exclusive.map(|e| (range.0, range.1, e)));
        self.0
            .extend(rest.into_iter().map(|(a, b, exclusive)| Lock {
                file,
                owner,
                range: (a, b),
                exclusive,
            }));
    }

    /// Takes away the ones of an owner, on a file or on all. Tells whether there were some.
    pub fn clear(&mut self, owner: Owner, file: Option<Id>) -> bool {
        let before = self.0.len();
        self.0
            .retain(|l| l.owner != owner || file.is_some_and(|f| f != l.file));
        self.0.len() != before
    }
}

impl Call<'_> {
    /// `flock`.
    pub fn lock_whole(&mut self, number: u64, how: u64) -> Answer {
        let owner = Owner::Whole(self.files.address(number)?);
        let What::Node(file) = self.files.what(number)? else {
            return Err(Errno::BADF);
        };
        let all = (0, u64::MAX);
        let exclusive = match how & !4 {
            1 => false,
            2 => true,
            8 => {
                self.locks.set(file, owner, all, None);
                self.files.wakes.push(Key::Lock);
                return Ok(0);
            }
            _ => return Err(Errno::INVAL),
        };
        self.lock(file, owner, all, exclusive, how & 4 == 0)
    }

    fn lock(
        &mut self,
        file: Id,
        owner: Owner,
        range: (u64, u64),
        exclusive: bool,
        waits: bool,
    ) -> Answer {
        if self.locks.conflict(file, owner, range, exclusive).is_some() {
            if !waits {
                return Err(Errno::AGAIN);
            }
            self.files.waits.keys.push(Key::Lock);
            return Err(Errno::WAIT);
        }
        self.locks.set(file, owner, range, Some(exclusive));
        if matches!(owner, Owner::Process(_)) {
            self.files.has_locks = true;
        }
        // A lock that is not exclusive any more may let others in.
        if !exclusive {
            self.files.wakes.push(Key::Lock);
        }
        Ok(0)
    }

    /// `fcntl` with `F_GETLK`, `F_SETLK`, `F_SETLKW` and the ones for open files.
    pub fn lock_part(&mut self, number: u64, what: u64, at: u64) -> Answer {
        let of_open = what >= 36;
        let owner = if of_open {
            Owner::Open(self.files.address(number)?)
        } else {
            Owner::Process(processes::current())
        };
        let file = self.files.node(number).map_err(|_| Errno::BADF)?;
        let words = [self.memory.number(at)?, self.memory.number(at + 8)?];
        let length = self.memory.number(at + 16)?.cast_signed();
        let (kind, whence) = (words[0] as u16, words[0] >> 16 & 0xffff);
        let base = self.files.place(self.tree, number, whence)?;
        let mut start = base
            .checked_add_signed(words[1].cast_signed())
            .ok_or(Errno::INVAL)?;
        let mut length_left = length.unsigned_abs();
        if length < 0 {
            start = start.checked_sub(length_left).ok_or(Errno::INVAL)?;
        } else if length == 0 {
            length_left = u64::MAX - start;
        }
        let range = (start, start.saturating_add(length_left - 1));
        let exclusive = match kind {
            0 => Some(false),
            1 => Some(true),
            2 => None,
            _ => return Err(Errno::INVAL),
        };
        if matches!(what, 5 | 36) {
            let found = self
                .locks
                .conflict(file, owner, range, exclusive.unwrap_or(false));
            let out = match found {
                None => Structure::default().u16(2),
                Some(lock) => {
                    let size = if lock.range.1 == u64::MAX || lock.range.1 == u64::MAX - 1 {
                        0
                    } else {
                        lock.range.1 - lock.range.0 + 1
                    };
                    let owner = match lock.owner {
                        Owner::Process(process) => process,
                        _ => u32::MAX,
                    };
                    let kind = u16::from(lock.exclusive);
                    let out = Structure::default().u16(kind).u16(0).u32(0);
                    out.u64(lock.range.0).u64(size).u32(owner)
                }
            };
            return self.memory.put(at, &out.0).map(|()| 0);
        }
        let Some(exclusive) = exclusive else {
            self.locks.set(file, owner, range, None);
            self.files.wakes.push(Key::Lock);
            return Ok(0);
        };
        self.lock(file, owner, range, exclusive, matches!(what, 7 | 38))
    }
}
