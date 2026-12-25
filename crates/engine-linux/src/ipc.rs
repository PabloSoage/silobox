//! Memory shared by number, as in System V: `shmget` and its family.

use std::collections::BTreeMap;
use std::rc::Rc;

use crate::Answer;
use crate::calls::{Call, Structure};
use crate::counters::Owner;
use crate::data::{Data, Pages};
use crate::errno::Errno;
use crate::memory::{self, Rights};

/// A piece of memory that has a number.
#[derive(Debug)]
struct Segment {
    owner: Owner,
    pages: Rc<Pages>,
    size: u64,
    /// The process that made it, and the last one that put it in its memory.
    creator: u32,
    last: u32,
    /// When was that.
    used: i64,
    /// It goes away when nobody has it.
    removed: bool,
}

impl Segment {
    fn users(&self) -> u64 {
        Rc::strong_count(&self.pages) as u64 - 1
    }
}

/// All of them.
#[derive(Debug, Default)]
pub struct Segments {
    all: BTreeMap<u32, Segment>,
    last: u32,
}

impl Segments {
    /// What `/proc/sysvipc/shm` says.
    pub fn table(&self) -> String {
        let mut out = String::from(
            "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n",
        );
        for (&number, s) in &self.all {
            let (name, who) = (s.owner.name(number), s.owner.who());
            let (size, users) = (s.size, s.users());
            out += &format!(
                "{name} {size:21} {:5} {:5}  {users:5} {who} {:10} {:10} {:10} {size:21} {:21}\n",
                s.creator, s.last, s.used, 0, s.owner.changed, 0
            );
        }
        out
    }

    fn clean(&mut self) {
        self.all
            .retain(|_, s| !s.removed || Rc::strong_count(&s.pages) > 1);
    }
}

impl Call<'_> {
    fn segment(&mut self, key: u64, size: u64, flags: u64) -> Answer {
        const CREATE: u64 = 0o1000;
        const EXCLUSIVE: u64 = 0o2000;
        self.segments.clean();
        let key = key as u32;
        let found = self.segments.all.iter().find(|(_, s)| s.owner.key == key);
        if let Some((&number, segment)) = found.filter(|(_, s)| key != 0 && !s.removed) {
            if flags & CREATE != 0 && flags & EXCLUSIVE != 0 {
                return Err(Errno::EXIST);
            }
            segment.owner.allows(self.user, flags)?;
            if size > segment.size {
                return Err(Errno::INVAL);
            }
            return Ok(u64::from(number));
        }
        if key != 0 && flags & CREATE == 0 {
            return Err(Errno::NOENT);
        }
        if size == 0 {
            return Err(Errno::INVAL);
        }
        let pages = Data::default().share(memory::pages(size)?)?;
        let segment = Segment {
            owner: self.new_owner(key.into(), flags),
            pages,
            size,
            creator: crate::processes::current(),
            last: 0,
            used: 0,
            removed: false,
        };
        self.segments.last += 1;
        self.segments.all.insert(self.segments.last, segment);
        Ok(u64::from(self.segments.last))
    }

    fn attach(&mut self, number: u64, at: u64, flags: u64) -> Answer {
        const READ_ONLY: u64 = 0o10_000;
        const ROUND: u64 = 0o20_000;
        const REPLACE: u64 = 0o40_000;
        let segment = self.segments.all.get_mut(&(number as u32));
        let segment = segment.ok_or(Errno::INVAL)?;
        if !at.is_multiple_of(memory::PAGE) && flags & ROUND == 0 || at == 0 && flags & REPLACE != 0
        {
            return Err(Errno::INVAL);
        }
        let wanted = if flags & READ_ONLY == 0 { 6 } else { 4 };
        segment.owner.allows(self.user, wanted)?;
        if let Some(end) = at.checked_add(segment.size)
            && at != 0
            && flags & REPLACE == 0
            && !self
                .memory
                .is_free(&(at / memory::PAGE * memory::PAGE..memory::pages(end)?))
        {
            return Err(Errno::INVAL);
        }
        segment.last = crate::processes::current();
        segment.used = crate::tree::now().0;
        let (pages, size) = (segment.pages.clone(), segment.size);
        let at = (at != 0).then_some(at & !(memory::PAGE - 1));
        let rights = Rights(if flags & READ_ONLY == 0 { 3 } else { 1 });
        self.map_pages(at, size, rights, &pages, 0)
    }

    fn control_segment(&mut self, number: u64, what: u64, to: u64) -> Answer {
        const LOCKED: u32 = 0o2000;
        let (number, what) = (number as u32, what & 0xff);
        // IPC_INFO, SHM_INFO
        if matches!(what, 3 | 14) {
            const MOST: u64 = u64::MAX - (1 << 24);
            self.segments.clean();
            let all = &self.segments.all;
            let out = match what {
                3 => Structure::default().u64(MOST).u64(1).u64(4096).u64(4096),
                _ => {
                    let pages = all.values().map(|s| s.size.div_ceil(memory::PAGE)).sum();
                    Structure::default()
                        .u64(all.len() as u64)
                        .u64(pages)
                        .u64(pages)
                }
            };
            let out = if what == 3 { out.u64(MOST) } else { out };
            let highest = all.keys().last().copied().unwrap_or(0).into();
            let size = if what == 3 { 72 } else { 48 };
            self.memory.put(to, &out.zeros(size).0)?;
            return Ok(highest);
        }
        let segment = self.segments.all.get_mut(&number).ok_or(Errno::INVAL)?;
        match what {
            // SHM_STAT_ANY
            15 => {}
            2 | 13 => segment.owner.allows(self.user, 4)?,
            _ => segment.owner.is_of(self.user)?,
        }
        match what {
            // IPC_RMID
            0 => {
                segment.removed = true;
                self.segments.clean();
                Ok(0)
            }
            // IPC_SET
            1 => {
                let old = segment.owner.clone();
                let new = self.set_owner(&old, to)?;
                if let Some(segment) = self.segments.all.get_mut(&number) {
                    segment.owner = new;
                }
                Ok(0)
            }
            // SHM_LOCK, SHM_UNLOCK
            11 | 12 => {
                segment.owner.mode &= !LOCKED;
                segment.owner.mode |= if what == 11 { LOCKED } else { 0 };
                Ok(0)
            }
            // IPC_STAT, SHM_STAT and SHM_STAT_ANY
            2 | 13 | 15 => {
                let users = segment.users();
                let (used, changed) = (segment.used, segment.owner.changed);
                let mut owner = segment.owner.clone();
                // SHM_DEST
                owner.mode |= if segment.removed { 0o1000 } else { 0 };
                let out = owner.tell().u64(segment.size);
                let out = out.u64(used.cast_unsigned()).u64(0);
                let out = out.u64(changed.cast_unsigned());
                let out = out.u32(segment.creator).u32(segment.last);
                let out = out.u64(users).u64(0).u64(0);
                self.memory.put(to, &out.0)?;
                Ok(if what == 2 { 0 } else { number.into() })
            }
            _ => Err(Errno::INVAL),
        }
    }

    /// The system calls of this file. `None` if it is another one.
    pub fn ipc(&mut self, number: u64, a: [u64; 6]) -> Option<Answer> {
        Some(match number {
            29 => self.segment(a[0], a[1], a[2]),
            30 => self.attach(a[0], a[1], a[2]),
            31 => self.control_segment(a[0], a[1], a[2]),
            67 => self.memory.unmap_view(a[0]).map(|()| 0),
            _ => return None,
        })
    }
}
