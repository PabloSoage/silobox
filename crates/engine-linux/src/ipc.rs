//! Memory shared by number, as in System V: `shmget` and its family.

use std::collections::BTreeMap;
use std::rc::Rc;

use crate::Answer;
use crate::calls::{Call, Structure};
use crate::data::{Data, Pages};
use crate::errno::Errno;
use crate::memory::{self, Rights};

/// A piece of memory that has a number.
#[derive(Debug)]
struct Segment {
    key: u32,
    pages: Rc<Pages>,
    size: u64,
    mode: u32,
    creator: u32,
    /// It goes away when nobody has it.
    removed: bool,
}

/// All of them.
#[derive(Debug, Default)]
pub struct Segments {
    all: BTreeMap<u32, Segment>,
    last: u32,
}

impl Segments {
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
        let found = self.segments.all.iter().find(|(_, s)| s.key == key);
        if let Some((&number, segment)) = found.filter(|(_, s)| key != 0 && !s.removed) {
            if flags & CREATE != 0 && flags & EXCLUSIVE != 0 {
                return Err(Errno::EXIST);
            }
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
            key,
            pages,
            size,
            mode: flags as u32 & 0o777,
            creator: crate::processes::current(),
            removed: false,
        };
        self.segments.last += 1;
        self.segments.all.insert(self.segments.last, segment);
        Ok(u64::from(self.segments.last))
    }

    fn attach(&mut self, number: u64, at: u64, flags: u64) -> Answer {
        const READ_ONLY: u64 = 0o10_000;
        let segment = self.segments.all.get(&(number as u32));
        let segment = segment.ok_or(Errno::INVAL)?;
        let (pages, size) = (segment.pages.clone(), segment.size);
        let at = (at != 0).then_some(at & !(memory::PAGE - 1));
        let rights = Rights(if flags & READ_ONLY == 0 { 3 } else { 1 });
        self.map_pages(at, size, rights, &pages, 0, false)
    }

    fn control_segment(&mut self, number: u64, what: u64, to: u64) -> Answer {
        let number = number as u32;
        match what & 0xff {
            // IPC_RMID
            0 => {
                let segment = self.segments.all.get_mut(&number);
                segment.ok_or(Errno::INVAL)?.removed = true;
                self.segments.clean();
                Ok(0)
            }
            // IPC_SET
            1 => Ok(0),
            // IPC_STAT
            2 => {
                let segment = self.segments.all.get(&number).ok_or(Errno::INVAL)?;
                let users = Rc::strong_count(&segment.pages) as u64 - 1;
                let out = Structure::default().u32(segment.key).u32(0).u32(0).u32(0);
                let out = out.u32(0).u32(segment.mode).u64(0).u64(0).u64(0);
                let out = out.u64(segment.size).u64(0).u64(0).u64(0);
                let out = out.u32(segment.creator).u32(0).u64(users).u64(0).u64(0);
                self.memory.put(to, &out.0).map(|()| 0)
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
