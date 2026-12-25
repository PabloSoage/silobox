//! Messages in order of importance, by name: `mq_open` and its family.

use std::collections::{BTreeMap, VecDeque};

use crate::Answer;
use crate::calls::{Call, Structure};
use crate::errno::Errno;
use crate::files::{CLOSE_ON_EXEC, CREATE, EXCLUSIVE, NO_WAIT, WRITE_ONLY, What};
use crate::pipe::{Common, common, key};
use crate::poll::{IN, OUT, Ready};

/// The highest importance, and one more.
const LEVELS: u32 = 32_768;

/// A queue.
#[derive(Debug)]
pub struct Queue {
    /// The most important first, and among the same ones, the first that came.
    all: VecDeque<(u32, Vec<u8>)>,
    /// How many it takes, and how large.
    most: u64,
    largest: u64,
    user: u32,
    mode: u32,
    changes: u64,
}

impl Queue {
    fn add(&mut self, level: u32, bytes: Vec<u8>) {
        let at = self.all.partition_point(|(l, _)| *l >= level);
        self.all.insert(at, (level, bytes));
        self.changes += 1;
    }

    /// What can be done with it.
    pub fn ready(&self) -> Ready {
        let some = if self.all.is_empty() { 0 } else { IN };
        let room = if (self.all.len() as u64) < self.most {
            OUT
        } else {
            0
        };
        Ready {
            events: some | room,
            changes: self.changes,
        }
    }
}

/// All the ones that have a name.
pub type Queues = BTreeMap<String, Common<Queue>>;

impl Call<'_> {
    fn open_queue(&mut self, name: u64, flags: u64, mode: u64, how: u64) -> Answer {
        let (name, flags) = (self.memory.text(name)?, flags as u32);
        if name.is_empty() || name.contains('/') {
            return Err(if name.is_empty() {
                Errno::INVAL
            } else {
                Errno::ACCES
            });
        }
        let queue = match self.queues.get(&name) {
            Some(_) if flags & CREATE != 0 && flags & EXCLUSIVE != 0 => return Err(Errno::EXIST),
            Some(queue) => {
                let (user, mode) = (queue.borrow().user, queue.borrow().mode);
                let mine = self.user.effective.0;
                let shift = if mine == user { 6 } else { 0 };
                let wanted = [4, 2, 6, 6][flags as usize & 3];
                if mine != 0 && mode >> shift & wanted != wanted {
                    return Err(Errno::ACCES);
                }
                queue.clone()
            }
            None if flags & CREATE == 0 => return Err(Errno::NOENT),
            None => {
                let (most, largest) = match how {
                    0 => (10, 8192),
                    at => (self.memory.number(at + 8)?, self.memory.number(at + 16)?),
                };
                if !(1..=65_536).contains(&most) || !(1..=1 << 24).contains(&largest) {
                    return Err(Errno::INVAL);
                }
                let queue = common(Queue {
                    all: VecDeque::new(),
                    most,
                    largest,
                    user: self.user.effective.0,
                    mode: mode as u32 & 0o777 & !self.files.mask,
                    changes: 0,
                });
                self.queues.insert(name, queue.clone());
                queue
            }
        };
        let how = flags & (3 | NO_WAIT);
        self.files.add(What::Queue(queue), how, CLOSE_ON_EXEC)
    }

    /// The queue of a descriptor, and whether to wait for it.
    fn queue(&self, number: u64, closed: u32) -> Result<(Common<Queue>, bool), Errno> {
        let flags = self.files.flags(number)?;
        match self.files.what(number)? {
            What::Queue(queue) if flags & 3 != closed => Ok((queue, flags & NO_WAIT == 0)),
            _ => Err(Errno::BADF),
        }
    }

    fn wait_for_queue(&mut self, queue: &Common<Queue>, waits: bool) -> Answer {
        if !waits {
            return Err(Errno::AGAIN);
        }
        self.files.waits.keys.push(key(queue));
        Err(Errno::WAIT)
    }

    fn put_in_queue(&mut self, number: u64, from: u64, size: u64, level: u64) -> Answer {
        let (queue, waits) = self.queue(number, 0)?;
        if level as u32 >= LEVELS {
            return Err(Errno::INVAL);
        }
        let mut q = queue.borrow_mut();
        if size > q.largest {
            return Err(Errno::MSGSIZE);
        }
        if q.all.len() as u64 >= q.most {
            return self.wait_for_queue(&queue, waits);
        }
        q.add(level as u32, self.memory.read(from, size)?.to_vec());
        self.files.wakes.push(key(&queue));
        Ok(0)
    }

    fn take_from_queue(&mut self, number: u64, to: u64, size: u64, level: u64) -> Answer {
        let (queue, waits) = self.queue(number, WRITE_ONLY)?;
        let mut q = queue.borrow_mut();
        if size < q.largest {
            return Err(Errno::MSGSIZE);
        }
        let Some((importance, bytes)) = q.all.front() else {
            return self.wait_for_queue(&queue, waits);
        };
        self.memory.put(to, bytes)?;
        if level != 0 {
            self.memory.put(level, &importance.to_le_bytes())?;
        }
        let size = bytes.len() as u64;
        q.all.pop_front();
        q.changes += 1;
        self.files.wakes.push(key(&queue));
        Ok(size)
    }

    /// `mq_getsetattr`: only whether to wait can be changed.
    fn control_queue(&mut self, number: u64, new: u64, old: u64) -> Answer {
        let (queue, waits) = self.queue(number, u32::MAX)?;
        let flags = self.files.flags(number)?;
        if old != 0 {
            let q = queue.borrow();
            let out = Structure::default().u64(if waits { 0 } else { NO_WAIT.into() });
            let out = out.u64(q.most).u64(q.largest).u64(q.all.len() as u64);
            self.memory.put(old, &out.zeros(64).0)?;
        }
        if new != 0 {
            let wanted = self.memory.number(new)? as u32;
            if wanted & !NO_WAIT != 0 {
                return Err(Errno::INVAL);
            }
            self.files.set_flags(number, flags & !NO_WAIT | wanted)?;
        }
        Ok(0)
    }

    /// The system calls of this file. `None` if it is another one.
    pub fn queues(&mut self, number: u64, a: [u64; 6]) -> Option<Answer> {
        Some(match number {
            240 => self.open_queue(a[0], a[1], a[2], a[3]),
            241 => self.memory.text(a[0]).and_then(|name| {
                let queue = self.queues.get(&name).ok_or(Errno::NOENT)?;
                let mine = self.user.effective.0;
                if mine != 0 && mine != queue.borrow().user {
                    return Err(Errno::ACCES);
                }
                // Those who have it open keep it.
                self.queues.remove(&name);
                Ok(0)
            }),
            242 => self.put_in_queue(a[0], a[1], a[2], a[3]),
            243 => self.take_from_queue(a[0], a[1], a[2], a[3]),
            245 => self.control_queue(a[0], a[1], a[2]),
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_most_important_first() {
        let mut queue = Queue {
            all: VecDeque::new(),
            most: 3,
            largest: 8,
            user: 0,
            mode: 0o600,
            changes: 0,
        };
        assert_eq!(queue.ready().events, OUT);
        for (level, name) in [(1, b"a"), (5, b"b"), (1, b"c")] {
            queue.add(level, name.to_vec());
        }
        assert_eq!(queue.ready().events, IN);
        let order: Vec<u8> = queue.all.iter().map(|(_, bytes)| bytes[0]).collect();
        assert_eq!(order, b"bac");
    }
}
