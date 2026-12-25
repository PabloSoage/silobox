//! The asynchronous input and output of Linux before `io_uring`: `io_submit` and its family.
//! What is asked for is done at once, and its answer waits for somebody to take it.

use std::collections::VecDeque;

use crate::Answer;
use crate::calls::{Call, Structure};
use crate::errno::Errno;
use crate::files::What;
use crate::memory::{PAGE, Rights};
use crate::pipe::{common, key};

/// The answers that wait in a context.
#[derive(Debug, Default)]
pub struct Ring {
    /// What the program put to recognise it, where it asked for it, and how it went.
    done: VecDeque<[u64; 3]>,
    most: u64,
}

impl Call<'_> {
    /// `io_setup`. The number of a context is an address, where Linux leaves the answers too.
    /// Libraries see, by what is there, that here they have to ask for them.
    fn set_up_ring(&mut self, most: u64, to: u64) -> Answer {
        const LARGEST: u64 = 0x1000_0000 / 32;
        const MOST: u64 = 65_536;
        let most = u64::from(most as u32);
        if most == 0 || most > LARGEST || self.memory.number(to)? != 0 {
            return Err(Errno::INVAL);
        }
        if most > MOST {
            return Err(Errno::AGAIN);
        }
        let at = self.memory.map(None, PAGE, Rights::WRITE)?;
        let ring = Ring {
            most,
            ..Ring::default()
        };
        self.files.rings.insert(at, common(ring));
        self.put(to, &at.to_le_bytes())
    }

    fn submit(&mut self, context: u64, count: u64, list: u64) -> Answer {
        let ring = self.files.rings.get(&context).ok_or(Errno::INVAL)?.clone();
        if count > i64::MAX as u64 {
            return Err(Errno::INVAL);
        }
        let mut done = 0;
        while done < count {
            let result = self.memory.number(list + done * 8).and_then(|asked| {
                if ring.borrow().done.len() as u64 >= ring.borrow().most {
                    return Err(Errno::AGAIN);
                }
                let answer = self.do_asked(asked)?;
                ring.borrow_mut().done.push_back(answer);
                Ok(())
            });
            match result {
                Err(error) if done == 0 => return Err(error),
                Err(_) => break,
                Ok(()) => done += 1,
            }
        }
        if done > 0 {
            self.files.wakes.push(key(&ring));
        }
        Ok(done)
    }

    /// Does what an `iocb` says. It only fails if it makes no sense.
    fn do_asked(&mut self, asked: u64) -> Result<[u64; 3], Errno> {
        let word = |i: u64| self.memory.number(asked + i * 8);
        let (data, what, buffer, size, at) = (word(0)?, word(2)?, word(3)?, word(4)?, word(5)?);
        let end = word(7)?;
        let file = what >> 32;
        if word(6)? != 0 || size > i64::MAX as u64 {
            return Err(Errno::INVAL);
        }
        // What has no positions does not look at the one that comes.
        let is_node = matches!(self.files.what(file)?, What::Node(_) | What::Text(..));
        let at = is_node.then_some(at);
        let answer = match what as u16 {
            0 => self.read(file, buffer, size, at),
            1 => self.write(file, buffer, size, at),
            2 | 3 => self.sync(file),
            code @ (7 | 8) => {
                let mut at = at;
                if code == 7 {
                    self.ready_for(file, buffer, size, at)?;
                }
                self.vector(buffer, size, |p, address, size| {
                    let done = if code == 7 {
                        p.read(file, address, size, at)
                    } else {
                        p.write(file, address, size, at)
                    }?;
                    if let Some(at) = &mut at {
                        *at += done;
                    }
                    Ok(done)
                })
            }
            _ => return Err(Errno::INVAL),
        };
        let answer = match answer {
            // A pipe with nothing, or full: there is nobody to wait for it.
            Err(Errno::WAIT) => return Err(Errno::AGAIN),
            // Not yet.
            Err(Errno::HOST) => return Err(Errno::HOST),
            Err(error) => i64::from(-error.0).cast_unsigned(),
            Ok(done) => done,
        };
        // To tell it to an `eventfd` too.
        if end as u32 & 1 != 0 {
            let counter = self.files.what(end >> 32)?;
            let files = &mut *self.files;
            crate::poll::write(
                &counter,
                &1_u64.to_le_bytes(),
                &mut files.waits,
                &mut files.wakes,
            )?;
        }
        Ok([data, asked, answer])
    }

    /// `io_getevents`: waits until there are `least`, and takes `most`.
    fn take_answers(&mut self, context: u64, least: u64, most: u64, to: u64) -> Answer {
        let ring = self.files.rings.get(&context).ok_or(Errno::INVAL)?.clone();
        let mut ring_now = ring.borrow_mut();
        if least > most || most > i64::MAX as u64 {
            return Err(Errno::INVAL);
        }
        let there = ring_now.done.len() as u64;
        if there < least {
            self.files.waits.keys.push(key(&ring));
            return Err(Errno::WAIT);
        }
        let count = there.min(most);
        let mut out = Structure::default();
        for [data, asked, answer] in ring_now.done.iter().take(count as usize) {
            out = out.u64(*data).u64(*asked).u64(*answer).u64(0);
        }
        self.memory.put(to, &out.0)?;
        ring_now.done.drain(..count as usize);
        Ok(count)
    }

    /// The system calls of this file. `None` if it is another one.
    pub fn aio(&mut self, number: u64, a: [u64; 6]) -> Option<Answer> {
        Some(match number {
            206 => self.set_up_ring(a[0], a[1]),
            207 => match self.files.rings.remove(&a[0]) {
                Some(ring) => {
                    self.files.wakes.push(key(&ring));
                    self.memory.unmap(a[0]..a[0] + PAGE).map(|()| 0)
                }
                None => Err(Errno::INVAL),
            },
            208 | 333 => self.take_answers(a[0], a[1], a[2], a[3]),
            209 => self.submit(a[0], a[1], a[2]),
            // io_cancel: it is always too late.
            210 if self.memory.read(a[1], 64).is_err() => Err(Errno::FAULT),
            210 => Err(Errno::INVAL),
            _ => return None,
        })
    }
}
