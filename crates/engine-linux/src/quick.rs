//! A shorter way for the system calls that programs make most: to read, to write and to move in
//! what is open, when nobody has to wait.
//!
//! It only looks before whether it is one of those, and then does the same as [`Call`]
//! (crate::calls::Call). If not, nothing has changed, and they go the usual way.

use crate::Answer;
use crate::data::has_moved;
use crate::errno::Errno;
use crate::files::{LASTS, What};
use crate::kernel::Key;
use crate::memory::Memory;
use crate::pipe::{Address, Common, Pipe, data, key};
use crate::poll;
use crate::processes;
use crate::shared::kernel;

const READ: u64 = 0;
const WRITE: u64 = 1;
const SEEK: u64 = 8;
const SEND: u64 = 44;
const RECEIVE: u64 = 45;
const WAIT_LIST: u64 = 232;
const CHANGE_LIST: u64 = 233;
const WAIT_LIST_TOO: u64 = 281;

/// `MSG_DONTWAIT` and `MSG_NOSIGNAL`: here nobody waits, and nothing brings a signal.
const NOTHING: u64 = 0x4040;

/// Serves a call, if it is one of those.
pub fn serve(number: u64, a: [u64; 6]) -> Option<Answer> {
    let number = match number {
        READ | WRITE | SEEK => number,
        // Without the address of anybody.
        SEND if a[3] & !NOTHING == 0 && a[4] == 0 => SEND,
        RECEIVE if a[3] & !NOTHING == 0 && a[4] == 0 => RECEIVE,
        WAIT_LIST | CHANGE_LIST => return lists(number, a),
        // Without other signals for as long as it waits.
        WAIT_LIST_TOO if a[4] == 0 => return lists(number, a),
        _ => return None,
    };
    kernel(|k| {
        // Without it, it is silobox who does things.
        k.tree.group?;
        let process = k.processes.get_mut(&processes::current())?;
        let files = &mut process.files;
        let size = a[2];
        let mut socket = None;
        let mut is_file = false;
        {
            let open = files.open_file(a[0]).ok()?;
            let open = open.borrow();
            if open.flags & LASTS != 0 {
                return None;
            }
            match &open.what {
                What::Socket(s) if number != SEEK => {
                    let writes = matches!(number, WRITE | SEND);
                    socket = Some((writes, s.borrow().quick(writes, size)?.clone()));
                }
                _ if matches!(number, SEND | RECEIVE) => return None,
                What::Node(_) => is_file = true,
                What::Reader(pipe) if number == READ => {
                    let pipe = pipe.borrow();
                    if pipe.size() == 0 {
                        return None;
                    }
                }
                What::Writer(pipe) if number == WRITE => {
                    let pipe = pipe.borrow();
                    let left = pipe.limit().saturating_sub(pipe.size()) as u64;
                    if pipe.readers == 0 || size == 0 || size > left {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        let answer = match number {
            _ if let Some((writes, pipe)) = socket => exchange(
                &mut process.memory,
                &mut files.wakes,
                writes,
                &pipe,
                (a[1], size),
            ),
            READ => {
                let buffer = process.memory.write(a[1], size);
                buffer.and_then(|buffer| files.read(&k.tree, a[0], buffer, None))
            }
            WRITE => {
                let bytes = process.memory.read(a[1], size);
                bytes.and_then(|bytes| files.write(&mut k.tree, a[0], bytes, None))
            }
            _ => files.seek(&k.tree, a[0], a[1].cast_signed(), a[2]),
        };
        if answer == Err(Errno::HOST) {
            // The usual way asks for it again, and waits.
            k.tree.asked.borrow_mut().take();
            return None;
        }
        if let Ok(size) = answer
            && is_file
            && number != SEEK
        {
            has_moved(size);
        }
        let wakes = std::mem::take(&mut files.wakes);
        processes::looked(process);
        if !wakes.is_empty() || k.tree.watches.any_wakes() {
            k.wake(&wakes);
        }
        Some(answer)
    })
}

/// `epoll_wait`, if there is something to tell, and `epoll_ctl`.
fn lists(number: u64, a: [u64; 6]) -> Option<Answer> {
    kernel(|k| {
        k.tree.group?;
        let process = k.processes.get_mut(&processes::current())?;
        let answer = if number == CHANGE_LIST {
            let which = [a[0], a[1], a[2], a[3]];
            let (memory, files) = (&mut process.memory, &mut process.files);
            poll::change((memory, files, &mut k.lists), which)
        } else {
            let What::List(list) = process.files.what(a[0]).ok()? else {
                return None;
            };
            let (thread, signals, memory) = processes::split(process);
            let signals = signals.pending(&thread.mask);
            poll::few(memory, &list, signals, (a[1], a[2]))?
        };
        let wakes = std::mem::take(&mut process.files.wakes);
        processes::looked(process);
        if !wakes.is_empty() {
            k.wake(&wakes);
        }
        Some(answer)
    })
}

/// Writes in what goes from a socket, or reads from what comes.
fn exchange(
    memory: &mut Memory,
    wakes: &mut Vec<Key>,
    writes: bool,
    pipe: &Common<Pipe>,
    (at, size): (u64, u64),
) -> Answer {
    if writes {
        let bytes = memory.read(at, size)?;
        pipe.borrow_mut().give(bytes, Address::None, Vec::new())?;
        wakes.push(data(pipe));
        return Ok(size);
    }
    let taken = pipe.borrow_mut().take(memory.write(at, size)?, false)?;
    if taken.was_full {
        wakes.push(key(pipe));
    }
    Ok(taken.size as u64)
}
