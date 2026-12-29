//! `ptrace`, from the side of whoever looks at a thread.
//!
//! The code of a program is not as in its files: its calls lead to this engine. Nobody has to notice,
//! so what is read of it here is what it had, and what is written goes in the place of what this
//! engine has put, which comes back when the program is left as it was.

use std::ops::Range;

use super::{ASKED, Stop, Traced, Way, options};
use crate::Answer;
use crate::errno::Errno;
use crate::files::What;
use crate::folders::settle;
use crate::kernel::{Kernel, Key, Process, SUPERVISOR, Thread};
use crate::looked;
use crate::processes::body::Other;
use crate::processes::{self, me};
use crate::shared::{self, kernel};
use crate::signals::Info;
use crate::users::right;

/// The thread that this process looks at, with its process.
pub fn find(k: &mut Kernel, number: u32) -> Result<(u32, &mut Thread), Errno> {
    let mine = processes::current();
    k.processes
        .iter_mut()
        .find_map(|(&n, p)| Some((n, p.threads.get_mut(&number)?)))
        .filter(|(_, t)| t.traced.as_ref().is_some_and(|t| t.by == mine && !t.leaves))
        .ok_or(Errno::SRCH)
}

/// The same, when it has stopped.
pub fn stopped(k: &mut Kernel, number: u32) -> Result<(u32, &mut Traced), Errno> {
    let (process, thread) = find(k, number)?;
    let traced = thread.traced.as_deref_mut().ok_or(Errno::SRCH)?;
    if traced.stop.is_none() || traced.goes_on.is_some() {
        return Err(Errno::SRCH);
    }
    Ok((process, traced))
}

pub fn stop_of(k: &mut Kernel, number: u32) -> Result<(u32, &mut Stop), Errno> {
    let (process, traced) = stopped(k, number)?;
    Ok((process, traced.stop.as_mut().ok_or(Errno::SRCH)?))
}

pub fn put(k: &mut Kernel, at: u64, bytes: &[u8]) -> Result<(), Errno> {
    me(k, |p| p.memory.put(at, bytes))
}

pub fn take(k: &mut Kernel, at: u64, size: u64) -> Result<Vec<u8>, Errno> {
    me(k, |p| p.memory.read(at, size).map(<[u8]>::to_vec))
}

/// Why it stopped. What the processor tells of a bad access is in no place of Linux.
pub fn told_info(stop: &Stop) -> [u8; 128] {
    let mut info = stop.info;
    if info.signal == 11 && info.code > 0 {
        info.error = 0;
    }
    info.bytes()
}

pub fn change_info(k: &mut Kernel, number: u32, new: &[u8]) -> Answer {
    let word = |at: usize| i32::from_le_bytes([new[at], new[at + 1], new[at + 2], new[at + 3]]);
    let long = |at: usize| {
        u64::from(word(at).cast_unsigned()) | u64::from(word(at + 4).cast_unsigned()) << 32
    };
    let stop = stop_of(k, number)?.1;
    let error = if word(0) == 11 {
        stop.info.error
    } else {
        word(4)
    };
    stop.info = Info {
        signal: word(0).cast_unsigned(),
        error,
        code: word(8),
        address: long(16),
        value: long(24),
    };
    Ok(0)
}

/// `ptrace`.
pub fn serve(all: [u64; 6]) -> Answer {
    match looked::serve(all) {
        Some(answer) => answer,
        None => serve_any(all),
    }
}

fn serve_any([request, number, address, data, ..]: [u64; 6]) -> Answer {
    let number = number as u32;
    match request {
        0 => {
            let by = kernel(|k| {
                me(k, |p| {
                    let by = p.parent;
                    let thread = processes::split(p).0;
                    if thread.traced.is_some() {
                        return Err(Errno::PERM);
                    }
                    let new = Traced {
                        by,
                        ..Traced::default()
                    };
                    thread.traced = Some(Box::new(new));
                    Ok(by)
                })
            });
            super::set_traced(by.is_ok());
            by.map(|_| 0)
        }
        1 | 2 => {
            let word = settle(|k| {
                let process = stopped(k, number)?.0;
                let mut word = [0; 8];
                match read(k, process, address, &mut word)? {
                    8 => Ok(word),
                    _ => Err(Errno::IO),
                }
            })?;
            kernel(|k| put(k, data, &word)).map(|()| 0)
        }
        4 | 5 => settle(|k| {
            let process = stopped(k, number)?.0;
            match write(k, process, address, &data.to_le_bytes())? {
                8 => Ok(0),
                _ => Err(Errno::IO),
            }
        }),
        8 => kernel(|k| {
            let process = find(k, number)?.0;
            processes::signal(k, process, None, crate::signals::KILL);
            Ok(0)
        }),
        7 => go_on(number, Way::Free, data),
        24 => go_on(number, Way::Calls, data),
        9 => go_on(number, Way::Step, data),
        17 => {
            settle(|k| looked::settle_place(k, number))?;
            kernel(|k| {
                let traced = stopped(k, number)?.1;
                traced.way = Way::Free;
                resume(k, number, data)?;
                // From here on, it is not found.
                let traced = find(k, number)?.1.traced.as_mut();
                traced.ok_or(Errno::SRCH)?.leaves = true;
                Ok(0)
            })
        }
        16 => attach(number, false, 0),
        0x4206 if address != 0 => Err(Errno::IO),
        0x4206 => {
            check_options(data)?;
            attach(number, true, data as u32)
        }
        0x4200 => {
            check_options(data)?;
            kernel(|k| {
                stopped(k, number)?.1.options = data as u32;
                Ok(0)
            })
        }
        0x4201 => kernel(|k| {
            let message = stopped(k, number)?.1.message;
            put(k, data, &message.to_le_bytes()).map(|()| 0)
        }),
        0x4202 => kernel(|k| {
            let info = told_info(stop_of(k, number)?.1);
            put(k, data, &info).map(|()| 0)
        }),
        0x4203 => kernel(|k| {
            let new = take(k, data, 32)?;
            change_info(k, number, &new)
        }),
        0x4204 => kernel(|k| {
            let all = looked::set_of(stop_of(k, number)?.1, address)?;
            let [at, size] = pair(k, data)?;
            let size = size.min(all.len() as u64);
            put(k, at, &all[..size as usize])?;
            put(k, data + 8, &size.to_le_bytes()).map(|()| 0)
        }),
        0x4205 => kernel(|k| {
            let [at, size] = pair(k, data)?;
            let new = take(k, at, size.min(4096))?;
            looked::change_set(stop_of(k, number)?.1, address, &new).map(|()| 0)
        }),
        0x4207 => kernel(|k| {
            let (process, thread) = find(k, number)?;
            if !thread.traced.as_ref().is_some_and(|t| t.is_seized) {
                return Err(Errno::IO);
            }
            if !super::listens(k, number) {
                let traced = find(k, number)?.1.traced.as_mut().ok_or(Errno::SRCH)?;
                // One that has just been let go may not have seen it.
                traced.is_asked = traced.stop.is_none() || traced.goes_on.is_some();
                hurry(k, process, number);
            }
            Ok(0)
        }),
        // It stays as it is, and the next time that it is asked to stop it tells so again.
        0x4208 => kernel(|k| {
            let traced = stopped(k, number)?.1;
            match (traced.is_seized, &mut traced.stop) {
                (true, Some(stop)) if stop.status & !0xff == ASKED => {
                    stop.listens = true;
                    Ok(0)
                }
                _ => Err(Errno::IO),
            }
        }),
        0x420a | 0x420b if address != 8 => Err(Errno::INVAL),
        0x420a => kernel(|k| {
            stopped(k, number)?;
            let blocked = find(k, number)?.1.mask.blocked;
            put(k, data, &blocked.to_le_bytes()).map(|()| 0)
        }),
        0x420b => kernel(|k| {
            let blocked = me(k, |p| p.memory.number(data))?;
            stopped(k, number)?;
            find(k, number)?.1.mask.set(blocked);
            Ok(0)
        }),
        0x420e => kernel(|k| {
            let all = looked::call_info(stop_of(k, number)?.1);
            let size = address.min(all.len() as u64);
            put(k, data, &all[..size as usize])?;
            Ok(all.len() as u64)
        }),
        _ => Err(Errno::IO),
    }
}

fn pair(k: &mut Kernel, at: u64) -> Result<[u64; 2], Errno> {
    me(k, |p| Ok([p.memory.number(at)?, p.memory.number(at + 8)?]))
}

fn check_options(options: u64) -> Result<(), Errno> {
    use options::{CALLS_APART, CLONE, END, END_TOO, EXEC, FORK, VFORK};
    /// The end of `vfork`: here it is told as any other `fork`.
    const VFORK_DONE: u32 = 1 << 5;
    const ALL: u32 = CALLS_APART | FORK | VFORK | CLONE | EXEC | VFORK_DONE | END | END_TOO;
    match options & !u64::from(ALL) {
        0 => Ok(()),
        _ => Err(Errno::INVAL),
    }
}

/// Starts looking at a thread.
fn attach(number: u32, is_seized: bool, options: u32) -> Answer {
    const STOP: u32 = 19;
    kernel(|k| {
        let mine = processes::current();
        let found = k
            .processes
            .iter()
            .find(|(_, p)| p.threads.contains_key(&number));
        let (&process, other) = found.ok_or(Errno::SRCH)?;
        if process == mine || other.ended.is_some() {
            return Err(Errno::PERM);
        }
        let user = me(k, |p| p.user.effective.0);
        let other = &k.processes[&process];
        let ids = [
            other.user.real.0,
            other.user.effective.0,
            other.user.saved.0,
        ];
        if ids.iter().any(|&u| u != user) && !me(k, |p| p.user.has(right::LOOK)) {
            return Err(Errno::PERM);
        }
        let other = k.processes.get_mut(&process).ok_or(Errno::SRCH)?;
        let thread = other.threads.get_mut(&number).ok_or(Errno::SRCH)?;
        if thread.traced.is_some() {
            return Err(Errno::PERM);
        }
        thread.traced = Some(Box::new(Traced {
            by: mine,
            options,
            is_seized,
            ..Traced::default()
        }));
        if !is_seized {
            k.raise(process, Some(number), STOP);
        }
        Ok(0)
    })
}

/// Makes a thread look at what it has to do.
fn hurry(k: &mut Kernel, process: u32, number: u32) {
    let Some(thread) = k
        .processes
        .get(&process)
        .and_then(|p| p.threads.get(&number))
    else {
        return;
    };
    shared::wake(thread.event);
    if thread.waits.is_empty() {
        k.interrupts.push((process, number));
        shared::wake(SUPERVISOR);
    }
}

fn go_on(number: u32, way: Way, signal: u64) -> Answer {
    if signal > 64 {
        return Err(Errno::IO);
    }
    settle(|k| looked::settle_place(k, number))?;
    kernel(|k| {
        stopped(k, number)?.1.way = way;
        resume(k, number, signal)
    })
}

fn resume(k: &mut Kernel, number: u32, signal: u64) -> Answer {
    stopped(k, number)?.1.goes_on = Some(signal as u32);
    k.wake(&[Key::Traced(number)]);
    Ok(0)
}

/// The pieces of what `range` has, by whether there is code, and whether it is there.
fn pieces(process: &Process, range: Range<u64>) -> Vec<(Range<u64>, bool)> {
    const PAGE: u64 = 4096;
    let mut out = Vec::new();
    let mut at = range.start;
    while at < range.end {
        let end = range.end.min((at & !(PAGE - 1)) + PAGE);
        if !process.memory.allows(at, end - at, false) {
            break;
        }
        out.push((at..end, process.memory.is_code(at)));
        at = end;
    }
    out
}

pub fn other(k: &Kernel, number: u32) -> Result<(Other, &Process), Errno> {
    let process = k.processes.get(&number).filter(|p| p.ended.is_none());
    let process = process.ok_or(Errno::SRCH)?;
    let slot = process.slot;
    let which = (number != processes::current()).then(|| (slot, k.slots[slot].process));
    Ok((Other::new(which)?, process))
}

/// Reads from the memory of a process as it would be without this engine. Returns how much there is.
pub fn read(k: &Kernel, number: u32, at: u64, bytes: &mut [u8]) -> Answer {
    let (from, process) = other(k, number)?;
    let end = at.checked_add(bytes.len() as u64).ok_or(Errno::IO)?;
    if let Some(size) = looked::read_more(at, bytes) {
        return Ok(size);
    }
    let mut done = 0;
    for (range, is_code) in pieces(process, at..end) {
        let part = &mut bytes[(range.start - at) as usize..(range.end - at) as usize];
        // What it has never used may not be there.
        if from.read(range.start, part).is_err() {
            part.fill(0);
        }
        if is_code {
            looked::show_code(k, process, &from, &range, part)?;
        }
        done = range.end - at;
    }
    match done {
        0 if !bytes.is_empty() => Err(Errno::IO),
        done => Ok(done),
    }
}

/// Reads or writes the memory of a process as a file, for a call with this number.
pub fn use_file(number: u64, [file, at, size, place, ..]: [u64; 6]) -> Answer {
    /// The most at once, as the state is not for anybody else meanwhile.
    const MOST: u64 = 1 << 20;
    let writes = matches!(number, 1 | 18);
    if !matches!(number, 0 | 1 | 17 | 18) {
        return Err(Errno::INVAL);
    }
    settle(|k| {
        let (process, from) = me(k, |p| match p.files.what(file)? {
            What::Memory(process) => Ok((process, p.files.position(file).0)),
            _ => Err(Errno::BADF),
        })?;
        let from = if number < 2 { from } else { place };
        let size = size.min(MOST);
        let done = if writes {
            let new = take(k, at, size)?;
            write(k, process, from, &new)
        } else {
            let mut all = vec![0; size as usize];
            let done = read(k, process, from, &mut all)?;
            put(k, at, &all[..done as usize])?;
            Ok(done)
        };
        // One that has ended has nothing.
        let done = match done {
            Err(Errno::SRCH) => 0,
            other => other?,
        };
        if number < 2 {
            me(k, |p| p.files.go_to(file, from + done))?;
        }
        Ok(done)
    })
}

/// Writes there, also where the program could not.
pub fn write(k: &mut Kernel, number: u32, at: u64, bytes: &[u8]) -> Answer {
    let end = at.checked_add(bytes.len() as u64).ok_or(Errno::IO)?;
    let all = pieces(other(k, number)?.1, at..end);
    let mut done = 0;
    for (range, is_code) in all {
        let new = &bytes[(range.start - at) as usize..(range.end - at) as usize];
        if is_code {
            looked::change_code(k, number, &range, new)?;
        } else {
            let (to, process) = other(k, number)?;
            let size = range.end - range.start;
            match process.memory.allows(range.start, size, true) {
                true => to.write(range.start, new)?,
                false => to.force(range.start, new)?,
            }
        }
        done = range.end - at;
    }
    if let Some(process) = k.processes.get_mut(&number) {
        process.memory.has_changed(&(at..at + done));
    }
    match done {
        0 if !bytes.is_empty() => Err(Errno::IO),
        done => Ok(done),
    }
}
