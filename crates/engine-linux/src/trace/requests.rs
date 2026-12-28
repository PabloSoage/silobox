//! `ptrace`, from the side of whoever looks at a thread.
//!
//! The code of a program is not as in its files: its calls lead to this engine. Nobody has to notice,
//! so what is read of it here is what it had, and what is written goes in the place of what this
//! engine has put, which comes back when the program is left as it was.

use std::ops::Range;

use super::{ASKED, INTERRUPTED, Moment, NO_CALL, Stop, TRAP, Traced, Way, options};
use crate::Answer;
use crate::errno::Errno;
use crate::files::What;
use crate::folders::settle;
use crate::frame::{DATA, NARROW_CODE, State, WIDE_CODE};
use crate::kernel::{Kernel, Key, Process, SUPERVISOR, Thread};
use crate::processes::body::{self, Other};
use crate::processes::{self, me};
use crate::shared::{self, kernel};
use crate::signals::Info;
use crate::tree::Kind;
use crate::{facts, rewrite, thread};

/// How many words the registers are, as `user_regs_struct`, and which one is the number of the call.
const WORDS: usize = 27;
const CALL: usize = 15;
/// Which one of [`State::words`] each of them is. The ones of the segments and the call are none.
const ORDER: [Option<usize>; WORDS] = [
    Some(7),
    Some(6),
    Some(5),
    Some(4),
    Some(10),
    Some(11),
    Some(3),
    Some(2),
    Some(1),
    Some(0),
    Some(13),
    Some(14),
    Some(12),
    Some(9),
    Some(8),
    None,
    Some(16),
    None,
    Some(17),
    Some(15),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
];
/// The same for a program of 32 bits, that has 17.
const NARROW_ORDER: [Option<usize>; 17] = [
    Some(11),
    Some(14),
    Some(12),
    Some(9),
    Some(8),
    Some(10),
    Some(13),
    None,
    None,
    None,
    None,
    None,
    Some(16),
    None,
    Some(17),
    Some(15),
    None,
];
const NARROW_CALL: usize = 11;
/// Flags that a program can change.
const FLAGS: u64 = 0x24_0cd5;
/// Where the debug registers are in `user`, and its size.
const DEBUG: u64 = 848;
const USER: u64 = 912;
/// What stops a program where somebody wants, and what does it where this engine already has one of
/// those: an instruction that no program can run.
const BREAK: u8 = 0xcc;
const OTHER_BREAK: u8 = 0xf4;

/// The registers, as `PTRACE_GETREGS` tells them.
fn registers(stop: &Stop) -> [u64; WORDS] {
    let mut out = ORDER.map(|place| place.map_or(0, |i| stop.state.words[i]));
    out[CALL] = stop.call;
    let code = if stop.state.is_narrow {
        NARROW_CODE
    } else {
        WIDE_CODE
    };
    (out[17], out[20]) = (code.into(), DATA.into());
    (out[21], out[22]) = stop.bases.into();
    out
}

fn set_registers(stop: &mut Stop, new: &[u64]) -> Result<(), Errno> {
    if new[21] >> 47 != 0 || new[22] >> 47 != 0 {
        return Err(Errno::IO);
    }
    for (place, &value) in ORDER.iter().zip(new) {
        if let Some(i) = *place {
            stop.state.words[i] = value;
        }
    }
    stop.state.words[17] = stop.state.words[17] & FLAGS | 0x202;
    stop.call = new[CALL];
    stop.is_changed = true;
    Ok(())
}

/// The same, of the kind that a set has.
fn set_of(stop: &Stop, kind: u64) -> Result<Vec<u8>, Errno> {
    const GENERAL: u64 = 1;
    const VECTORS: u64 = 2;
    const ALL_VECTORS: u64 = 0x202;
    Ok(match kind {
        GENERAL if stop.state.is_narrow => {
            let words = NARROW_ORDER.map(|place| place.map_or(0, |i| stop.state.words[i] as u32));
            let mut words = words;
            words[NARROW_CALL] = stop.call as u32;
            words[13] = NARROW_CODE.into();
            for i in [7, 8, 16] {
                words[i] = DATA.into();
            }
            words.map(u32::to_le_bytes).concat()
        }
        GENERAL => registers(stop).map(u64::to_le_bytes).concat(),
        VECTORS => thread::whole_vectors(&stop.state.vectors)[..512].to_vec(),
        ALL_VECTORS => thread::whole_vectors(&stop.state.vectors),
        _ => return Err(Errno::INVAL),
    })
}

fn change_set(stop: &mut Stop, kind: u64, bytes: &[u8]) -> Result<(), Errno> {
    let mut all = set_of(stop, kind)?;
    let size = bytes.len().min(all.len());
    all[..size].copy_from_slice(&bytes[..size]);
    match kind {
        1 if stop.state.is_narrow => {
            let words = all.as_chunks::<4>().0;
            for (place, word) in NARROW_ORDER.iter().zip(words) {
                if let Some(i) = *place {
                    stop.state.words[i] = u32::from_le_bytes(*word).into();
                }
            }
            stop.state.words[17] = stop.state.words[17] & FLAGS | 0x202;
            // As it is told: with its sign.
            if stop.state.words[13] as u32 == INTERRUPTED as u32 {
                stop.state.words[13] = INTERRUPTED;
            }
            let call = i32::from_le_bytes(words[NARROW_CALL]);
            stop.call = i64::from(call).cast_unsigned();
            stop.is_changed = true;
        }
        1 => {
            let words: Vec<_> = all
                .as_chunks()
                .0
                .iter()
                .map(|w| u64::from_le_bytes(*w))
                .collect();
            set_registers(stop, &words)?;
        }
        _ => {
            let mut whole = thread::whole_vectors(&stop.state.vectors);
            whole[..all.len()].copy_from_slice(&all);
            stop.state.vectors = thread::kept_vectors(whole, kind == 2);
            stop.is_changed = true;
        }
    }
    Ok(())
}

/// The thread that this process looks at, with its process.
fn find(k: &mut Kernel, number: u32) -> Result<(u32, &mut Thread), Errno> {
    let mine = processes::current();
    k.processes
        .iter_mut()
        .find_map(|(&n, p)| Some((n, p.threads.get_mut(&number)?)))
        .filter(|(_, t)| t.traced.as_ref().is_some_and(|t| t.by == mine && !t.leaves))
        .ok_or(Errno::SRCH)
}

/// The same, when it has stopped.
fn stopped(k: &mut Kernel, number: u32) -> Result<(u32, &mut Traced), Errno> {
    let (process, thread) = find(k, number)?;
    let traced = thread.traced.as_deref_mut().ok_or(Errno::SRCH)?;
    if traced.stop.is_none() || traced.goes_on.is_some() {
        return Err(Errno::SRCH);
    }
    Ok((process, traced))
}

fn stop_of(k: &mut Kernel, number: u32) -> Result<(u32, &mut Stop), Errno> {
    let (process, traced) = stopped(k, number)?;
    Ok((process, traced.stop.as_mut().ok_or(Errno::SRCH)?))
}

fn put(k: &mut Kernel, at: u64, bytes: &[u8]) -> Result<(), Errno> {
    me(k, |p| p.memory.put(at, bytes))
}

fn take(k: &mut Kernel, at: u64, size: u64) -> Result<Vec<u8>, Errno> {
    me(k, |p| p.memory.read(at, size).map(<[u8]>::to_vec))
}

/// The same calls, from a program of 32 bits: its words, and what it has made of them, are shorter.
fn serve_narrow([request, number, address, data, ..]: [u64; 6]) -> Option<Answer> {
    /// Where the debug registers are for one of these.
    const SHORT_DEBUG: u64 = 252;
    let thread = number as u32;
    let place = |at: u64| match at {
        _ if at % 4 != 0 => Err(Errno::IO),
        SHORT_DEBUG.. => Ok(DEBUG + (at - SHORT_DEBUG) * 2),
        _ => Err(Errno::IO),
    };
    let short_pair = |k: &mut Kernel| {
        let all = take(k, data, 8)?;
        let word = |at: usize| u32::from_le_bytes([all[at], all[at + 1], all[at + 2], all[at + 3]]);
        Ok::<_, Errno>([u64::from(word(0)), u64::from(word(4))])
    };
    Some(match request {
        1 | 2 => settle(|k| {
            let process = stopped(k, thread)?.0;
            let mut word = [0; 4];
            match read(k, process, address, &mut word)? {
                4 => put(k, data, &word).map(|()| 0),
                _ => Err(Errno::IO),
            }
        }),
        4 | 5 => settle(|k| {
            let process = stopped(k, thread)?.0;
            match write(k, process, address, &(data as u32).to_le_bytes())? {
                4 => Ok(0),
                _ => Err(Errno::IO),
            }
        }),
        3 => kernel(|k| {
            let word = if address < 17 * 4 && address % 4 == 0 {
                let all = set_of(stop_of(k, thread)?.1, 1)?;
                let at = address as usize;
                all.get(at..at + 4).ok_or(Errno::IO)?.to_vec()
            } else {
                let word = user_word(stopped(k, thread)?.1, place(address)?)?;
                (word as u32).to_le_bytes().to_vec()
            };
            put(k, data, &word).map(|()| 0)
        }),
        6 => kernel(|k| {
            if address < 17 * 4 && address % 4 == 0 {
                let stop = stop_of(k, thread)?.1;
                let mut all = set_of(stop, 1)?;
                let at = address as usize;
                let word = all.get_mut(at..at + 4).ok_or(Errno::IO)?;
                word.copy_from_slice(&(data as u32).to_le_bytes());
                return change_set(stop, 1, &all).map(|()| 0);
            }
            set_user_word(k, thread, place(address)?, data)
        }),
        12 | 18 => kernel(|k| {
            let kind = if request == 12 { 1 } else { 2 };
            let all = set_of(stop_of(k, thread)?.1, kind)?;
            put(k, data, &all).map(|()| 0)
        }),
        13 | 19 => kernel(|k| {
            let (kind, size) = if request == 13 { (1, 17 * 4) } else { (2, 512) };
            let new = take(k, data, size)?;
            change_set(stop_of(k, thread)?.1, kind, &new).map(|()| 0)
        }),
        // The oldest form of the vectors: there is the one of above, and the sets.
        14 | 15 => Err(Errno::IO),
        0x4201 => kernel(|k| {
            let message = stopped(k, thread)?.1.message as u32;
            put(k, data, &message.to_le_bytes()).map(|()| 0)
        }),
        0x4202 => kernel(|k| {
            let info = told_info(stop_of(k, thread)?.1);
            put(k, data, &crate::narrow::info(&info)).map(|()| 0)
        }),
        0x4203 => kernel(|k| {
            let new = take(k, data, 128)?;
            change_info(k, thread, &crate::narrow::long_info(&new))
        }),
        0x4204 => kernel(|k| {
            let all = set_of(stop_of(k, thread)?.1, address)?;
            let [at, size] = short_pair(k)?;
            let size = size.min(all.len() as u64);
            put(k, at, &all[..size as usize])?;
            put(k, data + 4, &(size as u32).to_le_bytes()).map(|()| 0)
        }),
        0x4205 => kernel(|k| {
            let [at, size] = short_pair(k)?;
            let new = take(k, at, size.min(4096))?;
            change_set(stop_of(k, thread)?.1, address, &new).map(|()| 0)
        }),
        _ => return None,
    })
}

/// Why it stopped. What the processor tells of a bad access is in no place of Linux.
fn told_info(stop: &Stop) -> [u8; 128] {
    let mut info = stop.info;
    if info.signal == 11 && info.code > 0 {
        info.error = 0;
    }
    info.bytes()
}

fn change_info(k: &mut Kernel, number: u32, new: &[u8]) -> Answer {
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
    if kernel(|k| me(k, |p| p.signals.is_narrow))
        && let Some(answer) = serve_narrow(all)
    {
        return answer;
    }
    serve_wide(all)
}

fn serve_wide([request, number, address, data, ..]: [u64; 6]) -> Answer {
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
        3 => kernel(|k| {
            let traced = stopped(k, number)?.1;
            let word = user_word(traced, address)?;
            put(k, data, &word.to_le_bytes()).map(|()| 0)
        }),
        6 => kernel(|k| set_user_word(k, number, address, data)),
        8 => kernel(|k| {
            let process = find(k, number)?.0;
            processes::signal(k, process, None, crate::signals::KILL);
            Ok(0)
        }),
        7 => go_on(number, Way::Free, data),
        24 => go_on(number, Way::Calls, data),
        9 => go_on(number, Way::Step, data),
        17 => {
            settle(|k| settle_place(k, number))?;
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
        12 => kernel(|k| {
            let all = set_of_wide(stop_of(k, number)?.1);
            put(k, data, &all).map(|()| 0)
        }),
        13 => kernel(|k| {
            let new = take(k, data, WORDS as u64 * 8)?;
            let words: Vec<_> = new
                .as_chunks()
                .0
                .iter()
                .map(|w| u64::from_le_bytes(*w))
                .collect();
            set_registers(stop_of(k, number)?.1, &words).map(|()| 0)
        }),
        14 => kernel(|k| {
            let all = set_of(stop_of(k, number)?.1, 2)?;
            put(k, data, &all).map(|()| 0)
        }),
        15 => kernel(|k| {
            let new = take(k, data, 512)?;
            change_set(stop_of(k, number)?.1, 2, &new).map(|()| 0)
        }),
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
            let all = set_of(stop_of(k, number)?.1, address)?;
            let [at, size] = pair(k, data)?;
            let size = size.min(all.len() as u64);
            put(k, at, &all[..size as usize])?;
            put(k, data + 8, &size.to_le_bytes()).map(|()| 0)
        }),
        0x4205 => kernel(|k| {
            let [at, size] = pair(k, data)?;
            let new = take(k, at, size.min(4096))?;
            change_set(stop_of(k, number)?.1, address, &new).map(|()| 0)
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
            let all = call_info(stop_of(k, number)?.1);
            let size = address.min(all.len() as u64);
            put(k, data, &all[..size as usize])?;
            Ok(all.len() as u64)
        }),
        _ => Err(Errno::IO),
    }
}

/// `PTRACE_GETREGS` is always for a program of 64 bits that looks.
fn set_of_wide(stop: &Stop) -> Vec<u8> {
    registers(stop).map(u64::to_le_bytes).concat()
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

/// What `PTRACE_GET_SYSCALL_INFO` tells.
fn call_info(stop: &Stop) -> Vec<u8> {
    let words = &stop.state.words;
    let (kind, arch) = match stop.moment {
        Moment::CallStarts => (1_u32, facts::FILTERS),
        Moment::CallEnds => (2, facts::FILTERS),
        Moment::Other => (0, facts::FILTERS),
    };
    let arch = if stop.state.is_narrow {
        facts::NARROW_FILTERS
    } else {
        arch
    };
    let mut out = [kind.to_le_bytes(), arch.to_le_bytes()].concat();
    out.extend(words[16].to_le_bytes());
    out.extend(words[15].to_le_bytes());
    match stop.moment {
        Moment::CallStarts => {
            let given = if stop.state.is_narrow {
                [11, 14, 12, 9, 8, 10]
            } else {
                [8, 9, 12, 2, 0, 1]
            };
            out.extend(stop.call.to_le_bytes());
            out.extend(given.iter().flat_map(|&i| words[i].to_le_bytes()));
        }
        Moment::CallEnds => {
            let answer = if stop.state.is_narrow {
                i64::from(words[13] as i32)
            } else {
                words[13].cast_signed()
            };
            out.extend(answer.to_le_bytes());
            out.push(u8::from((-4095..0).contains(&answer)));
            out.resize(out.len() + 7, 0);
        }
        Moment::Other => {}
    }
    out
}

fn user_word(traced: &Traced, at: u64) -> Result<u64, Errno> {
    if at % 8 != 0 || at >= USER {
        return Err(Errno::IO);
    }
    let stop = traced.stop.as_ref().ok_or(Errno::SRCH)?;
    Ok(match (at / 8) as usize {
        i if i < WORDS => registers(stop)[i],
        _ if at >= DEBUG => traced.debug[((at - DEBUG) / 8) as usize],
        _ => 0,
    })
}

fn set_user_word(k: &mut Kernel, number: u32, at: u64, value: u64) -> Answer {
    let (process, traced) = stopped(k, number)?;
    if at % 8 != 0 || at >= USER {
        return Err(Errno::IO);
    }
    let i = (at / 8) as usize;
    if i < WORDS {
        let stop = traced.stop.as_mut().ok_or(Errno::SRCH)?;
        let mut all = registers(stop);
        all[i] = value;
        return set_registers(stop, &all).map(|()| 0);
    }
    if at < DEBUG {
        return Err(Errno::IO);
    }
    let i = ((at - DEBUG) / 8) as usize;
    if matches!(i, 4 | 5) || i < 4 && value >> 47 != 0 {
        return Err(Errno::INVAL);
    }
    let mut debug = traced.debug;
    debug[i] = value;
    let handle = find(k, number)?.1.handle;
    let slot = k.processes[&process].slot;
    // What it was for is told apart: Windows does not want it.
    if i != 6 && !body::set_debug((slot, k.slots[slot].process), handle, &debug) {
        return Err(Errno::INVAL);
    }
    stopped(k, number)?.1.debug = debug;
    Ok(0)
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
        if user != 0 && ids.iter().any(|&u| u != user) {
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
    settle(|k| settle_place(k, number))?;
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

/// If a thread is going to go on somewhere else, makes sure that there is what it expects there.
fn settle_place(k: &mut Kernel, number: u32) -> Result<(), Errno> {
    let (process, stop) = stop_of(k, number)?;
    let at = stop.state.words[16];
    if at == stop.shown {
        return Ok(());
    }
    // A call that is made again.
    let again = stop.state.words[13] == INTERRUPTED && stop.call != NO_CALL;
    if again {
        return Ok(());
    }
    open(k, process, at)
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

fn other(k: &Kernel, number: u32) -> Result<(Other, &Process), Errno> {
    let process = k.processes.get(&number).filter(|p| p.ended.is_none());
    let process = process.ok_or(Errno::SRCH)?;
    let slot = process.slot;
    let which = (number != processes::current()).then(|| (slot, k.slots[slot].process));
    Ok((Other::new(which)?, process))
}

/// What the program had in `range`, which is code: `bytes` is what it has.
fn first(k: &Kernel, process: &Process, range: &Range<u64>, bytes: &mut [u8]) -> Result<(), Errno> {
    let code = &process.memory.code;
    for (&at, &old) in code.changed.range(range.clone()) {
        bytes[(at - range.start) as usize] = old;
    }
    if code.is_plain {
        return Ok(());
    }
    for (part, file) in process.memory.files_in(range) {
        let node = k.tree.node(file.id);
        if node.number != file.number {
            continue;
        }
        let end = file.offset + (part.end - part.start);
        k.tree.ready(file.id, file.offset, end)?;
        let Kind::File(contents) = &k.tree.node(file.id).kind else {
            continue;
        };
        let there = contents.get(file.offset as usize..).unwrap_or_default();
        let to = &mut bytes[(part.start - range.start) as usize..];
        let size = there.len().min((part.end - part.start) as usize);
        to[..size].copy_from_slice(&there[..size]);
    }
    Ok(())
}

/// Reads from the memory of a process as it would be without this engine. Returns how much there is.
pub fn read(k: &Kernel, number: u32, at: u64, bytes: &mut [u8]) -> Answer {
    let (from, process) = other(k, number)?;
    let end = at.checked_add(bytes.len() as u64).ok_or(Errno::IO)?;
    let clock = crate::vdso::wide();
    let place = at.wrapping_sub(clock.as_ptr() as u64);
    let all = clock.len().next_multiple_of(4096);
    if place < all as u64 {
        // It is not of the program, and the same for all. What is left of its page is not told.
        let there = clock.get(place as usize..).unwrap_or_default();
        let size = bytes.len().min(all - place as usize);
        bytes[..size].fill(0);
        let known = size.min(there.len());
        bytes[..known].copy_from_slice(&there[..known]);
        return Ok(size as u64);
    }
    let mut done = 0;
    for (range, is_code) in pieces(process, at..end) {
        let part = &mut bytes[(range.start - at) as usize..(range.end - at) as usize];
        // What it has never used may not be there.
        if from.read(range.start, part).is_err() {
            part.fill(0);
        }
        if is_code {
            first(k, process, &range, part)?;
            for (&place, &(_, new)) in process.memory.code.breaks.range(range.clone()) {
                part[(place - range.start) as usize] = new;
            }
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
            change_code(k, number, &range, new)?;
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

fn change_code(k: &mut Kernel, number: u32, range: &Range<u64>, new: &[u8]) -> Result<(), Errno> {
    let mut old = vec![0; new.len()];
    let changes = |k: &Kernel, old: &mut [u8]| {
        let (from, process) = other(k, number)?;
        from.read(range.start, old)?;
        let mut before = old.to_vec();
        first(k, process, range, &mut before)?;
        Ok::<_, Errno>(before)
    };
    let mut before = changes(k, &mut old)?;
    let mut opened = false;
    for i in 0..new.len() {
        if new[i] != before[i] && old[i] != before[i] {
            open(k, number, range.start + i as u64)?;
            opened = true;
        }
    }
    if opened {
        before = changes(k, &mut old)?;
    }
    let (to, _) = other(k, number)?;
    let process = k.processes.get_mut(&number).ok_or(Errno::SRCH)?;
    let breaks = &mut process.memory.code.breaks;
    for (i, &wanted) in new.iter().enumerate() {
        let at = range.start + i as u64;
        // What this engine has there, which may be under one of these.
        let own = breaks.get(&at).map_or(old[i], |b| b.0);
        let real = if wanted == before[i] {
            breaks.remove(&at);
            own
        } else {
            breaks.insert(at, (own, wanted));
            // Where a call was there is already one, that is not for who looks.
            match (wanted, own) {
                (BREAK, BREAK) => OTHER_BREAK,
                _ => wanted,
            }
        };
        if real != old[i] {
            to.force(at, &[real])?;
        }
    }
    Ok(())
}

/// Undoes the change around a call, if `at` is in the middle of one: a jump that takes the place of
/// several instructions. Only the call is left changed, for it to be an exception.
fn open(k: &mut Kernel, number: u32, at: u64) -> Result<(), Errno> {
    /// The most that a jump may take the place of, before and after.
    const AROUND: u64 = 64;
    let (from, process) = other(k, number)?;
    if process.memory.code.is_plain || !process.memory.is_code(at) {
        return Ok(());
    }
    let start = (0..AROUND).map(|n| at.saturating_sub(AROUND - n));
    let start = start
        .filter(|&s| process.memory.allows(s, at - s + AROUND, false))
        .min();
    let start = start.unwrap_or(at & !4095);
    let mut end = at + AROUND;
    if !process.memory.allows(start, end - start, false) {
        end = (at & !4095) + 4096;
    }
    let range = start..end;
    let mut now = vec![0; (end - start) as usize];
    from.read(start, &mut now)?;
    let mut before = now.clone();
    first(k, process, &range, &mut before)?;
    let inside = |n: u64| (n - start) as usize;
    for place in (start..=at).rev() {
        let i = inside(place);
        let Some(&[0xe9, a, b, c, d]) = now.get(i..i + 5) else {
            continue;
        };
        if now[i..i + 5] == before[i..i + 5] {
            continue;
        }
        let far = i64::from(i32::from_le_bytes([a, b, c, d]));
        let to = (place + 5).wrapping_add_signed(far);
        if !process.memory.is_detour(to) {
            continue;
        }
        let mut code = [0; 256];
        let there = (4096 - to % 4096).min(256) as usize;
        from.read(to, &mut code[..there])?;
        let is_ours = |at| process.memory.is_detour(at);
        let Some((after, _)) = rewrite::way_out(&code[..there], to, is_ours) else {
            return Ok(());
        };
        if after <= at || after > end {
            // Where it goes back to is the start of another instruction.
            return Ok(());
        }
        let mut new = before[i..inside(after)].to_vec();
        let Some(call) = rewrite::call_in(&new, place) else {
            return Ok(());
        };
        let i = (call - place) as usize;
        new[i..i + 2].copy_from_slice(&[BREAK, 0x90]);
        from.force(place, &new)?;
        let process = k.processes.get_mut(&number).ok_or(Errno::SRCH)?;
        process.memory.code.calls.insert(call);
        process.memory.has_changed(&(place..after));
        return Ok(());
    }
    Ok(())
}

/// What something wrong that the program has done really was, when somebody may be looking.
pub enum Wrong {
    /// What it seems.
    As(Info),
    /// Nothing: it goes on.
    Nothing,
    /// A call.
    Call(u64),
}

/// Finds it out, and leaves the registers as they have to be.
pub fn explain(state: &mut State, mut info: Info) -> Wrong {
    const PC: usize = 16;
    const STEPPED: i32 = 2;
    let at = state.words[PC];
    match (info.signal, info.code) {
        (TRAP, STEPPED) => {
            let (is_detour, steps) = kernel(|k| {
                me(k, |p| {
                    let is_detour = p.memory.is_detour(at);
                    let thread = processes::split(p).0;
                    if info.value & 15 != 0
                        && let Some(traced) = &mut thread.traced
                    {
                        // One of the debug registers.
                        traced.debug[6] |= info.value;
                    }
                    (is_detour, super::steps(thread))
                })
            });
            let is_break = info.value & 15 != 0;
            if is_break {
                info.code = 4;
            } else if is_detour || !steps {
                crate::frame::set_step(state, steps);
                return Wrong::Nothing;
            }
            info.value = 0;
        }
        (TRAP, _) => {
            // It is told after the instruction.
            let place = at.wrapping_sub(1);
            let is_call = kernel(|k| {
                me(k, |p| {
                    let code = &p.memory.code;
                    code.calls.contains(&place) && !code.breaks.contains_key(&place)
                })
            });
            if is_call {
                state.words[PC] = place + 2;
                crate::frame::set_step(state, false);
                return Wrong::Call(state.words[13]);
            }
        }
        (11, 128) => {
            let is_break = kernel(|k| {
                me(k, |p| {
                    let found = p.memory.code.breaks.get(&at);
                    found.is_some_and(|b| b.1 == BREAK)
                })
            });
            if is_break {
                state.words[PC] += 1;
                (info.signal, info.code) = (TRAP, 128);
            }
        }
        _ => {}
    }
    Wrong::As(info)
}
