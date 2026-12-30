//! The system calls.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use crate::audit;
use crate::counters::Counters;
use crate::data::{Data, Pages};
use crate::errno::Errno;
use crate::facts::{self, physical_memory};
use crate::files::{self, CLOSE_ON_EXEC, Files, HERE, What, random};
use crate::filters::{self, Verdict};
use crate::folders::settle;
use crate::ipc::Segments;
use crate::kernel::{End, Kernel, Key};
use crate::locks::Locks;
use crate::memory::{Memory, PAGE, Rights};
use crate::net::Net;
use crate::pipe::{Common, Pipe, common};
use crate::poll::{Interests, List, Timer};
use crate::processes::{self, me};
use crate::queues::Queues;
use crate::rewrite::Codes;
use crate::shared::kernel;
use crate::signals::{Mask, Signals};
use crate::terminal;
use crate::thread::Block;
use crate::tree::{Device, Id, Kind, Limits, Node, ROOT, Tree, now};
use crate::usage::Usage;
use crate::users::{RUN, User, WRITE, right};
use crate::{Answer, frame, gpu, notify, quick, signals, trace, vulkan};

/// The last thing that Linux may let a program do without being root.
const LAST_CAPABILITY: u64 = 40;

/// Pieces of files smaller than this are copied, which is quicker.
pub use silobox_common::MAP_FROM;
/// The same for what the program is going to change, as each page would be copied on its own.
const COPY_UP_TO: u64 = 16 << 20;

/// Whether to tell every call on the standard error, to look for mistakes in this engine.
pub static TRACE: LazyLock<bool> = LazyLock::new(|| {
    let what = std::env::var_os("SILOBOX_TRACE");
    what.is_some_and(|v| v != "faults" && v != "memory")
});

/// The same for those that do not get memory. With `memory`, it is only this.
pub static MEMORY: LazyLock<bool> =
    LazyLock::new(|| std::env::var_os("SILOBOX_TRACE").is_some_and(|v| v == "memory"));

/// The same for what programs do wrong. With `faults`, it is only this.
pub static FAULTS: LazyLock<bool> =
    LazyLock::new(|| *TRACE || std::env::var_os("SILOBOX_TRACE").is_some_and(|v| v == "faults"));

/// Serves the system call in the registers of `block`.
pub unsafe extern "C" fn serve(block: *mut Block) {
    // SAFETY: only `thread::enter` calls here, with the block of this thread.
    let block = unsafe { &mut *block };
    loop {
        let (number, a) = block.registers.call();
        let is_narrow = frame::is_narrow(block);
        #[cfg(target_arch = "x86_64")]
        {
            block.called = number;
        }
        if trace::tells_start(number) {
            if block.look_later(Some(trace::BEFORE)) {
                return;
            }
            let state = block.state();
            if processes::deal_with_signals(block, state, Some(trace::BEFORE)) {
                continue;
            }
            return;
        }
        match filters::look(block, a) {
            Verdict::Go => {}
            Verdict::Done => return,
            Verdict::Answer(error) => {
                block
                    .registers
                    .set_answer(i64::from(-error.0).cast_unsigned());
                if trace::is_traced() && !block.look_later(None) {
                    let state = block.state();
                    processes::deal_with_signals(block, state, None);
                }
                return;
            }
        }
        if !is_narrow && let Some((answer, look)) = vulkan::serve(block) {
            block.registers.set_answer(answer);
            if look && processes::has_signals() && !block.look_later(None) {
                let state = block.state();
                processes::deal_with_signals(block, state, None);
            }
            return;
        }
        if !is_narrow && let Some(status) = gpu::serve(number, &a) {
            block.registers.set_answer(status);
            return;
        }
        #[cfg(target_os = "macos")]
        if number == 11 && block.registers.stack().wrapping_sub(a[0]) <= a[1] {
            // What the detour does last would write in the stack, which may be of another by then.
            block.registers.set_place(block.registers.place());
        }
        // rt_sigreturn: the registers are the ones of before, and nothing else is to be done.
        if frame::is_return(number, is_narrow) {
            let old = kernel(|k| {
                me(k, |p| {
                    let (thread, _, memory) = processes::split(p);
                    signals::leave(&mut thread.mask, memory, block.registers.stack(), number)
                })
            });
            match old {
                Ok((mut state, again)) => {
                    block.restore(&state);
                    let call = again.then(|| state.call());
                    let next = state.words[frame::PC];
                    // Others may have come during the handler, and the call would not see them.
                    if processes::has_signals() || trace::is_traced() {
                        if again {
                            let interrupted = i64::from(-Errno::INTR.0);
                            state.words[frame::ANSWER] = interrupted.cast_unsigned();
                        }
                        if !processes::deal_with_signals(block, state, call) {
                            return;
                        }
                    }
                    if again {
                        // The registers are the ones of the call.
                        block.registers.set_place(next);
                        if block.make_again() {
                            return;
                        }
                        block.go_back();
                        continue;
                    }
                }
                Err(_) => processes::finish(block, End::Signal(11)),
            }
            return;
        }
        if !is_narrow && audit::is_on() {
            audit::before(number, &a, block.registers.caller());
        }
        let answer = match is_narrow {
            true => frame::narrow_answer(block, number, a),
            false => match quick::serve(number, a) {
                Some(answer) => answer,
                None => answer(block, number, a),
            },
        };
        #[cfg(windows)]
        let answer = match answer {
            Err(Errno::ELSEWHERE) if is_narrow => {
                // The same four calls, and the place is in two halves.
                let place = a[3] & 0xffff_ffff | a[4] << 32;
                let number = match number {
                    3 => 0,
                    4 => 1,
                    180 => 17,
                    181 => 18,
                    _ => u64::MAX,
                };
                trace::requests::use_file(number, [a[0], a[1], a[2], place, 0, 0])
            }
            other => other,
        };
        let answer = match answer {
            Err(Errno::ELSEWHERE) => trace::requests::use_file(number, a),
            other => other,
        };
        if *TRACE || *MEMORY && matches!(answer, Err(Errno::NOMEM)) {
            {
                let (s, n) = clock_time(1).unwrap_or_default();
                // Those that take a path say which one.
                let path = match number {
                    2 | 4 | 6 | 21 | 80 | 83 | 85 | 87 | 89 => a[0],
                    257 | 262 | 263 | 267 | 269 | 332 | 437 | 439 => a[1],
                    _ => 0,
                };
                let path = kernel(|k| {
                    let process = k.processes.get(&processes::current())?;
                    process.memory.text(path).ok()
                });
                let line = format!(
                    "{}.{:06} {} [{number}] {a:x?} = {answer:x?} {}\n",
                    s % 1000,
                    n / 1000,
                    processes::current(),
                    path.unwrap_or_default()
                );
                // At once, for those of several processes not to be mixed.
                let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
            }
        }
        // Those of 32 bits are told where they are changed for these.
        if !is_narrow && audit::is_on() {
            audit::served(
                number,
                &a,
                answer.err().map(|e| e.0),
                block.registers.caller(),
            );
        }
        if block.is_set() {
            return;
        }
        if answer == Err(Errno::PIPE) {
            processes::own_mistake(signals::PIPE);
        }
        // More than the limit for the size of files.
        if answer == Err(Errno::TOO_LONG) {
            processes::own_mistake(signals::TOO_LONG);
        }
        // After `execve` there is a new program, which finds nothing there.
        block.registers.set_answer(match answer {
            Ok(value) => value,
            Err(Errno::PIPE_QUIET) => i64::from(-Errno::PIPE.0).cast_unsigned(),
            Err(Errno::TOO_LONG) => i64::from(-Errno::FBIG.0).cast_unsigned(),
            Err(error) => i64::from(-error.0).cast_unsigned(),
        });
        if processes::has_signals() || trace::is_traced() {
            let call = (answer == Err(Errno::INTR)).then_some(number);
            if block.look_later(call) {
                return;
            }
            let state = block.state();
            if processes::deal_with_signals(block, state, call) {
                continue;
            }
        }
        return;
    }
}

/// Whether a call to `mmap` asks for a lot of memory without expecting to use it all.
fn is_for_later(a: &[u64; 6]) -> bool {
    /// `PRIVATE` and `ANONYMOUS`, among them and `SHARED`.
    const WANTED: (u64, u64) = (0x22, 0x23);
    const NO_RESERVE: u64 = 0x4000;
    // So much that Linux would also give it without having it.
    let least = if a[3] & NO_RESERVE != 0 {
        64 << 20
    } else {
        1 << 30
    };
    a[1] >= least && a[2] & 7 == 3 && a[3] & WANTED.1 == WANTED.0
}

/// Makes a call for the program, as if it had made it.
#[cfg_attr(target_os = "macos", expect(dead_code, reason = "only for Windows"))]
pub fn ask(block: &mut Block, number: u64, a: [u64; 6]) -> Answer {
    answer(block, number, a)
}

// Apart, for what it needs in the stack not to be a cost for the quick ones.
#[inline(never)]
fn answer(block: &mut Block, number: u64, a: [u64; 6]) -> Answer {
    if number == 9 && is_for_later(&a) {
        processes::be_watched();
    }
    match number {
        60 => {
            processes::end_thread(block, a[0] as u8);
            Ok(0)
        }
        // exit_group
        231 => {
            processes::finish(block, End::Code(a[0] as u8));
            Ok(0)
        }
        56..=58 | 435 => processes::fork(block, number, a),
        // ptrace, what waits for files by itself, and the memory of others.
        101 | 206..=210 | 310 | 311 if kernel(|k| k.is_tight) => Err(Errno::PERM),
        59 | 322 => processes::exec_call(block, number, a),
        // set_robust_list
        273 => {
            let is_narrow = frame::is_narrow(block);
            let locks = crate::futex::Locks::new(a[0], a[1], is_narrow)?;
            kernel(|k| me(k, |p| processes::split(p).0.locks = Some(locks)));
            Ok(0)
        }
        // get_robust_list
        274 => kernel(|k| {
            let is_narrow = frame::is_narrow(block);
            me(k, |p| {
                let own = processes::split(p).0.locks;
                let locks = match a[0] as u32 {
                    0 => own,
                    thread => p.threads.get(&thread).ok_or(Errno::SRCH)?.locks,
                };
                let size = if is_narrow { 4 } else { 8 };
                let at = locks.map_or(0, |l| l.at);
                p.memory
                    .put(a[2], &(3 * size as u64).to_le_bytes()[..size])?;
                p.memory.put(a[1], &at.to_le_bytes()[..size])
            })
        })
        .map(|()| 0),
        131 => kernel(|k| {
            me(k, |p| {
                let (thread, _, memory) = processes::split(p);
                let stack = block.registers.stack();
                thread.mask.change_stack(memory, a[0], a[1], stack)?;
                if a[0] != 0 && thread.mask.has_stack() {
                    memory.watch_stack(stack);
                }
                Ok(())
            })
        })
        .map(|()| 0),
        158 => arch_prctl(block, a),
        // sched_yield
        24 => {
            std::thread::yield_now();
            Ok(0)
        }
        16 if a[1] >> 8 & 0xff == 0x47 && is_graphics(a[0]) => gpu::control(a[1], a[2]),
        35 => sleep(0, 0, a[0], a[1]),
        230 => sleep(a[0], a[1], a[2], a[3]),
        _ => {
            if let Some(answer) = processes::serve(number, a) {
                return answer;
            }
            let (until, late) = match number {
                // poll, in milliseconds, or for as long as it takes.
                7 if a[2] as i32 >= 0 => {
                    let time = Duration::from_millis(u64::from(a[2] as u32));
                    (Some(Instant::now() + time), Ok(0))
                }
                232 | 281 if a[3] as i32 >= 0 => {
                    let time = Duration::from_millis(u64::from(a[3] as u32));
                    (Some(Instant::now() + time), Ok(0))
                }
                220 if a[3] != 0 => (Some(Instant::now() + time_at(a[3])?), Err(Errno::AGAIN)),
                // Until a time of the clock.
                242 | 243 if a[4] != 0 => {
                    let (seconds, rest) = clock_time(0)?;
                    let passed = Duration::new(seconds.cast_unsigned(), rest);
                    let left = time_at(a[4])?.saturating_sub(passed);
                    (Some(Instant::now() + left), Err(Errno::TIMEDOUT))
                }
                271 if a[2] != 0 => (Some(Instant::now() + time_at(a[2])?), Ok(0)),
                441 if a[3] != 0 => (Some(Instant::now() + time_at(a[3])?), Ok(0)),
                208 | 333 if a[4] != 0 => (Some(Instant::now() + time_at(a[4])?), Ok(0)),
                270 if a[4] != 0 => (Some(Instant::now() + time_at(a[4])?), Ok(0)),
                23 if a[4] != 0 => {
                    let (seconds, rest) = pair_at(a[4])?;
                    let time = Duration::from_secs(seconds.min(1 << 32))
                        + Duration::from_micros(rest.min(1 << 32));
                    (Some(Instant::now() + time), Ok(0))
                }
                _ => (None, Ok(0)),
            };
            let mask = match number {
                271 => a[3],
                281 | 441 => a[4],
                270 if a[5] != 0 => pair_at(a[5])?.0,
                _ => 0,
            };
            let suspended = processes::suspend_signals(mask)?;
            let last = Cell::new(None);
            let written = Cell::new(0);
            let call = |k: &mut Kernel, keep: bool| {
                let Some(process) = k.processes.get_mut(&processes::current()) else {
                    return Err(Errno::SRCH);
                };
                let Some(thread) = process.threads.get_mut(&processes::thread()) else {
                    return Err(Errno::SRCH);
                };
                process.files.place = (process.group, process.session);
                process.files.waits.signals = process.signals.pending(&thread.mask);
                let mut call = Call {
                    memory: &mut process.memory,
                    files: &mut process.files,
                    tree: &mut k.tree,
                    net: &mut k.net,
                    segments: &mut k.segments,
                    counters: &mut k.counters,
                    queues: &mut k.queues,
                    lists: &mut k.lists,
                    codes: &mut k.codes,
                    signals: &mut process.signals,
                    mask: &mut thread.mask,
                    locks: &mut k.locks,
                    user: &mut process.user,
                    name: &mut thread.name,
                    usage: &process.usage,
                    written: &written,
                };
                let answer = if keep {
                    call.serve(number, a)
                } else {
                    call.select(a[0], [a[1], a[2], a[3]], false)
                };
                last.set(process.files.must_last.take());
                let waits = std::mem::take(&mut process.files.waits);
                (thread.waits, thread.until, thread.limit) = (waits.keys, waits.until, waits.limit);
                let released = std::mem::take(&mut process.files.released);
                if !released.is_empty()
                    && let Some(key) = k.unlock(released)
                {
                    me(k, |p| p.files.wakes.push(key));
                }
                answer
            };
            let call = |k: &mut Kernel, keep: bool| {
                processes::set_user(k);
                let answer = k.retry(|k| call(k, keep));
                k.tree.root = ROOT;
                answer
            };
            let mut answer = processes::wait(until, late, |k| call(k, true));
            if answer == Ok(0) && matches!(number, 23 | 270) {
                // Too late: the lists have to say that nothing is ready.
                answer = kernel(|k| call(k, false));
            }
            if answer.is_err() && written.get() > 0 {
                // A signal has come, or there is nobody any more, when a part had already gone.
                answer = Ok(written.get());
            }
            if answer == Err(Errno::AGAIN) && number == 42 {
                // It was too late for SO_SNDTIMEO, but it goes on.
                let what = kernel(|k| me(k, |p| p.files.what(a[0])));
                if matches!(what, Ok(What::Socket(s)) if !s.borrow().is_local()) {
                    answer = Err(Errno::INPROGRESS);
                }
            }
            if answer == Err(Errno::INTR) && number == 72 {
                kernel(|k| k.locks.stop_waiting(processes::current()));
            }
            if answer == Err(Errno::INTR) && matches!(number, 2 | 257 | 437) {
                kernel(|k| {
                    me(k, |p| p.files.stop_opening());
                });
            }
            if let Some(id) = last.take() {
                // Opened with `O_SYNC` or `O_DSYNC`.
                settle(|k| k.tree.sync(id))?;
            }
            if suspended && answer != Err(Errno::INTR) {
                processes::resume_signals();
            }
            answer
        }
    }
}

/// Writes in a pipe some buffers, waiting for room as many times as needed if it can wait. What has
/// gone is in `written` until then.
fn write_all<'a>(
    files: &mut Files,
    tree: &mut Tree,
    written: &Cell<u64>,
    descriptor: u64,
    pipe: &Common<Pipe>,
    buffers: impl Iterator<Item = &'a [u8]>,
) -> Answer {
    let waits = files.flags(descriptor)? & files::NO_WAIT == 0;
    let mut start = 0;
    for bytes in buffers {
        let end = start + bytes.len() as u64;
        while written.get() < end || start == end && start == 0 {
            let rest = &bytes[(written.get() - start) as usize..];
            let part = match files.write(tree, descriptor, rest, None) {
                Err(Errno::AGAIN) if written.get() > 0 => return Ok(written.take()),
                other => other?,
            };
            written.set(written.get() + part);
            if (part as usize) < rest.len() {
                if !waits {
                    return Ok(written.take());
                }
                files.waits.keys.push(crate::pipe::key(pipe));
                return Err(Errno::WAIT);
            }
            if rest.is_empty() {
                break;
            }
        }
        start = end;
    }
    Ok(written.take())
}

/// Fails if there is something else in `flags`.
pub fn only(flags: u64, can: u32) -> Result<(), Errno> {
    match flags as u32 & !can {
        0 => Ok(()),
        _ => Err(Errno::INVAL),
    }
}

/// Whether a descriptor is of `/dev/dxg`.
fn is_graphics(descriptor: u64) -> bool {
    kernel(|k| {
        let file = me(k, |p| p.files.what(descriptor));
        let Ok(files::What::Node(id)) = file else {
            return false;
        };
        matches!(k.tree.node(id).kind, Kind::Device(Device::Graphics))
    })
}

/// Puts a part of a file in memory: where, how much of it, and with which rights.
fn map_file(
    memory: &mut Memory,
    codes: &mut Codes,
    contents: &Data,
    (at, size, rights): (Option<u64>, u64, Rights),
    from: (&Rc<Pages>, u64),
) -> Answer {
    if rights.executes() {
        codes.look_in(contents, from.1);
    }
    let done = memory.map_file(at, size, rights, from, codes);
    codes.look_anywhere();
    done
}

/// Two numbers of the program.
pub fn pair_at(address: u64) -> Result<(u64, u64), Errno> {
    kernel(|k| {
        me(k, |p| {
            Ok((p.memory.number(address)?, p.memory.number(address + 8)?))
        })
    })
}

/// A number of the program.
pub fn number_at(address: u64) -> Result<u64, Errno> {
    kernel(|k| me(k, |p| p.memory.number(address)))
}

/// The time in a structure of the program.
pub fn time_at(address: u64) -> Result<Duration, Errno> {
    let (seconds, nanoseconds) = pair_at(address)?;
    if seconds > i64::MAX as u64 || nanoseconds >= 1_000_000_000 {
        return Err(Errno::INVAL);
    }
    // More than a century is for ever.
    Ok(Duration::new(seconds.min(1 << 32), nanoseconds as u32))
}

fn arch_prctl(block: &mut Block, a: [u64; 6]) -> Answer {
    match a[0] {
        0x1002 if a[1] >> 47 == 0 => {
            block.set_pointer(a[1]);
            Ok(0)
        }
        0x1001 if a[1] >> 47 == 0 => {
            crate::thread::set_other_pointer(a[1]);
            kernel(|k| {
                me(k, |p| p.memory.has_libraries());
            });
            crate::processes::be_watched();
            Ok(0)
        }
        0x1001 | 0x1002 => Err(Errno::PERM),
        0x1004 => {
            let pointer = crate::thread::other_pointer();
            kernel(|k| me(k, |p| p.memory.put(a[1], &pointer.to_le_bytes()))).map(|()| 0)
        }
        0x1003 => {
            let pointer = block.pointer();
            kernel(|k| me(k, |p| p.memory.put(a[1], &pointer.to_le_bytes()))).map(|()| 0)
        }
        _ => Err(Errno::INVAL),
    }
}

fn sleep(clock: u64, flags: u64, address: u64, left: u64) -> Answer {
    // Not the one of this thread, which would never come.
    if !matches!(clock, 0..=2 | 7..=9 | 11) {
        return Err(Errno::INVAL);
    }
    let mut time = time_at(address)?;
    if flags & 1 != 0 {
        let (seconds, nanoseconds) = clock_time(clock)?;
        time = time.saturating_sub(Duration::new(seconds.cast_unsigned(), nanoseconds));
    }
    let start = Instant::now();
    let answer = processes::sleep(time);
    if answer == Err(Errno::INTR) && flags & 1 == 0 && left != 0 {
        let rest = time.saturating_sub(start.elapsed());
        let rest = (rest.as_secs().cast_signed(), rest.subsec_nanos());
        let rest = Structure::default().time(rest).0;
        kernel(|k| me(k, |p| p.memory.put(left, &rest)))?;
    }
    answer
}

/// What a clock says, in seconds and nanoseconds.
pub fn clock_time(clock: u64) -> Result<(i64, u32), Errno> {
    match clock {
        // The time of day, also the coarse one and the one of the calendar.
        0 | 5 | 8 | 11 => Ok(now()),
        // The one of the processor that this thread has had.
        2 | 3 => {
            let spent = crate::usage::of_thread().all();
            Ok((spent.as_secs().cast_signed(), spent.subsec_nanos()))
        }
        // Time since the start, in all its kinds.
        1 | 4 | 6 | 7 | 9 => Ok(facts::running()),
        _ => Err(Errno::INVAL),
    }
}

/// Writes a structure of numbers of several sizes.
#[derive(Default)]
pub struct Structure(pub Vec<u8>);

impl Structure {
    /// Adds a number.
    pub fn u16(mut self, value: u16) -> Self {
        self.0.extend(value.to_le_bytes());
        self
    }
    /// Adds a number.
    pub fn u32(mut self, value: u32) -> Self {
        self.0.extend(value.to_le_bytes());
        self
    }
    /// Adds a number.
    pub fn u64(mut self, value: u64) -> Self {
        self.0.extend(value.to_le_bytes());
        self
    }
    pub fn time(self, (seconds, nanoseconds): (i64, u32)) -> Self {
        self.u64(seconds.cast_unsigned())
            .u64(u64::from(nanoseconds))
    }
    /// Adds bytes.
    pub fn bytes(mut self, bytes: &[u8]) -> Self {
        self.0.extend(bytes);
        self
    }
    /// Makes it have this size, with zeros.
    pub fn zeros(mut self, size: usize) -> Self {
        self.0.resize(size, 0);
        self
    }
}

/// The number of a device, with the low part of the second one where it always was.
fn device_number((major, minor): (u32, u32)) -> u64 {
    u64::from(minor & 0xff | major << 8 | (minor & !0xff) << 12)
}

/// What `stat` and `statx` tell.
struct Facts {
    /// What it is in: 1, the container; from there on, its folders.
    mount: u64,
    /// The number of that in `mountinfo`, and whether it is its first directory.
    top: (u64, bool),
    number: u64,
    names: u64,
    mode: u32,
    user: u32,
    group: u32,
    device: (u32, u32),
    size: u64,
    read: (i64, u32),
    changed: (i64, u32),
}

impl Facts {
    fn of(tree: &Tree, id: Id) -> Self {
        let node = tree.node(id);
        Self {
            mount: u64::from(tree.mount_of(id)) + 1,
            top: crate::proc::top(tree, id),
            number: node.number,
            names: u64::from(node.names - node.held + tree.names_elsewhere(id)),
            mode: node.type_bits() | node.mode,
            user: node.user,
            group: node.group,
            device: match node.kind {
                Kind::Device(device) => device.numbers(),
                _ => (0, 0),
            },
            size: match &node.kind {
                Kind::File(_) if node.live.is_some() => 0,
                Kind::File(contents) => contents.size(),
                Kind::Link(target) => silobox_common::encode(target).len() as u64,
                Kind::Directory(..) => PAGE,
                Kind::Device(_) | Kind::Socket | Kind::Fifo(_) => 0,
            },
            read: node.read.unwrap_or(node.changed),
            changed: node.changed,
        }
    }

    /// Of the standard ones, which look like pipes.
    fn standard() -> Self {
        Self {
            mount: 1,
            top: (100, false),
            number: 0,
            names: 1,
            mode: 0o010_600,
            user: 0,
            group: 0,
            device: (0, 0),
            size: 0,
            read: now(),
            changed: now(),
        }
    }

    /// `struct stat`, which each kind of processor has in its own way.
    #[cfg(target_arch = "aarch64")]
    fn stat(&self) -> Vec<u8> {
        Structure::default()
            .u64(self.mount)
            .u64(self.number)
            .u32(self.mode)
            .u32(self.names as u32)
            .u32(self.user)
            .u32(self.group)
            .u64(device_number(self.device))
            .u64(0)
            .u64(self.size)
            .u64(PAGE)
            .u64(self.size.div_ceil(512))
            .time(self.read)
            .time(self.changed)
            .time(self.changed)
            .zeros(128)
            .0
    }

    #[cfg(target_arch = "x86_64")]
    fn stat(&self) -> Vec<u8> {
        Structure::default()
            .u64(self.mount)
            .u64(self.number)
            .u64(self.names)
            .u32(self.mode)
            .u32(self.user)
            .u32(self.group)
            .u32(0)
            .u64(device_number(self.device))
            .u64(self.size)
            .u64(PAGE)
            .u64(self.size.div_ceil(512))
            .time(self.read)
            .time(self.changed)
            .time(self.changed)
            .zeros(144)
            .0
    }

    fn statx(&self, wanted: u32) -> Vec<u8> {
        /// To say in what it is mounted, that few want.
        const MOUNT: u32 = 0x1000;
        // Whether something is mounted there, or would be when somebody looks. The second is never so.
        let (there, may) = (u64::from(self.top.1) << 13, 0x3000);
        let mut out = Structure::default()
            .u32(0x7ff | wanted & MOUNT)
            .u32(PAGE as u32)
            .u64(there)
            .u32(self.names as u32)
            .u32(self.user)
            .u32(self.group)
            .u16(self.mode as u16)
            .u16(0)
            .u64(self.number)
            .u64(self.size)
            .u64(self.size.div_ceil(512))
            .u64(may);
        for time in [self.read, self.changed, self.changed, self.changed] {
            out = out.time(time);
        }
        out.u32(self.device.0)
            .u32(self.device.1)
            .u32(0)
            .u32(self.mount as u32)
            .u64(self.top.0)
            .zeros(256)
            .0
    }
}

/// What most calls need of the state of the container.
pub struct Call<'a> {
    /// Memory of the program.
    pub memory: &'a mut Memory,
    /// What it has open.
    pub files: &'a mut Files,
    /// The files of the container.
    pub tree: &'a mut Tree,
    /// Its network.
    pub net: &'a mut Net,
    /// Memory shared by number.
    pub segments: &'a mut Segments,
    /// Counters and messages by number.
    pub counters: &'a mut Counters,
    /// Messages by name.
    pub queues: &'a mut Queues,
    /// Which lists of open files depend on what.
    pub lists: &'a mut Interests,
    codes: &'a mut Codes,
    /// What it does with signals.
    pub signals: &'a mut Signals,
    /// The same, for this thread.
    pub mask: &'a mut Mask,
    /// Locks on files.
    pub locks: &'a mut Locks,
    /// Who it runs as.
    pub user: &'a mut User,
    /// The name of this thread.
    name: &'a mut Option<String>,
    /// How much of what it has to write has gone, while it waits for room for the rest.
    pub written: &'a Cell<u64>,
    usage: &'a Usage,
}

impl Call<'_> {
    /// Where a path starts, for calls that take a descriptor with it.
    fn from(&self, descriptor: u64, path: &str) -> Result<Id, Errno> {
        if descriptor as i32 == HERE as i32 || path.starts_with('/') {
            Ok(self.files.current)
        } else {
            self.files.node_there(descriptor).map_err(|e| match e {
                Errno::INVAL => Errno::NOTDIR,
                other => other,
            })
        }
    }

    /// What a path of the program leads to, from the directory of a descriptor.
    pub fn find(&self, descriptor: u64, path: u64, follow: bool) -> Result<Id, Errno> {
        let path = self.memory.text(path)?;
        self.tree.find(self.from(descriptor, &path)?, &path, follow)
    }

    /// Whether a call is about the descriptor itself, as it can be with an empty path.
    fn is_itself(&self, path: u64, flags: u64) -> Result<bool, Errno> {
        const EMPTY: u64 = 0x1000;
        Ok(flags & EMPTY != 0 && (path == 0 || self.memory.text(path)?.is_empty()))
    }

    /// The same as `find`, with the flags that several calls have.
    fn find_with(&self, descriptor: u64, path: u64, flags: u64) -> Result<Id, Errno> {
        if self.is_itself(path, flags)? {
            if descriptor as i32 == HERE as i32 {
                return Ok(self.files.current);
            }
            return self.files.node_there(descriptor);
        }
        const NO_FOLLOW: u64 = 0x100;
        self.find(descriptor, path, flags & NO_FOLLOW == 0)
    }

    fn facts(&self, descriptor: u64, path: u64, flags: u64) -> Result<Facts, Errno> {
        if self.is_itself(path, flags)? {
            if descriptor as i32 == HERE as i32 {
                return Ok(Facts::of(self.tree, self.files.current));
            }
            let what = self.files.what_there(descriptor)?;
            if let Some(id) = self.node_behind(&what) {
                return Ok(Facts::of(self.tree, id));
            }
            return Ok(match what {
                What::Master(_) => Facts {
                    mode: 0o020_666,
                    device: Device::Multiplexer.numbers(),
                    ..Facts::standard()
                },
                What::Socket(socket) => Facts {
                    mode: 0o140_777,
                    number: crate::proc::number(crate::pipe::key(&socket)) as u64,
                    ..Facts::standard()
                },
                What::Reader(pipe) | What::Writer(pipe) | What::Both(pipe) => Facts {
                    number: crate::proc::number(crate::pipe::key(&pipe)) as u64,
                    ..Facts::standard()
                },
                _ => Facts::standard(),
            });
        }
        let id = self.find_with(descriptor, path, flags)?;
        Ok(Facts::of(self.tree, id))
    }

    /// What has a name of what is open: also a device, or a pipe that has one.
    fn node_behind(&self, what: &What) -> Option<Id> {
        match what {
            What::Node(id) | What::Text(id, _) => Some(*id),
            What::Terminal(terminal) => Some(terminal::node(terminal)),
            What::Usb(opened) => Some(opened.borrow().node),
            What::Reports(reader) => Some(reader.borrow().node),
            What::Reader(pipe) | What::Writer(pipe) | What::Both(pipe) => {
                let is_it = |id: &Id| match &self.tree.node(*id).kind {
                    Kind::Fifo(there) => Rc::ptr_eq(there, pipe),
                    _ => false,
                };
                pipe.borrow().node.filter(is_it)
            }
            _ => None,
        }
    }

    /// The same for a number, to change who can use it or its times.
    fn to_change(&self, descriptor: u64) -> Result<Id, Errno> {
        let what = self.files.what(descriptor)?;
        self.node_behind(&what).ok_or(Errno::INVAL)
    }

    fn open(&mut self, from: u64, path: u64, flags: u64, mode: u64) -> Answer {
        let path = self.memory.text(path)?;
        let from = self.from(from, &path)?;
        self.files
            .open(self.tree, from, &path, flags as u32, mode as u32)
    }

    /// `openat2`: the same, with what the path cannot do.
    fn open_with(&mut self, from: u64, path: u64, how: u64, size: u64) -> Answer {
        /// The flags that `openat` has.
        const FLAGS: u64 = 0o37_777_703;
        const MAKES: u64 = 0o20_000_100;
        const NO_MOUNTS: u64 = 1;
        const NO_LIVE_LINKS: u64 = 2;
        const NO_LINKS: u64 = 4;
        const BENEATH: u64 = 8;
        const IN_ROOT: u64 = 0x10;
        /// Only if nothing has to be waited for, which programs then try without this.
        const IN_MEMORY: u64 = 0x20;
        if size < 24 {
            return Err(Errno::INVAL);
        }
        if size > 4096
            || self
                .memory
                .read(how + 24, size - 24)?
                .iter()
                .any(|&b| b != 0)
        {
            return Err(Errno::TOOBIG);
        }
        let [flags, mode, resolve] = [0, 8, 16].map(|at| self.memory.number(how + at));
        let (flags, mode, resolve) = (flags?, mode?, resolve?);
        let makes = flags & MAKES != 0;
        let is_wrong = flags & !FLAGS != 0
            || resolve & !0x3f != 0
            || resolve & (BENEATH | IN_ROOT) == BENEATH | IN_ROOT
            || mode & !0o7777 != 0
            || mode != 0 && !makes;
        if is_wrong {
            return Err(Errno::INVAL);
        }
        if resolve & IN_MEMORY != 0 {
            return Err(Errno::AGAIN);
        }
        let start = self.from(from, "")?;
        self.tree.limits.set(Limits {
            top: (resolve & (BENEATH | IN_ROOT) != 0).then_some(start),
            is_root: resolve & IN_ROOT != 0,
            no_links: resolve & NO_LINKS != 0,
            no_live_links: resolve & (NO_LINKS | NO_LIVE_LINKS) != 0,
            only_in: (resolve & NO_MOUNTS != 0).then(|| self.tree.mount_of(start)),
        });
        let answer = self.open(from, path, flags, mode);
        self.tree.limits.set(Limits::default());
        answer
    }

    fn make(&mut self, from: u64, path: u64, kind: Option<Kind>, mode: u64) -> Answer {
        let path = self.memory.text(path)?;
        let from = self.from(from, &path)?;
        let (directory, name) = match self.tree.place(from, &path) {
            // `.` or `..`
            Err(Errno::INVAL) => {
                self.tree.find(from, &path, true)?;
                return Err(Errno::EXIST);
            }
            other => other?,
        };
        if self.tree.entries(directory)?.contains_key(name) {
            return Err(Errno::EXIST);
        }
        let kind = kind.unwrap_or_else(|| self.tree.directory(directory));
        let mode = match kind {
            Kind::Link(_) => 0o777,
            _ => mode as u32 & 0o7777 & !self.files.mask,
        };
        self.tree.add(directory, name, Node::new(kind, mode))?;
        Ok(0)
    }

    fn unlink(&mut self, from: u64, path: u64, directory_wanted: bool) -> Answer {
        let path = self.memory.text(path)?;
        let from = self.from(from, &path)?;
        let (directory, name) = self.tree.place(from, &path)?;
        self.tree.remove(directory, name, directory_wanted)?;
        Ok(0)
    }

    fn link(&mut self, old: (u64, u64), new: (u64, u64), flags: u64) -> Answer {
        only(flags, 0x1400)?;
        let id = if self.is_itself(old.1, flags)? {
            self.files.node_there(old.0)?
        } else {
            self.find(old.0, old.1, flags & 0x400 != 0)?
        };
        if matches!(self.tree.node(id).kind, Kind::Directory(..)) {
            return Err(Errno::PERM);
        }
        let path = self.memory.text(new.1)?;
        let from = self.from(new.0, &path)?;
        let (directory, name) = self.tree.place(from, &path)?;
        if self.tree.entries(directory)?.contains_key(name) {
            return Err(Errno::EXIST);
        }
        self.tree.allow(directory, WRITE | RUN)?;
        // What cannot be changed is as if it was in another disk.
        if self.tree.is_closed(id) {
            return Err(Errno::XDEV);
        }
        self.tree.name_there(directory, name, id)?;
        self.tree.name(directory, name, id)?;
        self.tree.tell_names(id);
        self.tree.tell_entry(directory, name, id, notify::CREATE);
        Ok(0)
    }

    fn rename(&mut self, old: (u64, u64), new: (u64, u64), flags: u64) -> Answer {
        let (a, b) = (self.memory.text(old.1)?, self.memory.text(new.1)?);
        let from = self.tree.place(self.from(old.0, &a)?, &a)?;
        let to = self.tree.place(self.from(new.0, &b)?, &b)?;
        match flags {
            0 => {}
            // Only if there is nothing.
            1 if self.tree.entries(to.0)?.contains_key(to.1) => return Err(Errno::EXIST),
            1 => {}
            2 => return self.tree.exchange(from, to).map(|()| 0),
            _ => return Err(Errno::INVAL),
        }
        self.tree.rename(from, to)?;
        Ok(0)
    }

    fn read_link(&mut self, from: u64, path: u64, to: u64, size: u64) -> Answer {
        if size as i32 <= 0 {
            return Err(Errno::INVAL);
        }
        // With no path it is about the link that has been opened.
        let is_itself = from as i32 != HERE as i32 && self.is_itself(path, 0x1000)?;
        let id = if is_itself {
            self.files.node_there(from).map_err(|_| Errno::NOENT)?
        } else {
            self.find(from, path, false)?
        };
        let Kind::Link(target) = &self.tree.node(id).kind else {
            return Err(if is_itself {
                Errno::NOENT
            } else {
                Errno::INVAL
            });
        };
        let target = silobox_common::encode(target);
        let size = size.min(target.len() as u64);
        self.memory.put(to, &target[..size as usize])?;
        Ok(size)
    }

    fn change_owner(&mut self, id: Id, user: u64, group: u64) -> Answer {
        if let Some(caller) = &self.tree.user {
            let node = self.tree.node(id);
            let same = |new: u64, old: u32| new as u32 == u32::MAX || new as u32 == old;
            let own_group =
                |g: u64| g as u32 == caller.effective.1 || caller.groups.contains(&(g as u32));
            let may = node.user == caller.effective.0
                && same(user, node.user)
                && (same(group, node.group) || own_group(group));
            if !may && !caller.has(right::OWNERS) {
                return Err(Errno::PERM);
            }
        }
        self.tree.may_change(id)?;
        self.tree.gives_nothing(id)?;
        let node = self.tree.node_mut(id);
        for (place, value) in [(&mut node.user, user), (&mut node.group, group)] {
            // All ones: leave it as it is.
            if value as u32 != u32::MAX {
                *place = value as u32;
            }
        }
        // It does not run as its owner any more.
        if matches!(node.kind, Kind::File(_)) {
            node.mode &= if node.mode & 0o10 != 0 {
                !0o6000
            } else {
                !0o4000
            };
        }
        self.tree.restyled(id);
        self.tree.tell(id, notify::ATTRIBUTES);
        Ok(0)
    }

    /// Reads or writes a list of buffers.
    pub fn vector(
        &mut self,
        list: u64,
        count: u64,
        mut one: impl FnMut(&mut Self, u64, u64) -> Answer,
    ) -> Answer {
        if count > 1024 {
            return Err(Errno::INVAL);
        }
        for i in 0..count {
            if self.memory.number(list + i * 16 + 8)? > i64::MAX as u64 {
                return Err(Errno::INVAL);
            }
        }
        let mut done = 0;
        for i in 0..count {
            let address = self.memory.number(list + i * 16)?;
            let size = self.memory.number(list + i * 16 + 8)?;
            if size == 0 {
                continue;
            }
            match one(self, address, size) {
                Ok(part) => {
                    done += part;
                    if part < size {
                        break;
                    }
                }
                Err(error) if done == 0 => return Err(error),
                Err(_) => break,
            }
        }
        Ok(done)
    }

    /// `ioctl`.
    fn device_control(&mut self, a: [u64; 6]) -> Answer {
        let what = self.files.what(a[0])?;
        match a[1] as u32 {
            // FIONBIO
            0x5421 => {
                let value = self.memory.read(a[2], 4)?.iter().any(|&b| b != 0);
                let flags = self.files.flags(a[0])? & !files::NO_WAIT;
                let new = if value { files::NO_WAIT } else { 0 };
                self.files.set_flags(a[0], flags | new).map(|()| 0)
            }
            // FIOASYNC. Nobody gets SIGIO, as with F_SETOWN: those who ask for it here wait for
            // the descriptor too.
            0x5452 => Ok(0),
            // FIONREAD
            0x541b => {
                let size = match what {
                    What::Reader(pipe) | What::Writer(pipe) | What::Both(pipe) => {
                        pipe.borrow().next_size()
                    }
                    What::Socket(socket) => socket.borrow().next_size(),
                    What::Notifier(notifier) => notifier.borrow().size(),
                    other => return self.control_terminal(&other, 0x541b, a[2]),
                };
                self.put(a[2], &(size as u32).to_le_bytes())
            }
            // FIOCLEX, FIONCLEX
            0x5451 => self.files.set_close_on_exec(a[0], true).map(|()| 0),
            0x5450 => self.files.set_close_on_exec(a[0], false).map(|()| 0),
            request if let What::Usb(opened) = &what => self.control_usb(opened, request, a[2]),
            request if let What::Reports(reader) = &what => {
                self.control_reports(reader, request, a[2])
            }
            // NS_GET_USERNS, NS_GET_PARENT, NS_GET_NSTYPE, NS_GET_OWNER_UID
            request @ 0xb701..=0xb704
                if let What::Node(id) = &what
                    && let Some(at) = self.tree.spaces.iter().position(|s| s == id) =>
            {
                const KINDS: [u64; 9] = [
                    0x0800_0000,
                    0x0400_0000,
                    0x2000_0000,
                    0x1000_0000,
                    0x0200_0000,
                    0x2_0000,
                    0x4000_0000,
                    0x80,
                    0x2_0000,
                ];
                match request {
                    // That of users is of one that is not seen from here.
                    0xb701 if at == crate::proc::OF_USERS => Err(Errno::PERM),
                    0xb701 => {
                        let users = self.tree.spaces[crate::proc::OF_USERS];
                        // Closing it lets it go.
                        self.tree.hold(users);
                        self.files.add(What::Node(users), 0, CLOSE_ON_EXEC)
                    }
                    0xb702 if matches!(at, 2 | crate::proc::OF_USERS) => Err(Errno::PERM),
                    0xb703 => Ok(KINDS[at.min(8)]),
                    0xb704 if at == crate::proc::OF_USERS => self.put(a[2], &[0; 4]),
                    _ => Err(Errno::INVAL),
                }
            }
            request if matches!(what, What::Socket(_)) => self.control_socket(request, a[2]),
            request => self.control_terminal(&what, request, a[2]),
        }
    }

    /// Reads the signals that have come, from `signalfd`.
    fn read_signals(&mut self, wanted: u64, descriptor: u64, to: u64, size: u64) -> Answer {
        if size < 128 {
            return Err(Errno::INVAL);
        }
        let Some(signal) = self.signals.take(self.mask, wanted) else {
            if self.files.flags(descriptor)? & files::NO_WAIT != 0 {
                return Err(Errno::AGAIN);
            }
            self.files.waits.keys.push(Key::Signal);
            return Err(Errno::WAIT);
        };
        let info = self.signals.cause(signal);
        let out = Structure::default()
            .u32(signal)
            .u32(0)
            .u32(info.code.cast_unsigned())
            .u64(info.address)
            .zeros(40)
            .u32(info.value as u32)
            .zeros(48)
            .u64(info.value)
            .zeros(128);
        self.put(to, &out.0)?;
        Ok(128)
    }

    /// Makes sure that all that a list of buffers is going to read is here.
    pub fn ready_for(
        &mut self,
        descriptor: u64,
        list: u64,
        count: u64,
        at: Option<u64>,
    ) -> Result<(), Errno> {
        let Ok(What::Node(id)) = self.files.what(descriptor) else {
            return Ok(());
        };
        if self.tree.mount_of(id) == 0 && self.tree.there_now(id).is_none() {
            return Ok(());
        }
        let mut all = 0_u64;
        for i in 0..count.min(1024) {
            all = all.saturating_add(self.memory.number(list + i * 16 + 8)?);
        }
        let start = at.unwrap_or_else(|| self.files.position(descriptor).0);
        self.tree.ready(id, start, start.saturating_add(all))
    }

    /// Waits until the disk has what a file has.
    pub fn sync(&mut self, descriptor: u64) -> Answer {
        match self.files.what(descriptor)? {
            What::Node(id) if !matches!(self.tree.node(id).kind, Kind::Device(_)) => {
                self.tree.sync(id)
            }
            What::Text(..) => Ok(0),
            _ => Err(Errno::INVAL),
        }
    }

    /// Reads at `at`, or where it is.
    pub fn read(&mut self, descriptor: u64, to: u64, size: u64, at: Option<u64>) -> Answer {
        if at.is_some_and(|at| at > i64::MAX as u64) {
            return Err(Errno::INVAL);
        }
        match self.files.what(descriptor)? {
            What::Socket(_) if at.is_none() => return self.read_socket(descriptor, to, size),
            What::Signals(wanted) => return self.read_signals(wanted, descriptor, to, size),
            what => self.before_reading(&what)?,
        }
        let buffer = self.memory.write(to, size)?;
        self.files.read(self.tree, descriptor, buffer, at)
    }

    /// Writes at `at`, or where it is.
    pub fn write(&mut self, descriptor: u64, from: u64, size: u64, at: Option<u64>) -> Answer {
        if at.is_some_and(|at| at > i64::MAX as u64) {
            return Err(Errno::INVAL);
        }
        match self.files.what(descriptor)? {
            What::Socket(_) if at.is_none() => return self.write_socket(descriptor, from, size),
            What::Reports(reader) if at.is_none() => {
                return self.write_report(&reader, from, size);
            }
            what => self.before_writing(&what)?,
        }
        let bytes = self.memory.read(from, size)?;
        if let What::Writer(pipe) | What::Both(pipe) = self.files.what(descriptor)?
            && at.is_none()
        {
            let all = [bytes].into_iter();
            return write_all(self.files, self.tree, self.written, descriptor, &pipe, all);
        }
        self.files.write(self.tree, descriptor, bytes, at)
    }

    /// `writev`. For what is not a file all goes at once, as it may be one packet.
    fn write_vector(&mut self, descriptor: u64, list: u64, count: u64) -> Answer {
        let what = self.files.what(descriptor)?;
        if !matches!(what, What::Writer(_) | What::Both(_) | What::Socket(_)) {
            return self.vector(list, count, |p, at, size| {
                p.write(descriptor, at, size, None)
            });
        }
        if count > 1024 {
            return Err(Errno::INVAL);
        }
        let mut parts = Vec::with_capacity(count as usize);
        for i in 0..count {
            let at = list + i * 16;
            parts.push((self.memory.number(at)?, self.memory.number(at + 8)?));
        }
        let (What::Writer(pipe) | What::Both(pipe)) = what else {
            return self.write_parts(descriptor, parts);
        };
        let all = parts
            .into_iter()
            .map(|(at, size)| self.memory.read(at, size))
            .collect::<Result<Vec<_>, _>>()?;
        let all = all.into_iter();
        write_all(self.files, self.tree, self.written, descriptor, &pipe, all)
    }

    fn map(&mut self, mut a: [u64; 6]) -> Answer {
        const ANONYMOUS: u64 = 0x20;
        const PRIVATE: u64 = 2;
        // The last kind is as the first one, but fails with the flags that are not known.
        let kind = a[3] & 0xf;
        if a[3] & ANONYMOUS == 0 {
            self.files.what(a[4])?;
        }
        if a[1] == 0 || !(1..=3).contains(&kind) {
            return Err(Errno::INVAL);
        }
        if kind == 3 && a[3] & 0x8_0000 != 0 {
            return Err(Errno::OPNOTSUPP);
        }
        if a[3] & ANONYMOUS == 0 {
            let how = self.files.flags(a[4])? & 3;
            if how == 1 || kind != PRIVATE && a[2] & 2 != 0 && how == 0 {
                return Err(Errno::ACCES);
            }
        }
        let asked = a[0];
        a[0] = crate::memory::real(asked);
        let at = self.map_any(a)?;
        if a[3] & ANONYMOUS == 0
            && let Ok(id) = self.files.node(a[4])
        {
            let file = crate::memory::Mapped {
                id,
                number: self.tree.node(id).number,
                offset: a[5],
            };
            let end = at + crate::memory::pages(a[1])?;
            self.memory.note_file(at..end, file);
        }
        // As it was asked for: SQL Server also wants the page of Windows, but with an address that
        // was changed in its code.
        Ok(if at == a[0] { asked } else { at })
    }

    fn map_any(&mut self, a: [u64; 6]) -> Answer {
        const SHARED: u64 = 1;
        const FIXED: u64 = 0x10;
        const ANONYMOUS: u64 = 0x20;
        const GROWS_DOWN: u64 = 0x100;
        const BELOW_2_GB: u64 = 0x40;
        const STACK: u64 = 0x2_0000;
        const HUGE_PAGES: u64 = 0x4_0000;
        const NO_REPLACE: u64 = 0x10_0000;
        let [address, size, rights, flags, descriptor, offset] = a;
        let rights = Rights(rights as u32 & 7);
        // There are none, as in any Linux where nobody has put them aside. Programs ask to see.
        if flags & HUGE_PAGES != 0 && flags & ANONYMOUS != 0 {
            return Err(Errno::NOMEM);
        }
        let end = crate::memory::pages(size)?
            .checked_add(address)
            .ok_or(Errno::NOMEM)?;
        // Who names an address so high counts on having it, as Darling with the page that macOS gives
        // to all its programs. The others are content with any.
        const HIGH: u64 = 0x7000_0000_0000;
        if flags & (FIXED | NO_REPLACE) != 0 || address >= HIGH {
            self.memory.reach(&(address..end));
        }
        let at = if flags & NO_REPLACE != 0 {
            if !self.memory.is_free(&(address..end)) {
                return Err(Errno::EXIST);
            }
            Some(address)
        } else {
            // Without `MAP_FIXED` it is where the program would like it to be.
            let place = address..end;
            let good = address.is_multiple_of(PAGE)
                && self.memory.suits(address)
                && self.memory.is_free(&place);
            match flags & FIXED != 0 || good && address != 0 {
                true => Some(address),
                false if flags & BELOW_2_GB != 0 => self.memory.find_low(size)?,
                false => None,
            }
        };
        if at.is_some_and(|at| at % PAGE != 0) || offset % PAGE != 0 {
            return Err(Errno::INVAL);
        }
        if flags & ANONYMOUS != 0 && flags & SHARED != 0 {
            // Its children will see the changes: as a file with no name.
            let size = crate::memory::pages(size)?;
            let pages = Data::default().share(size.max(1))?;
            return self.map_pages(at, size, rights, &pages, 0);
        }
        if is_for_later(&a) {
            return self.memory.map_later(at, size);
        }
        if flags & (ANONYMOUS | GROWS_DOWN) == ANONYMOUS | GROWS_DOWN {
            // What Linux gives it as it goes further down is there from the beginning.
            let size = crate::memory::pages(size)?;
            let more = self.files.stack().saturating_sub(size);
            let below = at.map(|at| at.saturating_sub(more)..at);
            if let Some(below) = below.as_ref().filter(|b| b.start >= HIGH) {
                self.memory.reach(below);
            }
            return match below {
                Some(below) if more == 0 || !self.memory.is_free(&below) => {
                    self.memory.map(at, size, rights)
                }
                below => {
                    let from = below.map(|b| b.start);
                    Ok(self.memory.map(from, size + more, rights)? + more)
                }
            };
        }
        if flags & (ANONYMOUS | STACK) == ANONYMOUS | STACK && at.is_none() && !rights.executes() {
            let size = crate::memory::pages(size)?;
            return self.memory.map_stack(size, rights, self.codes);
        }
        if flags & ANONYMOUS != 0 {
            return self.memory.map(at, size, rights);
        }
        if let Some(pages) = self.ring(descriptor) {
            if flags & SHARED == 0 || offset != 0 || size > pages.room() {
                return Err(Errno::INVAL);
            }
            return self.map_pages(at, size, rights, &pages, 0);
        }
        let id = self.files.node(descriptor).map_err(|e| match e {
            Errno::INVAL => Errno::NODEV,
            other => other,
        })?;
        let writes = self.files.flags(descriptor)? & 3 != 0;
        if flags & SHARED != 0 && writes {
            self.tree.keep(id);
        } else {
            self.tree.take_there(id)?;
        }
        if self.tree.there_now(id).is_some() {
            // Windows brings it when it is used.
        } else if flags & SHARED != 0 {
            // They have to stay where they are.
            self.tree.ready_all(id)?;
            if writes {
                self.tree.maps(id);
            }
        } else {
            self.tree.ready(id, offset, offset.saturating_add(size))?;
        }
        if rights.executes() {
            // What tells the code from the rest is at the end of the file.
            self.tree.ready(id, 0, crate::elf::HEADER)?;
            if let Kind::File(contents) = &self.tree.node(id).kind
                && let Some(table) = crate::elf::sections(contents)
            {
                self.tree.ready(id, table.start, table.end)?;
                if let Some(names) = crate::elf::names(contents) {
                    self.tree.ready(id, names.start, names.end)?;
                }
                if let Some((_, frames)) = crate::elf::frames(contents) {
                    self.tree.ready(id, frames.start, frames.end)?;
                }
                for part in crate::elf::code(contents).unwrap_or_default() {
                    let end = part.end.min(offset.saturating_add(size));
                    if part.start < end {
                        self.tree.ready(id, part.start.max(offset), end)?;
                    }
                }
            }
        }
        let Kind::File(contents) = &mut self.tree.node_mut(id).kind else {
            return Err(Errno::NODEV);
        };
        contents.be_for_programs()?;
        // Libraries ask for more than there is in the file, for what they put after it.
        if let Some(pages) = contents.pages().filter(|p| p.is_fixed())
            && let Some(left) = pages.room().checked_sub(offset)
            && left >= MAP_FROM
            && crate::memory::pages(size)? > left
            && !(flags & SHARED != 0 && writes)
        {
            let from = (&pages.clone(), offset);
            let at = match at {
                Some(at) => self.memory.map(Some(at), size, Rights::NONE)?,
                None => self.memory.map_nothing(size)?,
            };
            let what = (Some(at), left, rights);
            map_file(self.memory, self.codes, contents, what, from)?;
            return Ok(at);
        }
        if flags & SHARED != 0 {
            if rights.0 & 2 != 0 && !writes {
                return Err(Errno::ACCES);
            }
            let end = offset.checked_add(size).ok_or(Errno::OVERFLOW)?;
            // Nobody is going to change what comes with the image: whoever does has a copy.
            if !writes
                && rights.0 & 2 == 0
                && let Some(pages) = contents.pages().filter(|p| p.is_fixed())
                && end <= pages.room()
            {
                let from = (&pages.clone(), offset);
                return map_file(self.memory, self.codes, contents, (at, size, rights), from);
            }
            if rights.0 & 2 != 0 && self.tree.node(id).seals & files::WRITES != 0 {
                return Err(Errno::PERM);
            }
            let Kind::File(contents) = &mut self.tree.node_mut(id).kind else {
                return Err(Errno::NODEV);
            };
            let pages = contents.share(crate::memory::pages(end)?)?;
            return self.map_pages(at, size, rights, &pages, offset);
        }
        if let Some(pages) = contents.pages()
            && size
                >= if pages.mapped.get() {
                    // Somebody writes there: until the program changes a page, it has to see it.
                    0
                } else if rights.0 & 2 == 0 {
                    MAP_FROM
                } else {
                    COPY_UP_TO
                }
        {
            let pages = pages.clone();
            // What is past the end has to be there too.
            if pages.prepare(crate::memory::pages(offset + size)?).is_ok() {
                let from = (&pages, offset);
                return map_file(self.memory, self.codes, contents, (at, size, rights), from);
            }
        }
        if rights.executes() {
            self.codes.look_in(contents, offset);
        }
        let contents = contents.get(offset as usize..).unwrap_or_default();
        let done = (self.memory).map_with(at, size, rights, contents, self.codes);
        self.codes.look_anywhere();
        done
    }

    /// Puts pages in the memory of the program, that others see change.
    pub fn map_pages(
        &mut self,
        at: Option<u64>,
        size: u64,
        rights: Rights,
        pages: &Rc<Pages>,
        offset: u64,
    ) -> Answer {
        let start = self.memory.map_view(at, size, pages, offset, false)?;
        let end = start + crate::memory::pages(size)?;
        self.memory.protect(start..end, rights, self.codes)?;
        Ok(start)
    }

    fn control(&mut self, a: [u64; 6]) -> Answer {
        match a[1] {
            0 => self.files.copy(a[0], a[2], false),
            1030 => self.files.copy(a[0], a[2], true),
            1 => self.files.closes_on_exec(a[0]).map(u64::from),
            2 => self
                .files
                .set_close_on_exec(a[0], a[2] & 1 != 0)
                .map(|()| 0),
            3 => self.files.flags(a[0]).map(u64::from),
            4 => self.files.set_flags(a[0], a[2] as u32).map(|()| 0),
            5..=7 | 36..=38 => self.lock_part(a[0], a[1], a[2]),
            // F_SETOWN, F_GETOWN
            8 | 9 => self.files.what(a[0]).map(|_| 0),
            // F_SETOWN_EX, F_GETOWN_EX
            15 => {
                self.files.what(a[0])?;
                let kind = self.memory.number(a[2])? as u32;
                (kind <= 2).then_some(0).ok_or(Errno::INVAL)
            }
            16 => {
                self.files.what(a[0])?;
                self.memory.put(a[2], &[0; 8]).map(|()| 0)
            }
            // F_ADD_SEALS, F_GET_SEALS
            1033 | 1034 => {
                let id = self.files.node(a[0])?;
                let is_file = matches!(self.tree.node(id).kind, Kind::File(_));
                // Only files made by `memfd_create`, which never have a name.
                if !is_file || self.tree.node(id).names != self.tree.node(id).held {
                    return Err(Errno::INVAL);
                }
                let old = self.tree.node(id).seals;
                if a[1] == 1034 {
                    return Ok(old.into());
                }
                only(a[2], 0x3f)?;
                if old & files::SEALS != 0 || self.files.flags(a[0])? & 3 == 0 {
                    return Err(Errno::PERM);
                }
                self.tree.node_mut(id).seals |= a[2] as u32;
                Ok(0)
            }
            // F_SETPIPE_SZ, F_GETPIPE_SZ
            1031 | 1032 => {
                let (What::Reader(pipe) | What::Writer(pipe) | What::Both(pipe)) =
                    self.files.what(a[0])?
                else {
                    return Err(Errno::BADF);
                };
                if a[1] == 1032 {
                    return Ok(pipe.borrow().limit() as u64);
                }
                self.files.wakes.push(crate::pipe::key(&pipe));
                pipe.borrow_mut().set_limit(a[2]).map(|size| size as u64)
            }
            _ => Err(Errno::INVAL),
        }
    }

    /// Writes in the memory of the program.
    pub fn put(&mut self, address: u64, bytes: &[u8]) -> Answer {
        self.memory.put(address, bytes).map(|()| 0)
    }

    fn names(&mut self, address: u64) -> Answer {
        let mut out = Vec::new();
        for (i, name) in [
            "Linux",
            self.net.name.as_str(),
            "6.6.0",
            "#1 SMP silobox",
            facts::MACHINE,
            "(none)",
        ]
        .iter()
        .enumerate()
        {
            out.extend(name.bytes().take(64));
            out.resize((i + 1) * 65, 0);
        }
        self.put(address, &out)
    }

    /// Changes a limit, and tells how it was. Only that of descriptors makes a difference.
    pub fn limits(&mut self, which: u64, new: u64, old: u64) -> Answer {
        let which = which as u32 as usize;
        let before = *self.files.limits.get(which).ok_or(Errno::INVAL)?;
        if new != 0 {
            let [now, most] = [self.memory.number(new)?, self.memory.number(new + 8)?];
            if now > most {
                return Err(Errno::INVAL);
            }
            if most > before[1] && !self.user.has(right::MORE)
                || which == files::OPEN && most > files::MOST_OPEN
            {
                return Err(Errno::PERM);
            }
            self.files.limits[which] = [now, most];
        }
        if old != 0 {
            self.put(old, &Structure::default().u64(before[0]).u64(before[1]).0)?;
        }
        Ok(0)
    }

    /// Whom a call about how to share the processor is for: only this process can be asked here.
    fn scheduled(&self, process: u64) -> Result<(), Errno> {
        if (process as i32) < 0 {
            return Err(Errno::INVAL);
        }
        Ok(())
    }

    /// `sched_setparam` and `sched_setscheduler`. Going before the others is not for containers.
    fn schedule(&mut self, process: u64, way: u64, at: u64) -> Answer {
        self.scheduled(process)?;
        if at == 0 {
            return Err(Errno::INVAL);
        }
        let bytes = self.memory.read(at, 4)?;
        let first = bytes.iter().any(|&b| b != 0);
        match way as u32 & !0x4000_0000 {
            0 | 3 | 5 if first => Err(Errno::INVAL),
            0 | 3 | 5 => Ok(0),
            1 | 2 if first => Err(Errno::PERM),
            _ => Err(Errno::INVAL),
        }
    }

    /// `utimensat` and its family: how to set the two times of a file, `None` for leaving it.
    pub fn set_times_of(&mut self, id: Id, times: [Option<(i64, u32)>; 2]) -> Answer {
        self.tree.may_change(id)?;
        let node = self.tree.node_mut(id);
        let [read, changed] = times;
        node.read = Some(read.or(node.read).unwrap_or(node.changed));
        node.changed = changed.unwrap_or(node.changed);
        self.tree.restyled(id);
        self.tree.tell(id, notify::ATTRIBUTES);
        Ok(0)
    }

    #[allow(clippy::too_many_lines, reason = "a line or two for each call")]
    pub fn serve(&mut self, number: u64, mut a: [u64; 6]) -> Answer {
        match number {
            0 => self.read(a[0], a[1], a[2], None),
            1 => self.write(a[0], a[1], a[2], None),
            2 => self.open(HERE, a[0], a[1], a[2]),
            257 => self.open(a[0], a[1], a[2], a[3]),
            437 => self.open_with(a[0], a[1], a[2], a[3]),
            // creat: to write, from nothing.
            85 => self.open(HERE, a[0], 0o1101, a[1]),
            3 => self.files.close(self.tree, a[0]).map(|()| 0),
            // stat, fstat, lstat, newfstatat
            4 => self
                .facts(HERE, a[0], 0)
                .and_then(|f| self.put(a[1], &f.stat())),
            5 => self
                .facts(a[0], 0, 0x1000)
                .and_then(|f| self.put(a[1], &f.stat())),
            6 => self
                .facts(HERE, a[0], 0x100)
                .and_then(|f| self.put(a[1], &f.stat())),
            262 => only(a[3], 0x1900)
                .and_then(|()| self.facts(a[0], a[1], a[3]))
                .and_then(|f| self.put(a[2], &f.stat())),
            332 if a[2] & 0x6000 == 0x6000 || a[3] & 1 << 31 != 0 => Err(Errno::INVAL),
            332 => only(a[2], 0x7900)
                .and_then(|()| self.facts(a[0], a[1], a[2]))
                .and_then(|f| self.put(a[4], &f.statx(a[3] as u32))),
            7 | 271 => self.poll(a[0], a[1]),
            23 | 270 => self.select(a[0], [a[1], a[2], a[3]], true),
            213 if a[0] as i32 <= 0 => Err(Errno::INVAL),
            213 | 291 => {
                let flags = if number == 213 { 0 } else { a[0] as u32 };
                only(flags.into(), CLOSE_ON_EXEC)?;
                self.special(What::List(common(List::default())), flags)
            }
            233 => self.change_list(a[0], a[1], a[2], a[3]),
            232 | 281 | 441 => self.wait_list(a[0], a[1], a[2]),
            284 => self.counter(a[0], 0),
            290 => {
                only(a[1], CLOSE_ON_EXEC | files::NO_WAIT | 1)?;
                self.counter(a[0], a[1] as u32)
            }
            283 if !matches!(a[0], 0 | 1 | 7..=9) => Err(Errno::INVAL),
            283 => only(a[1], CLOSE_ON_EXEC | files::NO_WAIT)
                .and_then(|()| self.special(What::Timer(common(Timer::of(a[0]))), a[1] as u32)),
            286 if a[1] > 3 => Err(Errno::INVAL),
            286 => self.set_timer(a[0], a[2], a[3], a[1] & 1 != 0),
            287 => self.get_timer(a[0], a[1]),
            282 | 289 => {
                let flags = if number == 282 { 0 } else { a[3] as u32 };
                only(flags.into(), CLOSE_ON_EXEC | files::NO_WAIT)?;
                if a[2] != 8 {
                    return Err(Errno::INVAL);
                }
                let wanted = self.memory.number(a[1])?;
                if a[0] as i32 != -1 {
                    let open = self.files.open_file(a[0])?;
                    if !matches!(open.borrow().what, What::Signals(_)) {
                        return Err(Errno::INVAL);
                    }
                    open.borrow_mut().what = What::Signals(wanted);
                    return Ok(a[0]);
                }
                self.special(What::Signals(wanted), flags)
            }
            // inotify_init, inotify_add_watch, inotify_rm_watch
            253 => self.notifier(0),
            294 => {
                only(a[0], CLOSE_ON_EXEC | files::NO_WAIT)?;
                self.notifier(a[0] as u32)
            }
            254 => self.watch(a[0], a[1], a[2] as u32),
            255 => self.unwatch(a[0], a[1]),
            8 => self.files.seek(self.tree, a[0], a[1].cast_signed(), a[2]),
            9 => self.map(a),
            10 => {
                a[0] = crate::memory::real(a[0]);
                if !a[0].is_multiple_of(PAGE) {
                    return Err(Errno::INVAL);
                }
                let end = a[0]
                    .checked_add(crate::memory::pages(a[1])?)
                    .ok_or(Errno::NOMEM)?;
                self.memory
                    .protect(a[0]..end, Rights(a[2] as u32 & 7), self.codes)
                    .map(|()| 0)
            }
            11 if a[1] == 0 || !a[0].is_multiple_of(PAGE) => Err(Errno::INVAL),
            11 => {
                a[0] = crate::memory::real(a[0]);
                let end = a[0]
                    .checked_add(crate::memory::pages(a[1])?)
                    .ok_or(Errno::INVAL)?;
                self.memory.take_back(a[0]..end).map(|()| 0)
            }
            12 => Ok(self.memory.brk(a[0])),
            // mremap
            // mremap, whose flags are `MAYMOVE`, `FIXED` and `DONTUNMAP`.
            25 => {
                let how = crate::memory::Move {
                    may: a[3] & 1 != 0,
                    to: (a[3] & 2 != 0).then_some(a[4]),
                    leaves: a[3] & 4 != 0,
                };
                if a[3] > 7 || a[3] > 1 && !how.may {
                    return Err(Errno::INVAL);
                }
                self.memory.resize(a[0], a[1], a[2], how)
            }
            28 => self.advise(a[0], a[1], a[2]),
            // prctl: the names of the threads, and little else that matters.
            157 => match a[0] {
                // Who may look at it with `ptrace`, which nobody may here.
                0x5961_6d61 => Ok(0),
                15 => {
                    let mut name = self.memory.text(a[1])?;
                    while name.len() > 15 {
                        name.pop();
                    }
                    *self.name = Some(name);
                    Ok(0)
                }
                16 => {
                    let name = self.name.clone().unwrap_or_default();
                    let mut bytes = name.into_bytes();
                    bytes.resize(16, 0);
                    self.put(a[1], &bytes)
                }
                // PR_CAPBSET_READ, PR_CAPBSET_DROP. Programs ask until there are no more.
                23 | 24 if a[1] > LAST_CAPABILITY => Err(Errno::INVAL),
                23 => Ok(self.user.most >> a[1] & 1),
                // CAP_SETPCAP
                24 if !self.user.has(8) => Err(Errno::PERM),
                24 => {
                    self.user.most &= !(1 << a[1]);
                    Ok(0)
                }
                // PR_CAP_AMBIENT: none, and only PR_CAP_AMBIENT_CLEAR_ALL has no number.
                47 if a[1] != 4 && a[2] > LAST_CAPABILITY => Err(Errno::INVAL),
                47 if !(1..=4).contains(&a[1]) || a[3] | a[4] != 0 => Err(Errno::INVAL),
                47 if a[1] == 4 && a[2] != 0 => Err(Errno::INVAL),
                // PR_CAP_AMBIENT_RAISE: only of those that go to other programs, and none does.
                47 if a[1] == 2 => Err(Errno::PERM),
                41 if a[2] | a[3] | a[4] != 0 => Err(Errno::INVAL),
                41 | 47 => Ok(0),
                // PR_SET_PDEATHSIG, PR_GET_PDEATHSIG
                1 if a[1] > 64 => Err(Errno::INVAL),
                1 => {
                    self.user.at_end = a[1] as u32;
                    Ok(0)
                }
                2 => self.put(a[1], &self.user.at_end.to_le_bytes()),
                // PR_SET_CHILD_SUBREAPER, PR_GET_CHILD_SUBREAPER
                36 => {
                    self.user.adopts = a[1] != 0;
                    Ok(0)
                }
                37 => self.put(a[1], &u32::from(self.user.adopts).to_le_bytes()),
                // PR_SET_TIMERSLACK, PR_GET_TIMERSLACK: Windows has its own.
                29 => {
                    self.user.slack = a[1];
                    Ok(0)
                }
                30 if self.user.slack == 0 => Ok(50_000),
                30 => Ok(self.user.slack),
                // PR_GET_TSC, PR_SET_TSC: always there.
                25 => self.put(a[1], &1_u32.to_le_bytes()),
                26 if a[1] == 1 => Ok(0),
                // PR_GET_THP_DISABLE
                42 if a[1] | a[2] | a[3] | a[4] != 0 => Err(Errno::INVAL),
                42 => Ok(0),
                // PR_SET_DUMPABLE
                4 if a[1] < 2 => {
                    self.user.is_closed = a[1] == 0;
                    Ok(0)
                }
                // PR_GET_KEEPCAPS, PR_SET_KEEPCAPS, and as a bit of others
                7 => Ok(self.user.keeps.into()),
                8 if a[1] > 1 => Err(Errno::INVAL),
                8 => {
                    self.user.keeps = a[1] != 0;
                    Ok(0)
                }
                27 => Ok(u64::from(self.user.keeps) << 4),
                28 => {
                    self.user.keeps = a[1] & 1 << 4 != 0;
                    Ok(0)
                }
                3 => Ok(u64::from(!self.user.is_closed)),
                _ => Err(Errno::INVAL),
            },
            // mlock, munlock, mlock2; mlockall; munlockall
            325 if a[2] > 1 => Err(Errno::INVAL),
            149 | 150 | 325 => {
                let start = a[0] / PAGE * PAGE;
                let end = a[0].checked_add(a[1]).ok_or(Errno::INVAL)?;
                self.memory.is_all(&(start..end.next_multiple_of(PAGE)))
            }
            151 if a[0] == 0 || a[0] == 4 || a[0] > 7 => Err(Errno::INVAL),
            151 | 152 => Ok(0),
            // sched_setparam, sched_setscheduler, sched_getparam, sched_getscheduler
            142 => self.schedule(a[0], 0, a[1]),
            144 => self.schedule(a[0], a[1], a[2]),
            143 if a[1] == 0 => Err(Errno::INVAL),
            143 => self.scheduled(a[0]).and_then(|()| self.put(a[1], &[0; 4])),
            145 => self.scheduled(a[0]).map(|()| 0),
            // sched_get_priority_max, sched_get_priority_min
            146 | 147 => match a[0] {
                1 | 2 => Ok(if number == 146 { 99 } else { 1 }),
                0 | 3 | 5 | 6 => Ok(0),
                _ => Err(Errno::INVAL),
            },
            // getpriority, setpriority: Windows shares the processor in its own way.
            140 | 141 if a[0] > 2 => Err(Errno::INVAL),
            140 | 141 if (a[1] as i32) < 0 => Err(Errno::SRCH),
            140 => Ok((20 - self.user.nice).cast_unsigned().into()),
            141 => {
                let new = (a[2] as i32).clamp(-20, 19);
                if new < self.user.nice {
                    return Err(Errno::ACCES);
                }
                self.user.nice = new;
                Ok(0)
            }
            309 => {
                let here = facts::processor();
                for (address, value) in [(a[0], here), (a[1], 0)] {
                    if address != 0 {
                        self.put(address, &value.to_le_bytes())?;
                    }
                }
                Ok(0)
            }
            99 => {
                let (total, free) = physical_memory();
                let seconds = clock_time(1)?.0.cast_unsigned();
                let info = Structure::default().u64(seconds).u64(0).u64(0).u64(0);
                let info = info.u64(total).u64(free).u64(0).u64(0).u64(0).u64(0);
                self.put(a[0], &info.u64(1).u64(0).u64(0).u32(1).zeros(112).0)
            }
            22 | 293 => {
                let flags = if number == 22 { 0 } else { a[1] as u32 };
                // Also `O_DIRECT`, which nobody uses.
                only(flags.into(), CLOSE_ON_EXEC | files::NO_WAIT | 0o40_000)?;
                let (reader, writer) = self.files.pipe(self.tree, flags)?;
                let ends = (reader | writer << 32).to_le_bytes();
                self.put(a[0], &ends)
            }
            // ioctl
            16 => self.device_control(a),
            17 => self.read(a[0], a[1], a[2], Some(a[3])),
            18 => self.write(a[0], a[1], a[2], Some(a[3])),
            19 => {
                self.ready_for(a[0], a[1], a[2], None)?;
                self.vector(a[1], a[2], |p, at, size| p.read(a[0], at, size, None))
            }
            20 => self.write_vector(a[0], a[1], a[2]),
            // access, faccessat, faccessat2
            21 | 269 | 439 => {
                let (id, rights) = if number == 21 {
                    (self.find(HERE, a[0], true)?, a[1])
                } else if number == 439 {
                    only(a[3], 0x1300)?;
                    (self.find_with(a[0], a[1], a[3])?, a[2])
                } else {
                    (self.find(a[0], a[1], true)?, a[2])
                };
                const AS_IT_ACTS: u64 = 0x200;
                if rights > 7 {
                    return Err(Errno::INVAL);
                }
                let rights = rights as u32;
                let mut user = self.user.clone();
                if number != 439 || a[3] & AS_IT_ACTS == 0 {
                    user.effective = user.real;
                }
                if !user.may(self.tree.node(id), rights) {
                    return Err(Errno::ACCES);
                }
                Ok(0)
            }
            73 => self.lock_whole(a[0], a[1]),
            // fsync, fdatasync
            74 | 75 => self.sync(a[0]),
            32 => self.files.copy(a[0], 0, false),
            33 => self.files.copy_to(self.tree, a[0], a[1], false),
            292 if a[0] == a[1] => Err(Errno::INVAL),
            292 => {
                only(a[2], CLOSE_ON_EXEC)?;
                let close = a[2] as u32 & CLOSE_ON_EXEC != 0;
                self.files.copy_to(self.tree, a[0], a[1], close)
            }
            63 => self.names(a[0]),
            72 => self.control(a),
            76 | 77 if a[1] > i64::MAX as u64 => Err(Errno::INVAL),
            76 if a[1] > self.files.limits[files::LENGTH][0] => Err(Errno::TOO_LONG),
            76 => {
                let id = self.find(HERE, a[0], true)?;
                self.tree.allow(id, WRITE)?;
                self.tree.may_change(id)?;
                self.tree.no_more_rights(id)?;
                files::resize(self.tree, id, a[1]).map(|()| 0)
            }
            77 => self.files.resize(self.tree, a[0], a[1]).map(|()| 0),
            79 => {
                let current = self.files.current;
                if current != crate::tree::ROOT && self.tree.node(current).names == 0 {
                    return Err(Errno::NOENT);
                }
                let path = self.tree.path(current) + "\0";
                let path = silobox_common::encode(&path);
                if path.len() as u64 > a[1] {
                    return Err(Errno::RANGE);
                }
                self.put(a[0], &path)?;
                Ok(path.len() as u64)
            }
            // chroot
            161 => {
                let id = self.find(HERE, a[0], true)?;
                self.tree.entries(id)?;
                self.tree.allow(id, RUN)?;
                if !self.user.has(right::ROOTS) {
                    return Err(Errno::PERM);
                }
                self.files.root = id;
                Ok(0)
            }
            80 | 81 => {
                let id = match number {
                    80 => self.find(HERE, a[0], true)?,
                    _ => self.files.node_there(a[0]).map_err(|e| match e {
                        Errno::INVAL => Errno::NOTDIR,
                        other => other,
                    })?,
                };
                self.tree.entries(id)?;
                self.tree.allow(id, RUN)?;
                self.files.current = id;
                Ok(0)
            }
            82 => self.rename((HERE, a[0]), (HERE, a[1]), 0),
            264 => self.rename((a[0], a[1]), (a[2], a[3]), 0),
            316 => self.rename((a[0], a[1]), (a[2], a[3]), a[4]),
            83 => self.make(HERE, a[0], None, a[1]),
            258 => self.make(a[0], a[1], None, a[2]),
            84 => self.unlink(HERE, a[0], true),
            87 => self.unlink(HERE, a[0], false),
            263 => only(a[2], 0x200).and_then(|()| self.unlink(a[0], a[1], a[2] & 0x200 != 0)),
            86 => self.link((HERE, a[0]), (HERE, a[1]), 0),
            265 => self.link((a[0], a[1]), (a[2], a[3]), a[4]),
            88 | 266 => {
                let target = self.memory.text(a[0])?;
                let (from, path) = if number == 88 {
                    (HERE, a[1])
                } else {
                    (a[1], a[2])
                };
                self.make(from, path, Some(Kind::Link(target)), 0)
            }
            // mknod, mknodat
            133 | 259 => {
                let (from, path, mode, device) = match number {
                    133 => (HERE, a[0], a[1], a[2]),
                    _ => (a[0], a[1], a[2], a[3]),
                };
                let major = (device >> 8) as u32 & 0xfff;
                let minor = device as u32 & 0xff | (device >> 12) as u32 & 0xf_ff00;
                let kind = match mode & 0o170_000 {
                    0o010_000 => Kind::Fifo(common(Pipe::unopened())),
                    0 | 0o100_000 => Kind::File(Data::default()),
                    0o140_000 => Kind::Socket,
                    0o170_000 => return Err(Errno::INVAL),
                    // Only the ones that every container has.
                    0o020_000 if self.user.has(right::DEVICES) => {
                        let device = crate::tree::Device::of(major, minor);
                        Kind::Device(device.ok_or(Errno::PERM)?)
                    }
                    _ => return Err(Errno::PERM),
                };
                self.make(from, path, Some(kind), mode)
            }
            89 => self.read_link(HERE, a[0], a[1], a[2]),
            267 => self.read_link(a[0], a[1], a[2], a[3]),
            // chmod, fchmod, fchmodat, fchmodat2
            90 | 91 | 268 | 452 => {
                let (id, mode) = match number {
                    90 => (self.find(HERE, a[0], true)?, a[1]),
                    91 => (self.to_change(a[0])?, a[1]),
                    452 if a[3] & !0x1100 != 0 => return Err(Errno::INVAL),
                    452 => (self.find_with(a[0], a[1], a[3])?, a[2]),
                    _ => (self.find(a[0], a[1], true)?, a[2]),
                };
                self.tree.allow_owner(id)?;
                self.tree.may_change(id)?;
                let mut mode = mode as u32 & 0o7777;
                // Only for groups that it is in.
                let group = self.tree.node(id).group;
                let is_in = |u: &User| u.effective.1 == group || u.groups.contains(&group);
                if self.tree.user.as_ref().is_some_and(|u| !is_in(u)) {
                    mode &= !0o2000;
                }
                self.tree.node_mut(id).mode = mode;
                self.tree.restyled(id);
                self.tree.tell(id, notify::ATTRIBUTES);
                Ok(0)
            }
            // chown, fchown, lchown, fchownat
            92 | 94 => {
                let id = self.find(HERE, a[0], number == 92)?;
                self.change_owner(id, a[1], a[2])
            }
            93 => {
                let id = self.to_change(a[0])?;
                self.change_owner(id, a[1], a[2])
            }
            260 => {
                only(a[4], 0x1100)?;
                let id = self.find_with(a[0], a[1], a[4])?;
                self.change_owner(id, a[2], a[3])
            }
            95 => {
                let old = std::mem::replace(&mut self.files.mask, a[0] as u32 & 0o777);
                Ok(u64::from(old))
            }
            96 => {
                let (seconds, nanoseconds) = now();
                if a[1] != 0 {
                    self.put(a[1], &[0; 8])?;
                }
                if a[0] == 0 {
                    return Ok(0);
                }
                let time = Structure::default().time((seconds, nanoseconds / 1000));
                self.put(a[0], &time.0)
            }
            201 => {
                let seconds = now().0.cast_unsigned();
                if a[0] != 0 {
                    self.put(a[0], &seconds.to_le_bytes())?;
                }
                Ok(seconds)
            }
            // The time of the processor that the process has had is not a clock of Windows.
            228 if a[0] == 2 => {
                let spent = self.usage.spent().all();
                let time = (spent.as_secs().cast_signed(), spent.subsec_nanos());
                self.put(a[1], &Structure::default().time(time).0)
            }
            228 => self.put(a[1], &Structure::default().time(clock_time(a[0])?).0),
            97 => self.limits(a[0], 0, a[1]),
            302 => self.limits(a[1], a[2], a[3]),
            217 => {
                let out = self.files.list(self.tree, a[0], a[2] as usize)?;
                self.put(a[1], &out)?;
                Ok(out.len() as u64)
            }
            // The old getdents: as long as the new one, with the type at the end of each.
            78 => {
                let mut out = self.files.list(self.tree, a[0], a[2] as u32 as usize)?;
                let mut at = 0;
                while at < out.len() {
                    let end = at + usize::from(u16::from_le_bytes([out[at + 16], out[at + 17]]));
                    out[at + 18..end].rotate_left(1);
                    at = end;
                }
                self.put(a[1], &out)?;
                Ok(out.len() as u64)
            }
            // utimensat
            280 => {
                only(a[3], 0x1100)?;
                let id = if a[1] == 0 {
                    self.to_change(a[0])?
                } else {
                    self.find_with(a[0], a[1], a[3])?
                };
                let times = self.times_to_set(a[2])?;
                self.set_times_of(id, times)
            }
            318 if a[2] > 7 || a[2] & 6 == 6 => Err(Errno::INVAL),
            318 => {
                random(self.memory.write(a[0], a[1])?)?;
                Ok(a[1])
            }
            _ => {
                let found = self
                    .net(number, a)
                    .or_else(|| self.users(number, a))
                    .or_else(|| self.more(number, a))
                    .or_else(|| self.ipc(number, a))
                    .or_else(|| self.count(number, a))
                    .or_else(|| self.queues(number, a))
                    .or_else(|| self.aio(number, a));
                found.unwrap_or(Err(Errno::NOSYS))
            }
        }
    }

    /// `madvise`.
    fn advise(&mut self, start: u64, size: u64, what: u64) -> Answer {
        const NOT_NEEDED: u64 = 4;
        // The last one also takes away what cannot leave the memory. What is not here changes what
        // the program finds later, and it has to know that it is not going to.
        const KNOWN: [u64; 20] = [
            0, 1, 2, 3, NOT_NEEDED, 8, 10, 11, 12, 13, 14, 15, 16, 17, 20, 21, 22, 23, 24, 19,
        ];
        let end = start.checked_add(crate::memory::pages(size)?);
        let range = start..end.ok_or(Errno::INVAL)?;
        if !start.is_multiple_of(PAGE) || !KNOWN.contains(&what) {
            return Err(Errno::INVAL);
        }
        if matches!(what, NOT_NEEDED | 24) {
            self.memory.renew(range.clone())?;
        }
        self.memory.is_all(&range)
    }

    /// The two times at `address`. Nothing for the one to be left as it is.
    fn times_to_set(&self, address: u64) -> Result<[Option<(i64, u32)>; 2], Errno> {
        const NOW: u64 = (1 << 30) - 1;
        const LEAVE: u64 = (1 << 30) - 2;
        if address == 0 {
            return Ok([Some(now()); 2]);
        }
        let time = |at| match self.memory.number(at + 8)? {
            NOW => Ok(Some(now())),
            LEAVE => Ok(None),
            rest if rest >= 1_000_000_000 => Err(Errno::INVAL),
            rest => Ok(Some((self.memory.number(at)?.cast_signed(), rest as u32))),
        };
        Ok([time(address)?, time(address + 16)?])
    }
}
