//! The system calls about processes: to make them, to change their program, to wait for them...

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[cfg(windows)]
use crate::elf::Loaded;
use crate::errno::Errno;
use crate::folders::{Asking, settle};
use crate::frame::{ANSWER, PC, SP, State};
use crate::kernel::{End, Handle, Job, Kernel, Key, News, Process, SUPERVISOR, Thread};
use crate::looked::Wrong;
use crate::memory::{Access, Kept, Memory, PAGE};
use crate::pipe::common;
use crate::shared::{self, SLOTS, kernel};
use crate::signals::{self, CHILD, CONTINUE, Info, Next, Signals};
use crate::thread::{Block, Registers};
use crate::timers::Timers;
use crate::trace::{self, Moment, Seen};
use crate::tree::{Kind, ROOT, Tree};
use crate::usage::{Spent, Usage};
use crate::users::{RUN, User, right};
use crate::{Answer, elf, files, filters, futex, proc, rewrite, thread, usage};

#[cfg_attr(windows, path = "windows/body.rs")]
#[cfg_attr(target_os = "macos", path = "mac/body.rs")]
#[cfg_attr(target_os = "linux", path = "linux/body.rs")]
pub mod body;

pub use body::{be_watched, sleep_until};
use body::{handle, stop_others, use_processors, vanish};

/// The slot of this process.
static SLOT: AtomicUsize = AtomicUsize::new(0);
/// Whether it has had more than one thread. Then it cannot be used again.
static MANY: AtomicBool = AtomicBool::new(false);

/// A thread that waits for the child that it has started with `vfork`, and runs meanwhile.
struct Lent {
    child: u32,
    parent: u32,
    thread: u32,
    state: State,
    /// That of the thread, and the one that it has in `gs`.
    pointers: [u64; 2],
}

thread_local! {
    /// The process of Linux that this thread is of.
    static CURRENT: Cell<u32> = const { Cell::new(0) };
    static LENT: RefCell<Vec<Lent>> = const { RefCell::new(Vec::new()) };
    /// The number of this thread on Linux, and its event.
    static THREAD: Cell<u32> = const { Cell::new(0) };
    static EVENT: Cell<usize> = const { Cell::new(0) };
    /// Whether there may be signals to deal with. `wait` finds out on its way.
    static LOOK: Cell<bool> = const { Cell::new(true) };
}

/// Whether there are signals to deal with.
pub fn has_signals() -> bool {
    LOOK.replace(true)
        && kernel(|k| {
            me(k, |p| {
                let stopped = p.stopped.is_some();
                let (thread, signals, _) = split(p);
                stopped || is_wanted(thread, signals)
            })
        })
}

/// Whether a thread has something to look at.
fn is_wanted(thread: &Thread, signals: &Signals) -> bool {
    signals.any(&thread.mask) || thread.traced.as_ref().is_some_and(|t| t.is_due())
}

/// This thread, and what it uses most of its process.
pub fn split(process: &mut Process) -> (&mut Thread, &mut Signals, &mut Memory) {
    match process.threads.get_mut(&THREAD.get()) {
        Some(thread) => (thread, &mut process.signals, &mut process.memory),
        // As the process, it is there until it ends.
        None => std::process::abort(),
    }
}

/// Changes the blocked signals while a call waits, if `address` says which.
pub fn suspend_signals(address: u64) -> Result<bool, Errno> {
    if address == 0 {
        return Ok(false);
    }
    kernel(|k| {
        me(k, |p| {
            let new = p.memory.number(address)?;
            split(p).0.mask.suspend(new);
            Ok(true)
        })
    })
}

/// Undoes [`suspend_signals`].
pub fn resume_signals() {
    kernel(|k| me(k, |p| split(p).0.mask.resume()));
}

/// Says what this thread waits for.
fn set_waits(kernel: &mut Kernel, keys: Vec<Key>) {
    me(kernel, |p| split(p).0.waits = keys);
}

/// The number of this thread.
pub fn thread() -> u32 {
    THREAD.get()
}

/// The event that wakes this thread.
pub fn event() -> usize {
    EVENT.get()
}

/// Says that this thread starts running a program. `false` if the process has already ended.
pub fn begin(block: u64, stack: u64) -> bool {
    let handle = handle();
    shared::asleep(EVENT.get()).store(false, Ordering::Relaxed);
    kernel(|k| {
        let process = k.processes.get_mut(&current());
        let (memory, threads) = process.map(|p| (&mut p.memory, &mut p.threads)).unzip();
        let thread = threads.and_then(|t| t.get_mut(&THREAD.get()));
        thread
            .map(|t| {
                if let Some(memory) = memory
                    && t.mask.has_stack()
                {
                    memory.watch_stack(stack);
                }
                (t.handle, t.block) = (handle, block);
                use_processors(t.processors);
                filters::begin(&t.rules);
            })
            .is_some()
    })
}

/// A bit for each processor. Of those over 64, which Windows has in groups, nothing is told.
pub fn all_processors() -> u64 {
    u64::MAX >> (64 - proc::processors().clamp(1, 64))
}

/// `sched_setaffinity`. The threads of other processes only have it for those that they start.
fn set_processors(number: u32, size: u64, at: u64) -> Answer {
    let number = if number == 0 { THREAD.get() } else { number };
    let which = kernel(|k| {
        let mut mask = [0; 8];
        let size = size.min(8);
        me(k, |p| {
            mask[..size as usize].copy_from_slice(p.memory.read(at, size)?);
            Ok::<_, Errno>(())
        })?;
        let which = u64::from_le_bytes(mask) & k.processors.unwrap_or_else(all_processors);
        if which == 0 {
            return Err(Errno::INVAL);
        }
        let own = current();
        let mut all = k.processes.iter_mut();
        let found = all.find_map(|(&p, process)| Some((p, process.threads.get_mut(&number)?)));
        let (process, thread) = found.ok_or(Errno::SRCH)?;
        thread.processors = Some(which);
        if process == own && number != THREAD.get() && thread.handle != 0 {
            body::keep_to(thread.handle, which);
        }
        Ok(which)
    })?;
    if number == THREAD.get() {
        use_processors(Some(which));
    }
    Ok(0)
}

/// `sched_getaffinity`.
fn processors_of(number: u32, size: u64, at: u64) -> Answer {
    let number = if number == 0 { THREAD.get() } else { number };
    let count = proc::processors();
    let mut mask = vec![0_u8; 8 * count.div_ceil(64)];
    if (size as usize) < mask.len() || !size.is_multiple_of(8) {
        return Err(Errno::INVAL);
    }
    (0..count).for_each(|i| mask[i / 8] |= 1 << (i % 8));
    kernel(|k| {
        let thread = k.processes.values().find_map(|p| p.threads.get(&number));
        if let Some(some) = thread.ok_or(Errno::SRCH)?.processors {
            mask.fill(0);
            mask[..8].copy_from_slice(&some.to_le_bytes());
        }
        me(k, |p| p.memory.put(at, &mask))
    })?;
    Ok(mask.len() as u64)
}

/// The process that this one sees as the first, if it is not that of the container. The others keep
/// their numbers, that are of nobody else anyway.
static FIRST: AtomicU32 = AtomicU32::new(0);

/// A number as this process sees it.
fn seen(number: u32) -> u64 {
    match number == FIRST.load(Ordering::Relaxed) {
        true if number != 0 => 1,
        _ => number.into(),
    }
}

/// The number of this thread, as its process sees it.
pub fn own_number() -> u64 {
    seen(THREAD.get())
}

/// The spaces of names that a program can ask for if it may mount: `NEWNS`, `NEWCGROUP`, `NEWUTS` and
/// `NEWIPC`. They are all the same one: nobody else is in the container.
const SPACES: u64 = 0x0e02_0000;
const NEW_NUMBERS: u64 = 0x2000_0000;
const NEW_MOUNTS: u64 = 0x2_0000;

/// Whether this process may ask for them.
fn may_have_spaces(k: &mut Kernel) -> bool {
    me(k, |p| p.user.has(right::ALL))
}

/// Says which process this one runs from now on.
pub fn set_current(process: u32) {
    filters::forget();
    let first = kernel(|k| k.processes.get(&process).map_or(0, |p| p.first));
    FIRST.store(first, Ordering::Relaxed);
    CURRENT.set(process);
    THREAD.set(process);
    EVENT.set(SLOT.load(Ordering::Relaxed));
}

/// The slot that this process has.
pub fn slot() -> usize {
    SLOT.load(Ordering::Relaxed)
}

/// Says which one it is.
pub fn set_slot(slot: usize) {
    SLOT.store(slot, Ordering::Relaxed);
}

/// The number of this process.
pub fn current() -> u32 {
    CURRENT.get()
}

/// Does something with the state of this process.
pub fn me<T>(kernel: &mut Kernel, f: impl FnOnce(&mut Process) -> T) -> T {
    match kernel.processes.get_mut(&current()) {
        Some(process) => f(process),
        // It is there until it ends, and then its program does not run.
        None => std::process::abort(),
    }
}

/// Waits until this thread is woken, or until the time comes.
pub fn pause(until: Option<Instant>) {
    pause_for(EVENT.get(), until);
}

/// The same with another event.
pub fn pause_for(event: usize, until: Option<Instant>) {
    let asleep = shared::asleep(event);
    asleep.store(true, Ordering::Relaxed);
    sleep_until(event, until);
    asleep.store(false, Ordering::Relaxed);
}

/// This thread does not wait any more for what it had asked.
fn gives_up(k: &mut Kernel) {
    k.counters.gives_up(THREAD.get());
    let wakes = k.tree.usb.gives_up(THREAD.get());
    k.wake(&wakes);
}

/// Sends the signals that a call has left in the files.
#[cold]
fn send_told(k: &mut Kernel) {
    let sent = me(k, |p| std::mem::take(&mut p.files.signals));
    for (group, number) in sent {
        signal_group(k, group, number);
    }
    let told = me(k, |p| std::mem::take(&mut p.files.told));
    for (process, info) in told {
        explain(k, process, info);
        signal(k, process, None, info.signal);
    }
}

/// To be called at the end of a call that has not had to wait: notes whether there are signals.
pub fn looked(process: &mut Process) {
    let stopped = process.stopped.is_some();
    let (thread, signals, _) = split(process);
    LOOK.set(stopped || is_wanted(thread, signals));
}

/// Tries something until it does not have to wait, a signal comes or it is too late.
pub fn wait(
    mut until: Option<Instant>,
    mut late: Answer,
    mut f: impl FnMut(&mut Kernel) -> Answer,
) -> Answer {
    let mut asking = Asking::default();
    loop {
        let (mut again, mut limit) = (None, None);
        let answer = kernel(|k| {
            let answer = asking.attempt(k, &mut f);
            if answer == Err(Errno::HOST) {
                return answer;
            }
            if me(k, |p| {
                !p.files.signals.is_empty() || !p.files.told.is_empty()
            }) {
                send_told(k);
            }
            let (wakes, signals) = me(k, |p| {
                let stopped = p.stopped.is_some();
                let (thread, signals, _) = split(p);
                let signals = stopped || is_wanted(thread, signals);
                if answer != Err(Errno::WAIT) || signals {
                    thread.waits.clear();
                }
                again = thread.until.take();
                limit = thread.limit.take();
                (std::mem::take(&mut p.files.wakes), signals)
            });
            if !wakes.is_empty() || k.tree.watches.any_wakes() {
                k.wake(&wakes);
            }
            LOOK.set(signals);
            if answer == Err(Errno::WAIT) && signals {
                gives_up(k);
                return Err(Errno::INTR);
            }
            answer
        });
        if answer == Err(Errno::HOST) {
            asking.wait();
            continue;
        }
        if answer != Err(Errno::WAIT) {
            return answer;
        }
        if until.is_none()
            && let Some(limit) = limit
        {
            (until, late) = (Some(Instant::now() + limit), Err(Errno::AGAIN));
        }
        if until.is_some_and(|until| until <= Instant::now()) {
            kernel(|k| {
                set_waits(k, Vec::new());
                gives_up(k);
            });
            // One may have come since it looked.
            LOOK.set(true);
            return late;
        }
        pause([until, again].into_iter().flatten().min());
    }
}

/// Sleeps for some time.
pub fn sleep(time: Duration) -> Answer {
    wait(Some(Instant::now() + time), Ok(0), |_| Err(Errno::WAIT))
}

/// `process_vm_readv` and `process_vm_writev`: copies between the memory of this process and that
/// of another one.
fn copy_between(writes: bool, a: [u64; 6]) -> Answer {
    if a[5] != 0 || a[2] > 1024 || a[4] > 1024 {
        return Err(Errno::INVAL);
    }
    let number = a[0] as u32;
    kernel(|k| {
        let list = |k: &mut Kernel, at: u64, many: u64| {
            me(k, |p| {
                let one = |i| {
                    let at = at + i * 16;
                    Ok((p.memory.number(at)?, p.memory.number(at + 8)?))
                };
                (0..many).map(one).collect::<Result<Vec<_>, Errno>>()
            })
        };
        let (here, there) = (list(k, a[1], a[2])?, list(k, a[3], a[4])?);
        let sizes = here
            .iter()
            .chain(&there)
            .try_fold(0_u64, |n, p| n.checked_add(p.1));
        if sizes.is_none_or(|n| n > i64::MAX as u64) {
            return Err(Errno::INVAL);
        }
        let (user, may) = me(k, |p| (p.user.effective.0, p.user.has(right::LOOK)));
        let other = k.processes.get(&number).filter(|p| p.ended.is_none());
        let other = other.ok_or(Errno::SRCH)?;
        if user != other.user.real.0 && !may {
            return Err(Errno::PERM);
        }
        let slot = other.slot;
        let there_is = (number != current()).then(|| (slot, k.slots[slot].process));
        let process = body::Other::new(there_is)?;
        let (mut done, mut fails) = (0, false);
        let mut there = there.into_iter();
        let (mut at, mut left) = (0, 0);
        'all: for (mut to, mut wanted) in here {
            while wanted > 0 {
                if left == 0 {
                    match there.next() {
                        Some(next) => (at, left) = next,
                        None => break 'all,
                    }
                    continue;
                }
                // A lot at once if all of it is right. If not, never over the end of a page, to know
                // how far it can go.
                const MOST: u64 = 1 << 20;
                let mut copy = |size: u64| -> Result<u64, Errno> {
                    // Only what the program has there: nothing of ours.
                    let other = k.processes.get(&number);
                    if !other.is_some_and(|p| p.memory.allows(at, size, writes)) {
                        return Err(Errno::FAULT);
                    }
                    me(k, |p| {
                        if writes {
                            return process.write(at, p.memory.read(to, size)?);
                        }
                        let mut bytes = vec![0; size as usize];
                        process.read(at, &mut bytes)?;
                        p.memory.put(to, &bytes)
                    })?;
                    Ok(size)
                };
                let size = wanted.min(left).min(MOST);
                let page = size.min(4096 - at % 4096);
                let Ok(size) = copy(size).or_else(|_| copy(page)) else {
                    fails = true;
                    break 'all;
                };
                done += size;
                (to, wanted, at, left) = (to + size, wanted - size, at + size, left - size);
            }
        }
        if done == 0 && fails {
            return Err(Errno::FAULT);
        }
        Ok(done)
    })
}

/// A process of the system with nothing to do, better if it has kept what is told. There is always
/// one soon.
fn take_worker(kept: Option<u64>) -> Result<usize, Errno> {
    /// The most to wait for the one that ran the last child, if it is worth it.
    const PATIENCE: Duration = Duration::from_millis(2);
    let mut late = false;
    loop {
        let until = (!late).then(|| Instant::now() + PATIENCE);
        let slot = wait(until, Err(Errno::TIMEDOUT), |k| {
            // Between `vfork` and `exec`, who asks is the child.
            let (parent, last) = me(k, |p| (p.borrowed.then_some(p.parent), p.last));
            let last = match parent {
                Some(parent) => k.processes.get(&parent).and_then(|p| p.last),
                None => last,
            };
            let last = last.filter(|_| !late);
            let warm = last.map_or(Ok(None), |last| k.take_warm(last));
            let found = match warm {
                Ok(None) => k.take_idle(kept),
                Ok(found) => found,
                Err(_) => None,
            };
            match found {
                Some(slot) => {
                    k.slots[slot].maker = Some(self::slot());
                    Ok(slot as u64)
                }
                None if k.slots.iter().skip(1).all(|s| s.taken) => Err(Errno::AGAIN),
                None => {
                    set_waits(k, vec![Key::Worker]);
                    Err(Errno::WAIT)
                }
            }
        });
        match slot {
            Err(Errno::TIMEDOUT) => late = true,
            // On Linux no signal makes these calls fail. It is dealt with when they end.
            Err(Errno::INTR) => {
                let is_killed = kernel(|k| {
                    me(k, |p| {
                        let (thread, signals, _) = split(p);
                        signals.is_killed(&thread.mask)
                    })
                });
                if is_killed {
                    return Err(Errno::INTR);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            slot => return slot.map(|slot| slot as usize),
        }
    }
}

/// `fork`, `vfork`, and `clone` when it makes a process: the memory is copied to a process of
/// Windows that was waiting, at the same addresses, and that one goes on as the child.
pub fn fork(block: &mut Block, number: u64, mut a: [u64; 6]) -> Answer {
    const SHARE_THREAD: u64 = 0x1_0000;
    const SHARE_SIGNALS: u64 = 0x800;
    const NEW_SPACES: u64 = 0x7e02_0000;
    const HANDLE: u64 = 0x1000;
    const VFORK: u64 = 0x4000;
    const SHARE_MEMORY: u64 = 0x100;
    const SET_POINTER: u64 = 0x8_0000;
    const PARENT_NUMBER: u64 = 0x10_0000;
    const CLEAR: u64 = 0x20_0000;
    const CHILD_NUMBER: u64 = 0x100_0000;
    const SAME_PARENT: u64 = 0x8000;
    /// How the three ways are told to who looks.
    const FORKS: u32 = 1;
    const VFORKS: u32 = 2;
    const CLONES: u32 = 3;
    // Those of `clone3`, that has more room: this one leaves the handlers as for a new program.
    const NEW_TIME: u64 = 0x80;
    const NO_HANDLERS: u64 = 0x1_0000_0000;
    // The old one has a place for two things, of which it can only do one.
    a[5] = a[2];
    let mut no_handlers = false;
    if number == 435 {
        a = asked(a[0], a[1])?;
        no_handlers = a[0] & NO_HANDLERS != 0;
        if no_handlers && a[0] & SHARE_SIGNALS != 0 {
            return Err(Errno::INVAL);
        }
        if a[0] & NEW_TIME != 0 {
            return Err(Errno::PERM);
        }
    }
    let (flags, stack) = match number {
        56 | 435 => (a[0], a[1]),
        58 => (VFORK, 0),
        _ => (0, 0),
    };
    // Threads share their signals, and with them the memory.
    if flags & (SHARE_THREAD | SHARE_SIGNALS) == SHARE_THREAD
        || flags & (SHARE_SIGNALS | SHARE_MEMORY) == SHARE_SIGNALS
    {
        return Err(Errno::INVAL);
    }
    // To see another container inside this one is not for a container.
    let is_first = flags & NEW_NUMBERS != 0;
    if flags & NEW_SPACES != 0
        && (flags & NEW_SPACES & !(SPACES | NEW_NUMBERS) != 0
            || is_first && flags & (VFORK | SHARE_MEMORY | SHARE_THREAD) != 0
            || !kernel(may_have_spaces))
    {
        return Err(Errno::PERM);
    }
    kernel(|k| has_room(k))?;
    if flags & SHARE_THREAD != 0 {
        return add_thread(block, flags, a);
    }
    // Who looks at both has to see the parent stop too, and in its memory it would be the same thread.
    let is_followed = trace::is_traced() && kernel(|k| me(k, |p| trace::follows(split(p).0)));
    if !is_followed && (number == 58 || flags & (VFORK | SHARE_MEMORY) == VFORK | SHARE_MEMORY) {
        let pointer = (flags & SET_POINTER != 0).then_some(a[4]);
        let handle = (flags & HANDLE != 0).then_some(a[5]);
        let number = (flags & PARENT_NUMBER != 0).then_some(a[2]);
        let answer = lend(block, stack, pointer, [handle, number]);
        if no_handlers {
            kernel(|k| me(k, |p| p.signals.exec()));
        }
        return Ok(answer);
    }
    kernel(|k| {
        let (user, most) = me(k, |p| (p.user.real.0, p.files.limits[files::PROCESSES][0]));
        let same = k.processes.values().filter(|p| p.user.real.0 == user);
        if user != 0 && same.count() as u64 >= most {
            return Err(Errno::AGAIN);
        }
        Ok(())
    })?;
    let made = body::make(block)?;
    let slot = made.slot;
    let registers = block.for_child(stack);
    let pointer = if flags & SET_POINTER != 0 {
        a[4]
    } else {
        block.pointer()
    };
    let pointers = [pointer, crate::thread::other_pointer()];
    kernel(|k| {
        let child = k.number();
        let new = me(k, |p| Process {
            memory: made.memory,
            files: p.files.fork(),
            signals: p.signals.fork(),
            user: p.user.child(),
            info: Rc::new(proc::Info {
                started: proc::ticks(),
                is_copy: true,
                ..(*p.info).clone()
            }),
            parent: if flags & SAME_PARENT == 0 {
                current()
            } else {
                p.parent
            },
            group: p.group,
            session: p.session,
            slot,
            last: None,
            threads: BTreeMap::from([(
                child,
                Thread {
                    event: slot,
                    mask: split(p).0.mask.fork(),
                    rules: split(p).0.rules.clone(),
                    processors: split(p).0.processors,
                    clear: if flags & CLEAR != 0 { a[3] } else { 0 },
                    ..Thread::default()
                },
            )]),
            first: if is_first { child } else { p.first },
            usage: Usage::default(),
            timers: Timers::default(),
            ended: None,
            stopped: None,
            news: None,
            handle: None,
            told_first: None,
            is_left: false,
            borrowed: false,
        });
        let space = (flags & NEW_MOUNTS != 0).then(|| {
            k.tree.first_spaces();
            k.tree.new_space()
        });
        let new = k.processes.entry(child).or_insert(new);
        new.files.space = space.unwrap_or(new.files.space);
        if no_handlers {
            new.signals.exec();
        }
        if is_followed {
            let event = match number {
                58 => VFORKS,
                56 | 435 if flags & VFORK != 0 => VFORKS,
                56 | 435 if flags & 0xff != u64::from(CHILD) && number == 56 => CLONES,
                _ => FORKS,
            };
            let traced = me(k, |p| trace::makes(split(p).0, event, child));
            let new = k.processes.get_mut(&child);
            if let Some(thread) = new.and_then(|p| p.threads.get_mut(&child)) {
                thread.traced = traced;
            }
        }
        if flags & PARENT_NUMBER != 0 {
            // As Linux, that does not mind if it cannot.
            let _ = me(k, |p| p.memory.put(a[2], &child.to_le_bytes()));
        }
        let told = match flags & HANDLE != 0 {
            true => tell_handle(k, child, a[5]),
            false => Ok(()),
        };
        // All at once: if this process is ended before, there is no child, and if it is after, the
        // child does not need it.
        let job = Job::Go {
            // Made again here, with the lock, for what it has inside to be where the child gets to.
            registers: Box::new(registers.clone()),
            pointers,
            traps: rewrite::traps(),
            memory: made.snapshot,
            number: (flags & CHILD_NUMBER != 0).then_some(a[3]),
        };
        (k.slots[slot].job, k.slots[slot].maker) = (Some((child, job)), None);
        set_off(slot);
        told.map(|()| child.into())
    })
}

/// What `clone3` is asked for, in the order of `clone`: how, the stack, where to leave the number
/// for the parent and for the child, and the pointer of the thread. The last is where its
/// descriptor goes.
fn asked(at: u64, size: u64) -> Result<[u64; 6], Errno> {
    const FIRST: u64 = 64;
    const KNOWN: usize = 88;
    const FLAGS: u64 = 0x1_ffff_ffff;
    // The signal of the old one goes apart, and what `CLONE_DETACHED` was has no meaning.
    const NOT_HERE: u64 = 0x40_007f;
    const NO_SIGNAL: u64 = 0x1_8000;
    if size < FIRST {
        return Err(Errno::INVAL);
    }
    if size > 4096 {
        return Err(Errno::TOOBIG);
    }
    let mut text = kernel(|k| me(k, |p| p.memory.read(at, size).map(<[u8]>::to_vec)))?;
    if text.iter().skip(KNOWN).any(|&b| b != 0) {
        return Err(Errno::TOOBIG);
    }
    text.resize(KNOWN, 0);
    let words: Vec<u64> = text
        .as_chunks::<8>()
        .0
        .iter()
        .map(|w| u64::from_le_bytes(*w))
        .collect();
    let [
        flags,
        handle,
        child,
        parent,
        signal,
        stack,
        room,
        pointer,
        numbers,
        count,
        _,
    ] = words[..]
    else {
        return Err(Errno::INVAL);
    };
    if flags & !FLAGS != 0
        || flags & NOT_HERE != 0
        || signal > 64
        || signal != 0 && flags & NO_SIGNAL != 0
        || (stack == 0) != (room == 0)
    {
        return Err(Errno::INVAL);
    }
    // Only an administrator of the computer chooses numbers.
    if numbers != 0 || count != 0 {
        return Err(Errno::PERM);
    }
    let end = stack.checked_add(room).ok_or(Errno::INVAL)?;
    Ok([flags, end, parent, child, pointer, handle])
}

/// Makes a process of the system see what it has to do.
pub fn set_off(slot: usize) {
    shared::wake(slot);
}

/// `vfork`: this thread goes on as the child, in the memory of its parent, until it runs another
/// program or ends. Nothing has to be copied.
fn lend(
    block: &mut Block,
    stack: u64,
    pointer: Option<u64>,
    [to, number]: [Option<u64>; 2],
) -> u64 {
    let (parent, thread) = (current(), THREAD.get());
    let handle = handle();
    let place = block as *mut Block as u64;
    let child = kernel(|k| {
        let child = k.number();
        let new = me(k, |p| {
            let mine = split(p).0;
            mine.waits = vec![Key::Released(child)];
            let new = Thread {
                handle,
                block: place,
                event: EVENT.get(),
                mask: mine.mask.fork(),
                rules: mine.rules.clone(),
                processors: mine.processors,
                ..Thread::default()
            };
            Process {
                memory: p.memory.lend(),
                files: p.files.fork(),
                signals: p.signals.fork(),
                user: p.user.child(),
                info: p.info.clone(),
                parent,
                group: p.group,
                session: p.session,
                slot: p.slot,
                last: None,
                threads: BTreeMap::from([(child, new)]),
                first: p.first,
                usage: Usage::default(),
                timers: Timers::default(),
                ended: None,
                stopped: None,
                news: None,
                handle: None,
                told_first: None,
                is_left: false,
                borrowed: true,
            }
        });
        k.processes.insert(child, new);
        if let Some(to) = to {
            // It has already been made: if there is no room for it, there is none.
            let _ = tell_handle(k, child, to);
        }
        if let Some(to) = number {
            let _ = me(k, |p| p.memory.put(to, &child.to_le_bytes()));
        }
        child
    });
    let mut state = block.state();
    state.words[ANSWER] = u64::from(child);
    LENT.with_borrow_mut(|all| {
        all.push(Lent {
            child,
            parent,
            thread,
            state,
            pointers: [block.pointer(), crate::thread::other_pointer()],
        });
    });
    CURRENT.set(child);
    THREAD.set(child);
    if stack != 0 {
        block.registers.set_stack(stack);
    }
    if let Some(pointer) = pointer {
        block.set_pointer(pointer);
    }
    0
}

/// Opens a process for this one, to know when it ends: `pidfd_open`.
fn open_process(k: &mut Kernel, number: u32, flags: u32) -> Answer {
    let process = k.processes.get_mut(&number).ok_or(Errno::SRCH)?;
    let ended = process.ended.is_some();
    let handle = process.handle.get_or_insert_with(|| {
        common(Handle {
            process: number,
            ended,
        })
    });
    let what = files::What::Process(handle.clone());
    let close = files::CLOSE_ON_EXEC;
    me(k, |p| p.files.add(what, flags | files::READ_WRITE, close))
}

/// The same for a child that has just been made, with its descriptor where the program wants.
fn tell_handle(k: &mut Kernel, child: u32, to: u64) -> Result<(), Errno> {
    let number = open_process(k, child, 0)? as u32;
    me(k, |p| p.memory.put(to, &number.to_le_bytes()))
}

/// To be called in a process that has just been made as a copy of another one.
#[cfg(target_os = "linux")]
fn be_alone() {
    MANY.store(false, Ordering::Relaxed);
    LENT.with_borrow_mut(Vec::clear);
    LOOK.set(true);
}

/// The process that a descriptor is of.
fn of_descriptor(k: &mut Kernel, number: u64) -> Result<u32, Errno> {
    let handle = match me(k, |p| p.files.what(number))? {
        files::What::Process(handle) => handle,
        // Its directory in `/proc` is also good.
        files::What::Node(id) => {
            let Some(proc::Live::Process(process)) = k.tree.node(id).live else {
                return Err(Errno::BADF);
            };
            let is_there = k.processes.contains_key(&process);
            return is_there.then_some(process).ok_or(Errno::SRCH);
        }
        _ => return Err(Errno::BADF),
    };
    let handle = handle.borrow();
    // Another may have its number by now.
    let is_there = k.processes.get(&handle.process);
    let is_there = is_there.is_some_and(|p| p.ended.is_some() == handle.ended);
    is_there.then_some(handle.process).ok_or(Errno::SRCH)
}

/// Does something with the memory that this thread runs in, whose it is: after a `vfork`, of the
/// parent, that may have other threads.
#[cfg(target_os = "macos")]
pub fn with_memory<T>(
    k: &mut Kernel,
    f: impl FnOnce(&mut crate::memory::Memory, &mut crate::rewrite::Codes) -> T,
) -> Option<T> {
    let owner = LENT.with_borrow(|all| all.first().map(|l| l.parent));
    let owner = owner.filter(|o| k.processes.contains_key(o));
    let process = k.processes.get_mut(&owner.unwrap_or(current()))?;
    Some(f(&mut process.memory, &mut k.codes))
}

/// Whether this thread runs a child in the memory of its parent.
fn is_guest() -> bool {
    LENT.with_borrow(|all| all.last().is_some_and(|l| l.child == current()))
}

/// Gives the memory back to the parent, with what the child has done with it.
fn give_back(k: &mut Kernel) {
    let Some((child, parent)) = LENT.with_borrow(|all| all.last().map(|l| (l.child, l.parent)))
    else {
        return;
    };
    let Some(process) = k.processes.get_mut(&child) else {
        return;
    };
    let empty = process.memory.empty();
    let memory = std::mem::replace(&mut process.memory, empty);
    // Other threads of the parent may have done more, and that is what counts then.
    if let Some(parent) = k.processes.get_mut(&parent)
        && parent.threads.len() == 1
        && parent.ended.is_none()
    {
        parent.memory = memory;
    }
}

/// Goes on as the parent, after its child has left its memory.
fn go_back(block: &mut Block) {
    let Some(lent) = LENT.with_borrow_mut(Vec::pop) else {
        return;
    };
    CURRENT.set(lent.parent);
    THREAD.set(lent.thread);
    block.set_pointer(lent.pointers[0]);
    crate::thread::set_other_pointer(lent.pointers[1]);
    block.restore(&lent.state);
    kernel(|k| set_waits(k, Vec::new()));
    LOOK.set(true);
    if trace::begins() {
        // Only now is its call over.
        deal_with_signals(block, lent.state, None);
    }
}

/// Fails if the container cannot have more threads. Those of what nobody has waited for also count.
fn has_room(k: &Kernel) -> Result<(), Errno> {
    let count = || {
        k.processes
            .values()
            .map(|p| p.threads.len().max(1) as u64)
            .sum::<u64>()
    };
    match k.most {
        Some(most) if count() >= most => Err(Errno::AGAIN),
        _ => Ok(()),
    }
}

/// `clone` when it makes a thread: one of Windows, in this same process.
fn add_thread(block: &mut Block, flags: u64, a: [u64; 6]) -> Answer {
    const SET_POINTER: u64 = 0x8_0000;
    const PARENT_NUMBER: u64 = 0x10_0000;
    const CLEAR: u64 = 0x20_0000;
    const CHILD_NUMBER: u64 = 0x100_0000;
    MANY.store(true, Ordering::Relaxed);
    let (number, event) = kernel(|k| {
        let event = k.events.pop().ok_or(Errno::AGAIN)?;
        let number = k.number();
        me(k, |p| {
            let (thread, _, memory) = split(p);
            for (flag, address) in [(PARENT_NUMBER, a[2]), (CHILD_NUMBER, a[3])] {
                if flags & flag != 0 {
                    memory.put(address, &number.to_le_bytes())?;
                }
            }
            let traced = trace::makes(thread, 3, number);
            let new = Thread {
                event,
                traced,
                mask: thread.mask.child(),
                rules: thread.rules.clone(),
                processors: thread.processors,
                clear: if flags & CLEAR != 0 { a[3] } else { 0 },
                ..Thread::default()
            };
            p.threads.insert(number, new);
            Ok::<_, Errno>(())
        })?;
        Ok::<_, Errno>((number, event))
    })?;
    let registers = block.registers.of_child(a[1]);
    let pointer = if flags & SET_POINTER != 0 {
        a[4]
    } else {
        block.pointer()
    };
    let pointers = [pointer, crate::thread::other_pointer()];
    let process = current();
    // The drivers of cards use more. It only takes what is used.
    let stack = if kernel(|k| k.vulkan.is_empty()) {
        512 << 10
    } else {
        4 << 20
    };
    let started = std::thread::Builder::new()
        .stack_size(stack)
        .spawn(move || {
            CURRENT.set(process);
            THREAD.set(number);
            EVENT.set(event);
            let _ = thread::run(registers, pointers);
            body::close();
        });
    if started.is_err() {
        kernel(|k| {
            k.events.push(event);
            me(k, |p| p.threads.remove(&number));
        });
        return Err(Errno::AGAIN);
    }
    Ok(u64::from(number))
}

/// Says that this process of Windows cannot be used for another program.
#[cfg_attr(unix, expect(dead_code, reason = "only for Windows"))]
pub fn use_up() {
    MANY.store(true, Ordering::Relaxed);
}

/// Whether there are, or have been, several threads in this process of Windows.
pub fn has_several() -> bool {
    MANY.load(Ordering::Relaxed)
}

/// `exit`: ends this thread, and the process if it was the last.
pub fn end_thread(block: &mut Block, code: u8) {
    trace::before_end(block, End::Code(code));
    if let Some(locks) = kernel(|k| me(k, |p| split(p).0.locks.take())) {
        locks.leave(THREAD.get());
    }
    let clear = kernel(|k| {
        let (last, clear) = me(k, |p| {
            let (thread, _, memory) = split(p);
            if thread.clear != 0 {
                let _ = memory.put(thread.clear, &[0; 4]);
            }
            (p.threads.len() == 1, split(p).0.clear)
        });
        if last {
            return None;
        }
        if let Some(thread) = me(k, |p| p.threads.remove(&THREAD.get())) {
            trace::ends(k, THREAD.get(), &thread, End::Code(code));
            if thread.event >= SLOTS {
                k.events.push(thread.event);
            }
        }
        Some(clear)
    });
    match clear {
        None => finish(block, End::Code(code)),
        Some(clear) => {
            if clear != 0 {
                futex::wake(clear, 1, u32::MAX);
            }
            block.leave();
        }
    }
}

/// Waits for ever if this process still has a program: its first thread has ended, but not the
/// others, and the last one will end it all.
pub fn wait_for_threads() {
    while MANY.load(Ordering::Relaxed) {
        std::thread::park();
    }
}

/// The program that a file is for: itself, or the one named in its first line.
fn resolve(
    tree: &Tree,
    from: usize,
    path: &str,
    arguments: &mut Vec<String>,
) -> Result<String, Errno> {
    let mut path = path.to_owned();
    for _ in 0..5 {
        let id = tree.find(from, &path, true)?;
        // Enough for its first line.
        tree.ready(id, 0, 1)?;
        let node = tree.node(id);
        let Kind::File(contents) = &node.kind else {
            return Err(Errno::ACCES);
        };
        tree.allow(id, RUN)?;
        if node.mode & 0o111 == 0 {
            return Err(Errno::ACCES);
        }
        let Some(line) = contents.strip_prefix(b"#!") else {
            // From here on it does not depend on the current directory.
            if !path.starts_with('/') {
                path = format!("{}/{path}", tree.path(from));
            }
            return Ok(path);
        };
        let line = line.split(|&b| b == b'\n').next().unwrap_or_default();
        let line = String::from_utf8_lossy(line).into_owned();
        let line = line.trim();
        let (program, argument) = match line.split_once([' ', '\t']) {
            Some((program, argument)) => (program, Some(argument.trim())),
            None => (line, None),
        };
        if program.is_empty() {
            return Err(Errno::NOEXEC);
        }
        let mut new = vec![program.to_owned()];
        new.extend(argument.map(str::to_owned));
        new.push(path);
        new.extend(arguments.drain(..).skip(1));
        *arguments = new;
        path = program.to_owned();
    }
    Err(Errno::LOOP)
}

/// `ADDR_NO_RANDOMIZE`, of `personality`.
const SAME_PLACES: u32 = 0x4_0000;
/// `PER_CLEAR_ON_SETID`: that one, memory that can always be run, addresses of 3 GB and page zero.
const LIKES_LESS_CARE: u32 = SAME_PLACES | 0x40_0000 | 0x20_0000 | 0x10_0000;

/// Changes the program of this process. Returns the registers to start with.
pub fn exec(
    path: &str,
    arguments: &[String],
    environment: &[String],
    kept: &mut Option<Kept>,
) -> Result<Registers, Errno> {
    let start = settle(|k| {
        let start = k.retry(|k| exec_in(k, path, arguments, environment, kept));
        k.tree.root = ROOT;
        start
    })?;
    if crate::audit::is_on() {
        crate::audit::runs(path, arguments);
    }
    if kernel(|k| me(k, |p| p.memory.is_deep())) {
        be_watched();
    }
    Ok(start)
}

fn exec_in(
    k: &mut Kernel,
    path: &str,
    arguments: &[String],
    environment: &[String],
    kept: &mut Option<Kept>,
) -> Result<Registers, Errno> {
    set_user(k);
    let (tree, codes) = (&k.tree, &mut k.codes);
    let Some(process) = k.processes.get_mut(&current()) else {
        return Err(Errno::SRCH);
    };
    let mut arguments = arguments.to_vec();
    let path = resolve(tree, process.files.current, path, &mut arguments)?;
    // Mistakes in the file are to be found while the old program is still there.
    elf::check(tree, &path)?;
    // From here on nothing of `/proc` is needed, so this is not going to be done twice.
    #[cfg(target_arch = "x86_64")]
    let is_traced = split(process).0.traced.is_some();
    #[cfg(windows)]
    let stays = process.user.likes & SAME_PLACES != 0;
    let stack = process.files.stack().max(elf::STACK);
    #[cfg(windows)]
    let known = match is_traced || stays || stack != elf::STACK || elf::reads_code(&path) {
        true => None,
        false => Loaded::known(tree, &path),
    };
    #[cfg(windows)]
    let placed = match &known {
        Some(known) => {
            let done = Loaded::again(&mut codes.loaded, known, &mut process.memory, kept);
            // There is nothing to go back to.
            done.inspect_err(|_| process.signals.kill())?
        }
        None => None,
    };
    #[cfg(not(windows))]
    let (known, placed) = (None, None);
    if placed.is_none() {
        if let Some(kept) = kept.take() {
            kept.clear()?;
        }
        process.memory.clear()?;
        rewrite::set_traps(&[]);
    }
    #[cfg(target_arch = "x86_64")]
    {
        process.memory.code = crate::memory::Changed {
            is_plain: is_traced || cfg!(target_os = "linux"),
            ..Default::default()
        };
    }
    split(process).0.locks = None;
    process.user.is_closed = false;
    let program = tree.node(tree.find(ROOT, &path, true)?);
    let more_rights = !split(process).0.rules.no_more_rights;
    if program.mode & 0o4000 != 0 && more_rights {
        process.user.effective.0 = program.user;
    }
    if program.mode & 0o2000 != 0 && more_rights {
        process.user.effective.1 = program.group;
    }
    process.user.saved = process.user.effective;
    process.user.begin();
    if more_rights {
        process.user.take_from(program);
    }
    if process.user.effective != process.user.real {
        // Who asks for it does not choose how a program with more rights is.
        process.user.likes &= !LIKES_LESS_CARE;
    }
    if placed.is_none() && process.user.likes & SAME_PLACES == 0 {
        let done = process.memory.scatter();
        done.inspect_err(|_| process.signals.kill())?;
    }
    let start = elf::load(
        &mut process.memory,
        codes,
        tree,
        &path,
        &arguments,
        environment,
        &process.user,
        known,
        placed,
        stack,
    );
    let Ok(start) = start else {
        // There is nothing to go back to.
        process.signals.kill();
        return Err(Errno::NOMEM);
    };
    if elf::reads_code(&path) {
        process.memory.reads_code();
    }
    let facts = process.memory.read(start.facts.0, start.facts.1);
    let facts = facts.map(<[u8]>::to_vec).unwrap_or_default();
    let above = tree.path_under(tree.root, ROOT);
    process.info = Rc::new(proc::Info {
        path: above.trim_end_matches('/').to_owned() + &path,
        arguments,
        environment: environment.to_vec(),
        facts,
        started: process.info.started,
        is_copy: false,
    });
    for thread in process.threads.values_mut() {
        thread.name = None;
        thread.mask.exec();
    }
    process.signals.exec();
    process.signals.is_narrow = start.is_narrow;
    process.timers.exec();
    trace::runs(process);
    process.files.exec(&mut k.tree);
    let mut keys = std::mem::take(&mut process.files.wakes);
    keys.push(Key::Released(current()));
    let released = std::mem::take(&mut process.files.released);
    keys.extend(k.unlock(released));
    k.wake(&keys);
    Ok(Registers::at(start.entry, start.stack, start.is_narrow))
}

/// Says who makes the current call, for the files to know.
pub fn set_user(k: &mut Kernel) {
    let user = k.processes.get(&current()).map(|p| &p.user);
    let files = user.map_or((0, 0), User::for_files);
    k.tree.group = Some(files.1);
    let user = user.and_then(User::about_files);
    if user.is_some() || k.tree.user.is_some() {
        k.tree.user = user;
    }
    let root = k.processes.get(&current()).map(|p| p.files.root);
    k.tree.root = root.unwrap_or(ROOT);
}

/// The whole path of a program for `execveat`.
fn whole(k: &mut Kernel, from: u64, path: String, flags: u64) -> Result<String, Errno> {
    const NO_FOLLOW: u64 = 0x100;
    const EMPTY: u64 = 0x1000;
    if flags & !(NO_FOLLOW | EMPTY) != 0 {
        return Err(Errno::INVAL);
    }
    set_user(k);
    let path = if path.starts_with('/') || from as i32 == files::HERE as i32 && !path.is_empty() {
        path
    } else {
        let id = me(k, |p| p.files.node_there(from)).map_err(|e| match e {
            Errno::INVAL => Errno::ACCES,
            other => other,
        })?;
        let node = k.tree.node(id);
        if !path.is_empty() {
            k.tree.entries(id)?;
            format!("{}/{path}", k.tree.path(id))
        } else if flags & EMPTY == 0 {
            return Err(Errno::NOENT);
        } else if node.names > node.held && k.tree.root == ROOT {
            k.tree.path_of(id)
        } else {
            format!("/proc/self/fd/{}", from as u32)
        }
    };
    if flags & NO_FOLLOW != 0 {
        let from = me(k, |p| p.files.current);
        let id = k.tree.find(from, &path, false)?;
        if matches!(k.tree.node(id).kind, Kind::Link(_)) {
            return Err(Errno::LOOP);
        }
    }
    Ok(path)
}

/// `execve` and `execveat`.
pub fn exec_call(block: &mut Block, number: u64, a: [u64; 6]) -> Answer {
    let is_from = number == 322;
    let (from, flags) = (a[0], a[4]);
    let a = if is_from {
        [a[1], a[2], a[3]]
    } else {
        [a[0], a[1], a[2]]
    };
    let (path, arguments, environment) = kernel(|k| {
        me(k, |p| {
            let list = |mut at: u64| -> Result<Vec<String>, Errno> {
                let mut out = Vec::new();
                while at != 0 {
                    let text = p.memory.number(at)?;
                    if text == 0 {
                        break;
                    }
                    out.push(p.memory.long_text(text)?);
                    at += 8;
                }
                Ok(out)
            };
            let mut arguments = list(a[1])?;
            // There is always a first one.
            if arguments.is_empty() {
                arguments.push(String::new());
            }
            Ok::<_, Errno>((p.memory.text(a[0])?, arguments, list(a[2])?))
        })
    })?;
    let path = if is_from {
        settle(|k| {
            let path = k.retry(|k| whole(k, from, path.clone(), flags));
            k.tree.root = ROOT;
            path
        })?
    } else {
        path
    };
    if is_guest() || MANY.load(Ordering::Relaxed) {
        return exec_elsewhere(block, &path, &arguments, &environment);
    }
    exec_here(block, &path, &arguments, &environment)
}

fn exec_here(
    block: &mut Block,
    path: &str,
    arguments: &[String],
    environment: &[String],
) -> Answer {
    let registers = exec(path, arguments, environment, &mut None)?;
    block.start(registers);
    block.set_pointer(0);
    crate::thread::set_other_pointer(0);
    Ok(0)
}

/// Runs another program as this same process, but in another one of Windows: the threads of this
/// one cannot be taken away, or it belongs to its parent.
fn exec_elsewhere(
    block: &mut Block,
    path: &str,
    arguments: &[String],
    environment: &[String],
) -> Answer {
    let kept = settle(|k| {
        k.retry(|k| {
            set_user(k);
            let from = me(k, |p| p.files.current);
            let program = resolve(&k.tree, from, path, &mut arguments.to_vec())?;
            elf::check(&k.tree, &program)?;
            #[cfg(windows)]
            if let Some(known) = Loaded::known(&k.tree, &program) {
                return Ok(Loaded::shape(&k.codes.loaded, &known));
            }
            Ok(None)
        })
    })?;
    let slot = take_worker(kept)?;
    let guest = is_guest();
    if !guest {
        shared::be_the_last();
    }
    let number = current();
    kernel(|k| {
        if guest {
            give_back(k);
        }
        let (old, events) = me(k, |p| {
            // For ever.
            if !guest {
                let _ = stop_others(p);
            }
            p.borrowed = false;
            let mask = split(p).0.mask.clone();
            let rules = split(p).0.rules.clone();
            let processors = split(p).0.processors;
            let new = Thread {
                event: slot,
                traced: split(p).0.traced.take(),
                mask,
                rules,
                processors,
                ..Thread::default()
            };
            let before = std::mem::replace(&mut p.slot, slot);
            p.memory = p.memory.empty();
            let old = std::mem::replace(&mut p.threads, BTreeMap::from([(number, new)]));
            (before, old)
        });
        for (&which, thread) in &events {
            trace::ends(k, which, thread, End::Code(0));
        }
        let events = events.into_values().map(|t| t.event);
        let events: Vec<_> = events.filter(|&e| e >= SLOTS).collect();
        if !guest {
            k.slots[old].events.extend(events);
        }
    });
    kernel(|k| {
        let job = Job::Exec {
            path: path.to_owned(),
            arguments: arguments.to_vec(),
            environment: environment.to_vec(),
        };
        (k.slots[slot].job, k.slots[slot].maker) = (Some((number, job)), None);
        set_off(slot);
    });
    if guest {
        go_back(block);
        return Ok(0);
    }
    vanish()
}

/// `wait4`.
fn wait_child(which: i32, status: u64, options: u64, usage: u64) -> Answer {
    // Also `__WNOTHREAD`, `__WALL` and `__WCLONE`.
    if options as u32 & !0xe000_000b != 0 {
        return Err(Errno::INVAL);
    }
    if which == i32::MIN {
        return Err(Errno::SRCH);
    }
    // It always wants to know about the end.
    wait_for(which, options | ENDED, usage, |p, number, state| {
        if status != 0 {
            let value = match state {
                Change::Ended(End::Code(code)) => u32::from(code) << 8,
                Change::Ended(End::Signal(signal)) => signal,
                Change::Traced(signal) | Change::Alive(News::Stopped(signal)) => signal << 8 | 0x7f,
                Change::Alive(News::Continued) => 0xffff,
            };
            p.memory.put(status, &value.to_le_bytes())?;
        }
        Ok(u64::from(number))
    })
}

const ENDED: u64 = 4;

/// `waitid`.
fn wait_id([kind, which, to, options, usage, _]: [u64; 6]) -> Answer {
    if options as u32 & !0xe100_000f != 0 || options & 0xe == 0 {
        return Err(Errno::INVAL);
    }
    let mut only_looks = false;
    let which = match kind {
        0 => -1,
        1 | 2 if (which as i32) < 0 || kind == 1 && which as i32 == 0 => return Err(Errno::INVAL),
        1 => which as i32,
        2 if which == 0 => 0,
        2 => -(which as i32),
        3 => {
            let flags = kernel(|k| me(k, |p| p.files.flags(which)))?;
            only_looks = flags & files::NO_WAIT != 0 && options & 1 == 0;
            match kernel(|k| of_descriptor(k, which)) {
                Err(Errno::SRCH) => return Err(Errno::CHILD),
                other => other?.cast_signed(),
            }
        }
        _ => return Err(Errno::INVAL),
    };
    if to != 0 {
        kernel(|k| me(k, |p| p.memory.put(to, &[0; 128])))?;
    }
    let found = Cell::new(false);
    let answer = wait_for(
        which,
        options | u64::from(only_looks),
        usage,
        |p, number, state| {
            found.set(true);
            let (code, status) = match state {
                Change::Ended(End::Code(code)) => (1, u32::from(code)),
                Change::Ended(End::Signal(signal)) => (2, signal),
                Change::Alive(News::Stopped(signal)) => (5, signal),
                Change::Traced(signal) => (4, signal),
                Change::Alive(News::Continued) => (6, CONTINUE),
            };
            if to != 0 {
                let words = [CHILD, 0, code, 0, number, 0, status];
                p.memory.put(to, &words.map(u32::to_le_bytes).concat())?;
            }
            Ok(0)
        },
    )?;
    // Of a descriptor that does not wait.
    if only_looks && !found.get() {
        return Err(Errno::AGAIN);
    }
    Ok(answer)
}

/// How a child is.
#[derive(Clone, Copy)]
enum Change {
    Ended(End),
    Alive(News),
    /// It has stopped for this process, that looks at it: the signal, and the event after it.
    Traced(u32),
}

/// Waits for something to happen to a child, and tells it.
fn wait_for(
    which: i32,
    options: u64,
    usage: u64,
    tell: impl Fn(&mut Process, u32, Change) -> Answer,
) -> Answer {
    const DO_NOT_WAIT: u64 = 1;
    const STOPPED: u64 = 2;
    const CONTINUED: u64 = 8;
    const LEAVE: u64 = 0x100_0000;
    wait(None, Ok(0), |k| {
        let mine = current();
        let group = me(k, |p| p.group);
        let mut any = false;
        let mut found = None;
        let wanted = |number: u32, its: u32| match which {
            -1 => true,
            0 => its == group,
            1.. => number == which.unsigned_abs(),
            _ => its == which.unsigned_abs(),
        };
        match trace::find(k, mine, wanted, options & LEAVE == 0) {
            trace::Found::Nobody => {}
            trace::Found::Nothing => any = true,
            trace::Found::Stopped(thread, status) => found = Some((thread, Change::Traced(status))),
            trace::Found::Ended(thread, end) => {
                let answer = me(k, |p| tell(p, thread, Change::Ended(end)));
                return answer;
            }
        }
        for (&number, process) in &k.processes {
            let is_told_first = process.told_first.is_some();
            let parent = (!process.is_left).then_some(process.parent);
            let is_mine = process.told_first.or(parent) == Some(mine);
            if found.is_some() || number == mine || !wanted(number, process.group) {
                continue;
            }
            any |= is_told_first && process.parent == mine;
            if !is_mine {
                continue;
            }
            any = true;
            found = match (process.ended, process.news) {
                (Some(end), _) if options & ENDED != 0 => Some((number, Change::Ended(end))),
                (None, Some(news @ News::Stopped(_))) if options & STOPPED != 0 => {
                    Some((number, Change::Alive(news)))
                }
                (None, Some(news @ News::Continued)) if options & CONTINUED != 0 => {
                    Some((number, Change::Alive(news)))
                }
                _ => continue,
            };
            break;
        }
        match found {
            Some((number, state)) => {
                let answer = me(k, |p| tell(p, number, state))?;
                let spent = k.processes.get(&number).map(|p| &p.usage);
                let spent = spent.map(|u| u.spent().and(u.children)).unwrap_or_default();
                me(k, |p| {
                    if matches!(state, Change::Ended(_)) && options & LEAVE == 0 {
                        p.usage.children = p.usage.children.and(spent);
                    }
                    if usage == 0 {
                        return Ok(());
                    }
                    p.memory.put(usage, &spent.report(0))
                })?;
                if options & LEAVE == 0 {
                    let is_other = |p: &Process| p.told_first.is_some();
                    match state {
                        Change::Traced(_) => {}
                        Change::Ended(_) if k.processes.get(&number).is_some_and(is_other) => {
                            k.tell_parent(number);
                        }
                        Change::Ended(_) => drop(k.processes.remove(&number)),
                        Change::Alive(_) => {
                            if let Some(process) = k.processes.get_mut(&number) {
                                process.news = None;
                            }
                        }
                    }
                }
                Ok(answer)
            }
            None if !any => Err(Errno::CHILD),
            None if options & DO_NOT_WAIT != 0 => Ok(0),
            None => {
                set_waits(k, vec![Key::Child(mine)]);
                Err(Errno::WAIT)
            }
        }
    })
}

/// What there is to know of a process from outside.
pub fn tell(number: u32, process: &Process) -> crate::ProcessInfo {
    crate::ProcessInfo {
        number,
        parent: process.parent,
        user: process.user.effective.0,
        time: process.usage.spent().all(),
        arguments: process.info.arguments.clone(),
    }
}

/// Sends a signal to all the processes of a group.
pub fn signal_group(k: &mut Kernel, group: u32, number: u32) {
    if group == 0 {
        return;
    }
    let all = k.processes.iter().filter(|(_, p)| p.group == group);
    for target in all.map(|(&n, _)| n).collect::<Vec<_>>() {
        signal(k, target, None, number);
    }
}

/// Makes a process that had stopped go on.
fn go_on(k: &mut Kernel, number: u32) {
    let Some(process) = k.processes.get_mut(&number) else {
        return;
    };
    if process.stopped.take().is_some() {
        process.news = Some(News::Continued);
        let parent = process.parent;
        k.wake(&[Key::Continued(number), Key::Child(parent)]);
        k.raise(parent, None, CHILD);
    }
}

/// Stops this process, and tells its parent.
fn stop(k: &mut Kernel, signal: u32) {
    let number = current();
    let (parent, others) = me(k, |p| {
        p.stopped = Some(signal);
        p.news = Some(News::Stopped(signal));
        // The threads that are calculating have to see it too.
        let others = p.threads.iter().filter(|(_, t)| t.waits.is_empty());
        let others = others.map(|(&n, _)| n).filter(|&n| n != THREAD.get());
        (p.parent, others.collect::<Vec<_>>())
    });
    if !others.is_empty() {
        k.interrupts.extend(others.into_iter().map(|n| (number, n)));
        shared::wake(SUPERVISOR);
    }
    k.wake(&[Key::Child(parent)]);
    let tells = |p: &Process| p.ended.is_none() && p.signals.wants_stops();
    if k.processes.get(&parent).is_some_and(tells) {
        k.raise(parent, None, CHILD);
    }
}

/// Waits until this process may go on, or has to end.
fn stay_stopped() {
    loop {
        let stays = kernel(|k| {
            me(k, |p| {
                let stopped = p.stopped.is_some();
                let (thread, signals, _) = split(p);
                let stays = stopped && !signals.is_killed(&thread.mask);
                thread.waits = if stays {
                    vec![Key::Continued(current())]
                } else {
                    Vec::new()
                };
                stays
            })
        });
        if !stays {
            return;
        }
        pause(None);
    }
}

/// Sends a signal to a process, or to one of its threads.
pub fn signal(k: &mut Kernel, number: u32, thread: Option<u32>, signal: u32) {
    if signal == CONTINUE {
        go_on(k, number);
        let threads = k.processes.get(&number).map(|p| p.threads.keys().copied());
        for thread in threads.map(Vec::from_iter).unwrap_or_default() {
            trace::listens(k, thread);
        }
    }
    let Some(process) = k.processes.get_mut(&number) else {
        return;
    };
    let ends = process
        .threads
        .iter()
        .any(|(&n, t)| thread.is_none_or(|w| w == n) && process.signals.ends_with(&t.mask, signal));
    // The first process only gets the signals it has a handler for, unless it is as if it had
    // another one before.
    let ends_first = ends && (!k.reaps || signal == signals::KILL);
    let is_told = trace::is_told(process, thread, signal);
    let first = number == 1
        && !is_told
        && (ends_first || signal != 0 && process.signals.stops_with(signal));
    if signal == 0 || process.ended.is_some() || first {
        return;
    }
    let mut masks = process.threads.values_mut().map(|t| &mut t.mask);
    process.signals.oppose(&mut masks, signal);
    let waits = process.threads.len() == 1 && process.threads.values().all(|t| !t.waits.is_empty());
    if ends && !waits && !is_told && number != current() && !process.borrowed {
        // It may be calculating, and never look. As this thread has the lock, that one is not
        // in the middle of a change.
        let slot = process.slot;
        leave_locks(k, number);
        if body::end(slot, k.slots[slot].process) {
            k.leave_unborn(slot);
            k.end(number, End::Signal(signal));
            return;
        }
        // It is only starting.
    }
    k.raise(number, thread, signal);
    LOOK.set(true);
}

/// Leaves the locks that another process, that is about to be ended, shares with others.
fn leave_locks(k: &mut Kernel, number: u32) {
    let Some(process) = k.processes.get(&number) else {
        return;
    };
    let all: Vec<_> = process.threads.iter().collect();
    let all: Vec<_> = all
        .iter()
        .filter_map(|(n, t)| Some((**n, t.locks?)))
        .collect();
    let slot = process.slot;
    let which = Some((slot, k.slots[slot].process));
    let Some(other) = body::Other::new(which).ok().filter(|_| !all.is_empty()) else {
        return;
    };
    let read = |at, bytes: &mut [u8]| {
        let is_there = process.memory.allows(at, bytes.len() as u64, false);
        is_there.then(|| other.read(at, bytes).ok()).flatten()
    };
    // Nearly none has any, and to stop it takes time.
    if all.iter().all(|(_, locks)| locks.all(read).is_empty()) || !other.stop() {
        return;
    }
    let mut wakes = Vec::new();
    for (thread, locks) in all {
        for lock in locks.all(read) {
            let mut word = [0; 4];
            if !lock.is_multiple_of(4) || read(lock, &mut word).is_none() {
                continue;
            }
            // Those of its own go with it.
            let place = process.memory.place(lock);
            let new = futex::left(u32::from_le_bytes(word), thread);
            if let (Some(place), Some(new)) = (place, new) {
                // Another may be saying just now that it waits, and this would forget it.
                let new = new | futex::WAITED;
                if other.write(lock, &new.to_le_bytes()).is_ok() {
                    wakes.push(place);
                }
            }
        }
    }
    for place in wakes {
        futex::wake_in(k, place, 1, u32::MAX, None);
    }
}

/// Ends a process at once, whichever it is, as Linux does when there is no memory left. Not for
/// one of the threads of the program.
#[cfg(target_os = "macos")]
pub fn end_now(k: &mut Kernel, number: u32) {
    let Some(slot) = k.processes.get(&number).map(|p| p.slot) else {
        return;
    };
    leave_locks(k, number);
    if body::end(slot, k.slots[slot].process) {
        k.leave_unborn(slot);
        k.end(number, End::Signal(9));
    }
}

fn kill(which: i32, number: u64) -> Answer {
    if number > 64 {
        return Err(Errno::INVAL);
    }
    kernel(|k| {
        let mine = current();
        let group = match which {
            0 => me(k, |p| p.group),
            other => other.unsigned_abs(),
        };
        let targets: Vec<u32> = k
            .processes
            .iter()
            .filter(|&(&n, p)| match which {
                1.. => n == group,
                -1 => n != 1 && n != mine,
                _ => p.group == group,
            })
            .map(|(&n, _)| n)
            .collect();
        if targets.is_empty() {
            return Err(Errno::SRCH);
        }
        let targets: Vec<_> = targets
            .into_iter()
            .filter(|&t| may_signal(k, t, number as u32))
            .collect();
        if targets.is_empty() {
            return Err(Errno::PERM);
        }
        let info = sent(k, number as u32, 0);
        for target in targets {
            explain(k, target, info);
            signal(k, target, None, number as u32);
        }
        Ok(0)
    })
}

/// Whether this process may send a signal to another one.
fn may_signal(k: &Kernel, target: u32, signal: u32) -> bool {
    let (Some(mine), Some(other)) = (k.processes.get(&current()), k.processes.get(&target)) else {
        return false;
    };
    target == current()
        || mine.user.may_signal(&other.user)
        || signal == CONTINUE && mine.session == other.session
}

/// What a signal tells when this process sends it.
fn sent(k: &mut Kernel, signal: u32, code: i32) -> Info {
    let user = me(k, |p| p.user.real.0);
    Info {
        signal,
        error: 0,
        code,
        address: u64::from(current()) | u64::from(user) << 32,
        value: 0,
    }
}

fn explain(k: &mut Kernel, process: u32, info: Info) {
    if let Some(process) = k.processes.get_mut(&process).filter(|_| info.signal != 0) {
        process.signals.explain(info);
    }
}

/// `rt_sigqueueinfo` and `rt_tgsigqueueinfo`: a signal with what the program wants to tell.
fn queue(process: u32, thread: Option<u32>, number: u64, at: u64) -> Answer {
    if number > 64 {
        return Err(Errno::INVAL);
    }
    kernel(|k| {
        let get = |place| {
            let mine = k.processes.get(&current()).ok_or(Errno::SRCH)?;
            mine.memory.number(at + place)
        };
        let info = Info {
            signal: number as u32,
            error: 0,
            code: get(8)? as i32,
            address: get(16)?,
            value: get(24)?,
        };
        // A thread stands for its process.
        let has = |p: &Process| p.threads.contains_key(&process);
        let process = match k.processes.contains_key(&process) {
            true => process,
            false => k
                .processes
                .iter()
                .find(|(_, p)| has(p))
                .map_or(process, |(&n, _)| n),
        };
        // Nobody can say that it comes from the system, or from `kill`.
        if (info.code >= 0 || info.code == -6) && process != current() {
            return Err(Errno::PERM);
        }
        let known = |p: &Process| thread.is_none_or(|t| p.threads.contains_key(&t));
        if !k.processes.get(&process).is_some_and(known) {
            return Err(Errno::SRCH);
        }
        if !may_signal(k, process, number as u32) {
            return Err(Errno::PERM);
        }
        explain(k, process, info);
        signal(k, process, thread, number as u32);
        Ok(0)
    })
}

/// `tkill` and `tgkill`.
fn kill_thread(whose: Option<u32>, which: u32, number: u64) -> Answer {
    if number > 64 || which as i32 <= 0 || whose.is_some_and(|w| w as i32 <= 0) {
        return Err(Errno::INVAL);
    }
    kernel(|k| {
        let mut all = k.processes.iter();
        let found = all.find(|(_, p)| p.threads.contains_key(&which));
        let process = *found.ok_or(Errno::SRCH)?.0;
        if whose.is_some_and(|w| w != process) {
            return Err(Errno::SRCH);
        }
        if !may_signal(k, process, number as u32) {
            return Err(Errno::PERM);
        }
        // SI_TKILL
        let info = sent(k, number as u32, -6);
        explain(k, process, info);
        signal(k, process, Some(which), number as u32);
        Ok(0)
    })
}

/// Stops the threads that were calculating and have signals. Only for the supervisor. Tells
/// whether some have to be tried again soon.
pub fn interrupt() -> bool {
    kernel(|k| {
        let mut all = std::mem::take(&mut k.interrupts);
        all.sort_unstable();
        all.dedup();
        for (number, thread_number) in all {
            let Some(process) = k.processes.get(&number) else {
                continue;
            };
            let Some(thread) = process.threads.get(&thread_number) else {
                continue;
            };
            if !is_wanted(thread, &process.signals) && process.stopped.is_none() {
                continue;
            }
            let may = |at| process.memory.has(at) && !process.memory.is_detour(at);
            let windows = (process.slot, k.slots[process.slot].process);
            let done = thread.handle != 0 && body::interrupt(windows, thread, may);
            if !done {
                // It may be about to sleep without having looked.
                shared::wake(thread.event);
            }
            // Also if it was done, until the signal is seen: if Windows was telling the thread
            // about an exception just then, it puts back the registers of before.
            k.interrupts.push((number, thread_number));
        }
        !k.interrupts.is_empty()
    })
}

/// What the signals that have come lead to.
enum Outcome {
    /// The process ends because of this one.
    End(u32),
    /// The registers are now the ones for a handler, or the ones that who looks at it wants.
    Changed,
    /// There was nothing to do, or the process had stopped and goes on.
    Nothing,
    /// The process stops.
    Stop,
    /// Who looks at the thread has to be told of this signal first.
    Tell(Info),
    /// With those registers, the call that was interrupted is made again.
    Again(u64),
}

/// What a thread does after something that was not a call.
pub enum Then {
    Go,
    /// The process has ended.
    End,
    /// It makes this call.
    Call(
        #[cfg_attr(
            target_os = "macos",
            expect(dead_code, reason = "its registers also say which one")
        )]
        u64,
    ),
}

/// Makes a thread go to the handler of a signal.
fn handle_signal(p: &mut Process, state: &mut State, info: Info, call: Option<u64>) -> Outcome {
    const WRONG: u32 = 11;
    let (thread, signals, memory) = split(p);
    match signals.enter(&mut thread.mask, memory, state, info, call) {
        Ok(()) => Outcome::Changed,
        // Without a stack for the handler, it is a bad access, that may have a handler with another
        // stack.
        Err(_) if info.signal != WRONG => {
            let info = Info {
                signal: WRONG,
                code: 128,
                ..Info::default()
            };
            let handled = signals.handles(&thread.mask, WRONG)
                && signals
                    .enter(&mut thread.mask, memory, state, info, call)
                    .is_ok();
            if handled {
                Outcome::Changed
            } else {
                Outcome::End(WRONG)
            }
        }
        Err(_) => Outcome::End(WRONG),
    }
}

/// Deals with the signals that have come. `is_end` tells whether a call is over, and `call` is its
/// number if a signal interrupted it.
fn next_signal(state: &mut State, call: Option<u64>, is_end: bool) -> Outcome {
    let mut seen = Seen::new(call);
    let mut handled = false;
    loop {
        if trace::is_traced() {
            seen.stop_for_events(state, is_end);
        }
        let outcome = kernel(|k| {
            let mut stops = None;
            let outcome = me(k, |p| {
                let stopped = p.stopped.is_some();
                let (thread, signals, _) = split(p);
                if stopped && !signals.is_killed(&thread.mask) {
                    return Outcome::Stop;
                }
                let next = if thread.traced.is_some() {
                    // It may have come since it looked.
                    trace::set_traced(true);
                    match signals.first(&mut thread.mask) {
                        None => Next::Nothing,
                        Some(signals::KILL) => Next::End(signals::KILL),
                        Some(signal) => return Outcome::Tell(signals.cause(signal)),
                    }
                } else {
                    signals.next(&mut thread.mask)
                };
                match next {
                    Next::Nothing => {
                        thread.mask.resume();
                        Outcome::Nothing
                    }
                    Next::End(signal) => Outcome::End(signal),
                    Next::Stop(signal) => {
                        stops = Some(signal);
                        Outcome::Stop
                    }
                    Next::Handle(signal) => {
                        let info = signals.cause(signal);
                        handle_signal(p, state, info, seen.call)
                    }
                }
            });
            if let Some(signal) = stops {
                stop(k, signal);
            }
            outcome
        });
        let outcome = match outcome {
            Outcome::Stop => {
                stay_stopped();
                continue;
            }
            Outcome::Tell(info) => match tell_signal(state, &mut seen, info) {
                Outcome::Nothing => continue,
                Outcome::Changed => {
                    handled = true;
                    seen.call = None;
                    continue;
                }
                other => other,
            },
            other => other,
        };
        if trace::is_traced() && !matches!(outcome, Outcome::End(_)) {
            if kernel(|k| {
                me(k, |p| {
                    split(p).0.traced.as_ref().is_some_and(|t| t.is_due())
                })
            }) {
                continue;
            }
            handled |= matches!(outcome, Outcome::Changed);
            if trace::arm(state, seen.call.is_some() && !handled) {
                seen.is_changed = true;
                continue;
            }
        }
        return match (outcome, seen.call) {
            (Outcome::Nothing, Some(call)) if seen.is_changed && !handled => Outcome::Again(call),
            (Outcome::Nothing, _) if seen.is_changed || handled => Outcome::Changed,
            (other, _) => other,
        };
    }
}

/// Tells of a signal to who looks at this thread, and does what they say.
fn tell_signal(state: &mut State, seen: &mut Seen, info: Info) -> Outcome {
    let (signal, info) = seen.stop(state, info.signal, info, Moment::Other, u64::MAX);
    let next = kernel(|k| me(k, |p| p.signals.what(signal)));
    match next {
        Next::Nothing => Outcome::Nothing,
        Next::End(signal) => Outcome::End(signal),
        Next::Stop(signal) => {
            // That is told too, and here it lasts for as long as they want.
            let more = kernel(|k| {
                me(k, |p| {
                    let traced = split(p).0.traced.as_ref();
                    traced.map_or(0, |t| if t.is_seized { 128 << 8 } else { 0 })
                })
            });
            seen.stop(state, signal | more, info, Moment::Other, u64::MAX);
            Outcome::Nothing
        }
        Next::Handle(_) => {
            let call = seen.call;
            kernel(|k| {
                me(k, |p| {
                    let outcome = handle_signal(p, state, info, call);
                    let thread = split(p).0;
                    if matches!(outcome, Outcome::Changed) && trace::steps(thread) {
                        // To get to the handler was the step.
                        trace::has_stepped(thread);
                    }
                    outcome
                })
            })
        }
    }
}

/// Deals with the signals that have come, when a call is over. `call` is its number if a signal
/// interrupted it. Tells whether it has to be made again.
pub fn deal_with_signals(block: &mut Block, mut state: State, call: Option<u64>) -> bool {
    if call == Some(trace::BEFORE) {
        if trace::start_call(block, state) {
            return true;
        }
        finish(block, End::Signal(signals::KILL));
        return false;
    }
    match next_signal(&mut state, call, true) {
        Outcome::End(signal) => finish(block, End::Signal(signal)),
        // No program has to know that it stopped for a while.
        Outcome::Nothing if call.is_some() => {
            block.registers.ask_again(call.unwrap_or_default());
            return true;
        }
        Outcome::Again(call) => {
            crate::looked::ready_again(&mut state);
            block.restore(&state);
            #[cfg(target_os = "macos")]
            block.go_back();
            block.registers.ask_again(call);
            block.registers.set_place(state.words[PC]);
            return true;
        }
        _ => block.restore(&state),
    }
    false
}

/// Deals with the signals that have come to a thread that was calculating.
pub fn see_signals(state: &mut State) -> Then {
    match next_signal(state, None, false) {
        Outcome::End(signal) => {
            end_all(End::Signal(signal));
            Then::End
        }
        Outcome::Again(call) => Then::Call(call),
        _ => Then::Go,
    }
}

/// Deals with something wrong that a thread has done, in the same way.
pub fn fault(state: &mut State, mut info: Info) -> Then {
    if (info.signal, info.code) == (11, 1) {
        let how = match info.error {
            8 => Access::Run,
            1 => Access::Write,
            _ => Access::Read,
        };
        let (at, runs) = (info.address, how == Access::Run);
        let from = state.words[PC];
        let (done, there) = kernel(|k| {
            me(k, |p| {
                if p.memory.is_under_stack(at) {
                    // For the next time, as it has just been opened.
                    p.memory.watch_stack(at + PAGE);
                    return Ok((false, true));
                }
                let done = p.memory.turn(at, how, from)?;
                Ok::<_, Errno>((done, p.memory.is_given(at)))
            })
        })
        .unwrap_or_default();
        if done {
            return Then::Go;
        }
        // Wine has the address of the page that Windows keeps in a register, to write there.
        let page = crate::memory::real(at);
        let is_apart = page != at
            && kernel(|k| me(k, |p| Ok::<_, Errno>(p.memory.is_given(page)))).unwrap_or(false);
        if is_apart {
            let mut found = false;
            for word in &mut state.words[..PC] {
                found |= crate::memory::real(*word) != *word;
                *word = crate::memory::real(*word);
            }
            if found {
                return Then::Go;
            }
        }
        // Of a program, and which page, what it did and whether there is one.
        info.error = 4 | i32::from(there) | (info.error & 1) << 1 | i32::from(runs) << 4;
        info.code += i32::from(there);
    }
    match crate::looked::explain(state, info) {
        Wrong::As(real) => info = real,
        Wrong::Nothing => return Then::Go,
        Wrong::Call(number) => return Then::Call(number),
    }
    if *crate::calls::FAULTS {
        eprintln!("{} {info:x?} {:x?}", current(), state.words);
        // The last calls are among these.
        let stack: Vec<u64> = kernel(|k| {
            me(k, |p| {
                let words = (0..32).map(|i| p.memory.number(state.words[SP] + i * 8));
                Ok::<Vec<u64>, Errno>(words.map_while(Result::ok).collect())
            })
        })
        .unwrap_or_default();
        eprintln!("{stack:x?}");
        let code = kernel(|k| {
            me(k, |p| {
                let at = state.words[PC].wrapping_sub(16);
                p.memory.read(at, 32).map(<[u8]>::to_vec)
            })
        });
        eprintln!("{code:02x?}");
    }
    if trace::begins() {
        let mut seen = Seen::new(None);
        return match tell_signal(state, &mut seen, info) {
            Outcome::End(signal) => {
                end_all(End::Signal(signal));
                Then::End
            }
            _ if seen.call.is_some() => Then::Call(seen.call.unwrap_or_default()),
            _ => see_signals(state),
        };
    }
    let handled = kernel(|k| {
        me(k, |p| {
            let (thread, signals, memory) = split(p);
            signals.handles(&thread.mask, info.signal)
                && signals
                    .enter(&mut thread.mask, memory, state, info, None)
                    .is_ok()
        })
    });
    if !handled {
        end_all(End::Signal(info.signal));
        return Then::End;
    }
    Then::Go
}

fn end_all(end: End) {
    if is_guest() {
        kernel(|k| {
            give_back(k);
            k.end(current(), end);
        });
        return;
    }
    let many = MANY.load(Ordering::Relaxed);
    if many {
        shared::be_the_last();
    }
    kernel(|k| {
        if many {
            // For ever.
            let _ = me(k, stop_others);
        }
        k.end(current(), end);
    });
    if many {
        vanish();
    }
}

/// Ends this process.
pub fn finish(block: &mut Block, end: End) {
    trace::before_end(block, end);
    let all: Vec<_> = kernel(|k| {
        me(k, |p| {
            let each = p.threads.iter_mut();
            each.filter_map(|(&n, t)| Some((n, t.locks.take()?)))
                .collect()
        })
    });
    for (thread, locks) in all {
        locks.leave(thread);
    }
    end_all(end);
    after_end(block);
}

/// What this thread does when its process has ended: go on as the parent, if it was in its memory.
pub fn after_end(block: &mut Block) {
    if is_guest() {
        go_back(block);
    } else {
        block.leave();
    }
}

/// The time of the processor that a process or a thread has had, as the clock with this number
/// tells it. `None` if it is not one of those clocks.
fn processor_clock(k: &mut Kernel, clock: i32) -> Option<Result<Duration, Errno>> {
    const PROCESS: i32 = 2;
    if clock >= 0 && clock != PROCESS {
        return None;
    }
    // Of whom it is goes above the three last bits, the other way round.
    let (whose, of_thread, only_program) = match clock {
        PROCESS => (0, false, false),
        _ if clock & 3 == 3 => return Some(Err(Errno::INVAL)),
        _ => (!(clock >> 3) as u32, clock & 4 != 0, clock & 3 == 1),
    };
    let spent = if of_thread && (whose == 0 || whose == THREAD.get()) {
        Ok(usage::of_thread())
    } else if of_thread {
        let handle = me(k, |p| p.threads.get(&whose).map(|t| t.handle));
        handle.map(usage::of_this).ok_or(Errno::INVAL)
    } else {
        let whose = if whose == 0 { current() } else { whose };
        let process = k.processes.get(&whose);
        process.map(|p| p.usage.spent()).ok_or(Errno::INVAL)
    };
    Some(spent.map(|s| if only_program { s.user } else { s.all() }))
}

/// Serves the calls of this file, or says that it is another one.
pub fn serve(number: u64, mut a: [u64; 6]) -> Option<Answer> {
    let first = FIRST.load(Ordering::Relaxed);
    if first != 0 && matches!(number, 62 | 109 | 129 | 200 | 234 | 297 | 310 | 311 | 434) {
        // Who is the first for it is another for the rest.
        let count = if matches!(number, 234 | 297) { 2 } else { 1 };
        for one in a[..count].iter_mut().filter(|n| **n as u32 == 1) {
            *one = first.into();
        }
    }
    let answer = match number {
        // The ones about how to share the processor, for one that is not there. The number may be
        // of a thread.
        140 | 141 if a[0] == 0 && !has_thread(a[1]) => Err(Errno::SRCH),
        251 | 252 if a[0] == 1 && !has_thread(a[1]) => Err(Errno::SRCH),
        142..=145 | 148 | 203 | 204 | 314 | 315 if !has_thread(a[0]) => {
            Err(if (a[0] as i32) < 0 && !matches!(number, 203 | 204) {
                Errno::INVAL
            } else {
                Errno::SRCH
            })
        }
        13 | 14 | 128 if a[3] != 8 => Err(Errno::INVAL),
        130 if a[1] != 8 => Err(Errno::INVAL),
        101 => trace::requests::serve(a),
        203 => set_processors(a[0] as u32, a[1], a[2]),
        204 => processors_of(a[0] as u32, a[1], a[2]),
        13 => kernel(|k| me(k, |p| p.signals.action(&mut p.memory, a[0], a[1], a[2]))).map(|()| 0),
        14 => kernel(|k| {
            me(k, |p| {
                let (thread, _, memory) = split(p);
                thread.mask.block(memory, a[0], a[1], a[2])
            })
        })
        .map(|()| 0),
        // rt_sigtimedwait
        128 => {
            let until = match a[2] {
                0 => None,
                at => match crate::calls::time_at(at) {
                    Ok(time) => Some(Instant::now() + time),
                    Err(error) => return Some(Err(error)),
                },
            };
            wait(until, Err(Errno::AGAIN), |k| {
                me(k, |p| {
                    let (thread, signals, memory) = split(p);
                    let wanted = memory.number(a[0])?;
                    if let Some(signal) = signals.take(&mut thread.mask, wanted) {
                        if a[1] != 0 {
                            memory.put(a[1], &signals.cause(signal).bytes())?;
                        }
                        return Ok(u64::from(signal));
                    }
                    thread.waits = vec![Key::Signal];
                    Err(Errno::WAIT)
                })
            })
        }
        202 => futex::serve(a, crate::calls::time_at, |clock| {
            let (seconds, nanoseconds) = crate::calls::clock_time(clock)?;
            Ok(Duration::new(seconds.cast_unsigned(), nanoseconds))
        }),
        449 => futex::wait_any(a, crate::calls::time_at, |clock| {
            let (seconds, nanoseconds) = crate::calls::clock_time(clock)?;
            Ok(Duration::new(seconds.cast_unsigned(), nanoseconds))
        }),
        // process_vm_readv, process_vm_writev
        310 | 311 => copy_between(number == 311, a),
        // pause
        34 => wait(None, Ok(0), |_| Err(Errno::WAIT)),
        // rt_sigsuspend
        130 => {
            let old = kernel(|k| {
                me(k, |p| {
                    let new = p.memory.number(a[0])?;
                    split(p).0.mask.suspend(new);
                    Ok::<_, Errno>(())
                })
            });
            match old {
                Ok(()) => wait(None, Ok(0), |_| Err(Errno::WAIT)),
                Err(error) => Err(error),
            }
        }
        157 | 317 => return kernel(|k| me(k, |p| filters::serve(p, number, a))),
        // clock_gettime, clock_getres, for the clocks of the processor
        228 | 229 if a[0] == 2 || (a[0] as i32) < 0 => {
            return kernel(|k| {
                let time = match processor_clock(k, a[0] as i32)? {
                    Ok(time) => time,
                    Err(error) => return Some(Err(error)),
                };
                let time = match number {
                    228 => (time.as_secs().cast_signed(), time.subsec_nanos()),
                    _ if a[1] == 0 => return Some(Ok(0)),
                    _ => (0, 1),
                };
                let time = crate::calls::Structure::default().time(time).0;
                Some(me(k, |p| p.memory.put(a[1], &time)).map(|()| 0))
            });
        }
        39 => Ok(seen(current())),
        // getrusage, times
        98 => kernel(|k| {
            me(k, |p| {
                let spent = match a[0] as i32 {
                    0 => p.usage.spent(),
                    -1 => p.usage.children,
                    1 => usage::of_thread(),
                    _ => return Err(Errno::INVAL),
                };
                let resident = p.resident();
                p.memory.put(a[1], &spent.report(resident)).map(|()| 0)
            })
        }),
        100 => crate::calls::clock_time(1).and_then(|(seconds, nanoseconds)| {
            if a[0] != 0 {
                kernel(|k| {
                    me(k, |p| {
                        let all = [p.usage.spent(), p.usage.children].map(Spent::ticks);
                        let all = all.as_flattened().iter().flat_map(|t| t.to_le_bytes());
                        p.memory.put(a[0], &all.collect::<Vec<_>>())
                    })
                })?;
            }
            Ok(seconds.cast_unsigned() * 100 + u64::from(nanoseconds) / 10_000_000)
        }),
        186 => Ok(seen(THREAD.get())),
        // set_tid_address
        218 => {
            kernel(|k| me(k, |p| split(p).0.clear = a[0]));
            Ok(seen(THREAD.get()))
        }
        110 => kernel(|k| {
            me(k, |p| match p.first == current() && p.first != 0 {
                // It does not see who made it.
                true => Ok(0),
                false => Ok(seen(p.parent)),
            })
        }),
        61 => wait_child(a[0] as i32, a[1], a[2], a[3]),
        247 => wait_id(a),
        434 => {
            const CAN: u64 = files::NO_WAIT as u64;
            if a[0] as i32 <= 0 || a[1] & !CAN != 0 {
                return Some(Err(Errno::INVAL));
            }
            kernel(|k| open_process(k, a[0] as u32, a[1] as u32))
        }
        // pidfd_send_signal
        424 if a[3] != 0 => Err(Errno::INVAL),
        424 if a[2] != 0 => {
            let told = crate::calls::number_at(a[2]).map(|n| n as u32);
            match (told, kernel(|k| of_descriptor(k, a[0]))) {
                (Ok(signal), Ok(_)) if u64::from(signal) != a[1] => Err(Errno::INVAL),
                (Err(error), _) | (_, Err(error)) => Err(error),
                (_, Ok(process)) => queue(process, None, a[1], a[2]),
            }
        }
        424 => {
            let process = kernel(|k| of_descriptor(k, a[0]));
            process.and_then(|p| kill(p.cast_signed(), a[1]))
        }
        // prlimit, of one that is not there
        302 if a[0] != 0 && !kernel(|k| k.processes.contains_key(&(a[0] as u32))) => {
            Err(Errno::SRCH)
        }
        // capget, of one that is not there
        125 if crate::calls::number_at(a[0])
            .is_ok_and(|n| (n >> 32) as i32 > 0 && !has_thread(n >> 32)) =>
        {
            Err(Errno::SRCH)
        }
        // unshare, setns
        272 if a[0] & !SPACES == 0 && a[0] & SPACES != 0 && kernel(may_have_spaces) => {
            kernel(|k| {
                if a[0] & NEW_MOUNTS != 0 {
                    k.tree.first_spaces();
                    let space = k.tree.new_space();
                    me(k, |p| p.files.space = space);
                }
            });
            Ok(0)
        }
        308 if a[1] & !SPACES == 0 && kernel(may_have_spaces) => {
            kernel(|k| {
                let what = me(k, |p| p.files.what(a[0]))?;
                if let files::What::Node(id) = what
                    && let Some(at) = k.tree.spaces.iter().position(|s| *s == id)
                {
                    match at {
                        proc::OF_MOUNTS => me(k, |p| p.files.space = ROOT),
                        // The ones after the first of each are of mounts.
                        8.. => me(k, |p| p.files.space = id),
                        _ => {}
                    }
                }
                Ok(0)
            })
        }
        // unshare, of what a process with one thread does not share, or the counters
        272 if a[0] & !0x7e07_1f80 != 0 => Err(Errno::INVAL),
        272 if a[0] & !0x0005_1f00 == 0 && kernel(|k| me(k, |p| p.threads.len() == 1)) => Ok(0),
        62 => kill(a[0] as i32, a[1]),
        200 => kill_thread(None, a[0] as u32, a[1]),
        129 => queue(a[0] as u32, None, a[1], a[2]),
        297 => queue(a[0] as u32, Some(a[1] as u32), a[2], a[3]),
        234 => kill_thread(Some(a[0] as u32), a[1] as u32, a[2]),
        111 => kernel(|k| me(k, |p| Ok(u64::from(p.group)))),
        // getpgid, getsid
        121 | 124 => kernel(|k| {
            let which = if a[0] == 0 { current() } else { a[0] as u32 };
            let process = k.processes.get(&which).ok_or(Errno::SRCH)?;
            let answer = if number == 121 {
                process.group
            } else {
                process.session
            };
            Ok(u64::from(answer))
        }),
        // setpgid
        109 => kernel(|k| {
            let mine = current();
            let session = me(k, |p| p.session);
            let which = if a[0] == 0 { mine } else { a[0] as u32 };
            let group = if a[1] == 0 { which } else { a[1] as u32 };
            if (a[1] as i32) < 0 {
                return Err(Errno::INVAL);
            }
            let process = k.processes.get(&which).ok_or(Errno::SRCH)?;
            if which != mine && process.parent != mine {
                return Err(Errno::SRCH);
            }
            if which != mine && process.session == session && !process.files.holds_parent {
                return Err(Errno::ACCES);
            }
            let is_there = |p: &Process| p.group == group && p.session == session;
            if process.session != session
                || process.session == which
                || group != which && !k.processes.values().any(is_there)
            {
                return Err(Errno::PERM);
            }
            let process = k.processes.get_mut(&which).ok_or(Errno::SRCH)?;
            process.group = group;
            Ok(0)
        }),
        // setsid
        112 => kernel(|k| {
            me(k, |p| {
                if p.group == current() {
                    return Err(Errno::PERM);
                }
                (p.group, p.session) = (current(), current());
                Ok(u64::from(current()))
            })
        }),
        _ => return crate::timers::serve(number, a),
    };
    Some(answer)
}

/// Whether there is a process or a thread with this number. 0 is this one.
pub fn has_thread(number: u64) -> bool {
    let first = FIRST.load(Ordering::Relaxed);
    let number = match number as u32 {
        1 if first != 0 => first,
        number => number,
    };
    let has = |p: &Process| p.threads.contains_key(&number);
    number == 0 || kernel(|k| k.processes.contains_key(&number) || k.processes.values().any(has))
}

/// Sends the signal that some mistakes of a call bring, as writing to a pipe without readers.
pub fn own_mistake(signal: u32) {
    kernel(|k| {
        me(k, |p| {
            let (thread, signals, _) = split(p);
            let blocked = !Signals::takes(&thread.mask, signal);
            signals.raise(Some(&mut thread.mask), signal, blocked);
        });
    });
    LOOK.set(true);
}
