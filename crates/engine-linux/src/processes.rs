//! The system calls about processes: to make them, to change their program, to wait for them...

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::ptr::null_mut;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_CONTROL_AMD64, GetThreadContext, ReadProcessMemory, WriteProcessMemory,
};
use windows_sys::Win32::System::Threading::{
    CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, CreateWaitableTimerExW, GetCurrentProcess,
    GetCurrentThread, INFINITE, PROCESS_DUP_HANDLE, PROCESS_QUERY_INFORMATION, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE, ResumeThread,
    SetThreadAffinityMask, SetWaitableTimer, SuspendThread, TIMER_ALL_ACCESS, TerminateProcess,
    WaitForMultipleObjects, WaitForSingleObject,
};

use crate::errno::Errno;
use crate::folders::{Asking, settle};
use crate::kernel::{End, Handle, Job, Kernel, Key, News, Process, SUPERVISOR, Thread};
use crate::memory::{Access, Memory, PAGE, Snapshot};
use crate::pipe::common;
use crate::shared::{self, SLOTS, kernel};
use crate::signals::{CHILD, CONTINUE, Info, Next, RAX, Signals, State};
use crate::thread::{Block, Registers};
use crate::timers::Timers;
use crate::tree::{Kind, ROOT, Tree};
use crate::usage::{Spent, Usage};
use crate::users::RUN;
use crate::users::User;
use crate::{Answer, elf, files, filters, futex, proc, rewrite, thread, usage};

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
    pointer: u64,
}

thread_local! {
    /// The process of Linux that this thread is of.
    static CURRENT: Cell<u32> = const { Cell::new(0) };
    static LENT: RefCell<Vec<Lent>> = const { RefCell::new(Vec::new()) };
    /// The number of this thread on Linux, and its event.
    static THREAD: Cell<u32> = const { Cell::new(0) };
    static EVENT: Cell<usize> = const { Cell::new(0) };
    static TIMER: Cell<usize> = const { Cell::new(0) };
    /// What [`handle`] says.
    static HANDLE_OF_THREAD: Cell<usize> = const { Cell::new(0) };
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
                stopped || signals.any(&thread.mask)
            })
        })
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

/// The handle of this thread, for the others to stop it.
fn handle() -> usize {
    if HANDLE_OF_THREAD.get() == 0 {
        let mut out = null_mut();
        // SAFETY: the first ones are always valid, and the pointer can be written. It is closed
        // when the thread ends.
        unsafe {
            let me = GetCurrentProcess();
            let thread = GetCurrentThread();
            DuplicateHandle(me, thread, me, &mut out, 0, 0, DUPLICATE_SAME_ACCESS);
        }
        HANDLE_OF_THREAD.set(out as usize);
    }
    HANDLE_OF_THREAD.get()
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
fn all_processors() -> u64 {
    u64::MAX >> (64 - proc::processors().clamp(1, 64))
}

/// Makes this thread use only some processors, or all again.
fn use_processors(which: Option<u64>) {
    thread_local! {
        static SOME: Cell<bool> = const { Cell::new(false) };
    }
    if SOME.replace(which.is_some()) || which.is_some() {
        // SAFETY: only takes numbers. If it is not possible, all is as before.
        unsafe { SetThreadAffinityMask(GetCurrentThread(), which.unwrap_or(!0) as usize) };
    }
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
        let which = u64::from_le_bytes(mask) & all_processors();
        if which == 0 {
            return Err(Errno::INVAL);
        }
        let own = current();
        let mut all = k.processes.iter_mut();
        let found = all.find_map(|(&p, process)| Some((p, process.threads.get_mut(&number)?)));
        let (process, thread) = found.ok_or(Errno::SRCH)?;
        thread.processors = Some(which);
        if process == own && number != THREAD.get() && thread.handle != 0 {
            // SAFETY: the handle is of this process, for as long as the thread is known.
            unsafe { SetThreadAffinityMask(thread.handle as HANDLE, which as usize) };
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

/// Says which process this one runs from now on.
pub fn set_current(process: u32) {
    filters::forget();
    CURRENT.set(process);
    THREAD.set(process);
    EVENT.set(SLOT.load(Ordering::Relaxed));
}

/// Makes sure that somebody takes care of the [exceptions](crate::deep) of this process.
pub fn be_watched() {
    let slot = SLOT.load(Ordering::Relaxed);
    if kernel(|k| k.slots[slot].watched) {
        return;
    }
    kernel(|k| {
        if !k.to_watch.contains(&slot) {
            k.to_watch.push(slot);
        }
        shared::wake(SUPERVISOR);
    });
    // It takes some milliseconds, once.
    while !kernel(|k| k.slots[slot].watched) {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Says which slot this process has.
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
    sleep_until(shared::event(event), until);
    asleep.store(false, Ordering::Relaxed);
}

fn sleep_until(event: HANDLE, until: Option<Instant>) {
    let Some(until) = until else {
        // SAFETY: the handle is never closed.
        unsafe { WaitForSingleObject(event, INFINITE) };
        return;
    };
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return;
    }
    if TIMER.get() == 0 {
        // SAFETY: takes no pointers. The normal wait is only right to some 15 ms.
        TIMER.set(unsafe {
            CreateWaitableTimerExW(
                std::ptr::null(),
                std::ptr::null(),
                CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                TIMER_ALL_ACCESS,
            )
        } as usize);
    }
    let timer = TIMER.get() as HANDLE;
    let time = -i64::try_from(left.as_nanos().div_ceil(100)).unwrap_or(i64::MAX);
    // SAFETY: both handles last as long as the process.
    unsafe {
        SetWaitableTimer(timer, &time, 0, None, null_mut(), 0);
        WaitForMultipleObjects(2, [event, timer].as_ptr(), 0, INFINITE);
    }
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
            let sent = me(k, |p| std::mem::take(&mut p.files.signals));
            for (group, number) in sent {
                signal_group(k, group, number);
            }
            let told = me(k, |p| std::mem::take(&mut p.files.told));
            for (process, info) in told {
                explain(k, process, info);
                signal(k, process, None, info.signal);
            }
            let (wakes, signals) = me(k, |p| {
                let stopped = p.stopped.is_some();
                let (thread, signals, _) = split(p);
                let signals = stopped || signals.any(&thread.mask);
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
                k.counters.gives_up(THREAD.get());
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
                k.counters.gives_up(THREAD.get());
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
        let user = me(k, |p| p.user.effective.0);
        let other = k.processes.get(&number).filter(|p| p.ended.is_none());
        let other = other.ok_or(Errno::SRCH)?;
        if user != 0 && user != other.user.real.0 {
            return Err(Errno::PERM);
        }
        let slot = other.slot;
        let process = if number == current() {
            // SAFETY: always right.
            unsafe { GetCurrentProcess() }
        } else {
            open(slot, k.slots[slot].process)?
        };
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
                // Never over the end of a page, to know how far it can go.
                let page = 4096 - at % 4096;
                let size = wanted.min(left).min(page);
                // Only what the program has there: nothing of ours.
                let other = k.processes.get(&number);
                if !other.is_some_and(|p| p.memory.allows(at, size, writes)) {
                    fails = true;
                    break 'all;
                }
                let mut bytes = vec![0; size as usize];
                let copied = me(k, |p| {
                    if writes {
                        bytes = p.memory.read(to, size)?.to_vec();
                    }
                    let mut moved = 0;
                    // SAFETY: the bytes are ours, and the others are of the program.
                    let good = unsafe {
                        if writes {
                            let from = bytes.as_ptr().cast();
                            WriteProcessMemory(process, at as _, from, bytes.len(), &mut moved)
                        } else {
                            let to = bytes.as_mut_ptr().cast();
                            ReadProcessMemory(process, at as _, to, bytes.len(), &mut moved)
                        }
                    };
                    if good == 0 {
                        return Err(Errno::FAULT);
                    }
                    if !writes {
                        p.memory.put(to, &bytes)?;
                    }
                    Ok(())
                });
                if copied.is_err() {
                    fails = true;
                    break 'all;
                }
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

/// Access to the process of Windows of another slot.
fn open(slot: usize, process: u32) -> Result<HANDLE, Errno> {
    static KNOWN: Mutex<Option<HashMap<usize, (u32, usize)>>> = Mutex::new(None);
    let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
    let known = known.get_or_insert_default();
    if let Some(&(number, handle)) = known.get(&slot) {
        if number == process {
            return Ok(handle as HANDLE);
        }
        // SAFETY: only the list had it.
        unsafe { CloseHandle(handle as HANDLE) };
    }
    let rights = PROCESS_SYNCHRONIZE
        | PROCESS_DUP_HANDLE
        | PROCESS_VM_OPERATION
        | PROCESS_VM_READ
        | PROCESS_VM_WRITE
        | PROCESS_QUERY_INFORMATION
        | PROCESS_TERMINATE;
    let handle = shared::open_process(process, rights);
    if handle.is_null() {
        known.remove(&slot);
        return Err(Errno::AGAIN);
    }
    known.insert(slot, (process, handle as usize));
    Ok(handle)
}

/// `fork`, `vfork`, and `clone` when it makes a process: the memory is copied to a process of
/// Windows that was waiting, at the same addresses, and that one goes on as the child.
pub fn fork(block: &mut Block, number: u64, a: [u64; 6]) -> Answer {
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
    let (flags, stack) = match number {
        56 => (a[0], a[1]),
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
    if flags & NEW_SPACES != 0 {
        return Err(Errno::PERM);
    }
    if flags & SHARE_THREAD != 0 {
        return add_thread(block, flags, a);
    }
    if number == 58 || flags & (VFORK | SHARE_MEMORY) == VFORK | SHARE_MEMORY {
        let pointer = (flags & SET_POINTER != 0).then_some(a[4]);
        let handle = (flags & HANDLE != 0).then_some(a[2]);
        let number = (flags & PARENT_NUMBER != 0).then_some(a[2]);
        return Ok(lend(block, stack, pointer, [handle, number]));
    }
    kernel(|k| {
        let (user, most) = me(k, |p| (p.user.real.0, p.files.limits[files::PROCESSES][0]));
        let same = k.processes.values().filter(|p| p.user.real.0 == user);
        if user != 0 && same.count() as u64 >= most {
            return Err(Errno::AGAIN);
        }
        Ok(())
    })?;
    let slot = take_worker()?;
    let (process, has_more) = kernel(|k| {
        let process = k.slots[slot].process;
        (process, me(k, |p| p.memory.has_more()))
    });
    // It may ask for memory, so not when the others are stopped.
    let to = has_more.then(|| open(slot, process)).transpose()?;
    let (parts, memory, others) = kernel(|k| {
        me(k, |p| {
            let others = stop_others(p);
            let memory = match to {
                Some(to) => p.memory.for_child(to),
                None => Ok(p.memory.clone()),
            };
            let parts = match &memory {
                Ok(memory) => memory.parts(block.registers.rsp),
                Err(_) => Vec::new(),
            };
            // The quick way: the child puts everything in its place while this one goes on.
            (Snapshot::new(parts).map(Box::new), memory, others)
        })
    });
    let (parts, snapshot) = match parts {
        Ok(snapshot) => (Vec::new(), Some(snapshot)),
        Err(parts) => (parts, None),
    };
    // Outside of the lock: only this thread is going to change this memory. Nothing here can ask
    // for memory, as one of the threads that are stopped may have been doing it.
    let copied = if parts.is_empty() {
        Ok(())
    } else {
        open(slot, process).and_then(|to| parts.iter().try_for_each(|part| part.copy(to)))
    };
    let_go(&others);
    // They count who has the pages of the files.
    kernel(|_| drop(parts));
    let (copied, memory) = match memory {
        Ok(memory) => (copied, Some(memory)),
        Err(error) => (Err(error), None),
    };
    if let Err(error) = copied {
        kernel(|_| drop((snapshot, memory)));
        // What it has got is of no use. Another will take its place.
        if let Ok(handle) = open(slot, process) {
            // SAFETY: one of ours, that was waiting.
            unsafe { terminate(handle) };
        }
        return Err(error);
    }
    let mut registers = block.registers.clone();
    registers.rax = 0;
    if stack != 0 {
        registers.rsp = stack;
    }
    let pointer = if flags & SET_POINTER != 0 {
        a[4]
    } else {
        block.pointer()
    };
    let child = kernel(|k| {
        let child = k.number();
        let new = me(k, |p| Process {
            memory: memory.unwrap_or_else(|| p.memory.clone()),
            files: p.files.fork(),
            signals: p.signals.fork(),
            user: p.user.child(),
            info: Rc::new(proc::Info {
                started: proc::ticks(),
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
            usage: Usage::default(),
            timers: Timers::default(),
            ended: None,
            stopped: None,
            news: None,
            handle: None,
            borrowed: false,
        });
        k.processes.insert(child, new);
        k.slots[slot].job = Some((
            child,
            Job::Go {
                registers: Box::new(registers.clone()),
                pointer,
                traps: rewrite::traps(),
                memory: snapshot,
                number: (flags & CHILD_NUMBER != 0).then_some(a[3]),
            },
        ));
        child
    });
    if flags & PARENT_NUMBER != 0 {
        kernel(|k| me(k, |p| p.memory.put(a[2], &child.to_le_bytes())))?;
    }
    if flags & HANDLE != 0 {
        kernel(|k| tell_handle(k, child, a[2]))?;
    }
    shared::wake(slot);
    Ok(u64::from(child))
}

/// A process of Windows with nothing to do. There is always one soon.
fn take_worker() -> Result<usize, Errno> {
    loop {
        let slot = wait(None, Ok(0), |k| match k.take_idle() {
            Some(slot) => Ok(slot as u64),
            None if k.slots.iter().skip(1).all(|s| s.taken) => Err(Errno::AGAIN),
            None => {
                set_waits(k, vec![Key::Worker]);
                Err(Errno::WAIT)
            }
        });
        match slot {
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
                memory: p.memory.clone(),
                files: p.files.fork(),
                signals: p.signals.fork(),
                user: p.user.child(),
                info: p.info.clone(),
                parent,
                group: p.group,
                session: p.session,
                slot: p.slot,
                threads: BTreeMap::from([(child, new)]),
                usage: Usage::default(),
                timers: Timers::default(),
                ended: None,
                stopped: None,
                news: None,
                handle: None,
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
    state.words[RAX] = u64::from(child);
    LENT.with_borrow_mut(|all| {
        all.push(Lent {
            child,
            parent,
            thread,
            state,
            pointer: block.pointer(),
        });
    });
    CURRENT.set(child);
    THREAD.set(child);
    if stack != 0 {
        block.registers.rsp = stack;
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
    block.set_pointer(lent.pointer);
    block.restore(&lent.state);
    kernel(|k| set_waits(k, Vec::new()));
    LOOK.set(true);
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
            let new = Thread {
                event,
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
    let registers = Registers {
        rax: 0,
        rsp: a[1],
        ..block.registers.clone()
    };
    let pointer = if flags & SET_POINTER != 0 {
        a[4]
    } else {
        block.pointer()
    };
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
            let _ = thread::run(registers, pointer);
            for own in [TIMER.get(), HANDLE_OF_THREAD.get()] {
                if own != 0 {
                    // SAFETY: only this thread had it, and nobody looks for it any more.
                    unsafe { CloseHandle(own as HANDLE) };
                }
            }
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

/// Stops the other threads of this process. With the lock, so none of them has it.
fn stop_others(process: &mut Process) -> Vec<usize> {
    #[repr(C, align(16))]
    struct Context(CONTEXT);
    let mine = THREAD.get();
    let others = process
        .threads
        .iter()
        .filter(|&(&n, t)| n != mine && t.handle != 0);
    let mut out = Vec::new();
    for (_, thread) in others {
        // SAFETY: a thread of ours. Asking for its registers makes sure that it has stopped.
        unsafe {
            let handle = thread.handle as HANDLE;
            SuspendThread(handle);
            let mut context: Context = std::mem::zeroed();
            context.0.ContextFlags = CONTEXT_CONTROL_AMD64;
            GetThreadContext(handle, &mut context.0);
            out.push(handle as usize);
        }
    }
    out
}

/// Undoes [`stop_others`].
fn let_go(threads: &[usize]) {
    for &handle in threads {
        // SAFETY: the thread is still there, as it could not go on.
        unsafe { ResumeThread(handle as HANDLE) };
    }
}

/// Ends a process of Windows, and waits for it. Windows only starts to end it: until it is over,
/// it could still take the lock, and nobody would have it again.
///
/// # Safety
///
/// The handle has to be of a process of ours, with the rights to end it and wait for it.
unsafe fn terminate(process: HANDLE) {
    // SAFETY: what the caller promises.
    unsafe {
        TerminateProcess(process, 1);
        WaitForSingleObject(process, INFINITE);
    }
}

/// Says that this process of Windows cannot be used for another program.
pub fn use_up() {
    MANY.store(true, Ordering::Relaxed);
}

/// Whether there are, or have been, several threads in this process of Windows.
pub fn has_several() -> bool {
    MANY.load(Ordering::Relaxed)
}

/// Ends this process of Windows, when it had several threads: it cannot be left as new. Needs
/// [`shared::be_the_last`] before.
fn vanish() -> ! {
    // SAFETY: the other threads are stopped, and none has the lock of the container.
    unsafe { TerminateProcess(GetCurrentProcess(), 0) };
    std::process::abort()
}

/// `exit`: ends this thread, and the process if it was the last.
pub fn end_thread(block: &mut Block, code: u8) {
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
        if let Some(thread) = me(k, |p| p.threads.remove(&THREAD.get()))
            && thread.event >= SLOTS
        {
            k.events.push(thread.event);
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

/// Changes the program of this process. Returns the registers to start with.
pub fn exec(path: &str, arguments: &[String], environment: &[String]) -> Result<Registers, Errno> {
    settle(|k| {
        let start = k.retry(|k| exec_in(k, path, arguments, environment));
        k.tree.root = ROOT;
        start
    })
}

fn exec_in(
    k: &mut Kernel,
    path: &str,
    arguments: &[String],
    environment: &[String],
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
    process.memory.clear()?;
    (process.user.able, process.user.keeps) = (false, false);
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
    rewrite::set_traps(&[]);
    let start = elf::load(
        &mut process.memory,
        codes,
        tree,
        &path,
        &arguments,
        environment,
        &process.user,
    );
    let Ok(start) = start else {
        // There is nothing to go back to.
        process.signals.kill();
        return Err(Errno::NOMEM);
    };
    let above = tree.path_under(tree.root, ROOT);
    process.info = Rc::new(proc::Info {
        path: above.trim_end_matches('/').to_owned() + &path,
        arguments,
        environment: environment.to_vec(),
        started: process.info.started,
    });
    for thread in process.threads.values_mut() {
        thread.name = None;
        thread.mask.exec();
    }
    process.signals.exec();
    process.timers.exec();
    process.files.exec(&mut k.tree);
    let mut keys = std::mem::take(&mut process.files.wakes);
    keys.push(Key::Released(current()));
    let released = std::mem::take(&mut process.files.released);
    keys.extend(k.unlock(released));
    k.wake(&keys);
    Ok(Registers {
        rcx: start.entry,
        rsp: start.stack,
        ..Registers::default()
    })
}

/// Says who makes the current call, for the files to know.
pub fn set_user(k: &mut Kernel) {
    let user = k.processes.get(&current()).map(|p| &p.user);
    let files = user.map_or((0, 0), User::for_files);
    k.tree.group = Some(files.1);
    let user = user.filter(|_| files.0 != 0);
    if user.is_some() || k.tree.user.is_some() {
        k.tree.user = user.map(|u| User {
            effective: files,
            ..u.clone()
        });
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
    block.registers = exec(&path, &arguments, &environment)?;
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
    settle(|k| {
        k.retry(|k| {
            set_user(k);
            let from = me(k, |p| p.files.current);
            let program = resolve(&k.tree, from, path, &mut arguments.to_vec())?;
            elf::check(&k.tree, &program)
        })
    })?;
    let slot = take_worker()?;
    let guest = is_guest();
    if !guest {
        shared::be_the_last();
    }
    kernel(|k| {
        let number = current();
        if guest {
            give_back(k);
        }
        let events = me(k, |p| {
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
                mask,
                rules,
                processors,
                ..Thread::default()
            };
            p.slot = slot;
            p.memory = p.memory.empty();
            let old = std::mem::replace(&mut p.threads, BTreeMap::from([(number, new)]));
            old.into_values().map(|t| t.event).collect::<Vec<_>>()
        });
        if !guest {
            k.events.extend(events.into_iter().filter(|&e| e >= SLOTS));
        }
        let job = Job::Exec {
            path: path.to_owned(),
            arguments: arguments.to_vec(),
            environment: environment.to_vec(),
        };
        k.slots[slot].job = Some((number, job));
        shared::wake(slot);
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
                Change::Alive(News::Stopped(signal)) => signal << 8 | 0x7f,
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
        for (&number, process) in &k.processes {
            let wanted = match which {
                -1 => true,
                0 => process.group == group,
                1.. => number == which.unsigned_abs(),
                _ => process.group == which.unsigned_abs(),
            };
            if process.parent != mine || number == mine || !wanted {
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
                    match state {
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
    }
    let Some(process) = k.processes.get_mut(&number) else {
        return;
    };
    let ends = process
        .threads
        .iter()
        .any(|(&n, t)| thread.is_none_or(|w| w == n) && process.signals.ends_with(&t.mask, signal));
    // The first process only gets the signals it has a handler for.
    let first = number == 1 && (ends || signal != 0 && process.signals.stops_with(signal));
    if signal == 0 || process.ended.is_some() || first {
        return;
    }
    let mut masks = process.threads.values_mut().map(|t| &mut t.mask);
    process.signals.oppose(&mut masks, signal);
    let waits = process.threads.len() == 1 && process.threads.values().all(|t| !t.waits.is_empty());
    if ends && !waits && number != current() && !process.borrowed {
        // It may be calculating, and never look. As this thread has the lock, that one is not
        // in the middle of a change.
        let slot = process.slot;
        if let Ok(handle) = open(slot, k.slots[slot].process) {
            // SAFETY: one of ours. The supervisor starts another in its place.
            unsafe { terminate(handle) };
            k.end(number, End::Signal(signal));
        }
    } else {
        k.raise(number, thread, signal);
        LOOK.set(true);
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
            if !process.signals.any(&thread.mask) && process.stopped.is_none() {
                continue;
            }
            let may = |at| process.memory.has(at) && !process.memory.is_detour(at);
            let done = thread.handle != 0
                && open(process.slot, k.slots[process.slot].process)
                    .is_ok_and(|p| thread::interrupt(p, thread.handle, thread.block, may));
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
    /// The registers are now the ones for a handler.
    Handler,
    /// There was nothing to do, or the process had stopped and goes on.
    Nothing,
    /// The process stops.
    Stop,
}

/// Deals with the signals that have come.
fn next_signal(state: &mut State, call: Option<u64>) -> Outcome {
    const WRONG: u32 = 11;
    loop {
        let outcome = kernel(|k| {
            let mut stops = None;
            let outcome = me(k, |p| {
                let stopped = p.stopped.is_some();
                let (thread, signals, memory) = split(p);
                if stopped && !signals.is_killed(&thread.mask) {
                    return Outcome::Stop;
                }
                match signals.next(&mut thread.mask) {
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
                        match signals.enter(&mut thread.mask, memory, state, info, call) {
                            Ok(()) => Outcome::Handler,
                            // Without a stack for the handler, it is a bad access, that may have a
                            // handler with another stack.
                            Err(_) if signal != WRONG => {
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
                                    Outcome::Handler
                                } else {
                                    Outcome::End(WRONG)
                                }
                            }
                            Err(_) => Outcome::End(WRONG),
                        }
                    }
                }
            });
            if let Some(signal) = stops {
                stop(k, signal);
            }
            outcome
        });
        if !matches!(outcome, Outcome::Stop) {
            return outcome;
        }
        stay_stopped();
    }
}

/// Deals with the signals that have come, when a call is over. `call` is its number if a signal
/// interrupted it. Tells whether it has to be made again.
pub fn deal_with_signals(block: &mut Block, mut state: State, call: Option<u64>) -> bool {
    match next_signal(&mut state, call) {
        Outcome::End(signal) => finish(block, End::Signal(signal)),
        // No program has to know that it stopped for a while.
        Outcome::Nothing if call.is_some() => {
            block.registers.rax = call.unwrap_or_default();
            return true;
        }
        _ => block.restore(&state),
    }
    false
}

/// Deals with the signals that have come to a thread that was calculating. `false` if that ends
/// the process.
pub fn see_signals(state: &mut State) -> bool {
    match next_signal(state, None) {
        Outcome::End(signal) => {
            end_all(End::Signal(signal));
            false
        }
        _ => true,
    }
}

/// Deals with something wrong that a thread has done, in the same way.
pub fn fault(state: &mut State, mut info: Info) -> bool {
    if (info.signal, info.code) == (11, 1) {
        let how = match info.error {
            8 => Access::Run,
            1 => Access::Write,
            _ => Access::Read,
        };
        let (at, runs) = (info.address, how == Access::Run);
        let from = state.words[crate::signals::RIP];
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
            return true;
        }
        // Wine has the address of the page that Windows keeps in a register, to write there.
        let page = crate::memory::real(at);
        let is_apart = page != at
            && kernel(|k| me(k, |p| Ok::<_, Errno>(p.memory.is_given(page)))).unwrap_or(false);
        if is_apart {
            let mut found = false;
            for word in &mut state.words[..crate::signals::RIP] {
                found |= crate::memory::real(*word) != *word;
                *word = crate::memory::real(*word);
            }
            if found {
                return true;
            }
        }
        // Of a program, and which page, what it did and whether there is one.
        info.error = 4 | i32::from(there) | (info.error & 1) << 1 | i32::from(runs) << 4;
        info.code += i32::from(there);
    }
    if *crate::calls::FAULTS {
        eprintln!("{} {info:x?} {:x?}", current(), state.words);
        // The last calls are among these.
        let stack: Vec<u64> = kernel(|k| {
            me(k, |p| {
                let words =
                    (0..32).map(|i| p.memory.number(state.words[crate::signals::RSP] + i * 8));
                Ok::<Vec<u64>, Errno>(words.map_while(Result::ok).collect())
            })
        })
        .unwrap_or_default();
        eprintln!("{stack:x?}");
        let code = kernel(|k| {
            me(k, |p| {
                let at = state.words[crate::signals::RIP].wrapping_sub(16);
                p.memory.read(at, 32).map(<[u8]>::to_vec)
            })
        });
        eprintln!("{code:02x?}");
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
    }
    handled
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
pub fn serve(number: u64, a: [u64; 6]) -> Option<Answer> {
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
        39 => Ok(u64::from(current())),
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
        186 => Ok(u64::from(THREAD.get())),
        // set_tid_address
        218 => {
            kernel(|k| me(k, |p| split(p).0.clear = a[0]));
            Ok(u64::from(THREAD.get()))
        }
        110 => kernel(|k| me(k, |p| Ok(u64::from(p.parent)))),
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
fn has_thread(number: u64) -> bool {
    let number = number as u32;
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
