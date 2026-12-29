//! The processes and the threads of Windows that run those of Linux.

use std::cell::Cell;
use std::collections::HashMap;
use std::ptr::null_mut;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_CONTROL_AMD64, GetThreadContext, ReadProcessMemory, WriteProcessMemory,
};
use windows_sys::Win32::System::Threading::{
    CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, CreateWaitableTimerExW, GetCurrentProcess,
    GetCurrentThread, INFINITE, PROCESS_DUP_HANDLE, PROCESS_QUERY_INFORMATION,
    PROCESS_SUSPEND_RESUME, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, PROCESS_VM_OPERATION,
    PROCESS_VM_READ, PROCESS_VM_WRITE, ResumeThread, SetThreadAffinityMask, SetWaitableTimer,
    SuspendThread, TIMER_ALL_ACCESS, TerminateProcess, WaitForMultipleObjects, WaitForSingleObject,
};

use super::{SLOT, THREAD, me, take_worker};
use crate::errno::Errno;
use crate::kernel::{Process, SUPERVISOR, Thread};
use crate::memory::{Memory, Snapshot};
use crate::shared::{self, kernel};
use crate::thread::{self, Block};

thread_local! {
    static TIMER: Cell<usize> = const { Cell::new(0) };
    /// What [`handle`] says.
    static HANDLE_OF_THREAD: Cell<usize> = const { Cell::new(0) };
}

/// Takes back what this thread had of Windows, as it is going to end.
pub fn close() {
    for own in [TIMER.get(), HANDLE_OF_THREAD.get()] {
        if own != 0 {
            // SAFETY: only this thread had it, and nobody looks for it any more.
            unsafe { CloseHandle(own as HANDLE) };
        }
    }
}

/// Makes another thread of this process use only some processors.
pub fn keep_to(thread: usize, which: u64) {
    // SAFETY: the handle is of this process, for as long as the thread is known.
    unsafe { SetThreadAffinityMask(thread as HANDLE, which as usize) };
}

/// Makes a thread look at its signals, if it is where it can be stopped.
pub fn interrupt((slot, process): (usize, u32), known: &Thread, may: impl Fn(u64) -> bool) -> bool {
    open(slot, process).is_ok_and(|p| thread::interrupt(p, known.handle, known.block, may))
}

/// Changes the debug registers of a thread that waits. `known` is its handle.
pub fn set_debug((slot, process): (usize, u32), known: usize, all: &[u64; 8]) -> bool {
    open(slot, process).is_ok_and(|p| thread::set_debug(p, known, all))
}

/// A process whose memory is read or written.
pub struct Other(HANDLE);

windows_link::link!("ntdll.dll" "system" fn NtSuspendProcess(process: HANDLE) -> i32);

impl Other {
    /// The one in a slot, or this one.
    pub fn new(which: Option<(usize, u32)>) -> Result<Self, Errno> {
        match which {
            Some((slot, process)) => open(slot, process).map(Self),
            // SAFETY: always right.
            None => Ok(Self(unsafe { GetCurrentProcess() })),
        }
    }

    /// Reads what is at an address, which has to be of its program.
    pub fn read(&self, at: u64, bytes: &mut [u8]) -> Result<(), Errno> {
        let (to, size, mut moved) = (bytes.as_mut_ptr().cast(), bytes.len(), 0);
        // SAFETY: the bytes are ours, and the others are of the program.
        let good = unsafe { ReadProcessMemory(self.0, at as _, to, size, &mut moved) };
        if good == 0 { Err(Errno::FAULT) } else { Ok(()) }
    }

    /// Writes at an address, which has to be of its program.
    pub fn write(&self, at: u64, bytes: &[u8]) -> Result<(), Errno> {
        let (from, size, mut moved) = (bytes.as_ptr().cast(), bytes.len(), 0);
        // SAFETY: as in `read`.
        let good = unsafe { WriteProcessMemory(self.0, at as _, from, size, &mut moved) };
        if good == 0 { Err(Errno::FAULT) } else { Ok(()) }
    }

    /// Writes there even if its program could not. Nobody else sees it.
    pub fn force(&self, at: u64, bytes: &[u8]) -> Result<(), Errno> {
        crate::memory::force(self.0, at, bytes)
    }

    /// Stops all its threads, for it to be ended after that.
    pub fn stop(&self) -> bool {
        // SAFETY: the handle has the right to do it.
        unsafe { NtSuspendProcess(self.0) >= 0 }
    }
}

/// The handle of this thread, for the others to stop it.
pub fn handle() -> usize {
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

/// Makes this thread use only some processors, or all again.
pub fn use_processors(which: Option<u64>) {
    thread_local! {
        static SOME: Cell<bool> = const { Cell::new(false) };
    }
    if SOME.replace(which.is_some()) || which.is_some() {
        // SAFETY: only takes numbers. If it is not possible, all is as before.
        unsafe { SetThreadAffinityMask(GetCurrentThread(), which.unwrap_or(!0) as usize) };
    }
}

/// Waits for an event, or until the time comes. It may come back before for no reason.
pub fn sleep_until(event: usize, until: Option<Instant>) {
    /// For how long it looks before it sleeps, if the last time it was soon. Windows needs some
    /// microseconds to wake a thread, and those who talk to each other answer before.
    const LOOKS: Duration = Duration::from_micros(15);
    /// What is soon.
    const SOON: Duration = Duration::from_micros(40);
    thread_local! {
        static WAS_SOON: Cell<bool> = const { Cell::new(false) };
    }
    let start = Instant::now();
    if WAS_SOON.get() {
        loop {
            for _ in 0..32 {
                if shared::is_told(event) {
                    return;
                }
                std::hint::spin_loop();
            }
            if start.elapsed() > LOOKS {
                break;
            }
        }
    }
    if !shared::falls_asleep(event) {
        return;
    }
    wait_for(shared::event(event), start, until);
    shared::is_awake(event);
    WAS_SOON.set(start.elapsed() < SOON);
}

/// The same, with the handle.
fn wait_for(event: HANDLE, start: Instant, until: Option<Instant>) {
    /// How much later than asked Windows may come back, in milliseconds, and some more.
    const LATE: u128 = 32;
    let Some(until) = until else {
        // SAFETY: the handle is never closed.
        unsafe { WaitForSingleObject(event, INFINITE) };
        return;
    };
    let mut left = until.saturating_duration_since(start);
    if left.is_zero() {
        return;
    }
    // Most of the time somebody comes long before, and a clock would be one more thing to ask for.
    if left.as_millis() > 2 * LATE {
        let time = u32::try_from(left.as_millis() - LATE).unwrap_or(INFINITE - 1);
        // SAFETY: as above.
        if unsafe { WaitForSingleObject(event, time) } != WAIT_TIMEOUT {
            return;
        }
        left = until.saturating_duration_since(Instant::now());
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
        | PROCESS_SUSPEND_RESUME
        | PROCESS_TERMINATE;
    let handle = shared::open_process(process, rights);
    if handle.is_null() {
        known.remove(&slot);
        return Err(Errno::AGAIN);
    }
    known.insert(slot, (process, handle as usize));
    Ok(handle)
}

/// Stops the other threads of this process. With the lock, so none of them has it.
pub fn stop_others(process: &mut Process) -> Vec<usize> {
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

/// Ends this process of Windows, when it had several threads: it cannot be left as new. Needs
/// [`shared::be_the_last`] before.
pub fn vanish() -> ! {
    // SAFETY: the other threads are stopped, and none has the lock of the container.
    unsafe { TerminateProcess(GetCurrentProcess(), 0) };
    std::process::abort()
}

/// What a child needs to start.
pub struct Made {
    /// The process of Windows for it.
    pub slot: usize,
    /// Its memory.
    pub memory: Memory,
    /// What it still has to put there.
    pub snapshot: Option<Box<Snapshot>>,
}

/// Gets a process ready for a child, with the memory of this one.
pub fn make(block: &Block) -> Result<Made, Errno> {
    /// Windows puts its own in each process at random, and it may be where this one has memory.
    const TRIES: u32 = 40;
    let mut tries = 0;
    loop {
        tries += 1;
        match try_to_make(block) {
            Err((_, true)) if tries < TRIES => {}
            other => return other.map_err(|e| e.0),
        }
    }
}

/// With an error, tells whether it is only of the process that was going to be the child.
fn try_to_make(block: &Block) -> Result<Made, (Errno, bool)> {
    let other = |e: Errno| (e, false);
    let shape = kernel(|k| me(k, |p| p.memory.shape()));
    let slot = take_worker(shape).map_err(other)?;
    let (process, has_more) = kernel(|k| {
        let process = k.slots[slot].process;
        (process, me(k, |p| p.memory.has_more()))
    });
    if has_more {
        clean(slot).map_err(other)?;
    }
    // It may ask for memory, so not when the others are stopped.
    let to = has_more.then(|| open(slot, process)).transpose();
    let to = to.map_err(other)?;
    let (parts, memory, others) = kernel(|k| {
        me(k, |p| {
            let others = stop_others(p);
            let memory = match to {
                Some(to) => p.memory.for_child(to),
                None => Ok(p.memory.clone()),
            };
            let parts = match &memory {
                Ok(memory) => memory.parts(block.registers.stack()),
                Err(_) => Vec::new(),
            };
            // The stacks tell there when they overflow only from when a thread uses them.
            let memory = memory.map(|m| m.for_new(shape));
            // The quick way: the child puts everything in its place while this one goes on.
            let snapshot = Snapshot::new(parts, shape).map(Box::new);
            (snapshot, memory, others)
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
        clean(slot)
            .and_then(|()| open(slot, process))
            .and_then(|to| parts.iter().try_for_each(|part| part.copy(to)))
    };
    let_go(&others);
    // They count who has the pages of the files.
    kernel(|_| drop(parts));
    let is_taken = memory.is_err();
    let made = match (memory, copied) {
        (Ok(memory), Ok(())) => Ok(memory),
        (memory, copied) => Err((copied.err().or(memory.as_ref().err().copied()), memory)),
    };
    let memory = match made {
        Ok(memory) => memory,
        Err((error, memory)) => {
            kernel(|_| drop((snapshot, memory)));
            // What it has got is of no use. Another will take its place.
            if let Ok(handle) = open(slot, process) {
                // SAFETY: one of ours, that was waiting.
                unsafe { terminate(handle) };
            }
            return Err((error.unwrap_or(Errno::NOMEM), is_taken));
        }
    };
    Ok(Made {
        slot,
        memory,
        snapshot,
    })
}

/// Waits until a process that has been taken has nothing in its memory. Asks for no memory.
fn clean(slot: usize) -> Result<(), Errno> {
    const LONGEST: Duration = Duration::from_secs(5);
    let is_clean = || {
        kernel(|k| {
            let slot = &mut k.slots[slot];
            slot.has_to_clear = slot.kept.is_some();
            !slot.has_to_clear
        })
    };
    if is_clean() {
        return Ok(());
    }
    shared::wake(slot);
    let start = Instant::now();
    while !is_clean() {
        if start.elapsed() > LONGEST {
            return Err(Errno::NOMEM);
        }
        std::thread::yield_now();
    }
    Ok(())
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

/// Ends a process of Windows. The supervisor starts another in its place. With the lock.
pub fn end(slot: usize, process: u32) -> bool {
    let handle = open(slot, process);
    if let Ok(handle) = handle {
        // SAFETY: one of ours.
        unsafe { terminate(handle) };
    }
    handle.is_ok()
}
