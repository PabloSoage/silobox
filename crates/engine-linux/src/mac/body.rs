//! The processes and the threads of macOS that run those of Linux.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use crate::errno::Errno;
use crate::kernel::{Process, Thread};
use crate::memory::{self, Memory, Snapshot};
use crate::ports::{self, PROCESSES, Right};
use crate::shared::{self, kernel};
use crate::thread::{self, Block};

/// Takes back what this thread had of macOS: nothing.
pub fn close() {}

/// Makes another thread of this process use only some processors. macOS chooses them itself.
pub fn keep_to(_thread: usize, _which: u64) {}

/// The same for this one.
pub fn use_processors(_which: Option<u64>) {}

/// Makes a thread look at its signals, if it is where it can be stopped, which only it knows: so
/// this never tells that it has been done, as it may be about to sleep.
pub fn interrupt((_, process): (usize, u32), known: &Thread, _may: impl Fn(u64) -> bool) -> bool {
    thread::interrupt(process, known.event);
    false
}

/// A process whose memory is read or written. Nothing if it is this one.
pub struct Other(Option<Right>);

unsafe extern "C" {
    fn mach_vm_read_overwrite(task: Right, at: u64, size: u64, to: u64, out: *mut u64) -> i32;
    fn mach_vm_write(task: Right, at: u64, from: usize, size: u32) -> i32;
    fn task_suspend(task: Right) -> i32;
    fn mach_vm_protect(task: Right, at: u64, size: u64, most: i32, rights: i32) -> i32;
    fn mach_vm_region(
        task: Right,
        at: *mut u64,
        size: *mut u64,
        kind: i32,
        info: *mut i32,
        count: *mut u32,
        object: *mut Right,
    ) -> i32;
    fn vm_machine_attribute(
        task: Right,
        at: usize,
        size: usize,
        which: u32,
        value: *mut i32,
    ) -> i32;
}

impl Other {
    /// The one in a slot, or this one.
    pub fn new(which: Option<(usize, u32)>) -> Result<Self, Errno> {
        let right = which.map(|(slot, process)| open(slot, process));
        Ok(Self(right.transpose()?))
    }

    /// Reads what is at an address, which has to be of its program.
    pub fn read(&self, at: u64, bytes: &mut [u8]) -> Result<(), Errno> {
        let at = memory::there(at);
        let (to, size, mut done) = (bytes.as_mut_ptr(), bytes.len(), 0);
        // SAFETY: whoever calls this knows that the program has it, and there is room.
        let result = unsafe {
            match self.0 {
                None => {
                    std::ptr::copy(at as *const u8, to, size);
                    0
                }
                Some(task) => mach_vm_read_overwrite(task, at, size as u64, to as u64, &mut done),
            }
        };
        if result == 0 {
            Ok(())
        } else {
            Err(Errno::FAULT)
        }
    }

    /// Writes at an address, which has to be of its program.
    pub fn write(&self, at: u64, bytes: &[u8]) -> Result<(), Errno> {
        let at = memory::there(at);
        let (from, size) = (bytes.as_ptr(), bytes.len());
        // SAFETY: as in `read`.
        let result = unsafe {
            match self.0 {
                None => {
                    std::ptr::copy(from, at as *mut u8, size);
                    0
                }
                Some(task) => mach_vm_write(task, at, from as usize, size as u32),
            }
        };
        if result == 0 {
            Ok(())
        } else {
            Err(Errno::FAULT)
        }
    }

    /// This one.
    pub fn own() -> Self {
        Self(None)
    }

    fn right(&self) -> Right {
        self.0.unwrap_or_else(ports::own)
    }

    /// Changes what may be done with the page of an address.
    fn protect(&self, at: u64, rights: i32) -> Result<(), Errno> {
        let page = memory::there(at) & !(memory::PAGE - 1);
        // SAFETY: takes no pointers, and the page is of the program.
        match unsafe { mach_vm_protect(self.right(), page, memory::PAGE, 0, rights) } {
            0 => Ok(()),
            _ => Err(Errno::IO),
        }
    }

    /// Lets the program write in the page of an address, and not run it.
    pub fn let_write(&self, at: u64) -> Result<(), Errno> {
        self.protect(at, libc::PROT_READ | libc::PROT_WRITE)
    }

    /// Does not let it do anything there.
    pub fn close(&self, at: u64) -> Result<(), Errno> {
        self.protect(at, libc::PROT_NONE)
    }

    /// What may be done now with what is at an address.
    fn rights(&self, at: u64) -> Result<i32, Errno> {
        /// `VM_REGION_BASIC_INFO_64`
        const BASIC: i32 = 9;
        const COUNT: usize = 9;
        let (mut at, mut size, mut object) = (memory::there(at), 0, 0);
        let (mut info, mut count) = ([0; COUNT], COUNT as u32);
        // SAFETY: there is room for all that it tells.
        let result = unsafe {
            mach_vm_region(
                self.right(),
                &mut at,
                &mut size,
                BASIC,
                info.as_mut_ptr(),
                &mut count,
                &mut object,
            )
        };
        if result == 0 {
            Ok(info[0])
        } else {
            Err(Errno::IO)
        }
    }

    /// Writes there even if its program could not. Nobody else sees it.
    pub fn force(&self, at: u64, bytes: &[u8]) -> Result<(), Errno> {
        /// `VM_PROT_COPY`
        const COPY: i32 = 0x10;
        /// `MATTR_CACHE`, and `MATTR_VAL_CACHE_FLUSH`
        const CACHE: u32 = 1;
        const FLUSH: i32 = 6;
        // Each page may have other rights.
        let here = bytes.len().min((memory::PAGE - at % memory::PAGE) as usize);
        let (first, rest) = bytes.split_at(here);
        let old = self.rights(at)?;
        self.protect(at, libc::PROT_READ | libc::PROT_WRITE | COPY)?;
        let place = memory::there(at);
        // SAFETY: the program has it, and it can be written now. The value can be too.
        let done = unsafe {
            let done = mach_vm_write(self.right(), place, first.as_ptr() as usize, here as u32);
            let mut value = FLUSH;
            vm_machine_attribute(self.right(), place as usize, here, CACHE, &mut value);
            done
        };
        self.protect(at, old)?;
        match done {
            0 if rest.is_empty() => Ok(()),
            0 => self.force(at + here as u64, rest),
            _ => Err(Errno::IO),
        }
    }

    /// Stops all its threads, for it to be ended after that.
    pub fn stop(&self) -> bool {
        // SAFETY: takes no pointers.
        self.0
            .is_some_and(|task| unsafe { task_suspend(task) } == 0)
    }
}

/// The right to the process of macOS of another slot.
fn open(slot: usize, process: u32) -> Result<Right, Errno> {
    static KNOWN: Mutex<Option<HashMap<usize, (u32, Right)>>> = Mutex::new(None);
    shared::privately(|| {
        let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
        let known = known.get_or_insert_default();
        if let Some(&(number, right)) = known.get(&slot) {
            if number == process {
                return Ok(right);
            }
            ports::drop_right(right);
            known.remove(&slot);
        }
        let (right, [number, _]) = ports::ask(PROCESSES + slot as u64).ok_or(Errno::AGAIN)?;
        if number != u64::from(process) {
            ports::drop_right(right);
            return Err(Errno::AGAIN);
        }
        known.insert(slot, (process, right));
        Ok(right)
    })
}

/// How the others call this thread.
pub fn handle() -> usize {
    thread::port() as usize
}

/// Waits for an event, or until the time comes.
pub fn sleep_until(event: usize, until: Option<Instant>) {
    let left = until.map(|u| u.saturating_duration_since(Instant::now()));
    if left.is_none_or(|l| !l.is_zero()) {
        shared::wait_event(event, left);
    }
}

/// Stops the other threads of this process. They cannot change what is shared any more, so what
/// they do does not matter.
pub fn stop_others(_process: &mut Process) -> Vec<usize> {
    Vec::new()
}

/// Ends this process of macOS, when it had several threads: it cannot be left as new. Needs
/// [`shared::be_the_last`] before.
pub fn vanish() -> ! {
    // SAFETY: nothing of this process has to be done before.
    unsafe { libc::_exit(0) }
}

/// What a child needs to start.
pub struct Made {
    /// Its slot.
    pub slot: usize,
    /// Its memory.
    pub memory: Memory,
    /// What it still has to put there: nothing.
    pub snapshot: Option<Box<Snapshot>>,
}

/// Gets a process ready for a child, with the memory of this one.
pub fn make(_block: &Block) -> Result<Made, Errno> {
    let slot = super::take_worker(None)?;
    let process = kernel(|k| k.slots[slot].process);
    let memory = open(slot, process)
        // With the lock no other thread changes what there is, though it may write in it.
        .and_then(|to| kernel(|k| super::me(k, |p| p.memory.for_child(to))));
    if memory.is_err() {
        // What it has got is of no use. Another will take its place.
        kernel(|_| end(slot, process));
    }
    Ok(Made {
        slot,
        memory: memory?,
        snapshot: None,
    })
}

/// Makes sure that somebody takes care of the exceptions of this process, which is not needed.
pub fn be_watched() {}

/// Ends a process of macOS, and waits for it: until it is over, it could still take the lock, and
/// nobody would have it again. With the lock.
pub fn end(_slot: usize, process: u32) -> bool {
    if process == 0 {
        return false;
    }
    // SAFETY: takes no pointers.
    unsafe { libc::kill(process.cast_signed(), libc::SIGKILL) };
    while !shared::is_over(process) {
        std::thread::yield_now();
    }
    true
}
