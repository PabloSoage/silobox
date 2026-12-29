//! The processes and the threads of Linux that run those of the container.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use crate::errno::Errno;
use crate::kernel::{Kernel, Process, Slot, Thread};
use crate::memory::{self, Memory, Snapshot};
use crate::shared::{self, SLOTS, kernel};
use crate::thread::{self, Block};

/// Takes back what this thread had of the system: nothing.
pub fn close() {}

/// Makes another thread of this process use only some processors.
pub fn keep_to(thread: usize, which: u64) {
    // SAFETY: Linux reads only that word. If it does not want it, everything is as it was.
    unsafe { libc::syscall(libc::SYS_sched_setaffinity, thread, 8, &raw const which) };
}

/// The same for this one.
pub fn use_processors(which: Option<u64>) {
    if let Some(which) = which {
        keep_to(0, which);
    }
}

/// Makes a thread look at its signals, if it is where it can be stopped, which only it knows: so
/// this never tells that it has been done, as it may be about to sleep.
pub fn interrupt((_, process): (usize, u32), known: &Thread, _may: impl Fn(u64) -> bool) -> bool {
    thread::interrupt(process, known.handle);
    false
}

/// Nothing has to be done in the processor: see [`watches`](crate::trace::watches).
pub fn set_debug(_process: (usize, u32), _thread: usize, all: &[u64; 8]) -> bool {
    crate::trace::watches::are_good(all)
}

/// A process whose memory is read or written. Nothing if it is this one.
pub struct Other(Option<u32>);

impl Other {
    /// The one in a slot, or this one.
    #[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
    pub fn new(which: Option<(usize, u32)>) -> Result<Self, Errno> {
        Ok(Self(which.map(|(_, process)| process)))
    }

    fn move_bytes(&self, how: libc::c_long, at: u64, bytes: (usize, usize)) -> Result<(), Errno> {
        let process = self.0.unwrap_or_else(std::process::id);
        let part = |start, size| libc::iovec {
            iov_base: start as *mut _,
            iov_len: size,
        };
        let (here, there) = (part(bytes.0, bytes.1), part(at as usize, bytes.1));
        /// The last arguments go in the stack, whole.
        const ONE: u64 = 1;
        // SAFETY: whoever calls this has that memory here, and of the other end Linux knows what
        // there is.
        let done = unsafe { libc::syscall(how, process, &here, ONE, &there, ONE, 0_u64) };
        match usize::try_from(done) {
            Ok(done) if done == bytes.1 => Ok(()),
            _ => Err(Errno::FAULT),
        }
    }

    /// Reads what is at an address, which has to be of its program.
    pub fn read(&self, at: u64, bytes: &mut [u8]) -> Result<(), Errno> {
        let to = (bytes.as_mut_ptr() as usize, bytes.len());
        self.move_bytes(libc::SYS_process_vm_readv, at, to)
    }

    /// Writes at an address, which has to be of its program.
    pub fn write(&self, at: u64, bytes: &[u8]) -> Result<(), Errno> {
        let from = (bytes.as_ptr() as usize, bytes.len());
        self.move_bytes(libc::SYS_process_vm_writev, at, from)
    }

    /// Writes there even if its program could not, which only it can do.
    pub fn force(&self, at: u64, bytes: &[u8]) -> Result<(), Errno> {
        if self.write(at, bytes).is_ok() {
            return Ok(());
        }
        if let Some(process) = self.0.filter(|&p| p != std::process::id()) {
            return match thread::write_there(process, at, bytes) {
                true => Ok(()),
                false => Err(Errno::IO),
            };
        }
        let page = at & !(memory::PAGE - 1);
        let size = (at + bytes.len() as u64 - page).next_multiple_of(memory::PAGE) as usize;
        let set = |rights| {
            // SAFETY: the pages are of the program, and nobody else in this process looks at them.
            unsafe { libc::mprotect(page as *mut _, size, rights) }
        };
        set(libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC);
        let done = self.write(at, bytes);
        set(libc::PROT_READ | libc::PROT_EXEC);
        done.map_err(|_| Errno::IO)
    }

    /// Stops all its threads, for it to be ended after that.
    pub fn stop(&self) -> bool {
        self.0.is_some_and(|process| {
            // SAFETY: takes no pointers.
            unsafe { libc::kill(process.cast_signed(), libc::SIGSTOP) == 0 }
        })
    }
}

/// How the others call this thread.
pub fn handle() -> usize {
    thread::number()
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

/// Ends this process of the system, when it had several threads: it cannot be left as new. Needs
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

/// The slot of the process that is being made.
static NEXT: AtomicUsize = AtomicUsize::new(0);

/// Makes a process for a child, with the memory of this one: Linux copies it as it is written.
pub fn make(_block: &Block) -> Result<Made, Errno> {
    let (slot, memory) = new_process(|k, slot| {
        // Nobody else gives it anything to do.
        k.slots[slot].taken = true;
        super::me(k, |p| p.memory.for_child())
    })?;
    Ok(Made {
        slot,
        memory,
        snapshot: None,
    })
}

/// Makes a process as this one, which waits for something to do. `prepare` does what has to be done
/// before with its slot.
pub fn new_process<T>(prepare: impl FnOnce(&mut Kernel, usize) -> T) -> Result<(usize, T), Errno> {
    let before = |k: &mut Kernel| {
        let all = k.slots.iter().skip(2);
        let free = all.take(SLOTS - 2).position(|s| !s.is_used);
        let slot = free.ok_or(Errno::AGAIN)? + 2;
        (k.slots[slot].is_used, k.slots[slot].maker) = (true, Some(super::slot()));
        NEXT.store(slot, Ordering::Relaxed);
        Ok::<_, Errno>((slot, prepare(k, slot)))
    };
    let after = |k: &mut Kernel, slot: usize, process: Option<u32>| match process {
        Some(process) => {
            // It may have said it itself, and even be over.
            let new = &mut k.slots[slot];
            if new.process == 0 && new.maker == Some(super::slot()) {
                new.process = process;
            }
            Ok(())
        }
        None => {
            if !k.slots[slot].taken {
                k.starting = k.starting.saturating_sub(1);
            }
            k.slots[slot] = Slot::default();
            Err(Errno::AGAIN)
        }
    };
    if super::has_several() {
        // With the lock no other thread changes what there is, though it may write in it.
        return kernel(|k| {
            let (slot, made) = before(k)?;
            after(k, slot, thread::fork(begin))?;
            Ok((slot, made))
        });
    }
    // Linux takes its time, and all the others would wait.
    let (slot, made) = kernel(before)?;
    let process = thread::fork(begin);
    kernel(|k| after(k, slot, process))?;
    Ok((slot, made))
}

/// What the new one does.
extern "C" fn begin() -> ! {
    shared::be_alone();
    super::be_alone();
    let slot = NEXT.load(Ordering::Relaxed);
    super::set_slot(slot);
    let is_wanted = kernel(|k| {
        let own = &mut k.slots[slot];
        if own.maker == Some(Slot::NOBODY) {
            *own = Slot::default();
            return false;
        }
        own.process = std::process::id();
        // Not the ones that a program has made.
        if !own.taken {
            own.maker = None;
            k.starting = k.starting.saturating_sub(1);
        }
        true
    });
    if is_wanted && let Err(error) = crate::worker::serve(slot) {
        eprintln!("silobox: {error}");
        // SAFETY: as in `vanish`.
        unsafe { libc::_exit(70) }
    }
    vanish()
}

/// Makes sure that somebody takes care of the exceptions of this process, which is not needed.
pub fn be_watched() {}

/// Ends a process of the system, and waits for it: until it is over, it could still take the lock,
/// and nobody would have it again. With the lock.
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
