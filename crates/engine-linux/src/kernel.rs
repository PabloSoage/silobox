//! The state of a container: its files and its processes.

use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::bridge;
use crate::counters::Counters;
use crate::files::Files;
use crate::host::Ends;
use crate::ipc::Segments;
use crate::locks::{Locks, Owner};
use crate::memory::{Memory, Snapshot};
use crate::net::Net;
use crate::pipe::{Common, key};
use crate::poll::Interests;
use crate::proc::Info;
use crate::processes;
use crate::queues::Queues;
use crate::rewrite::Codes;
use crate::shared::{self, SLOTS};
use crate::signals::{self, CHILD, HANG_UP, Mask, Signals};
use crate::thread::Registers;
use crate::timers::Timers;
use crate::trace::{self, Gone, Traced};
use crate::tree::{Id, Tree};
use crate::usage::Usage;
use crate::users::User;

/// Process of Windows that start the others.
pub const SUPERVISOR: usize = 0;
/// How many of them wait for something to do, at least.
pub const SPARE: usize = 4;

/// Something that a process may wait for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    /// Something to read or room to write in the pipe at this address.
    Pipe(usize),
    /// The same, for who only writes in it.
    Room(usize),
    /// Only to tell it: that there is something to read, which is nothing new for who writes.
    Data(usize),
    /// A child of this process to end.
    Child(u32),
    /// A process of Windows with nothing to do.
    Worker,
    /// A word of the memory that several processes share, by its place there.
    Word(u64),
    /// This process to go on after having stopped.
    Continued(u32),
    /// This thread to go on after having stopped for who looks at it.
    Traced(u32),
    /// Something for the thread that talks to the outside: a connection, or 0.
    Bridge(u32),
    /// A lock on a file to go away.
    Lock,
    /// A signal, even a blocked one.
    Signal,
    /// The program of this process, which started with `vfork`, to be another one or to end.
    Released(u32),
    /// Something to change in the counters with this number, or in this row of messages.
    Counters(u32),
    /// The same, for messages.
    Messages(u32),
    /// Something to ask to the devices of USB.
    Usb,
    /// The same to the serial ports.
    Ports,
    /// What this thread has asked to one.
    Transfer(u32),
}

impl Key {
    /// Whether who waits for `other` has to know of this.
    pub fn reaches(self, other: Self) -> bool {
        self == other
            || match (self, other) {
                (Self::Pipe(a), Self::Room(b)) | (Self::Data(a), Self::Pipe(b)) => a == b,
                _ => false,
            }
    }
}

/// What tells others about a process, even when it is not there any more: `pidfd`.
#[derive(Debug)]
pub struct Handle {
    /// Its number.
    pub process: u32,
    /// Whether it has ended.
    pub ended: bool,
}

/// How a process has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// With this code.
    Code(u8),
    /// Because of a signal.
    Signal(u32),
}

impl End {
    /// As shells tell it.
    pub fn code(self) -> i32 {
        match self {
            Self::Code(code) => i32::from(code),
            Self::Signal(signal) => 128 + signal.cast_signed(),
        }
    }
}

/// Something that a parent may want to know, besides the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum News {
    /// A signal has stopped the process.
    Stopped(u32),
    /// It goes on.
    Continued,
}

/// What a process of Windows has to do.
pub enum Job {
    /// Start a program.
    Exec {
        /// Its path.
        path: String,
        /// Its arguments.
        arguments: Vec<String>,
        /// Its environment.
        environment: Vec<String>,
    },
    /// Go on from a `fork`.
    Go {
        /// Where from.
        registers: Box<Registers>,
        /// Address of what belongs to the thread.
        pointers: [u64; 2],
        /// Where each `int3` leads.
        traps: Vec<(u64, u64)>,
        /// The memory, if it is not there yet.
        memory: Option<Box<Snapshot>>,
        /// Where the program wants its number.
        number: Option<u64>,
    },
}

/// A thread of Linux.
#[derive(Debug, Default)]
pub struct Thread {
    /// Its handle, in its process of Windows. 0 until it starts.
    pub handle: usize,
    /// The event that wakes it.
    pub event: usize,
    /// Where its [`crate::thread::Block`] is.
    pub block: u64,
    /// What it waits for.
    pub waits: Vec<Key>,
    /// When it has to look again, whatever happens.
    pub until: Option<Instant>,
    /// The most that a call without another limit waits.
    pub limit: Option<Duration>,
    /// The word of shared memory that it waits for, and with which bits.
    pub words: Vec<(u64, u32)>,
    /// The one that has woken it.
    pub woken: Option<u64>,
    /// What it does with signals.
    pub mask: Mask,
    /// Which calls it cannot make.
    pub rules: crate::filters::Rules,
    /// Address to clear when it ends.
    pub clear: u64,
    /// The list of the locks that others have to know that it had, if it ends with them.
    pub locks: Option<crate::futex::Locks>,
    /// What there is about who looks at it, if somebody does.
    pub traced: Option<Box<Traced>>,
    /// Its name, if it has given itself one.
    pub name: Option<String>,
    /// The processors that it may use, a bit for each, if they are not all.
    pub processors: Option<u64>,
}

/// A process of Linux.
pub struct Process {
    /// Its memory.
    pub memory: Memory,
    /// What it has open.
    pub files: Files,
    /// What it does with signals.
    pub signals: Signals,
    /// Who it runs as.
    pub user: User,
    /// What it says about its program.
    pub info: Rc<Info>,
    /// The process that has to know when it ends.
    pub parent: u32,
    /// Whether it lost its parent, and nobody waits for it: see [`Kernel::reaps`].
    pub is_left: bool,
    /// Its process group.
    pub group: u32,
    /// Its session.
    pub session: u32,
    /// The process of Windows that runs it.
    pub slot: usize,
    /// The one that ran its last child.
    pub last: Option<usize>,
    /// Its threads.
    pub threads: BTreeMap<u32, Thread>,
    /// The process that it sees as number 1, if it is not that of the container. If not, 0.
    pub first: u32,
    /// The time of the processor that it has used.
    pub usage: Usage,
    /// Its clocks.
    pub timers: Timers,
    /// Set when it has ended and its parent does not know yet.
    pub ended: Option<End>,
    /// The signal that has stopped it.
    pub stopped: Option<u32>,
    /// What its parent does not know yet.
    pub news: Option<News>,
    /// Who looked at it and has to know of its end before its parent does.
    pub told_first: Option<u32>,
    /// Whether it is in the memory of its parent, after a `vfork`.
    pub borrowed: bool,
    /// For those who want to know about it, if there is any.
    pub handle: Option<Common<Handle>>,
}

impl Process {
    /// How much of its memory is in the computer: that of the process of Windows, which also has
    /// silobox, but no more than what it can use.
    pub fn resident(&self) -> u64 {
        self.usage.resident().min(self.memory.size().1)
    }
}

/// A process of Windows.
#[derive(Default)]
pub struct Slot {
    /// Somebody is going to give it something to do.
    pub taken: bool,
    /// Somebody has made a process for it.
    #[cfg(target_os = "linux")]
    pub is_used: bool,
    /// The slot of the process that is going to give it something to do, until it does.
    pub maker: Option<usize>,
    /// Its number in Windows. 0 if there is none.
    pub process: u32,
    /// What it has to do next, and as which process of Linux.
    pub job: Option<(u32, Job)>,
    /// The memory of the program that has just ended, to take it back.
    pub left: Option<Memory>,
    /// What it still has in its memory, if it has something: see [`Kept`](crate::memory::Kept).
    pub kept: Option<u64>,
    /// Somebody waits for it to have nothing.
    pub has_to_clear: bool,
    /// Its last program has ended, and it is not among the ones with nothing to do yet.
    pub ends: bool,
    /// Its last program has read or written large files. For whoever does it next, it is much
    /// quicker to have the pages of the same ones in memory already.
    pub warm: bool,
    /// Somebody takes care of its [exceptions](crate::deep).
    pub watched: bool,
    /// The events of the threads that it had when its program ended. They may still be asleep in
    /// them, so nobody else can have them until the process is gone.
    pub events: Vec<usize>,
}

impl Slot {
    /// The maker of those that have been left alone before they started.
    pub const NOBODY: usize = usize::MAX;
}

/// It is not yet, but it is worth waiting for it.
#[derive(Debug)]
pub struct Soon;

/// The state of a container.
#[derive(Default)]
pub struct Kernel {
    /// The threads that have ended, for those who looked at them.
    pub gone: Vec<Gone>,
    /// Whether it is closed as much as it can be: without what few programs use and has had faults.
    pub is_tight: bool,
    /// The processors that its programs may use, a bit for each. Nothing for all.
    pub processors: Option<u64>,
    /// Whether nobody has to wait for those that lose their parent, as when there is another program
    /// first.
    pub reaps: bool,

    /// The most threads that there can be.
    pub most: Option<u64>,
    /// The files.
    pub tree: Tree,
    /// The network.
    pub net: Net,
    /// Memory shared by number.
    pub segments: Segments,
    /// Counters and messages by number.
    pub counters: Counters,
    /// Messages by name.
    pub queues: Queues,
    /// Which lists of open files depend on what.
    pub lists: Interests,
    /// Locks on files.
    pub locks: Locks,
    /// The processes.
    pub processes: BTreeMap<u32, Process>,
    /// Code already made ready to run.
    pub codes: Codes,
    /// Processes of Windows.
    pub slots: Vec<Slot>,
    /// Those with nothing to do.
    pub idle: Vec<usize>,
    /// How many are starting.
    pub starting: usize,
    /// What [`crate::thread::slot_numbers`] says in the first process.
    pub thread_slots: [u64; 7],
    /// What functions put in the stack to see if somebody writes over it. The same for all the
    /// processes, as one can start in the middle of a function, with `fork`.
    pub canary: u64,
    /// Events that no thread has.
    pub events: Vec<usize>,
    /// Threads that may be calculating and have a signal, for the supervisor to stop them.
    pub interrupts: Vec<(u32, u32)>,
    /// Slots that need somebody to take care of their exceptions.
    pub to_watch: Vec<usize>,
    /// Threads of the supervisor that wait, by their event, and what for.
    pub watchers: Vec<(usize, Vec<Key>)>,
    /// What the supervisor has open.
    pub ends: Ends,
    /// Programs started from outside, and how they have ended.
    pub asked: BTreeMap<u32, Option<End>>,
    /// Whether programs can use the graphics cards.
    pub graphics: bool,
    /// Which ones, or nothing for all.
    pub cards: Vec<u32>,
    /// The drivers for Vulkan of the cards, as files of Windows.
    pub vulkan: Vec<String>,
    /// Last number given to a process.
    pub last: u32,
}

impl Kernel {
    /// Wakes the processes that wait for any of these.
    pub fn wake(&mut self, keys: &[Key]) {
        let told = self.tree.watches.take_wakes();
        if !told.is_empty() {
            return self.wake(&[keys, &told].concat());
        }
        let lists = self.lists.tell(keys);
        if !lists.is_empty() {
            return self.wake_all(&[keys, &lists].concat());
        }
        self.wake_all(keys);
    }

    fn wake_all(&mut self, keys: &[Key]) {
        for key in keys {
            if let Key::Bridge(id) = key {
                bridge::kick(&mut self.net, *id);
            }
        }
        for (event, wanted) in &self.watchers {
            if wanted.iter().any(|w| keys.iter().any(|k| k.reaches(*w))) {
                shared::wake(*event);
            }
        }
        for process in self.processes.values() {
            for thread in process.threads.values() {
                if thread
                    .waits
                    .iter()
                    .any(|w| keys.iter().any(|k| k.reaches(*w)))
                {
                    shared::wake(thread.event);
                }
            }
        }
    }

    /// Takes locks away. Returns whom to wake.
    pub fn unlock(&mut self, released: Vec<(Owner, Option<Id>)>) -> Option<Key> {
        let mut any = false;
        for (owner, file) in released {
            any |= self.locks.clear(owner, file);
        }
        any.then_some(Key::Lock)
    }

    /// A number for a new process or thread.
    pub fn number(&mut self) -> u32 {
        loop {
            self.last = self.last % 0x3f_ffff + 1;
            if !self.processes.contains_key(&self.last) {
                break;
            }
        }
        self.last
    }

    /// Leaves a signal for a process, or for one of its threads, and makes it be seen.
    pub fn raise(&mut self, number: u32, thread: Option<u32>, signal: u32) {
        let Some(process) = self.processes.get_mut(&number) else {
            return;
        };
        let Process {
            threads, signals, ..
        } = process;
        let target = thread.or_else(|| {
            let ready = threads
                .iter()
                .filter(|(_, t)| Signals::takes(&t.mask, signal));
            // The first one, as on Linux: it may be waiting for this. If not, better one that waits.
            ready
                .max_by_key(|&(&n, t)| (n == number, !t.waits.is_empty()))
                .map(|(&n, _)| n)
        });
        let blocked = match thread {
            Some(n) => threads
                .get(&n)
                .is_some_and(|t| !Signals::takes(&t.mask, signal)),
            None => target.is_none(),
        };
        // Who looks at a thread gets to know about all of its signals.
        let is_traced = target.is_some_and(|n| threads.get(&n).is_some_and(|t| t.traced.is_some()));
        for thread in threads.values() {
            if thread.waits.contains(&Key::Signal) {
                shared::wake(thread.event);
            }
        }
        let mask = thread
            .and_then(|n| threads.get_mut(&n))
            .map(|t| &mut t.mask);
        signals.raise(mask, signal, blocked || is_traced);
        if let Some(number_of_thread) = target
            && let Some(thread) = threads.get(&number_of_thread)
            && signals.any(&thread.mask)
        {
            shared::wake(thread.event);
            if thread.waits.is_empty() {
                self.interrupts.push((number, number_of_thread));
                shared::wake(SUPERVISOR);
            }
        }
    }

    /// Takes a process of Windows that has nothing to do, and asks for more if few are left. Better
    /// one that has kept what is told, or else one that has nothing.
    pub fn take_idle(&mut self, kept: Option<u64>) -> Option<usize> {
        let find = |what| {
            let mut all = self.idle.iter();
            all.rposition(|&slot| self.slots[slot].kept == what)
        };
        let which = kept.and_then(|_| find(kept)).or_else(|| find(None));
        let which = which.or_else(|| self.idle.len().checked_sub(1));
        let slot = which.map(|which| self.take(which));
        if self.idle.len() + self.starting < SPARE {
            #[cfg(target_os = "linux")]
            shared::wake(shared::MOTHER);
            #[cfg(not(target_os = "linux"))]
            shared::wake(SUPERVISOR);
        }
        slot
    }

    /// To be told that a process of the system is no more: those that it was making have nobody to
    /// tell them what to do.
    pub fn leave_unborn(&mut self, maker: usize) {
        for (number, slot) in self.slots.iter_mut().enumerate() {
            if slot.maker != Some(maker) {
                continue;
            }
            match slot.process {
                // It will see it when it starts.
                0 => slot.maker = Some(Slot::NOBODY),
                process => {
                    crate::processes::body::end(number, process);
                    slot.maker = None;
                    // In the others, who has started it takes note of its end.
                    #[cfg(target_os = "linux")]
                    {
                        *slot = Slot::default();
                    }
                }
            }
        }
    }

    fn take(&mut self, which: usize) -> usize {
        let slot = self.idle.remove(which);
        self.slots[slot].taken = true;
        slot
    }

    /// Takes the one that ran the last child of who asks, if that has left it warm: the next one is
    /// likely to use the same files. `Err` if it is about to have nothing to do.
    pub fn take_warm(&mut self, slot: usize) -> Result<Option<usize>, Soon> {
        let Some(found) = self.slots.get(slot).filter(|s| s.warm && !s.taken) else {
            return Ok(None);
        };
        match self.idle.iter().rposition(|&s| s == slot) {
            Some(which) => Ok(Some(self.take(which))),
            None if found.ends => Err(Soon),
            None => Ok(None),
        }
    }

    /// Notes what a parent has to know about the end of a child, with its signal.
    fn explain_child(&mut self, parent: u32, child: u32, end: End) {
        let (code, status) = match end {
            End::Code(code) => (1, code.into()),
            End::Signal(signal) => (2, signal),
        };
        let user = self.processes.get(&child).map_or(0, |p| p.user.real.0);
        if let Some(parent) = self.processes.get_mut(&parent) {
            parent.signals.explain(signals::Info {
                signal: CHILD,
                error: 0,
                code,
                address: u64::from(child) | u64::from(user) << 32,
                value: status.into(),
            });
        }
    }

    /// To be called when who looked at a process that has ended knows it: now its parent.
    pub fn tell_parent(&mut self, number: u32) {
        let Some(process) = self.processes.get_mut(&number) else {
            return;
        };
        process.told_first = None;
        let (Some(end), parent) = (process.ended, process.parent) else {
            return;
        };
        let above = self.processes.get(&parent);
        if number != 1 && above.is_none_or(|p| p.ended.is_some() || p.signals.forgets_children()) {
            self.processes.remove(&number);
            return;
        }
        self.explain_child(parent, number, end);
        self.wake(&[Key::Child(parent)]);
        self.raise(parent, None, CHILD);
    }

    /// Ends a process: closes its files, and tells its parent and its children.
    pub fn end(&mut self, number: u32, end: End) {
        let Some(process) = self.processes.get_mut(&number) else {
            return;
        };
        if process.ended.is_some() {
            return;
        }
        process.ended = Some(end);
        process.usage.finish();
        let is_leader = process.session == number;
        let threads: Vec<_> = process.threads.keys().copied().collect();
        let mut watchers = Vec::new();
        for (which, thread) in std::mem::take(&mut process.threads) {
            if thread.event >= SLOTS && !process.borrowed {
                self.slots[process.slot].events.push(thread.event);
            }
            let Some(by) = thread.traced.as_ref().filter(|t| !t.leaves).map(|t| t.by) else {
                continue;
            };
            watchers.push(by);
            if which != number {
                self.gone.push(Gone {
                    by,
                    thread: which,
                    end,
                });
            } else if by != process.parent {
                process.told_first = Some(by);
            }
        }
        let is_waited_for = process.told_first.is_some();
        let empty = process.memory.empty();
        let memory = std::mem::replace(&mut process.memory, empty);
        if !process.borrowed {
            let slot = &mut self.slots[process.slot];
            slot.left = Some(memory);
            slot.ends = true;
            slot.warm = number == crate::processes::current() && crate::data::has_moved_much();
        }
        let last = (!process.borrowed).then_some(process.slot);
        process.files.close_all(&mut self.tree);
        self.tree.folders.end(number);
        let mut signals = std::mem::take(&mut process.files.signals);
        let mut keys = std::mem::take(&mut process.files.wakes);
        let mut released = std::mem::take(&mut process.files.released);
        if process.files.has_locks {
            released.push((Owner::Process(number), None));
        }
        for thread in threads {
            keys.extend(self.tree.usb.gives_up(thread));
        }
        let (parent, is_left) = (process.parent, process.is_left);
        keys.extend([Key::Child(parent), Key::Released(number)]);
        let handle = process.handle.clone();
        if let Some(parent) = self.processes.get_mut(&parent)
            && last.is_some()
        {
            parent.last = last;
        }
        if let Some(handle) = &handle {
            handle.borrow_mut().ended = true;
            keys.push(key(handle));
        }
        keys.extend(self.counters.end(number));
        for queue in self.queues.values() {
            queue.borrow_mut().forget(number);
        }
        keys.extend(self.unlock(released));
        let (mut orphans, mut told) = (Vec::new(), Vec::new());
        let mut heir = parent;
        while heir != 1
            && let Some(above) = self.processes.get(&heir)
            && !(above.user.adopts && above.ended.is_none())
        {
            heir = above.parent;
        }
        if heir == number || !self.processes.contains_key(&heir) {
            heir = 1;
        }
        for (&child, process) in &mut self.processes {
            if process.parent == number {
                process.parent = heir;
                process.is_left = self.reaps && heir == 1;
                if process.user.at_end != 0 {
                    told.push((child, process.user.at_end));
                }
                if process.ended.is_some() {
                    orphans.push(child);
                }
            }
        }
        if self.reaps && heir == 1 {
            // Nobody else is going to ask for them.
            for child in orphans.drain(..) {
                self.processes.remove(&child);
            }
        }
        if !orphans.is_empty() {
            keys.push(Key::Child(heir));
        }
        let parent_now = self.processes.get(&parent);
        let ignored =
            is_left || parent_now.is_none_or(|p| p.ended.is_some() || p.signals.forgets_children());
        for by in watchers {
            keys.push(Key::Child(by));
            self.explain_child(by, number, end);
            self.raise(by, None, CHILD);
        }
        if is_waited_for {
            // Its parent, after that one.
        } else if ignored && number != 1 {
            self.processes.remove(&number);
        } else {
            self.explain_child(parent, number, end);
            self.raise(parent, None, CHILD);
        }
        trace::leaves(self, number);
        if let Some(asked) = self.asked.get_mut(&number) {
            *asked = Some(end);
        }
        // Its terminal is not of anybody any more.
        if is_leader && let Some(terminal) = self.tree.terminal_of(number) {
            signals.push((terminal.borrow_mut().leave(), HANG_UP));
        }
        self.wake(&keys);
        for (group, signal) in signals {
            processes::signal_group(self, group, signal);
        }
        for (child, signal) in told {
            processes::signal(self, child, None, signal);
        }
        if number == 1 {
            shared::wake(SUPERVISOR);
        }
    }
}
