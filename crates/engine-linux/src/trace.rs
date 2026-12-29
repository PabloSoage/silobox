//! `ptrace`, from the side of the thread that somebody looks at.
//!
//! A thread only stops where all of its registers are known: before and after a call, when it does
//! something wrong, and where it sees its signals. It leaves them in the state of the container, for
//! [whoever looks at it](requests) to read and change, and waits there until it may go on.

use std::cell::Cell;

use crate::frame::{self, ANSWER, PC, State};
use crate::kernel::{End, Kernel, Key, Process, SUPERVISOR, Thread};
use crate::looked;
use crate::processes::{self, me, split};
use crate::shared::{self, kernel};
use crate::signals::{CHILD, Info, KILL};
use crate::thread::Block;

pub mod requests;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "linux/watches.rs"]
pub mod watches;

/// The signal of whatever is told that is not one.
pub const TRAP: u32 = 5;
/// What goes with it when a thread that was seized stops because it was asked to.
const ASKED: u32 = 128 << 8;
/// What a call that a signal interrupted answers for the one who looks. The program never sees it.
pub const INTERRUPTED: u64 = -512_i64 as u64;
/// The number of the call when there is none.
pub const NO_CALL: u64 = u64::MAX;
/// In place of the number of the call that a signal interrupted: that it has not been made yet.
pub const BEFORE: u64 = u64::MAX - 1;

/// What has to be told, in the order of Linux.
pub mod options {
    pub const CALLS_APART: u32 = 1;
    pub const FORK: u32 = 1 << 1;
    pub const VFORK: u32 = 1 << 2;
    pub const CLONE: u32 = 1 << 3;
    pub const EXEC: u32 = 1 << 4;
    pub const END: u32 = 1 << 6;
    pub const END_TOO: u32 = 1 << 20;
}

thread_local! {
    /// Whether somebody may be looking at this thread. If not, nothing here takes any time.
    static TRACED: Cell<bool> = const { Cell::new(false) };
}

/// How a thread goes on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Way {
    /// Until something happens.
    #[default]
    Free,
    /// Also until the next call starts or ends.
    Calls,
    /// For one instruction.
    Step,
}

/// Why it stopped, as far as calls go.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Moment {
    #[default]
    Other,
    CallStarts,
    CallEnds,
}

/// A thread that has stopped.
#[derive(Debug)]
pub struct Stop {
    /// The signal, and the event in the next bits.
    pub status: u32,
    pub info: Info,
    /// Whether nobody has been told yet.
    pub is_new: bool,
    /// Whether it has to be told again when it is asked to stop, or the process goes on.
    pub listens: bool,
    pub moment: Moment,
    pub state: State,
    /// The number of the call, or [`NO_CALL`].
    pub call: u64,
    /// Where `fs` and `gs` start.
    pub bases: [u64; 2],
    /// Where it really is, if that is in code that this engine has added, and what is told of it.
    place: u64,
    pub shown: u64,
    /// Whether its registers have been changed.
    pub is_changed: bool,
}

/// A thread that another process looks at.
#[derive(Debug, Default)]
pub struct Traced {
    /// Who does.
    pub by: u32,
    pub options: u32,
    /// Whether it did not have to stop for it.
    pub is_seized: bool,
    pub way: Way,
    /// The call that it is in, if its start has been told.
    inside: Option<u64>,
    /// The start of a call has just been told.
    is_told: bool,
    /// What it has to stop for, with what `PTRACE_GETEVENTMSG` tells.
    due: Vec<(u32, u64)>,
    /// It has been asked to stop.
    pub is_asked: bool,
    pub message: u64,
    pub stop: Option<Stop>,
    /// It may go on, with this signal.
    pub goes_on: Option<u32>,
    /// Nobody looks from then on.
    pub leaves: bool,
    /// The debug registers.
    #[cfg(target_arch = "x86_64")]
    pub debug: [u64; 8],
    /// What there was where they are, the last time.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub watched: [u64; 4],
}

impl Traced {
    /// Whether there is something to stop for.
    pub fn is_due(&self) -> bool {
        self.is_asked || !self.due.is_empty()
    }

    /// Notes something that happened.
    pub fn happens(&mut self, event: u32, message: u64) {
        self.due.push((TRAP | event << 8, message));
    }

    /// For what a thread makes, if whoever looks at it wants to look at that too.
    fn child(&self) -> Self {
        let status = if self.is_seized { TRAP | ASKED } else { 19 };
        Self {
            by: self.by,
            options: self.options,
            is_seized: self.is_seized,
            due: Vec::from([(status, 0)]),
            ..Self::default()
        }
    }
}

/// The end of a thread, or of a process that is not of who looked at it, for them to know.
pub struct Gone {
    pub by: u32,
    pub thread: u32,
    pub end: End,
}

/// How a thread that had stopped goes on.
#[derive(Default)]
struct Goes {
    signal: u32,
    info: Info,
    is_changed: bool,
    call: u64,
}

/// Whether somebody may be looking at this thread.
pub fn is_traced() -> bool {
    TRACED.get()
}

/// Says that somebody looks at this thread, or not any more.
pub fn set_traced(is: bool) {
    TRACED.set(is);
}

/// Whether a thread that starts has to stop first.
pub fn begins() -> bool {
    let is = kernel(|k| me(k, |p| split(p).0.traced.is_some()));
    TRACED.set(is);
    is
}

/// Leaves this thread stopped, with `state`, which may come back changed.
fn stop(state: &mut State, status: u32, info: Info, moment: Moment, call: u64) -> Goes {
    let own = processes::thread();
    let bases = [crate::thread::own_pointer(), crate::thread::other_pointer()];
    kernel(|k| {
        #[cfg(target_os = "linux")]
        crate::patches::undo(k);
        let by = me(k, |p| {
            let place = state.words[PC];
            let shown = p.memory.shown_place(place);
            let (thread, ..) = split(p);
            let traced = thread.traced.as_mut()?;
            let mut state = state.clone();
            state.words[PC] = shown;
            frame::set_step(&mut state, false);
            traced.goes_on = None;
            traced.stop = Some(Stop {
                status,
                info,
                is_new: true,
                listens: false,
                moment,
                state,
                call,
                bases,
                place,
                shown,
                is_changed: false,
            });
            Some(traced.by)
        });
        if let Some(by) = by {
            tell(k, by, own, 4, status & 0x7f);
        }
    });
    loop {
        let goes = kernel(|k| {
            me(k, |p| {
                let (thread, signals, _) = split(p);
                let is_killed = signals.is_killed(&thread.mask);
                let Some(traced) = &mut thread.traced else {
                    thread.waits.clear();
                    return Some(Goes::default());
                };
                if traced.goes_on.is_none() && !traced.leaves && !is_killed {
                    thread.waits = vec![Key::Traced(own)];
                    return None;
                }
                thread.waits.clear();
                let mut goes = Goes {
                    signal: traced.goes_on.take().unwrap_or(0),
                    ..Goes::default()
                };
                if let Some(stop) = traced.stop.take() {
                    *state = shared::privately(|| stop.state.clone());
                    #[cfg(target_os = "macos")]
                    crate::thread::set_own_pointer(stop.bases[0]);
                    if state.words[PC] == stop.shown {
                        state.words[PC] = stop.place;
                    }
                    (goes.info, goes.is_changed, goes.call) =
                        (stop.info, stop.is_changed, stop.call);
                }
                if traced.leaves {
                    thread.traced = None;
                    TRACED.set(false);
                }
                Some(goes)
            })
        });
        if let Some(goes) = goes {
            return goes;
        }
        processes::pause(None);
    }
}

/// Tells who looks at a thread that something has happened to it.
fn tell(k: &mut Kernel, by: u32, thread: u32, code: i32, status: u32) {
    if let Some(process) = k.processes.get_mut(&by) {
        process.signals.explain(Info {
            signal: CHILD,
            error: 0,
            code,
            address: thread.into(),
            value: status.into(),
        });
    }
    k.wake(&[Key::Child(by)]);
    k.raise(by, None, CHILD);
}

/// If a thread is stopped, and whoever looks at it waits for more, tells that there is. Returns whether
/// that was so.
pub fn listens(k: &mut Kernel, number: u32) -> bool {
    let mut all = k.processes.values_mut();
    let thread = all.find_map(|p| p.threads.get_mut(&number));
    let Some(traced) = thread.and_then(|t| t.traced.as_mut()) else {
        return false;
    };
    let Some(stop) = traced.stop.as_mut().filter(|s| s.listens) else {
        return false;
    };
    (stop.listens, stop.is_new, stop.status) = (false, true, TRAP | ASKED);
    let by = traced.by;
    tell(k, by, number, 4, TRAP);
    true
}

/// What a thread that is looked at has done until it goes on.
pub struct Seen {
    /// Whether its registers are now the ones of the state.
    pub is_changed: bool,
    /// The call that was interrupted, if it still has to be made again.
    pub call: Option<u64>,
    /// Whether it has stopped. What it was let go for since then is not done yet.
    has_stopped: bool,
}

impl Seen {
    pub fn new(call: Option<u64>) -> Self {
        Self {
            is_changed: false,
            call,
            has_stopped: false,
        }
    }

    /// Stops the thread. Returns the signal that it goes on with, and why.
    pub fn stop(
        &mut self,
        state: &mut State,
        status: u32,
        info: Info,
        moment: Moment,
        call: u64,
    ) -> (u32, Info) {
        let answer = state.words[ANSWER];
        let number = self.call.unwrap_or(call);
        let mut place = None;
        if self.call.is_some() {
            place = (moment != Moment::CallEnds).then_some(state.words[PC]);
            looked::show_again(state, moment);
        }
        let goes = stop(state, status, info, moment, number);
        self.has_stopped = true;
        self.is_changed |= goes.is_changed;
        let is_again = looked::hide_again(state, answer, place, self.is_changed);
        if goes.is_changed {
            self.call = (is_again && goes.call != NO_CALL).then_some(goes.call);
        }
        let info = if goes.signal == goes.info.signal {
            goes.info
        } else {
            Info {
                signal: goes.signal,
                ..Info::default()
            }
        };
        (goes.signal, info)
    }

    /// Stops for all that there is to tell besides signals. `is_end` tells whether a call is over.
    pub fn stop_for_events(&mut self, state: &mut State, is_end: bool) {
        while TRACED.get() {
            let is_done = is_end && self.call.is_none() && !self.has_stopped;
            let found = kernel(|k| me(k, |p| next(split(p).0, is_end, is_done)));
            let Some((status, moment, call)) = found else {
                return;
            };
            let info = Info {
                signal: status & 0x7f,
                code: match status {
                    // As when something wrong is done, and as when it is sent.
                    TRAP if moment == Moment::Other => looked::STEPPED,
                    _ if status & 0x7f != TRAP => 0,
                    _ => status.cast_signed(),
                },
                address: processes::own_number(),
                ..Info::default()
            };
            let (signal, _) = self.stop(state, status, info, moment, call);
            if signal != 0 && moment != Moment::Other {
                let own = processes::thread();
                kernel(|k| k.raise(processes::current(), Some(own), signal));
            }
        }
    }
}

/// The next thing to stop for. `is_end` tells whether a call is over, and `is_done`, whether that was
/// the instruction that it had to do.
fn next(thread: &mut Thread, is_end: bool, is_done: bool) -> Option<(u32, Moment, u64)> {
    let Some(traced) = &mut thread.traced else {
        TRACED.set(false);
        return None;
    };
    if !traced.due.is_empty() {
        let (status, message) = traced.due.remove(0);
        traced.message = message;
        return Some((status, Moment::Other, NO_CALL));
    }
    if is_end {
        let inside = traced.inside.take();
        if let Some(call) = inside
            && traced.way == Way::Calls
        {
            return Some((call_status(traced), Moment::CallEnds, call));
        }
        if is_done && traced.way == Way::Step {
            // The one that it had to do was the call.
            traced.way = Way::Free;
            return Some((TRAP, Moment::Other, inside.unwrap_or(NO_CALL)));
        }
    }
    if std::mem::take(&mut traced.is_asked) {
        return Some((TRAP | ASKED, Moment::Other, NO_CALL));
    }
    None
}

fn call_status(traced: &Traced) -> u32 {
    match traced.options & options::CALLS_APART {
        0 => TRAP,
        _ => TRAP | 0x80,
    }
}

/// Whether a call has to be told before it is made.
pub fn tells_start(number: u64) -> bool {
    /// From there on, they are of this engine: the drivers of the cards make them.
    const OWN: u64 = 1000;
    TRACED.get()
        && number < OWN
        && kernel(|k| {
            me(k, |p| {
                let Some(traced) = &mut split(p).0.traced else {
                    return false;
                };
                if std::mem::take(&mut traced.is_told) {
                    traced.inside = Some(number);
                    return false;
                }
                traced.way == Way::Calls
            })
        })
}

/// Tells that a call starts. What is asked for may be changed. `false` if the process has to end.
pub fn start_call(block: &mut Block, mut state: State) -> bool {
    let number = block.registers.number();
    // In others it is where the first thing that is given to it goes.
    #[cfg(target_arch = "x86_64")]
    {
        state.words[ANSWER] = i64::from(-crate::errno::Errno::NOSYS.0).cast_unsigned();
    }
    let status = kernel(|k| {
        me(k, |p| {
            let traced = split(p).0.traced.as_mut()?;
            traced.is_told = true;
            Some(call_status(traced))
        })
    });
    let mut call = number;
    if let Some(status) = status {
        let info = Info {
            signal: TRAP,
            code: status.cast_signed(),
            address: processes::own_number(),
            ..Info::default()
        };
        let goes = stop(&mut state, status, info, Moment::CallStarts, number);
        call = goes.call;
        if goes.signal != 0 {
            let own = processes::thread();
            kernel(|k| k.raise(processes::current(), Some(own), goes.signal));
        }
    }
    block.restore(&state);
    #[cfg(target_arch = "x86_64")]
    block.registers.ask_again(call);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    block.go_back();
    #[cfg(target_os = "macos")]
    {
        block.registers.set_number(call);
        block.go_back();
    }
    block.registers.set_place(state.words[PC]);
    !kernel(|k| {
        me(k, |p| {
            let (thread, signals, _) = split(p);
            signals.is_killed(&thread.mask)
        })
    })
}

/// Makes the thread stop again after an instruction, if that is how it goes on. With `again`, that is
/// a call that a signal interrupted. Returns whether it is already done.
pub fn arm(state: &mut State, again: bool) -> bool {
    if !TRACED.get() {
        return false;
    }
    let steps = kernel(|k| {
        me(k, |p| {
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            if watches::look(p, state.words[PC]).is_some() {
                return true;
            }
            let traced = split(p).0.traced.as_ref();
            traced.is_some_and(|t| t.way == Way::Step)
        })
    });
    looked::step(state, steps, again)
}

/// Whether the thread goes on for only one instruction.
pub fn steps(thread: &Thread) -> bool {
    let traced = thread.traced.as_ref();
    traced.is_some_and(|t| t.way == Way::Step)
}

/// Notes that the instruction for which a thread was let go is done.
pub fn has_stepped(thread: &mut Thread) {
    if let Some(traced) = &mut thread.traced {
        traced.way = Way::Free;
        traced.due.push((TRAP, 0));
    }
}

/// Notes that a thread has made another one, or a process. `event` is which of the three ways it
/// was. Returns what the new one starts with.
pub fn makes(thread: &mut Thread, event: u32, child: u32) -> Option<Box<Traced>> {
    let traced = thread.traced.as_mut()?;
    if traced.options & 1 << event == 0 {
        return None;
    }
    traced.happens(event, child.into());
    Some(Box::new(traced.child()))
}

/// Whether what a thread makes is to be looked at too.
pub fn follows(thread: &Thread) -> bool {
    const ALL: u32 = options::FORK | options::VFORK | options::CLONE;
    let traced = thread.traced.as_ref();
    traced.is_some_and(|t| t.options & ALL != 0)
}

/// Notes that a process is running another program.
pub fn runs(process: &mut Process) {
    let number = processes::thread();
    if let Some(traced) = &mut split(process).0.traced {
        if traced.options & options::EXEC != 0 {
            traced.happens(4, number.into());
        } else if !traced.is_seized {
            traced.happens(0, 0);
        }
    }
}

/// Stops a thread that is about to end, if whoever looks at it wants to see it as it was.
pub fn before_end(block: &Block, end: End) {
    if !TRACED.get() {
        return;
    }
    let message = match end {
        End::Code(code) => u64::from(code) << 8,
        End::Signal(KILL) => return,
        End::Signal(signal) => signal.into(),
    };
    let status = kernel(|k| {
        me(k, |p| {
            let traced = split(p).0.traced.as_mut()?;
            let wants = traced.options & options::END != 0;
            // Only once: the end of the last thread is also the one of the process.
            traced.options &= !options::END;
            traced.message = message;
            wants.then_some(TRAP | 6 << 8)
        })
    });
    if let Some(status) = status {
        let info = Info {
            signal: TRAP,
            code: status.cast_signed(),
            address: processes::own_number(),
            ..Info::default()
        };
        stop(&mut block.state(), status, info, Moment::Other, NO_CALL);
    }
}

/// Notes the end of a thread for whoever looks at it, who is told.
pub fn ends(k: &mut Kernel, number: u32, thread: &Thread, end: End) {
    if let Some(traced) = &thread.traced {
        let (by, thread) = (traced.by, number);
        k.gone.push(Gone { by, thread, end });
        k.wake(&[Key::Child(by)]);
    }
}

/// To be called when a process ends, for those that it was looking at.
pub fn leaves(k: &mut Kernel, number: u32) {
    k.gone.retain(|g| g.by != number);
    let mut ended = Vec::new();
    for (&which, process) in &k.processes {
        if process.told_first == Some(number) {
            ended.push(which);
        }
    }
    for which in ended {
        k.tell_parent(which);
    }
    let mut events = Vec::new();
    for (&which, process) in &mut k.processes {
        let mut ends = false;
        for (&thread, it) in &mut process.threads {
            let Some(traced) = it.traced.as_mut().filter(|t| t.by == number) else {
                continue;
            };
            ends |= traced.options & options::END_TOO != 0;
            traced.leaves = true;
            traced.due.clear();
            if traced.stop.is_none() {
                it.traced = None;
            }
            events.push(it.event);
            if ends && it.waits.is_empty() {
                k.interrupts.push((which, thread));
            }
        }
        if ends {
            process.signals.kill();
        }
    }
    for event in events {
        shared::wake(event);
    }
    if !k.interrupts.is_empty() {
        shared::wake(SUPERVISOR);
    }
}

/// What there is to tell to a process that waits, about the threads that it looks at.
pub enum Found {
    /// None of the ones that it waits for.
    Nobody,
    /// Some, but nothing has happened to them.
    Nothing,
    Stopped(u32, u32),
    Ended(u32, End),
}

/// Looks for what to tell. With `takes`, it is not told again.
pub fn find(k: &mut Kernel, mine: u32, wanted: impl Fn(u32, u32) -> bool, takes: bool) -> Found {
    let mut found = Found::Nobody;
    for process in k.processes.values_mut() {
        let group = process.group;
        for (&thread, it) in &mut process.threads {
            let Some(traced) = it.traced.as_mut().filter(|t| t.by == mine) else {
                continue;
            };
            if !wanted(thread, group) {
                continue;
            }
            if let Some(stop) = traced.stop.as_mut().filter(|s| s.is_new) {
                stop.is_new = !takes;
                return Found::Stopped(thread, stop.status);
            }
            found = Found::Nothing;
        }
    }
    let gone = k
        .gone
        .iter()
        .position(|g| g.by == mine && wanted(g.thread, u32::MAX));
    if let Some(place) = gone {
        let (thread, end) = (k.gone[place].thread, k.gone[place].end);
        if takes {
            k.gone.remove(place);
        }
        return Found::Ended(thread, end);
    }
    found
}

/// Whether a signal is one that a thread that is looked at has to be told of.
pub fn is_told(process: &Process, thread: Option<u32>, signal: u32) -> bool {
    let mut all = process.threads.iter();
    signal != KILL && all.any(|(&n, t)| t.traced.is_some() && thread.is_none_or(|w| w == n))
}
