//! Signals.
//!
//! They reach a thread when it comes out of a system call, when it does something wrong, or, if
//! it is calculating, because the supervisor makes it stop.

use crate::errno::Errno;
use crate::memory::Memory;

/// The one that a parent gets when a child ends.
pub const CHILD: u32 = 17;
/// The one for writing to a pipe that nobody reads.
pub const PIPE: u32 = 13;
/// The one for a file that is longer than what the process can write.
pub const TOO_LONG: u32 = 25;
/// The one that timers send.
pub const ALARM: u32 = 14;
/// The terminal has gone away.
pub const HANG_UP: u32 = 1;
/// Ctrl+C.
pub const INTERRUPT: u32 = 2;
/// Ctrl+\\.
pub const QUIT: u32 = 3;
/// Goes on after having stopped.
pub const CONTINUE: u32 = 18;
/// Ctrl+Z.
pub const TERMINAL_STOP: u32 = 20;
/// Reading from a terminal that another group has.
pub const TERMINAL_IN: u32 = 21;
/// Writing there.
pub const TERMINAL_OUT: u32 = 22;
/// The terminal has another size.
pub const RESIZED: u32 = 28;
/// The one that nobody can avoid.
pub const KILL: u32 = 9;
const STOP: u32 = 19;
/// From this one on, all the times that a signal is sent count.
const QUEUED: u32 = 32;
/// The ones that stop a process: a bit for each.
const STOPS: u64 = 0b1111 << (STOP - 1);

const IGNORE: u64 = 1;
const NO_STOPS: u64 = 1;
const NO_WAIT: u64 = 2;
const ON_STACK: u64 = 0x0800_0000;
const RESTART: u64 = 0x1000_0000;
const NO_DEFER: u64 = 0x4000_0000;
const ONCE: u64 = 0x8000_0000;
/// Marks a call to be made again, in a field of the frame that Linux does not use.
const AGAIN: u64 = 0x7369_6c6f_626f_7801;

/// Sizes of what goes to the stack of the program.
const CONTEXT: usize = 304;
const FRAME: usize = 8 + CONTEXT + 128;
/// In the context: the other stack, the registers, where the vectors are, the mark and the
/// blocked signals.
const STACK: usize = 16;
const REGISTERS: usize = 40;
const VECTORS: usize = REGISTERS + 23 * 8;
const MARK: usize = REGISTERS + 24 * 8;
const BLOCKED: usize = 296;
/// The largest set of vector registers.
const MOST_VECTORS: u64 = 2696;

/// Everything that the processor has for a thread, with the general registers in the order of
/// the frame that Linux makes.
#[derive(Debug, Clone, Default)]
pub struct State {
    /// r8 to r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp, rip and the flags.
    pub words: [u64; 18],
    /// As `xsave` leaves them. Nothing if they do not matter.
    pub vectors: Vec<u8>,
    /// Whether it is running code of 32 bits, as Wine does for old programs of Windows.
    pub is_narrow: bool,
}

/// The segment of the code of 64 bits, and the one of 32. They are the same in Linux as in Windows.
pub const WIDE_CODE: u16 = 0x33;
pub const NARROW_CODE: u16 = 0x23;
/// The one of the stack and of the rest.
pub const DATA: u16 = 0x2b;

/// Places in [`State::words`].
pub const RDI: usize = 8;
pub const RSI: usize = 9;
pub const RDX: usize = 12;
pub const RAX: usize = 13;
pub const RSP: usize = 15;
pub const RIP: usize = 16;

/// What a signal tells about its cause.
#[derive(Debug, Clone, Copy, Default)]
pub struct Info {
    /// The signal.
    pub signal: u32,
    /// The mistake that goes with it, which is almost always none. If it is for something wrong that
    /// a program did, what the processor says of it.
    pub error: i32,
    /// The kind of cause.
    pub code: i32,
    /// The address that was wrong. If it was no mistake, the process and the user that sent it, or
    /// the number of the clock.
    pub address: u64,
    /// What comes with it.
    pub value: u64,
}

impl Info {
    /// As `siginfo_t`.
    pub fn bytes(&self) -> [u8; 128] {
        let mut out = [0; 128];
        out[..4].copy_from_slice(&self.signal.to_le_bytes());
        out[4..8].copy_from_slice(&self.error.to_le_bytes());
        out[8..12].copy_from_slice(&self.code.to_le_bytes());
        out[16..24].copy_from_slice(&self.address.to_le_bytes());
        out[24..32].copy_from_slice(&self.value.to_le_bytes());
        out
    }
}

/// What to do with a signal: the numbers of `rt_sigaction`.
#[derive(Debug, Default, Clone, Copy)]
struct Action {
    handler: u64,
    flags: u64,
    restorer: u64,
    blocked: u64,
}

/// What a process does with signals.
#[derive(Debug, Clone)]
pub struct Signals {
    actions: [Action; 65],
    /// Signals for any of its threads: a bit for each, from signal 1.
    pending: u64,
    /// Why the last ones have come, if it was told.
    causes: Vec<Info>,
}

/// What a thread does with signals.
#[derive(Debug, Clone, Default)]
pub struct Mask {
    /// The ones that wait.
    pub blocked: u64,
    pending: u64,
    /// What was blocked before a call that changes it only while it waits.
    before: Option<u64>,
    /// Another stack for the handlers: where it starts and its size.
    stack: (u64, u64),
}

/// What comes next.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// Nothing.
    Nothing,
    /// The process ends.
    End(u32),
    /// The process stops until another one says otherwise.
    Stop(u32),
    /// The handler of this signal runs.
    Handle(u32),
}

fn bit(signal: u32) -> u64 {
    1 << (signal - 1)
}

/// The signals that cannot be blocked.
const ALWAYS: u64 = 1 << (KILL - 1) | 1 << (STOP - 1);

impl Default for Signals {
    fn default() -> Self {
        Self {
            actions: [Action::default(); 65],
            pending: 0,
            causes: Vec::new(),
        }
    }
}

impl Mask {
    /// What a new thread starts with.
    pub fn child(&self) -> Self {
        Self {
            blocked: self.blocked,
            ..Self::default()
        }
    }

    /// What a child process starts with: also the other stack, as its memory is the same.
    pub fn fork(&self) -> Self {
        Self {
            stack: self.stack,
            ..self.child()
        }
    }

    /// What is left for the next program: the memory of the other stack is not there any more.
    pub fn exec(&mut self) {
        self.stack = (0, 0);
    }

    /// Changes the blocked signals while a call waits.
    pub fn suspend(&mut self, blocked: u64) {
        self.before = Some(self.blocked);
        self.blocked = blocked & !ALWAYS;
    }

    /// Undoes [`Mask::suspend`], if no handler did.
    pub fn resume(&mut self) {
        if let Some(before) = self.before.take() {
            self.blocked = before;
        }
    }

    /// `rt_sigprocmask`.
    pub fn block(
        &mut self,
        memory: &mut Memory,
        how: u64,
        new: u64,
        old: u64,
    ) -> Result<(), Errno> {
        let before = self.blocked;
        if new != 0 {
            let set = memory.number(new)?;
            let all = match how {
                0 => before | set,
                1 => before & !set,
                2 => set,
                _ => return Err(Errno::INVAL),
            };
            self.blocked = all & !ALWAYS;
        }
        if old != 0 {
            memory.put(old, &before.to_le_bytes())?;
        }
        Ok(())
    }

    fn is_on_stack(&self, stack: u64) -> bool {
        stack.wrapping_sub(self.stack.0) <= self.stack.1 && self.stack.1 != 0
    }

    /// Whether its handlers can have another stack.
    pub fn has_stack(&self) -> bool {
        self.stack.1 != 0
    }

    /// `sigaltstack`. `at` is where the thread is in its stack.
    pub fn change_stack(
        &mut self,
        memory: &mut Memory,
        new: u64,
        old: u64,
        at: u64,
    ) -> Result<(), Errno> {
        const DISABLED: u64 = 2;
        let flags = match self.stack.1 {
            0 => DISABLED,
            _ => u64::from(self.is_on_stack(at)),
        };
        let before = [self.stack.0, flags, self.stack.1];
        if new != 0 {
            if flags == 1 {
                return Err(Errno::PERM);
            }
            let size = memory.number(new + 16)?;
            // Leaving the alternative stack by itself can go with any.
            let how = memory.number(new + 8)? as u32 & !(1 << 31);
            self.stack = if u64::from(how) == DISABLED {
                (0, 0)
            } else if how > 1 {
                return Err(Errno::INVAL);
            } else if size < 2048 {
                return Err(Errno::NOMEM);
            } else {
                (memory.number(new)?, size)
            };
        }
        if old != 0 {
            memory.put(old, &before.map(u64::to_le_bytes).concat())?;
        }
        Ok(())
    }
}

impl Signals {
    /// Whether nothing happens when it comes.
    pub fn is_ignored(&self, signal: u32) -> bool {
        match self.actions[signal as usize].handler {
            // By default: SIGCHLD, SIGCONT, SIGURG and SIGWINCH.
            0 => matches!(signal, 17 | 18 | 23 | 28),
            IGNORE => true,
            _ => false,
        }
    }

    /// Whether the children that end are to be forgotten.
    pub fn forgets_children(&self) -> bool {
        let action = &self.actions[CHILD as usize];
        action.handler == IGNORE || action.flags & NO_WAIT != 0
    }

    /// Whether the parent wants to know that its children stop.
    pub fn wants_stops(&self) -> bool {
        self.actions[CHILD as usize].flags & NO_STOPS == 0
    }

    /// Notes why the next signal comes. To be called before it is sent.
    pub fn explain(&mut self, info: Info) {
        const MOST: usize = 4096;
        // Those from 32 on come as many times as they are sent.
        if info.signal < QUEUED || self.causes.len() >= MOST {
            self.causes.retain(|c| c.signal != info.signal);
        }
        self.causes.push(info);
    }

    /// Why a signal came.
    pub fn cause(&mut self, signal: u32) -> Info {
        match self.causes.iter().position(|c| c.signal == signal) {
            Some(place) => self.causes.remove(place),
            None => Info {
                signal,
                ..Info::default()
            },
        }
    }

    /// Leaves a signal for a thread, or for any of the process.
    /// `blocked` tells that no thread takes it now: then it stays even if it would be ignored.
    pub fn raise(&mut self, thread: Option<&mut Mask>, signal: u32, blocked: bool) {
        if blocked || !self.is_ignored(signal) {
            match thread {
                Some(mask) => mask.pending |= bit(signal),
                None => self.pending |= bit(signal),
            }
        } else {
            self.causes.retain(|c| c.signal != signal);
        }
    }

    /// Notes that a thread takes a signal, which may have been sent more times.
    fn less(&mut self, mask: &mut Mask, signal: u32) {
        let all = self.causes.iter().filter(|c| c.signal == signal);
        if signal >= QUEUED && all.count() > 1 {
            return;
        }
        self.pending &= !bit(signal);
        mask.pending &= !bit(signal);
    }

    /// Whether a signal ends the process if a thread with this mask gets it.
    pub fn ends_with(&self, mask: &Mask, signal: u32) -> bool {
        signal == KILL
            || self.actions[signal as usize].handler == 0
                && !self.is_ignored(signal)
                && bit(signal) & STOPS == 0
                && mask.blocked & bit(signal) == 0
    }

    /// Whether a signal stops the process if nothing else is said.
    pub fn stops_with(&self, signal: u32) -> bool {
        bit(signal) & STOPS != 0 && self.actions[signal as usize].handler == 0
    }

    /// Notes that a signal is on its way: the ones to stop and the one to go on are opposite.
    pub fn oppose(&mut self, masks: &mut dyn Iterator<Item = &mut Mask>, signal: u32) {
        let gone = match signal {
            CONTINUE => STOPS,
            _ if bit(signal) & STOPS != 0 => bit(CONTINUE),
            _ => return,
        };
        self.pending &= !gone;
        for mask in masks {
            mask.pending &= !gone;
        }
    }

    /// Whether the signal that nobody can avoid has come.
    pub fn is_killed(&self, mask: &Mask) -> bool {
        (self.pending | mask.pending) & bit(KILL) != 0
    }

    /// Whether there is a signal for a thread to deal with.
    pub fn any(&self, mask: &Mask) -> bool {
        (self.pending | mask.pending) & !mask.blocked != 0
    }

    /// Whether a thread would take a signal now.
    pub fn takes(mask: &Mask, signal: u32) -> bool {
        mask.blocked & bit(signal) == 0
    }

    /// Takes the next signal for a thread to deal with.
    pub fn next(&mut self, mask: &mut Mask) -> Next {
        while self.any(mask) {
            let ready = (self.pending | mask.pending) & !mask.blocked;
            let signal = if ready & bit(KILL) != 0 {
                KILL
            } else {
                ready.trailing_zeros() + 1
            };
            self.less(mask, signal);
            if self.is_ignored(signal) {
                self.cause(signal);
                continue;
            }
            return if self.stops_with(signal) {
                Next::Stop(signal)
            } else if self.actions[signal as usize].handler == 0 {
                Next::End(signal)
            } else {
                Next::Handle(signal)
            };
        }
        Next::Nothing
    }

    /// The signals that are waiting: those of a thread, and those of the process.
    pub fn waiting(&self, mask: Option<&Mask>) -> (u64, u64) {
        (mask.map_or(0, |m| m.pending), self.pending)
    }

    /// Which are ignored, and which have a handler: a bit for each.
    pub fn sets(&self) -> (u64, u64) {
        let mut out = (0, 0);
        for signal in 1..=64 {
            match self.actions[signal as usize].handler {
                0 => {}
                IGNORE => out.0 |= bit(signal),
                _ => out.1 |= bit(signal),
            }
        }
        out
    }

    /// The signals that have come for a thread, also the blocked ones: a bit for each.
    pub fn pending(&self, mask: &Mask) -> u64 {
        self.pending | mask.pending
    }

    /// Takes one of `wanted` that has come, for `rt_sigtimedwait`.
    pub fn take(&mut self, mask: &mut Mask, wanted: u64) -> Option<u32> {
        let ready = (self.pending | mask.pending) & wanted;
        if ready == 0 {
            return None;
        }
        let signal = ready.trailing_zeros() + 1;
        self.less(mask, signal);
        Some(signal)
    }

    /// Whether a thread can deal with a mistake of its own: nobody else can.
    pub fn handles(&self, mask: &Mask, signal: u32) -> bool {
        self.actions[signal as usize].handler > IGNORE && Self::takes(mask, signal)
    }

    /// `rt_sigaction`.
    pub fn action(
        &mut self,
        memory: &mut Memory,
        signal: u64,
        new: u64,
        old: u64,
    ) -> Result<(), Errno> {
        if !(1..=64).contains(&signal) {
            return Err(Errno::INVAL);
        }
        let place = signal as usize;
        let before = self.actions[place];
        if new != 0 {
            if signal == u64::from(KILL) || signal == u64::from(STOP) {
                return Err(Errno::INVAL);
            }
            self.actions[place] = Action {
                handler: memory.number(new)?,
                flags: memory.number(new + 8)?,
                restorer: memory.number(new + 16)?,
                blocked: memory.number(new + 24)?,
            };
            if self.is_ignored(signal as u32) {
                self.pending &= !bit(signal as u32);
            }
        }
        if old != 0 {
            let words = [
                before.handler,
                before.flags,
                before.restorer,
                before.blocked,
            ];
            memory.put(old, &words.map(u64::to_le_bytes).concat())?;
        }
        Ok(())
    }

    /// What a child starts with.
    pub fn fork(&self) -> Self {
        Self {
            pending: 0,
            causes: Vec::new(),
            ..self.clone()
        }
    }

    /// Leaves the signal that cannot be avoided.
    pub fn kill(&mut self) {
        self.pending |= bit(KILL);
    }

    /// What is left for the next program: only what was ignored.
    pub fn exec(&mut self) {
        for action in &mut self.actions {
            *action = Action {
                handler: if action.handler == IGNORE { IGNORE } else { 0 },
                ..Action::default()
            };
        }
    }

    /// Makes a thread go to the handler of a signal: writes on its stack what it has now, and
    /// changes it for what the handler has to find. `call` is the number of the call that the
    /// signal interrupted, to make it again if the program wants.
    pub fn enter(
        &mut self,
        mask: &mut Mask,
        memory: &mut Memory,
        state: &mut State,
        mut info: Info,
        call: Option<u64>,
    ) -> Result<(), Errno> {
        const WRONG: u32 = 11;
        // `err` and `trapno`.
        let processor = match (info.signal, info.code) {
            (WRONG, 1 | 2) => (std::mem::take(&mut info.error) as u64, 14),
            (WRONG, 128) => (0, 13),
            _ => (0, 0),
        };
        let action = self.actions[info.signal as usize];
        let again = call.filter(|&c| action.flags & RESTART != 0 && !only_waits(c));
        let old = state.words[RSP];
        let mut top = old.wrapping_sub(128);
        let is_on_stack = mask.is_on_stack(old);
        if action.flags & ON_STACK != 0 && mask.stack.1 != 0 && !is_on_stack {
            top = mask.stack.0 + mask.stack.1;
        }
        let vectors = if state.vectors.is_empty() {
            0
        } else {
            top = top.wrapping_sub(state.vectors.len() as u64) & !63;
            memory.put(top, &state.vectors)?;
            top
        };
        let at = (top.wrapping_sub(FRAME as u64) & !15).wrapping_sub(8);
        let mut frame = vec![0; FRAME];
        let mut put = |place: usize, value: u64| {
            frame[place..place + 8].copy_from_slice(&value.to_le_bytes());
        };
        put(0, action.restorer);
        for (i, &value) in state.words.iter().enumerate() {
            put(8 + REGISTERS + i * 8, value);
        }
        if let Some(number) = again {
            put(8 + REGISTERS + RAX * 8, number);
            put(8 + MARK, AGAIN);
        }
        put(8 + STACK, mask.stack.0);
        put(8 + STACK + 8, u64::from(is_on_stack));
        put(8 + STACK + 16, mask.stack.1);
        put(8 + VECTORS, vectors);
        // The handler is always of 64 bits.
        let code = match std::mem::take(&mut state.is_narrow) {
            true => NARROW_CODE,
            false => WIDE_CODE,
        };
        put(
            8 + REGISTERS + 18 * 8,
            u64::from(DATA) << 48 | u64::from(code),
        );
        put(8 + REGISTERS + 19 * 8, processor.0);
        put(8 + REGISTERS + 20 * 8, processor.1);
        // The address again, as the processor tells it.
        put(8 + REGISTERS + 22 * 8, info.address);
        put(8 + BLOCKED, mask.before.take().unwrap_or(mask.blocked));
        put(
            8 + CONTEXT,
            u64::from(info.signal) | u64::from(info.error as u32) << 32,
        );
        put(8 + CONTEXT + 8, u64::from(info.code as u32));
        put(8 + CONTEXT + 16, info.address);
        put(8 + CONTEXT + 24, info.value);
        memory.put(at, &frame)?;
        mask.blocked |= action.blocked & !ALWAYS;
        if action.flags & NO_DEFER == 0 {
            mask.blocked |= bit(info.signal);
        }
        if action.flags & ONCE != 0 {
            self.actions[info.signal as usize].handler = 0;
        }
        state.words[RDI] = u64::from(info.signal);
        state.words[RSI] = at + 8 + CONTEXT as u64;
        state.words[RDX] = at + 8;
        state.words[RAX] = 0;
        state.words[RIP] = action.handler;
        state.words[RSP] = at;
        Ok(())
    }
}

/// Whether a call is one of those that a handler always ends, whatever the program wants: the ones
/// that wait for something to happen, or for some time.
fn only_waits(call: u64) -> bool {
    matches!(
        call,
        // poll, select, pause, nanosleep, semop, msgsnd, msgrcv
        7 | 23 | 34 | 35 | 65 | 69 | 70
            // rt_sigtimedwait, rt_sigsuspend, io_getevents, semtimedop, clock_nanosleep
            | 128 | 130 | 208 | 220 | 230
            // epoll_wait, pselect6, ppoll, epoll_pwait, io_pgetevents, epoll_pwait2
            | 232 | 270 | 271 | 281 | 333 | 441
    )
}

/// `rt_sigreturn`: what a thread had when the signal came. `stack` is where the handler left the
/// stack. Tells too whether the call that was interrupted has to be made again.
pub fn leave(mask: &mut Mask, memory: &Memory, stack: u64) -> Result<(State, bool), Errno> {
    // The handler took the address of the restorer when it returned.
    let get = |place: usize| memory.number(stack + place as u64);
    let mut state = State::default();
    for (i, word) in state.words.iter_mut().enumerate() {
        *word = get(REGISTERS + i * 8)?;
    }
    state.is_narrow = get(REGISTERS + 18 * 8)? as u16 == NARROW_CODE;
    // Only the flags that a program can change.
    state.words[17] = state.words[17] & 0xcd5 | 0x202;
    let vectors = get(VECTORS)?;
    if vectors != 0 {
        let size = memory.number(vectors + 464)? >> 32;
        if size > MOST_VECTORS {
            return Err(Errno::FAULT);
        }
        state.vectors = memory.read(vectors, size)?.to_vec();
    }
    mask.blocked = get(BLOCKED)? & !ALWAYS;
    Ok((state, get(MARK)? == AGAIN))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_signals_wait() {
        let mut signals = Signals::default();
        let mut mask = Mask {
            blocked: bit(15),
            ..Mask::default()
        };
        signals.raise(None, 15, false);
        signals.raise(Some(&mut mask), CHILD, false);
        assert!(!signals.any(&mask));
        assert_eq!(signals.next(&mut mask), Next::Nothing);
        mask.blocked = 0;
        assert_eq!(signals.next(&mut mask), Next::End(15));
        assert_eq!(signals.next(&mut mask), Next::Nothing);
    }

    #[test]
    fn a_signal_for_a_thread_is_not_for_the_others() {
        let mut signals = Signals::default();
        let (mut one, mut other) = (Mask::default(), Mask::default());
        signals.raise(Some(&mut one), 15, false);
        assert_eq!(signals.next(&mut other), Next::Nothing);
        assert_eq!(signals.next(&mut one), Next::End(15));
    }
}
