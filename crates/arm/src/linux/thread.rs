//! A thread of the program: goes in and out of its code, and gives it its signals.

use core::arch::{asm, naked_asm};
use core::cell::UnsafeCell;
use core::sync::atomic::Ordering;

use linux_raw_sys::errno::{EINTR, ENOMEM};
use linux_raw_sys::general::*;

use crate::calls::{self, After};
use crate::decode;
use crate::emit;
use crate::load;
use crate::op::ALWAYS;
use crate::raw::{self, Lock, ask, get, put};
use crate::run::{self, Found};
use crate::slow::{self, Floats};
use crate::state::{State, why};

/// How many signals there are.
pub const SIGNALS: usize = 64;
/// All of them.
pub const EVERY: u64 = u64::MAX;
/// How much memory the engine needs for each thread.
const STACK: u64 = 320 * 1024;
const PAGE: u64 = 4096;

const SIG_DFL: u32 = 0;
const SIG_IGN: u32 = 1;

/// A bit of a set of signals.
pub fn bit(signal: u32) -> u64 {
    1 << (signal - 1)
}

/// Those that come from what an instruction does.
fn of_code() -> u64 {
    [SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE]
        .into_iter()
        .fold(0, |all, s| all | bit(s))
}

/// What a program wants for a signal, as it says it.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Action {
    /// The function, or one of the two that are not.
    pub handler: u32,
    /// How.
    pub flags: u32,
    /// Where it goes back to.
    pub restorer: u32,
    /// Those that wait meanwhile: two halves.
    pub mask: [u32; 2],
}

struct Actions(UnsafeCell<[Action; SIGNALS]>);

// SAFETY: it is only used with the lock.
unsafe impl Sync for Actions {}

static ACTIONS: Actions = Actions(UnsafeCell::new(
    [Action {
        handler: SIG_DFL,
        flags: 0,
        restorer: 0,
        mask: [0; 2],
    }; SIGNALS],
));
static ACTIONS_LOCK: Lock = Lock::new();

/// Does something with what is wanted for a signal.
fn with_action<T>(signal: u32, what: impl FnOnce(&mut Action) -> T) -> T {
    let _lock = ACTIONS_LOCK.take();
    // SAFETY: nobody else has the lock.
    what(unsafe { &mut (*ACTIONS.0.get())[signal as usize - 1] })
}

/// While something is done that would copy the lock.
pub fn hold_actions() -> raw::Held<'static> {
    ACTIONS_LOCK.take()
}

/// A thread.
#[repr(C)]
pub struct Thread {
    /// What the program sees.
    pub state: State,
    /// The signal that waits, as the kernel tells it.
    pending: [u64; 16],
    /// Those that did not come when it did.
    mask: u64,
    /// The stack for signals: where, how large, and its flags.
    pub other_stack: [u32; 3],
    /// The list of locks to leave if it dies.
    pub locks: u32,
    /// Whether it is a child that shares the memory of who made it, until it starts another program.
    pub is_borrowed: bool,
    /// Its memory. Zero for the first one.
    memory: u64,
}

/// How the kernel says what to do with a signal.
#[repr(C)]
struct KernelAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

/// The registers for floating point numbers that say how, and what has happened.
struct Processor;

impl Floats for Processor {
    fn set_control(&mut self, value: u32) {
        // SAFETY: it only has bits for how operations are done.
        unsafe { asm!("msr fpcr, {}", in(reg) u64::from(value), options(nomem, nostack)) };
    }

    fn events(&mut self) -> u32 {
        let value: u64;
        // SAFETY: it only reads.
        unsafe { asm!("mrs {}, fpsr", out(reg) value, options(nomem, nostack)) };
        value as u32
    }

    fn set_events(&mut self, value: u32) {
        // SAFETY: it only has bits of what has happened.
        unsafe { asm!("msr fpsr, {}", in(reg) u64::from(value), options(nomem, nostack)) };
    }
}

/// The thread that this is.
fn current() -> *mut Thread {
    let at: u64;
    // SAFETY: only this code uses that register.
    unsafe { asm!("mrs {}, tpidr_el0", out(reg) at, options(nomem, nostack)) };
    at as *mut Thread
}

fn set_current(thread: *mut Thread) {
    // SAFETY: the same.
    unsafe { asm!("msr tpidr_el0, {}", in(reg) thread, options(nomem, nostack)) };
}

/// Changes which signals wait, and says which did.
pub fn set_mask(mask: u64) -> u64 {
    let mut old = 0_u64;
    let (new, before) = ((&raw const mask) as u64, (&raw mut old) as u64);
    // SAFETY: both are there.
    unsafe {
        ask(
            __NR_rt_sigprocmask,
            [SIG_SETMASK.into(), new, before, 8, 0, 0],
        )
    };
    old
}

/// Tells the kernel what to do with a signal: something of its own, or [`on_signal`].
fn tell(signal: u32, handler: u64, flags: u32) -> i64 {
    let action = KernelAction {
        handler,
        flags: flags.into(),
        restorer: 0,
        mask: EVERY & !of_code(),
    };
    let at = (&raw const action) as u64;
    // SAFETY: it is there, and the function is good for any signal.
    unsafe { ask(__NR_rt_sigaction, [signal.into(), at, 0, 8, 0, 0]) }
}

fn own_handler() -> u64 {
    on_signal as *const () as u64
}

/// Changes what a program wants for a signal, and says what it wanted.
pub fn action(thread: &Thread, signal: u32, new: Option<Action>) -> Result<Action, i32> {
    let is_of_code = of_code() & bit(signal) != 0;
    let Some(new) = new else {
        return Ok(with_action(signal, |a| *a));
    };
    let is_plain = matches!(new.handler, SIG_DFL | SIG_IGN);
    let kept = SA_NOCLDSTOP | SA_NOCLDWAIT;
    let (handler, flags) = match is_plain && !(is_of_code && !thread.is_borrowed) {
        true => (new.handler.into(), new.flags & kept),
        false => (own_handler(), new.flags & kept | SA_SIGINFO),
    };
    let error = tell(signal, handler, flags);
    if error != 0 {
        return Err(-error as i32);
    }
    Ok(with_action(signal, |a| {
        if thread.is_borrowed {
            // The table is still of who made it.
            return *a;
        }
        core::mem::replace(a, new)
    }))
}

/// Gets ready for the mistakes of the program, and learns what was ignored already.
fn start_signals() {
    for signal in 1..=SIGNALS as u32 {
        let mut now = KernelAction {
            handler: 0,
            flags: 0,
            restorer: 0,
            mask: 0,
        };
        let at = (&raw mut now) as u64;
        // SAFETY: there is room.
        unsafe { ask(__NR_rt_sigaction, [signal.into(), 0, at, 8, 0, 0]) };
        if now.handler == u64::from(SIG_IGN) {
            with_action(signal, |a| a.handler = SIG_IGN);
        }
        if of_code() & bit(signal) != 0 {
            tell(signal, own_handler(), SA_SIGINFO);
        }
    }
}

/// Where things are in what the kernel gives to a function for signals, in words of 64 bits.
mod context {
    pub const MASK: usize = 5;
    pub const REGS: usize = 23;
    pub const PC: usize = REGS + 32;
}

/// What the kernel calls. The program is never in the middle of anything when its own function
/// starts: here it is only seen where it was, and it stops as soon as it can.
unsafe extern "C" fn on_signal(signal: u32, info: *const [u64; 16], context: *mut u64) {
    // SAFETY: the kernel gives both, and the thread is this one. While this runs, the rest of it does
    // not.
    unsafe {
        let thread = current();
        let pc = context.add(context::PC);
        let reg = |n: usize| context.add(context::REGS + n);
        let info = info.read();
        let code = (info[1] as u32).cast_signed();
        let is_fault = of_code() & bit(signal) != 0 && code > 0;
        if is_fault && let Some(next) = raw::missing(pc.read()) {
            pc.write(next);
            return;
        }
        let state = &raw mut (*thread).state;
        if is_fault && returns_end(&*state, info[2]) {
            // Too many functions inside others: those that are noted start again.
            reg(25).write((*state).returns_top);
            return;
        }
        let found = run::found(&*state, pc.read(), reg(16).read() as u32, is_fault);
        if is_fault && matches!(found, Found::Outside) {
            tell(signal, SIG_DFL.into(), 0);
            raw::fail("a mistake in the engine");
        }
        // If there is one already, this is a mistake of the instruction that ends: it will be again.
        if (*state).waits == 0 {
            (*thread).pending = info;
            let mask = context.add(context::MASK);
            (*thread).mask = mask.read();
            mask.write(EVERY & !of_code());
            (&raw mut (*state).waits).write_volatile(1);
        }
        match found {
            Found::Between(at, block) => {
                (*state).block = block.into();
                pc.write(run::leave as *const () as u64);
                reg(15).write(why::SIGNAL.into());
                reg(16).write(at.into());
            }
            Found::Inside(next) => {
                (*state).block = run::block_after(&*state);
                pc.write(next);
            }
            Found::Outside => {
                let again = run::check_again(pc.read()).or_else(|| raw::ask_again(pc.read()));
                if let Some(again) = again {
                    pc.write(again);
                }
            }
        }
    }
}

/// How much memory there is for where functions go back to.
const RETURNS: u64 = 64 * 1024;

/// Whether an address is in the page after all that memory.
fn returns_end(state: &State, at: u64) -> bool {
    let end = state.returns_top.wrapping_sub(RETURNS);
    state.returns_top != 0 && (end.wrapping_sub(PAGE)..end).contains(&at)
}

/// Gets it ready at the start of some memory.
fn start_returns(state: &mut State, memory: u64) {
    // SAFETY: it is new memory, for this.
    unsafe {
        ask(__NR_mprotect, [memory, PAGE, PROT_NONE.into(), 0, 0, 0]);
        let top = memory + PAGE + RETURNS;
        // No function goes back there.
        (top as *mut u64).write(1);
        (state.returns, state.returns_top) = (top, top);
    }
}

/// How the kernel tells a signal to programs of 32 bits.
pub fn narrow_info(info: &[u64; 16]) -> [u32; 32] {
    let word = |at: usize| (info[at / 8] >> (at % 8 * 8)) as u32;
    let (signal, code) = (word(0), word(8).cast_signed());
    let mut out = [0; 32];
    (out[0], out[1], out[2]) = (signal, word(4), word(8));
    match signal {
        SIGCHLD if code > 0 => {
            (out[3], out[4], out[5]) = (word(16), word(20), word(24));
            (out[6], out[7]) = (word(32), word(40));
        }
        SIGSEGV | SIGBUS | SIGILL | SIGTRAP | SIGFPE if code > 0 => out[3] = word(16),
        SIGIO if code > 0 => (out[3], out[4]) = (word(16), word(24)),
        _ => (out[3], out[4], out[5]) = (word(16), word(20), word(24)),
    }
    out
}

/// The opposite, for those that a program sends.
pub fn wide_info(info: &[u32; 32]) -> [u64; 16] {
    let pair = |low: u32, high: u32| u64::from(low) | u64::from(high) << 32;
    let mut out = [0; 16];
    out[0] = pair(info[0], info[1]);
    out[1] = info[2].into();
    out[2] = pair(info[3], info[4]);
    out[3] = info[5].into();
    out
}

/// What goes to the stack of the program for one of its functions for signals.
#[derive(Clone, Copy)]
#[repr(C)]
struct Frame {
    flags: u32,
    link: u32,
    stack: [u32; 3],
    /// The number of the mistake, its code and the old mask.
    trap: [u32; 3],
    regs: [u32; 16],
    status: u32,
    fault: u32,
    mask: [u32; 2],
    unused: [u32; 30],
    /// The registers for floating point numbers.
    magic: [u32; 2],
    vectors: [u32; 64],
    control: u32,
    more: [u32; 5],
}

/// How the kernel knows that they are there, and how much they take.
const VECTORS: [u32; 2] = [0x5646_5001, 0x120];

/// The bits of the flags that say how the program goes on: whether it is in Thumb, and `it`.
fn mode_bits(state: &State) -> u32 {
    let block = state.block;
    (state.regs[15] & 1) << 5 | (block & 3) << 25 | (block >> 2) << 10
}

impl Thread {
    /// One for the first program.
    pub const NEW: Self = Self {
        state: State::NEW,
        pending: [0; 16],
        mask: 0,
        other_stack: [0, 0, 2],
        locks: 0,
        is_borrowed: false,
        memory: 0,
    };

    /// The number of the signal that waits.
    fn signal(&self) -> u32 {
        self.pending[0] as u32
    }

    /// Whether a call that a signal stopped starts again after it.
    fn starts_again(&self) -> bool {
        let action = with_action(self.signal(), |a| *a);
        matches!(action.handler, SIG_DFL | SIG_IGN) || action.flags & SA_RESTART != 0
    }

    /// Leaves a signal for the program, as if the kernel had sent it.
    fn fault(&mut self, signal: u32, code: u32, at: u32) {
        if self.state.waits != 0 {
            return;
        }
        self.mask = set_mask(EVERY & !of_code());
        self.pending = [0; 16];
        self.pending[0] = signal.into();
        self.pending[1] = code.into();
        self.pending[2] = at.into();
        self.state.waits = 1;
    }

    /// Ends as the kernel would do with a signal that nobody wants.
    fn die(&self, signal: u32) -> ! {
        tell(signal, SIG_DFL.into(), 0);
        set_mask(!bit(signal));
        // SAFETY: neither changes memory.
        unsafe {
            let [process, thread] = [__NR_getpid, __NR_gettid].map(|n| ask(n, [0; 6]) as u64);
            ask(__NR_tgkill, [process, thread, signal.into(), 0, 0, 0]);
            ask(__NR_exit_group, [128 + u64::from(signal), 0, 0, 0, 0, 0]);
        }
        raw::fail("it has to end")
    }

    /// Whether the program is in its other stack.
    fn in_other_stack(&self) -> bool {
        let [at, _, size] = [self.other_stack[0], 0, self.other_stack[1]];
        size != 0 && self.state.regs[13].wrapping_sub(at).wrapping_sub(1) < size
    }

    /// Gives the program the signal that waits.
    fn deliver(&mut self) {
        let signal = self.signal();
        let info = self.pending;
        let mask = self.mask;
        let mut action = with_action(signal, |a| *a);
        let is_of_code = of_code() & bit(signal) != 0;
        let is_fault = is_of_code && (info[1] as u32).cast_signed() > 0;
        // The kernel does not let anybody ignore a mistake.
        if is_fault && (action.handler == SIG_IGN || mask & bit(signal) != 0) {
            action.handler = SIG_DFL;
        }
        match action.handler {
            SIG_DFL if is_of_code => self.die(signal),
            SIG_DFL => {
                // It has just been changed: the kernel knows what to do.
                self.state.waits = 0;
                set_mask(mask);
                // SAFETY: it does not change memory.
                unsafe {
                    let process = ask(__NR_getpid, [0; 6]) as u64;
                    ask(__NR_kill, [process, signal.into(), 0, 0, 0, 0]);
                }
                return;
            }
            SIG_IGN => {
                self.state.waits = 0;
                set_mask(mask);
                return;
            }
            _ => {}
        }
        if action.flags & SA_RESETHAND != 0 {
            with_action(signal, |a| a.handler = SIG_DFL);
            if !is_of_code {
                tell(signal, SIG_DFL.into(), 0);
            }
        }
        if !self.call(&action, signal, &info, mask) {
            self.die(SIGSEGV);
        }
        let mut now = mask | u64::from(action.mask[0]) | u64::from(action.mask[1]) << 32;
        if action.flags & SA_NODEFER == 0 {
            now |= bit(signal);
        }
        self.state.waits = 0;
        set_mask(now);
    }

    /// Puts all that a function of the program needs. `false` if there is no memory for it.
    fn call(&mut self, action: &Action, signal: u32, info: &[u64; 16], mask: u64) -> bool {
        let is_new = action.flags & SA_SIGINFO != 0;
        let mut stack = self.state.regs[13];
        let [other, size, off] = self.other_stack;
        if action.flags & SA_ONSTACK != 0 && off & SS_DISABLE == 0 && !self.in_other_stack() {
            stack = other.wrapping_add(size);
        }
        let status = slow::status(&self.state) | mode_bits(&self.state);
        let is_fault = (info[1] as u32).cast_signed() > 0;
        let mut regs = self.state.regs;
        regs[15] &= !1;
        let mut frame = Frame {
            flags: 0,
            link: 0,
            stack: [other, off & SS_DISABLE, size],
            trap: [if is_fault { 14 } else { 0 }, 0, mask as u32],
            regs,
            status,
            fault: if is_fault { info[2] as u32 } else { 0 },
            mask: [mask as u32, (mask >> 32) as u32],
            unused: [0; 30],
            magic: VECTORS,
            vectors: [0; 64],
            control: slow::control(&self.state, &mut Processor),
            more: [0; 5],
        };
        for (to, from) in frame.vectors.chunks_exact_mut(4).zip(self.state.vectors) {
            for (i, to) in to.iter_mut().enumerate() {
                *to = (from >> (i * 32)) as u32;
            }
        }
        let size = size_of::<Frame>() as u32;
        const INFO: u32 = 128;
        let whole = size + if is_new { INFO } else { 0 };
        let at = stack.wrapping_sub(whole + 8) & !7;
        let context = if is_new { at + INFO } else { at };
        if !put(context, &frame) || is_new && !put(at, &narrow_info(info)) {
            return false;
        }
        const RESTORER: u32 = 0x0400_0000;
        let back = match action.flags & RESTORER {
            0 => load::back_from_signal(is_new),
            _ => action.restorer,
        };
        let state = &mut self.state;
        state.regs[0] = signal;
        if is_new {
            (state.regs[1], state.regs[2]) = (at, context);
        }
        state.regs[13] = at;
        state.regs[14] = back;
        state.regs[15] = action.handler;
        state.block = 0;
        true
    }

    /// Goes back to where a signal came.
    pub fn back(&mut self, is_new: bool) {
        let at = self.state.regs[13];
        let context = if is_new { at + 128 } else { at };
        let Some(frame) = get::<Frame>(context) else {
            return self.fault(SIGSEGV, 1, at);
        };
        let state = &mut self.state;
        state.regs = frame.regs;
        slow::set_status(state, frame.status, true, true);
        state.regs[15] = frame.regs[15] & !1 | frame.status >> 5 & 1;
        state.block = frame.status >> 25 & 3 | (frame.status >> 10 & 63) << 2;
        if frame.magic == VECTORS {
            for (to, from) in state.vectors.iter_mut().zip(frame.vectors.chunks_exact(4)) {
                *to = from
                    .iter()
                    .rev()
                    .fold(0, |all, &w| all << 32 | u128::from(w));
            }
            slow::set_control(state, &mut Processor, frame.control);
        }
        if is_new {
            self.other_stack = [frame.stack[0], frame.stack[2], frame.stack[1]];
        }
        set_mask(u64::from(frame.mask[0]) | u64::from(frame.mask[1]) << 32);
    }

    /// Does an instruction that has no code.
    fn slow(&mut self) {
        let start = self.state.regs[15];
        let (at, thumb) = (start & !1, start & 1 != 0);
        let half = |far: u32| raw::peek(at.wrapping_add(far));
        let (Some(first), second) = (half(0), half(2).unwrap_or(0)) else {
            return self.fault(SIGSEGV, 1, at);
        };
        // The code was only for when its condition holds.
        let instruction = match thumb {
            false => decode::wide(at, u32::from(second) << 16 | u32::from(first)),
            true => crate::op::Instruction {
                at,
                size: if decode::is_long(first) { 4 } else { 2 },
                when: ALWAYS,
                op: decode::thumb(at, first, second, false),
            },
        };
        if !slow::step(&mut self.state, &instruction, thumb, &mut Processor) {
            return self.fault(SIGILL, 1, at);
        }
        self.state.regs[15] = start.wrapping_add(instruction.size.into());
    }

    /// Runs the program, until this thread ends.
    pub fn run(&mut self) -> ! {
        loop {
            let state = &mut self.state;
            // SAFETY: a function for signals may change it.
            if unsafe { (&raw const state.waits).read_volatile() } != 0 {
                self.deliver();
                continue;
            }
            let Some(mut code) = run::code_for(state) else {
                let at = state.regs[15] & !1;
                self.fault(SIGSEGV, 1, at);
                continue;
            };
            loop {
                // SAFETY: it is the code for where this one is.
                unsafe { run::enter(state, code) };
                let next = match state.reason {
                    why::LINK | why::CALL => run::link_of(state),
                    why::STALE => run::stale_of(state),
                    _ => break,
                };
                state.regs[15] = next;
                match run::code_for(state) {
                    Some(next) => code = next,
                    None => break,
                }
                run::join_call(state, code);
            }
            #[cfg(feature = "counts")]
            crate::counts::count(state.reason, state.regs[15]);
            match state.reason {
                why::SYSTEM => self.system(),
                why::SLOW => self.slow_all(),
                why::TRAP => {
                    let (at, signal) = (state.regs[15] & !1, state.extra);
                    self.fault(signal, 1, at);
                }
                _ => {}
            }
        }
    }

    /// The instruction that has no code, with what is left of an `it` around it.
    fn slow_all(&mut self) {
        let block = run::block_before(&self.state);
        self.slow();
        if self.state.waits == 0 {
            self.state.block = emit::next_block(block).into();
        }
    }

    fn system(&mut self) {
        let next = self.state.regs[15];
        let after = calls::call(self);
        match after {
            After::Is(value) => {
                let interrupted = value == -(EINTR as i32) && self.state.waits != 0;
                if interrupted {
                    let number = self.state.regs[7];
                    let again = !calls::may_be_stopped(number)
                        || !calls::never_again(number) && self.starts_again();
                    if again {
                        let size = if next & 1 != 0 { 2 } else { 4 };
                        self.state.regs[15] = next - size;
                        return;
                    }
                }
                self.state.regs[0] = value.cast_unsigned();
            }
            After::Nothing => {}
        }
    }

    /// Ends this thread.
    pub fn end(&mut self, code: u32) -> ! {
        self.leave_locks();
        set_mask(EVERY);
        {
            let _lock = run::LOCK.take();
            run::leave_cache(&mut self.state);
            run::leave_slot(self.state.slot);
        }
        // SAFETY: after its memory goes, only registers are used. The kernel tells who waits for it.
        unsafe {
            asm!(
                "cbz x0, 2f",
                "svc #0",
                "2: mov x0, x9",
                "mov x8, {exit}",
                "svc #0",
                "b 2b",
                exit = const __NR_exit,
                in("x0") self.memory,
                in("x1") STACK,
                in("x8") u64::from(__NR_munmap),
                in("x9") u64::from(code),
                options(noreturn),
            )
        }
    }

    /// Leaves the locks that this thread has, for those who wait to know that it is gone.
    fn leave_locks(&self) {
        const DIED: u32 = 0x4000_0000;
        const WAITERS: u32 = 0x8000_0000;
        let Some([first, far, last]) = get::<[u32; 3]>(self.locks).filter(|_| self.locks != 0)
        else {
            return;
        };
        // SAFETY: it does not change memory.
        let own = unsafe { ask(__NR_gettid, [0; 6]) } as u32;
        let leave = |at: u32| {
            let place = at.wrapping_add(far);
            let Some(now) = get::<u32>(place).filter(|_| place % 4 == 0) else {
                return;
            };
            if now & 0x3fff_ffff != own {
                return;
            }
            // SAFETY: it was there just now, and it is a lock of the program.
            let word =
                unsafe { core::sync::atomic::AtomicU32::from_ptr(place as usize as *mut u32) };
            let mut old = now;
            while let Err(other) = word.compare_exchange(
                old,
                old & WAITERS | DIED,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                old = other;
            }
            if old & WAITERS != 0 {
                // SAFETY: the same.
                unsafe { ask(__NR_futex, [place.into(), FUTEX_WAKE.into(), 1, 0, 0, 0]) };
            }
        };
        let mut at = first;
        for _ in 0..2048 {
            if at & !1 == self.locks {
                break;
            }
            let next = get::<u32>(at & !1);
            if at != last {
                leave(at & !1);
            }
            let Some(next) = next else {
                break;
            };
            at = next;
        }
        if last != 0 {
            leave(last & !1);
        }
    }

    /// Makes another thread, or another process.
    pub fn clone(&mut self, flags: u32, stack: u32, parent: u32, tls: u32, child: u32) -> i64 {
        const OWN: u32 = CLONE_SETTLS;
        let a = [flags & !OWN, 0, parent, 0, child, 0].map(u64::from);
        if flags & CLONE_VM == 0 {
            // Nobody may have a lock, as nobody would leave it in the other one.
            let locks = (run::LOCK.take(), crate::space::hold(), hold_actions());
            // SAFETY: the other one has its own memory, with all as it is here.
            let out = unsafe { ask(__NR_clone, a) };
            drop(locks);
            if out == 0 {
                self.start_child(flags, stack, tls);
            }
            return out;
        }
        let Some(slot) = run::take_slot() else {
            return -i64::from(linux_raw_sys::errno::EAGAIN);
        };
        let how = u64::from(PROT_READ | PROT_WRITE);
        let kind = u64::from(MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE);
        // SAFETY: it is new memory.
        let memory = unsafe { ask(__NR_mmap, [0, STACK, how, kind, u64::MAX, 0]) };
        if memory < 1 << 32 {
            run::leave_slot(slot);
            return -i64::from(ENOMEM);
        }
        let memory = memory.cast_unsigned();
        let top = memory + STACK - (size_of::<Self>() as u64).next_multiple_of(64);
        let new = top as *mut Self;
        run::share(&self.state);
        // Signals wait until the other one knows which it is.
        let mask = set_mask(EVERY);
        // SAFETY: there is room, and it is of the other one, that takes its own mask from there.
        let out = unsafe {
            new.write(Self {
                state: core::ptr::read(&raw const self.state),
                pending: [0; 16],
                mask,
                other_stack: if flags & CLONE_VFORK != 0 {
                    self.other_stack
                } else {
                    [0, 0, 2]
                },
                locks: 0,
                is_borrowed: flags & CLONE_THREAD == 0,
                memory,
            });
            (*new).state.slot = slot;
            start_returns(&mut (*new).state, memory);
            (*new).start_child(flags, stack, tls);
            clone_thread(a.as_ptr(), top)
        };
        set_mask(mask);
        let is_back = flags & CLONE_VFORK != 0;
        if out < 0 || is_back {
            // It never was, or it has its own memory now, or it is gone. If it ended as a thread, it
            // took its memory itself.
            let _lock = run::LOCK.take();
            if out < 0 || !is_gone(new) {
                // SAFETY: nobody uses it.
                unsafe { run::leave_cache(&mut (*new).state) };
                run::leave_slot(slot);
                // SAFETY: the same.
                unsafe { ask(__NR_munmap, [memory, STACK, 0, 0, 0, 0]) };
            }
        }
        out
    }

    fn start_child(&mut self, flags: u32, stack: u32, tls: u32) {
        if stack != 0 {
            self.state.regs[13] = stack;
        }
        if flags & CLONE_SETTLS != 0 {
            self.state.tls = tls;
        }
        self.state.regs[0] = 0;
    }

    /// Starts with a program that is in memory.
    pub fn start(&mut self) -> ! {
        self.state.slot = run::take_slot().unwrap_or(0);
        let how = u64::from(PROT_READ | PROT_WRITE);
        let kind = u64::from(MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE);
        let size = PAGE * 2 + RETURNS;
        // SAFETY: it is new memory.
        let memory = unsafe { ask(__NR_mmap, [0, size, how, kind, u64::MAX, 0]) };
        if memory < 1 << 32 {
            raw::fail("no memory");
        }
        start_returns(&mut self.state, memory.cast_unsigned());
        set_current(self);
        start_signals();
        self.run()
    }
}

/// Whether a child that shared the memory left by [`Thread::end`].
fn is_gone(thread: *const Thread) -> bool {
    let mut seen = 0_u8;
    let page = thread as u64 & !0xfff;
    // SAFETY: it only looks at whether it is there.
    unsafe { ask(__NR_mincore, [page, 4096, (&raw mut seen) as u64, 0, 0, 0]) < 0 }
}

/// Makes a thread that starts at [`first`], with its stack below what it has.
#[unsafe(naked)]
unsafe extern "C" fn clone_thread(a: *const u64, top: u64) -> i64 {
    naked_asm!(
        "mov x9, x0",
        "ldr x0, [x9]",
        "ldr x2, [x9, #16]",
        "ldp x3, x4, [x9, #24]",
        "mov x8, {clone}",
        "svc #0",
        "cbz x0, 2f",
        "ret",
        "2: mov x29, xzr",
        "mov x30, xzr",
        "mov x0, sp",
        "b {first}",
        clone = const __NR_clone,
        first = sym first,
    )
}

unsafe extern "C" fn first(thread: *mut Thread) -> ! {
    set_current(thread);
    // SAFETY: who made it left it for this one.
    let thread = unsafe { &mut *thread };
    set_mask(thread.mask);
    thread.run()
}
