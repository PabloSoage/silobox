//! A thread of the program: how it goes in and out of its code.
//!
//! While the program runs, the processor is in its code and on its stack. A system call jumps to
//! [`enter`], which leaves the registers in the [`Block`] of the thread and goes on in the stack
//! that macOS gave the thread, where Rust can run.
//!
//! What a thread has is in two of the keys that macOS gives to every program, which code can read
//! through a register.

use std::arch::naked_asm;
use std::ffi::c_void;
use std::mem::offset_of;
use std::ops::Range;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::frame::{FLAGS, OWN_FLAGS, PC, SP, State};
use crate::processes::Then;
use crate::rewrite::{self, DETOUR};
use crate::shared::EVENTS;
use crate::signals::Info;
use crate::{calls, low, memory, numbers, processes, shared};

/// The vector registers, with `fpsr` and `fpcr`.
const VECTORS: usize = 520;

/// What a thread is doing, for the code in this file and for the system calls.
#[repr(C, align(16))]
pub struct Block {
    /// The registers of the program: at a system call, where it was.
    pub registers: Registers,
    /// Where system calls go.
    enter: unsafe extern "C" fn(),
    vectors: [u8; VECTORS],
    /// The stack of macOS, to go on from.
    host_stack: u64,
    /// How to go on after a system call: one of the constants below.
    way: u64,
    /// What an exception found, for [`after_exception`].
    found: Option<(State, Option<Info>)>,
    /// All the stack of macOS.
    host: Range<u64>,
    /// Where the calls that end a thread go: [`enter_to_end`].
    enter_to_end: unsafe extern "C" fn(),
}

/// Go back, as after any system call.
const BACK: u64 = 0;
/// The program has ended.
const LEAVE: u64 = 1;
/// Go back with every register as told.
const EXACT: u64 = 2;

/// The registers of the program.
#[repr(C)]
#[derive(Debug, Default, Clone)]
pub struct Registers {
    /// x0 to x30.
    x: [u64; 31],
    stack: u64,
    flags: u64,
    /// Where in the detour to go back. 0 if it is not to one, but to `place`.
    tail: u64,
    place: u64,
    /// What x0 was at the call, as the answer takes its place.
    first: u64,
    /// The vector registers to start with, if they are not zeros.
    kept: Option<Box<[u8; VECTORS]>>,
}

/// Which one has the number of the call.
const NUMBER: usize = 8;

impl Registers {
    /// The ones for a program to start.
    pub fn at(entry: u64, stack: u64, _is_narrow: bool) -> Self {
        Self {
            place: entry,
            stack,
            ..Self::default()
        }
    }

    /// The number of the system call, and what the program gives it, as in x86-64.
    pub fn call(&self) -> (u64, [u64; 6]) {
        let given = [
            self.first, self.x[1], self.x[2], self.x[3], self.x[4], self.x[5],
        ];
        numbers::call(self.x[NUMBER], given)
    }

    /// The number of the system call, as the program gives it.
    pub fn number(&self) -> u64 {
        self.x[NUMBER]
    }

    /// Changes it.
    pub fn set_number(&mut self, number: u64) {
        self.x[NUMBER] = number;
    }

    /// Leaves what a call answers.
    pub fn set_answer(&mut self, answer: u64) {
        let (number, given) = self.call();
        self.x[0] = numbers::answer(number, &given, answer);
    }

    /// Leaves everything as it was, for the call to be made again.
    pub fn ask_again(&mut self, _number: u64) {
        self.x[0] = self.first;
    }

    /// Where the program goes on.
    pub fn place(&self) -> u64 {
        if self.tail == 0 {
            return self.place;
        }
        // What the detour does last is to jump there.
        let at = self.tail + 4;
        // SAFETY: the detour is there, as the program is in it.
        low::to_program(rewrite::target(at, unsafe { (at as *const u32).read() }))
    }

    /// Changes where the program goes on.
    pub fn set_place(&mut self, place: u64) {
        (self.place, self.tail) = (place, 0);
    }

    /// Where it was when it made a call: the next instruction, its stack, its frame, and in ARM where
    /// its function goes back to.
    pub fn caller(&self) -> [u64; 4] {
        [
            self.place(),
            self.stack,
            self.x[29],
            low::to_program(self.x[30]),
        ]
    }

    /// The stack of the program.
    pub fn stack(&self) -> u64 {
        self.stack
    }

    /// Changes the stack of the program.
    pub fn set_stack(&mut self, stack: u64) {
        self.stack = stack;
    }

    /// The ones of a child or of a new thread, with this stack if it is not 0.
    pub fn of_child(&self, stack: u64) -> Self {
        let mut new = self.clone();
        new.x[0] = 0;
        if stack != 0 {
            new.stack = stack;
            // Not through the detour, which uses what is below: Go leaves something there for it.
            new.set_place(new.place());
        }
        new
    }

    fn set(&mut self, state: &State) {
        self.x.copy_from_slice(&state.words[..31]);
        self.stack = state.words[SP];
        self.flags = state.words[FLAGS] & OWN_FLAGS;
        self.set_place(state.words[PC]);
        self.first = self.x[0];
    }
}

/// Where in a [`Block`] is what tells where the program was when it made a call: where in its detour,
/// or where in its code, its stack, its frame, where its function goes back to, and which call.
pub fn places() -> [usize; 6] {
    const START: usize = offset_of!(Block, registers);
    let x = |i: usize| START + offset_of!(Registers, x) + i * 8;
    [
        START + offset_of!(Registers, tail),
        START + offset_of!(Registers, place),
        START + offset_of!(Registers, stack),
        x(29),
        x(30),
        x(NUMBER),
    ]
}

impl Block {
    /// The registers of a child, with this stack if it is not 0.
    pub fn for_child(&self, stack: u64) -> Registers {
        let mut new = self.registers.of_child(stack);
        if low::is_active() {
            // A child has to copy the code again, and the detours will be others.
            new.set_place(new.place());
        }
        // Functions expect some of them to stay as they were.
        new.kept = Some(Box::new(self.vectors));
        new
    }

    /// Ends the program when the current system call is over.
    pub fn leave(&mut self) {
        self.way = LEAVE;
    }

    /// Changes the registers for those of another program.
    pub fn start(&mut self, registers: Registers) {
        self.registers = registers;
    }

    /// Whether the registers are not to be touched: the program has ended, or goes on elsewhere.
    pub fn is_set(&self) -> bool {
        self.way != BACK
    }

    /// Goes on, after this call, with everything as told.
    pub fn restore(&mut self, state: &State) {
        self.registers.set(state);
        if state.vectors.len() == VECTORS {
            self.vectors.copy_from_slice(&state.vectors);
        }
        self.way = EXACT;
    }

    /// Undoes [`Block::restore`], but for the registers.
    pub fn go_back(&mut self) {
        self.way = BACK;
    }

    /// To see the signals when all the vector registers can be kept, which here is always.
    #[expect(clippy::unused_self, reason = "as in Windows")]
    pub fn look_later(&self, _call: Option<u64>) -> bool {
        false
    }

    /// Nor does a call that is made again after a handler need anything else.
    #[expect(clippy::unused_self, reason = "as in Windows")]
    pub fn make_again(&self) -> bool {
        false
    }

    /// Everything as it is at a system call.
    pub fn state(&self) -> State {
        let r = &self.registers;
        let mut words = [0; 34];
        words[..31].copy_from_slice(&r.x);
        (words[SP], words[PC], words[FLAGS]) = (r.stack, r.place(), r.flags);
        State {
            words,
            vectors: self.vectors.to_vec(),
            first: r.first,
            is_call: false,
        }
    }

    /// Sets the address of what belongs to the thread. It takes effect on going back.
    pub fn set_pointer(&mut self, address: u64) {
        set_own_pointer(address);
    }

    /// The address that [`Block::set_pointer`] set, or the program itself.
    pub fn pointer(&self) -> u64 {
        // SAFETY: the key is ours.
        unsafe { libc::pthread_getspecific(keys().1) as u64 }
    }
}

/// The keys: of the block, and of the address of what belongs to the thread.
static KEYS: OnceLock<(libc::pthread_key_t, libc::pthread_key_t)> = OnceLock::new();

fn keys() -> (libc::pthread_key_t, libc::pthread_key_t) {
    match KEYS.get() {
        Some(&keys) => keys,
        // Nothing here runs before `prepare`.
        None => std::process::abort(),
    }
}

/// The first of the two.
const WANTED: libc::pthread_key_t = 700;

/// Where the address of the [`Block`] of a thread is, from the start of what is only of the thread.
pub const BLOCK_PLACE: u64 = WANTED * 8;

/// Takes the keys, if nobody has done it.
pub fn take_slots() -> Result<(), String> {
    if KEYS.get().is_some() {
        return Ok(());
    }
    // The same in all the processes, whatever each has used before: macOS gives the first that is
    // free, from 256 to 767.
    let keys = [WANTED, WANTED + 1];
    let mut others = Vec::new();
    loop {
        let mut key = 0;
        // SAFETY: there is room for it.
        let result = unsafe { libc::pthread_key_create(&mut key, None) };
        if result != 0 || key > keys[1] {
            return Err("macOS has no room for the state of the threads".into());
        }
        if key == keys[1] {
            break;
        }
        others.push(key);
    }
    for key in others.into_iter().filter(|&k| k != keys[0]) {
        // SAFETY: nobody has used it.
        unsafe { libc::pthread_key_delete(key) };
    }
    // SAFETY: as above, and the register points to where the values are.
    let is_there = unsafe {
        libc::pthread_setspecific(keys[1], 0x1234 as *const c_void);
        let all: u64;
        std::arch::asm!("mrs {}, tpidrro_el0", out(reg) all);
        let found = ((all & !7) as *const u64).add(keys[1] as usize).read();
        libc::pthread_setspecific(keys[1], std::ptr::null());
        found == 0x1234
    };
    // Loads reach the first 4096 words.
    if !is_there || keys.iter().any(|&k| k >= 4096) {
        return Err("macOS keeps the state of the threads in another way".into());
    }
    KEYS.set((keys[0], keys[1]))
        .map_err(|_| "prepared twice".into())
}

/// Where the code that is made for programs, and kept for other times, looks in a [`Block`].
pub const LAYOUT: usize = offset_of!(Block, enter) << 16 | offset_of!(Block, enter_to_end);

/// The keys, which are in the code of the programs.
pub fn slot_numbers() -> [u64; 7] {
    let (block, pointer) = keys();
    [block, pointer, 0, 0, 0, 0, 0]
}

/// There is only one of those.
pub fn set_other_pointer(_address: u64) {}

/// The address of what belongs to this thread, as the program set it.
pub fn own_pointer() -> u64 {
    // SAFETY: the key is ours.
    unsafe { libc::pthread_getspecific(keys().1) as u64 }
}

/// Changes it.
pub fn set_own_pointer(address: u64) {
    // SAFETY: the key is ours.
    unsafe { libc::pthread_setspecific(keys().1, address as *const c_void) };
}

/// The same.
pub fn other_pointer() -> u64 {
    0
}

/// `ldr xTO, [xFROM, #index * 8]`, or `str` with [`STORE`].
fn load(to: u32, from: u32, index: usize) -> u32 {
    0xf940_0000 | (index as u32) << 10 | from << 5 | to
}

/// What makes a `str` of that.
const STORE: u32 = 0x0040_0000;

/// `mrs xTO, tpidrro_el0` and `and xTO, xTO, #~7`: where the values of the keys are.
fn values(to: u32) -> [u32; 2] {
    [0xd53b_d060 | to, 0x927d_f000 | to << 5 | to]
}

/// What tells a detour: programs do not have it, as Linux leaves nothing in that register.
fn is_of_detour(word: u32) -> bool {
    word & !31 == 0xd53b_d060
}

/// What does the work of `svc #0`, before the jump back. It uses what is below the stack, as in
/// arm64 nobody has anything there: signals would write over it.
pub fn call_code() -> Vec<u32> {
    let [first, second] = values(16);
    let block = keys().0 as usize;
    vec![
        CALL_START,
        first,
        second,
        load(16, 16, block),
        load(30, 16, offset_of!(Block, enter) / 8),
        0xd63f_03c0, // blr x30
        // Here it comes back.
        0xa97d_7bf0, // ldp x16, x30, [sp, #-48]
    ]
}

/// The same for the call that ends a thread, which does not touch the stack. Nothing comes back.
pub fn end_code() -> Vec<u32> {
    let [first, second] = values(16);
    vec![
        first,
        second,
        load(16, 16, keys().0 as usize),
        load(30, 16, offset_of!(Block, enter_to_end) / 8),
        0xd63f_03c0, // blr x30
    ]
}

/// The same for `mrs xN, tpidr_el0`.
pub fn get_pointer_code(register: u32) -> Vec<u32> {
    let mut out = values(register).to_vec();
    out.push(load(register, register, keys().1 as usize));
    out
}

/// The same for `msr tpidr_el0, xN`.
pub fn set_pointer_code(register: u32) -> Vec<u32> {
    let free = if register == 16 { 17 } else { 16 };
    let mut out = vec![low::save(free)];
    out.extend(values(free));
    out.push(load(register, free, keys().1 as usize) & !STORE);
    out.push(low::recover(free));
    out
}

const REGISTERS: usize = offset_of!(Block, registers);
const _: () = assert!(offset_of!(Block, vectors) % 16 == 0 && REGISTERS == 0);

/// Where system calls arrive: `x16` is the block, `x30` where to go back to, and what both were
/// is below the stack.
#[unsafe(naked)]
unsafe extern "C" fn enter() {
    naked_asm!(
        "stp x0, x1, [x16, #{x}]",
        "stp x2, x3, [x16, #{x} + 16]",
        "stp x4, x5, [x16, #{x} + 32]",
        "stp x6, x7, [x16, #{x} + 48]",
        "add x0, x16, #{x}",
        "stp x8, x9, [x0, #64]",
        "stp x10, x11, [x0, #80]",
        "stp x12, x13, [x0, #96]",
        "stp x14, x15, [x0, #112]",
        "stp x17, x18, [x0, #136]",
        "stp x19, x20, [x0, #152]",
        "stp x21, x22, [x0, #168]",
        "stp x23, x24, [x0, #184]",
        "stp x25, x26, [x0, #200]",
        "stp x27, x28, [x0, #216]",
        "str x29, [x0, #232]",
        "ldp x1, x2, [sp, #-48]",
        "str x1, [x0, #128]",
        "str x2, [x0, #240]",
        "mov x1, sp",
        "mrs x2, nzcv",
        "stp x1, x2, [x0, #{stack}]",
        "str x30, [x0, #{tail}]",
        "ldr x1, [x0]",
        "str x1, [x0, #{first}]",
        "stp q0, q1, [x16, #{vectors} + 0]",
        "stp q2, q3, [x16, #{vectors} + 32]",
        "stp q4, q5, [x16, #{vectors} + 64]",
        "stp q6, q7, [x16, #{vectors} + 96]",
        "stp q8, q9, [x16, #{vectors} + 128]",
        "stp q10, q11, [x16, #{vectors} + 160]",
        "stp q12, q13, [x16, #{vectors} + 192]",
        "stp q14, q15, [x16, #{vectors} + 224]",
        "stp q16, q17, [x16, #{vectors} + 256]",
        "stp q18, q19, [x16, #{vectors} + 288]",
        "stp q20, q21, [x16, #{vectors} + 320]",
        "stp q22, q23, [x16, #{vectors} + 352]",
        "stp q24, q25, [x16, #{vectors} + 384]",
        "stp q26, q27, [x16, #{vectors} + 416]",
        "stp q28, q29, [x16, #{vectors} + 448]",
        "stp q30, q31, [x16, #{vectors} + 480]",
        "mrs x1, fpsr",
        "mrs x2, fpcr",
        "add x3, x16, #{vectors} + 512",
        "stp w1, w2, [x3]",
        // It is slow, and almost never needed.
        "cbz x2, 2f",
        "msr fpcr, xzr",
        "2:",
        "ldr x1, [x16, #{host}]",
        "mov sp, x1",
        "mov x19, x16",
        "mov x29, xzr",
        "mov x0, x16",
        "bl {serve}",
        "b {back}",
        x = const REGISTERS,
        vectors = const offset_of!(Block, vectors),
        stack = const offset_of!(Registers, stack),
        tail = const offset_of!(Registers, tail),
        first = const offset_of!(Registers, first),
        host = const offset_of!(Block, host_stack),
        serve = sym calls::serve,
        back = sym back,
    )
}

/// Where the calls that end a thread arrive. The program does not need the rest of the registers.
#[unsafe(naked)]
unsafe extern "C" fn enter_to_end() {
    naked_asm!(
        "ldr x17, [x16, #{host}]",
        "mov sp, x17",
        "stp x16, x30, [sp, #-48]",
        "b {enter}",
        host = const offset_of!(Block, host_stack),
        enter = sym enter,
    )
}

/// Goes on in the program, with what the block says, that `x19` points to.
#[unsafe(naked)]
unsafe extern "C" fn back() {
    naked_asm!(
        "ldr x1, [x19, #{way}]",
        "cmp x1, #{end}",
        "b.ne 3f",
        "b {leave}",
        "3:",
        "str xzr, [x19, #{way}]",
        "add x0, x19, #{x}",
        "ldr x30, [x0, #{tail}]",
        // Without a detour to go to, only a signal of macOS can set every register.
        "cbnz x30, 4f",
        "b {exact}",
        "4:",
        "mov x16, x19",
        "ldp q0, q1, [x16, #{vectors} + 0]",
        "ldp q2, q3, [x16, #{vectors} + 32]",
        "ldp q4, q5, [x16, #{vectors} + 64]",
        "ldp q6, q7, [x16, #{vectors} + 96]",
        "ldp q8, q9, [x16, #{vectors} + 128]",
        "ldp q10, q11, [x16, #{vectors} + 160]",
        "ldp q12, q13, [x16, #{vectors} + 192]",
        "ldp q14, q15, [x16, #{vectors} + 224]",
        "ldp q16, q17, [x16, #{vectors} + 256]",
        "ldp q18, q19, [x16, #{vectors} + 288]",
        "ldp q20, q21, [x16, #{vectors} + 320]",
        "ldp q22, q23, [x16, #{vectors} + 352]",
        "ldp q24, q25, [x16, #{vectors} + 384]",
        "ldp q26, q27, [x16, #{vectors} + 416]",
        "ldp q28, q29, [x16, #{vectors} + 448]",
        "ldp q30, q31, [x16, #{vectors} + 480]",
        "add x3, x16, #{vectors} + 512",
        "ldp w1, w2, [x3]",
        "msr fpsr, x1",
        "cbz x2, 2f",
        "msr fpcr, x2",
        "2:",
        "ldp x1, x2, [x0, #{stack}]",
        "msr nzcv, x2",
        "mov sp, x1",
        // What the detour takes from there.
        "ldr x1, [x0, #128]",
        "ldr x2, [x0, #240]",
        "stp x1, x2, [sp, #-48]",
        "ldp x8, x9, [x0, #64]",
        "ldp x10, x11, [x0, #80]",
        "ldp x12, x13, [x0, #96]",
        "ldp x14, x15, [x0, #112]",
        "ldp x17, x18, [x0, #136]",
        "ldp x19, x20, [x0, #152]",
        "ldp x21, x22, [x0, #168]",
        "ldp x23, x24, [x0, #184]",
        "ldp x25, x26, [x0, #200]",
        "ldp x27, x28, [x0, #216]",
        "ldr x29, [x0, #232]",
        "ldp x2, x3, [x0, #16]",
        "ldp x4, x5, [x0, #32]",
        "ldp x6, x7, [x0, #48]",
        "ldp x0, x1, [x0]",
        "ret",
        way = const offset_of!(Block, way),
        end = const LEAVE,
        x = const REGISTERS,
        vectors = const offset_of!(Block, vectors),
        stack = const offset_of!(Registers, stack),
        tail = const offset_of!(Registers, tail),
        leave = sym leave,
        exact = sym exact,
    )
}

/// Makes [`exception`] put all the registers of the block.
#[unsafe(naked)]
unsafe extern "C" fn exact() {
    naked_asm!("brk #0x5b0")
}

/// Goes into the program, and returns when it has ended.
#[unsafe(naked)]
unsafe extern "C" fn start(block: *mut Block) {
    naked_asm!(
        "stp x29, x30, [sp, #-176]!",
        "stp x19, x20, [sp, #16]",
        "stp x21, x22, [sp, #32]",
        "stp x23, x24, [sp, #48]",
        "stp x25, x26, [sp, #64]",
        "stp x27, x28, [sp, #80]",
        "stp d8, d9, [sp, #96]",
        "stp d10, d11, [sp, #112]",
        "stp d12, d13, [sp, #128]",
        "stp d14, d15, [sp, #144]",
        "mov x1, sp",
        "str x1, [x0, #{host}]",
        "mov x19, x0",
        "b {back}",
        host = const offset_of!(Block, host_stack),
        back = sym back,
    )
}

/// The way out of [`start`]. The stack is as it left it.
#[unsafe(naked)]
unsafe extern "C" fn leave() {
    naked_asm!(
        "msr fpcr, xzr",
        "ldp x19, x20, [sp, #16]",
        "ldp x21, x22, [sp, #32]",
        "ldp x23, x24, [sp, #48]",
        "ldp x25, x26, [sp, #64]",
        "ldp x27, x28, [sp, #80]",
        "ldp d8, d9, [sp, #96]",
        "ldp d10, d11, [sp, #112]",
        "ldp d12, d13, [sp, #128]",
        "ldp d14, d15, [sp, #144]",
        "ldp x29, x30, [sp], #176",
        "ret",
    )
}

/// The threads of this process that run the program, by their events, for others to stop them.
static THREADS: [AtomicU32; EVENTS] = [const { AtomicU32::new(0) }; EVENTS];

/// How macOS calls this thread.
pub fn port() -> u32 {
    // SAFETY: takes nothing that can be wrong.
    unsafe { libc::pthread_mach_thread_np(libc::pthread_self()) }
}

/// Notes that this thread runs the program, or that it does not any more.
fn note(runs: bool) {
    let place = &THREADS[processes::event()];
    if runs {
        place.store(port(), Ordering::SeqCst);
    } else {
        // Its event was given back when it ended, and another thread may be there by now.
        let _ = place.compare_exchange(port(), 0, Ordering::SeqCst, Ordering::SeqCst);
    }
}

/// The size of the stack where exceptions are told.
const APART: usize = 64 << 10;

thread_local! {
    static OTHER_STACK: Box<[u8]> = vec![0; APART].into();
}

/// Gives macOS another stack to tell this thread its exceptions, as programs may have none left.
fn set_other_stack() {
    OTHER_STACK.with(|stack| {
        let stack = libc::stack_t {
            ss_sp: stack.as_ptr().cast_mut().cast(),
            ss_size: APART,
            ss_flags: 0,
        };
        // SAFETY: it is there for as long as the thread.
        unsafe { libc::sigaltstack(&stack, std::ptr::null_mut()) };
    });
}

/// Runs a program from the given registers, until it ends.
pub fn run(mut registers: Registers, [pointer, _]: [u64; 2]) -> Result<(), String> {
    // SAFETY: only asks where the stack of this thread is.
    let host = unsafe {
        let me = libc::pthread_self();
        let top = libc::pthread_get_stackaddr_np(me) as u64;
        top - libc::pthread_get_stacksize_np(me) as u64..top
    };
    let vectors = registers.kept.take().map_or([0; _], |v| *v);
    let mut block = Box::new(Block {
        registers,
        enter,
        enter_to_end,
        vectors,
        host_stack: 0,
        way: BACK,
        found: None,
        host,
    });
    block.set_pointer(pointer);
    low::set(shared::kernel(|k| processes::me(k, |p| p.memory.is_low())));
    set_other_stack();
    let place = &raw mut *block;
    // SAFETY: the key is ours, and the block outlives the program, whose code is there.
    unsafe {
        if libc::pthread_setspecific(keys().0, place.cast()) != 0 {
            return Err("the state of the thread could not be set".into());
        }
        note(true);
        if processes::begin(place as u64, block.registers.stack) {
            start(place);
        }
        note(false);
        libc::pthread_setspecific(keys().0, std::ptr::null());
    }
    Ok(())
}

/// Gets this process ready to run programs.
pub fn prepare() -> Result<(), String> {
    take_slots()?;
    let handler: unsafe extern "C" fn(i32, *mut libc::siginfo_t, *mut c_void) = exception;
    for signal in [
        libc::SIGSEGV,
        libc::SIGBUS,
        libc::SIGILL,
        libc::SIGTRAP,
        libc::SIGFPE,
        STOP_SOME,
        STOP,
    ] {
        // SAFETY: the structure is right, and the handler stays for as long as the process.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = handler as usize;
            action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK | libc::SA_RESTART;
            // Not in the middle of another one.
            libc::sigfillset(&mut action.sa_mask);
            if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
        }
    }
    // SAFETY: there is room for what it tells. At first macOS only lets a process open 256 files.
    unsafe {
        /// `OPEN_MAX`
        const MOST: u64 = 10_240;
        let mut most: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut most) == 0 {
            most.rlim_cur = most.rlim_max.min(MOST);
            libc::setrlimit(libc::RLIMIT_NOFILE, &most);
        }
    }
    // SAFETY: a pipe that nobody reads is told as an error, and macOS takes back the processes
    // that end without anybody waiting for them.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::signal(libc::SIGCHLD, libc::SIG_IGN);
    }
    Ok(())
}

/// Asks a process to stop the threads that [`shared::stops`] tells.
const STOP_SOME: i32 = libc::SIGUSR1;
/// Stops one, for it to see its signals.
const STOP: i32 = libc::SIGUSR2;

/// Stops a thread of a process that is calculating, by its event, for it to see its signals.
/// If it cannot stop where it is, it will not.
pub fn interrupt(process: u32, event: usize) {
    shared::stops(event).store(true, Ordering::SeqCst);
    if process != 0 {
        // SAFETY: takes no pointers.
        unsafe { libc::kill(process.cast_signed(), STOP_SOME) };
    }
}

/// Goes on with [`interrupt`] in the process.
fn stop_some() {
    unsafe extern "C" {
        fn __pthread_kill(thread: u32, signal: i32) -> i32;
    }
    for (event, thread) in THREADS.iter().enumerate() {
        let thread = thread.load(Ordering::SeqCst);
        if thread != 0 && shared::stops(event).swap(false, Ordering::SeqCst) {
            // SAFETY: takes no pointers. If the thread has ended, it fails.
            unsafe { __pthread_kill(thread, STOP) };
        }
    }
}

/// What macOS has of a thread at a signal: `mcontext_t`.
#[repr(C)]
struct Context {
    address: u64,
    /// What the processor says of an exception.
    syndrome: u32,
    kind: u32,
    /// x0 to x30.
    x: [u64; 31],
    stack: u64,
    place: u64,
    flags: u32,
    pad: u32,
    vectors: [u8; VECTORS],
}

impl Context {
    fn state(&self) -> State {
        let mut words = [0; 34];
        words[..31].copy_from_slice(&self.x);
        (words[SP], words[PC]) = (self.stack, self.place);
        words[FLAGS] = u64::from(self.flags) & OWN_FLAGS;
        State {
            words,
            vectors: self.vectors.to_vec(),
            first: words[0],
            is_call: false,
        }
    }
}

/// The signal of an exception, as Linux tells it.
fn explain(signal: i32, context: &Context) -> Info {
    let syndrome = context.syndrome;
    let (kind, fault) = (syndrome >> 26, syndrome & 0x3f);
    let is_run = kind == 0x20;
    let (signal, code, address) = match signal {
        libc::SIGILL => (4, 1, context.place),
        libc::SIGTRAP => (5, 1, context.place),
        libc::SIGFPE => (8, 1, context.place),
        // The stack or the instruction are not where they can be, or an exclusive access is not.
        _ if kind == 0x22 => (7, 1, context.place),
        _ if kind == 0x26 => (7, 1, context.stack),
        _ if kind == 0x24 && fault == 0x21 => (7, 1, context.address),
        _ if is_run => (11, 1, context.place),
        _ => (11, 1, context.address),
    };
    Info {
        signal,
        // 1 to write, and 8 to run.
        error: match signal {
            11 if is_run => 8,
            11 if kind == 0x24 && syndrome & 1 << 6 != 0 => 1,
            _ => 0,
        },
        code,
        address,
        value: 0,
    }
}

/// Whether a thread cannot be stopped where it is, as a register has something of this engine: in a
/// detour, which is told by what all of them have.
fn is_in_detour(place: u64) -> bool {
    if is_in_long_detour(place) {
        return true;
    }
    // It is all in the same page.
    let words = read_code::<{ DETOUR / 4 }>(place & !(DETOUR as u64 - 1));
    words.is_some_and(|words| words.into_iter().any(is_of_detour))
}

/// Some instructions, if they are there. A thread that has just jumped to a page that is not ready
/// can be stopped before it finds out, and macOS would repeat for ever a read of it in the handler
/// of a signal. It has not run any detour of that page.
fn read_code<const N: usize>(at: u64) -> Option<[u32; N]> {
    unsafe extern "C" {
        static mach_task_self_: u32;
        fn mach_vm_read_overwrite(task: u32, at: u64, size: u64, to: u64, done: *mut u64) -> i32;
    }
    let mut words = [0_u32; N];
    let size = size_of_val(&words) as u64;
    let mut done = 0;
    // SAFETY: it writes in `words`, which has that size, and tells if it cannot read.
    let answer = unsafe {
        let to = words.as_mut_ptr() as u64;
        mach_vm_read_overwrite(mach_task_self_, at, size, to, &mut done)
    };
    (answer == 0 && done == size).then_some(words)
}

/// The same for those of programs [below 4 GB](low), which have their own pages.
fn is_in_long_detour(place: u64) -> bool {
    low::is_active() && read_code(place & !(memory::PAGE - 1)) == Some([low::MARK])
}

/// The first of the instructions of [`call_code`]: `stp x16, x30, [sp, #-48]`.
const CALL_START: u32 = 0xa93d_7bf0;
/// The one of [`back`] that writes in the stack of the program: `stp x1, x2, [sp, #-48]`.
const BACK_WRITES: u32 = 0xa93d_0be1;

/// Whether a thread was at one of these.
fn is_at(place: u64, word: u32) -> bool {
    // SAFETY: only for instructions that have been run.
    unsafe { (place as *const u32).read() == word }
}

/// Where a program that makes a call without a stack goes on after it. Threads take back their
/// own before ending.
fn call_without_stack(place: u64) -> Option<u64> {
    if !is_at(place, CALL_START) {
        return None;
    }
    let size = call_code().len();
    // SAFETY: as in `is_at`, and those that start in the same way are detours, which are longer.
    let (second, jump) = unsafe {
        let words = place as *const u32;
        (words.add(1).read(), words.add(size).read())
    };
    let end = place + size as u64 * 4;
    is_of_detour(second).then(|| low::to_program(rewrite::target(end, jump)))
}

/// Leaves the registers, and what an exception tells, as the program has to see them.
fn show_program(state: &mut State, info: Option<&mut Info>) {
    /// More than what is left of any detour.
    const REST: u64 = low::LONGEST as u64 * 4;
    if !low::is_active() {
        return;
    }
    let runs = info.as_ref().is_some_and(|i| i.error == 8);
    // No detour has one of these.
    let stops = info.as_ref().is_some_and(|i| i.signal == 5);
    let place = state.words[PC];
    let end = (place & !(memory::PAGE - 1)) + memory::PAGE;
    if !runs && !stops && info.is_some() && is_in_long_detour(place) {
        let count = REST.min(end - place) as usize / 4;
        // SAFETY: all of it is in the page where the thread was.
        let words = unsafe { std::slice::from_raw_parts(place as *const u32, count) };
        if let Some(undo) = low::undo(words, place) {
            if let Some((register, was_kept)) = undo.register {
                let value = &mut state.words[register as usize];
                if was_kept {
                    let at = state.words[SP].wrapping_sub(low::BELOW);
                    let kept = shared::kernel(|k| processes::me(k, |p| p.memory.number(at)));
                    state.words[register as usize] = kept.unwrap_or_default();
                } else {
                    *value = low::from_there(*value);
                }
            }
            state.words[PC] = undo.place;
        }
    }
    state.words[PC] = low::to_program(state.words[PC]);
    state.words[30] = low::to_program(state.words[30]);
    if let Some(info) = info {
        info.address = match runs {
            true => low::to_program(info.address),
            false => low::from_there(info.address),
        };
    }
}

/// Deals with the exceptions of the program, and with what others ask to its threads.
unsafe extern "C" fn exception(signal: i32, _info: *mut libc::siginfo_t, context: *mut c_void) {
    if signal == STOP_SOME {
        return stop_some();
    }
    // SAFETY: macOS gives right pointers.
    let context = unsafe {
        let context = context.cast::<libc::ucontext_t>();
        &mut *(*context).uc_mcontext.cast::<Context>()
    };
    // SAFETY: the key is ours; it is empty in threads that run no program. The block is of this
    // same thread, which is not using it now.
    let block = unsafe { libc::pthread_getspecific(keys().0).cast::<Block>().as_mut() };
    let is_guest = memory::is_guest(context.place) || !is_own(context.place);
    if signal == STOP {
        let Some(block) = block else { return };
        if memory::is_guest(context.place) && !is_in_detour(context.place) {
            block.found = Some((context.state(), None));
            leave_program(block, context);
        }
        return;
    }
    let Some(block) = block else {
        return give_up(signal, context);
    };
    // Also if there is no stack to go back in the other way.
    let is_exact = context.place == exact as *const () as u64;
    if is_exact || is_own(context.place) && is_at(context.place, BACK_WRITES) {
        let r = &block.registers;
        context.x = r.x;
        (context.stack, context.place) = (r.stack, low::to_real(r.place()));
        context.flags = r.flags as u32;
        context.vectors = block.vectors;
        return;
    }
    if !is_guest || block.host.contains(&context.stack) {
        return give_up(signal, context);
    }
    block.found = Some((context.state(), Some(explain(signal, context))));
    leave_program(block, context);
}

/// Whether an address is of the code of this program.
fn is_own(place: u64) -> bool {
    const NEAR: u64 = 1 << 30;
    place.abs_diff(exact as *const () as u64) < NEAR
}

/// Goes on in the stack of macOS.
fn leave_program(block: &mut Block, context: &mut Context) {
    context.place = after_exception as *const () as u64;
    context.stack = block.host_stack;
    context.x[19] = &raw mut *block as u64;
}

/// A mistake in this engine.
fn give_up(signal: i32, context: &Context) {
    let what = format!(
        "signal {signal} at {:x} for {:x} from {:x}",
        context.place.wrapping_sub(exact as *const () as u64),
        context.address,
        context.x[30].wrapping_sub(exact as *const () as u64),
    );
    eprintln!("silobox: {what}");
    shared::mistake(&what);
    shared::tell(&what);
    // SAFETY: when this returns it happens again, and then the process ends.
    unsafe { libc::signal(signal, libc::SIG_DFL) };
}

/// Goes on after an exception, in the stack of macOS. `x19` is the block.
#[unsafe(naked)]
unsafe extern "C" fn after_exception() {
    naked_asm!(
        "msr fpcr, xzr",
        "mov x29, xzr",
        "mov x0, x19",
        "bl {deal}",
        "b {back}",
        deal = sym deal,
        back = sym back,
    )
}

unsafe extern "C" fn deal(block: *mut Block) {
    /// `rt_sigreturn`
    const WAY_BACK: u64 = 139;
    // SAFETY: only `after_exception` calls here, with the block of this thread.
    let block = unsafe { &mut *block };
    let Some((mut state, mut info)) = block.found.take() else {
        std::process::abort();
    };
    if let Some(info) = info.filter(|i| i.signal == 11) {
        let how = match info.error {
            8 => memory::Access::Run,
            1 => memory::Access::Write,
            _ => memory::Access::Read,
        };
        if how == memory::Access::Write
            && let Some(after) = call_without_stack(state.words[PC])
        {
            state.words[PC] = after;
            block.restore(&state);
            block.go_back();
            // SAFETY: as when it calls.
            unsafe { calls::serve(block) };
            return;
        }
        let mended = shared::kernel(|k| {
            processes::with_memory(k, |memory, codes| {
                memory.mend(&mut state.words, info.address, how, &mut codes.known)
            })
        });
        if mended.is_some_and(|m| m.unwrap_or(false)) {
            state.words[PC] = low::to_program(state.words[PC]);
            block.restore(&state);
            return;
        }
    }
    show_program(&mut state, info.as_mut());
    let place = state.words[PC];
    let is_way_back = info.is_some_and(|i| i.error == 8)
        && shared::kernel(|k| processes::me(k, |p| p.memory.is_way_back(place)));
    if is_way_back {
        // The handler of a signal has ended.
        state.words[NUMBER] = WAY_BACK;
        block.restore(&state);
        block.go_back();
        // SAFETY: as when it calls.
        unsafe { calls::serve(block) };
        return;
    }
    let then = match info {
        Some(info) => processes::fault(&mut state, info),
        None => processes::see_signals(&mut state),
    };
    match then {
        Then::Go => block.restore(&state),
        Then::End => processes::after_end(block),
        // It is where somebody who looks at the program has written it.
        Then::Call(_) => {
            block.restore(&state);
            block.go_back();
            // SAFETY: as when it calls.
            unsafe { calls::serve(block) };
        }
    }
}

/// Whether code of 32 bits gets to what the system knows of this thread. There is none.
pub fn are_low() -> bool {
    false
}
