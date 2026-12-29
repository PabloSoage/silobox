//! A thread of the program: how it goes in and out of its code.
//!
//! While the program runs, the processor is in its code and on its stack. A system call jumps to
//! [`enter`], which leaves the registers in the [`Block`] of the thread and goes on in the stack
//! that Windows gave the thread, where Rust can run.

use std::arch::{asm, global_asm, naked_asm};
use std::mem::offset_of;
use std::ptr::null_mut;
use std::sync::OnceLock;

use iced_x86::{Code, OpKind, Register};
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, EXCEPTION_ACCESS_VIOLATION, EXCEPTION_BREAKPOINT,
    EXCEPTION_DATATYPE_MISALIGNMENT, EXCEPTION_ILLEGAL_INSTRUCTION, EXCEPTION_INT_DIVIDE_BY_ZERO,
    EXCEPTION_INT_OVERFLOW, EXCEPTION_PRIV_INSTRUCTION, EXCEPTION_SINGLE_STEP, HANDLE,
    STATUS_WX86_BREAKPOINT, STATUS_WX86_SINGLE_STEP,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_DEBUG_REGISTERS_AMD64,
    CONTEXT_XSTATE_AMD64, EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH,
    EXCEPTION_POINTERS, EXCEPTION_RECORD, GetThreadContext, GetXStateFeaturesMask,
    LocateXStateFeature, ReadProcessMemory, SetThreadContext,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, ResumeThread, SuspendThread, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT,
    THREAD_SUSPEND_RESUME, TlsAlloc, TlsFree, TlsGetValue, TlsSetValue,
};

use crate::frame::{DATA, NARROW_CODE, PC, SP, STEP, State, WIDE_CODE, WINDOWS_DATA};
use crate::processes::Then;
use crate::signals::Info;
use crate::{calls, memory, processes, rewrite, shared};

/// What a thread is doing, for the code in this file and for the system calls.
#[repr(C, align(64))]
pub struct Block {
    /// Vector registers, when all of them have to be kept. The processor sets the size: this
    /// is enough up to AVX-512.
    vectors: [u8; 2816],
    /// The ones that Rust may change, when those are enough.
    low_vectors: [[u8; 16]; 6],
    /// Where system calls go. Close to the start of the registers, as detours use it.
    enter: unsafe extern "C" fn(),
    /// The same for programs of 32 bits.
    enter_narrow: unsafe extern "C" fn(),
    /// The registers of the program: at a system call, where it was.
    pub registers: Registers,
    /// The stack of Windows, to go on from.
    host_stack: u64,
    /// What `fs` has: the address of what belongs to the thread, as the program set it, but for the
    /// next one.
    pointer: u64,
    /// That address, in [containers](memory::is_for_narrow) of 32 bits whose program has something
    /// else in `fs`, as Wine.
    apart: Option<u64>,
    /// How to go on after a system call: one of the constants below.
    way: u64,
    /// What [`Registers`] do not have, for when everything has to be as it was.
    r11: u64,
    /// What `iretq` takes: the address, the flags and the stack, with the segments between them.
    exact: [u64; 5],
    /// The same for the jump that goes back to a program of 32 bits: the address and the segment.
    far: [u32; 2],
    /// The addresses that `set_thread_area` gave to the segments of this thread, for `fs` in code
    /// of 32 bits.
    segments: [u64; SEGMENTS.end - SEGMENTS.start],
    /// Where the program was when the supervisor stopped it, with [`NARROW`].
    stopped: [u64; 2],
    /// If it was for an [exception](rescue), what it was: one, its code, its kind and its address.
    wrong: [u64; 4],
    /// What an exception found, for [`after_exception`].
    found: Option<(State, Option<Info>)>,
    /// For [`see_signals`], the number of the call that a signal interrupted.
    interrupted: Option<u64>,
    /// The number of the last call, for [who looks from outside](crate::sampler): the answer takes its
    /// place in the registers.
    pub called: u64,
}

/// The places of the table of the processor that Linux has for the segments of each thread.
const SEGMENTS: std::ops::Range<usize> = 12..15;

/// What tells, in an address, that it is of code of 32 bits.
const NARROW: u64 = 1 << 63;

/// Go back, as after any system call.
const BACK: u64 = 0;
/// The program has ended.
const LEAVE: u64 = 1;
/// Go back with every register as told.
const EXACT: u64 = 2;
/// The same, also with the vector registers.
const EXACT_WITH_VECTORS: u64 = 3;
/// Go back, as after any system call, to a program of 32 bits.
const BACK_NARROW: u64 = 4;
/// See the signals, now that all the vector registers are as the program left them.
const SIGNALS: u64 = 5;
/// Make the call in the registers, with the vector registers as told.
const AGAIN: u64 = 6;

/// The registers of the program.
#[repr(C)]
#[derive(Debug, Default, Clone)]
#[allow(missing_docs, reason = "they are the ones of the processor")]
pub struct Registers {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    /// Whether the program is of 32 bits. Then `r8` has where it was, as `rcx` is its own.
    pub is_narrow: bool,
    /// Where the calls of a thread of 32 bits write what is of 64. 0 before the first one.
    pub desk: u64,
    /// What is left of the stack of a thread that has taken it away, to end. 0 if it has not.
    pub left: u64,
}

impl Registers {
    /// The ones for a program to start.
    pub fn at(entry: u64, stack: u64, is_narrow: bool) -> Self {
        let mut new = Self {
            rsp: stack,
            is_narrow,
            ..Self::default()
        };
        new.set_place(entry);
        new
    }

    /// The number of the system call, and what the program gives it.
    pub fn call(&self) -> (u64, [u64; 6]) {
        let given = if self.is_narrow {
            [self.rbx, self.rcx, self.rdx, self.rsi, self.rdi, self.rbp]
        } else {
            [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9]
        };
        (self.rax, given)
    }

    /// The number of the system call, as the program gives it.
    pub fn number(&self) -> u64 {
        self.rax
    }

    /// Leaves what a call answers.
    pub fn set_answer(&mut self, answer: u64) {
        self.rax = answer;
    }

    /// Leaves the number of a call, for it to be made again.
    pub fn ask_again(&mut self, number: u64) {
        self.rax = number;
    }

    /// Where the program goes on.
    pub fn place(&self) -> u64 {
        if self.is_narrow { self.r8 } else { self.rcx }
    }

    /// Changes where the program goes on.
    pub fn set_place(&mut self, place: u64) {
        if self.is_narrow {
            self.r8 = place;
        } else {
            self.rcx = place;
        }
    }

    /// Where it was when it made a call: the next instruction, its stack, its frame, and in ARM where
    /// its function goes back to.
    pub fn caller(&self) -> [u64; 4] {
        [self.place(), self.rsp, self.rbp, 0]
    }

    /// The stack of the program.
    pub fn stack(&self) -> u64 {
        self.rsp
    }

    /// Changes the stack of the program.
    pub fn set_stack(&mut self, stack: u64) {
        self.rsp = stack;
    }

    /// The ones of a child or of a new thread, with this stack if it is not 0.
    pub fn of_child(&self, stack: u64) -> Self {
        Self {
            rax: 0,
            rsp: if stack == 0 { self.rsp } else { stack },
            // Each thread has its own.
            desk: 0,
            left: 0,
            ..self.clone()
        }
    }
}

impl Block {
    /// The registers of a child, with this stack if it is not 0.
    pub fn for_child(&self, stack: u64) -> Registers {
        // It has a copy of everything, also of that.
        Registers {
            desk: self.registers.desk,
            ..self.registers.of_child(stack)
        }
    }

    /// Ends the program when the current system call is over.
    pub fn leave(&mut self) {
        self.way = LEAVE;
    }

    /// Whether the registers are not to be touched: the program has ended, or goes on elsewhere.
    pub fn is_set(&self) -> bool {
        !matches!(self.way, BACK | BACK_NARROW)
    }

    /// Changes the registers for those of another program.
    pub fn start(&mut self, registers: Registers) {
        self.registers = registers;
        self.segments = [0; _];
        self.go_back();
    }

    /// Goes on, after this call, with everything as told.
    pub fn restore(&mut self, state: &State) {
        let w = &state.words;
        self.registers = Registers {
            r8: w[0],
            r9: w[1],
            r10: w[2],
            r12: w[4],
            r13: w[5],
            r14: w[6],
            r15: w[7],
            rdi: w[8],
            rsi: w[9],
            rbp: w[10],
            rbx: w[11],
            rdx: w[12],
            rax: w[13],
            rcx: w[14],
            rsp: w[15],
            ..self.registers
        };
        let code = if state.is_narrow {
            NARROW_CODE
        } else {
            WIDE_CODE
        };
        // An address that the processor does not take is wrong there, and not here.
        let to = if w[PC] >> 47 == 0 { w[PC] } else { 0 };
        self.r11 = w[3];
        self.exact = [to, code.into(), w[17], w[SP], DATA.into()];
        self.way = EXACT;
        if !state.vectors.is_empty() {
            let size = state.vectors.len().min(self.vectors.len());
            self.vectors[..size].copy_from_slice(&state.vectors[..size]);
            self.way = EXACT_WITH_VECTORS;
        }
    }

    /// Undoes [`Block::restore`], but for the registers.
    pub fn go_back(&mut self) {
        self.way = match self.registers.is_narrow {
            true => BACK_NARROW,
            false => BACK,
        };
    }

    /// To see the signals that there are when nothing of this language runs. Until then the handler
    /// would not have where to keep the vector registers of the program, as only some of them were
    /// saved. `call` is the number of the call that they interrupted. Returns whether it will be so.
    pub fn look_later(&mut self, call: Option<u64>) -> bool {
        self.interrupted = call;
        self.way = SIGNALS;
        true
    }

    /// To make a call again after a handler, that found other vector registers. Returns whether it
    /// will be so.
    pub fn make_again(&mut self) -> bool {
        let is_known = self.way == EXACT_WITH_VECTORS;
        if is_known {
            self.way = AGAIN;
        }
        is_known
    }

    /// Everything as it is at a system call.
    pub fn state(&self) -> State {
        let r = &self.registers;
        if r.is_narrow {
            let mut words = [0; 18];
            words[8..16].copy_from_slice(&[r.rdi, r.rsi, r.rbp, r.rbx, r.rdx, r.rax, r.rcx, r.rsp]);
            (words[PC], words[17]) = (r.r8, 0x202);
            return State {
                words,
                vectors: Vec::new(),
                is_narrow: true,
            };
        }
        State {
            words: [
                r.r8, r.r9, r.r10, 0x202, r.r12, r.r13, r.r14, r.r15, r.rdi, r.rsi, r.rbp, r.rbx,
                r.rdx, r.rax, r.rcx, r.rsp, r.rcx, 0x202,
            ],
            vectors: Vec::new(),
            is_narrow: false,
        }
    }

    /// Notes where a segment starts, which may be `u32::MAX` for any that is free. Returns which one
    /// it is.
    pub fn set_segment(&mut self, which: u32, start: u32) -> Option<u32> {
        // The one that `fs` really has, as a program sees if it looks.
        if memory::is_for_narrow() && [DATA, WINDOWS_DATA].contains(&((which << 3 | 3) as u16)) {
            self.set_apart(start.into());
            return Some(which);
        }
        let place = match which {
            u32::MAX => self.segments.iter().position(|&s| s == 0)?,
            which => (which as usize).checked_sub(SEGMENTS.start)?,
        };
        *self.segments.get_mut(place)? = start.into();
        Some((place + SEGMENTS.start) as u32)
    }

    /// Sets the address of what belongs to the thread. It takes effect on going back.
    pub fn set_pointer(&mut self, address: u64) {
        match &mut self.apart {
            // Zero is for a new program, that has nothing yet.
            Some(apart) if address != 0 => *apart = address,
            _ => (self.pointer, self.apart) = (address, None),
        }
        // SAFETY: the slot is ours.
        unsafe { TlsSetValue(slots().pointer, address as *const _) };
    }

    /// The address that [`Block::set_pointer`] set.
    pub fn pointer(&self) -> u64 {
        self.apart.unwrap_or(self.pointer)
    }

    /// Sets what `fs` has, when that is not the same.
    fn set_apart(&mut self, address: u64) {
        self.apart = Some(self.pointer());
        self.pointer = address;
    }
}

struct Slots {
    block: u32,
    pointer: u32,
    other: u32,
    scratch: u32,
    second: u32,
    canary: u32,
}

static SLOTS: OnceLock<Slots> = OnceLock::new();

fn slots() -> &'static Slots {
    match SLOTS.get() {
        Some(slots) => slots,
        // Nothing here runs before `prepare`.
        None => std::process::abort(),
    }
}

/// Whether what Windows knows of this thread is where code of 32 bits gets to: then that code has
/// the slots too.
pub fn are_low() -> bool {
    /// `Self` in `NT_TIB`.
    const OWN: usize = 0x30;
    let own: u64;
    // SAFETY: Windows documents it.
    unsafe { asm!("mov {}, gs:[{}]", out(reg) own, const OWN) };
    u32::try_from(own).is_ok()
}

/// Where a slot is from the start of the segment `gs`. Windows documents 64 there.
const fn place(slot: u32) -> u32 {
    0x1480 + slot * 8
}

/// Where the program finds, in `gs`, what [`Block::set_pointer`] set.
pub fn pointer_slot() -> u32 {
    SLOTS.get().map_or(place(0), |s| place(s.pointer))
}

/// The same for [`set_other_pointer`].
pub fn other_slot() -> u32 {
    SLOTS.get().map_or(place(0), |s| place(s.other))
}

/// Whether something at this place of `gs` is of silobox.
pub fn is_slot(at: u64) -> bool {
    let slots = SLOTS.get();
    slots.is_some_and(|s| {
        [s.block, s.pointer, s.other, s.scratch, s.second, s.canary]
            .iter()
            .any(|&s| u64::from(place(s)) == at)
    })
}

/// Sets what the program believes that `gs` is. The real one is of Windows, so only the code that
/// has been changed sees it.
pub fn set_other_pointer(address: u64) {
    // SAFETY: the slot is ours. The rest is the room that Windows gives to each thread to put its
    // drawing together, and no thread of a program draws.
    unsafe {
        TlsSetValue(slots().other, address as *const _);
        if address != 0 {
            asm!("mov gs:[{}], {}", const LOADS_FROM, in(reg) address, options(nostack));
            let first = silobox_loads as *const () as u64;
            for index in 0..LOADS.len() as u32 * 16 {
                asm!(
                    "mov gs:[{0:r}], {1}",
                    in(reg) u64::from(LOADS_AT + index * 8),
                    in(reg) first + u64::from(index) * 16,
                    options(nostack),
                );
            }
        }
    }
}

/// The places that libraries of Windows load from `gs` with one instruction, almost always the
/// same few, and how many bytes.
const LOADS: [(u64, usize); 8] = [
    (0x58, 8),
    (0x30, 8),
    (0x60, 8),
    (0x10, 8),
    (0x20, 8),
    (0x08, 8),
    (0x48, 8),
    (0x48, 4),
];
/// Where, in the real `gs`, there is the address of the function for each of them and each
/// register: `GdiTebBatch.Buffer`. After them, what the program believes that `gs` is.
const LOADS_AT: u32 = 0x300;
const LOADS_FROM: u32 = LOADS_AT + LOADS.len() as u32 * 16 * 8;

/// What to call, through the real `gs`, instead of loading `size` bytes of `place` into a register.
pub fn load_slot(place: u64, size: usize, register: usize) -> Option<u32> {
    let index = LOADS.iter().position(|&l| l == (place, size))?;
    Some(LOADS_AT + (index * 16 + register) as u32 * 8)
}

// The functions, 16 bytes each, in the order of `LOADS` and of the numbers of the registers.
// Nothing changes but the register that is loaded.
global_asm!(
    ".balign 16",
    ".globl silobox_loads",
    "silobox_loads:",
    ".irp place, 0x58, 0x30, 0x60, 0x10, 0x20, 0x08, 0x48",
    ".irp register, rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15",
    ".balign 16",
    "mov \\register, gs:[{from}]",
    "mov \\register, [\\register + \\place]",
    "ret",
    ".endr",
    ".endr",
    ".irp register, ax, cx, dx, bx, sp, bp, si, di",
    ".balign 16",
    "mov r\\register, gs:[{from}]",
    "mov e\\register, [r\\register + 0x48]",
    "ret",
    ".endr",
    ".irp register, r8, r9, r10, r11, r12, r13, r14, r15",
    ".balign 16",
    "mov \\register, gs:[{from}]",
    "mov \\register\\()d, [\\register + 0x48]",
    "ret",
    ".endr",
    from = const LOADS_FROM,
);

unsafe extern "C" {
    fn silobox_loads();
}

/// What [`set_other_pointer`] set.
pub fn other_pointer() -> u64 {
    // SAFETY: the slot is ours.
    unsafe { TlsGetValue(slots().other) as u64 }
}

/// The address of what belongs to this thread, as the program set it.
pub fn own_pointer() -> u64 {
    // SAFETY: the slot is ours.
    unsafe { TlsGetValue(slots().pointer) as u64 }
}

/// Where a detour can keep a register for a moment, in `gs`.
pub fn scratch_slot() -> u32 {
    SLOTS.get().map_or(place(0), |s| place(s.scratch))
}

/// Where it can keep another one.
pub fn second_slot() -> u32 {
    SLOTS.get().map_or(place(0), |s| place(s.second))
}

/// Where the number with which functions watch over the stack is, in `gs`.
pub fn canary_slot() -> u32 {
    SLOTS.get().map_or(place(0), |s| place(s.canary))
}

/// Takes the slots where each thread has its state. They have to be the same in all the processes
/// of a container, so this has to come before anything that may take others.
pub fn take_slots() -> Result<(), String> {
    if SLOTS.get().is_some() {
        return Ok(());
    }
    // The last ones that there are. Code of Windows inside a program has its own, from the first
    // on, and with the same numbers it could not be told from this.
    let mut all = Vec::new();
    loop {
        // SAFETY: takes no arguments.
        let slot = unsafe { TlsAlloc() };
        all.push(slot);
        if slot >= 63 {
            break;
        }
    }
    let mut mine: Vec<_> = all.iter().copied().filter(|&s| s < 64).collect();
    let mine = mine.split_off(mine.len().saturating_sub(6));
    for &slot in all.iter().filter(|s| !mine.contains(s)) {
        // SAFETY: just taken, and nobody knows.
        unsafe { TlsFree(slot) };
    }
    let mut mine = mine.into_iter();
    let mut slot = || {
        let slot = mine.next();
        slot.ok_or("Windows has no room for the state of the threads".to_owned())
    };
    let slots = Slots {
        block: slot()?,
        pointer: slot()?,
        other: slot()?,
        scratch: slot()?,
        second: slot()?,
        canary: slot()?,
    };
    SLOTS.set(slots).map_err(|_| "prepared twice".into())
}

/// Gets this process ready to run programs.
pub fn prepare() -> Result<(), String> {
    let old = "this processor is too old to run Linux programs";
    if !std::is_x86_feature_detected!("xsavec")
        || !std::is_x86_feature_detected!("avx")
        || std::arch::x86_64::__cpuid_count(7, 0).ebx & 1 == 0
    {
        return Err(old.into());
    }
    take_slots()?;
    // SAFETY: the handler stays for as long as the process.
    unsafe { AddVectoredExceptionHandler(1, Some(exception)) };
    Ok(())
}

/// Where the code that is made for programs, and kept for other times, looks in a [`Block`].
pub const LAYOUT: usize = offset_of!(Block, enter) << 16 | offset_of!(Block, pointer);

/// Where, in a [`Block`], there is what tells where a program made a call: the address, the stack, the
/// frame, and the number of the call.
pub fn places(is_narrow: bool) -> [usize; 4] {
    const START: usize = offset_of!(Block, registers);
    let at = match is_narrow {
        true => offset_of!(Registers, r8),
        false => offset_of!(Registers, rcx),
    };
    let stack = START + offset_of!(Registers, rsp);
    let frame = START + offset_of!(Registers, rbp);
    [START + at, stack, frame, offset_of!(Block, called)]
}
/// Writes, at the end of `out`, what does the work of a `syscall`. It only changes `rcx` and
/// `r11`, as the instruction does, and does not touch the stack, which may be in use below its
/// end.
pub fn write_call(out: &mut Vec<u8>) {
    const ENTER: usize = offset_of!(Block, enter);
    // mov r11, gs:[SLOT]
    out.extend([0x65, 0x4c, 0x8b, 0x1c, 0x25]);
    out.extend(SLOTS.get().map_or(0, |s| place(s.block)).to_le_bytes());
    // lea rcx, [rip + 7]: right after the jump
    out.extend([0x48, 0x8d, 0x0d, 7, 0, 0, 0]);
    // jmp [r11 + ENTER]
    out.extend([0x41, 0xff, 0xa3]);
    out.extend((ENTER as u32).to_le_bytes());
}

/// In the [door](door): where there is code of 64 bits, the address of the start for the code that
/// has been changed, and where handlers of signals that do not say otherwise go back to.
const WIDE_DOOR: usize = 0x10;
pub const DOOR_PLACE: usize = 0x30;
const RETURN_DOOR: usize = 0x40;
const LONG_RETURN_DOOR: usize = 0x50;

/// Where a handler of a program of 32 bits goes when it returns, by whether it wanted to know more.
pub fn return_door(is_long: bool) -> u64 {
    let place = if is_long {
        LONG_RETURN_DOOR
    } else {
        RETURN_DOOR
    };
    memory::DOOR + place as u64
}

/// What calls a function of the address in the door, in code of 32 bits.
pub fn call_door() -> [u8; 6] {
    let place = door_place().to_le_bytes();
    [0xff, 0x15, place[0], place[1], place[2], place[3]]
}

/// Where the address of the door is.
pub fn door_place() -> u32 {
    memory::DOOR as u32 + DOOR_PLACE as u32
}

/// What programs of 32 bits call for their system calls. It goes to code of 64 bits, and from there
/// to [`enter_narrow`].
pub fn door() -> Vec<u8> {
    const ENTER: usize = offset_of!(Block, enter_narrow);
    let start = memory::DOOR as u32;
    // jmp WIDE_CODE:WIDE_DOOR
    let mut out = vec![0xea];
    out.extend((start + WIDE_DOOR as u32).to_le_bytes());
    out.extend(WIDE_CODE.to_le_bytes());
    out.resize(WIDE_DOOR, 0xcc);
    // mov r11, gs:[SLOT]; jmp [r11 + ENTER]
    out.extend([0x65, 0x4c, 0x8b, 0x1c, 0x25]);
    out.extend(SLOTS.get().map_or(0, |s| place(s.block)).to_le_bytes());
    out.extend([0x41, 0xff, 0xa3]);
    out.extend((ENTER as u32).to_le_bytes());
    out.resize(DOOR_PLACE, 0xcc);
    out.extend(start.to_le_bytes());
    out.resize(RETURN_DOOR, 0xcc);
    // pop eax; mov eax, RETURN; and the call. The other one takes nothing from the stack.
    out.extend([0x58, 0xb8]);
    out.extend((crate::narrow::RETURN as u32).to_le_bytes());
    out.extend(call_door());
    out.resize(LONG_RETURN_DOOR, 0xcc);
    out.push(0xb8);
    out.extend((crate::narrow::LONG_RETURN as u32).to_le_bytes());
    out.extend(call_door());
    out
}

/// Where system calls of programs of 32 bits arrive, as if the door had been a function: `r11` is
/// the block.
#[unsafe(naked)]
unsafe extern "C" fn enter_narrow() {
    naked_asm!(
        // The half that such a program cannot see may have anything.
        "mov esp, esp",
        "mov r10d, [rsp]",
        "add esp, 4",
        "jmp {here}",
        here = sym enter_narrow_here,
    )
}

/// The same, with `r10` as where to go back to.
#[unsafe(naked)]
unsafe extern "C" fn enter_narrow_here() {
    naked_asm!(
        "mov eax, eax",
        "mov ebx, ebx",
        "mov ecx, ecx",
        "mov edx, edx",
        "mov esi, esi",
        "mov edi, edi",
        "mov ebp, ebp",
        "mov [r11 + {rax}], rax",
        "mov [r11 + {rbx}], rbx",
        "mov [r11 + {rcx}], rcx",
        "mov [r11 + {rdx}], rdx",
        "mov [r11 + {rsi}], rsi",
        "mov [r11 + {rdi}], rdi",
        "mov [r11 + {rbp}], rbp",
        "mov [r11 + {rsp}], rsp",
        "mov [r11 + {r8}], r10",
        "jmp {common}",
        rax = const REGISTERS + offset_of!(Registers, rax),
        rbx = const REGISTERS + offset_of!(Registers, rbx),
        rcx = const REGISTERS + offset_of!(Registers, rcx),
        rdx = const REGISTERS + offset_of!(Registers, rdx),
        rsi = const REGISTERS + offset_of!(Registers, rsi),
        rdi = const REGISTERS + offset_of!(Registers, rdi),
        rbp = const REGISTERS + offset_of!(Registers, rbp),
        rsp = const REGISTERS + offset_of!(Registers, rsp),
        r8 = const REGISTERS + offset_of!(Registers, r8),
        common = sym enter_common,
    )
}

/// The opposite of [`enter_narrow_here`].
///
/// The segment that Windows gives to `fs` ends after some kilobytes, and these programs have things
/// before where it starts, which is the other end of 4 GB. So they have the one of the rest of the
/// memory, with its start changed. Windows puts back its own now and then.
#[unsafe(naked)]
unsafe extern "C" fn back_narrow() {
    naked_asm!(
        "mov eax, fs",
        "cmp eax, {data}",
        "je 2f",
        "mov eax, {data}",
        "mov fs, eax",
        "mov rax, [r11 + {pointer}]",
        "wrfsbase rax",
        "2:",
        // After a system call of Windows, processors of AMD may have a stack that is only good for
        // code of 64 bits, though its number is right.
        "mov eax, {data}",
        "mov ss, eax",
        "mov eax, [r11 + {r8}]",
        "mov [r11 + {far}], eax",
        "mov eax, [r11 + {rax}]",
        "mov ebx, [r11 + {rbx}]",
        "mov ecx, [r11 + {rcx}]",
        "mov edx, [r11 + {rdx}]",
        "mov esi, [r11 + {rsi}]",
        "mov edi, [r11 + {rdi}]",
        "mov ebp, [r11 + {rbp}]",
        "mov esp, [r11 + {rsp}]",
        // jmp far [r11 + FAR]
        ".byte 0x41, 0xff, 0xab",
        ".long {far}",
        data = const DATA,
        pointer = const offset_of!(Block, pointer),
        far = const offset_of!(Block, far),
        rax = const REGISTERS + offset_of!(Registers, rax),
        rbx = const REGISTERS + offset_of!(Registers, rbx),
        rcx = const REGISTERS + offset_of!(Registers, rcx),
        rdx = const REGISTERS + offset_of!(Registers, rdx),
        rsi = const REGISTERS + offset_of!(Registers, rsi),
        rdi = const REGISTERS + offset_of!(Registers, rdi),
        rbp = const REGISTERS + offset_of!(Registers, rbp),
        rsp = const REGISTERS + offset_of!(Registers, rsp),
        r8 = const REGISTERS + offset_of!(Registers, r8),
    )
}

/// Makes a system call from a function of here that a program has called, in its stack.
///
/// # Safety
/// As the call. Only in a thread of a program.
pub unsafe fn call(number: u64, first: u64, second: u64) -> i64 {
    let answer;
    // SAFETY: as [`write_call`]; the slot has the block of this thread.
    unsafe {
        asm!(
            "lea rcx, [rip + 2f]",
            "jmp [r11 + {enter}]",
            "2:",
            enter = const offset_of!(Block, enter),
            inout("rax") number.cast_signed() => answer,
            in("rdi") first,
            in("rsi") second,
            inout("r11") TlsGetValue(slots().block) => _,
            out("rcx") _,
        );
    }
    answer
}

/// Writes, at the end of `out`, what does the work of `wrfsbase REGISTER`, or of `rdfsbase` if it
/// does not change it, as [`Block::set_pointer`] and [`Block::pointer`]. The flags, the stack and
/// the other registers stay.
pub fn write_pointer(out: &mut Vec<u8>, register: u8, changes: bool) {
    const LOAD: u8 = 0x8b;
    const STORE: u8 = 0x89;
    let slot = |out: &mut Vec<u8>, operation: u8, register: u8, place: u32| {
        out.extend([0x65, 0x48 | register >> 3 << 2, operation]);
        out.extend([0x04 | (register & 7) << 3, 0x25]);
        out.extend(place.to_le_bytes());
    };
    if !changes {
        return slot(out, LOAD, register, pointer_slot());
    }
    // `rax`, or `rcx` if that is the one.
    let free = u8::from(register == 0);
    slot(out, STORE, free, scratch_slot());
    slot(
        out,
        LOAD,
        free,
        SLOTS.get().map_or(place(0), |s| place(s.block)),
    );
    // mov [FREE + POINTER], REGISTER
    out.extend([0x48 | register >> 3 << 2, STORE]);
    out.push(0x80 | (register & 7) << 3 | free);
    out.extend((offset_of!(Block, pointer) as u32).to_le_bytes());
    slot(out, STORE, register, pointer_slot());
    slot(out, LOAD, free, scratch_slot());
    // wrfsbase REGISTER
    out.extend([0xf3, 0x48 | register >> 3, 0x0f, 0xae]);
    out.push(0xd0 | register & 7);
}

/// Writes, at the end of `out`, what goes where a place of what the program believes that `gs` is
/// says. The registers, the flags and the stack stay.
pub fn write_leap(out: &mut Vec<u8>, at: u32) {
    let mut slot = |start: &[u8], place: u32| {
        out.extend(start);
        out.extend(place.to_le_bytes());
    };
    // mov gs:[SCRATCH], rax; mov rax, gs:[OTHER]; mov rax, [rax + AT]
    slot(&[0x65, 0x48, 0x89, 0x04, 0x25], scratch_slot());
    slot(&[0x65, 0x48, 0x8b, 0x04, 0x25], other_slot());
    slot(&[0x48, 0x8b, 0x80], at);
    // mov gs:[SECOND], rax; mov rax, gs:[SCRATCH]; jmp gs:[SECOND]
    slot(&[0x65, 0x48, 0x89, 0x04, 0x25], second_slot());
    slot(&[0x65, 0x48, 0x8b, 0x04, 0x25], scratch_slot());
    slot(&[0x65, 0xff, 0x24, 0x25], second_slot());
}

const REGISTERS: usize = offset_of!(Block, registers);

/// The numbers of the functions of libraries for graphics, in [`gpu`](crate::gpu) and
/// [`vulkan`](crate::vulkan).
const LIBRARY: u32 = 0x5342_0000;
const LIBRARY_SIZE: u32 = 0x2_0000;

/// Where system calls arrive: `r11` is the block and `rcx` where to go back to.
#[unsafe(naked)]
unsafe extern "C" fn enter() {
    naked_asm!(
        "mov [r11 + {rax}], rax",
        "mov [r11 + {rbx}], rbx",
        "mov [r11 + {rcx}], rcx",
        "mov [r11 + {rdx}], rdx",
        "mov [r11 + {rsi}], rsi",
        "mov [r11 + {rdi}], rdi",
        "mov [r11 + {rbp}], rbp",
        "mov [r11 + {rsp}], rsp",
        "mov [r11 + {r8}], r8",
        "mov [r11 + {r9}], r9",
        "mov [r11 + {r10}], r10",
        "mov [r11 + {r12}], r12",
        "mov [r11 + {r13}], r13",
        "mov [r11 + {r14}], r14",
        "mov [r11 + {r15}], r15",
        "jmp {common}",
        rax = const REGISTERS + offset_of!(Registers, rax),
        rbx = const REGISTERS + offset_of!(Registers, rbx),
        rcx = const REGISTERS + offset_of!(Registers, rcx),
        rdx = const REGISTERS + offset_of!(Registers, rdx),
        rsi = const REGISTERS + offset_of!(Registers, rsi),
        rdi = const REGISTERS + offset_of!(Registers, rdi),
        rbp = const REGISTERS + offset_of!(Registers, rbp),
        rsp = const REGISTERS + offset_of!(Registers, rsp),
        r8 = const REGISTERS + offset_of!(Registers, r8),
        r9 = const REGISTERS + offset_of!(Registers, r9),
        r10 = const REGISTERS + offset_of!(Registers, r10),
        r12 = const REGISTERS + offset_of!(Registers, r12),
        r13 = const REGISTERS + offset_of!(Registers, r13),
        r14 = const REGISTERS + offset_of!(Registers, r14),
        r15 = const REGISTERS + offset_of!(Registers, r15),
        common = sym enter_common,
    )
}

/// What follows, when the registers are already in the block. `eax` still has the number.
#[unsafe(naked)]
unsafe extern "C" fn enter_common() {
    naked_asm!(
        "mov rsp, [r11 + {host}]",
        "mov rbx, r11",
        // The functions of libraries for graphics are called as any function, so nobody expects
        // anything in the vector registers after them.
        "lea ecx, [rax - {library}]",
        "cmp ecx, {library_size}",
        "jb 8f",
        // Which vector registers hold something: seldom more than the low halves, and then Rust
        // keeps all but six.
        "mov ecx, 1",
        "xgetbv",
        "test eax, 0xe4",
        "jnz 5f",
        "movaps [rbx + {low}], xmm0",
        "movaps [rbx + {low} + 16], xmm1",
        "movaps [rbx + {low} + 32], xmm2",
        "movaps [rbx + {low} + 48], xmm3",
        "movaps [rbx + {low} + 64], xmm4",
        "movaps [rbx + {low} + 80], xmm5",
        "mov rcx, rbx",
        "call {serve}",
        "vzeroupper",
        "movaps xmm0, [rbx + {low}]",
        "movaps xmm1, [rbx + {low} + 16]",
        "movaps xmm2, [rbx + {low} + 32]",
        "movaps xmm3, [rbx + {low} + 48]",
        "movaps xmm4, [rbx + {low} + 64]",
        "movaps xmm5, [rbx + {low} + 80]",
        "jmp 6f",
        "8:",
        "mov rcx, rbx",
        "call {serve}",
        "vzeroupper",
        "jmp 6f",
        "5:",
        "test eax, 0x44",
        "jnz 9f",
        // Only the ones that AVX-512 adds, which is what the C library leaves behind in any program.
        // `xsavec` takes 50 ns for the same, and `xrstor` as much.
        "movaps [rbx + {low} + 0], xmm0",
        "movaps [rbx + {low} + 16], xmm1",
        "movaps [rbx + {low} + 32], xmm2",
        "movaps [rbx + {low} + 48], xmm3",
        "movaps [rbx + {low} + 64], xmm4",
        "movaps [rbx + {low} + 80], xmm5",
        "vmovdqa64 [rbx + {vectors} + 0], zmm16",
        "vmovdqa64 [rbx + {vectors} + 64], zmm17",
        "vmovdqa64 [rbx + {vectors} + 128], zmm18",
        "vmovdqa64 [rbx + {vectors} + 192], zmm19",
        "vmovdqa64 [rbx + {vectors} + 256], zmm20",
        "vmovdqa64 [rbx + {vectors} + 320], zmm21",
        "vmovdqa64 [rbx + {vectors} + 384], zmm22",
        "vmovdqa64 [rbx + {vectors} + 448], zmm23",
        "vmovdqa64 [rbx + {vectors} + 512], zmm24",
        "vmovdqa64 [rbx + {vectors} + 576], zmm25",
        "vmovdqa64 [rbx + {vectors} + 640], zmm26",
        "vmovdqa64 [rbx + {vectors} + 704], zmm27",
        "vmovdqa64 [rbx + {vectors} + 768], zmm28",
        "vmovdqa64 [rbx + {vectors} + 832], zmm29",
        "vmovdqa64 [rbx + {vectors} + 896], zmm30",
        "vmovdqa64 [rbx + {vectors} + 960], zmm31",
        "kmovq [rbx + {vectors} + 1024], k0",
        "kmovq [rbx + {vectors} + 1032], k1",
        "kmovq [rbx + {vectors} + 1040], k2",
        "kmovq [rbx + {vectors} + 1048], k3",
        "kmovq [rbx + {vectors} + 1056], k4",
        "kmovq [rbx + {vectors} + 1064], k5",
        "kmovq [rbx + {vectors} + 1072], k6",
        "kmovq [rbx + {vectors} + 1080], k7",
        "mov rcx, rbx",
        "call {serve}",
        "vzeroupper",
        "movaps xmm0, [rbx + {low} + 0]",
        "movaps xmm1, [rbx + {low} + 16]",
        "movaps xmm2, [rbx + {low} + 32]",
        "movaps xmm3, [rbx + {low} + 48]",
        "movaps xmm4, [rbx + {low} + 64]",
        "movaps xmm5, [rbx + {low} + 80]",
        "vmovdqa64 zmm16, [rbx + {vectors} + 0]",
        "vmovdqa64 zmm17, [rbx + {vectors} + 64]",
        "vmovdqa64 zmm18, [rbx + {vectors} + 128]",
        "vmovdqa64 zmm19, [rbx + {vectors} + 192]",
        "vmovdqa64 zmm20, [rbx + {vectors} + 256]",
        "vmovdqa64 zmm21, [rbx + {vectors} + 320]",
        "vmovdqa64 zmm22, [rbx + {vectors} + 384]",
        "vmovdqa64 zmm23, [rbx + {vectors} + 448]",
        "vmovdqa64 zmm24, [rbx + {vectors} + 512]",
        "vmovdqa64 zmm25, [rbx + {vectors} + 576]",
        "vmovdqa64 zmm26, [rbx + {vectors} + 640]",
        "vmovdqa64 zmm27, [rbx + {vectors} + 704]",
        "vmovdqa64 zmm28, [rbx + {vectors} + 768]",
        "vmovdqa64 zmm29, [rbx + {vectors} + 832]",
        "vmovdqa64 zmm30, [rbx + {vectors} + 896]",
        "vmovdqa64 zmm31, [rbx + {vectors} + 960]",
        "kmovq k0, [rbx + {vectors} + 1024]",
        "kmovq k1, [rbx + {vectors} + 1032]",
        "kmovq k2, [rbx + {vectors} + 1040]",
        "kmovq k3, [rbx + {vectors} + 1048]",
        "kmovq k4, [rbx + {vectors} + 1056]",
        "kmovq k5, [rbx + {vectors} + 1064]",
        "kmovq k6, [rbx + {vectors} + 1072]",
        "kmovq k7, [rbx + {vectors} + 1080]",
        "jmp 6f",
        "9:",
        "mov eax, 0xe6",
        "xor edx, edx",
        "xsavec64 [rbx + {vectors}]",
        "mov rcx, rbx",
        "call {serve}",
        "mov eax, 0xe6",
        "xor edx, edx",
        "xrstor64 [rbx + {vectors}]",
        "6:",
        // Windows forgets it when the thread waits.
        "mov rdx, [rbx + {pointer}]",
        "rdfsbase rcx",
        "cmp rcx, rdx",
        "je 7f",
        "wrfsbase rdx",
        "7:",
        "mov r11, rbx",
        "cmp qword ptr [r11 + {way}], {normal}",
        "je {back}",
        "jmp {other}",
        host = const offset_of!(Block, host_stack),
        low = const offset_of!(Block, low_vectors),
        vectors = const offset_of!(Block, vectors),
        way = const offset_of!(Block, way),
        library = const LIBRARY,
        library_size = const LIBRARY_SIZE,
        normal = const BACK,
        pointer = const offset_of!(Block, pointer),
        serve = sym calls::serve,
        other = sym other_way,
        back = sym back,
    )
}

/// Goes on in the program, with the registers in the block that `r11` points to.
#[unsafe(naked)]
unsafe extern "C" fn back() {
    naked_asm!(
        "mov rax, [r11 + {rax}]",
        "mov rbx, [r11 + {rbx}]",
        "mov rcx, [r11 + {rcx}]",
        "mov rdx, [r11 + {rdx}]",
        "mov rsi, [r11 + {rsi}]",
        "mov rdi, [r11 + {rdi}]",
        "mov rbp, [r11 + {rbp}]",
        "mov rsp, [r11 + {rsp}]",
        "mov r8, [r11 + {r8}]",
        "mov r9, [r11 + {r9}]",
        "mov r10, [r11 + {r10}]",
        "mov r12, [r11 + {r12}]",
        "mov r13, [r11 + {r13}]",
        "mov r14, [r11 + {r14}]",
        "mov r15, [r11 + {r15}]",
        // The flags, as the instruction leaves them there.
        "mov r11d, 0x202",
        "jmp rcx",
        rax = const REGISTERS + offset_of!(Registers, rax),
        rbx = const REGISTERS + offset_of!(Registers, rbx),
        rcx = const REGISTERS + offset_of!(Registers, rcx),
        rdx = const REGISTERS + offset_of!(Registers, rdx),
        rsi = const REGISTERS + offset_of!(Registers, rsi),
        rdi = const REGISTERS + offset_of!(Registers, rdi),
        rbp = const REGISTERS + offset_of!(Registers, rbp),
        rsp = const REGISTERS + offset_of!(Registers, rsp),
        r8 = const REGISTERS + offset_of!(Registers, r8),
        r9 = const REGISTERS + offset_of!(Registers, r9),
        r10 = const REGISTERS + offset_of!(Registers, r10),
        r12 = const REGISTERS + offset_of!(Registers, r12),
        r13 = const REGISTERS + offset_of!(Registers, r13),
        r14 = const REGISTERS + offset_of!(Registers, r14),
        r15 = const REGISTERS + offset_of!(Registers, r15),
    )
}

/// Goes on in one of the less common ways, for the block that `r11` points to.
#[unsafe(naked)]
unsafe extern "C" fn other_way() {
    naked_asm!(
        "cmp qword ptr [r11 + {way}], {narrow}",
        "je {back_narrow}",
        "cmp qword ptr [r11 + {way}], {end}",
        "je {leave}",
        "cmp qword ptr [r11 + {way}], {signals}",
        "je {before_signals}",
        "cmp qword ptr [r11 + {way}], {again}",
        "jne 4f",
        "mov eax, 0xe7",
        "xor edx, edx",
        "xrstor64 [r11 + {vectors}]",
        "movzx eax, byte ptr [r11 + {is_narrow}]",
        "shl eax, 2",
        "mov [r11 + {way}], rax",
        "mov eax, [r11 + {rax}]",
        "jmp {common}",
        "4:",
        "cmp qword ptr [r11 + {way}], {vectors_too}",
        "jne 2f",
        "mov eax, 0xe7",
        "xor edx, edx",
        "xrstor64 [r11 + {vectors}]",
        "2:",
        // What is after `BACK`, or after `BACK_NARROW`.
        "movzx eax, byte ptr [r11 + {is_narrow}]",
        "shl eax, 2",
        "mov [r11 + {way}], rax",
        "jz 3f",
        "mov eax, {data}",
        "mov fs, eax",
        "mov rax, [r11 + {pointer}]",
        "wrfsbase rax",
        "3:",
        "mov rax, [r11 + {rax}]",
        "mov rbx, [r11 + {rbx}]",
        "mov rcx, [r11 + {rcx}]",
        "mov rdx, [r11 + {rdx}]",
        "mov rsi, [r11 + {rsi}]",
        "mov rdi, [r11 + {rdi}]",
        "mov rbp, [r11 + {rbp}]",
        "mov r8, [r11 + {r8}]",
        "mov r9, [r11 + {r9}]",
        "mov r10, [r11 + {r10}]",
        "mov r12, [r11 + {r12}]",
        "mov r13, [r11 + {r13}]",
        "mov r14, [r11 + {r14}]",
        "mov r15, [r11 + {r15}]",
        // Nothing is written in the stack of the program, which may have no room.
        "lea rsp, [r11 + {exact}]",
        "mov r11, [r11 + {r11}]",
        "iretq",
        way = const offset_of!(Block, way),
        end = const LEAVE,
        signals = const SIGNALS,
        before_signals = sym before_signals,
        again = const AGAIN,
        common = sym enter_common,
        data = const DATA,
        pointer = const offset_of!(Block, pointer),
        narrow = const BACK_NARROW,
        back_narrow = sym back_narrow,
        is_narrow = const REGISTERS + offset_of!(Registers, is_narrow),
        vectors_too = const EXACT_WITH_VECTORS,
        vectors = const offset_of!(Block, vectors),
        r11 = const offset_of!(Block, r11),
        exact = const offset_of!(Block, exact),
        leave = sym leave,
        rax = const REGISTERS + offset_of!(Registers, rax),
        rbx = const REGISTERS + offset_of!(Registers, rbx),
        rcx = const REGISTERS + offset_of!(Registers, rcx),
        rdx = const REGISTERS + offset_of!(Registers, rdx),
        rsi = const REGISTERS + offset_of!(Registers, rsi),
        rdi = const REGISTERS + offset_of!(Registers, rdi),
        rbp = const REGISTERS + offset_of!(Registers, rbp),
        r8 = const REGISTERS + offset_of!(Registers, r8),
        r9 = const REGISTERS + offset_of!(Registers, r9),
        r10 = const REGISTERS + offset_of!(Registers, r10),
        r12 = const REGISTERS + offset_of!(Registers, r12),
        r13 = const REGISTERS + offset_of!(Registers, r13),
        r14 = const REGISTERS + offset_of!(Registers, r14),
        r15 = const REGISTERS + offset_of!(Registers, r15),
    )
}

/// Keeps all the vector registers, sees the signals, and goes on as that says. `r11` is the block.
#[unsafe(naked)]
unsafe extern "C" fn before_signals() {
    naked_asm!(
        "mov rbx, r11",
        // What tells which ones there are.
        "xor eax, eax",
        "mov [rbx + {vectors} + 512], rax",
        "mov [rbx + {vectors} + 520], rax",
        "mov [rbx + {vectors} + 528], rax",
        "mov [rbx + {vectors} + 536], rax",
        "mov [rbx + {vectors} + 544], rax",
        "mov [rbx + {vectors} + 552], rax",
        "mov [rbx + {vectors} + 560], rax",
        "mov [rbx + {vectors} + 568], rax",
        "mov eax, 0xe7",
        "xor edx, edx",
        "xsave64 [rbx + {vectors}]",
        "mov rcx, rbx",
        "call {see}",
        "mov r11, rbx",
        "jmp {other}",
        vectors = const offset_of!(Block, vectors),
        see = sym see_signals,
        other = sym other_way,
    )
}

/// Sees the signals at the end of a call, for [`before_signals`].
unsafe extern "C" fn see_signals(block: *mut Block) {
    // SAFETY: the block of this thread, that nobody else uses now.
    let block = unsafe { &mut *block };
    let mut state = block.state();
    let there = u64::from_le_bytes(std::array::from_fn(|i| block.vectors[512 + i])) | 3;
    let used = parts().filter(|&(i, ..)| there & 1 << i != 0);
    let size = used.fold(576, |all, (_, place, size)| all.max(place + size));
    state.vectors = block.vectors[..size].to_vec();
    mark(&mut state.vectors, there);
    let call = block.interrupted.take();
    if processes::deal_with_signals(block, state, call) {
        block.way = AGAIN;
    }
}

/// Where the supervisor sends a thread that was calculating, for it to see its signals.
#[unsafe(naked)]
unsafe extern "C" fn stop() {
    naked_asm!("int3")
}

/// Room under the registers kept by [`start`]: 32 bytes that functions of Windows expect, and
/// xmm6 to xmm15.
const FRAME: usize = 32 + 160 + 8;

/// Goes into the program, and returns when it has ended.
#[unsafe(naked)]
unsafe extern "win64" fn start(block: *mut Block) {
    naked_asm!(
        "push rbx",
        "push rbp",
        "push rdi",
        "push rsi",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "sub rsp, {frame}",
        "movaps [rsp + 32], xmm6",
        "movaps [rsp + 48], xmm7",
        "movaps [rsp + 64], xmm8",
        "movaps [rsp + 80], xmm9",
        "movaps [rsp + 96], xmm10",
        "movaps [rsp + 112], xmm11",
        "movaps [rsp + 128], xmm12",
        "movaps [rsp + 144], xmm13",
        "movaps [rsp + 160], xmm14",
        "movaps [rsp + 176], xmm15",
        "mov [rcx + {host}], rsp",
        "mov r11, rcx",
        "cmp qword ptr [r11 + {way}], {normal}",
        "je {back}",
        "jmp {other}",
        frame = const FRAME,
        host = const offset_of!(Block, host_stack),
        way = const offset_of!(Block, way),
        normal = const BACK,
        back = sym back,
        other = sym other_way,
    )
}

/// The way out of [`start`]. The stack is as it left it.
#[unsafe(naked)]
unsafe extern "C" fn leave() {
    naked_asm!(
        "movaps xmm6, [rsp + 32]",
        "movaps xmm7, [rsp + 48]",
        "movaps xmm8, [rsp + 64]",
        "movaps xmm9, [rsp + 80]",
        "movaps xmm10, [rsp + 96]",
        "movaps xmm11, [rsp + 112]",
        "movaps xmm12, [rsp + 128]",
        "movaps xmm13, [rsp + 144]",
        "movaps xmm14, [rsp + 160]",
        "movaps xmm15, [rsp + 176]",
        "add rsp, {frame}",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rsi",
        "pop rdi",
        "pop rbp",
        "pop rbx",
        "ret",
        frame = const FRAME,
    )
}

/// Runs a program from the given registers, until it ends.
pub fn run(registers: Registers, [pointer, other]: [u64; 2]) -> Result<(), String> {
    let mut block = Box::new(Block {
        vectors: [0; _],
        low_vectors: [[0; 16]; 6],
        enter,
        enter_narrow,
        registers,
        host_stack: 0,
        pointer: 0,
        apart: None,
        way: BACK,
        r11: 0,
        exact: [0; 5],
        far: [0, NARROW_CODE.into()],
        segments: [0; _],
        stopped: [0; 2],
        wrong: [0; 4],
        found: None,
        interrupted: None,
        called: u64::MAX,
    });
    block.go_back();
    if block.registers.is_narrow {
        // The one that all of them use, which was given before, or with the thread.
        block.segments[0] = pointer;
    }
    block.set_pointer(pointer);
    set_other_pointer(other);
    let canary = crate::shared::kernel(|k| k.canary);
    let place = &raw mut *block;
    let stack = block.registers.rsp;
    // SAFETY: the slots are ours, and the block outlives the program, whose code is loaded.
    unsafe {
        TlsSetValue(slots().canary, canary as *const _);
        if TlsSetValue(slots().block, place.cast()) == 0 {
            return Err("the state of the thread could not be set".into());
        }
        if memory::is_for_narrow() && !are_low() {
            return Err("there are too many threads for programs of 32 bits".into());
        }
        if processes::begin(place as u64, stack) {
            if crate::trace::begins() {
                // It has to be told before its first instruction.
                (*place).way = SIGNALS;
            }
            asm!("wrfsbase {}", in(reg) pointer);
            start(place);
        }
        TlsSetValue(slots().block, std::ptr::null());
        asm!("wrfsbase {}", in(reg) 0_u64);
    }
    Ok(())
}

/// The slots, which have to be the same in all the processes of a container, as they are in the
/// code of the programs.
pub fn slot_numbers() -> [u64; 7] {
    let slots = slots();
    [
        u64::from(slots.block),
        u64::from(slots.pointer),
        u64::from(slots.scratch),
        u64::from(slots.second),
        u64::from(slots.canary),
        u64::from(slots.other),
        stop as *const () as u64,
    ]
}

/// Where a thread is, with [`NARROW`] if that is so.
fn marked(context: &CONTEXT) -> u64 {
    match context.SegCs == NARROW_CODE {
        true => context.Rip | NARROW,
        false => context.Rip,
    }
}

/// What follows is of this engine, which is all of 64 bits.
fn be_wide(context: &mut CONTEXT) {
    context.SegCs = WIDE_CODE;
    context.SegSs = DATA;
}

/// The registers of a thread. Windows wants them at a multiple of 16.
#[repr(C, align(16))]
struct Context(CONTEXT);

/// Stops a thread of another process that is calculating, for it to see its signals. `thread` is
/// its handle there, as this process may not have the right to open it. `may` tells
/// whether it can be stopped at an address. Returns whether it was.
pub fn interrupt(process: HANDLE, thread: usize, block: u64, may: impl Fn(u64) -> bool) -> bool {
    let rights = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT;
    // SAFETY: the thread is stopped while its registers change, and the block is there while the
    // thread is known. All the structures are right.
    unsafe {
        let mut handle = null_mut();
        let me = GetCurrentProcess();
        if DuplicateHandle(process, thread as HANDLE, me, &mut handle, rights, 0, 0) == 0 {
            return false;
        }
        let mut context: Context = std::mem::zeroed();
        context.0.ContextFlags = CONTEXT_CONTROL_AMD64;
        SuspendThread(handle);
        let mut done = false;
        if GetThreadContext(handle, &mut context.0) != 0 && may(context.0.Rip) {
            let mut stack = 0_u64;
            let from = block + offset_of!(Block, host_stack) as u64;
            let to = block + offset_of!(Block, stopped) as u64;
            let old = [marked(&context.0), context.0.Rsp];
            let read = ReadProcessMemory(
                process,
                from as *const _,
                (&raw mut stack).cast(),
                8,
                std::ptr::null_mut(),
            );
            let bytes = old.map(u64::to_le_bytes).concat();
            if read != 0 && memory::write_to(process, to, &bytes).is_ok() {
                context.0.Rip = stop as *const () as u64;
                context.0.Rsp = stack - 1024;
                be_wide(&mut context.0);
                done = SetThreadContext(handle, &context.0) != 0;
            }
        }
        ResumeThread(handle);
        CloseHandle(handle);
        done
    }
}

/// Takes a thread of another process that has an exception to the stack of Windows, if it has
/// none where it could be written. `place` is where Windows keeps what it knows of the thread.
/// Returns whether that was so.
///
/// # Safety
/// The handles have all rights, and the thread is stopped.
pub unsafe fn rescue(
    process: HANDLE,
    thread: HANDLE,
    place: u64,
    record: &EXCEPTION_RECORD,
) -> bool {
    /// More than Windows writes, with all the registers there may be.
    const NEEDED: u64 = 8192;
    let read = |at: u64| {
        let mut out = 0_u64;
        // SAFETY: only writes there, or it fails.
        let done = unsafe {
            ReadProcessMemory(
                process,
                at as *const _,
                (&raw mut out).cast(),
                8,
                std::ptr::null_mut(),
            )
        };
        (done != 0).then_some(out)
    };
    // SAFETY: the structures are right, and the thread does not run meanwhile.
    unsafe {
        let mut context: Context = std::mem::zeroed();
        context.0.ContextFlags = CONTEXT_CONTROL_AMD64;
        if GetThreadContext(thread, &mut context.0) == 0 {
            return false;
        }
        let stop_place = stop as *const () as u64;
        if context.0.Rip == stop_place && record.ExceptionAddress as u64 != stop_place {
            // The supervisor has [stopped](interrupt) it since then. When it goes on it will do the
            // same again, and have the same exception.
            return true;
        }
        let stack = context.0.Rsp;
        let is_narrow = context.0.SegCs == NARROW_CODE;
        if !is_narrow && memory::is_writable(process, stack.saturating_sub(NEEDED)..stack) {
            return false;
        }
        // As in [`exception`]: not if it is a mistake of this engine.
        let (Some(top), Some(bottom)) = (read(place + 8), read(place + 0x1478)) else {
            return false;
        };
        let slot = place + 0x1480 + u64::from(slots().block) * 8;
        let block = read(slot).filter(|&b| b != 0 && !(bottom..top).contains(&stack));
        let Some(block) = block else {
            return false;
        };
        let Some(host) = read(block + offset_of!(Block, host_stack) as u64) else {
            return false;
        };
        let code = same_code(record);
        if code == EXCEPTION_BREAKPOINT {
            // The processor leaves the one that follows.
            context.0.Rip = record.ExceptionAddress as u64;
        }
        let what = [
            marked(&context.0),
            stack,
            1,
            u64::from(code as u32),
            record.ExceptionInformation[0] as u64,
            record.ExceptionInformation[1] as u64,
        ];
        const {
            assert!(offset_of!(Block, wrong) == offset_of!(Block, stopped) + 16);
        }
        let bytes = what.map(u64::to_le_bytes).concat();
        if memory::write_to(process, block + offset_of!(Block, stopped) as u64, &bytes).is_err() {
            return false;
        }
        context.0.Rip = stop as *const () as u64;
        context.0.Rsp = host - 1024;
        be_wide(&mut context.0);
        SetThreadContext(thread, &context.0) != 0
    }
}

/// The parts of the vector registers besides the first: bit of the processor, and place and size
/// in what `xsave` writes.
fn parts() -> impl Iterator<Item = (u32, usize, usize)> {
    [2, 5, 6, 7].into_iter().filter_map(|i| {
        let answer = std::arch::x86_64::__cpuid_count(13, i);
        (answer.eax != 0).then_some((i, answer.ebx as usize, answer.eax as usize))
    })
}

/// The vector registers in `context`, as `xsave` writes them, with the marks that Linux adds.
unsafe fn vectors(context: &CONTEXT) -> Vec<u8> {
    let mut out = vec![0; 576];
    // SAFETY: the union has the registers in this form, of 512 bytes, and `Locate...` gives
    // places inside of what follows the context, of the size that it tells.
    unsafe {
        let first = (&raw const context.Anonymous.FltSave).cast::<u8>();
        out[..512].copy_from_slice(std::slice::from_raw_parts(first, 512));
        let mut mask = 0;
        let mut there = 3_u64;
        if context.ContextFlags & CONTEXT_XSTATE_AMD64 == CONTEXT_XSTATE_AMD64
            && GetXStateFeaturesMask(context, &mut mask) != 0
        {
            for (i, place, size) in parts() {
                let mut length = 0;
                let from = LocateXStateFeature(context, i, &mut length).cast::<u8>();
                if mask & 1 << i == 0 || from.is_null() || length as usize != size {
                    continue;
                }
                there |= 1 << i;
                out.resize(out.len().max(place + size), 0);
                out[place..place + size].copy_from_slice(std::slice::from_raw_parts(from, size));
            }
        }
        mark(&mut out, there);
    }
    out
}

/// All the vector registers in the form that `ptrace` tells them, from the ones of a [`State`].
pub fn whole_vectors(kept: &[u8]) -> Vec<u8> {
    let whole = parts().fold(576, |all, (_, place, size)| all.max(place + size));
    let known = parts().fold(3_u64, |all, (i, ..)| all | 1 << i);
    let mut out = vec![0; whole];
    if kept.is_empty() {
        // How they are at first.
        out[..2].copy_from_slice(&0x37f_u16.to_le_bytes());
        out[24..28].copy_from_slice(&0x1f80_u32.to_le_bytes());
        out[512] = 3;
    } else {
        // What follows is a mark.
        let size = (kept.len() - 4).min(whole);
        out[..size].copy_from_slice(&kept[..size]);
    }
    out[464..512].fill(0);
    out[464..472].copy_from_slice(&known.to_le_bytes());
    out
}

/// The opposite. With `only_first`, only the ones that all processors have were changed.
pub fn kept_vectors(mut whole: Vec<u8>, only_first: bool) -> Vec<u8> {
    let known = parts().fold(3_u64, |all, (i, ..)| all | 1 << i);
    let told = u64::from_le_bytes(std::array::from_fn(|i| whole[512 + i]));
    let there = told & known | if only_first { 3 } else { 0 };
    whole[464..512].fill(0);
    whole[520..576].fill(0);
    // Bits that the processor does not take.
    whole[26..28].fill(0);
    mark(&mut whole, there);
    whole
}

/// Changes the debug registers of a thread of another process, that waits.
pub fn set_debug(process: HANDLE, thread: usize, all: &[u64; 8]) -> bool {
    let rights = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT;
    // SAFETY: the structures are right, and only the debug registers change.
    unsafe {
        let mut handle = null_mut();
        let me = GetCurrentProcess();
        if DuplicateHandle(process, thread as HANDLE, me, &mut handle, rights, 0, 0) == 0 {
            return false;
        }
        let mut context: Context = std::mem::zeroed();
        context.0.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
        [context.0.Dr0, context.0.Dr1, context.0.Dr2, context.0.Dr3] =
            [all[0], all[1], all[2], all[3]];
        context.0.Dr7 = all[7];
        SuspendThread(handle);
        let done = SetThreadContext(handle, &context.0) != 0;
        ResumeThread(handle);
        CloseHandle(handle);
        done
    }
}

/// Adds the marks of Linux to what `xsave` writes: which ones there are, and the size.
fn mark(out: &mut Vec<u8>, there: u64) {
    out[512..520].copy_from_slice(&there.to_le_bytes());
    let size = out.len() as u32;
    out[464..468].copy_from_slice(&0x4650_5853_u32.to_le_bytes());
    out[468..472].copy_from_slice(&(size + 4).to_le_bytes());
    out[472..480].copy_from_slice(&there.to_le_bytes());
    out[480..484].copy_from_slice(&size.to_le_bytes());
    out.extend(0x4650_5845_u32.to_le_bytes());
}

fn words(c: &CONTEXT) -> [u64; 18] {
    [
        c.R8,
        c.R9,
        c.R10,
        c.R11,
        c.R12,
        c.R13,
        c.R14,
        c.R15,
        c.Rdi,
        c.Rsi,
        c.Rbp,
        c.Rbx,
        c.Rdx,
        c.Rax,
        c.Rcx,
        c.Rsp,
        c.Rip,
        u64::from(c.EFlags),
    ]
}

/// What Windows tells of a wrong address that was to be run.
const EXECUTE: usize = 8;

/// What Windows makes of `int 0x2c`, which on Linux is as any other that is not allowed.
const ASSERTION: i32 = 0xc000_0420_u32 as i32;

/// What Windows tells of the page [under the stack](crate::memory::Memory::watch_stack).
const OVERFLOW: i32 = 0x8000_0001_u32 as i32;

/// The signal of an exception. `kind` and `address` are what Windows tells of a wrong address.
fn explain(code: i32, kind: u64, address: u64, state: &mut State) -> Option<Info> {
    // What Windows tells when the processor does not say which address it was, as with those that
    // cannot be. For Linux it is as an instruction that is not allowed.
    let is_unknown = code == EXCEPTION_ACCESS_VIOLATION && address == u64::MAX;
    let code = if is_unknown {
        EXCEPTION_PRIV_INSTRUCTION
    } else if code == OVERFLOW {
        EXCEPTION_ACCESS_VIOLATION
    } else {
        code
    };
    let (signal, cause) = match code {
        EXCEPTION_ACCESS_VIOLATION => (11, 1),
        EXCEPTION_ILLEGAL_INSTRUCTION => (4, 2),
        EXCEPTION_INT_DIVIDE_BY_ZERO | EXCEPTION_INT_OVERFLOW => (8, 1),
        EXCEPTION_BREAKPOINT => (5, 128),
        EXCEPTION_SINGLE_STEP => (5, 2),
        EXCEPTION_PRIV_INSTRUCTION | ASSERTION => (11, 128),
        EXCEPTION_DATATYPE_MISALIGNMENT => (7, 1),
        _ => return None,
    };
    let at = state.words[PC];
    if code == EXCEPTION_BREAKPOINT {
        // On Linux it is already after the instruction.
        state.words[PC] += 1;
    }
    Some(Info {
        signal,
        // 1 to write, and 8 to run.
        error: match code {
            EXCEPTION_ACCESS_VIOLATION => kind as i32,
            _ => 0,
        },
        code: cause,
        address: match code {
            EXCEPTION_ACCESS_VIOLATION => address,
            EXCEPTION_PRIV_INSTRUCTION | ASSERTION | EXCEPTION_BREAKPOINT => 0,
            _ => at,
        },
        value: 0,
    })
}

/// Deals with the exceptions of the program.
unsafe extern "system" fn exception(info: *mut EXCEPTION_POINTERS) -> i32 {
    // SAFETY: Windows passes valid pointers.
    let (record, context) = unsafe { (&*(*info).ExceptionRecord, &mut *(*info).ContextRecord) };
    if record.ExceptionCode == EXCEPTION_ACCESS_VIOLATION {
        shared::mistake(&format!(
            "wrong address {:x} at {:x}",
            record.ExceptionInformation[1],
            context.Rip.wrapping_sub(exception as *const () as u64)
        ));
    }
    // SAFETY: the slot is ours; it is empty in threads that run no program.
    let block = unsafe { TlsGetValue(slots().block) }.cast::<Block>();
    // SAFETY: of this same thread, which is not using it now.
    let Some(block) = (unsafe { block.as_mut() }) else {
        return EXCEPTION_CONTINUE_SEARCH;
    };
    let mut code = same_code(record);
    let mut told = [
        record.ExceptionInformation[0],
        record.ExceptionInformation[1],
    ];
    // The supervisor may also stop a thread when it already had an exception, of which Windows was
    // about to tell. Then it comes with the registers changed. For a breakpoint it takes one from
    // the address, as the processor leaves the one that follows.
    let stop = stop as *const () as u64;
    let is_break = code == EXCEPTION_BREAKPOINT;
    let mut stopped = context.Rip == stop || is_break && context.Rip == stop - 1;
    if stopped && is_break && block.wrong[0] != 0 && block.stopped[0] & NARROW != 0 {
        // One that was [taken](rescue) from its stack. Only these registers were changed, so from
        // here on it is as if it had come by itself.
        let [_, first, kind, address] = std::mem::take(&mut block.wrong);
        (code, told) = (first as i32, [kind as usize, address as usize]);
        [context.Rip, context.Rsp] = block.stopped;
        context.Rip &= !NARROW;
        context.SegCs = NARROW_CODE;
        stopped = false;
    }
    if code == EXCEPTION_BREAKPOINT
        && let Some(detour) = rewrite::trap(context.Rip)
    {
        if detour == rewrite::CALL {
            // As the detour would do. If the program goes on for only one instruction, this is it.
            context.R11 = &raw mut *block as u64;
            context.Rcx = context.Rip + 2;
            context.Rip = enter as *const () as u64;
            context.EFlags = 0x202;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        context.Rip = detour;
        return go_on(block, context);
    }
    let (bottom, top): (u64, u64);
    // SAFETY: only reads where the stack of Windows is, from what it documents (`NT_TIB`) and from
    // `DeallocationStack`, which has not moved since the first Windows of 64 bits.
    unsafe {
        asm!("mov {}, gs:[8]", "mov {}, gs:[0x1478]", out(reg) top, out(reg) bottom);
    }
    if code == EXCEPTION_SINGLE_STEP
        && !stopped
        && (context.Rip == enter as *const () as u64 || (bottom..top).contains(&context.Rsp))
    {
        // It is already in a call, which is the instruction that it had to do, or this engine writes
        // where somebody looks at.
        context.EFlags &= !(STEP as u32);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if !stopped && (bottom..top).contains(&context.Rsp) {
        // A mistake in this engine.
        // SAFETY: this stack is there up to its top, and the module is loaded.
        let (base, words) = unsafe {
            let base = GetModuleHandleW(std::ptr::null()) as u64;
            let count = ((top - context.Rsp) / 8).min(256) as usize;
            (
                base,
                std::slice::from_raw_parts(context.Rsp as *const u64, count),
            )
        };
        // Whoever called is among these, as in any `silobox.pdb`.
        let callers = words.iter().map(|w| w.wrapping_sub(base));
        let callers: Vec<_> = callers.filter(|&w| w < 32 << 20).take(24).collect();
        shared::tell(&format!(
            "exception {code:x} at {:x} for {:x?} from {callers:x?}",
            context.Rip.wrapping_sub(base),
            told,
        ));
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if code == EXCEPTION_ILLEGAL_INSTRUCTION
        && !stopped
        && context.SegCs == NARROW_CODE
        && memory::is_for_narrow()
        // SAFETY: there is an instruction, that the processor does not know.
        && unsafe { use_segment(block, context) }
    {
        return go_on(block, context);
    }
    if code == EXCEPTION_ACCESS_VIOLATION {
        let current: u64;
        // SAFETY: only reads a register, which `prepare` made sure there is.
        unsafe { asm!("rdfsbase {}", out(reg) current) };
        // Windows forgot it when another thread had its turn. The program tries again.
        let runs = told[0] == EXECUTE;
        // For a program of 32 bits it also puts back its segment.
        let is_other = context.SegFs != DATA && block.registers.is_narrow;
        // Only for what uses it: with a debugger, Windows forgets it at every exception.
        if (current != block.pointer || is_other)
            && !runs
            // SAFETY: it was running, so it is there. An instruction may end in another page, but
            // not its prefixes.
            && unsafe { rewrite::is_with_pointer(context.Rip) }
        {
            // SAFETY: Windows does not use this register.
            unsafe { asm!("wrfsbase {}", in(reg) block.pointer) };
            return go_on(block, context);
        }
        let is_unknown = told[1] == usize::MAX;
        let is_narrow = context.SegCs == NARROW_CODE;
        let may_call = is_unknown && !stopped && is_narrow && block.registers.is_narrow;
        // SAFETY: the instruction was running.
        if may_call && unsafe { rewrite::is_narrow_call_at(context.Rip) } {
            // A call whose code could not be changed.
            context.R11 = &raw mut *block as u64;
            context.R10 = context.Rip + 2;
            context.Rip = enter_narrow_here as *const () as u64;
            context.EFlags = 0x202;
            be_wide(context);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        // Not all of what looks like it was changed. This is sure, because it runs.
        if !stopped
            && is_narrow
            && !runs
            && block.registers.is_narrow
            // SAFETY: as above.
            && let Some((at, value)) = unsafe { rewrite::segment_at(context.Rip) }
            && memory::change_code(at, value)
        {
            return go_on(block, context);
        }
        // SAFETY: as above.
        if is_unknown && !stopped && unsafe { use_segment(block, context) } {
            return go_on(block, context);
        }
    }
    let mut state = State {
        words: words(context),
        // SAFETY: it is the context of an exception, with all that Windows puts after it.
        vectors: unsafe { vectors(context) },
        is_narrow: context.SegCs == NARROW_CODE,
    };
    let info = if stopped {
        [state.words[PC], state.words[SP]] = block.stopped;
        state.is_narrow = state.words[PC] & NARROW != 0;
        state.words[PC] &= !NARROW;
        let at = record.ExceptionAddress as u64;
        if at != stop {
            // It is done again when the program goes on, and so is its exception.
            state.words[PC] = at;
        }
        let [is_wrong, code, kind, address] = std::mem::take(&mut block.wrong);
        // SAFETY: as above. If it was the register, it is done again.
        let is_pointer = is_wrong != 0
            && code == u64::from(EXCEPTION_ACCESS_VIOLATION as u32)
            && kind != EXECUTE as u64
            && unsafe { rewrite::is_with_pointer(state.words[PC]) };
        match is_wrong != 0 && !is_pointer {
            true => explain(code as i32, kind, address, &mut state),
            false => None,
        }
    } else {
        let [kind, address] = told.map(|n| n as u64);
        let Some(mut info) = explain(code, kind, address, &mut state) else {
            return EXCEPTION_CONTINUE_SEARCH;
        };
        if code == EXCEPTION_SINGLE_STEP {
            // Which of the debug registers it was, if it was one.
            info.value = context.Dr6 & 15;
        }
        Some(info)
    };
    // Windows has left all this on the stack of the program, where the signal has to write. So
    // the rest is done from the other stack.
    block.found = Some((state, info));
    context.Rip = after_exception as *const () as u64;
    context.Rsp = block.host_stack;
    context.Rbx = &raw mut *block as u64;
    context.EFlags = 0x202;
    be_wide(context);
    EXCEPTION_CONTINUE_EXECUTION
}

/// What kind of exception it is: Windows has other numbers for two of those of code of 32 bits.
fn same_code(record: &EXCEPTION_RECORD) -> i32 {
    match record.ExceptionCode {
        STATUS_WX86_BREAKPOINT => EXCEPTION_BREAKPOINT,
        STATUS_WX86_SINGLE_STEP => EXCEPTION_SINGLE_STEP,
        code => code,
    }
}

/// Goes on with the program after an exception, with what `context` says.
fn go_on(block: &mut Block, context: &mut CONTEXT) -> i32 {
    if context.SegCs == NARROW_CODE {
        // Windows would go on there as if it was of 64 bits.
        block.exact = [
            context.Rip,
            NARROW_CODE.into(),
            context.EFlags.into(),
            context.Rsp,
            DATA.into(),
        ];
        block.r11 = context.R11;
        context.R11 = &raw mut *block as u64;
        context.Rip = narrow as *const () as u64;
        context.EFlags = 0x202;
        be_wide(context);
    }
    EXCEPTION_CONTINUE_EXECUTION
}

/// Goes to code of 32 bits. All the registers are already as it has to find them, but for `r11`,
/// which has the block.
#[unsafe(naked)]
unsafe extern "C" fn narrow() {
    naked_asm!(
        // Those of the block have nothing now.
        "mov [r11 + {rax}], rax",
        "cmp byte ptr [r11 + {is_narrow}], 0",
        "je 2f",
        "mov eax, {data}",
        "mov fs, eax",
        "2:",
        "mov rax, [r11 + {pointer}]",
        "wrfsbase rax",
        "mov rax, [r11 + {rax}]",
        "lea rsp, [r11 + {exact}]",
        "mov r11, [r11 + {r11}]",
        "iretq",
        rax = const REGISTERS + offset_of!(Registers, rax),
        is_narrow = const REGISTERS + offset_of!(Registers, is_narrow),
        data = const DATA,
        pointer = const offset_of!(Block, pointer),
        exact = const offset_of!(Block, exact),
        r11 = const offset_of!(Block, r11),
    )
}

/// Does what Windows does not let programs do with segments, which is what Wine needs for the
/// programs of Windows of 32 bits: `set_thread_area`, that is only among the system calls of 32
/// bits, and to load `fs` with what it gave. Returns whether it was one of those.
///
/// # Safety
/// The thread was running at that place.
unsafe fn use_segment(block: &mut Block, context: &mut CONTEXT) -> bool {
    const SET_THREAD_AREA: u32 = 243;
    let is_narrow = context.SegCs == NARROW_CODE;
    // SAFETY: there is an instruction, which may be the last in its page.
    let instruction = unsafe { rewrite::instruction_at(context.Rip, is_narrow) };
    if !is_narrow
        && instruction.code() == Code::Int_imm8
        && instruction.immediate8() == 0x80
        && context.Rax as u32 == SET_THREAD_AREA
    {
        let place = u64::from(context.Rbx as u32) as *mut u32;
        // SAFETY: as for Linux, the program has to have a structure there. If not, it is wrong in
        // its own memory, as it would be there.
        let [entry, address] = unsafe { place.cast::<[u32; 2]>().read_unaligned() };
        let entry = match entry {
            u32::MAX => {
                let free = block.segments.iter().position(|&s| s == 0);
                free.map(|i| i + SEGMENTS.start)
            }
            entry => Some(entry as usize).filter(|e| SEGMENTS.contains(e)),
        };
        context.Rax = match entry {
            Some(entry) => {
                block.segments[entry - SEGMENTS.start] = address.into();
                // SAFETY: as above.
                unsafe { place.write_unaligned(entry as u32) };
                0
            }
            // `ESRCH` or `EINVAL`, that nobody tells apart.
            None => (-22_i64).cast_unsigned(),
        };
        context.Rip += instruction.len() as u64;
        return true;
    }
    let is_apart = is_narrow && memory::is_for_narrow();
    // SAFETY: as above.
    let own = is_apart.then(|| unsafe { rewrite::load_of_gs(context.Rip) });
    let own = own.flatten();
    let instruction = own.unwrap_or(instruction);
    let is_load = matches!(
        instruction.code(),
        Code::Mov_Sreg_rm16 | Code::Mov_Sreg_r32m16 | Code::Mov_Sreg_r64m16
    );
    if !is_load || own.is_none() && instruction.op0_register() != Register::FS {
        return false;
    }
    let (in_fs, in_gs) = match is_apart {
        true => (block.pointer, block.pointer()),
        false => (block.pointer, other_pointer()),
    };
    let value = |register: Register| match register {
        Register::FS => Some(in_fs),
        Register::GS => Some(in_gs),
        r if r.is_segment_register() => Some(0),
        r => general(context, r),
    };
    let selector = if instruction.op1_kind() == OpKind::Memory {
        let place = instruction.virtual_address(1, 0, |register, _, _| value(register));
        // SAFETY: the processor has read it to know that it was wrong, or else that is what is
        // wrong, as above.
        place.map(|p| u64::from(unsafe { (p as *const u16).read_unaligned() }))
    } else {
        value(instruction.op1_register())
    };
    let Some(selector) = selector.map(|s| s as u16 as usize) else {
        return false;
    };
    if own.is_some() && [DATA, WINDOWS_DATA].contains(&(selector as u16)) {
        // What it has now, as the program has read.
        context.Rip += instruction.len() as u64;
        return true;
    }
    // The rest are of the computer, or of the process.
    if selector & 7 != 3 || !SEGMENTS.contains(&(selector >> 3)) {
        return false;
    }
    let address = block.segments[(selector >> 3) - SEGMENTS.start];
    if is_apart && own.is_none() {
        block.set_apart(address);
    } else {
        block.set_pointer(address);
    }
    // SAFETY: Windows does not use this register.
    unsafe { asm!("wrfsbase {}", in(reg) block.pointer) };
    context.Rip += instruction.len() as u64;
    true
}

/// What a general register has.
fn general(c: &CONTEXT, register: Register) -> Option<u64> {
    let all = [
        c.Rax, c.Rcx, c.Rdx, c.Rbx, c.Rsp, c.Rbp, c.Rsi, c.Rdi, c.R8, c.R9, c.R10, c.R11, c.R12,
        c.R13, c.R14, c.R15,
    ];
    let whole = all.get(register.full_register().number()).copied()?;
    match register {
        r if r.is_gpr64() => Some(whole),
        r if r.is_gpr32() => Some(whole & u64::from(u32::MAX)),
        r if r.is_gpr16() => Some(whole & 0xffff),
        _ => None,
    }
}

/// Goes on after an exception, in the stack of Windows. `rbx` is the block.
#[unsafe(naked)]
unsafe extern "C" fn after_exception() {
    naked_asm!(
        "mov rcx, rbx",
        "call {deal}",
        "mov rdx, [rbx + {pointer}]",
        "wrfsbase rdx",
        "mov r11, rbx",
        "jmp {other}",
        deal = sym deal,
        pointer = const offset_of!(Block, pointer),
        other = sym other_way,
    )
}

unsafe extern "C" fn deal(block: *mut Block) {
    // SAFETY: only `after_exception` calls here, with the block of this thread.
    let block = unsafe { &mut *block };
    let Some((mut state, info)) = block.found.take() else {
        std::process::abort();
    };
    let then = match info {
        Some(info) => processes::fault(&mut state, info),
        None => processes::see_signals(&mut state),
    };
    match then {
        Then::Go => block.restore(&state),
        Then::End => processes::after_end(block),
        Then::Call(number) => {
            block.restore(&state);
            block.registers.ask_again(number);
            block.registers.set_place(state.words[PC]);
            block.way = AGAIN;
        }
    }
}
