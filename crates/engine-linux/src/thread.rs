//! A thread of the program: how it goes in and out of its code.
//!
//! While the program runs, the processor is in its code and on its stack. A system call jumps to
//! [`enter`], which leaves the registers in the [`Block`] of the thread and goes on in the stack
//! that Windows gave the thread, where Rust can run.

use std::arch::{asm, naked_asm};
use std::mem::offset_of;
use std::ptr::null_mut;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, EXCEPTION_ACCESS_VIOLATION, EXCEPTION_BREAKPOINT,
    EXCEPTION_DATATYPE_MISALIGNMENT, EXCEPTION_ILLEGAL_INSTRUCTION, EXCEPTION_INT_DIVIDE_BY_ZERO,
    EXCEPTION_INT_OVERFLOW, EXCEPTION_PRIV_INSTRUCTION, EXCEPTION_SINGLE_STEP, HANDLE,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_XSTATE_AMD64,
    EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH, EXCEPTION_POINTERS, GetThreadContext,
    GetXStateFeaturesMask, LocateXStateFeature, ReadProcessMemory, SetThreadContext,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, ResumeThread, SuspendThread, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT,
    THREAD_SUSPEND_RESUME, TlsAlloc, TlsGetValue, TlsSetValue,
};

use crate::signals::{Info, RIP, RSP, State};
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
    /// The registers of the program: at a system call, where it was.
    pub registers: Registers,
    /// The stack of Windows, to go on from.
    host_stack: u64,
    /// Address of what belongs to the thread, as the program set it.
    pointer: u64,
    /// How to go on after a system call: one of the constants below.
    way: u64,
    /// What [`Registers`] do not have, for when everything has to be as it was.
    rip: u64,
    r11: u64,
    flags: u64,
    /// Where the last of them are read from.
    last: u64,
    /// Where the program was when the supervisor stopped it.
    stopped: [u64; 2],
    /// What an exception found, for [`after_exception`].
    found: Option<(State, Option<Info>)>,
}

/// Go back, as after any system call.
const BACK: u64 = 0;
/// The program has ended.
const LEAVE: u64 = 1;
/// Go back with every register as told.
const EXACT: u64 = 2;
/// The same, also with the vector registers.
const EXACT_WITH_VECTORS: u64 = 3;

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
}

impl Block {
    /// Ends the program when the current system call is over.
    pub fn leave(&mut self) {
        self.way = LEAVE;
    }

    /// Whether the registers are not to be touched: the program has ended, or goes on elsewhere.
    pub fn is_set(&self) -> bool {
        self.way != BACK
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
        };
        (self.r11, self.rip, self.flags) = (w[3], w[RIP], w[17]);
        self.way = EXACT;
        if !state.vectors.is_empty() {
            let size = state.vectors.len().min(self.vectors.len());
            self.vectors[..size].copy_from_slice(&state.vectors[..size]);
            self.way = EXACT_WITH_VECTORS;
        }
    }

    /// Undoes [`Block::restore`], but for the registers.
    pub fn go_back(&mut self) {
        self.way = BACK;
    }

    /// Everything as it is at a system call.
    pub fn state(&self) -> State {
        let r = &self.registers;
        State {
            words: [
                r.r8, r.r9, r.r10, 0x202, r.r12, r.r13, r.r14, r.r15, r.rdi, r.rsi, r.rbp, r.rbx,
                r.rdx, r.rax, r.rcx, r.rsp, r.rcx, 0x202,
            ],
            vectors: Vec::new(),
        }
    }

    /// Sets the address of what belongs to the thread. It takes effect on going back.
    pub fn set_pointer(&mut self, address: u64) {
        self.pointer = address;
        // SAFETY: the slot is ours.
        unsafe { TlsSetValue(slots().pointer, address as *const _) };
    }

    /// The address that [`Block::set_pointer`] set.
    pub fn pointer(&self) -> u64 {
        self.pointer
    }
}

struct Slots {
    block: u32,
    pointer: u32,
    scratch: u32,
}

static SLOTS: OnceLock<Slots> = OnceLock::new();

fn slots() -> &'static Slots {
    match SLOTS.get() {
        Some(slots) => slots,
        // Nothing here runs before `prepare`.
        None => std::process::abort(),
    }
}

/// Where a slot is from the start of the segment `gs`. Windows documents 64 there.
const fn place(slot: u32) -> u32 {
    0x1480 + slot * 8
}

/// Where the program finds, in `gs`, what [`Block::set_pointer`] set.
pub fn pointer_slot() -> u32 {
    SLOTS.get().map_or(place(0), |s| place(s.pointer))
}

/// Where a detour can keep a register for a moment, in `gs`.
pub fn scratch_slot() -> u32 {
    SLOTS.get().map_or(place(0), |s| place(s.scratch))
}

/// Takes the slots where each thread has its state. They have to be the same in all the processes
/// of a container, so this has to come before anything that may take others.
pub fn take_slots() -> Result<(), String> {
    if SLOTS.get().is_some() {
        return Ok(());
    }
    let slot = || {
        // SAFETY: takes no arguments.
        let slot = unsafe { TlsAlloc() };
        if slot < 64 {
            Ok(slot)
        } else {
            Err("Windows has no room for the state of the threads".to_owned())
        }
    };
    let slots = Slots {
        block: slot()?,
        pointer: slot()?,
        scratch: slot()?,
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

const REGISTERS: usize = offset_of!(Block, registers);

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
        "mov rsp, [r11 + {host}]",
        "mov rbx, r11",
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
        "5:",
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
        host = const offset_of!(Block, host_stack),
        low = const offset_of!(Block, low_vectors),
        vectors = const offset_of!(Block, vectors),
        way = const offset_of!(Block, way),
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
        "cmp qword ptr [r11 + {way}], {end}",
        "je {leave}",
        "cmp qword ptr [r11 + {way}], {vectors_too}",
        "jne 2f",
        "mov eax, 0xe7",
        "xor edx, edx",
        "xrstor64 [r11 + {vectors}]",
        "2:",
        "mov qword ptr [r11 + {way}], {normal}",
        // The last three come from the stack, under what the program may have there.
        "mov rdx, [r11 + {rsp}]",
        "mov rax, [r11 + {rip}]",
        "mov [rdx - 136], rax",
        "mov rax, [r11 + {flags}]",
        "mov [rdx - 144], rax",
        "mov rax, [r11 + {r11}]",
        "mov [rdx - 152], rax",
        "sub rdx, 152",
        "mov [r11 + {last}], rdx",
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
        "mov rsp, [r11 + {last}]",
        "pop r11",
        "popfq",
        "ret 128",
        way = const offset_of!(Block, way),
        end = const LEAVE,
        normal = const BACK,
        vectors_too = const EXACT_WITH_VECTORS,
        vectors = const offset_of!(Block, vectors),
        rip = const offset_of!(Block, rip),
        r11 = const offset_of!(Block, r11),
        flags = const offset_of!(Block, flags),
        last = const offset_of!(Block, last),
        leave = sym leave,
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
        "jmp {back}",
        frame = const FRAME,
        host = const offset_of!(Block, host_stack),
        back = sym back,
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
pub fn run(registers: Registers, pointer: u64) -> Result<(), String> {
    let mut block = Box::new(Block {
        vectors: [0; _],
        low_vectors: [[0; 16]; 6],
        enter,
        registers,
        host_stack: 0,
        pointer: 0,
        way: BACK,
        rip: 0,
        r11: 0,
        flags: 0,
        last: 0,
        stopped: [0; 2],
        found: None,
    });
    block.set_pointer(pointer);
    let place = &raw mut *block;
    // SAFETY: the slot is ours, and the block outlives the program, whose code is loaded.
    unsafe {
        if TlsSetValue(slots().block, place.cast()) == 0 {
            return Err("the state of the thread could not be set".into());
        }
        if processes::begin(place as u64) {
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
pub fn slot_numbers() -> [u64; 4] {
    let slots = slots();
    [
        u64::from(slots.block),
        u64::from(slots.pointer),
        u64::from(slots.scratch),
        stop as *const () as u64,
    ]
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
            let old = [context.0.Rip, context.0.Rsp];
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
                done = SetThreadContext(handle, &context.0) != 0;
            }
        }
        ResumeThread(handle);
        CloseHandle(handle);
        done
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
        out[512..520].copy_from_slice(&there.to_le_bytes());
        let size = out.len() as u32;
        out[464..468].copy_from_slice(&0x4650_5853_u32.to_le_bytes());
        out[468..472].copy_from_slice(&(size + 4).to_le_bytes());
        out[472..480].copy_from_slice(&there.to_le_bytes());
        out[480..484].copy_from_slice(&size.to_le_bytes());
        out.extend(0x4650_5845_u32.to_le_bytes());
    }
    out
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
    let code = record.ExceptionCode;
    // The supervisor may also stop a thread when it already had an exception, of which Windows was
    // about to tell. Then it comes with the registers changed. For a breakpoint it takes one from
    // the address, as the processor leaves the one that follows.
    let stop = stop as *const () as u64;
    let is_break = code == EXCEPTION_BREAKPOINT;
    let stopped = context.Rip == stop || is_break && context.Rip == stop - 1;
    if code == EXCEPTION_BREAKPOINT
        && let Some(detour) = rewrite::trap(context.Rip)
    {
        context.Rip = detour;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if !stopped && !memory::is_of_program(context.Rsp) {
        // A mistake in this engine.
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if code == EXCEPTION_ACCESS_VIOLATION {
        let current: u64;
        // SAFETY: only reads a register, which `prepare` made sure there is.
        unsafe { asm!("rdfsbase {}", out(reg) current) };
        // Windows forgot it when another thread had its turn. The program tries again.
        if current != block.pointer {
            // SAFETY: Windows does not use this register.
            unsafe { asm!("wrfsbase {}", in(reg) block.pointer) };
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    let mut state = State {
        words: words(context),
        // SAFETY: it is the context of an exception, with all that Windows puts after it.
        vectors: unsafe { vectors(context) },
    };
    let info = if stopped {
        [state.words[RIP], state.words[RSP]] = block.stopped;
        let at = record.ExceptionAddress as u64;
        if at != stop {
            // It is done again when the program goes on, and so is its exception.
            state.words[RIP] = at;
        }
        None
    } else {
        let (signal, kind) = match code {
            EXCEPTION_ACCESS_VIOLATION => (11, 1),
            EXCEPTION_ILLEGAL_INSTRUCTION => (4, 2),
            EXCEPTION_INT_DIVIDE_BY_ZERO | EXCEPTION_INT_OVERFLOW => (8, 1),
            EXCEPTION_BREAKPOINT | EXCEPTION_SINGLE_STEP => (5, 1),
            EXCEPTION_PRIV_INSTRUCTION => (11, 128),
            EXCEPTION_DATATYPE_MISALIGNMENT => (7, 1),
            _ => return EXCEPTION_CONTINUE_SEARCH,
        };
        if code == EXCEPTION_BREAKPOINT {
            // On Linux it is already after the instruction.
            state.words[RIP] += 1;
        }
        let address = if code == EXCEPTION_ACCESS_VIOLATION {
            record.ExceptionInformation[1] as u64
        } else {
            context.Rip
        };
        Some(Info {
            signal,
            error: 0,
            code: kind,
            address,
            value: 0,
        })
    };
    // Windows has left all this on the stack of the program, where the signal has to write. So
    // the rest is done from the other stack.
    block.found = Some((state, info));
    context.Rip = after_exception as *const () as u64;
    context.Rsp = block.host_stack;
    context.Rbx = &raw mut *block as u64;
    context.EFlags = 0x202;
    EXCEPTION_CONTINUE_EXECUTION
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
    let goes_on = match info {
        Some(info) => processes::fault(&mut state, info),
        None => processes::see_signals(&mut state),
    };
    if goes_on {
        block.restore(&state);
    } else {
        processes::after_end(block);
    }
}
