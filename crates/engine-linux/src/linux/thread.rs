//! A thread of the program: how it goes in and out of its code.
//!
//! While the program runs, the processor is in its code and on its stack. When it makes a system
//! call, Linux does not serve it: it tells this thread with a signal ("syscall user dispatch"), which
//! arrives at [`arrive`] on another stack. What serves the call runs there, below what Linux has left
//! of the registers, and goes back to the program with a jump.
//!
//! The stack of each thread is in a piece of memory whose first bytes are its [`Block`], so that the
//! stack is enough to find it: programs have both `fs` and `gs` for themselves.

use std::arch::naked_asm;
use std::ffi::c_void;
use std::mem::offset_of;
use std::ops::Range;
use std::sync::{Mutex, OnceLock, PoisonError};

use crate::frame::{DATA, NARROW_CODE, PC, SP, State, WIDE_CODE};
use crate::processes::Then;
use crate::signals::Info;
use crate::{calls, memory, processes, shared};

/// The size of the oldest vector registers, with what tells which ones there are.
const FIRST_VECTORS: usize = 576;

/// What a thread is doing, for the code in this file and for the system calls.
#[repr(C, align(64))]
pub struct Block {
    /// The registers of the program: at a system call, where it was.
    pub registers: Registers,
    /// The stack that this thread had, to go back to.
    host_stack: u64,
    /// What `fs` has while the program does not run.
    host: u64,
    /// What it has while it does: the address of what belongs to the thread.
    pointer: u64,
    /// How to go on after a system call: one of the constants below.
    way: u64,
    /// What [`Registers`] do not have, for when everything has to be as it was.
    r11: u64,
    /// What `iretq` takes: the address, the flags and the stack, with the segments between them.
    exact: [u64; 5],
    /// Where the vector registers are to be taken from.
    vectors: *const u8,
    /// Which ones there may be.
    known: u64,
    /// The ones that somebody has changed.
    others: Vec<u8>,
    /// What an exception found.
    found: Option<(State, Option<Info>)>,
    /// The number of the last call, for [who looks from outside](crate::sampler): the answer takes its
    /// place in the registers.
    pub called: u64,
    /// Whether the calls of this thread are of the program: what Linux looks at.
    selector: u8,
}

/// The calls are of this engine.
const OWN: u8 = 0;
/// They are of the program.
const PROGRAM: u8 = 1;

/// Go back, as after any system call.
const BACK: u64 = 0;
/// The program has ended.
const LEAVE: u64 = 1;
/// Go back with every register as told.
const EXACT: u64 = 2;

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
    /// The vector registers to start with, if they are not those of a new program.
    kept: Option<Box<[u8]>>,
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
            kept: Some(self.vectors().into()),
            ..self.registers.of_child(stack)
        }
    }

    /// The vector registers, as Linux writes them for the handlers of signals.
    fn vectors(&self) -> Vec<u8> {
        // SAFETY: they are where Linux left them, or where this file did, with their size.
        let all = unsafe {
            let size = self.vectors.add(468).cast::<u32>().read_unaligned();
            std::slice::from_raw_parts(self.vectors, size.max(FIRST_VECTORS as u32) as usize)
        };
        without_matrices(all)
    }

    fn set_vectors(&mut self, new: &[u8]) {
        // For the processor to take them, they have to be at an address of these.
        let mut all = vec![0; whole() + 128];
        let start = all.as_ptr().align_offset(64);
        let size = new.len().min(whole());
        all[start..start + size].copy_from_slice(&new[..size]);
        settle(&mut all[start..], self.known);
        self.vectors = all[start..].as_ptr();
        self.others = all;
    }

    /// Ends the program when the current system call is over.
    pub fn leave(&mut self) {
        self.way = LEAVE;
    }

    /// Whether the registers are not to be touched: the program has ended, or goes on elsewhere.
    pub fn is_set(&self) -> bool {
        self.way != BACK
    }

    /// Changes the registers for those of another program.
    pub fn start(&mut self, registers: Registers) {
        self.registers = registers;
        self.set_vectors(&first_vectors());
        self.go_back();
    }

    /// Goes on, after this call, with everything as told.
    pub fn restore(&mut self, state: &State) {
        let w = &state.words;
        let r = &mut self.registers;
        [r.r8, r.r9, r.r10] = [w[0], w[1], w[2]];
        [r.r12, r.r13, r.r14, r.r15] = [w[4], w[5], w[6], w[7]];
        [r.rdi, r.rsi, r.rbp, r.rbx] = [w[8], w[9], w[10], w[11]];
        [r.rdx, r.rax, r.rcx, r.rsp] = [w[12], w[13], w[14], w[15]];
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
            self.set_vectors(&state.vectors);
        }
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
        let vectors = self.vectors();
        if r.is_narrow {
            let mut words = [0; 18];
            words[8..16].copy_from_slice(&[r.rdi, r.rsi, r.rbp, r.rbx, r.rdx, r.rax, r.rcx, r.rsp]);
            (words[PC], words[17]) = (r.r8, 0x202);
            return State {
                words,
                vectors,
                is_narrow: true,
            };
        }
        State {
            words: [
                r.r8, r.r9, r.r10, 0x202, r.r12, r.r13, r.r14, r.r15, r.rdi, r.rsi, r.rbp, r.rbx,
                r.rdx, r.rax, r.rcx, r.rsp, r.rcx, 0x202,
            ],
            vectors,
            is_narrow: false,
        }
    }

    /// Notes where a segment starts. Programs of 32 bits do not run here yet.
    #[expect(clippy::unused_self, reason = "as in Windows")]
    pub fn set_segment(&mut self, _which: u32, _start: u32) -> Option<u32> {
        None
    }

    /// Sets the address of what belongs to the thread. It takes effect on going back.
    pub fn set_pointer(&mut self, address: u64) {
        self.pointer = address;
    }

    /// The address that [`Block::set_pointer`] set, or the program itself.
    pub fn pointer(&self) -> u64 {
        self.pointer
    }
}

/// The registers of matrices. Linux only lets programs use them if they ask, which is not possible here,
/// and otherwise it does not count them: they need more room than programs have for their signals.
const MATRICES: u64 = 3 << 17;

/// The size of all the vector registers that programs can use.
fn whole() -> usize {
    static SIZE: OnceLock<usize> = OnceLock::new();
    *SIZE.get_or_init(|| {
        let ends = (2..63).filter(|i| known() >> i & 1 == 1).map(|i| {
            let one = std::arch::x86_64::__cpuid_count(0xd, i);
            // Its size, and where it starts.
            (one.eax + one.ebx) as usize
        });
        ends.max().unwrap_or(0).max(FIRST_VECTORS)
    })
}

/// The ones that this system uses, and programs can.
fn known() -> u64 {
    // SAFETY: any processor that has `rdfsbase` has it, and Linux lets programs use it.
    unsafe {
        let (low, high): (u32, u32);
        std::arch::asm!("xgetbv", in("ecx") 0, out("eax") low, out("edx") high);
        (u64::from(high) << 32 | u64::from(low)) & !MATRICES
    }
}

/// The vector registers of a new program.
fn first_vectors() -> [u8; FIRST_VECTORS] {
    let mut out = [0; FIRST_VECTORS];
    out[..2].copy_from_slice(&0x37f_u16.to_le_bytes());
    out[24..28].copy_from_slice(&0x1f80_u32.to_le_bytes());
    out
}

/// All the vector registers in the form that `ptrace` tells them, from the ones of a [`State`].
pub fn whole_vectors(kept: &[u8]) -> Vec<u8> {
    let mut out = vec![0; whole()];
    if kept.is_empty() {
        out[..FIRST_VECTORS].copy_from_slice(&first_vectors());
        out[512] = 3;
    } else {
        let size = kept.len().min(out.len());
        out[..size].copy_from_slice(&kept[..size]);
    }
    out[464..512].fill(0);
    out[464..472].copy_from_slice(&known().to_le_bytes());
    out
}

/// The opposite. With `only_first`, only the ones that all processors have were changed.
pub fn kept_vectors(mut all: Vec<u8>, only_first: bool) -> Vec<u8> {
    if only_first {
        all[512] |= 3;
    }
    all.resize(whole() + 4, 0);
    settle(&mut all, known());
    all
}

/// What Linux left, without the registers of matrices: it keeps how they are set up even if nobody has
/// asked to use them, and then it is larger than what a frame can have here.
fn without_matrices(all: &[u8]) -> Vec<u8> {
    if all.len() > whole() + 4 {
        kept_vectors(all[..whole()].to_vec(), false)
    } else {
        all.to_vec()
    }
}

/// Leaves vector registers that somebody has written in a way that the processor takes, as otherwise
/// it would tell a mistake of this engine.
fn settle(all: &mut [u8], known: u64) {
    let there = u64::from_le_bytes(std::array::from_fn(|i| all[512 + i])) & known;
    all[512..520].copy_from_slice(&there.to_le_bytes());
    // How they are packed: this engine never does it.
    all[520..FIRST_VECTORS].fill(0);
    // What Linux tells of them, for the next that reads them.
    all[464..468].copy_from_slice(&0x4650_5853_u32.to_le_bytes());
    let size = whole() as u32;
    all[468..472].copy_from_slice(&(size + 4).to_le_bytes());
    all[472..480].copy_from_slice(&known.to_le_bytes());
    all[480..484].copy_from_slice(&size.to_le_bytes());
    // Bits of the way of calculating that do not exist.
    all[26..28].fill(0);
    if let Some(end) = all.get_mut(size as usize..size as usize + 4) {
        end.copy_from_slice(&0x4650_5845_u32.to_le_bytes());
    }
}

/// Where the [`Block`]s and their stacks are.
const ROOMS: u64 = 0x3c00_0000_0000;
/// The size of each. Their addresses are multiples of it.
const ROOM: u64 = 2 << 20;
/// How many there can be in a process.
const MOST: u64 = 32 << 10;
/// After the block, for the stack never to get to it.
const WALL: u64 = 64 << 10;

/// Those that some thread uses.
static USED: Mutex<Vec<bool>> = Mutex::new(Vec::new());

/// The room of a thread.
struct Room(u64);

impl Room {
    fn new() -> Result<Self, String> {
        let mut used = USED.lock().unwrap_or_else(PoisonError::into_inner);
        let free = used.iter().position(|u| !u).unwrap_or(used.len());
        if free as u64 >= MOST {
            return Err("there are too many threads".into());
        }
        let at = ROOMS + free as u64 * ROOM;
        if free == used.len() {
            make_room(at)?;
            used.push(true);
        }
        used[free] = true;
        Ok(Self(at))
    }

    fn stack(&self) -> Range<u64> {
        self.0 + WALL..self.0 + ROOM
    }
}

/// Puts memory in a room.
fn make_room(at: u64) -> Result<(), String> {
    let kind =
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE | libc::MAP_NORESERVE;
    let rights = libc::PROT_READ | libc::PROT_WRITE;
    let wall = (at + size_of::<Block>() as u64).next_multiple_of(memory::PAGE);
    // SAFETY: only where there is nothing, and nobody else knows it yet.
    let done = unsafe {
        let at = at as *mut c_void;
        libc::mmap(at, ROOM as usize, rights, kind, -1, 0) == at
            && libc::mprotect(wall as *mut c_void, memory::PAGE as usize, 0) == 0
    };
    if done {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    Err(format!("there is no memory for a thread: {error}"))
}

impl Drop for Room {
    fn drop(&mut self) {
        let mut used = USED.lock().unwrap_or_else(PoisonError::into_inner);
        used[((self.0 - ROOMS) / ROOM) as usize] = false;
        let stack = self.stack();
        // SAFETY: nobody uses it any more. If it stays, the next will write over it.
        unsafe {
            let size = (stack.end - stack.start) as usize;
            libc::madvise(stack.start as *mut c_void, size, libc::MADV_DONTNEED);
        }
    }
}

/// Makes a process as this one, with only this thread, that goes on in `then`. Returns its number.
pub fn fork(then: extern "C" fn() -> !) -> Option<u32> {
    // So that no other thread is in the middle of something with it.
    let mut used = USED.lock().unwrap_or_else(PoisonError::into_inner);
    let waiters = crate::futex::Lists::hold();
    // SAFETY: the new one only goes on in `then`, that expects nothing from other threads.
    let process = unsafe { libc::fork() };
    if process == 0 {
        used.fill(false);
        drop(used);
        waiters.clear();
        crate::jail::let_others_look();
        be_alone(then);
    }
    u32::try_from(process).ok()
}

/// Goes on in another place of this program, on a stack that nobody uses, forgetting all the threads
/// that there were.
fn be_alone(then: extern "C" fn() -> !) -> ! {
    /// The stack of the processes that were made in that way.
    const FIRST: u64 = ROOMS - ROOM;
    static MADE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !MADE.swap(true, std::sync::atomic::Ordering::Relaxed)
        && let Err(error) = make_room(FIRST)
    {
        eprintln!("silobox: {error}");
        std::process::abort();
    }
    // SAFETY: only this thread is left, and what it had in its stack is not used again.
    unsafe {
        std::arch::asm!(
            "mov rsp, {stack}",
            "xor ebp, ebp",
            "call {then}",
            "ud2",
            stack = in(reg) FIRST + ROOM - 64,
            then = in(reg) then,
            options(noreturn)
        )
    }
}

/// Takes what threads have here: nothing.
#[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
pub fn take_slots() -> Result<(), String> {
    Ok(())
}

/// Where code that is made for programs, and kept for other times, looks in a [`Block`].
pub const LAYOUT: usize = 0;

/// What has to be the same in all the processes: where this program is, as what they share has
/// addresses of it.
pub fn slot_numbers() -> [u64; 7] {
    [code().start, 0, 0, 0, 0, 0, 0]
}

/// The room whose stack this is, or 0.
fn room() -> u64 {
    let here: u64;
    // SAFETY: only reads a register.
    unsafe { std::arch::asm!("mov {}, rsp", out(reg) here, options(nostack, nomem)) };
    if here.wrapping_sub(ROOMS) < ROOM * MOST {
        here & !(ROOM - 1)
    } else {
        0
    }
}

/// The address of what belongs to this thread, as the program set it.
pub fn own_pointer() -> u64 {
    match room() {
        0 => 0,
        // SAFETY: this runs in the stack of a room, whose block is of this thread.
        room => unsafe { (*(room as *const Block)).pointer },
    }
}

/// Changes what `gs` has. While the program does not use it, it has the address of the [`Block`], for
/// [`enter`].
pub fn set_other_pointer(address: u64) {
    let address = if address == 0 { room() } else { address };
    // SAFETY: only `enter` uses it, and sees whether it is good.
    unsafe { std::arch::asm!("wrgsbase {}", in(reg) address, options(nostack, nomem)) };
}

/// What `gs` has, as the program set it.
pub fn other_pointer() -> u64 {
    let out: u64;
    // SAFETY: only reads a register.
    unsafe { std::arch::asm!("rdgsbase {}", out(reg) out, options(nostack, nomem)) };
    if out.wrapping_sub(ROOMS) < ROOM * MOST {
        0
    } else {
        out
    }
}

/// Where a handler of a program of 32 bits goes when it returns. They do not run here yet.
pub fn return_door(_is_long: bool) -> u64 {
    0
}

/// Whether code of 32 bits gets to what the system knows of this thread. There is none.
pub fn are_low() -> bool {
    false
}

/// Where the code of this program is.
fn code() -> Range<u64> {
    static CODE: OnceLock<Range<u64>> = OnceLock::new();
    CODE.get_or_init(|| {
        // SAFETY: Linux puts there the table of the parts of this program, with that size. It is
        // right after the header, which is where the program starts.
        unsafe {
            let table = libc::getauxval(libc::AT_PHDR);
            let count = libc::getauxval(libc::AT_PHNUM) as usize;
            let all = std::slice::from_raw_parts(table as *const libc::Elf64_Phdr, count);
            let start = table - size_of::<libc::Elf64_Ehdr>() as u64;
            // An address in the file is from there, or whole.
            let first = all.iter().find(|p| p.p_type == libc::PT_LOAD);
            let start = start - first.map_or(0, |p| p.p_vaddr);
            let runs =
                |p: &&libc::Elf64_Phdr| p.p_type == libc::PT_LOAD && p.p_flags & libc::PF_X != 0;
            let found = all.iter().find(runs);
            found.map_or(0..0, |p| start + p.p_vaddr..start + p.p_vaddr + p.p_memsz)
        }
    })
    .clone()
}

/// Where the signals arrive that Linux sends to the threads of the program. They do not come from
/// anything that this engine does.
#[unsafe(naked)]
unsafe extern "C" fn arrive(_signal: i32, _info: *mut libc::siginfo_t, _context: *mut c_void) {
    naked_asm!(
        "mov rax, rsp",
        "mov rcx, {rooms}",
        "sub rax, rcx",
        "mov rcx, {all}",
        "cmp rax, rcx",
        // Another thread: `fs` is its own.
        "jae {elsewhere}",
        "mov r8, rsp",
        "and r8, {room}",
        "cmp byte ptr [r8 + {selector}], {program}",
        "jne {elsewhere}",
        // Where it was: on the way in or out of the program there is nothing to do.
        "mov rax, [rdx + {place}]",
        "sub rax, [rip + {start}]",
        "cmp rax, [rip + {size}]",
        "jb 2f",
        "rdfsbase rax",
        "mov [r8 + {pointer}], rax",
        "mov rax, [r8 + {host}]",
        "wrfsbase rax",
        "mov byte ptr [r8 + {selector}], {own}",
        "mov rcx, r8",
        "sub rsp, 8",
        "xor ebp, ebp",
        "call {deal}",
        "jmp {back}",
        "2:",
        "cmp edi, {stop}",
        "jne 3f",
        "ret",
        "3:",
        "mov rax, [r8 + {host}]",
        "wrfsbase rax",
        "mov byte ptr [r8 + {selector}], {own}",
        "jmp {elsewhere}",
        rooms = const ROOMS,
        all = const ROOM * MOST,
        room = const -ROOM.cast_signed(),
        selector = const offset_of!(Block, selector),
        program = const PROGRAM,
        own = const OWN,
        place = const offset_of!(libc::ucontext_t, uc_mcontext) + libc::REG_RIP as usize * 8,
        start = sym CODE_START,
        size = sym CODE_SIZE,
        pointer = const offset_of!(Block, pointer),
        host = const offset_of!(Block, host),
        stop = const STOP,
        elsewhere = sym elsewhere,
        deal = sym deal,
        back = sym back,
    )
}

/// Where the code of this program is, for [`arrive`].
static CODE_START: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CODE_SIZE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Where in a room [`enter`] leaves the vector registers: after the samples, up to the stack.
const VECTORS: u64 = 52 << 10;

/// Leaves what Linux tells with the vector registers where [`enter`] will leave them, as the processor
/// does not write it.
fn prepare_vectors(room: u64) {
    // SAFETY: only the thread of the room uses that memory, which has zeros and is large enough.
    unsafe {
        let all = std::slice::from_raw_parts_mut((room + VECTORS) as *mut u8, FIRST_VECTORS);
        all[464..468].copy_from_slice(&0x4650_5853_u32.to_le_bytes());
        all[468..472].copy_from_slice(&(whole() as u32).to_le_bytes());
        all[472..480].copy_from_slice(&known().to_le_bytes());
        all[480..484].copy_from_slice(&(whole() as u32).to_le_bytes());
    }
}

/// Where the first and the last room start, for [`enter`].
static FIRST_ROOM: u64 = ROOMS;
static LAST_ROOM: u64 = ROOMS + ROOM * (MOST - 1);
/// How this engine calculates.
static CONTROL: u32 = 0x1f80;

/// Where the [doors](crate::patches) that are in the code of programs lead: a system call, without any
/// signal. Every register has what the program left there, but `rcx`, which has the address of the door,
/// and `r11`, that calls change.
#[unsafe(naked)]
pub unsafe extern "C" fn enter() {
    naked_asm!(
        "rdgsbase r11",
        "cmp r11, [rip + {first}]",
        "jb 2f",
        "cmp r11, [rip + {last}]",
        "ja 2f",
        "mov [r11 + {registers} + {rbx}], rbx",
        "mov rbx, r11",
        "lea r11, [rbx + {registers}]",
        "mov [r11 + {rax}], rax",
        "mov rcx, [rcx + {door_back}]",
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
        // The vector registers that the program uses now. The processor does not take away what the
        // header had.
        "lea rdi, [rbx + {vectors_at}]",
        "mov [rbx + {vectors}], rdi",
        "xor eax, eax",
        "mov [rdi + 512], rax",
        "mov [rdi + 520], rax",
        "mov ecx, 1",
        "xgetbv",
        // The ways of calculating go with the first two, also when nothing else of them is used.
        "or eax, 3",
        "xsave64 [rdi]",
        "ldmxcsr [rip + {control}]",
        "cld",
        "rdfsbase rax",
        "mov [rbx + {pointer}], rax",
        "mov rax, [rbx + {host}]",
        "wrfsbase rax",
        "mov byte ptr [rbx + {selector}], {own}",
        "lea rsp, [rbx + {top}]",
        "xor ebp, ebp",
        "mov rdi, rbx",
        "call {serve}",
        "jmp {back}",
        // The program uses `gs`: as if there was no door.
        "2:",
        "add rcx, {slow}",
        "jmp rcx",
        first = sym FIRST_ROOM,
        last = sym LAST_ROOM,
        control = sym CONTROL,
        door_back = const crate::patches::BACK,
        slow = const crate::patches::SLOW,
        vectors_at = const VECTORS,
        vectors = const offset_of!(Block, vectors),
        pointer = const offset_of!(Block, pointer),
        host = const offset_of!(Block, host),
        selector = const offset_of!(Block, selector),
        own = const OWN,
        top = const ROOM - 64,
        serve = sym serve,
        back = sym back,
        registers = const offset_of!(Block, registers),
        rax = const offset_of!(Registers, rax),
        rbx = const offset_of!(Registers, rbx),
        rcx = const offset_of!(Registers, rcx),
        rdx = const offset_of!(Registers, rdx),
        rsi = const offset_of!(Registers, rsi),
        rdi = const offset_of!(Registers, rdi),
        rbp = const offset_of!(Registers, rbp),
        rsp = const offset_of!(Registers, rsp),
        r8 = const offset_of!(Registers, r8),
        r9 = const offset_of!(Registers, r9),
        r10 = const offset_of!(Registers, r10),
        r12 = const offset_of!(Registers, r12),
        r13 = const offset_of!(Registers, r13),
        r14 = const offset_of!(Registers, r14),
        r15 = const offset_of!(Registers, r15),
    )
}

/// Serves the call that a block has.
unsafe extern "C" fn serve(block: *mut Block) {
    // SAFETY: the block is of this thread, which only uses it here, and has the registers of a call.
    unsafe { calls::serve(&mut *block) };
}

/// Goes on in the program with what its block says. It is in the stack of its room.
#[unsafe(naked)]
unsafe extern "C" fn back() {
    naked_asm!(
        "mov rbx, rsp",
        "and rbx, {room}",
        "mov rsi, [rbx + {way}]",
        "cmp rsi, {leave}",
        "je 4f",
        "mov qword ptr [rbx + {way}], {plain}",
        "mov rcx, [rbx + {vectors}]",
        // Only those that are said to be there. Where Linux left them may have no room for others, as the ones
        // of matrices, and the processor can look at all the room of what it is asked for.
        "mov eax, [rcx + 472]",
        "mov edx, [rcx + 476]",
        "and eax, [rbx + {known}]",
        "and edx, [rbx + {known} + 4]",
        "xrstor64 [rcx]",
        // From here on, what this thread does is nothing that somebody else has to know.
        "mov byte ptr [rbx + {selector}], {program}",
        "mov rax, [rbx + {pointer}]",
        "wrfsbase rax",
        "lea r11, [rbx + {registers}]",
        "mov rcx, [r11 + {rcx}]",
        "mov rdx, [r11 + {rdx}]",
        "mov rdi, [r11 + {rdi}]",
        "mov rbp, [r11 + {rbp}]",
        "mov r8, [r11 + {r8}]",
        "mov r9, [r11 + {r9}]",
        "mov r10, [r11 + {r10}]",
        "mov r12, [r11 + {r12}]",
        "mov r13, [r11 + {r13}]",
        "mov r14, [r11 + {r14}]",
        "mov r15, [r11 + {r15}]",
        "cmp rsi, {exact}",
        "mov rsi, [r11 + {rsi}]",
        "mov rax, [r11 + {rax}]",
        "je 3f",
        // As Linux leaves it.
        "mov r11, 0x202",
        "mov rsp, [rbx + {registers} + {rsp}]",
        "mov rbx, [rbx + {registers} + {rbx}]",
        "jmp rcx",
        "3:",
        "mov r11, [rbx + {r11}]",
        "lea rsp, [rbx + {frame}]",
        "mov rbx, [rbx + {registers} + {rbx}]",
        "iretq",
        "4:",
        "mov rsp, [rbx + {host_stack}]",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
        room = const -ROOM.cast_signed(),
        way = const offset_of!(Block, way),
        leave = const LEAVE,
        plain = const BACK,
        exact = const EXACT,
        vectors = const offset_of!(Block, vectors),
        known = const offset_of!(Block, known),
        selector = const offset_of!(Block, selector),
        program = const PROGRAM,
        pointer = const offset_of!(Block, pointer),
        registers = const offset_of!(Block, registers),
        frame = const offset_of!(Block, exact),
        host_stack = const offset_of!(Block, host_stack),
        r11 = const offset_of!(Block, r11),
        rax = const offset_of!(Registers, rax),
        rbx = const offset_of!(Registers, rbx),
        rcx = const offset_of!(Registers, rcx),
        rdx = const offset_of!(Registers, rdx),
        rsi = const offset_of!(Registers, rsi),
        rdi = const offset_of!(Registers, rdi),
        rbp = const offset_of!(Registers, rbp),
        rsp = const offset_of!(Registers, rsp),
        r8 = const offset_of!(Registers, r8),
        r9 = const offset_of!(Registers, r9),
        r10 = const offset_of!(Registers, r10),
        r12 = const offset_of!(Registers, r12),
        r13 = const offset_of!(Registers, r13),
        r14 = const offset_of!(Registers, r14),
        r15 = const offset_of!(Registers, r15),
    )
}

/// Goes into the program from the top of the stack of its room, and returns when it has ended.
#[unsafe(naked)]
unsafe extern "C" fn start(block: *mut Block, top: u64) {
    naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [rdi + {host_stack}], rsp",
        "mov rsp, rsi",
        "jmp {back}",
        host_stack = const offset_of!(Block, host_stack),
        back = sym back,
    )
}

/// Tells this thread what Linux has to do with the calls of the program.
fn catch_calls(block: *const Block) -> Result<(), String> {
    /// `PR_SET_SYSCALL_USER_DISPATCH`, and to do it.
    const DISPATCH: i32 = 59;
    const ON: u64 = 1;
    let code = code();
    // SAFETY: Linux only reads the byte, which is there for as long as this thread runs programs.
    let done = unsafe {
        let selector = &raw const (*block).selector;
        let size = code.end - code.start;
        libc::prctl(DISPATCH, ON, code.start, size, selector) == 0
    };
    if done {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    Err(format!(
        "this Linux cannot catch the calls of programs: {error}"
    ))
}

/// Runs a program from the given registers, until it ends.
pub fn run(mut registers: Registers, [pointer, other]: [u64; 2]) -> Result<(), String> {
    let room = Room::new()?;
    let host;
    // SAFETY: only reads a register.
    unsafe { std::arch::asm!("rdfsbase {}", out(reg) host, options(nostack, nomem)) };
    let kept = registers.kept.take();
    let place = room.0 as *mut Block;
    // SAFETY: the room is only of this thread, and has place for it. Nothing is in it.
    let block = unsafe {
        place.write(Block {
            registers,
            host_stack: 0,
            host,
            pointer,
            way: BACK,
            r11: 0,
            exact: [0; 5],
            vectors: std::ptr::null(),
            known: known(),
            others: Vec::new(),
            found: None,
            called: 0,
            selector: OWN,
        });
        &mut *place
    };
    match kept {
        Some(kept) => block.set_vectors(&kept),
        None => block.set_vectors(&first_vectors()),
    }
    let stack = room.stack();
    // SAFETY: that memory is only for this, and is there until this thread has no stack.
    unsafe {
        let all = libc::stack_t {
            ss_sp: stack.start as *mut c_void,
            ss_flags: 0,
            ss_size: (stack.end - stack.start) as usize,
        };
        if libc::sigaltstack(&all, std::ptr::null_mut()) != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
    }
    catch_calls(place)?;
    // SAFETY: the block outlives the program, whose code is there.
    unsafe {
        if processes::begin(place as u64, (*place).registers.rsp) {
            // On this stack it does not know the room.
            set_other_pointer(if other == 0 { place as u64 } else { other });
            prepare_vectors(place as u64);
            // The end itself is already of the next room.
            start(place, stack.end - 64);
        }
        libc::prctl(59, 0, 0, 0, 0);
        let none = libc::stack_t {
            ss_sp: std::ptr::null_mut(),
            ss_flags: libc::SS_DISABLE,
            ss_size: 0,
        };
        libc::sigaltstack(&none, std::ptr::null_mut());
        std::ptr::drop_in_place(place);
    }
    Ok(())
}

/// Stops a thread, for it to see its signals.
const STOP: i32 = libc::SIGUSR2;
/// Has a thread leave a [`Sample`] of itself.
const LOOK: i32 = libc::SIGUSR1;
/// Where in a room the samples are: after the wall, where the stack never gets.
const SAMPLE: u64 = 16 << 10;
/// The most of the stack of the program that a sample has.
const SAMPLED: u64 = 32 << 10;

/// Where a thread was the last time that [`ask_to_look`] was called. Linux only tells the registers of
/// a thread to itself.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Sample {
    /// How many there have been. While it is written it is odd.
    pub count: u32,
    /// Whether the thread was in this engine, and then this is where it made the call.
    pub is_inside: u32,
    /// What the thread has used, in microseconds.
    pub used: u64,
    /// Where it was, its stack and its frame.
    pub at: u64,
    pub stack: u64,
    pub frame: u64,
    /// The number of its last call.
    pub called: u64,
    /// How much of the stack there is after this.
    pub size: u64,
}

/// Where the sample of the thread with this block is.
pub fn sample_of(block: u64) -> u64 {
    block + SAMPLE
}

/// Has a thread of another process leave a sample.
pub fn ask_to_look(process: u32, thread: usize) {
    // SAFETY: takes no pointers. If the thread has ended, it fails.
    unsafe { libc::syscall(libc::SYS_tgkill, process, thread, LOOK) };
}

/// A system call without anything of the library: the thread may have `fs` as the program wants it.
unsafe fn call(number: i64, a: [u64; 6]) -> i64 {
    let answer;
    // SAFETY: whoever calls it knows what it does.
    unsafe {
        std::arch::asm!(
            "syscall",
            inlateout("rax") number => answer,
            in("rdi") a[0],
            in("rsi") a[1],
            in("rdx") a[2],
            in("r10") a[3],
            in("r8") a[4],
            in("r9") a[5],
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    answer
}

/// What a process asks another to write in its own memory, where its program cannot write.
#[repr(C)]
struct Written {
    at: u64,
    size: u64,
    /// 0 until it is done, and then whether it went well: 1 or 2.
    done: std::sync::atomic::AtomicU64,
    bytes: [u8; memory::PAGE as usize],
}

/// Has a process write in its own memory, all of it in one page. Returns whether it did.
pub fn write_there(process: u32, at: u64, bytes: &[u8]) -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    const PATIENCE: std::time::Duration = std::time::Duration::from_secs(2);
    if bytes.len() as u64 > memory::PAGE - at % memory::PAGE {
        let (first, rest) = bytes.split_at((memory::PAGE - at % memory::PAGE) as usize);
        return write_there(process, at, first)
            && write_there(process, at + first.len() as u64, rest);
    }
    let mut asked = Box::new(Written {
        at,
        size: bytes.len() as u64,
        done: AtomicU64::new(0),
        bytes: [0; memory::PAGE as usize],
    });
    asked.bytes[..bytes.len()].copy_from_slice(bytes);
    // As `sigqueue` leaves it: the number, the kind, who sends it and what goes with it.
    let mut info = [0_u32; 32];
    let place = &raw const *asked as u64;
    info[0] = LOOK.cast_unsigned();
    info[2] = libc::SI_QUEUE.cast_unsigned();
    info[4] = std::process::id();
    (info[6], info[7]) = (place as u32, (place >> 32) as u32);
    // SAFETY: Linux copies the structure, which has the size of one of those.
    let sent = unsafe { libc::syscall(libc::SYS_rt_sigqueueinfo, process, LOOK, info.as_ptr()) };
    let until = std::time::Instant::now() + PATIENCE;
    while sent == 0 && asked.done.load(Ordering::Acquire) == 0 {
        if shared::is_over(process) {
            return false;
        }
        if std::time::Instant::now() > until {
            // It could still write there.
            Box::leak(asked);
            return false;
        }
        std::thread::yield_now();
    }
    asked.done.load(Ordering::Acquire) == 1
}

/// Writes what another process of the container has asked for.
unsafe fn write_here(other: u64, place: u64) {
    use std::mem::MaybeUninit;
    const ALL: u64 = (libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC) as u64;
    const USUAL: u64 = (libc::PROT_READ | libc::PROT_EXEC) as u64;
    let mut asked = MaybeUninit::<Written>::uninit();
    let size = size_of::<Written>() as u64;
    // SAFETY: what is copied has all its bytes, and the page is of the program. Nothing here uses
    // what belongs to the thread.
    unsafe {
        let to = [asked.as_mut_ptr() as u64, size];
        let from = [place, size];
        let read = [
            other,
            (&raw const to) as u64,
            1,
            (&raw const from) as u64,
            1,
            0,
        ];
        if call(libc::SYS_process_vm_readv, read) != size.cast_signed() {
            return;
        }
        let asked = &*asked.as_ptr();
        let page = asked.at & !(memory::PAGE - 1);
        let set = |rights| call(libc::SYS_mprotect, [page, memory::PAGE, rights, 0, 0, 0]);
        let mut done = 2_u64;
        if asked.size <= memory::PAGE && set(ALL) == 0 {
            for i in 0..asked.size {
                let byte = asked.bytes.as_ptr().add(i as usize).read();
                ((asked.at + i) as *mut u8).write_volatile(byte);
            }
            done = if set(USUAL) == 0 { 1 } else { 2 };
        }
        let from = [(&raw const done) as u64, 8];
        let to = [place + offset_of!(Written, done) as u64, 8];
        let written = [
            other,
            (&raw const from) as u64,
            1,
            (&raw const to) as u64,
            1,
            0,
        ];
        call(libc::SYS_process_vm_writev, written);
    }
}

/// Leaves a sample of this thread. It can come at any moment, also in the program: nothing here can
/// use what belongs to the thread.
unsafe extern "C" fn leave_sample(_signal: i32, info: *mut libc::siginfo_t, context: *mut c_void) {
    use std::sync::atomic::{AtomicU32, Ordering, fence};
    // SAFETY: Linux gives it, with who sends it and what goes with it if it is of this kind. Only this
    // engine can send signals here.
    unsafe {
        if (*info).si_code == libc::SI_QUEUE {
            let words = info.cast::<u32>();
            let place = info.cast::<u64>().add(3).read();
            write_here(words.add(4).read().into(), place);
            return;
        }
    }
    let here = (&raw const context) as u64;
    if here.wrapping_sub(ROOMS) >= ROOM * MOST {
        return;
    }
    let block = here & !(ROOM - 1);
    // SAFETY: the stack is of a room, whose block is of this thread, and the sample is only written
    // here. Linux gives a right context, and copies only what there is of the stack.
    unsafe {
        let words = &(*context.cast::<libc::ucontext_t>()).uc_mcontext.gregs;
        let of = |which: i32| words[which as usize].cast_unsigned();
        let block = block as *const Block;
        let place = sample_of(block as u64) as *mut Sample;
        let start = CODE_START.load(Ordering::Relaxed);
        let at = of(libc::REG_RIP);
        let is_inside = (&raw const (*block).selector).read_volatile() == OWN
            || at.wrapping_sub(start) < CODE_SIZE.load(Ordering::Relaxed);
        let mut time = [0_u64; 2];
        let clock = libc::CLOCK_THREAD_CPUTIME_ID as u64;
        call(
            libc::SYS_clock_gettime,
            [clock, (&raw mut time) as u64, 0, 0, 0, 0],
        );
        let registers = &raw const (*block).registers;
        let (at, stack, frame) = if is_inside {
            (
                (&raw const (*registers).rcx).read_volatile(),
                (&raw const (*registers).rsp).read_volatile(),
                (&raw const (*registers).rbp).read_volatile(),
            )
        } else {
            (at, of(libc::REG_RSP), of(libc::REG_RBP))
        };
        let count = AtomicU32::from_ptr(&raw mut (*place).count);
        let last = count.load(Ordering::Relaxed) & !1;
        count.store(last | 1, Ordering::Relaxed);
        fence(Ordering::Release);
        (*place).is_inside = is_inside.into();
        (*place).used = time[0] * 1_000_000 + time[1] / 1000;
        ((*place).at, (*place).stack, (*place).frame) = (at, stack, frame);
        (*place).called = (&raw const (*block).called).read_volatile();
        // Page by page, as there may not be so much.
        let to = place as u64 + size_of::<Sample>() as u64;
        let own = call(libc::SYS_getpid, [0; 6]) as u64;
        let first = memory::PAGE - stack % memory::PAGE;
        let from: [[u64; 2]; 9] = std::array::from_fn(|i| match i {
            0 => [stack, first],
            i => [stack + first + (i as u64 - 1) * memory::PAGE, memory::PAGE],
        });
        let to = [to, SAMPLED];
        let size = call(
            libc::SYS_process_vm_readv,
            [
                own,
                (&raw const to) as u64,
                1,
                (&raw const from) as u64,
                9,
                0,
            ],
        );
        (*place).size = u64::try_from(size).unwrap_or(0);
        count.store(last + 2, Ordering::Release);
    }
}

/// Gets this process ready to run programs.
pub fn prepare() -> Result<(), String> {
    /// `HWCAP2_FSGSBASE`
    const SEGMENTS: u64 = 2;
    // SAFETY: takes no pointers.
    if unsafe { libc::getauxval(libc::AT_HWCAP2) } & SEGMENTS == 0 {
        return Err("this processor, or this Linux, is too old to isolate the kernel".into());
    }
    crate::facts::prepare();
    let code = code();
    CODE_START.store(code.start, std::sync::atomic::Ordering::Relaxed);
    CODE_SIZE.store(code.end - code.start, std::sync::atomic::Ordering::Relaxed);
    let handler: unsafe extern "C" fn(i32, *mut libc::siginfo_t, *mut c_void) = arrive;
    for signal in [
        libc::SIGSYS,
        libc::SIGSEGV,
        libc::SIGBUS,
        libc::SIGILL,
        libc::SIGTRAP,
        libc::SIGFPE,
        STOP,
        LOOK,
    ] {
        let handler = if signal == LOOK {
            leave_sample
        } else {
            handler
        };
        // SAFETY: the structure is right, and the handler stays for as long as the process.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = handler as usize;
            // It does not go back in the way that signals do, so nothing is to be blocked.
            action.sa_flags =
                libc::SA_SIGINFO | libc::SA_ONSTACK | libc::SA_RESTART | libc::SA_NODEFER;
            if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
        }
    }
    // SAFETY: a pipe that nobody reads is told as an error, and Linux takes back the processes
    // that end without anybody waiting for them.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::signal(libc::SIGCHLD, libc::SIG_IGN);
    }
    Ok(())
}

/// How Linux calls this thread.
pub fn number() -> usize {
    // SAFETY: takes nothing.
    unsafe { libc::gettid() as usize }
}

/// Stops a thread of a process that is calculating, for it to see its signals. If it cannot stop
/// where it is, it will not.
pub fn interrupt(process: u32, thread: usize) {
    if process != 0 && thread != 0 {
        // SAFETY: takes no pointers. If the thread has ended, it fails.
        unsafe { libc::syscall(libc::SYS_tgkill, process, thread, STOP) };
    }
}

/// Where Linux keeps the vector registers for the handler of a signal: after the others.
fn vectors_of(context: &libc::ucontext_t) -> *const u8 {
    // SAFETY: the pointer is there in every Linux, though not all libraries name it.
    unsafe {
        (&raw const context.uc_mcontext)
            .cast::<*const u8>()
            .add(23)
            .read()
    }
}

/// The registers that Linux keeps for the handler of a signal, in the order of a [`State`].
fn words(context: &libc::ucontext_t) -> [u64; 18] {
    std::array::from_fn(|i| context.uc_mcontext.gregs[i].cast_unsigned())
}

/// The signal of an exception, as Linux tells it.
fn explain(signal: i32, info: &libc::siginfo_t, context: &libc::ucontext_t) -> Info {
    /// The cause that Linux gives when it has no other.
    const KERNEL: i32 = 128;
    let error = context.uc_mcontext.gregs[libc::REG_ERR as usize];
    let is_page = context.uc_mcontext.gregs[libc::REG_TRAPNO as usize] == 14;
    // SAFETY: those of these signals have it.
    let address = unsafe { info.si_addr() } as u64;
    Info {
        signal: signal.cast_unsigned(),
        // 1 to write, and 8 to run.
        error: match () {
            () if signal != libc::SIGSEGV || !is_page => 0,
            () if error & 16 != 0 => 8,
            () => i32::from(error & 2 != 0),
        },
        code: info.si_code,
        address: if info.si_code == KERNEL { 0 } else { address },
        value: 0,
    }
}

/// Deals with what has happened to the program: a system call almost always.
unsafe extern "C" fn deal(
    signal: i32,
    info: *mut libc::siginfo_t,
    context: *mut libc::ucontext_t,
    block: *mut Block,
) {
    /// The kind of processor of the calls that programs of 32 bits make.
    const NARROW: u32 = 0x4000_0003;
    // SAFETY: Linux gives the first two, and the block is of this thread, which only uses it here.
    let (info, context, block) = unsafe { (&*info, &*context, &mut *block) };
    let words = words(context);
    // They stay there until the program goes on.
    block.vectors = vectors_of(context);
    if signal == libc::SIGSYS {
        let r = &mut block.registers;
        [r.r8, r.r9, r.r10] = [words[0], words[1], words[2]];
        [r.r12, r.r13, r.r14, r.r15] = [words[4], words[5], words[6], words[7]];
        [r.rdi, r.rsi, r.rbp, r.rbx] = [words[8], words[9], words[10], words[11]];
        [r.rdx, r.rax, r.rsp, r.rcx] = [words[12], words[13], words[15], words[PC]];
        // SAFETY: after the address, that signal has the number and the kind of processor.
        let kind = unsafe { std::ptr::from_ref(info).cast::<u32>().add(7).read() };
        if kind == NARROW {
            block.registers.set_answer((-38_i64).cast_unsigned());
            return;
        }
        crate::patches::note(&block.registers);
        // SAFETY: the registers are the ones of a call.
        unsafe { calls::serve(block) };
        return;
    }
    let mut state = State {
        words,
        vectors: block.vectors(),
        is_narrow: context.uc_mcontext.gregs[libc::REG_CSGSFS as usize] as u16 == NARROW_CODE,
    };
    let found = (signal != STOP).then(|| explain(signal, info, context));
    let then = match found {
        Some(info) => processes::fault(&mut state, info),
        None => processes::see_signals(&mut state),
    };
    match then {
        Then::Go => block.restore(&state),
        Then::End => processes::after_end(block),
        // It is where somebody who looks at the program has written it.
        Then::Call(number) => {
            block.restore(&state);
            block.registers.ask_again(number);
            block.registers.set_place(state.words[PC]);
            block.go_back();
            // SAFETY: as when it calls.
            unsafe { calls::serve(block) };
        }
    }
}

/// What comes to a thread that is not in a program.
unsafe extern "C" fn elsewhere(
    signal: i32,
    info: *mut libc::siginfo_t,
    context: *mut libc::ucontext_t,
) {
    if signal == STOP {
        return;
    }
    // Which call the filter did not let it make.
    let call = (signal == libc::SIGSYS)
        // SAFETY: that signal has it after the address.
        .then(|| unsafe { info.cast::<u32>().add(6).read() });
    // SAFETY: Linux gives a right pointer.
    let words = words(unsafe { &*context });
    let what = format!(
        "signal {signal} at {:x} from {:x}, call {call:?}",
        words[PC].wrapping_sub(code().start),
        words[SP],
    );
    eprintln!("silobox: {what}");
    shared::mistake(&what);
    shared::tell(&what);
    // SAFETY: when this returns it happens again, and then the process ends.
    unsafe { libc::signal(signal, libc::SIG_DFL) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_kept_fits_in_the_frame_of_a_signal() {
        assert_eq!(known() & MATRICES, 0);
        let size = kept_vectors(whole_vectors(&[]), false).len();
        assert_eq!(size, whole() + 4);
        assert!(size as u64 <= crate::frame::MOST_VECTORS, "{size}");
        // As Linux leaves them where there are matrices: 64 bytes at 2752, and its mark.
        let mut all = vec![7; 2752 + 64 + 4];
        all[512..520].copy_from_slice(&(known() | MATRICES).to_le_bytes());
        let kept = without_matrices(&all);
        assert_eq!(kept.len(), size);
        assert_eq!(kept[468..472], (size as u32).to_le_bytes());
        assert_eq!(kept[512..520], known().to_le_bytes());
    }
}
