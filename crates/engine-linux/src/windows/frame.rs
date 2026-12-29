//! What a thread has in the processor, and how Linux writes it on the stack of a program for the
//! handler of a signal, in x86-64.

use crate::errno::Errno;
use crate::memory::Memory;
use crate::narrow;
use crate::signals::{Entry, Info};
use crate::thread::{Block, return_door};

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
/// The largest set of vector registers: that of the Intel processors that have keys for the memory, whose
/// place is the last one, and the mark that Linux puts at the end.
pub const MOST_VECTORS: u64 = 2696 + 4;
/// Marks a call to be made again, in a field of the frame that Linux does not use.
const AGAIN: u64 = 0x7369_6c6f_626f_7801;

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
/// The one that Windows puts in `fs`. It is smaller.
#[cfg(windows)]
pub const WINDOWS_DATA: u16 = 0x53;

/// Places in [`State::words`].
const RDI: usize = 8;
const RSI: usize = 9;
const RDX: usize = 12;
/// Where calls leave what they answer.
pub const ANSWER: usize = 13;
/// The stack.
pub const SP: usize = 15;
/// The instruction.
pub const PC: usize = 16;

/// The flag that makes the processor stop after an instruction.
pub const STEP: u64 = 0x100;

/// Makes a thread stop after its next instruction, or not.
pub fn set_step(state: &mut State, does: bool) {
    let flags = &mut state.words[17];
    *flags = if does { *flags | STEP } else { *flags & !STEP };
}

/// Whether a thread runs a program of 32 bits.
pub fn is_narrow(block: &Block) -> bool {
    block.registers.is_narrow
}

/// How filters call the processor that a program is for.
pub fn arch(block: &Block) -> u32 {
    match is_narrow(block) {
        true => crate::facts::NARROW_FILTERS,
        false => crate::facts::FILTERS,
    }
}

/// Serves a call of one of those.
pub use narrow::answer as narrow_answer;
/// The number of 64 bits of a call of theirs that waits.
pub use narrow::waits as known;

/// Whether a call is to go back from the handler of a signal.
pub fn is_return(number: u64, is_narrow: bool) -> bool {
    match is_narrow {
        true => matches!(number, narrow::RETURN | narrow::LONG_RETURN),
        false => number == 15,
    }
}

/// How the frame of a program of 32 bits is. There are two: the one for handlers that want to know
/// what the signal tells has that first.
mod short {
    /// What the handler gets: where it goes back to, the signal, and two addresses.
    pub const GIVEN: usize = 16;
    pub const INFO: usize = 128;
    /// In the context, that has two numbers before: the other stack, the registers and the blocked
    /// signals.
    pub const STACK: usize = 8;
    pub const REGISTERS: usize = STACK + 12;
    pub const BLOCKED: usize = REGISTERS + SIZE;
    /// The size of the registers, and where the rest is there.
    pub const SIZE: usize = 88;
    pub const VECTORS: usize = 76;
    pub const MASK: usize = 80;
    /// In the first frame, there is room of the oldest processors between the two halves of the
    /// blocked signals.
    pub const OLD: usize = 624;
    /// The vectors in the form of those processors, before the other one.
    pub const FIRST: usize = 112;
    /// Where each register is, from the start of theirs, and which one it is.
    pub const PLACES: [(usize, usize); 10] = [
        (16, super::RDI),
        (20, super::RSI),
        (24, 10),
        (28, super::SP),
        (32, 11),
        (36, super::RDX),
        (40, 14),
        (44, super::ANSWER),
        (56, super::PC),
        (64, 17),
    ];
}

/// What tells that a call is to be made again, where the first frame has nothing.
const AGAIN_SHORT: u32 = 0x7369_6c6f;

/// The vectors as the oldest processors kept them, from how the new ones do.
fn oldest(new: &[u8]) -> [u8; short::FIRST] {
    let mut out = [0xff; short::FIRST];
    // How to calculate, how it went, and which ones have something: two bits for each, not one.
    let half = |at: usize| u16::from_le_bytes([new[at], new[at + 1]]);
    let used = new[4];
    let first = half(2) >> 11 & 7;
    let marks = (0..8).fold(0_u16, |all, i| match used >> i & 1 {
        0 => all | 3 << (i * 2),
        _ => {
            // Whether it is zero, or something special, by its exponent.
            let place = 32 + ((i + 8 - first) % 8) as usize * 16;
            let exponent = half(place + 8) & 0x7fff;
            let is_whole = new[place + 7] & 0x80 != 0;
            let is_zero = exponent == 0 && new[place..place + 8].iter().all(|&b| b == 0);
            let kind = match exponent {
                _ if is_zero => 1,
                0 | 0x7fff => 2,
                _ if is_whole => 0,
                _ => 2,
            };
            all | kind << (i * 2)
        }
    });
    for (place, value) in [(0, half(0)), (4, half(2)), (8, marks)] {
        out[place..place + 2].copy_from_slice(&value.to_le_bytes());
    }
    // The last instruction and its operand.
    out[12..16].copy_from_slice(&new[8..12]);
    out[16..20].fill(0);
    out[20..24].copy_from_slice(&new[16..20]);
    out[24..28].fill(0);
    for i in 0..8 {
        out[28 + i * 10..38 + i * 10].copy_from_slice(&new[32 + i * 16..42 + i * 16]);
    }
    // The state again, and that the other form follows.
    out[108..110].copy_from_slice(&new[2..4]);
    out[110..112].fill(0);
    out
}

impl State {
    /// [`State::enter`] for a program of 32 bits.
    fn enter_narrow(
        &mut self,
        memory: &mut Memory,
        mut top: u64,
        info: Info,
        (error, kind): (u64, u64),
        (how, tells): (&Entry, bool),
    ) -> Result<(), Errno> {
        let vectors = if self.vectors.is_empty() {
            0
        } else {
            top = top.wrapping_sub(self.vectors.len() as u64) & !63;
            memory.put(top, &self.vectors)?;
            top = top.wrapping_sub(short::FIRST as u64);
            memory.put(top, &oldest(&self.vectors))?;
            top as u32
        };
        let mut registers = [0; short::SIZE];
        let mut put = |place: usize, value: u32| {
            registers[place..place + 4].copy_from_slice(&value.to_le_bytes());
        };
        for (place, which) in short::PLACES {
            put(place, self.words[which] as u32);
        }
        if let Some(number) = how.again {
            put(44, number as u32);
        }
        // The segments: those of the thread as Linux has them, and the rest.
        let data = [4, 8, 12].map(|place| (place, DATA.into()));
        for (place, value) in data.into_iter().chain([(0, 0x63)]) {
            put(place, value);
        }
        put(48, kind as u32);
        put(52, error as u32);
        put(60, NARROW_CODE.into());
        put(68, self.words[SP] as u32);
        put(72, DATA.into());
        put(short::VECTORS, vectors);
        put(short::MASK, how.blocked as u32);
        put(short::MASK + 4, info.address as u32);
        let again = if how.again.is_some() { AGAIN_SHORT } else { 0 };
        let restorer = match how.restorer {
            0 => return_door(tells),
            other => other,
        };
        let size = if tells {
            short::GIVEN + short::INFO + short::BLOCKED + 16
        } else {
            8 + short::SIZE + short::OLD + 16
        };
        // The handler finds the stack as after a call.
        let at = (top.wrapping_sub(size as u64) & !15).wrapping_sub(4);
        let mut out: Vec<u8> = Vec::with_capacity(size);
        out.extend((restorer as u32).to_le_bytes());
        out.extend(info.signal.to_le_bytes());
        let mut given = (0, 0);
        if tells {
            given.0 = at + short::GIVEN as u64;
            given.1 = given.0 + short::INFO as u64;
            out.extend((given.0 as u32).to_le_bytes());
            out.extend((given.1 as u32).to_le_bytes());
            out.extend(narrow::info(&info.bytes()));
            out.extend([0; 8]);
            for word in how.stack {
                out.extend((word as u32).to_le_bytes());
            }
            out.extend(registers);
            out.extend(how.blocked.to_le_bytes());
        } else {
            out.extend(registers);
            out.resize(out.len() + short::OLD, 0);
            out.extend(((how.blocked >> 32) as u32).to_le_bytes());
        }
        out.extend(again.to_le_bytes());
        memory.put(at, &out)?;
        // As a function may also get them.
        self.words[ANSWER] = u64::from(info.signal);
        self.words[RDX] = given.0;
        self.words[14] = given.1;
        self.words[PC] = how.handler;
        self.words[SP] = at;
        self.words[17] = 0x202;
        self.is_narrow = true;
        Ok(())
    }

    /// [`State::leave`] for a program of 32 bits.
    fn leave_narrow(memory: &Memory, stack: u64, tells: bool) -> Result<(Self, bool, u64), Errno> {
        let word = |at: u64| -> Result<u32, Errno> {
            let bytes = memory.read(at, 4)?;
            Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        };
        // The address of where it went back to is not there, nor the signal in the first frame.
        let (registers, blocked, again) = if tells {
            let context = stack - 4 + (short::GIVEN + short::INFO) as u64;
            let blocked = context + short::BLOCKED as u64;
            let registers = context + short::REGISTERS as u64;
            (registers, memory.number(blocked)?, blocked + 8)
        } else {
            let rest = stack + (short::SIZE + short::OLD) as u64;
            let low = word(stack + short::MASK as u64)?;
            (
                stack,
                u64::from(word(rest)?) << 32 | u64::from(low),
                rest + 4,
            )
        };
        let mut state = Self {
            is_narrow: true,
            ..Self::default()
        };
        for (place, which) in short::PLACES {
            state.words[which] = word(registers + place as u64)?.into();
        }
        state.words[17] = state.words[17] & 0xcd5 | 0x202;
        let vectors = word(registers + short::VECTORS as u64)?;
        if vectors != 0 {
            state.vectors = Self::kept(memory, u64::from(vectors) + short::FIRST as u64)?;
        }
        Ok((state, word(again)? == AGAIN_SHORT, blocked))
    }

    /// The vectors that a frame has.
    fn kept(memory: &Memory, at: u64) -> Result<Vec<u8>, Errno> {
        let size = memory.number(at + 464)? >> 32;
        if size > MOST_VECTORS {
            return Err(Errno::FAULT);
        }
        Ok(memory.read(at, size)?.to_vec())
    }

    /// The number of the call that is to be made again.
    pub fn call(&self) -> u64 {
        self.words[ANSWER]
    }

    /// What that call takes in the second place.
    pub fn second(&self) -> u64 {
        const RCX: usize = 14;
        self.words[if self.is_narrow { RCX } else { RSI }]
    }

    /// Makes the thread go to a handler: writes on the stack of the program, down from `top`,
    /// what there is now, and changes it for what the handler has to find.
    pub fn enter(
        &mut self,
        memory: &mut Memory,
        mut top: u64,
        mut info: Info,
        how: &Entry,
    ) -> Result<(), Errno> {
        const WRONG: u32 = 11;
        // `err` and `trapno`.
        let processor = match (info.signal, info.code) {
            (WRONG, 1 | 2) => (std::mem::take(&mut info.error) as u64, 14),
            (WRONG, 128) => (0, 13),
            _ => (0, 0),
        };
        if let Some(tells) = how.narrow {
            return self.enter_narrow(memory, top, info, processor, (how, tells));
        }
        if !how.is_other_stack {
            // What functions that call no others have under the stack.
            top = top.wrapping_sub(128);
        }
        let vectors = if self.vectors.is_empty() {
            0
        } else {
            top = top.wrapping_sub(self.vectors.len() as u64) & !63;
            memory.put(top, &self.vectors)?;
            top
        };
        let at = (top.wrapping_sub(FRAME as u64) & !15).wrapping_sub(8);
        let mut frame = vec![0; FRAME];
        let mut put = |place: usize, value: u64| {
            frame[place..place + 8].copy_from_slice(&value.to_le_bytes());
        };
        put(0, how.restorer);
        for (i, &value) in self.words.iter().enumerate() {
            put(8 + REGISTERS + i * 8, value);
        }
        if let Some(number) = how.again {
            put(8 + REGISTERS + ANSWER * 8, number);
            put(8 + MARK, AGAIN);
        }
        for (i, word) in how.stack.into_iter().enumerate() {
            put(8 + STACK + i * 8, word);
        }
        put(8 + VECTORS, vectors);
        // The handler is always of 64 bits.
        let code = match std::mem::take(&mut self.is_narrow) {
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
        put(8 + BLOCKED, how.blocked);
        frame[8 + CONTEXT..].copy_from_slice(&info.bytes());
        memory.put(at, &frame)?;
        self.words[RDI] = u64::from(info.signal);
        self.words[RSI] = at + 8 + CONTEXT as u64;
        self.words[RDX] = at + 8;
        self.words[ANSWER] = 0;
        self.words[PC] = how.handler;
        self.words[SP] = at;
        Ok(())
    }

    /// The opposite: what a thread had when the signal came, whether the call that was
    /// interrupted has to be made again, and the blocked signals. `stack` is where the handler
    /// left the stack, and `number` the call that it made.
    pub fn leave(memory: &Memory, stack: u64, number: u64) -> Result<(Self, bool, u64), Errno> {
        if number != 15 {
            return Self::leave_narrow(memory, stack, number == narrow::LONG_RETURN);
        }
        // The handler took the address of the restorer when it returned.
        let get = |place: usize| memory.number(stack + place as u64);
        let mut state = Self::default();
        for (i, word) in state.words.iter_mut().enumerate() {
            *word = get(REGISTERS + i * 8)?;
        }
        state.is_narrow = get(REGISTERS + 18 * 8)? as u16 == NARROW_CODE;
        // Only the flags that a program can change.
        state.words[17] = state.words[17] & 0xcd5 | 0x202;
        let vectors = get(VECTORS)?;
        if vectors != 0 {
            state.vectors = Self::kept(memory, vectors)?;
        }
        Ok((state, get(MARK)? == AGAIN, get(BLOCKED)?))
    }
}
