//! What a thread has in the processor, and how Linux writes it on the stack of a program for the
//! handler of a signal, in arm64.

use crate::Answer;
use crate::errno::Errno;
use crate::memory::Memory;
use crate::numbers;
use crate::signals::{Entry, Info};
use crate::thread::Block;

/// What goes to the stack of the program: what the signal tells, the context, and the two words
/// that debuggers follow.
const INFO: usize = 128;
const CONTEXT: usize = 464 + 4096;
const FRAME: usize = INFO + CONTEXT + 16;
/// In the context: the other stack, the blocked signals, the mark, the address that was wrong,
/// the registers, and more records.
const STACK: usize = 16;
const BLOCKED: usize = 40;
const MARK: usize = 168;
const WRONG_ADDRESS: usize = 176;
const REGISTERS: usize = 184;
const RECORDS: usize = 464;
/// The record of the vector registers, and its size.
const VECTORS: u64 = 0x4650_8001;
const VECTORS_SIZE: usize = 528;
/// Marks a call to be made again, in a field of the frame that Linux does not use.
const AGAIN: u64 = 0x7369_6c6f_626f_7801;

/// Everything that the processor has for a thread, in the order of the frame that Linux makes.
#[derive(Debug, Clone)]
pub struct State {
    /// x0 to x30, the stack, the instruction and the flags.
    pub words: [u64; 34],
    /// q0 to q31, `fpsr` and `fpcr`. Nothing if they do not matter.
    pub vectors: Vec<u8>,
    /// At a system call, what x0 was, as the answer takes its place.
    pub first: u64,
    /// Whether it goes to a function, which does not expect anything in x16 and x17.
    pub is_call: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            words: [0; 34],
            vectors: Vec::new(),
            first: 0,
            is_call: false,
        }
    }
}

/// Where calls leave what they answer, in [`State::words`].
pub const ANSWER: usize = 0;
/// The stack.
pub const SP: usize = 31;
/// The instruction.
pub const PC: usize = 32;
/// The flags.
pub const FLAGS: usize = 33;
/// The ones that a program can change.
pub const OWN_FLAGS: u64 = 0xf000_0000;

/// Whether a thread runs a program of 32 bits, which these processors do not.
pub fn is_narrow(_block: &Block) -> bool {
    false
}

/// Serves a call of one of those.
pub fn narrow_answer(_block: &mut Block, _number: u64, _a: [u64; 6]) -> Answer {
    Err(Errno::NOSYS)
}

/// The number of 64 bits of a call of theirs that waits.
pub fn known(number: u64) -> u64 {
    number
}

/// Whether a call is to go back from the handler of a signal.
pub fn is_return(number: u64, _is_narrow: bool) -> bool {
    number == 15
}

/// Makes a thread not stop after its next instruction. Here that is not in its registers: see
/// [`step`](crate::looked::step).
pub fn set_step(_state: &mut State, _does: bool) {}

/// How filters call the processor.
pub fn arch(_block: &Block) -> u32 {
    crate::facts::FILTERS
}

impl State {
    /// The number of the call that is to be made again, as in x86-64.
    pub fn call(&self) -> u64 {
        numbers::call(self.words[8], [0; 6]).0
    }

    /// What that call takes in the second place.
    pub fn second(&self) -> u64 {
        self.words[1]
    }

    /// Makes the thread go to a handler: writes on the stack of the program, down from `top`,
    /// what there is now, and changes it for what the handler has to find.
    pub fn enter(
        &mut self,
        memory: &mut Memory,
        top: u64,
        mut info: Info,
        how: &Entry,
    ) -> Result<(), Errno> {
        const WRONG: u32 = 11;
        let mut address = 0;
        if info.signal == WRONG && matches!(info.code, 1 | 2) {
            info.error = 0;
            address = info.address;
        }
        let restorer = match how.restorer {
            0 => memory.way_back()?,
            some => some,
        };
        let at = top.wrapping_sub(FRAME as u64) & !15;
        let mut frame = vec![0; FRAME];
        let mut put = |place: usize, value: u64| {
            frame[INFO + place..INFO + place + 8].copy_from_slice(&value.to_le_bytes());
        };
        for (i, word) in how.stack.into_iter().enumerate() {
            put(STACK + i * 8, word);
        }
        put(BLOCKED, how.blocked);
        put(WRONG_ADDRESS, address);
        for (i, &value) in self.words.iter().enumerate() {
            put(REGISTERS + i * 8, value);
        }
        if how.again.is_some() {
            put(REGISTERS + ANSWER * 8, self.first);
            put(MARK, AGAIN);
        }
        // Where the calls of the program came from.
        put(CONTEXT, self.words[29]);
        put(CONTEXT + 8, self.words[30]);
        if self.vectors.len() >= VECTORS_SIZE - 8 {
            put(RECORDS, VECTORS | (VECTORS_SIZE as u64) << 32);
            let at = INFO + RECORDS + 8;
            frame[at..at + 8].copy_from_slice(&self.vectors[512..520]);
            frame[at + 8..at + 8 + 512].copy_from_slice(&self.vectors[..512]);
        }
        frame[..INFO].copy_from_slice(&info.bytes());
        memory.put(at, &frame)?;
        self.words[0] = u64::from(info.signal);
        self.words[1] = at;
        self.words[2] = at + INFO as u64;
        self.words[29] = at + (INFO + CONTEXT) as u64;
        self.words[30] = restorer;
        self.words[PC] = how.handler;
        self.words[SP] = at;
        self.is_call = true;
        Ok(())
    }

    /// The opposite: what a thread had when the signal came, whether the call that was
    /// interrupted has to be made again, and the blocked signals. `stack` is where the handler
    /// left the stack.
    pub fn leave(memory: &Memory, stack: u64, _number: u64) -> Result<(Self, bool, u64), Errno> {
        let context = stack.wrapping_add(INFO as u64);
        let get = |place: usize| memory.number(context.wrapping_add(place as u64));
        let mut state = Self::default();
        for (i, word) in state.words.iter_mut().enumerate() {
            *word = get(REGISTERS + i * 8)?;
        }
        state.words[FLAGS] &= OWN_FLAGS;
        state.first = state.words[ANSWER];
        // The handler may have put others before.
        let mut at = RECORDS;
        while at + 16 <= CONTEXT {
            let head = get(at)?;
            let (kind, size) = (head & 0xffff_ffff, (head >> 32) as usize);
            if kind == VECTORS && size == VECTORS_SIZE {
                let from = context + at as u64;
                state.vectors = memory.read(from + 16, 512)?.to_vec();
                state.vectors.extend(memory.read(from + 8, 8)?);
            }
            if kind == 0 {
                break;
            }
            if size < 16 || !size.is_multiple_of(16) {
                return Err(Errno::FAULT);
            }
            at += size;
        }
        Ok((state, get(MARK)? == AGAIN, get(BLOCKED)?))
    }
}
