//! What a thread has in the processor, and how Linux writes it on the stack of a program for the
//! handler of a signal, in x86-64.

use crate::errno::Errno;
use crate::memory::Memory;
use crate::signals::{Entry, Info};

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

impl State {
    /// The number of the call that is to be made again.
    pub fn call(&self) -> u64 {
        self.words[ANSWER]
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
    /// left the stack.
    pub fn leave(memory: &Memory, stack: u64) -> Result<(Self, bool, u64), Errno> {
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
            let size = memory.number(vectors + 464)? >> 32;
            if size > MOST_VECTORS {
                return Err(Errno::FAULT);
            }
            state.vectors = memory.read(vectors, size)?.to_vec();
        }
        Ok((state, get(MARK)? == AGAIN, get(BLOCKED)?))
    }
}
