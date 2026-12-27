//! What a thread of the program has.

use core::mem::offset_of;

/// All that a thread of the program sees of its processor, while its code does not run. The code
/// that is made for it has the address of this in a register.
#[repr(C, align(16))]
pub struct State {
    /// The registers. The last one says where it goes on, with its last bit for Thumb.
    pub regs: [u32; 16],
    /// The flags of the last operation, as the processor has them: from bit 28 on.
    pub flags: u32,
    /// The ones of the last comparison of floating point numbers.
    pub compare: u32,
    /// Whether something has not fitted, since the program last looked.
    pub sticky: u32,
    /// For each byte, all ones or none: what operations with parts tell.
    pub parts: u32,
    /// How operations with floating point numbers are done, as the program has asked.
    pub control: u32,
    /// The address of what belongs to the thread, that the program only reads.
    pub tls: u32,
    /// Another one, for the program.
    pub tls_own: u32,
    /// Whether a signal waits.
    pub waits: u32,
    /// Why the code that was made stopped: one of [`why`].
    pub reason: u32,
    /// What else it says, that depends on that.
    pub extra: u32,
    /// What is left of the last `it`, if the program goes on in the middle of one.
    pub block: u32,
    /// Its place among the threads.
    pub slot: u32,
    /// The vectors.
    pub vectors: [u128; 16],
    /// The stack of the engine, while the program runs.
    pub stack: u64,
    /// Where the code that stopped was, after the call that did it.
    pub from: u64,
    /// Where the code that was made starts.
    pub code: u64,
    /// Where to find the code of an address.
    pub table: u64,
    /// Where the functions that are running go back to: pairs of the address of the program and of its
    /// code. The last one, and the first one.
    pub returns: u64,
    /// See above.
    pub returns_top: u64,
}

impl State {
    /// One where all is zero.
    pub const NEW: Self = Self {
        regs: [0; 16],
        flags: 0,
        compare: 0,
        sticky: 0,
        parts: 0,
        control: 0,
        tls: 0,
        tls_own: 0,
        waits: 0,
        reason: 0,
        extra: 0,
        block: 0,
        slot: 0,
        vectors: [0; 16],
        stack: 0,
        from: 0,
        code: 0,
        table: 0,
        returns: 0,
        returns_top: 0,
    };
}

/// Why the code that was made stops.
#[allow(missing_docs, reason = "each one is told in the stubs")]
pub mod why {
    pub const FIND: u32 = 0;
    pub const LINK: u32 = 1;
    pub const SYSTEM: u32 = 2;
    pub const SLOW: u32 = 3;
    pub const TRAP: u32 = 4;
    /// A signal came.
    pub const SIGNAL: u32 = 5;
    /// The code of the program has changed, and this one is no longer right.
    pub const STALE: u32 = 6;
    pub const CALL: u32 = 7;
}

/// Where each thing is.
#[allow(missing_docs, reason = "as above")]
pub mod place {
    use super::{State, offset_of};

    pub const REGS: u32 = offset_of!(State, regs) as u32;
    pub const FLAGS: u32 = offset_of!(State, flags) as u32;
    pub const COMPARE: u32 = offset_of!(State, compare) as u32;
    pub const STICKY: u32 = offset_of!(State, sticky) as u32;
    pub const PARTS: u32 = offset_of!(State, parts) as u32;
    pub const TLS: u32 = offset_of!(State, tls) as u32;
    pub const TLS_OWN: u32 = offset_of!(State, tls_own) as u32;
    pub const WAITS: u32 = offset_of!(State, waits) as u32;
    pub const REASON: u32 = offset_of!(State, reason) as u32;
    pub const EXTRA: u32 = offset_of!(State, extra) as u32;
    pub const FROM: u32 = offset_of!(State, from) as u32;
    pub const VECTORS: u32 = offset_of!(State, vectors) as u32;
    pub const STACK: u32 = offset_of!(State, stack) as u32;
    pub const CODE: u32 = offset_of!(State, code) as u32;
    pub const TABLE: u32 = offset_of!(State, table) as u32;
    pub const RETURNS: u32 = offset_of!(State, returns) as u32;
    pub const RETURNS_TOP: u32 = offset_of!(State, returns_top) as u32;
}
