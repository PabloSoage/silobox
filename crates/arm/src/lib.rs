//! Runs programs for ARM of 32 bits in processors that only have the instructions of 64.
//!
//! Their code is turned into code of this processor, a piece at a time, when it is first needed.
//! Most instructions are only one there too: each register of the program is always in the same one
//! of the processor, and memory is at the same addresses.
//!
//! - [`decode`] reads the instructions, and [`op`] is what they say.
//! - [`emit`] writes them, with [`asm`] and [`flags`].
//! - `run` keeps what was written, and `slow` does what is rare.
//! - `thread`, `calls`, `space`, `load` and `exec` are what the kernel is for a program.

#![cfg_attr(not(test), no_std)]

pub mod asm;
pub mod decode;
pub mod emit;
pub mod flags;
pub mod floats;
pub mod op;
pub mod slow;
pub mod state;

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod linux {
    pub mod calls;
    pub mod clock;
    #[cfg(feature = "counts")]
    pub mod counts;
    pub mod exec;
    pub mod load;
    pub mod numbers;
    pub mod raw;
    pub mod run;
    pub mod space;
    pub mod thread;
    pub mod told;
}
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub use linux::*;
