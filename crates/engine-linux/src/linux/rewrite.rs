//! The code of programs, which here is left as it is.

use std::ops::Range;

pub use crate::codes::*;

/// Changes when code made by another silobox cannot be used.
pub const VERSION: u32 = 2001;

/// Where the program would go on after something that this engine had put in its code: there is
/// nothing.
pub fn way_out(_code: &[u8], _at: u64, _is_ours: impl Fn(u64) -> bool) -> Option<(u64, u64)> {
    None
}

/// Where the call is in some code of this engine.
pub fn call_in(_code: &[u8], _at: u64) -> Option<u64> {
    None
}

/// Nor is there anything to change in it.
pub fn fixed_places(_code: &[u8]) -> Vec<Range<usize>> {
    Vec::new()
}

/// The changes for some code: there are never any.
pub enum Plan {}

impl Plan {
    /// How much room it needs besides.
    pub fn room(&self) -> usize {
        match *self {}
    }

    /// Makes them.
    pub fn apply(self, _code: &mut [u8], _at: u64) -> Option<Vec<u8>> {
        match self {}
    }
}

/// What has to be changed in some code: nothing.
pub fn plan(
    _code: &[u8],
    _base: u64,
    _is_narrow: bool,
    _parts: Option<Vec<Range<usize>>>,
    _functions: impl FnOnce() -> Vec<Range<usize>>,
) -> Option<Plan> {
    None
}
