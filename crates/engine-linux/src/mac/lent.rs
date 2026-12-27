//! What programs share of the graphics cards: nothing yet.

use crate::errno::Errno;

/// Keeps something that a process shares.
pub fn keep(_handle: u64, _process: Option<u32>) -> Result<u64, Errno> {
    Err(Errno::NODEV)
}

/// Gives a process what has that number.
pub fn lend(_number: u64, _process: Option<u32>) -> Result<u64, Errno> {
    Err(Errno::NODEV)
}

/// Lets go what nobody uses.
pub fn let_go() {}
