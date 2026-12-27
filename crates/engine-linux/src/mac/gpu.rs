//! Graphics cards: nothing yet that programs of Linux can use.

use crate::errno::Errno;
use crate::tree::Tree;
use crate::{Answer, Folder};

/// The calls that libraries for graphics make.
pub fn serve(_number: u64, _arguments: &[u64; 6]) -> Option<u64> {
    None
}

/// The ones of the device.
pub fn control(_request: u64, _structure: u64) -> Answer {
    Err(Errno::NOTTY)
}

/// The folders with the drivers.
pub fn folders() -> Vec<Folder> {
    Vec::new()
}

/// Puts the drivers in a container. Returns whether there are.
pub fn install(_tree: &mut Tree) -> Result<bool, String> {
    Ok(false)
}
