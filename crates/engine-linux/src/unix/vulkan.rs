//! Vulkan: nothing yet that programs of Linux can use.

use std::path::PathBuf;

use crate::errno::Errno;
use crate::thread::Block;
use crate::tree::Tree;

/// The calls of its library.
pub fn serve(_block: &mut Block) -> Option<(u64, bool)> {
    None
}

/// The drivers of this computer.
pub fn drivers() -> Vec<PathBuf> {
    Vec::new()
}

/// Puts them in a container.
pub fn install(_tree: &mut Tree, _drivers: &[PathBuf]) -> Result<(), Errno> {
    Ok(())
}
