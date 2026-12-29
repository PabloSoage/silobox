//! Exceptions of threads without a stack: macOS has another one for them, so there is nothing to
//! do.

use crate::errno::Errno;
use crate::wire::HANDLE;

/// Nobody asks for this.
pub fn watch(_process: HANDLE) -> Result<(), Errno> {
    Ok(())
}
