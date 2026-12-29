//! The limits of a container and what it uses. All its processes are inside one of the engine that
//! uses what Linux has for that, which looks after them.

use std::sync::atomic::{AtomicBool, AtomicU32};

use crate::wire::HANDLE;
use crate::{Program, Usage};

/// The group of the processes of the container.
pub static GROUP: AtomicU32 = AtomicU32::new(0);

/// Whether somebody has stopped the container, which is not to go on until they say so.
pub static PAUSED: AtomicBool = AtomicBool::new(false);

/// For the programs of a container.
#[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
pub fn job(_program: &Program) -> Result<HANDLE, String> {
    Ok(0)
}

/// For the inner half of the supervisor.
#[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
pub fn own_job() -> Result<HANDLE, String> {
    Ok(0)
}

/// What the processes of the container use, which others count.
pub fn used(_job: HANDLE) -> Usage {
    Usage::default()
}

/// Nothing to do here.
pub fn look_after(_program: &Program) {}
