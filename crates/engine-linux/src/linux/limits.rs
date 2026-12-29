//! The limits of a container and what it uses. All its processes are inside one of the engine that
//! uses what Linux has for that, which looks after them.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU32};

use crate::wire::HANDLE;
use crate::{Program, Usage};

/// The group of the processes of the container.
pub static GROUP: AtomicU32 = AtomicU32::new(0);

/// Whether somebody has stopped the container, which is not to go on until they say so.
pub static PAUSED: AtomicBool = AtomicBool::new(false);

/// What takes note of a process.
type Keeper = Box<dyn Fn(u32) -> Result<(), String> + Send + Sync>;

/// Who puts the processes of the container where they are limited.
static KEEPER: OnceLock<Keeper> = OnceLock::new();

/// Has `keeper` called with each process that the container starts with, before it does anything. All the
/// others come from those. The first one looks after the rest.
pub fn keep_with(keeper: impl Fn(u32) -> Result<(), String> + Send + Sync + 'static) {
    let _ = KEEPER.set(Box::new(keeper));
}

/// What there is to do when the programs have ended, before the rest does.
static LAST: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// Has `last` called then.
pub fn end_with(last: impl Fn() + Send + Sync + 'static) {
    let _ = LAST.set(Box::new(last));
}

/// Calls it.
pub fn end() {
    if let Some(last) = LAST.get() {
        last();
    }
}

/// Calls who takes note of a process.
pub fn keep(process: u32) -> Result<(), String> {
    KEEPER.get().map_or(Ok(()), |keeper| keeper(process))
}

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
