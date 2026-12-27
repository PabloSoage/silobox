//! What `libc` does not say for Android, that has the same kernel. Nearly nothing of this is used
//! there, but it is what the rest is made of.
#![allow(non_camel_case_types, reason = "as the kernel calls them")]

use std::ffi::{c_char, c_int};

pub const CLOSE_RANGE_CLOEXEC: u32 = 4;
pub const MOUNT_ATTR_RDONLY: u64 = 1;
pub const MOUNT_ATTR_NODEV: u64 = 4;
pub const RESOLVE_NO_MAGICLINKS: u64 = 2;
pub const RESOLVE_IN_ROOT: u64 = 0x10;
pub const TIOCGPTPEER: c_int = 0x5441;
pub const TIOCSPTLCK: c_int = 0x4004_5431;

#[repr(C)]
pub struct mount_attr {
    pub attr_set: u64,
    pub attr_clr: u64,
    pub propagation: u64,
    pub userns_fd: u64,
}

#[repr(C)]
pub struct open_how {
    pub flags: u64,
    pub mode: u64,
    pub resolve: u64,
}

/// Makes a queue.
///
/// # Safety
///
/// The text has to end in NUL.
pub unsafe fn mkfifoat(at: c_int, name: *const c_char, mode: u32) -> c_int {
    // SAFETY: who calls this says so.
    unsafe { libc::mknodat(at, name, (libc::S_IFIFO as u32 | mode) as _, 0) }
}
