//! Runs Linux programs in Windows processes, serving their system calls.
//!
//! The program's code runs directly on the processor. [`rewrite`] changes its `syscall`
//! instructions for jumps to [`thread`], which hands them to [`calls`]. What on Linux is inside
//! the kernel is in memory that all the processes of the container [share](shared).
//!
//! Making a process in Windows is slow, so there are always some waiting: a `fork` copies its
//! memory to one of them. When a program ends, its process waits for another.
//!
//! Two more look after them: the [guard], which is the process that uses this crate and has the
//! rights of the user, and the [inner] one, which works with what is shared and has none.

mod again;
mod aio;
mod audit;
#[cfg_attr(windows, path = "windows/bridge.rs")]
#[cfg_attr(unix, path = "unix/bridge.rs")]
mod bridge;
mod caller;
mod calls;
mod changes;
#[cfg_attr(
    target_os = "linux",
    allow(dead_code, reason = "the code of programs is not kept there")
)]
mod codes;
mod counters;
mod data;
#[cfg(windows)]
#[path = "windows/day.rs"]
mod day;
#[cfg_attr(windows, path = "windows/deep.rs")]
#[cfg_attr(unix, path = "unix/deep.rs")]
mod deep;
#[cfg(windows)]
#[path = "windows/desktop.rs"]
mod desktop;
#[cfg(target_os = "macos")]
#[path = "mac/devices.rs"]
mod devices;
#[cfg_attr(windows, path = "windows/disk.rs")]
#[cfg_attr(target_os = "macos", path = "mac/disk.rs")]
#[cfg_attr(target_os = "linux", path = "linux/disk.rs")]
#[doc(hidden)]
pub mod disk;
#[cfg(windows)]
#[path = "windows/doors.rs"]
mod doors;
mod echo;
mod elf;
#[doc(hidden)]
pub mod errno;
mod extras;
#[cfg_attr(windows, path = "windows/facts.rs")]
#[cfg_attr(target_os = "macos", path = "mac/facts.rs")]
#[cfg_attr(target_os = "linux", path = "linux/facts.rs")]
mod facts;
mod files;
mod filters;
mod folders;
#[cfg_attr(windows, path = "windows/frame.rs")]
#[cfg_attr(target_os = "macos", path = "mac/frame.rs")]
#[cfg_attr(target_os = "linux", path = "windows/frame.rs")]
mod frame;
mod futex;
#[cfg_attr(windows, path = "windows/gpu.rs")]
#[cfg_attr(unix, path = "unix/gpu.rs")]
mod gpu;
mod guard;
mod host;
mod inner;
mod ipc;
#[cfg_attr(windows, path = "windows/jail.rs")]
#[cfg_attr(target_os = "macos", path = "mac/jail.rs")]
#[cfg_attr(target_os = "linux", path = "linux/jail.rs")]
mod jail;
mod kernel;
#[cfg_attr(windows, path = "windows/lent.rs")]
#[cfg_attr(unix, path = "unix/lent.rs")]
mod lent;
#[cfg_attr(windows, path = "windows/limits.rs")]
#[cfg_attr(target_os = "macos", path = "mac/limits.rs")]
#[cfg_attr(target_os = "linux", path = "linux/limits.rs")]
mod limits;
mod links;
mod locks;
#[cfg_attr(windows, path = "windows/looked.rs")]
#[cfg_attr(target_os = "macos", path = "mac/looked.rs")]
#[cfg_attr(target_os = "linux", path = "windows/looked.rs")]
mod looked;
#[cfg(target_os = "macos")]
#[path = "mac/low.rs"]
mod low;
#[cfg_attr(windows, path = "windows/memory.rs")]
#[cfg_attr(target_os = "macos", path = "mac/memory.rs")]
#[cfg_attr(target_os = "linux", path = "linux/memory.rs")]
mod memory;
mod more;
mod mounts;
mod names;
#[cfg(target_arch = "x86_64")]
#[path = "windows/narrow.rs"]
mod narrow;
#[cfg(unix)]
#[cfg_attr(target_os = "macos", path = "unix/near.rs")]
#[cfg_attr(target_os = "linux", path = "linux/near.rs")]
mod near;
mod net;
#[cfg(unix)]
#[path = "unix/notes.rs"]
mod notes;
mod notify;
#[cfg(target_os = "macos")]
#[path = "mac/numbers.rs"]
mod numbers;
#[cfg_attr(windows, path = "windows/outside.rs")]
#[cfg_attr(unix, path = "unix/outside.rs")]
mod outside;
mod pack;
mod packets;
#[cfg(target_os = "linux")]
#[path = "linux/patches.rs"]
mod patches;
#[cfg_attr(windows, path = "windows/pe.rs")]
#[cfg_attr(unix, path = "unix/pe.rs")]
mod pe;
#[cfg(target_os = "linux")]
#[path = "linux/ping.rs"]
mod ping;
mod pipe;
mod plug;
mod poll;
#[cfg(target_os = "macos")]
#[path = "mac/ports.rs"]
mod ports;
mod proc;
mod processes;
#[cfg(unix)]
#[path = "unix/queue.rs"]
mod queue;
mod queues;
mod quick;
#[cfg_attr(windows, path = "windows/rewrite.rs")]
#[cfg_attr(target_os = "macos", path = "mac/rewrite.rs")]
#[cfg_attr(target_os = "linux", path = "linux/rewrite.rs")]
mod rewrite;
mod sampler;
mod scatter;
#[cfg_attr(windows, path = "windows/screen.rs")]
#[cfg_attr(unix, path = "unix/screen.rs")]
mod screen;
mod serial;
mod shared;
mod signals;
mod terminal;
#[cfg_attr(windows, path = "windows/thread.rs")]
#[cfg_attr(target_os = "macos", path = "mac/thread.rs")]
#[cfg_attr(target_os = "linux", path = "linux/thread.rs")]
mod thread;
mod timers;
mod trace;
mod tree;
mod usage;
#[cfg_attr(target_os = "linux", allow(dead_code, reason = "no device gets there"))]
mod usb;
mod users;
#[cfg_attr(windows, path = "windows/vdso.rs")]
#[cfg_attr(target_os = "macos", path = "mac/vdso.rs")]
#[cfg_attr(target_os = "linux", path = "linux/vdso.rs")]
mod vdso;
#[cfg_attr(windows, path = "windows/vulkan.rs")]
#[cfg_attr(unix, path = "unix/vulkan.rs")]
mod vulkan;
mod wire;
mod wires;
mod worker;

pub use disk::name_there;
pub use guard::{
    Setup, Started, capture, copy_changes, end_profile, exec, pause, processes, profile, resize,
    run, set_hosts, set_networks, set_usb, share_volumes, signal, stop, usage,
};
#[cfg(windows)]
pub use outside::name_servers;
pub use silobox_common::{
    Change, Extra, Folder, Image, ImageKind, Lan, Layer, MOUNTS, Mine, Near, Notes, ProcessInfo,
    Program, Streams, Tag, Usage, UsbDevice, discard, is_settled, limit, pack, private_folder,
    recover, rights, settle, unpack,
};

#[cfg(target_os = "linux")]
pub use limits::{end_with, keep_with};
#[cfg(target_os = "linux")]
pub use near::set_key as set_network;
pub use worker::worker;

use crate::errno::Errno;

/// What a system call answers: a number, or an error.
type Answer = Result<u64, Errno>;

/// First argument of the processes that run programs. Who uses this engine has to call
/// [`worker`] with the others when it gets it.
pub const WORKER: &str = "linux-worker";

/// To be called first of all by any program that uses this crate, before it uses the network or
/// loads anything.
pub fn prepare(_cards: bool) -> Result<(), String> {
    thread::take_slots()
}
