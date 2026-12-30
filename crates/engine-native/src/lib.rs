//! Runs containers of Linux images in Linux, with what its kernel has for that: namespaces, for
//! them to see only what is theirs; `overlayfs`, for their files; control groups, for what they
//! use; and `seccomp`, for what they can ask for.
//!
//! It offers the same as the engine that runs them in Windows, so that the rest of silobox does
//! not have to know which one it uses.
//!
//! Nobody has to be root. The first silobox makes a namespace of users where the user is, and all
//! the others [go in](hub). There is where the network of the containers is too.
//!
//! Who uses this crate [looks after](guard) one container. To start a program in it, another
//! process that has only one thread [goes in](inside), as Linux wants.

#![cfg(any(target_os = "linux", target_os = "android"))]

mod asks;
#[cfg(target_os = "android")]
mod bionic;
mod bus;
mod cards;
mod files;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod flat;
mod fpga;
#[cfg(not(target_os = "android"))]
use libc as bionic;
mod gpu;
mod groups;
mod guard;
mod hub;
mod inside;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod isolated;
mod near;
mod net;
mod plain;
mod rules;
mod sampler;
mod seccomp;
#[cfg(target_arch = "x86_64")]
mod sockets;
mod sys;
mod usb;
mod warden;
mod way;
mod wire;

pub use cards::{forget_vlan, mount, unmount};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[doc(hidden)]
pub use flat::{flat, unflat};
pub use guard::{
    Setup, Started, capture, copy_changes, end_profile, exec, pause, processes, profile, resize,
    run, set_hosts, set_networks, set_usb, share_volumes, signal, stop, usage,
};
pub use plain::{build_in, built, is_on as is_plain, live_in, make_whole, shares_files, whole};
/// How a name of a file of a container is written in this computer.
pub fn name_there(name: &str) -> String {
    name.into()
}

pub use silobox_common::{
    Change, Extra, Folder, Image, ImageKind, Lan, Layer, MOUNTS, Mine, Near, Notes, ProcessInfo,
    Program, Streams, Tag, Usage, UsbDevice, close, copy, discard, is_settled, limit, pack,
    private_folder, recover, rights, settle, unpack,
};

/// First argument of the processes that start programs. Who uses this engine has to call
/// [`worker`] with the others when it gets it.
pub const WORKER: &str = "linux-worker";

/// To be called first of all by any program that uses this crate, before it has more threads. From
/// then on, it is root for the containers and their files, and only for them.
///
/// With `cards`, containers can be put in the network of a card of the computer, if it is root.
pub fn prepare(cards: bool) -> Result<(), String> {
    if std::env::args().nth(1).is_some_and(|a| a == WORKER) {
        return Ok(());
    }
    if plain::is_on() {
        return Ok(());
    }
    hub::enter(cards)
}

/// Does what a process that was started by this crate is for. The arguments are the ones after
/// [`WORKER`].
pub fn worker(arguments: &[String]) -> Result<(), String> {
    match arguments {
        [what] if what == hub::NAME => hub::run(),
        [what] if what == cards::NAME => cards::run(),
        [what] if what == inside::NAME => inside::run(),
        [what, layer, to] if what == near::NAME => near::run(layer, to),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        _ => isolated::worker(arguments),
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        _ => Err("wrong arguments".into()),
    }
}
