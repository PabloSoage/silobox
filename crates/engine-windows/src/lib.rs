//! Runs Windows images with process isolation through the Host Compute Service.
//!
//! The call sequence and the layer format follow Microsoft's hcsshim and go-winio (MIT); no
//! code is taken from them.

mod backup;
mod capture;
mod compute;
mod export;
mod graphics;
mod interrupt;
mod layer;
mod network;
mod start;
mod storage;
mod terminal;
mod timing;
mod win;

pub use capture::Capture;
pub use compute::{
    Console, Exit, Folder, Killer, Process, ProcessSpec, RegistryValue, Resources, Running, System,
    Usage,
};
pub use export::Change;
pub use graphics::{Cards, find_cards};
pub use interrupt::{catch_interrupts, interrupted};
pub use layer::{Staged, import};
pub use network::{Connection, Port, Protocol, delete_network, discard_connection};
pub use start::start_with;
pub use storage::{Scratch, destroy_layer, discard_abandoned, unmount_abandoned};
pub use terminal::{Keys, Terminal};
pub use timing::mark;
pub use win::{
    Error, create_private_dir, create_volume_dir, enable_layer_privileges, keep_console_private,
};
