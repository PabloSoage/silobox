//! Runs Windows images with process isolation through the Host Compute Service.
//!
//! The call sequence and the layer format follow Microsoft's hcsshim and go-winio (MIT); no
//! code is taken from them.
//!
//! In other systems there are only the types, and what silobox needs of the terminal: nothing here
//! can be made there, and whoever tries is told so.

#[cfg(windows)]
mod backup;
#[cfg(windows)]
mod capture;
#[cfg(windows)]
mod closed;
#[cfg(windows)]
mod compute;
#[cfg(not(windows))]
mod elsewhere;
#[cfg(windows)]
mod export;
#[cfg(windows)]
mod graphics;
#[cfg(windows)]
mod here;
#[cfg(windows)]
mod interrupt;
#[cfg(windows)]
mod layer;
#[cfg(windows)]
mod lead;
#[cfg(windows)]
mod monitor;
#[cfg(windows)]
mod network;
#[cfg(windows)]
mod start;
#[cfg(windows)]
mod storage;
#[cfg(windows)]
mod terminal;
mod timing;
#[cfg(windows)]
mod trace;
mod types;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod win;

#[cfg(windows)]
pub use capture::Capture;
#[cfg(windows)]
pub use closed::{open_to_closed, start_closed};
#[cfg(windows)]
pub use compute::{Killer, Process, System};
#[cfg(not(windows))]
pub use elsewhere::{
    CARRIER, Capture, Connection, Killer, Listener, Pipe, Process, Scratch, Staged, Stop, System,
    create_carrier_dir, create_private_dir, create_volume_dir, cut, delete_network, destroy_layer,
    discard_abandoned, discard_connection, enable_layer_privileges, find_cards, import,
    open_to_closed, start_closed, start_with, unmount_abandoned, wanted,
};
#[cfg(windows)]
pub use graphics::find_cards;
#[cfg(windows)]
pub use here::{Program, Rights, end_process, start_here};
#[cfg(windows)]
pub use interrupt::{catch_interrupts, interrupted};
#[cfg(windows)]
pub use layer::{Staged, import};
#[cfg(windows)]
pub use lead::{CARRIER, Listener, Pipe, Stop, cut, wanted};
#[cfg(windows)]
pub use monitor::Monitor;
#[cfg(windows)]
pub use network::{Connection, delete_network, discard_connection};
#[cfg(windows)]
pub use start::start_with;
#[cfg(windows)]
pub use storage::{Scratch, destroy_layer, discard_abandoned, unmount_abandoned};
#[cfg(windows)]
pub use terminal::{Keys, Terminal};
pub use timing::mark;
#[cfg(windows)]
pub use trace::{Event, Source, Trace, Value, end_left};
pub use types::{
    Cards, Change, Console, Error, Exit, Folder, Network, Port, ProcessSpec, Protocol, Reach,
    RegistryValue, Resources, Running, Usage,
};
#[cfg(unix)]
pub use unix::{Keys, Terminal, catch_interrupts, interrupted, keep_console_private};
#[cfg(windows)]
pub use win::{
    create_carrier_dir, create_private_dir, create_volume_dir, enable_layer_privileges,
    keep_console_private,
};
