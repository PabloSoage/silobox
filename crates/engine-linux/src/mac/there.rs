//! Files that the system puts in the memory of the processes, instead of being read: none yet.

use crate::errno::Errno;
use crate::tree::{Id, Node};

/// Puts in this process a file that the supervisor has given.
pub fn take(_place: u64, _size: u64, _given: u64) -> Result<(), Errno> {
    Err(Errno::IO)
}

/// Whether macOS may put a file in memory instead of having a copy.
pub fn can_be_there(_node: &Node) -> bool {
    false
}

/// Makes macOS put a file in memory, for whoever wants it.
pub fn put_there(_id: Id, _path: &str, _size: u64) -> Result<u64, Errno> {
    Ok(0)
}

/// Gives a process the file that is in a place.
pub fn give(_place: u64, _process: Option<u32>) -> Result<u64, Errno> {
    Err(Errno::IO)
}

/// Lets the files go that nobody uses.
pub fn let_files_go(_idle: bool) {}

/// Brings a piece of a file that macOS has put in memory.
pub fn bring(_place: u64, _start: u64, _end: u64) {}
