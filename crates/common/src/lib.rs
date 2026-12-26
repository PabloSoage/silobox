//! What the engines for Linux images share: the layers of the images, who the users are, and what
//! to run.

mod account;
mod below;
mod extra;
#[cfg(windows)]
mod file;
#[cfg(unix)]
mod folder;
mod image;
mod item;
mod program;
mod text;

#[cfg(windows)]
use file as store;
#[cfg(unix)]
use folder as store;

use std::io::Read;
use std::path::Path;

pub use account::{Account, Pair, account};
pub use below::{Below, below, direct, remove};
pub use extra::{Extra, limit, rights};
#[cfg(windows)]
pub use file::{MAP_FROM, list, read_list};
#[cfg(unix)]
pub use folder::{FILES, WORK, close, copy, reopen};
pub use image::{Change, Image, Kind as ImageKind, Layer, Tag, unpack};
pub use item::{Device, Item, Piece};
pub use program::{Folder, ProcessInfo, Program, Streams, Usage};
pub use store::{Pack, Part, Writer, discard};
pub use text::{decode, encode};

/// Makes a pack at `target` with what there is in a tar.
pub fn pack(tar: impl Read, target: &Path) -> std::io::Result<()> {
    let mut writer = Writer::create(target)?;
    let mut archive = tar::Archive::new(tar);
    for entry in archive.entries()? {
        let mut entry = entry?;
        if let Some(item) = Item::of(&entry)? {
            writer.put(item, &mut entry)?;
        }
    }
    writer.finish()
}
