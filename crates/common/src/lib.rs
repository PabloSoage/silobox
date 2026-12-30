//! What the engines for Linux images share: the layers of the images, who the users are, and what
//! to run.

mod account;
pub mod ask;
mod below;
mod extra;
mod file;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod folder;
mod image;
#[cfg(target_os = "macos")]
pub mod iokit;
mod item;
mod program;
mod recover;
mod text;
mod usb;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
use file as store;
#[cfg(any(target_os = "linux", target_os = "android"))]
use folder as store;

use std::hash::BuildHasher;
use std::io::Read;
use std::path::{Path, PathBuf};

pub use account::{Account, MOST, Pair, account};
pub use below::{Below, below, direct, remove};
pub use extra::{Extra, MOUNTS, Mine, limit, rights};
pub use file::{MAP_FROM, list, read_list};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use folder::{FILES, TAG, WORK, close, copy, flatten, lay, open_in, reopen};
pub use image::{Change, Image, Kind as ImageKind, Layer, Tag, unpack};
pub use item::{Device, Item, Notes, Piece, RIGHTS, is_known};
pub use program::{Folder, Lan, Near, ProcessInfo, Program, Streams, Usage};
pub use recover::{KEPT, MORE, recover};
pub use store::{Pack, Part, Writer, discard, is_settled, settle};
pub use text::{decode, encode};
pub use usb::{UsbDevice, UsbNews, UsbPart, UsbReports, UsbWanted, UsbWay, split};

/// Layers in one file, which an engine can have in memory as it is.
pub mod packed {
    pub use crate::file::{Pack, Writer};
}

/// Makes a folder for a while, that only this user can enter. Others may write where it is, so its
/// name cannot be known before, and one that is already there is never used.
pub fn private_folder() -> std::io::Result<PathBuf> {
    const TRIES: u32 = 16;
    let how = std::fs::DirBuilder::new();
    #[cfg(unix)]
    let how = {
        let mut how = how;
        std::os::unix::fs::DirBuilderExt::mode(&mut how, 0o700);
        how
    };
    let mut last = std::io::ErrorKind::AlreadyExists.into();
    for i in 0..TRIES {
        // Each one has other random numbers in it.
        let random = std::hash::RandomState::new().hash_one((std::process::id(), i));
        let path = std::env::temp_dir().join(format!("silobox-{random:016x}"));
        match how.create(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// Makes a pack at `target` with what there is in a tar.
pub fn pack(tar: impl Read, target: &Path) -> std::io::Result<()> {
    let mut writer = Writer::create(target)?;
    let mut archive = tar::Archive::new(tar);
    for entry in archive.entries()? {
        let mut entry = entry?;
        if let Some(item) = Item::of(&mut entry)? {
            writer.put(item, &mut entry)?;
        }
    }
    writer.finish()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_folder_for_a_while_is_new_and_only_of_this_user() {
        let two = [(); 2].map(|()| super::private_folder().unwrap());
        assert_ne!(two[0], two[1]);
        for path in two {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o700);
            }
            std::fs::remove_dir(path).unwrap();
        }
    }
}

pub mod machine;
pub mod way;
