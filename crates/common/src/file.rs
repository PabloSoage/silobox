//! Layers in Windows: a file with the contents of all the files of a layer, one after another, and
//! the list of what there is.
//!
//! All the processes of a container have it in memory, so opening a container copies nothing.
//! What programs may map starts at a page.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Take, Write};
use std::path::Path;

use crate::item::{Item, Piece, items, take};

const MARK: &[u8; 8] = b"SILOPACK";
const VERSION: u32 = 1;
/// Mark, version, unused, where the list is, and its size.
const HEADER: u64 = 32;
/// The size of a page of this computer.
const PAGE: u64 = if cfg!(target_os = "macos") {
    16 << 10
} else {
    4096
};
/// From this size on, the contents of a file start at a page.
pub const MAP_FROM: u64 = 64 << 10;

/// Makes a pack.
pub struct Writer {
    to: BufWriter<File>,
    at: u64,
    items: Vec<Item>,
}

impl Writer {
    /// Makes one at `path`.
    pub fn create(path: &Path) -> std::io::Result<Self> {
        Self::new(File::create(path)?)
    }

    /// Makes one in a file.
    pub fn new(to: File) -> std::io::Result<Self> {
        let mut to = BufWriter::with_capacity(1 << 20, to);
        to.write_all(&[0; HEADER as usize])?;
        Ok(Self {
            to,
            at: HEADER,
            items: Vec::new(),
        })
    }

    /// Adds contents, and tells where they are.
    pub fn contents(&mut self, from: &mut impl Read, size: u64) -> std::io::Result<u64> {
        let step = if size >= MAP_FROM { PAGE } else { 16 };
        self.fill(step)?;
        let at = self.at;
        let done = std::io::copy(&mut from.take(size), &mut self.to)?;
        if done != size {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        self.at += size;
        if size >= MAP_FROM {
            self.fill(PAGE)?;
        }
        Ok(at)
    }

    /// The same, but always at the start of a page.
    pub fn pages(&mut self, bytes: &[u8]) -> std::io::Result<u64> {
        self.fill(PAGE)?;
        let at = self.at;
        self.to.write_all(bytes)?;
        self.at += bytes.len() as u64;
        self.fill(PAGE)?;
        Ok(at)
    }

    fn fill(&mut self, step: u64) -> std::io::Result<()> {
        let left = self.at.next_multiple_of(step) - self.at;
        self.at += left;
        self.to.write_all(&[0; PAGE as usize][..left as usize])
    }

    /// Adds something with its contents, if it has them, and returns it with where they are.
    pub fn put(&mut self, mut item: Item, from: &mut impl Read) -> std::io::Result<Item> {
        if let Piece::File(at, size) = &mut item.what {
            *at = self.contents(from, *size)?;
        }
        self.add(item.clone());
        Ok(item)
    }

    /// Adds something whose contents, if it has them, are there.
    pub fn add(&mut self, item: Item) {
        self.items.push(item);
    }

    /// Writes the list, and ends.
    pub fn finish(mut self) -> std::io::Result<()> {
        // What takes files away is about the layers under this one, wherever it was.
        self.items.sort_by_key(|i| !i.removes());
        let mut list = Vec::new();
        for item in &self.items {
            item.write(&mut list);
        }
        self.fill(PAGE)?;
        self.to.write_all(&list)?;
        let mut header = Vec::from(MARK);
        header.extend(VERSION.to_le_bytes());
        header.extend([0; 4]);
        header.extend(self.at.to_le_bytes());
        header.extend((list.len() as u64).to_le_bytes());
        self.to.seek(SeekFrom::Start(0))?;
        self.to.write_all(&header)?;
        self.to.flush()
    }
}

/// Where the list of a pack is, and its size.
fn place_of_list(mut header: &[u8]) -> Option<(u64, u64)> {
    if take(&mut header)? != *MARK || u32::from_le_bytes(take(&mut header)?) != VERSION {
        return None;
    }
    take::<4>(&mut header)?;
    let at = u64::from_le_bytes(take(&mut header)?);
    Some((at, u64::from_le_bytes(take(&mut header)?)))
}

/// The list of a pack that is in memory. Nothing if it is damaged.
pub fn list(all: &[u8]) -> Option<Vec<Item>> {
    let (at, size) = place_of_list(all.get(..HEADER as usize)?)?;
    items(all.get(at as usize..at.checked_add(size)? as usize)?)
}

/// Only the list of a pack, without putting it in memory.
pub fn read_list(file: &mut File) -> std::io::Result<Vec<Item>> {
    let bad = || std::io::Error::other("not a layer, or damaged");
    let mut header = [0; HEADER as usize];
    file.read_exact(&mut header)?;
    let (at, size) = place_of_list(&header).ok_or_else(bad)?;
    file.seek(SeekFrom::Start(at))?;
    let mut list = Vec::new();
    file.take(size).read_to_end(&mut list)?;
    items(&list).ok_or_else(bad)
}

/// A layer that is open.
pub struct Pack(File);

/// The contents of a file of it.
pub type Part = Take<BufReader<File>>;

impl Pack {
    /// Opens one, and returns its list too.
    pub fn open(path: &Path) -> std::io::Result<(Vec<Item>, Self)> {
        let mut file = File::open(path)?;
        let list = read_list(&mut file)?;
        Ok((list, Self(file)))
    }

    /// The contents that are at a place.
    pub fn part(&self, at: u64, size: u64) -> std::io::Result<Part> {
        let mut file = BufReader::with_capacity(1 << 17, self.0.try_clone()?);
        file.seek(SeekFrom::Start(at))?;
        Ok(file.take(size))
    }
}

/// Whether [`settle`] has nothing to do. All the layers are read here, and what a folder is comes
/// from the ones that name it.
#[cfg_attr(
    any(target_os = "linux", target_os = "android"),
    expect(dead_code, reason = "there they are folders")
)]
pub fn is_settled(_: &Path) -> bool {
    true
}

/// See [`is_settled`].
#[cfg_attr(
    any(target_os = "linux", target_os = "android"),
    expect(dead_code, reason = "there they are folders")
)]
pub fn settle(_: &Path, _: &[&Path]) -> std::io::Result<()> {
    Ok(())
}

/// Deletes one.
#[cfg_attr(
    any(target_os = "linux", target_os = "android"),
    expect(dead_code, reason = "there they are folders")
)]
pub fn discard(path: &Path) -> std::io::Result<()> {
    std::fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tar_becomes_a_pack() {
        let mut tar = tar::Builder::new(Vec::new());
        let mut add = |path: &str, bytes: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_cksum();
            tar.append_data(&mut header, path, bytes).unwrap();
        };
        add("d/small", b"abc");
        add("d/large", &vec![7; 100_000]);
        add("d/.wh.old", b"");
        let tar = tar.into_inner().unwrap();
        let path = std::env::temp_dir().join(format!("silobox-pack-{}", std::process::id()));
        let mut writer = Writer::create(&path).unwrap();
        for entry in tar::Archive::new(&tar[..]).entries().unwrap() {
            let mut entry = entry.unwrap();
            if let Some(item) = Item::of(&mut entry).unwrap() {
                writer.put(item, &mut entry).unwrap();
            }
        }
        writer.finish().unwrap();
        let all = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let mut list = &all[u64::from_le_bytes(all[16..24].try_into().unwrap()) as usize..];
        let gone = Item::read(&mut list).unwrap();
        assert_eq!((&*gone.path, &gone.what), ("d/old", &Piece::Gone));
        let Piece::File(at, 3) = Item::read(&mut list).unwrap().what else {
            panic!("not the small one");
        };
        assert_eq!(&all[at as usize..][..3], b"abc");
        let Piece::File(at, 100_000) = Item::read(&mut list).unwrap().what else {
            panic!("not the large one");
        };
        assert!(at.is_multiple_of(PAGE) && all[at as usize + 99_999] == 7);
    }
}
