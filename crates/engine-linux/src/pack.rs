//! Layers of images, ready to be used: a file with the contents of all the files of a layer, one
//! after another, and the list of what there is.
//!
//! All the processes of a container have it in memory, so opening a container copies nothing.
//! What programs may map starts at a page.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::calls::MAP_FROM;
use crate::data::{Data, STORE};
use crate::errno::Errno;
use crate::kernel::Kernel;
use crate::memory::PAGE;
use crate::rewrite::Codes;
use crate::shared;
use crate::tree::Device;

const MARK: &[u8; 8] = b"SILOPACK";
const VERSION: u32 = 1;
/// Mark, version, unused, where the list is, and its size.
const HEADER: u64 = 32;

/// Something that a layer does to the files under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub path: String,
    pub mode: u32,
    pub user: u32,
    pub group: u32,
    /// Seconds since 1970, and nanoseconds.
    pub changed: (i64, u32),
    pub what: Piece,
}

/// What an [`Item`] is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    Directory,
    /// Where its contents are, and their size.
    File(u64, u64),
    /// Where it leads.
    Link(String),
    /// Another name of this file.
    Name(String),
    Fifo,
    Device(Device),
    /// What there was is not there any more.
    Gone,
    /// The same, for all that was in the directory.
    Empty,
}

impl Item {
    /// What an entry of a tar says. Nothing for what is of no use here.
    pub fn of(entry: &tar::Entry<'_, impl Read>) -> std::io::Result<Option<Self>> {
        let path = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let target = entry
            .link_name_bytes()
            .map(|l| String::from_utf8_lossy(&l).into_owned())
            .unwrap_or_default();
        let header = entry.header();
        let kind = header.entry_type();
        let trimmed = path.trim_end_matches('/');
        let (above, name) = trimmed.rsplit_once('/').unwrap_or(("", trimmed));
        let (path, what) = if name == ".wh..wh..opq" {
            (above.to_owned(), Piece::Empty)
        } else if let Some(name) = name.strip_prefix(".wh.") {
            (format!("{above}/{name}"), Piece::Gone)
        } else {
            let what = if kind.is_hard_link() {
                Piece::Name(target)
            } else if kind.is_dir() {
                Piece::Directory
            } else if kind.is_symlink() {
                Piece::Link(target)
            } else if kind.is_fifo() {
                Piece::Fifo
            } else if kind.is_character_special() {
                let pair = (header.device_major()?, header.device_minor()?);
                match Device::of(pair.0.unwrap_or(0), pair.1.unwrap_or(0)) {
                    Some(device) => Piece::Device(device),
                    None => return Ok(None),
                }
            } else if kind.is_file() {
                Piece::File(0, entry.size())
            } else {
                return Ok(None);
            };
            (path, what)
        };
        Ok(Some(Self {
            path,
            mode: header.mode()? & 0o7777,
            user: header.uid()? as u32,
            group: header.gid()? as u32,
            changed: (header.mtime()?.cast_signed(), 0),
            what,
        }))
    }

    /// Takes from what is under it, and not from its own layer.
    fn removes(&self) -> bool {
        matches!(self.what, Piece::Gone | Piece::Empty)
    }

    fn write(&self, to: &mut Vec<u8>) {
        let none = String::new();
        let (kind, text, a, b) = match &self.what {
            Piece::Directory => (0_u8, &none, 0, 0),
            Piece::File(at, size) => (1, &none, *at, *size),
            Piece::Link(to) => (2, to, 0, 0),
            Piece::Name(of) => (3, of, 0, 0),
            Piece::Fifo => (4, &none, 0, 0),
            Piece::Device(device) => (5, &none, u64::from(device.numbers().1), 0),
            Piece::Gone => (6, &none, 0, 0),
            Piece::Empty => (7, &none, 0, 0),
        };
        to.push(kind);
        for number in [self.mode, self.user, self.group, self.changed.1] {
            to.extend(number.to_le_bytes());
        }
        to.extend(self.changed.0.to_le_bytes());
        to.extend(a.to_le_bytes());
        to.extend(b.to_le_bytes());
        for text in [&self.path, text] {
            to.extend((text.len() as u32).to_le_bytes());
            to.extend(text.as_bytes());
        }
    }

    fn read(from: &mut &[u8]) -> Option<Self> {
        let kind = take::<1>(from)?[0];
        let mut small = [0; 4];
        for number in &mut small {
            *number = u32::from_le_bytes(take(from)?);
        }
        let [mode, user, group, rest] = small;
        let seconds = i64::from_le_bytes(take(from)?);
        let a = u64::from_le_bytes(take(from)?);
        let b = u64::from_le_bytes(take(from)?);
        let mut text = || {
            let size = u32::from_le_bytes(take(from)?) as usize;
            let (text, left) = from.split_at_checked(size)?;
            *from = left;
            Some(String::from_utf8_lossy(text).into_owned())
        };
        let (path, text) = (text()?, text()?);
        Some(Self {
            path,
            mode,
            user,
            group,
            changed: (seconds, rest),
            what: match kind {
                0 => Piece::Directory,
                1 => Piece::File(a, b),
                2 => Piece::Link(text),
                3 => Piece::Name(text),
                4 => Piece::Fifo,
                5 => Piece::Device(Device::of(1, a as u32)?),
                6 => Piece::Gone,
                7 => Piece::Empty,
                _ => return None,
            },
        })
    }
}

fn take<const N: usize>(from: &mut &[u8]) -> Option<[u8; N]> {
    let (first, rest) = from.split_first_chunk::<N>()?;
    *from = rest;
    Some(*first)
}

/// Makes a pack.
pub struct Writer {
    to: BufWriter<File>,
    at: u64,
    items: Vec<Item>,
}

impl Writer {
    pub fn new(path: &Path) -> std::io::Result<Self> {
        let mut to = BufWriter::with_capacity(1 << 20, File::create(path)?);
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

    pub fn add(&mut self, item: Item) {
        self.items.push(item);
    }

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

/// Makes a pack at `target` with what there is in a tar.
pub fn pack(tar: impl Read, target: &Path) -> std::io::Result<()> {
    let mut writer = Writer::new(target)?;
    let mut archive = tar::Archive::new(tar);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let Some(mut item) = Item::of(&entry)? else {
            continue;
        };
        if let Piece::File(at, size) = &mut item.what {
            *at = writer.contents(&mut entry, *size)?;
        }
        writer.add(item);
    }
    writer.finish()
}

/// Puts a pack in the memory of all the processes, and returns its list and all of it.
pub fn open(path: &Path) -> Result<(Vec<Item>, &'static [u8]), String> {
    const READ_AND_RUN: u32 = 0xa000_0000;
    let bad = |what: &str| format!("{}: {what}", path.display());
    let file = OpenOptions::new()
        .access_mode(READ_AND_RUN)
        .open(path)
        .map_err(|e| bad(&e.to_string()))?;
    let all = shared::add_section(&file).map_err(|e| bad(&e))?;
    let items = list(all).ok_or_else(|| bad("not a layer, or damaged"))?;
    Ok((items, all))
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

fn list(all: &[u8]) -> Option<Vec<Item>> {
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

fn items(mut list: &[u8]) -> Option<Vec<Item>> {
    let mut items = Vec::new();
    while !list.is_empty() {
        items.push(Item::read(&mut list)?);
    }
    Some(items)
}

/// The files of a container, before it starts.
pub struct Setup<'a>(pub(crate) &'a mut Kernel);

/// The layers of this container: their files, and where they are in the store.
static LAYERS: Mutex<Vec<(PathBuf, Range<u64>)>> = Mutex::new(Vec::new());

fn layers() -> MutexGuard<'static, Vec<(PathBuf, Range<u64>)>> {
    LAYERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The files with code for a layer that this Windows and this silobox can use, and the start of
/// the name of a new one. Takes away those of other versions of silobox.
fn codes_of(layer: &Path) -> (Vec<PathBuf>, String) {
    let name = layer.file_name().unwrap_or_default().to_string_lossy();
    let start = format!("{name}.code-{}-", Codes::mark());
    let folder = layer.parent().unwrap_or(Path::new("."));
    let mut out: Vec<_> = std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .inspect(|e| {
            let found = e.file_name().to_string_lossy().into_owned();
            let mark = found.strip_prefix(&format!("{name}.code-"));
            if mark.is_some_and(Codes::is_other) {
                let _ = std::fs::remove_file(e.path());
            }
        })
        .filter(|e| e.file_name().to_string_lossy().starts_with(&start))
        .map(|e| e.path())
        .filter(|p| p.extension().is_none_or(|e| e != "new"))
        .collect();
    out.sort();
    (out, start)
}

/// Leaves the code that has been changed for this container, for the next ones not to do it
/// again. It does not matter if it cannot be done.
pub fn save_codes() {
    for (layer, range) in layers().iter() {
        let (old, start) = codes_of(layer);
        let folder = layer.parent().unwrap_or(Path::new("."));
        let time = std::time::UNIX_EPOCH.elapsed().map_or(0, |t| t.as_nanos());
        let partial = folder.join(format!("{start}{time:x}.new"));
        match shared::kernel(|k| k.codes.save(range.clone(), &partial)) {
            Ok(true) => {
                if std::fs::rename(&partial, partial.with_extension("")).is_ok() {
                    // The new one has them all. Those that others are using stay for now.
                    for old in old {
                        let _ = std::fs::remove_file(old);
                    }
                }
            }
            Ok(false) => {}
            Err(_) => {
                let _ = std::fs::remove_file(&partial);
            }
        }
    }
}

/// What each layer has, and the address where it starts.
pub fn lists() -> Vec<(Vec<Item>, u64)> {
    let all = layers();
    let lists = all.iter().filter_map(|(_, range)| {
        let start = STORE + range.start as usize;
        let size = (range.end - range.start) as usize;
        // SAFETY: the layer is there until the process ends, and does not change.
        let all = unsafe { std::slice::from_raw_parts(start as *const u8, size) };
        Some((list(all)?, start as u64))
    });
    lists.collect()
}

impl Setup<'_> {
    /// The files in a tar, over the ones there are.
    pub fn add_tar(&mut self, tar: impl Read) -> std::io::Result<()> {
        self.0.tree.add_tar(tar)
    }

    /// The files in a pack, over the ones there are.
    pub fn add_layer(&mut self, path: &Path) -> Result<(), String> {
        let all = self.add_pack(path)?;
        let start = (all.as_ptr() as usize - STORE) as u64;
        for file in codes_of(path).0 {
            // A damaged one is of no use, and that is all.
            let _ = self.0.codes.load(start, &file);
        }
        let layer = (path.to_owned(), start..start + all.len() as u64);
        shared::privately(|| layers().push((layer.0.as_path().to_owned(), layer.1)));
        Ok(())
    }

    /// What this same container had changed when it ended, over all its layers.
    pub fn add_changes(&mut self, path: &Path) -> Result<(), String> {
        self.add_pack(path).map(drop)
    }

    fn add_pack(&mut self, path: &Path) -> Result<&'static [u8], String> {
        let bad = |what: &str| format!("{}: {what}", path.display());
        let (items, all) = open(path)?;
        for item in items {
            let data = match item.what {
                Piece::File(at, size) => {
                    let end = at.checked_add(size).ok_or_else(|| bad("damaged"))?;
                    let bytes = all.get(at as usize..end as usize);
                    Data::fixed(bytes.ok_or_else(|| bad("damaged"))?)
                }
                _ => Data::default(),
            };
            let name = item.path.clone();
            match self.0.tree.apply(item, data) {
                // Another name for something that is not there: nothing to be done.
                Ok(()) | Err(Errno::NOENT) => {}
                Err(e) => return Err(bad(&format!("{name}: {e:?}"))),
            }
        }
        Ok(all)
    }

    /// What every container has: `/dev`, `/proc`, and who it is. `hosts` are more names, with
    /// their addresses.
    pub fn add_system(&mut self, name: &str, hosts: &[(String, String)]) -> Result<(), String> {
        self.0.tree.add_devices()?;
        self.0.tree.add_proc()?;
        name.clone_into(&mut self.0.net.name);
        crate::add_host_files(&mut self.0.tree, self.0.net.own(), name, hosts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_is_read() {
        let item = |path: &str, what| Item {
            path: path.into(),
            mode: 0o755,
            user: 3,
            group: 4,
            changed: (-5, 6),
            what,
        };
        let all = [
            item("a", Piece::Directory),
            item("a/ñ", Piece::File(4096, 70_000)),
            item("l", Piece::Link("a/b".into())),
            item("n", Piece::Name("a/ñ".into())),
            item("d", Piece::Device(Device::Zero)),
            item("g", Piece::Gone),
        ];
        let mut bytes = Vec::new();
        for item in &all {
            item.write(&mut bytes);
        }
        let mut left = &bytes[..];
        for item in &all {
            assert_eq!(Item::read(&mut left).as_ref(), Some(item));
        }
        assert!(left.is_empty());
        assert_eq!(Item::read(&mut &bytes[..20]), None);
    }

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
        pack(&tar[..], &path).unwrap();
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
