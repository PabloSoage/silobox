//! The files of an image, looked at and added to without running anything in it.

use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::account::{MOST, account};
use crate::below::{Below, below, direct};
use crate::item::{IN_TAR, Item, Notes, Piece};
use crate::store::{Pack, Part, Writer};
use crate::text::encode;

/// The places of the files in all the layers are one after another: this is the size of each.
const LAYER: u32 = 44;

/// The mode of the directories made on the way to something.
const DIRECTORY: u32 = 0o755;

/// Whose something is, its permissions, and when it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    /// User and group.
    pub owner: (u32, u32),
    /// Permissions.
    pub mode: u32,
    /// Seconds since 1970, and nanoseconds.
    pub changed: (i64, u32),
    /// What it says besides.
    pub extra: Notes,
}

/// What there is at a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A directory.
    Directory,
    /// A file, with its size.
    File(u64),
    /// Where it leads.
    Link(String),
    /// Something that is not kept as a file.
    Other,
}

/// What has happened to a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// It was not there.
    New,
    /// It is not as it was.
    Changed,
    /// It is not there any more.
    Gone,
}

/// All that some layers have.
pub struct Image {
    below: Below,
    packs: Vec<Pack>,
}

impl Image {
    /// Looks at some packs, the nearest first.
    pub fn open(layers: &[PathBuf]) -> Result<Self, String> {
        let mut packs = Vec::new();
        let mut lists = Vec::new();
        for path in layers.iter().rev() {
            let (list, pack) = Pack::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
            lists.push((list, (packs.len() as u64) << LAYER));
            packs.push(pack);
        }
        Ok(Self {
            below: below(lists),
            packs,
        })
    }

    /// The path that something really has, going through all the links, also the last one.
    /// Nothing if it is not there. The root is an empty path.
    pub fn find(&self, path: &str) -> Option<String> {
        let mut path = path.to_owned();
        for _ in 0..40 {
            let at = direct(&self.below, &path);
            if at.is_empty() {
                return Some(at);
            }
            let Some(item) = self.below.get(&at) else {
                return self.is_implied(&at).then_some(at);
            };
            let Piece::Link(to) = &item.what else {
                return Some(at);
            };
            path = if to.starts_with('/') {
                to.clone()
            } else {
                format!("{}/{to}", above(&at))
            };
        }
        None
    }

    /// Whether there is something in a directory that no layer has an entry for.
    fn is_implied(&self, path: &str) -> bool {
        let start = format!("{path}/");
        let first = self.below.range(start.clone()..).next();
        first.is_some_and(|(at, _)| at.starts_with(&start))
    }

    /// What there is at a path, without following it if it is a link.
    pub fn at(&self, path: &str) -> Option<(Kind, Tag)> {
        let path = direct(&self.below, path);
        let item = self.below.get(&path);
        if path.is_empty() || item.is_none() && self.is_implied(&path) {
            let tag = Tag {
                owner: (0, 0),
                mode: DIRECTORY,
                changed: (0, 0),
                extra: None,
            };
            return Some((Kind::Directory, tag));
        }
        item.map(seen)
    }

    /// The names in a directory, in order.
    pub fn names(&self, path: &str) -> Vec<String> {
        let path = direct(&self.below, path);
        let start = if path.is_empty() {
            path
        } else {
            format!("{path}/")
        };
        let inside = self.below.range(start.clone()..);
        let mut names: Vec<_> = inside
            .map_while(|(p, _)| p.strip_prefix(&start))
            // Some layers have no entry for the directory of a file.
            .map(|rest| rest.split('/').next().unwrap_or(rest).to_owned())
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// The contents of a file.
    pub fn read(&self, path: &str) -> std::io::Result<Part> {
        let missing = || std::io::Error::from(std::io::ErrorKind::NotFound);
        let path = self.find(path).ok_or_else(missing)?;
        let Some(Piece::File(at, size)) = self.below.get(&path).map(|i| &i.what) else {
            return Err(missing());
        };
        let pack = self.packs.get((at >> LAYER) as usize);
        let pack = pack.ok_or_else(missing)?;
        pack.part(at & ((1 << LAYER) - 1), *size)
    }

    /// Writes all that there is as a tar.
    pub fn write_tar(&self, to: impl Write) -> std::io::Result<()> {
        self.write_part("", "", to)
    }

    /// The same with only what there is at a path, called `name` in the tar. Without one, only
    /// what is inside.
    pub fn write_part(&self, path: &str, name: &str, to: impl Write) -> std::io::Result<()> {
        let mut tar = tar::Builder::new(to);
        // Of all the files, those that are another name of one say so.
        let is_whole = path.is_empty() && name.is_empty();
        let mut written = HashMap::new();
        for (at, item) in &self.below {
            let rest = match path {
                "" => at,
                _ => match at.strip_prefix(path) {
                    Some(rest) if rest.is_empty() || rest.starts_with('/') => rest,
                    _ => continue,
                },
            };
            let place = format!("{name}{rest}");
            let place = place.trim_start_matches('/');
            if place.is_empty() {
                continue;
            }
            let mut item = item.clone();
            item.path = place.into();
            if is_whole && let Piece::File(at, 1..) = item.what {
                let same = (at, item.mode, item.user, item.group);
                match written.entry(same) {
                    Entry::Occupied(first) => item.what = Piece::Name(String::clone(first.get())),
                    Entry::Vacant(free) => drop(free.insert(item.path.clone())),
                }
            }
            write_item(&mut tar, &item, |at, size| {
                let pack = self.packs.get((at >> LAYER) as usize);
                let pack = pack.ok_or(std::io::ErrorKind::NotFound)?;
                pack.part(at & ((1 << LAYER) - 1), size)
            })?;
        }
        tar.into_inner()?.flush()
    }

    /// What a pack changes here: each path, in order.
    pub fn changes(&self, path: &Path) -> std::io::Result<Vec<(Change, String)>> {
        let (items, _) = Pack::open(path)?;
        let all = items.into_iter().map(|item| {
            let at = direct(&self.below, &item.path);
            let change = match item.what {
                Piece::Gone => Change::Gone,
                _ if self.below.contains_key(&at) => Change::Changed,
                _ => Change::New,
            };
            (change, item.path)
        });
        let mut all: Vec<_> = all.collect();
        all.sort_by(|a, b| a.1.cmp(&b.1));
        Ok(all)
    }

    /// The user and group that `USER` or `USER:GROUP` means here.
    pub fn owner(&self, who: &str) -> Result<(u32, u32), String> {
        let text = |path: &str| {
            let mut text = Vec::new();
            if let Ok(file) = self.read(path) {
                let _ = file.take(MOST).read_to_end(&mut text);
            }
            String::from_utf8_lossy(&text).into_owned()
        };
        // Only by number, the group is the same: there may be nobody to ask.
        if let Ok(number) = who.parse() {
            return Ok((number, number));
        }
        account(&text("etc/passwd"), &text("etc/group"), who).map(|a| a.user)
    }
}

fn seen(item: &Item) -> (Kind, Tag) {
    let kind = match &item.what {
        Piece::Directory => Kind::Directory,
        Piece::File(_, size) => Kind::File(*size),
        Piece::Link(to) => Kind::Link(to.clone()),
        _ => Kind::Other,
    };
    let tag = Tag {
        owner: (item.user, item.group),
        mode: item.mode,
        changed: item.changed,
        extra: item.extra.clone(),
    };
    (kind, tag)
}

fn above(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(above, _)| above)
}

/// A new layer over an image.
pub struct Layer {
    /// All there is, with what this layer has.
    pub image: Image,
    writer: Writer,
}

impl Layer {
    /// Starts one, that will be a pack at `path`.
    pub fn new(image: Image, path: &Path) -> std::io::Result<Self> {
        Ok(Self {
            image,
            writer: Writer::create(path)?,
        })
    }

    /// Has all that a pack does to the image, that already counts with it.
    pub fn repeat(&mut self, pack: &Path) -> std::io::Result<()> {
        let (items, pack) = Pack::open(pack)?;
        for item in items {
            match item.what {
                Piece::File(at, size) => self.writer.put(item, &mut pack.part(at, size)?)?,
                _ => self.writer.put(item, &mut std::io::empty())?,
            };
        }
        Ok(())
    }

    fn add(
        &mut self,
        path: String,
        tag: Tag,
        what: Piece,
        from: &mut impl Read,
    ) -> Result<(), String> {
        let item = Item {
            path: path.clone(),
            mode: tag.mode,
            user: tag.owner.0,
            group: tag.owner.1,
            changed: tag.changed,
            what,
            extra: tag.extra,
        };
        let item = self.writer.put(item, from);
        let item = item.map_err(|e| format!("/{path}: {e}"))?;
        self.image.below.insert(path, item);
        Ok(())
    }

    /// Makes a directory, and those above it, if they are not there. Returns its real path.
    pub fn directory(&mut self, path: &str, tag: Tag) -> Result<String, String> {
        let mut at = String::new();
        let parts: Vec<_> = path
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        for (i, part) in parts.iter().enumerate() {
            let next = direct(&self.image.below, &format!("{at}/{part}"));
            if let Some(found) = self.image.find(&next)
                && let Some((kind, _)) = self.image.at(&found)
            {
                if kind != Kind::Directory {
                    return Err(format!("/{found} is not a directory"));
                }
                at = found;
                continue;
            }
            if self.image.at(&next).is_some() {
                return Err(format!("/{next} leads nowhere"));
            }
            let mut own = tag.clone();
            if i + 1 < parts.len() {
                (own.mode, own.extra) = (DIRECTORY, None);
            }
            self.add(next.clone(), own, Piece::Directory, &mut std::io::empty())?;
            at = next;
        }
        Ok(at)
    }

    /// Where to put something that is not a directory. What there is there goes away, unless it
    /// is a directory.
    fn place(&mut self, path: &str, tag: &Tag) -> Result<String, String> {
        let path = path.trim_end_matches('/');
        let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
        let above = Tag {
            mode: DIRECTORY,
            extra: None,
            ..*tag
        };
        let folder = self.directory(folder, above)?;
        let path = if folder.is_empty() {
            name.to_owned()
        } else {
            format!("{folder}/{name}")
        };
        match self.image.at(&path) {
            Some((Kind::Directory, _)) => Err(format!("/{path} is a directory")),
            _ => Ok(path),
        }
    }

    /// Puts a file.
    pub fn file(
        &mut self,
        path: &str,
        tag: Tag,
        size: u64,
        from: &mut impl Read,
    ) -> Result<(), String> {
        let path = self.place(path, &tag)?;
        self.add(path, tag, Piece::File(0, size), from)
    }

    /// Puts a link.
    pub fn link(&mut self, path: &str, tag: Tag, to: String) -> Result<(), String> {
        let path = self.place(path, &tag)?;
        self.add(path, tag, Piece::Link(to), &mut std::io::empty())
    }

    /// Puts in a directory what a tar has. With `owner`, all of it is of that one.
    pub fn archive(
        &mut self,
        target: &str,
        owner: Option<(u32, u32)>,
        tar: impl Read,
    ) -> Result<(), String> {
        let bad = |e: std::io::Error| format!("in the archive: {e}");
        let mut archive = tar::Archive::new(tar);
        for entry in archive.entries().map_err(bad)? {
            let mut entry = entry.map_err(bad)?;
            let path = crate::text::decode(&entry.path_bytes());
            let Some(item) = Item::of(&mut entry).map_err(bad)? else {
                continue;
            };
            let tag = Tag {
                owner: owner.unwrap_or((item.user, item.group)),
                mode: item.mode,
                changed: item.changed,
                extra: item.extra,
            };
            let path = format!("{target}/{}", path.trim_end_matches('/'));
            match item.what {
                Piece::Directory => drop(self.directory(&path, tag)?),
                Piece::File(_, size) => self.file(&path, tag, size, &mut entry)?,
                Piece::Link(to) => self.link(&path, tag, to)?,
                Piece::Name(of) => {
                    let of = direct(&self.image.below, &format!("{target}/{of}"));
                    let path = self.place(&path, &tag)?;
                    self.add(path, tag, Piece::Name(of), &mut std::io::empty())?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Ends it.
    pub fn finish(self) -> std::io::Result<()> {
        self.writer.finish()
    }
}

/// Adds something to a tar with its name, which may be any bytes.
fn append(
    tar: &mut tar::Builder<impl Write>,
    header: &mut tar::Header,
    path: &str,
    contents: impl Read,
) -> std::io::Result<()> {
    let bytes = encode(path);
    if let Cow::Borrowed(_) = bytes {
        return tar.append_data(header, path, contents);
    }
    append_long(tar, b'L', &bytes)?;
    header.set_path("name")?;
    header.set_cksum();
    tar.append(header, contents)
}

/// The name of the next thing, or what it leads to, as GNU tar writes the long ones.
fn append_long(tar: &mut tar::Builder<impl Write>, kind: u8, bytes: &[u8]) -> std::io::Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_path("././@LongLink")?;
    header.set_entry_type(tar::EntryType::new(kind));
    header.set_mode(0o644);
    header.set_size(bytes.len() as u64 + 1);
    header.set_cksum();
    tar.append(&header, bytes.chain(&[0][..]))
}

/// Writes something in a tar. `contents` gives those of a file, by where they are and their size.
fn write_item<R: Read>(
    tar: &mut tar::Builder<impl Write>,
    item: &Item,
    contents: impl FnOnce(u64, u64) -> std::io::Result<R>,
) -> std::io::Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_mode(item.mode);
    header.set_uid(item.user.into());
    header.set_gid(item.group.into());
    header.set_mtime(item.changed.0.max(0).cast_unsigned());
    header.set_size(0);
    let (above, name) = item.path.rsplit_once('/').unwrap_or(("", &item.path));
    let start = if above.is_empty() {
        String::new()
    } else {
        format!("{above}/")
    };
    if let Some(extra) = &item.extra {
        let names: Vec<_> = extra.keys().map(|n| format!("{IN_TAR}{n}")).collect();
        let all = names.iter().map(String::as_str);
        tar.append_pax_extensions(all.zip(extra.values().map(Vec::as_slice)))?;
    }
    match &item.what {
        Piece::File(at, size) => {
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(*size);
            append(tar, &mut header, &item.path, contents(*at, *size)?)?;
        }
        Piece::Link(of) | Piece::Name(of) => {
            header.set_entry_type(if matches!(item.what, Piece::Link(_)) {
                tar::EntryType::Symlink
            } else {
                tar::EntryType::Link
            });
            let of = encode(of);
            match std::str::from_utf8(&of) {
                Ok(of) if header.set_link_name(of).is_ok() => {}
                _ => append_long(tar, b'K', &of)?,
            }
            append(tar, &mut header, &item.path, &[][..])?;
        }
        Piece::Gone => {
            header.set_entry_type(tar::EntryType::Regular);
            append(tar, &mut header, &format!("{start}.wh.{name}"), &[][..])?;
        }
        Piece::Empty => {
            header.set_entry_type(tar::EntryType::Regular);
            let mark = format!("{}/.wh..wh..opq", item.path);
            append(tar, &mut header, &mark, &[][..])?;
        }
        Piece::Directory => {
            header.set_entry_type(tar::EntryType::Directory);
            append(tar, &mut header, &format!("{}/", item.path), &[][..])?;
        }
        Piece::Fifo => {
            header.set_entry_type(tar::EntryType::Fifo);
            append(tar, &mut header, &item.path, &[][..])?;
        }
        Piece::Device(device) => {
            let (major, minor) = device.numbers();
            header.set_entry_type(tar::EntryType::Char);
            header.set_device_major(major)?;
            header.set_device_minor(minor)?;
            append(tar, &mut header, &item.path, &[][..])?;
        }
    }
    Ok(())
}

/// Writes what a pack has as the tar of a layer.
pub fn unpack(path: &Path, to: impl Write) -> std::io::Result<()> {
    let (items, pack) = Pack::open(path)?;
    let mut tar = tar::Builder::new(to);
    for item in items {
        write_item(&mut tar, &item, |at, size| pack.part(at, size))?;
    }
    tar.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG: Tag = Tag {
        owner: (5, 6),
        mode: 0o640,
        changed: (1_000, 0),
        extra: None,
    };

    #[test]
    fn a_layer_goes_over_an_image_and_to_a_tar() {
        let folder = std::env::temp_dir().join(format!("silobox-image-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let [one, two, back] = ["one", "two", "back"].map(|n| folder.join(n));
        let mut base = Layer::new(Image::open(&[]).unwrap(), &one).unwrap();
        base.directory("/usr/bin", TAG).unwrap();
        base.link("/bin", TAG, "usr/bin".into()).unwrap();
        let passwd = b"root:x:0:0::/:\nme:x:7:8::/home:\n";
        base.file("/etc/passwd", TAG, passwd.len() as u64, &mut &passwd[..])
            .unwrap();
        base.finish().unwrap();

        let image = Image::open(std::slice::from_ref(&one)).unwrap();
        assert_eq!(image.owner("me").unwrap(), (7, 8));
        assert_eq!(image.owner("9").unwrap(), (9, 9));
        assert!(image.owner("nobody").is_err());
        assert_eq!(image.names(""), ["bin", "etc", "usr"]);
        let mut layer = Layer::new(image, &two).unwrap();
        let long = format!("/bin/{}", "x".repeat(150));
        layer.file(&long, TAG, 3, &mut &b"abc"[..]).unwrap();
        assert!(layer.file("/usr", TAG, 0, &mut &b""[..]).is_err());
        assert!(layer.directory("/etc/passwd/x", TAG).is_err());
        // Names that are not text, and one that leads far.
        let raw = crate::text::decode(b"/etc/a\xffb");
        layer.file(&raw, TAG, 1, &mut &b"r"[..]).unwrap();
        let ends = [crate::text::decode(b"to\xfe"), "y/".repeat(80)];
        for (name, to) in ["/l0", "/l1"].iter().zip(&ends) {
            layer.link(name, TAG, to.clone()).unwrap();
        }
        // One that gives rights.
        let mut extra = std::collections::BTreeMap::new();
        extra.insert(crate::RIGHTS.to_owned(), vec![1, 0, 0, 2, 0, b'=', 7]);
        extra.insert("user.mine".to_owned(), Vec::new());
        let given = Tag {
            extra: Some(Box::new(extra)),
            ..TAG
        };
        let more = "/new/ping";
        layer.file(more, given.clone(), 1, &mut &b"p"[..]).unwrap();
        layer.finish().unwrap();

        // Through a tar and back, it is the same.
        let mut tar = Vec::new();
        unpack(&two, &mut tar).unwrap();
        crate::pack(&tar[..], &back).unwrap();
        for last in [&two, &back] {
            let image = Image::open(&[one.clone(), last.clone()]).unwrap();
            assert_eq!(image.at("new/ping").unwrap().1.extra, given.extra);
            assert_eq!(image.at("new").unwrap().1.extra, None);
            let image = Image::open(&[last.clone(), one.clone()]).unwrap();
            let real = long.replace("/bin", "usr/bin");
            assert_eq!(image.find(&long).as_ref(), Some(&real));
            assert_eq!(image.at(&real), Some((Kind::File(3), TAG)));
            assert_eq!(image.at(&raw[1..]), Some((Kind::File(1), TAG)));
            for (name, to) in ["l0", "l1"].iter().zip(&ends) {
                assert_eq!(image.at(name), Some((Kind::Link(to.clone()), TAG)));
            }
            let mut text = String::new();
            image
                .read(&long)
                .unwrap()
                .read_to_string(&mut text)
                .unwrap();
            assert_eq!(text, "abc");
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
