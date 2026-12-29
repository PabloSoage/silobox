//! File systems of `squashfs`, version 4, which are only one file: reads them into a tar, and makes them
//! from one. They are what the images of Apptainer have in them.
//!
//! What is read may be from anybody: nothing that it says is believed without looking.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::thread;

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use tar::{EntryType, Header};

const MAGIC: u32 = 0x7371_7368;
/// The most that a block of what tells of files has.
const META: usize = 8192;
/// In the size of a block of those, and of one of a file, that it is not compressed.
const META_PLAIN: u16 = 1 << 15;
const PLAIN: u32 = 1 << 24;
const NOTHING: u32 = u32::MAX;
/// What is not there, among the tables.
const NOWHERE: u64 = u64::MAX;
/// The blocks of the ones made here.
const BLOCK: usize = 128 << 10;
/// Deeper than any path that Linux takes.
const DEEPEST: usize = 2048;

fn bad(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("squashfs: {why}"))
}

fn u16_at(from: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([from[at], from[at + 1]])
}

fn u32_at(from: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(std::array::from_fn(|i| from[at + i]))
}

fn u64_at(from: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(std::array::from_fn(|i| from[at + i]))
}

/// How it is compressed.
#[derive(Clone, Copy)]
enum Method {
    Zlib,
    Xz,
    Zstd,
}

impl Method {
    /// What `data` has, which is not more than `most`.
    fn open(self, data: &[u8], most: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let limit = most as u64 + 1;
        match self {
            Self::Zlib => ZlibDecoder::new(data).take(limit).read_to_end(&mut out)?,
            Self::Xz => {
                let from = lzma_rust2::XzReader::new(data, false);
                from.take(limit).read_to_end(&mut out)?
            }
            Self::Zstd => {
                let from = ruzstd::decoding::StreamingDecoder::new(data);
                let from = from.map_err(|e| bad(&e.to_string()))?;
                from.take(limit).read_to_end(&mut out)?
            }
        };
        if out.len() > most {
            return Err(bad("a block is larger than it can be"));
        }
        Ok(out)
    }
}

/// Where something is among the blocks that tell of files.
#[derive(Clone, Copy)]
struct Place {
    block: u64,
    at: usize,
}

/// One that is read.
pub struct Squash<F> {
    file: F,
    start: u64,
    size: u64,
    block: usize,
    method: Method,
    inodes: u64,
    folders: u64,
    root: u64,
    users: Vec<u32>,
    /// The blocks with the ends of several files: where each is, and its size.
    ends: Vec<(u64, u32)>,
    /// What has been opened: the block, and where the next one is.
    known: HashMap<u64, (Vec<u8>, u64)>,
    /// The last one with ends.
    last: Option<(u32, Vec<u8>)>,
}

/// What a file is.
struct Inode {
    kind: u16,
    mode: u16,
    user: u32,
    group: u32,
    time: u32,
    number: u32,
    links: u32,
    what: What,
}

enum What {
    /// Where its list is, and its size.
    Folder(Place, usize),
    /// Where it starts, its size, the end that is with others, and where the sizes of its blocks are.
    File(u64, u64, u32, usize, Place),
    Link(Vec<u8>),
    Device(u32),
    Other,
}

impl<F: Read + Seek> Squash<F> {
    /// The one that takes `size` bytes of a file from `start` on.
    pub fn open(file: F, start: u64, size: u64) -> io::Result<Self> {
        let mut out = Self {
            file,
            start,
            size,
            block: 0,
            method: Method::Zlib,
            inodes: 0,
            folders: 0,
            root: 0,
            users: Vec::new(),
            ends: Vec::new(),
            known: HashMap::new(),
            last: None,
        };
        let head = out.part(0, 96)?;
        if u32_at(&head, 0) != MAGIC || u16_at(&head, 28) != 4 {
            return Err(bad("it is not one of version 4"));
        }
        out.block = u32_at(&head, 12) as usize;
        if !out.block.is_power_of_two() || !(4096..=1 << 20).contains(&out.block) {
            return Err(bad("the size of its blocks"));
        }
        out.method = match u16_at(&head, 20) {
            1 => Method::Zlib,
            4 => Method::Xz,
            6 => Method::Zstd,
            other => {
                return Err(bad(&format!(
                    "compressed in a way that is not known: {other}"
                )));
            }
        };
        out.root = u64_at(&head, 32);
        out.inodes = u64_at(&head, 64);
        out.folders = u64_at(&head, 72);
        let (users, ends) = (u16_at(&head, 26).into(), u32_at(&head, 16) as usize);
        let table = out.table(u64_at(&head, 48), users, 4)?;
        out.users = table
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .collect();
        let table = out.table(u64_at(&head, 80), ends, 16)?;
        let ends = table.as_chunks::<16>().0.iter();
        out.ends = ends.map(|c| (u64_at(c, 0), u32_at(c, 8))).collect();
        Ok(out)
    }

    fn part(&mut self, at: u64, size: usize) -> io::Result<Vec<u8>> {
        let end = at.checked_add(size as u64);
        if end.is_none_or(|end| end > self.size) {
            return Err(bad("it is cut"));
        }
        self.file.seek(SeekFrom::Start(self.start + at))?;
        let mut out = vec![0; size];
        self.file.read_exact(&mut out)?;
        Ok(out)
    }

    /// A list of `count` things of `each` bytes, in blocks that are found in another list.
    fn table(&mut self, at: u64, count: usize, each: usize) -> io::Result<Vec<u8>> {
        let size = count * each;
        let mut out = Vec::new();
        for i in 0..size.div_ceil(META) {
            let place = at.checked_add(i as u64 * 8).ok_or_else(|| bad("a table"))?;
            let block = u64_at(&self.part(place, 8)?, 0);
            let left = (size - out.len()).min(META);
            out.extend(self.read(&mut Place { block, at: 0 }, left)?);
        }
        Ok(out)
    }

    /// Reads what tells of files, and leaves the place after it.
    fn read(&mut self, place: &mut Place, size: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(size.min(META));
        while out.len() < size {
            if !self.known.contains_key(&place.block) {
                let head = u16_at(&self.part(place.block, 2)?, 0);
                let length = usize::from(head & !META_PLAIN);
                if length > META {
                    return Err(bad("a block is larger than it can be"));
                }
                let data = self.part(place.block + 2, length)?;
                let data = if head & META_PLAIN == 0 {
                    self.method.open(&data, META)?
                } else {
                    data
                };
                if data.is_empty() {
                    return Err(bad("an empty block"));
                }
                if self.known.len() > 1024 {
                    self.known.clear();
                }
                let next = place.block + 2 + length as u64;
                self.known.insert(place.block, (data, next));
            }
            let (data, next) = &self.known[&place.block];
            let there = data.get(place.at..).ok_or_else(|| bad("a place"))?;
            let taken = there.len().min(size - out.len());
            out.extend_from_slice(&there[..taken]);
            place.at += taken;
            if place.at >= data.len() {
                let left = place.at - data.len();
                (place.block, place.at) = (*next, left);
            }
        }
        Ok(out)
    }

    fn inode(&mut self, reference: u64) -> io::Result<Inode> {
        let block = self.inodes.checked_add(reference >> 16);
        let mut place = Place {
            block: block.ok_or_else(|| bad("a file"))?,
            at: (reference & 0xffff) as usize,
        };
        let head = self.read(&mut place, 16)?;
        let user = |index: u16| self.users.get(usize::from(index)).copied();
        let (user, group) = (user(u16_at(&head, 4)), user(u16_at(&head, 6)));
        let mut out = Inode {
            kind: u16_at(&head, 0),
            mode: u16_at(&head, 2) & 0o7777,
            user: user.ok_or_else(|| bad("an owner"))?,
            group: group.ok_or_else(|| bad("an owner"))?,
            time: u32_at(&head, 8),
            number: u32_at(&head, 12),
            links: 1,
            what: What::Other,
        };
        let folders = self.folders;
        let folder = |block: u32, at: u16, size: u32| {
            let block = folders.checked_add(block.into());
            let block = block.ok_or_else(|| bad("a folder"))?;
            let place = Place {
                block,
                at: at.into(),
            };
            // Three more than what there is, always.
            Ok::<_, io::Error>(What::Folder(place, (size as usize).saturating_sub(3)))
        };
        out.what = match out.kind {
            1 => {
                let r = self.read(&mut place, 16)?;
                folder(u32_at(&r, 0), u16_at(&r, 10), u16_at(&r, 8).into())?
            }
            8 => {
                let r = self.read(&mut place, 24)?;
                folder(u32_at(&r, 8), u16_at(&r, 18), u32_at(&r, 4))?
            }
            2 => {
                let r = self.read(&mut place, 16)?;
                let (start, size) = (u32_at(&r, 0).into(), u32_at(&r, 12).into());
                What::File(start, size, u32_at(&r, 4), u32_at(&r, 8) as usize, place)
            }
            9 => {
                let r = self.read(&mut place, 40)?;
                out.links = u32_at(&r, 24);
                let (start, size) = (u64_at(&r, 0), u64_at(&r, 8));
                What::File(start, size, u32_at(&r, 28), u32_at(&r, 32) as usize, place)
            }
            3 | 10 => {
                let r = self.read(&mut place, 8)?;
                let size = u32_at(&r, 4) as usize;
                if size > 65536 {
                    return Err(bad("a link"));
                }
                What::Link(self.read(&mut place, size)?)
            }
            4 | 5 | 11 | 12 => What::Device(u32_at(&self.read(&mut place, 8)?, 4)),
            6 | 7 | 13 | 14 => What::Other,
            _ => return Err(bad("a kind of file that is not known")),
        };
        Ok(out)
    }

    /// What there is in a folder: names, and where each file is.
    fn list(&mut self, mut place: Place, size: usize) -> io::Result<Vec<(Vec<u8>, u64)>> {
        let mut out = Vec::new();
        let mut left = size;
        let mut take = |this: &mut Self, size: usize| {
            left = left.checked_sub(size).ok_or_else(|| bad("a folder"))?;
            Ok::<_, io::Error>((this.read(&mut place, size)?, left))
        };
        if size == 0 {
            return Ok(out);
        }
        loop {
            let (head, _) = take(self, 12)?;
            let (count, block) = (u32_at(&head, 0), u64::from(u32_at(&head, 4)));
            if count >= 256 {
                return Err(bad("a folder"));
            }
            let mut left = 0;
            for _ in 0..=count {
                let (entry, _) = take(self, 8)?;
                let at = u64::from(u16_at(&entry, 0));
                let name;
                (name, left) = take(self, usize::from(u16_at(&entry, 6)) + 1)?;
                if matches!(name[..], [b'.'] | [b'.', b'.'])
                    || name.iter().any(|b| matches!(b, 0 | b'/'))
                {
                    return Err(bad("a name that cannot be"));
                }
                out.push((name, block << 16 | at));
            }
            if left == 0 {
                return Ok(out);
            }
        }
    }

    /// The file at a path, without going through links.
    fn find(&mut self, path: &str) -> io::Result<Option<Inode>> {
        let mut inode = self.inode(self.root)?;
        for part in path.split('/').filter(|p| !p.is_empty()) {
            let What::Folder(place, size) = inode.what else {
                return Ok(None);
            };
            let list = self.list(place, size)?;
            let Some((_, next)) = list.iter().find(|(name, _)| name == part.as_bytes()) else {
                return Ok(None);
            };
            inode = self.inode(*next)?;
        }
        Ok(Some(inode))
    }

    /// Whether there is something at a path, which goes through no links.
    pub fn has(&mut self, path: &str) -> io::Result<bool> {
        Ok(self.find(path)?.is_some())
    }

    /// The names of what is not in any folder.
    pub fn names(&mut self) -> io::Result<Vec<String>> {
        let What::Folder(place, size) = self.inode(self.root)?.what else {
            return Err(bad("its first folder"));
        };
        let list = self.list(place, size)?;
        let names = list.into_iter().map(|(name, _)| String::from_utf8(name));
        Ok(names.filter_map(Result::ok).collect())
    }

    /// Reads the file at a path, if it is one.
    pub fn open_file(&mut self, path: &str) -> io::Result<Option<impl Read>> {
        let Some(What::File(start, size, end, at, sizes)) = self.find(path)?.map(|i| i.what) else {
            return Ok(None);
        };
        Ok(Some(Contents::new(self, start, size, end, at, sizes)))
    }

    /// What the file at a path has, if it is one and it is not larger than `most`.
    pub fn read_file(&mut self, path: &str, most: u64) -> io::Result<Option<Vec<u8>>> {
        let inode = self.find(path)?;
        let Some(What::File(start, size, end, at, sizes)) = inode.map(|i| i.what) else {
            return Ok(None);
        };
        if size > most {
            return Ok(None);
        }
        let mut out = Vec::new();
        let mut from = Contents::new(self, start, size, end, at, sizes);
        from.read_to_end(&mut out)?;
        Ok(Some(out))
    }

    /// Writes all its files as a tar.
    pub fn write_tar(mut self, to: impl Write) -> io::Result<()> {
        let mut tar = tar::Builder::new(to);
        let mut seen = HashSet::new();
        let mut linked = HashMap::<u32, String>::new();
        let root = self.root;
        let mut left = vec![(String::new(), root, 0)];
        while let Some((path, reference, depth)) = left.pop() {
            let inode = self.inode(reference)?;
            let mut head = Header::new_gnu();
            head.set_mode(inode.mode.into());
            head.set_uid(inode.user.into());
            head.set_gid(inode.group.into());
            head.set_mtime(inode.time.into());
            head.set_size(0);
            match inode.what {
                What::Folder(place, size) => {
                    if depth > DEEPEST || !seen.insert(reference) {
                        return Err(bad("a folder is in itself"));
                    }
                    if !path.is_empty() {
                        head.set_entry_type(EntryType::Directory);
                        tar.append_data(&mut head, format!("{path}/"), io::empty())?;
                    }
                    let above = if path.is_empty() { path } else { path + "/" };
                    for (name, reference) in self.list(place, size)?.into_iter().rev() {
                        let name = String::from_utf8_lossy(&name);
                        left.push((format!("{above}{name}"), reference, depth + 1));
                    }
                }
                What::File(start, size, end, at, sizes) => {
                    if inode.links > 1 {
                        if let Some(first) = linked.get(&inode.number) {
                            head.set_entry_type(EntryType::Link);
                            tar.append_link(&mut head, &path, first)?;
                            continue;
                        }
                        linked.insert(inode.number, path.clone());
                    }
                    head.set_entry_type(EntryType::Regular);
                    head.set_size(size);
                    let from = Contents::new(&mut self, start, size, end, at, sizes);
                    tar.append_data(&mut head, &path, from)?;
                }
                What::Link(target) => {
                    head.set_entry_type(EntryType::Symlink);
                    let target = String::from_utf8_lossy(&target).into_owned();
                    tar.append_link(&mut head, &path, target)?;
                }
                What::Device(number) => {
                    let is_block = matches!(inode.kind, 4 | 11);
                    head.set_entry_type(if is_block {
                        EntryType::Block
                    } else {
                        EntryType::Char
                    });
                    head.set_device_major(number >> 8 & 0xfff)?;
                    head.set_device_minor(number & 0xff | number >> 12 & 0xfff00)?;
                    tar.append_data(&mut head, &path, io::empty())?;
                }
                // Sockets are nothing without who made them.
                What::Other if matches!(inode.kind, 6 | 13) => {
                    head.set_entry_type(EntryType::Fifo);
                    tar.append_data(&mut head, &path, io::empty())?;
                }
                What::Other => {}
            }
        }
        tar.into_inner()?.flush()
    }
}

/// What a file has.
struct Contents<'a, F> {
    from: &'a mut Squash<F>,
    sizes: Place,
    next: u64,
    left: u64,
    end: Option<(u32, usize)>,
    now: Vec<u8>,
    at: usize,
}

impl<'a, F: Read + Seek> Contents<'a, F> {
    fn new(
        from: &'a mut Squash<F>,
        next: u64,
        left: u64,
        end: u32,
        at: usize,
        sizes: Place,
    ) -> Self {
        Self {
            from,
            sizes,
            next,
            left,
            end: (end != NOTHING).then_some((end, at)),
            now: Vec::new(),
            at: 0,
        }
    }

    fn more(&mut self) -> io::Result<()> {
        let block = self.from.block;
        let size = self.left.min(block as u64) as usize;
        if size < block
            && let Some((end, at)) = self.end
        {
            if self
                .from
                .last
                .as_ref()
                .is_none_or(|(number, _)| *number != end)
            {
                let known = self.from.ends.get(end as usize).copied();
                let (place, length) = known.ok_or_else(|| bad("the end of a file"))?;
                let data = self.block(place, length)?;
                self.from.last = Some((end, data));
            }
            let all = self.from.last.as_ref().map_or(&[][..], |(_, data)| data);
            let part = at.checked_add(size).and_then(|to| all.get(at..to));
            self.now = part.ok_or_else(|| bad("the end of a file"))?.to_vec();
        } else {
            let length = u32_at(&self.from.read(&mut self.sizes, 4)?, 0);
            self.now = if length == 0 {
                vec![0; size]
            } else {
                let data = self.block(self.next, length)?;
                self.next += u64::from(length & !PLAIN);
                data
            };
            if self.now.len() != size {
                return Err(bad("a block has another size"));
            }
        }
        self.at = 0;
        self.left -= size as u64;
        Ok(())
    }

    fn block(&mut self, place: u64, length: u32) -> io::Result<Vec<u8>> {
        let size = (length & !PLAIN) as usize;
        if size > self.from.block {
            return Err(bad("a block is larger than it can be"));
        }
        let data = self.from.part(place, size)?;
        if length & PLAIN == 0 {
            return self.from.method.open(&data, self.from.block);
        }
        Ok(data)
    }
}

impl<F: Read + Seek> Read for Contents<'_, F> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        if self.at == self.now.len() {
            if self.left == 0 {
                return Ok(0);
            }
            self.more()?;
        }
        let size = to.len().min(self.now.len() - self.at);
        to[..size].copy_from_slice(&self.now[self.at..self.at + size]);
        self.at += size;
        Ok(size)
    }
}

fn compress(data: &[u8]) -> Option<Vec<u8>> {
    let mut to = ZlibEncoder::new(Vec::new(), Compression::new(6));
    to.write_all(data).ok()?;
    to.finish().ok().filter(|out| out.len() < data.len())
}

/// Blocks that tell of files, being made.
#[derive(Default)]
struct Meta {
    done: Vec<u8>,
    now: Vec<u8>,
}

impl Meta {
    fn place(&self) -> (u32, u16) {
        (self.done.len() as u32, self.now.len() as u16)
    }

    fn put(&mut self, bytes: &[u8]) {
        self.now.extend_from_slice(bytes);
        while self.now.len() >= META {
            let rest = self.now.split_off(META);
            self.end_block();
            self.now = rest;
        }
    }

    fn end_block(&mut self) {
        let block = std::mem::take(&mut self.now);
        if block.is_empty() {
            return;
        }
        let small = compress(&block);
        let mark = if small.is_some() { 0 } else { META_PLAIN };
        let data = small.unwrap_or(block);
        self.done.extend((data.len() as u16 | mark).to_le_bytes());
        self.done.extend(data);
    }

    fn finish(mut self) -> Vec<u8> {
        self.end_block();
        self.done
    }
}

/// A file of one that is being made.
struct Node {
    /// As the simple kinds of it.
    kind: u16,
    mode: u16,
    user: u32,
    group: u32,
    time: u32,
    links: u32,
    inside: BTreeMap<Vec<u8>, usize>,
    target: Vec<u8>,
    device: u32,
    size: u64,
    start: u64,
    sizes: Vec<u32>,
    end: Option<(u32, u32)>,
}

impl Node {
    fn new(kind: u16, mode: u16) -> Self {
        Self {
            kind,
            mode,
            user: 0,
            group: 0,
            time: 0,
            links: 1,
            inside: BTreeMap::new(),
            target: Vec::new(),
            device: 0,
            size: 0,
            start: 0,
            sizes: Vec::new(),
            end: None,
        }
    }
}

/// One that is being made.
pub struct Maker<W> {
    to: W,
    start: u64,
    at: u64,
    nodes: Vec<Node>,
    /// The blocks that are still to be compressed, and whose each is. Those of nobody have ends.
    waiting: Vec<(Option<usize>, Vec<u8>)>,
    ends: Vec<(u64, u32)>,
    end: Vec<u8>,
    ends_started: u32,
}

impl<W: Write + Seek> Maker<W> {
    /// Starts one where the file is now.
    pub fn new(mut to: W) -> io::Result<Self> {
        let start = to.stream_position()?;
        to.write_all(&[0; 96])?;
        Ok(Self {
            to,
            start,
            at: 96,
            nodes: vec![Node::new(1, 0o755)],
            waiting: Vec::new(),
            ends: Vec::new(),
            end: Vec::new(),
            ends_started: 0,
        })
    }

    /// Where a path is, if it is there.
    fn find(&self, path: &str) -> Option<usize> {
        let mut parts = path.split('/').filter(|p| !p.is_empty() && *p != ".");
        parts.try_fold(0, |at, part| {
            self.nodes[at].inside.get(part.as_bytes()).copied()
        })
    }

    /// Whether there is something at a path.
    pub fn has(&self, path: &str) -> bool {
        self.find(path).is_some()
    }

    /// Puts something at a path, over what there is, but a folder over another one keeps what it has.
    fn put(&mut self, path: &str, node: Node) -> io::Result<usize> {
        let mut parts: Vec<_> = path
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        if parts.contains(&"..") {
            return Err(bad("a path with .."));
        }
        let Some(name) = parts.pop() else {
            let root = &mut self.nodes[0];
            (root.mode, root.user) = (node.mode, node.user);
            (root.group, root.time) = (node.group, node.time);
            return Ok(0);
        };
        let mut at = 0;
        for part in parts {
            let there = self.nodes[at].inside.get(part.as_bytes()).copied();
            at = match there {
                Some(there) if self.nodes[there].kind == 1 => there,
                Some(_) => return Err(bad("something is in what is not a folder")),
                None => {
                    self.nodes.push(Node::new(1, 0o755));
                    let new = self.nodes.len() - 1;
                    self.nodes[at].inside.insert(part.into(), new);
                    new
                }
            };
        }
        if let Some(&there) = self.nodes[at].inside.get(name.as_bytes())
            && self.nodes[there].kind == 1
            && node.kind == 1
        {
            let inside = std::mem::take(&mut self.nodes[there].inside);
            self.nodes[there] = Node { inside, ..node };
            return Ok(there);
        }
        self.nodes.push(node);
        let new = self.nodes.len() - 1;
        self.nodes[at].inside.insert(name.into(), new);
        Ok(new)
    }

    /// Adds an empty folder.
    pub fn add_folder(&mut self, path: &str) -> io::Result<()> {
        self.put(path, Node::new(1, 0o755)).map(drop)
    }

    /// Adds a file with some text.
    pub fn add_file(&mut self, path: &str, mode: u16, text: &[u8]) -> io::Result<()> {
        self.add_from(path, mode, text)
    }

    /// Adds a file with all that there is to read.
    pub fn add_from(&mut self, path: &str, mode: u16, from: impl Read) -> io::Result<()> {
        let at = self.put(path, Node::new(2, mode))?;
        self.fill(at, from)
    }

    /// Adds a link.
    pub fn add_link(&mut self, path: &str, target: &str) -> io::Result<()> {
        let mut node = Node::new(3, 0o777);
        node.target = target.into();
        self.put(path, node).map(drop)
    }

    /// Adds all the files of a tar.
    pub fn add_tar(&mut self, tar: impl Read) -> io::Result<()> {
        let mut tar = tar::Archive::new(tar);
        for entry in tar.entries()? {
            let entry = entry?;
            let head = entry.header();
            let path = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            let link = entry.link_name_bytes().map(|l| l.into_owned());
            let kind = match head.entry_type() {
                EntryType::Directory => 1,
                EntryType::Regular | EntryType::Continuous | EntryType::GNUSparse => 2,
                EntryType::Symlink => 3,
                EntryType::Block => 4,
                EntryType::Char => 5,
                EntryType::Fifo => 6,
                EntryType::Link => {
                    let target = String::from_utf8_lossy(&link.unwrap_or_default()).into_owned();
                    let first = self.find(&target).filter(|&n| self.nodes[n].kind != 1);
                    let first = first.ok_or_else(|| bad("a link to what is not there"))?;
                    // A place for it, that is then of the first one.
                    self.put(&path, Node::new(2, 0))?;
                    let (above, name) = path
                        .trim_end_matches('/')
                        .rsplit_once('/')
                        .unwrap_or(("", &path));
                    let above = self.find(above).ok_or_else(|| bad("a link"))?;
                    self.nodes[above].inside.insert(name.into(), first);
                    self.nodes[first].links += 1;
                    continue;
                }
                _ => continue,
            };
            let mut node = Node::new(kind, head.mode()? as u16 & 0o7777);
            node.user = head.uid()? as u32;
            node.group = head.gid()? as u32;
            node.time = head.mtime()? as u32;
            node.target = link.unwrap_or_default();
            if matches!(kind, 4 | 5) {
                let major = head.device_major()?.unwrap_or(0);
                let minor = head.device_minor()?.unwrap_or(0);
                node.device = major << 8 | minor & 0xff | (minor & 0xfff00) << 12;
            }
            let at = self.put(&path, node)?;
            if kind == 2 {
                self.fill(at, entry)?;
            }
        }
        Ok(())
    }

    fn fill(&mut self, at: usize, mut from: impl Read) -> io::Result<()> {
        loop {
            let mut block = Vec::new();
            from.by_ref().take(BLOCK as u64).read_to_end(&mut block)?;
            self.nodes[at].size += block.len() as u64;
            if block.len() == BLOCK {
                self.waiting.push((Some(at), block));
                if self.waiting.len() >= 256 {
                    self.write_blocks()?;
                }
                continue;
            }
            if block.is_empty() {
                return Ok(());
            }
            if self.end.len() + block.len() > BLOCK {
                self.end_ends();
            }
            self.nodes[at].end = Some((self.ends_started, self.end.len() as u32));
            self.end.extend(block);
            return Ok(());
        }
    }

    fn end_ends(&mut self) {
        if !self.end.is_empty() {
            self.waiting.push((None, std::mem::take(&mut self.end)));
            self.ends_started += 1;
        }
    }

    /// Compresses what waits, in all the processors, and writes it.
    fn write_blocks(&mut self) -> io::Result<()> {
        let waiting = std::mem::take(&mut self.waiting);
        let threads = thread::available_parallelism().map_or(1, usize::from);
        let each = waiting.len().div_ceil(threads).max(1);
        let small: Vec<_> = thread::scope(|scope| {
            let parts = waiting.chunks(each).map(|part| {
                scope.spawn(move || part.iter().map(|(_, b)| compress(b)).collect::<Vec<_>>())
            });
            // All of them start before the first one is waited for.
            let parts: Vec<_> = parts.collect();
            parts
                .into_iter()
                .flat_map(|p| p.join().unwrap_or_default())
                .collect()
        });
        if small.len() != waiting.len() {
            return Err(bad("a thread has ended"));
        }
        for ((whose, block), small) in waiting.into_iter().zip(small) {
            if let Some(at) = whose {
                let node = &mut self.nodes[at];
                if node.sizes.is_empty() {
                    node.start = self.at;
                }
                if block.iter().all(|b| *b == 0) {
                    node.sizes.push(0);
                    continue;
                }
            }
            let mark = if small.is_some() { 0 } else { PLAIN };
            let data = small.unwrap_or(block);
            let size = data.len() as u32 | mark;
            match whose {
                Some(at) => self.nodes[at].sizes.push(size),
                None => self.ends.push((self.at, size)),
            }
            self.write(&data)?;
        }
        Ok(())
    }

    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.at += data.len() as u64;
        self.to.write_all(data)
    }

    /// A list in blocks, and where they are. Returns where this last one is.
    fn write_table(&mut self, bytes: &[u8]) -> io::Result<u64> {
        let mut places = Vec::new();
        for part in bytes.chunks(META) {
            places.extend(self.at.to_le_bytes());
            let mut block = Meta::default();
            block.put(part);
            self.write(&block.finish())?;
        }
        let at = self.at;
        self.write(&places)?;
        Ok(at)
    }

    /// Ends it, and returns the file and the size of what has been written, a multiple of 4096.
    pub fn finish(mut self) -> io::Result<(W, u64)> {
        self.end_ends();
        self.write_blocks()?;
        // Those in a folder go before it, as it says where they are.
        let mut order = Vec::new();
        let mut left = vec![(0, self.nodes.len() as u32 + 1)];
        let mut above = HashMap::new();
        let mut subfolders = HashMap::<usize, u32>::new();
        while let Some((at, over)) = left.pop() {
            if above.insert(at, over).is_some() {
                continue;
            }
            order.push(at);
            for &inside in self.nodes[at].inside.values() {
                if self.nodes[inside].kind == 1 {
                    *subfolders.entry(at).or_default() += 1;
                }
                left.push((inside, at as u32 + 1));
            }
        }
        let mut users = Vec::<u32>::new();
        let mut user = |who: u32| {
            let known = users.iter().position(|u| *u == who);
            let at = known.unwrap_or_else(|| {
                users.push(who);
                users.len() - 1
            });
            u16::try_from(at).map_err(|_| bad("too many owners"))
        };
        let (mut inodes, mut folders) = (Meta::default(), Meta::default());
        let mut places = HashMap::new();
        // The folders at the end: something with several names can be in some that are far from each other.
        let (inner, outer): (Vec<usize>, Vec<usize>) = order
            .iter()
            .rev()
            .copied()
            .partition(|n| self.nodes[*n].kind != 1);
        for at in inner.into_iter().chain(outer) {
            let node = &self.nodes[at];
            let mut kind = node.kind;
            let mut body = Vec::new();
            match node.kind {
                1 => {
                    let (block, offset) = folders.place();
                    let size = list(&self.nodes, node, &places, &mut folders)?;
                    let links = 2 + subfolders.get(&at).copied().unwrap_or(0);
                    if let Ok(size) = u16::try_from(size) {
                        body.extend(block.to_le_bytes());
                        body.extend(links.to_le_bytes());
                        body.extend(size.to_le_bytes());
                        body.extend(offset.to_le_bytes());
                        body.extend(above[&at].to_le_bytes());
                    } else {
                        kind = 8;
                        for n in [links, size, block, above[&at]] {
                            body.extend(n.to_le_bytes());
                        }
                        // No index, and nothing more about it.
                        body.extend(0_u16.to_le_bytes());
                        body.extend(offset.to_le_bytes());
                        body.extend(NOTHING.to_le_bytes());
                    }
                }
                2 => {
                    let (end, offset) = node.end.unwrap_or((NOTHING, 0));
                    let small = u32::try_from(node.start)
                        .ok()
                        .zip(u32::try_from(node.size).ok());
                    if let Some((start, size)) = small.filter(|_| node.links == 1) {
                        for n in [start, end, offset, size] {
                            body.extend(n.to_le_bytes());
                        }
                    } else {
                        kind = 9;
                        for n in [node.start, node.size, 0] {
                            body.extend(n.to_le_bytes());
                        }
                        for n in [node.links, end, offset, NOTHING] {
                            body.extend(n.to_le_bytes());
                        }
                    }
                    body.extend(node.sizes.iter().flat_map(|s| s.to_le_bytes()));
                }
                3 => {
                    body.extend(node.links.to_le_bytes());
                    body.extend((node.target.len() as u32).to_le_bytes());
                    body.extend(&node.target);
                }
                4 | 5 => {
                    body.extend(node.links.to_le_bytes());
                    body.extend(node.device.to_le_bytes());
                }
                _ => body.extend(node.links.to_le_bytes()),
            }
            places.insert(at, inodes.place());
            let mut head = Vec::new();
            for n in [kind, node.mode, user(node.user)?, user(node.group)?] {
                head.extend(n.to_le_bytes());
            }
            head.extend(node.time.to_le_bytes());
            head.extend((at as u32 + 1).to_le_bytes());
            inodes.put(&head);
            inodes.put(&body);
        }
        let (block, offset) = places[&0];
        let count = self.nodes.len() as u32;
        let inodes_at = self.at;
        self.write(&inodes.finish())?;
        let folders_at = self.at;
        self.write(&folders.finish())?;
        let ends: Vec<_> = std::mem::take(&mut self.ends);
        let table: Vec<u8> = ends
            .iter()
            .flat_map(|(at, size)| [at.to_le_bytes(), u64::from(*size).to_le_bytes()])
            .flatten()
            .collect();
        let ends_at = self.write_table(&table)?;
        let table: Vec<u8> = users.iter().flat_map(|u| u.to_le_bytes()).collect();
        let users_at = self.write_table(&table)?;
        let used = self.at;
        let whole = used.next_multiple_of(4096);
        self.write(&vec![0; (whole - used) as usize])?;

        // That nothing more is told of its files, and that there are no ends.
        let flags = 0x200 | if ends.is_empty() { 0x10 } else { 0_u16 };
        let mut head = Vec::new();
        for n in [MAGIC, count, 0, BLOCK as u32, ends.len() as u32] {
            head.extend(n.to_le_bytes());
        }
        let log = BLOCK.trailing_zeros() as u16;
        for n in [1, log, flags, users.len() as u16, 4, 0] {
            head.extend(n.to_le_bytes());
        }
        let root = u64::from(block) << 16 | u64::from(offset);
        for n in [
            root, used, users_at, NOWHERE, inodes_at, folders_at, ends_at, NOWHERE,
        ] {
            head.extend(n.to_le_bytes());
        }
        self.to.seek(SeekFrom::Start(self.start))?;
        self.to.write_all(&head)?;
        self.to.seek(SeekFrom::Start(self.start + whole))?;
        Ok((self.to, whole))
    }
}

/// Writes the list of a folder, and returns the size that it has to say.
fn list(
    nodes: &[Node],
    node: &Node,
    places: &HashMap<usize, (u32, u16)>,
    to: &mut Meta,
) -> io::Result<u32> {
    let all: Vec<_> = node.inside.iter().collect();
    let mut size = 3_u32;
    let mut rest = &all[..];
    while let Some((_, first)) = rest.first() {
        let (block, _) = places[*first];
        let base = **first as i64;
        // Those that are in the same block, with numbers that are near.
        let is_near = |(_, at): &&(&Vec<u8>, &usize)| {
            places[*at].0 == block && i16::try_from(**at as i64 - base).is_ok()
        };
        let count = rest.iter().take(256).take_while(is_near).count();
        let mut out = Vec::new();
        for n in [count as u32 - 1, block, base as u32 + 1] {
            out.extend(n.to_le_bytes());
        }
        for (name, at) in &rest[..count] {
            if name.len() > 256 {
                return Err(bad("a name is too long"));
            }
            out.extend(places[*at].1.to_le_bytes());
            out.extend(((**at as i64 - base) as i16).to_le_bytes());
            out.extend(nodes[**at].kind.to_le_bytes());
            out.extend((name.len() as u16 - 1).to_le_bytes());
            out.extend(name.iter());
        }
        size += out.len() as u32;
        to.put(&out);
        rest = &rest[count..];
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn made() -> (Vec<u8>, Vec<u8>) {
        let mut tar = tar::Builder::new(Vec::new());
        let mut add = |path: &str, kind: EntryType, text: &[u8], link: Option<&str>| {
            let mut head = Header::new_gnu();
            head.set_entry_type(kind);
            head.set_mode(0o640);
            head.set_uid(if kind == EntryType::Regular { 1000 } else { 0 });
            head.set_gid(0);
            head.set_mtime(1_700_000_000);
            head.set_size(text.len() as u64);
            match link {
                Some(link) => tar.append_link(&mut head, path, link).unwrap(),
                None => tar.append_data(&mut head, path, text).unwrap(),
            }
        };
        add("many/", EntryType::Directory, b"", None);
        // More than what a block that tells of files has, and than what a list starts with.
        for i in 0..3000 {
            let path = format!("many/a file with quite a long name {i}");
            add(&path, EntryType::Regular, i.to_string().as_bytes(), None);
        }
        let mixed: Vec<u8> = (0..400_000_u32)
            .map(|i| (i.wrapping_mul(i) >> 7) as u8)
            .collect();
        add("mixed", EntryType::Regular, &mixed, None);
        add("empty", EntryType::Regular, b"", None);
        add("whole", EntryType::Regular, &vec![7; BLOCK * 2], None);
        let mut holes = vec![0; BLOCK * 3 + 5];
        holes[BLOCK + 1] = 1;
        add("holes", EntryType::Regular, &holes, None);
        add("same", EntryType::Link, b"", Some("mixed"));
        add("link", EntryType::Symlink, b"", Some("many/no where"));
        add("queue", EntryType::Fifo, b"", None);
        let tar = tar.into_inner().unwrap();
        // Not at the start of the file.
        let mut to = Cursor::new(Vec::new());
        to.write_all(&[9; 100]).unwrap();
        let mut maker = Maker::new(to).unwrap();
        maker.add_tar(&tar[..]).unwrap();
        let (to, size) = maker.finish().unwrap();
        assert_eq!(to.get_ref().len() as u64, size + 100);
        (tar, to.into_inner())
    }

    type Item = (EntryType, u32, u64, u64, Option<Vec<u8>>, Vec<u8>);

    fn items(tar: &[u8]) -> BTreeMap<Vec<u8>, Item> {
        let mut tar = tar::Archive::new(tar);
        let all = tar.entries().unwrap().map(|entry| {
            let mut entry = entry.unwrap();
            let mut text = Vec::new();
            entry.read_to_end(&mut text).unwrap();
            let head = entry.header();
            let link = entry.link_name_bytes().map(|l| l.into_owned());
            let (user, time) = (head.uid().unwrap(), head.mtime().unwrap());
            let item = (
                head.entry_type(),
                head.mode().unwrap(),
                user,
                time,
                link,
                text,
            );
            (entry.path_bytes().into_owned(), item)
        });
        all.collect()
    }

    #[test]
    fn what_is_made_is_read_as_it_was() {
        let (tar, made) = made();
        let size = made.len() as u64 - 100;
        let mut out = Vec::new();
        let squash = Squash::open(Cursor::new(made), 100, size).unwrap();
        squash.write_tar(&mut out).unwrap();
        let (wanted, mut got) = (items(&tar), items(&out));
        // Of the two names of a file, the first one here is the one that comes before.
        let first = got.get_mut(&b"mixed"[..]).unwrap();
        assert_eq!(first.0, EntryType::Regular);
        let second = got.remove(&b"same"[..]).unwrap();
        assert_eq!(
            (second.0, second.4.as_deref()),
            (EntryType::Link, Some(&b"mixed"[..]))
        );
        assert_eq!(wanted.len(), got.len() + 1);
        for (path, item) in got {
            assert!(wanted[&path] == item, "{}", String::from_utf8_lossy(&path));
        }
    }

    #[test]
    fn a_file_can_be_in_folders_that_are_far() {
        for names in [["a/x", "b/c/y", "z"], ["z", "b/c/y", "a/x"]] {
            let mut tar = tar::Builder::new(Vec::new());
            for (i, name) in names.iter().enumerate() {
                let mut head = Header::new_gnu();
                head.set_mode(0o644);
                head.set_uid(0);
                head.set_gid(0);
                head.set_mtime(0);
                if i == 0 {
                    head.set_size(2);
                    tar.append_data(&mut head, name, &b"hi"[..]).unwrap();
                } else {
                    head.set_entry_type(EntryType::Link);
                    head.set_size(0);
                    tar.append_link(&mut head, name, names[0]).unwrap();
                }
            }
            let mut maker = Maker::new(Cursor::new(Vec::new())).unwrap();
            maker.add_tar(&tar.into_inner().unwrap()[..]).unwrap();
            let (made, size) = maker.finish().unwrap();
            let mut squash = Squash::open(made, 0, size).unwrap();
            for name in names {
                assert_eq!(squash.read_file(name, 9).unwrap().unwrap(), b"hi");
            }
        }
    }

    #[test]
    fn what_is_broken_does_no_harm() {
        let (_, made) = made();
        let made = &made[100..];
        let tables = u64_at(made, 64) as usize;
        let mut random = 7_u64;
        for _ in 0..400 {
            let mut broken = made.to_vec();
            for _ in 0..3 {
                random = random
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                // Half of them in the head, and the rest in what tells of files.
                let place = (random >> 33) as usize;
                let at = if random >> 32 & 1 == 0 {
                    place % 96
                } else {
                    tables + place % (made.len() - tables)
                };
                broken[at] = (random >> 24) as u8;
            }
            let size = broken.len() as u64;
            // It may be good or not, but it ends, and writes no more than a little.
            let limited = Limited(64 << 20);
            if let Ok(squash) = Squash::open(Cursor::new(broken), 0, size) {
                let _ = squash.write_tar(limited);
            }
        }
    }

    struct Limited(usize);

    impl Write for Limited {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(bytes.len())
                .ok_or(io::ErrorKind::StorageFull)?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
}
