//! What a container has changed in the files of its image.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::hash::Hasher;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use silobox_common::packed::Writer;
use silobox_common::{Below, Item, Piece, below, remove};

use crate::data::{Data, Pages};
use crate::errno::Errno;
use crate::kernel::Kernel;
use crate::pack;
use crate::shared::{self, kernel};
use crate::tree::{Device, Id, Kind, ROOT, Tree};
use crate::wire::{self, Save, Want};

/// What is of the engine, and not of the container.
const OURS: [&str; 6] = [
    "dev",
    "proc",
    "sys",
    "etc/hostname",
    "etc/hosts",
    "etc/resolv.conf",
];

/// Directories that are of the container only while it runs.
pub static EMPTY: OnceLock<Vec<String>> = OnceLock::new();

/// What a file has, for it to be written once nobody waits.
enum From {
    Nothing,
    /// A small one, which has been copied.
    Bytes(Vec<u8>),
    /// Of an image, that never changes.
    Fixed(&'static [u8]),
    /// In pages, that may change meanwhile.
    Pages(Id, Seen),
}

/// Pages, as they were when they were looked at.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Seen {
    address: usize,
    size: usize,
    /// What tells these contents from any others. Nothing if programs change them on their own.
    stamp: Option<u64>,
}

impl Seen {
    fn of(pages: &Pages) -> Self {
        Self {
            address: pages.address() as usize,
            size: pages.size() as usize,
            stamp: pages.stamp(),
        }
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: there is memory there, which is never given back, and this process has it. Others
        // may write in it meanwhile, and nothing here depends on what is read: who writes it to the
        // disk looks later whether it had changed.
        unsafe { std::slice::from_raw_parts(self.address as *const u8, self.size) }
    }
}

/// Something that is not as it was.
struct Found {
    item: Item,
    from: From,
    /// What was there.
    old: Option<Item>,
}

/// Contents that are not in the file of an image are told from others with these bits, that no
/// address has.
const STAMP: u64 = 1 << 63;
const HASH: u64 = 1 << 62;

fn hash(bytes: &[u8]) -> u64 {
    let mut all = std::hash::DefaultHasher::new();
    all.write(bytes);
    all.finish() >> 2 | HASH
}

struct Changes<'a> {
    tree: &'a Tree,
    below: Below,
    /// Files with several names, and the first of them, if it has been found to be different.
    named: HashMap<Id, String>,
    /// The version of small files, and their contents.
    known: &'a mut HashMap<Id, (u64, u64)>,
    found: Vec<Found>,
}

impl Changes<'_> {
    fn walk(&mut self, id: Id, above: &str) {
        let Some(entries) = self.tree.entries_as_they_are(id) else {
            return;
        };
        for (name, &id) in entries {
            let path = if above.is_empty() {
                name.clone()
            } else {
                format!("{above}/{name}")
            };
            let old = self.below.remove(&path);
            let mut empty = EMPTY.get().into_iter().flatten();
            if OURS.contains(&path.as_str()) || empty.any(|e| e.trim_matches('/') == path) {
                remove(&mut self.below, &path, false);
                continue;
            }
            let node = self.tree.node(id);
            if node.live.is_some() {
                continue;
            }
            if node.host.is_some() {
                // A folder of Windows. What it hides is as it was.
                remove(&mut self.below, &path, false);
                continue;
            }
            if path.starts_with("sys/")
                || path.starts_with("run/udev/")
                || matches!(
                    node.kind,
                    Kind::Device(
                        Device::Usb(..) | Device::Reports(_) | Device::Serial(..) | Device::Port(_)
                    )
                )
            {
                // They are of the computer, and may not be there the next time.
                continue;
            }
            let what = match &node.kind {
                Kind::File(data) => Piece::File(self.place(id, data), data.len() as u64),
                Kind::Directory(..) => Piece::Directory,
                Kind::Link(to) => Piece::Link(to.clone()),
                Kind::Fifo(_) => Piece::Fifo,
                Kind::Device(device) => Piece::Device(*device),
                // Nobody is behind it any more.
                Kind::Socket => continue,
            };
            let mut item = Item {
                path: path.clone(),
                mode: node.mode,
                user: node.user,
                group: node.group,
                changed: node.changed,
                extra: node.extra.clone(),
                what,
            };
            let is_same = old.as_ref().is_some_and(|old| {
                item.path.clone_from(&old.path);
                *old == item
            });
            item.path.clone_from(&path);
            if !is_same {
                self.add(id, item, old);
            }
            self.walk(id, &path);
        }
    }

    fn add(&mut self, id: Id, mut item: Item, old: Option<Item>) {
        let node = self.tree.node(id);
        let mut from = From::Nothing;
        if let Some(first) = self.named.get(&id) {
            item.what = Piece::Name(first.clone());
        } else {
            if node.names - node.held > 1 && item.what != Piece::Directory {
                self.named.insert(id, item.path.clone());
            }
            if let Kind::File(data) = &node.kind {
                from = match data {
                    Data::Bytes(bytes) => From::Bytes(bytes.clone()),
                    &Data::Fixed(at, size) => {
                        // SAFETY: the file is there until the process ends, and does not change.
                        From::Fixed(unsafe {
                            std::slice::from_raw_parts(at as *const u8, size as usize)
                        })
                    }
                    Data::Pages(pages) => From::Pages(id, Seen::of(pages)),
                    Data::Away(_) => From::Nothing,
                };
            }
        }
        self.found.push(Found { item, from, old });
    }

    /// What tells the contents of a file from any others. Empty ones are all the same.
    fn place(&mut self, id: Id, data: &Data) -> u64 {
        if data.is_empty() {
            return 0;
        }
        if data.is_fixed() {
            return data.as_ptr() as u64;
        }
        if let Some(pages) = data.whole() {
            // Those that programs change on their own are looked at later.
            return pages.stamp().map_or(HASH, |stamp| stamp | STAMP);
        }
        let version = self.tree.node(id).version;
        match self.known.get(&id) {
            Some((same, hash)) if *same == version => *hash,
            _ => {
                let hash = hash(data);
                self.known.insert(id, (version, hash));
                hash
            }
        }
    }
}

/// Files of which some program changed the contents while they were being written.
type Hot = HashSet<Id>;

/// What was saved the last time.
#[derive(Default)]
struct Saved {
    /// What is in the file with all of it, in order, with [`Changes::place`] for the contents.
    all: Vec<Item>,
    /// How many bytes it has.
    size: u64,
    /// The same of the one that goes over it.
    more: Vec<Item>,
    more_size: u64,
    known: HashMap<Id, (u64, u64)>,
}

/// What the layers have, each empty file as any other.
fn layers() -> Below {
    let mut below = below(pack::lists());
    for item in below.values_mut() {
        if let Piece::File(at, 0) = &mut item.what {
            *at = 0;
        }
    }
    below
}

/// Puts over what there is what a pack has. The other names of a file have what it has.
fn put_over(below: &mut Below, items: &[Item]) {
    for item in items.iter().filter(|item| item.what == Piece::Gone) {
        remove(below, &item.path, true);
    }
    for item in items.iter().filter(|item| item.what != Piece::Gone) {
        if item.what != Piece::Directory {
            remove(below, &item.path, false);
        }
        let mut item = item.clone();
        if let Piece::Name(first) = &item.what {
            let Some(first) = below.get(first) else {
                continue;
            };
            let path = item.path;
            item = first.clone();
            item.path = path;
        }
        below.insert(item.path.clone(), item);
    }
}

/// The path of what is not there any more. With a directory goes all that was in it.
fn gone(below: Below) -> Vec<Item> {
    let mut all: Vec<Item> = Vec::new();
    for path in below.into_keys() {
        let is_in = |last: &Item| {
            let rest = path.strip_prefix(last.path.as_str());
            rest.is_some_and(|rest| rest.starts_with('/'))
        };
        if !all.last().is_some_and(is_in) {
            all.push(Item {
                path,
                mode: 0,
                user: 0,
                group: 0,
                changed: (0, 0),
                extra: None,
                what: Piece::Gone,
            });
        }
    }
    all
}

/// Whether some other name of a file that is in `all` is of one that `more` takes away or replaces. If
/// both files were read as one, that name would lose what it has.
fn is_broken(all: &[Item], more: &[Item]) -> bool {
    let touched: HashSet<&str> = more.iter().map(|item| item.path.as_str()).collect();
    if touched.is_empty() {
        return false;
    }
    all.iter().any(|item| {
        let Piece::Name(first) = &item.what else {
            return false;
        };
        let above = first.match_indices('/').map(|(at, _)| &first[..at]);
        above.chain([first.as_str()]).any(|path| {
            // A directory that only has other permissions takes nothing away.
            touched.contains(path) && (path == first || !is_directory(more, path))
        })
    })
}

fn is_directory(all: &[Item], path: &str) -> bool {
    let mut found = all.iter().filter(|item| item.path == path);
    found.all(|item| item.what == Piece::Directory)
}

/// Looks at all the files, and gives what is different from `below`.
fn look(k: &Kernel, below: Below, known: &mut HashMap<Id, (u64, u64)>) -> (Vec<Found>, Vec<Item>) {
    let mut changes = Changes {
        tree: &k.tree,
        below,
        named: HashMap::new(),
        known,
        found: Vec::new(),
    };
    changes.walk(ROOT, "");
    (changes.found, gone(changes.below))
}

fn refused(e: Errno) -> std::io::Error {
    std::io::Error::other(format!("{e:?}"))
}

/// Writes a pack with what was found, and says what is in it and its size.
fn write(file: File, found: &[Found], gone: &[Item]) -> std::io::Result<(Vec<Item>, u64)> {
    let mut writer = Writer::new(file)?;
    let (mut all, mut size) = (gone.to_vec(), 0);
    for item in gone {
        writer.add(item.clone());
    }
    for found in found {
        let mut item = found.item.clone();
        all.push(item.clone());
        if let Piece::File(at, long) = &mut item.what {
            let bytes = match &found.from {
                From::Nothing => &[],
                From::Bytes(bytes) => &bytes[..],
                From::Fixed(bytes) => bytes,
                From::Pages(_, seen) => seen.bytes(),
            };
            size += *long;
            *at = writer.contents(&mut &bytes[..], *long)?;
        }
        writer.add(item);
    }
    writer.finish()?;
    Ok((all, size))
}

/// Writes a pack with all that is different from the layers: where the container will go on from,
/// or a copy. Nothing changes meanwhile.
pub fn save(what: Save) -> std::io::Result<()> {
    // The last one is the one that counts.
    let _one = (what == Save::All).then(|| {
        OVER.store(true, Ordering::Relaxed);
        SAVING.lock().unwrap_or_else(PoisonError::into_inner)
    });
    let file = wire::ask_file(&Want::Changes(what)).map_err(refused)?;
    let below = layers();
    kernel(|k| {
        shared::privately(|| {
            let (found, gone) = look(k, below, &mut HashMap::new());
            write(file, &found, &gone)
        })
    })?;
    wire::ask(&Want::ChangesDone(what)).map_err(refused)
}

/// Whether the container has ended.
static OVER: AtomicBool = AtomicBool::new(false);
/// Held while something is being saved.
static SAVING: Mutex<()> = Mutex::new(());

/// Saves what the container changes while it runs, so that it is not lost if this process is killed,
/// or the computer loses its power. The programs only wait while the list of what has changed is made.
pub fn follow() {
    /// How long it waits at least, and at most if nothing important changes.
    const LEAST: Duration = Duration::from_secs(5);
    const MOST: Duration = Duration::from_secs(60);
    /// How many times longer than it took it waits before the next time.
    const TIMES: u32 = 50;
    /// How many bytes it writes for each second, at most.
    const RATE: u64 = 2 << 20;

    let mut saved = Saved::default();
    let (mut wait, mut last) = (LEAST, None);
    loop {
        std::thread::sleep(wait);
        let now = kernel(|k| (k.tree.version(), shared::store().last_stamp()));
        if last == Some(now) {
            continue;
        }
        let _one = SAVING.lock().unwrap_or_else(PoisonError::into_inner);
        if OVER.load(Ordering::Relaxed) {
            return;
        }
        let start = Instant::now();
        match saved.go_on() {
            Ok(0) => wait = (wait * 2).min(MOST),
            Ok(size) => {
                wait = LEAST.max(Duration::from_secs(size / RATE));
                last = Some(now);
            }
            Err(e) => {
                // It will be tried when it ends, and then it is said.
                if std::env::var_os("SILOBOX_TIMINGS").is_some() {
                    eprintln!("silobox: the changes are not kept for now: {e}");
                }
                wait = MOST;
            }
        }
        wait = wait.max(start.elapsed() * TIMES);
    }
}

impl Saved {
    /// Saves what has changed since the last time, and says how many bytes that was.
    fn go_on(&mut self) -> std::io::Result<u64> {
        /// A file that goes over another one may have so many bytes, or half of what the other has.
        const SMALL: u64 = 8 << 20;
        let is_first = self.all.is_empty();
        if is_first || self.more_size > SMALL.max(self.size / 2) {
            return self.write(Save::All);
        }
        self.write(Save::More)
    }

    fn write(&mut self, what: Save) -> std::io::Result<u64> {
        /// How many times it is tried before stopping those that write.
        const TRIES: usize = 3;
        let mut hot = Hot::new();
        for turn in 1.. {
            let mut below = layers();
            if what == Save::More {
                put_over(&mut below, &self.all);
            }
            // Those that did not stay as they were are copied while nobody can change them.
            let is_last = turn == TRIES;
            let (mut found, gone) = kernel(|k| {
                shared::privately(|| {
                    let (mut found, gone) = look(k, below, &mut self.known);
                    for found in &mut found {
                        if let From::Pages(id, seen) = &found.from
                            && is_last
                            && hot.contains(id)
                        {
                            found.from = From::Bytes(seen.bytes().to_vec());
                        }
                    }
                    (found, gone)
                })
            });
            look_at_shared(&mut found);
            let is_empty = found.is_empty() && gone.is_empty();
            if is_empty && (what == Save::All || self.more.is_empty()) {
                return Ok(0);
            }
            let items = || gone.iter().chain(found.iter().map(|found| &found.item));
            if what == Save::More {
                if items().eq(&self.more) {
                    return Ok(0);
                }
                let all: Vec<_> = items().cloned().collect();
                if is_broken(&self.all, &all) {
                    return self.write(Save::All);
                }
            }
            let file = wire::ask_file(&Want::Changes(what)).map_err(refused)?;
            let (all, size) = write(file, &found, &gone)?;
            let now_hot = changed_since(&found);
            if !now_hot.is_empty() && !is_last {
                hot.extend(now_hot);
                continue;
            }
            wire::ask::<()>(&Want::ChangesDone(what)).map_err(refused)?;
            if what == Save::All {
                (self.all, self.size) = (all, size);
                (self.more, self.more_size) = (Vec::new(), 0);
            } else {
                (self.more, self.more_size) = (all, size);
            }
            return Ok(size.max(1));
        }
        Ok(0)
    }
}

/// Of files that programs change on their own nobody knows when they do it: it is looked at what they
/// have, and those that are as they were are left out.
fn look_at_shared(all: &mut Vec<Found>) {
    all.retain_mut(|found| {
        if let From::Pages(_, seen) = &found.from
            && seen.stamp.is_none()
            && let Piece::File(at, 1..) = &mut found.item.what
        {
            *at = hash(seen.bytes());
        }
        let is_same = |old: &Item| {
            let (a, b) = (&found.item, old);
            (a.mode, a.user, a.group, a.changed, &a.what)
                == (b.mode, b.user, b.group, b.changed, &b.what)
        };
        !found.old.as_ref().is_some_and(is_same)
    });
}

/// The files that are not as they were when they were found.
fn changed_since(all: &[Found]) -> Hot {
    kernel(|k| {
        shared::privately(|| {
            let changed = all.iter().filter_map(|found| {
                let From::Pages(id, seen) = &found.from else {
                    return None;
                };
                let is_same = match &k.tree.node(*id).kind {
                    // Those that programs change on their own may be half written, as when a
                    // computer loses its power.
                    Kind::File(data) => data.whole().is_some_and(|pages| {
                        let now = Seen::of(pages);
                        now == *seen
                    }),
                    _ => false,
                };
                (!is_same).then_some(*id)
            });
            changed.collect()
        })
    })
}
