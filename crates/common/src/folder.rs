//! Layers in Linux: a folder with the files as they are, for the kernel to put one over another
//! with `overlayfs`, and beside them the list of what there is.
//!
//! What a container changes is another one, without a list while it runs.
//!
//! Layers come from anywhere, so each path is looked up by the kernel without leaving the folder,
//! whatever the links in it say.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Take};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Gid, Mode, OFlags, Timespec, Timestamps, Uid, XattrFlags, chmodat,
    chownat, fgetxattr, flistxattr, fsetxattr, linkat, makedev, mkdirat, mknodat, openat,
    readlinkat, statat, symlinkat, unlinkat, utimensat,
};
use rustix::io::Errno;

use crate::item::{Item, Notes, Piece, is_known, items};
use crate::text::{decode, encode};

/// The files of a layer, inside its folder.
pub const FILES: &str = "files";
/// What `overlayfs` needs beside the ones that it changes.
pub const WORK: &str = "work";
const LIST: &str = "list";
/// It is there once [`settle`] has gone through the layer.
const SETTLED: &str = "settled";
/// What a directory has when nothing of the layers under it is to be seen.
const OPAQUE: &str = "user.overlay.opaque";

/// The owner and the permissions of a file, where Linux does not let anybody give them: user, group,
/// mode and nothing.
pub const TAG: &str = "user.silobox";
/// Where the link that says that something has been deleted goes, where nobody can make a device.
pub const GONE: &str = ".silobox-gone";

/// What is of the engine, and not of the container.
const OURS: [&str; 6] = [
    "dev",
    "proc",
    "sys",
    "etc/hostname",
    "etc/hosts",
    "etc/resolv.conf",
];

/// A layer that is open.
pub struct Pack {
    files: OwnedFd,
    /// The files, by their place in the list.
    paths: Vec<String>,
}

/// The contents of a file of it.
pub type Part = Take<BufReader<File>>;

impl Pack {
    /// Opens one, and returns its list too.
    pub fn open(path: &Path) -> io::Result<(Vec<Item>, Self)> {
        let files = folder(&path.join(FILES))?;
        let mut list = match fs::read(path.join(LIST)) {
            Ok(bytes) => {
                items(&bytes).ok_or_else(|| io::Error::other("not a layer, or damaged"))?
            }
            // A container has been changing it.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut found = Found::default();
                found.walk(files.as_fd(), "")?;
                found.items
            }
            Err(e) => return Err(e),
        };
        let mut paths = Vec::new();
        for (i, item) in list.iter_mut().enumerate() {
            if let Piece::File(at, _) = &mut item.what {
                *at = i as u64;
                paths.push(item.path.clone());
            } else {
                paths.push(String::new());
            }
        }
        Ok((list, Self { files, paths }))
    }

    /// The contents that are at a place.
    pub fn part(&self, at: u64, size: u64) -> io::Result<Part> {
        let path = self.paths.get(at as usize);
        let path = path.ok_or(io::ErrorKind::NotFound)?;
        let how = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = open_in(&self.files, &name(path), how)?;
        Ok(BufReader::with_capacity(1 << 17, File::from(file)).take(size))
    }
}

/// Opens what a path is with `root` as `/`, whatever its links say.
#[cfg(not(target_os = "android"))]
pub fn open_in(root: &OwnedFd, path: &Path, how: OFlags) -> rustix::io::Result<OwnedFd> {
    let inside = rustix::fs::ResolveFlags::IN_ROOT | rustix::fs::ResolveFlags::NO_MAGICLINKS;
    match rustix::fs::openat2(root, path, how, Mode::empty(), inside) {
        // Before Linux 5.6, as in computers for calculus.
        Err(Errno::NOSYS) => open_by_hand(root, path, how),
        file => file,
    }
}
#[cfg(target_os = "android")]
pub use open_by_hand as open_in;

/// The same where the kernel does not do it: Android ends whoever asks for it. Nobody else can be
/// changing the folder meanwhile.
pub fn open_by_hand(root: &OwnedFd, path: &Path, how: OFlags) -> rustix::io::Result<OwnedFd> {
    let mut left: Vec<Vec<u8>> = Vec::new();
    let add = |left: &mut Vec<Vec<u8>>, path: &[u8]| {
        let parts = path.rsplit(|b| *b == b'/');
        left.extend(parts.filter(|p| !p.is_empty()).map(<[u8]>::to_vec));
    };
    add(&mut left, path.as_os_str().as_bytes());
    let mut at = PathBuf::new();
    let mut links = 0;
    while let Some(part) = left.pop() {
        match part.as_slice() {
            b"." => continue,
            b".." => {
                at.pop();
                continue;
            }
            part => at.push(OsStr::from_bytes(part)),
        }
        if left.is_empty() && how.contains(OFlags::NOFOLLOW) {
            break;
        }
        match readlinkat(root, &at, Vec::new()) {
            Ok(to) => {
                links += 1;
                if links > 40 {
                    return Err(Errno::LOOP);
                }
                at.pop();
                if to.to_bytes().starts_with(b"/") {
                    at.clear();
                }
                add(&mut left, to.to_bytes());
            }
            // Something else.
            Err(Errno::INVAL) => {}
            Err(e) => return Err(e),
        }
    }
    if at.as_os_str().is_empty() {
        at.push(".");
    }
    openat(root, &at, how | OFlags::NOFOLLOW, Mode::empty())
}

fn folder(path: &Path) -> io::Result<OwnedFd> {
    let how = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(openat(CWD, path, how, Mode::empty())?)
}

/// The bytes of a path, or the folder itself.
fn name(path: &str) -> PathBuf {
    let path = path.trim_matches('/');
    if path.is_empty() {
        return ".".into();
    }
    PathBuf::from(OsStr::from_bytes(&encode(path)))
}

fn above(path: &str) -> (&str, &str) {
    let path = path.trim_matches('/');
    path.rsplit_once('/').unwrap_or(("", path))
}

/// What there is in a folder that has no list.
#[derive(Default)]
struct Found {
    items: Vec<Item>,
    /// Files with several names, and the first of them.
    named: HashMap<(u64, u64), String>,
}

impl Found {
    fn walk(&mut self, at: BorrowedFd, above: &str) -> io::Result<()> {
        let mut names = Vec::new();
        for entry in Dir::read_from(at)? {
            let entry = entry?;
            if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
                names.push(entry.file_name().to_owned());
            }
        }
        names.sort();
        for name in names {
            let text = decode(name.to_bytes());
            let path = if above.is_empty() {
                text
            } else {
                format!("{above}/{text}")
            };
            if OURS.contains(&path.as_str()) {
                continue;
            }
            let status = statat(at, &name, AtFlags::SYMLINK_NOFOLLOW)?;
            let mut item = Item {
                path: path.clone(),
                mode: status.st_mode & 0o7777,
                user: status.st_uid,
                group: status.st_gid,
                changed: (status.st_mtime, status.st_mtime_nsec as u32),
                extra: None,
                what: Piece::Directory,
            };
            if let Some([user, group, mode]) = own_tag(&at, &name, status.st_mode) {
                (item.user, item.group, item.mode) = (user, group, mode & 0o7777);
            }
            item.extra = notes(&at, &name, FileType::from_raw_mode(status.st_mode));
            match FileType::from_raw_mode(status.st_mode) {
                FileType::Directory => {
                    let how =
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                    let inside = openat(at, &name, how, Mode::empty())?;
                    let mut mark = [0; 2];
                    if fgetxattr(&inside, OPAQUE, &mut mark[..]) == Ok(1) && mark[0] == b'y' {
                        let what = Piece::Empty;
                        self.items.push(Item {
                            what,
                            ..item.clone()
                        });
                    }
                    self.items.push(item);
                    self.walk(inside.as_fd(), &path)?;
                    continue;
                }
                FileType::CharacterDevice if status.st_rdev == 0 => item.what = Piece::Gone,
                FileType::RegularFile => {
                    let known = (status.st_dev, status.st_ino);
                    item.what = match self.named.get(&known) {
                        Some(first) => Piece::Name(first.clone()),
                        None => Piece::File(0, status.st_size as u64),
                    };
                    if status.st_nlink > 1 && matches!(item.what, Piece::File(..)) {
                        self.named.insert(known, path);
                    }
                }
                FileType::Symlink => {
                    let to = readlinkat(at, &name, Vec::new())?;
                    item.what = match to.to_bytes() {
                        to if to == GONE.as_bytes() => Piece::Gone,
                        to => Piece::Link(decode(to)),
                    };
                }
                FileType::Fifo => item.what = Piece::Fifo,
                // Nobody is behind a socket, and nothing else can be made here.
                _ => continue,
            }
            self.items.push(item);
        }
        Ok(())
    }
}

/// Makes a layer.
pub struct Writer {
    path: PathBuf,
    files: OwnedFd,
    items: Vec<Item>,
    /// The last folder where something was put, as the next thing usually goes there too.
    last: Option<(String, OwnedFd)>,
}

impl Writer {
    /// Makes one at `path`, instead of what a time that did not end well left there.
    pub fn create(path: &Path) -> io::Result<Self> {
        if path.exists() {
            discard(path)?;
        }
        fs::create_dir(path)?;
        fs::create_dir(path.join(FILES))?;
        let files = folder(&path.join(FILES))?;
        chmodat(&files, ".", Mode::from_raw_mode(0o755), AtFlags::empty())?;
        Ok(Self {
            path: path.to_owned(),
            files,
            items: Vec::new(),
            last: None,
        })
    }

    /// Opens a folder of the layer. The ones that are missing are made.
    fn reach(&mut self, path: &str) -> io::Result<&OwnedFd> {
        if self.last.as_ref().is_none_or(|l| l.0 != path) {
            let how = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            let open = |path: &Path| open_in(&self.files, path, how);
            let mut at = open(&name(path));
            if matches!(at, Err(Errno::NOENT)) {
                let mut so_far = PathBuf::new();
                for part in name(path).components() {
                    let parent = if so_far.as_os_str().is_empty() {
                        open(Path::new("."))?
                    } else {
                        open(&so_far)?
                    };
                    match mkdirat(&parent, part.as_os_str(), Mode::from_raw_mode(0o755)) {
                        Ok(()) | Err(Errno::EXIST) => so_far.push(part),
                        Err(e) => return Err(e.into()),
                    }
                }
                at = open(&name(path));
            }
            self.last = Some((path.to_owned(), at?));
        }
        // It has just been put there.
        self.last
            .as_ref()
            .map(|l| &l.1)
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    /// Adds something with its contents, if it has them, and returns it with where they are.
    pub fn put(&mut self, mut item: Item, from: &mut impl Read) -> io::Result<Item> {
        let whole = item.path.trim_matches('/').to_owned();
        let (folder, last) = above(&whole);
        if matches!(last, "" | "." | "..") {
            // The root itself, or nothing that can be made.
            return Ok(item);
        }
        let file = name(last);
        let is_new = !item.removes();
        if let Piece::Name(of) = &item.what {
            let (of_folder, of_name) = above(of);
            let (of_folder, of_name) = (of_folder.to_owned(), name(of_name));
            if matches!(of.rsplit('/').next(), None | Some("" | "." | "..")) {
                // That is a folder, and those have only one.
                return Ok(item);
            }
            let from = self.reach(&of_folder)?.try_clone()?;
            let to = self.reach(folder)?;
            clear(to, &file, false)?;
            match linkat(&from, &of_name, to, &file, AtFlags::empty()) {
                // It is of another layer, or nowhere: nothing to be done.
                Ok(()) | Err(Errno::NOENT) => {}
                // Android does not let anybody: another one with the same.
                Err(Errno::ACCESS | Errno::PERM) => {
                    let is_link = readlinkat(&from, &of_name, Vec::new());
                    if let Ok(target) = is_link {
                        symlinkat(&target, to, &file)?;
                    } else {
                        let how = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                        let mut old = File::from(openat(&from, &of_name, how, Mode::empty())?);
                        let how = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
                        let private = Mode::from_raw_mode(0o600);
                        let mut new = File::from(openat(to, &file, how, private)?);
                        io::copy(&mut old, &mut new)?;
                        look_like(&old, &new)?;
                    }
                }
                Err(e) => return Err(e.into()),
            }
            self.items.push(item.clone());
            return Ok(item);
        }
        if is_new {
            let is_folder = item.what == Piece::Directory;
            let at = self.reach(folder)?;
            clear(at, &file, is_folder)?;
            let private = Mode::from_raw_mode(0o600);
            match &item.what {
                Piece::Directory => match mkdirat(at, &file, Mode::from_raw_mode(0o700)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(e.into()),
                },
                Piece::File(_, size) => {
                    let how = OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC;
                    let mut to = File::from(openat(at, &file, how, private)?);
                    if io::copy(&mut from.take(*size), &mut to)? != *size {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                }
                Piece::Link(to) => symlinkat(OsStr::from_bytes(&encode(to)), at, &file)?,
                Piece::Fifo => mknodat(at, &file, FileType::Fifo, private, 0)?,
                // Nobody without rights can make them, and all containers have the usual ones.
                _ => {
                    self.items.push(item.clone());
                    return Ok(item);
                }
            }
            tag(at, &file, &item)?;
            if let Some(extra) = &item.extra {
                note(at, &file, extra);
            }
        }
        if let Piece::File(place, _) = &mut item.what {
            *place = 0;
        }
        self.items.push(item.clone());
        Ok(item)
    }

    /// Writes the list, and ends.
    pub fn finish(mut self) -> io::Result<()> {
        // Now that all the rest is there, as they are only about the layers under this one.
        let gone: Vec<_> = self.items.iter().filter(|i| i.removes()).cloned().collect();
        for item in gone {
            let (folder, last) = above(&item.path);
            if matches!(last, "" | "." | "..") {
                // It would be the folder of the layer, or the one where it is.
                continue;
            }
            let last = name(last);
            let at = self.reach(folder)?;
            let kind = statat(at, &last, AtFlags::SYMLINK_NOFOLLOW)
                .map(|s| FileType::from_raw_mode(s.st_mode));
            match (kind, &item.what) {
                (Ok(FileType::Directory), _) => hide(at, &last)?,
                (Err(Errno::NOENT), Piece::Gone) => {
                    let none = Mode::empty();
                    let kind = FileType::CharacterDevice;
                    match mknodat(at, &last, kind, none, makedev(0, 0)) {
                        Err(Errno::PERM | Errno::ACCESS) => symlinkat(GONE, at, &last)?,
                        done => done?,
                    }
                }
                (Err(Errno::NOENT), _) => {
                    mkdirat(at, &last, Mode::from_raw_mode(0o755))?;
                    hide(at, &last)?;
                }
                // What is in its place already hides it.
                _ => {}
            }
        }
        // Putting things in the folders changed when they were changed.
        let folders = self.items.iter().rev();
        let folders: Vec<_> = folders
            .filter(|i| i.what == Piece::Directory)
            .cloned()
            .collect();
        for item in folders {
            let (folder, last) = above(&item.path);
            if matches!(last, "" | "." | "..") {
                continue;
            }
            let last = name(last);
            times(self.reach(folder)?, &last, &item)?;
        }
        self.items.sort_by_key(|i| !i.removes());
        write_list(&self.path, &self.items)
    }
}

fn write_list(path: &Path, all: &[Item]) -> io::Result<()> {
    let mut list = Vec::new();
    for item in all {
        item.write(&mut list);
    }
    fs::write(path.join(LIST), list)
}

/// Takes away what there is at a name, unless it is a folder and another one goes there.
fn clear(at: &OwnedFd, name: &Path, is_folder: bool) -> io::Result<()> {
    let status = match statat(at, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(status) => status,
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if FileType::from_raw_mode(status.st_mode) != FileType::Directory {
        return Ok(unlinkat(at, name, AtFlags::empty())?);
    }
    if is_folder {
        return Ok(());
    }
    let how = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let inside = openat(at, name, how, Mode::empty())?;
    for entry in Dir::read_from(&inside)? {
        let entry = entry?;
        if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
            clear(
                &inside,
                Path::new(OsStr::from_bytes(entry.file_name().to_bytes())),
                false,
            )?;
        }
    }
    Ok(unlinkat(at, name, AtFlags::REMOVEDIR)?)
}

/// Says that nothing of the layers under this one is to be seen in a folder.
fn hide(at: &OwnedFd, name: &Path) -> io::Result<()> {
    let how = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let folder = openat(at, name, how, Mode::empty())?;
    Ok(fsetxattr(&folder, OPAQUE, b"y", XattrFlags::empty())?)
}

/// Gives something its owner, its permissions and its time.
fn tag(at: &OwnedFd, name: &Path, item: &Item) -> io::Result<()> {
    let (user, group) = (Uid::from_raw(item.user), Gid::from_raw(item.group));
    match chownat(at, name, Some(user), Some(group), AtFlags::SYMLINK_NOFOLLOW) {
        // Without more users for this one than itself, everything is its own.
        Ok(()) | Err(Errno::INVAL) => {}
        // Not even root is there.
        Err(Errno::PERM | Errno::ACCESS) => return keep_tag(at, name, item),
        Err(e) => return Err(e.into()),
    }
    if !matches!(item.what, Piece::Link(_)) {
        // After its owner, as changing that takes some of them away. It cannot be a link: it has
        // just been made, and nobody else is in the folder.
        chmodat(at, name, Mode::from_raw_mode(item.mode), AtFlags::empty())?;
    }
    times(at, name, item)
}

/// The same, with who it should be of written beside it.
fn keep_tag(at: &OwnedFd, name: &Path, item: &Item) -> io::Result<()> {
    if !matches!(item.what, Piece::Link(_)) {
        let is_folder = item.what == Piece::Directory;
        let least = if is_folder { 0o700 } else { 0o600 };
        chmodat(
            at,
            name,
            Mode::from_raw_mode(item.mode | least),
            AtFlags::empty(),
        )?;
        if item.user != 0 || item.group != 0 || item.mode & least != least {
            let kind = if is_folder {
                libc_mode::FOLDER
            } else {
                libc_mode::FILE
            };
            let tag = [item.user, item.group, item.mode | kind, 0].map(u32::to_ne_bytes);
            let how = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let file = openat(at, name, how, Mode::empty())?;
            match fsetxattr(&file, TAG, tag.as_flattened(), XattrFlags::empty()) {
                // The disks of some clusters, as Lustre, have no place for it.
                Err(Errno::OPNOTSUPP) => {}
                done => done?,
            }
        }
    }
    times(at, name, item)
}

/// Gives something its extended attributes. Not all disks have them, nor may everybody give rights: a
/// container has the file all the same.
fn note(at: &OwnedFd, name: &Path, extra: &BTreeMap<String, Vec<u8>>) {
    let how = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let Ok(file) = openat(at, name, how, Mode::empty()) else {
        return;
    };
    for (name, value) in extra {
        let _ = fsetxattr(&file, &*encode(name), value, XattrFlags::empty());
    }
}

/// Asks for something that says how much it has, first with the room that is nearly always enough.
fn roomy(mut ask: impl FnMut(&mut [u8]) -> Result<usize, Errno>) -> Option<Vec<u8>> {
    for room in [256, 64 << 10] {
        let mut bytes = vec![0; room];
        match ask(&mut bytes) {
            Ok(size) => {
                bytes.truncate(size);
                return Some(bytes);
            }
            Err(Errno::RANGE) => {}
            Err(_) => break,
        }
    }
    None
}

/// Those that something has. Nothing if it has none, as almost all.
fn notes(at: &BorrowedFd, name: &CStr, kind: FileType) -> Notes {
    if !matches!(kind, FileType::RegularFile | FileType::Directory) {
        return None;
    }
    let how = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = openat(at, name, how, Mode::empty()).ok()?;
    let names = roomy(|room| flistxattr(&file, room))?;
    let mut extra = Notes::None;
    for name in names.split(|b| *b == 0) {
        let text = decode(name);
        if !is_known(&text) {
            continue;
        }
        if let Some(value) = roomy(|room| fgetxattr(&file, name, room)) {
            extra.get_or_insert_default().insert(text, value);
        }
    }
    extra
}

/// The kinds of files in their mode.
mod libc_mode {
    pub const FOLDER: u32 = 0o040_000;
    pub const FILE: u32 = 0o100_000;
}

/// The user, the group and the mode that something has written beside it.
fn own_tag(at: &impl AsFd, name: &CStr, mode: u32) -> Option<[u32; 3]> {
    let kind = FileType::from_raw_mode(mode);
    if !matches!(kind, FileType::Directory | FileType::RegularFile) {
        return None;
    }
    let how = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = openat(at, name, how, Mode::empty()).ok()?;
    let mut tag = [0_u8; 16];
    (fgetxattr(&file, TAG, &mut tag[..]) == Ok(16)).then(|| {
        let (words, _) = tag.as_chunks::<4>();
        std::array::from_fn(|i| u32::from_ne_bytes(words[i]))
    })
}

/// Puts layers one over another in a new folder, the first one below, for where Linux does not do it.
/// Files are the same ones if they can be.
pub fn flatten(layers: &[PathBuf], to: &Path) -> io::Result<()> {
    fs::create_dir_all(to)?;
    for layer in layers {
        lay(&layer.join(FILES), to)?;
    }
    Ok(())
}

/// Gives a copy all that is known of the file that it comes from.
fn look_like(old: &File, new: &File) -> io::Result<()> {
    let found = old.metadata()?;
    let mut tag = [0_u8; 16];
    if fgetxattr(old, TAG, &mut tag[..]) == Ok(16) {
        fsetxattr(new, TAG, &tag, XattrFlags::empty())?;
    }
    new.set_permissions(found.permissions())?;
    new.set_modified(found.modified()?)
}

/// Puts what there is in a folder over what there is in another one.
pub fn lay(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, symlink};
    let clear = |path: &Path| match fs::symlink_metadata(path) {
        Ok(found) if found.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(_) => Ok(()),
    };
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let (old, new) = (entry.path(), to.join(entry.file_name()));
        let found = entry.metadata()?;
        let is_device = FileType::from_raw_mode(found.mode()) == FileType::CharacterDevice;
        if found.is_dir() {
            let folder = File::open(&old)?;
            let mut mark = [0; 2];
            let is_alone = fgetxattr(&folder, OPAQUE, &mut mark[..]) == Ok(1) && mark[0] == b'y';
            if is_alone || !fs::symlink_metadata(&new).is_ok_and(|n| n.is_dir()) {
                clear(&new)?;
                fs::create_dir(&new)?;
            }
            lay(&old, &new)?;
            let folder_to = File::open(&new)?;
            let mut tag = [0_u8; 16];
            if fgetxattr(&folder, TAG, &mut tag[..]) == Ok(16) {
                fsetxattr(&folder_to, TAG, &tag, XattrFlags::empty())?;
            }
            fs::set_permissions(&new, found.permissions())?;
            folder_to.set_modified(found.modified()?)?;
            continue;
        }
        clear(&new)?;
        if found.is_symlink() {
            let target = fs::read_link(&old)?;
            if target.as_os_str() != GONE {
                symlink(target, &new)?;
            }
        } else if found.is_file() && fs::hard_link(&old, &new).is_err() {
            fs::copy(&old, &new)?;
            look_like(&File::open(&old)?, &File::options().write(true).open(&new)?)?;
        } else if !found.is_file() && !is_device {
            // A queue: nothing else can be in a layer.
            mknodat(CWD, &new, FileType::Fifo, Mode::from_raw_mode(0o600), 0)?;
        }
    }
    Ok(())
}

fn times(at: &OwnedFd, name: &Path, item: &Item) -> io::Result<()> {
    let time = Timespec {
        tv_sec: item.changed.0,
        tv_nsec: item.changed.1.into(),
    };
    let times = Timestamps {
        last_access: time,
        last_modification: time,
    };
    Ok(utimensat(at, name, &times, AtFlags::SYMLINK_NOFOLLOW)?)
}

/// Gets a layer ready for a container to change it, or a new one.
pub fn reopen(path: &Path) -> io::Result<()> {
    match fs::remove_file(path.join(LIST)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    for name in [FILES, WORK] {
        let name = path.join(name);
        if !name.is_dir() {
            fs::create_dir_all(&name)?;
        }
    }
    Ok(())
}

/// Leaves what a container has changed as any other layer.
pub fn close(path: &Path) -> io::Result<()> {
    for entry in fs::read_dir(path)? {
        // What only a container needs.
        let entry = entry?;
        if entry.file_name() != FILES && entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
        }
    }
    let (list, _) = Pack::open(path)?;
    write_list(path, &list)
}

/// Makes at `to` a layer with what there is now in `from`, without some paths.
pub fn copy(from: &Path, to: &Path, without: &[String]) -> io::Result<()> {
    let (items, pack) = Pack::open(from)?;
    let mut writer = Writer::create(to)?;
    for item in items {
        if without.contains(&item.path) {
            continue;
        }
        match item.what {
            Piece::File(at, size) => writer.put(item, &mut pack.part(at, size)?)?,
            _ => writer.put(item, &mut io::empty())?,
        };
    }
    writer.finish()
}

/// Whether [`settle`] has nothing to do.
pub fn is_settled(path: &Path) -> bool {
    path.join(SETTLED).exists()
}

/// Gives the folders that a layer has only for what is in them what they are in the layers under
/// it, the nearest first, which have to be settled. The kernel would show how they are in this one.
pub fn settle(path: &Path, under: &[&Path]) -> io::Result<()> {
    let (items, pack) = Pack::open(path)?;
    let mut implied = BTreeSet::new();
    for item in &items {
        let mut folder = above(&item.path).0;
        while !folder.is_empty() && implied.insert(folder) {
            folder = above(folder).0;
        }
    }
    for item in items.iter().filter(|i| i.what == Piece::Directory) {
        implied.remove(item.path.trim_matches('/'));
    }
    let under = under.iter().map(|u| folder(&u.join(FILES)));
    let under = under.collect::<io::Result<Vec<_>>>()?;
    let how = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for path in implied {
        let (parent, last) = above(path);
        let last = name(last);
        let found = under.iter().find_map(|files| {
            let at = open_in(files, &name(parent), how).ok()?;
            Some((statat(&at, &last, AtFlags::SYMLINK_NOFOLLOW).ok()?, at))
        });
        let Some((status, at)) = found else {
            continue;
        };
        if FileType::from_raw_mode(status.st_mode) != FileType::Directory {
            continue;
        }
        let mut item = Item {
            path: path.to_owned(),
            mode: status.st_mode & 0o7777,
            user: status.st_uid,
            group: status.st_gid,
            changed: (status.st_mtime, status.st_mtime_nsec as u32),
            extra: None,
            what: Piece::Directory,
        };
        let text = CString::new(last.as_os_str().as_bytes())?;
        if let Some([user, group, mode]) = own_tag(&at, &text, status.st_mode) {
            (item.user, item.group, item.mode) = (user, group, mode & 0o7777);
        }
        // Through a link it is another folder, which is not only for this.
        let Ok(own) = open_in(&pack.files, &name(parent), how) else {
            continue;
        };
        let is_folder = statat(&own, &last, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|s| FileType::from_raw_mode(s.st_mode) == FileType::Directory);
        if is_folder {
            tag(&own, &last, &item)?;
        }
    }
    fs::write(path.join(SETTLED), [])
}

/// Deletes one.
pub fn discard(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        return fs::remove_dir_all(path);
    }
    fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn folders_that_are_not_named_are_as_under() {
        let top = std::env::temp_dir().join(format!("silobox-settle-{}", std::process::id()));
        fs::create_dir_all(&top).unwrap();
        let own = statat(CWD, &top, AtFlags::empty()).unwrap();
        let item = |path: &str, mode, what| Item {
            path: path.into(),
            mode,
            user: own.st_uid,
            group: own.st_gid,
            changed: (5, 0),
            extra: None,
            what,
        };
        let layer = |name: &str, items: Vec<Item>| {
            let path = top.join(name);
            let mut writer = Writer::create(&path).unwrap();
            for item in items {
                writer.put(item, &mut io::empty()).unwrap();
            }
            writer.finish().unwrap();
            path
        };
        let base = layer(
            "base",
            vec![
                item("tmp", 0o1777, Piece::Directory),
                item("a", 0o700, Piece::Directory),
                item("a/b", 0o711, Piece::Directory),
            ],
        );
        let file = Piece::File(0, 0);
        let one = layer("one", vec![item("tmp/f", 0o644, file.clone())]);
        let two = layer(
            "two",
            vec![
                item("a", 0o750, Piece::Directory),
                item("a/b/f", 0o644, file.clone()),
                item("tmp/new/f", 0o644, file),
            ],
        );
        settle(&base, &[]).unwrap();
        assert!(!is_settled(&one));
        settle(&one, &[&base]).unwrap();
        settle(&two, &[&one, &base]).unwrap();
        assert!(is_settled(&two));
        let mode = |path: PathBuf| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(one.join("files/tmp")), 0o1777);
        assert_eq!(mode(two.join("files/tmp")), 0o1777);
        assert_eq!(mode(two.join("files/a")), 0o750);
        assert_eq!(mode(two.join("files/a/b")), 0o711);
        assert_eq!(mode(two.join("files/tmp/new")), 0o755);
        fs::remove_dir_all(top).unwrap();
    }

    #[test]
    fn a_path_does_not_leave_its_folder() {
        use std::os::unix::fs::symlink;
        let top = std::env::temp_dir().join(format!("silobox-inside-{}", std::process::id()));
        fs::create_dir_all(top.join("a/b")).unwrap();
        fs::write(top.join("a/f"), "right").unwrap();
        for (name, to) in [
            ("a/up", "../../../a/f"),
            ("a/top", "/a"),
            ("a/b/out", "/../../etc"),
            ("round", "round"),
        ] {
            symlink(to, top.join(name)).unwrap();
        }
        let root = folder(&top).unwrap();
        for open in [open_in, open_by_hand] {
            let read = |path: &str| {
                let file = open(&root, Path::new(path), OFlags::RDONLY)?;
                Ok(io::read_to_string(File::from(file)).unwrap())
            };
            for path in [
                "a/f",
                "a/b/../f",
                "a/up",
                "a/top/f",
                "../../a/f",
                "a/top/top/up",
            ] {
                assert_eq!(read(path).as_deref(), Ok("right"), "{path}");
            }
            assert_eq!(read("a/b/out/passwd"), Err(Errno::NOENT));
            assert_eq!(read("round"), Err(Errno::LOOP));
            assert!(open(&root, Path::new("."), OFlags::RDONLY).is_ok());
            assert!(open(&root, Path::new("a/up"), OFlags::RDONLY | OFlags::NOFOLLOW).is_err());
        }
        fs::remove_dir_all(top).unwrap();
    }
}
