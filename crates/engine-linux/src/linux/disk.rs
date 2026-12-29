//! The disk, for the folders of this computer that a container uses. Nothing leads out of them:
//! Linux does not open what has a link in its path when it is told so.
//!
//! If this process is root, maybe only for some files, everything has its owner and its mode. If not,
//! they are in an attribute, as only root could change them.

use std::ffi::CString;
use std::fs::File;
use std::io::Error;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use silobox_common::Notes;

use crate::errno::Errno;
use crate::notes;
use crate::wire::{self, Want};

/// What is between the names of a path.
pub const SEPARATOR: char = '/';
/// The same, as text.
pub const SEPARATOR_TEXT: &str = "/";
/// What no name of a path has: here it would lead somewhere else.
pub const NEVER: [char; 1] = ['\0'];

/// The attribute with the owner, the group and the mode.
const OWNER: &std::ffi::CStr = c"user.silobox.owner";
/// `RESOLVE_NO_SYMLINKS`: it fails if there is any link in the path.
const NO_LINKS: u64 = 4;
/// The kind of a file, in its mode.
const KIND: u32 = 0o170_000;

/// Who owns something, and its mode, without what kind of thing it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Owner {
    pub user: u32,
    pub group: u32,
    pub mode: u32,
}

/// What something is.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum What {
    /// With its size.
    File(u64),
    Directory,
    /// Where it leads.
    Link(String),
}

/// Something in a directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub what: What,
    pub owner: Owner,
    /// When it was last written, in nanoseconds.
    pub written: i64,
    /// How many names it has, and what tells it from the other files of its disk.
    pub names: u32,
    pub index: u64,
    /// What it says besides.
    pub extra: Notes,
}

const SECOND: i64 = 1_000_000_000;

/// The time of Linux, in seconds and nanoseconds, of one of the disk.
pub fn time(written: i64) -> (i64, u32) {
    (
        written.div_euclid(SECOND),
        written.rem_euclid(SECOND) as u32,
    )
}

/// The other way round.
pub fn ticks((seconds, nanoseconds): (i64, u32)) -> i64 {
    seconds
        .saturating_mul(SECOND)
        .saturating_add(nanoseconds.into())
}

/// A name of the container as this disk can have it: all of them.
pub fn name_there(name: &str) -> String {
    name.to_owned()
}

/// And the other way round.
pub fn name_here(name: &str) -> String {
    name.to_owned()
}

fn failure() -> Errno {
    from_windows(&Error::last_os_error())
}

/// The error of the container for one of this computer.
pub fn from_windows(error: &Error) -> Errno {
    match error.raw_os_error() {
        Some(libc::ENOENT) => Errno::NOENT,
        // With a link in the path, it is as if it could not be used.
        Some(libc::EACCES | libc::ELOOP) => Errno::ACCES,
        Some(libc::EPERM) => Errno::PERM,
        Some(libc::EBUSY | libc::ETXTBSY) => Errno::BUSY,
        Some(libc::EROFS) => Errno::ROFS,
        Some(libc::ENOSPC | libc::EDQUOT) => Errno::NOSPC,
        Some(libc::EEXIST) => Errno::EXIST,
        Some(libc::EINVAL | libc::EILSEQ) => Errno::INVAL,
        Some(libc::ENOTEMPTY) => Errno::NOTEMPTY,
        Some(libc::ENAMETOOLONG) => Errno::NAMETOOLONG,
        Some(libc::ENOTDIR) => Errno::NOTDIR,
        Some(libc::EISDIR) => Errno::ISDIR,
        Some(libc::ENOMEM) => Errno::NOMEM,
        _ => Errno::IO,
    }
}

fn text(path: &str) -> Result<CString, Errno> {
    CString::new(path).map_err(|_| Errno::INVAL)
}

/// Each path is checked by whoever gets it, and none has links, so there is nothing else to say.
#[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
pub fn keep_to<'a>(paths: impl Iterator<Item = &'a str>) -> Result<(), String> {
    paths.for_each(drop);
    Ok(())
}

/// Opens something, never through a link.
fn open(path: &str, how: i32) -> Result<File, Errno> {
    let path = text(path)?;
    let mode = if how & libc::O_CREAT == 0 { 0 } else { 0o666 };
    let how = how | libc::O_CLOEXEC | libc::O_NONBLOCK;
    // As `struct open_how`.
    let ask = [how as u64, mode, NO_LINKS];
    // SAFETY: the path is a text, the structure has that size, and nobody else has the new one.
    unsafe {
        let (path, ask) = (path.as_ptr(), ask.as_ptr());
        let file = libc::syscall(libc::SYS_openat2, libc::AT_FDCWD, path, ask, 24);
        if file < 0 {
            return Err(failure());
        }
        Ok(File::from_raw_fd(file as i32))
    }
}

/// The same, if it is a file. Others could make this wait for ever.
fn open_file(path: &str, how: i32) -> Result<File, Errno> {
    let file = open(path, how)?;
    let kind = file.metadata().map_err(|e| from_windows(&e))?.file_type();
    match kind.is_file() {
        true => Ok(file),
        false if kind.is_dir() => Err(Errno::ISDIR),
        false => Err(Errno::ACCES),
    }
}

/// The directory where something is, and its name there.
fn place(path: &str) -> Result<(File, CString), Errno> {
    let (above, name) = path.rsplit_once(SEPARATOR).ok_or(Errno::INVAL)?;
    let above = if above.is_empty() { "/" } else { above };
    let directory = open(above, libc::O_RDONLY | libc::O_DIRECTORY)?;
    Ok((directory, text(name)?))
}

fn done(result: i32) -> Result<(), Errno> {
    if result == 0 { Ok(()) } else { Err(failure()) }
}

fn owner_bytes(owner: Owner) -> [u8; 12] {
    let mut out = [0; 12];
    out[..4].copy_from_slice(&owner.user.to_le_bytes());
    out[4..8].copy_from_slice(&owner.group.to_le_bytes());
    out[8..].copy_from_slice(&(owner.mode & !KIND).to_le_bytes());
    out
}

/// Whether what is made here can be of anybody.
fn is_root() -> bool {
    // SAFETY: takes nothing.
    unsafe { libc::geteuid() == 0 }
}

/// Makes something be of who it is, or leaves it noted. If the disk cannot have it, there is nothing to
/// do.
fn set_owner(file: &File, owner: Owner, is_link: bool) {
    let at = file.as_raw_fd();
    if is_root() {
        // Each change is one more thing for the disk to note, and what is new is often right already.
        let now = file.metadata();
        let is_of = |m: &std::fs::Metadata| (m.uid(), m.gid()) == (owner.user, owner.group);
        let is_like = |m: &std::fs::Metadata| m.mode() & !KIND == owner.mode & !KIND;
        let is_of = now.as_ref().is_ok_and(is_of);
        let is_like = is_of && now.as_ref().is_ok_and(is_like);
        // SAFETY: the name is a text, which is empty: it is about the file itself.
        unsafe {
            let own = libc::AT_EMPTY_PATH;
            if !is_of {
                libc::fchownat(at, c"".as_ptr(), owner.user, owner.group, own);
            }
            if !is_link && !is_like {
                libc::fchmod(at, owner.mode & !KIND);
            }
        }
        return;
    }
    let bytes = owner_bytes(owner);
    // SAFETY: the bytes say their size.
    unsafe {
        let from = bytes.as_ptr().cast();
        libc::fsetxattr(at, OWNER.as_ptr(), from, bytes.len(), 0);
    }
}

/// How something with a name in a directory is.
fn entry(directory: &File, name: &std::ffi::CStr) -> Result<Entry, Errno> {
    /// The path of something that is open, from where the rest can be asked by name.
    const NOT_THROUGH: i32 = libc::AT_SYMLINK_NOFOLLOW;
    // SAFETY: zeros are right for a structure of numbers, and there is room for it.
    let facts = unsafe {
        let mut facts: libc::stat = std::mem::zeroed();
        let at = directory.as_raw_fd();
        done(libc::fstatat(at, name.as_ptr(), &mut facts, NOT_THROUGH))?;
        facts
    };
    let kind = facts.st_mode & KIND;
    let how = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let mut bytes = [0_u8; 12];
    let is_noted = matches!(kind, FILE | DIRECTORY);
    let mut extra = Notes::None;
    // SAFETY: the sizes are the ones of what there is.
    let is_known = is_noted
        && unsafe {
            let file = libc::openat(directory.as_raw_fd(), name.as_ptr(), how);
            file >= 0 && {
                let file = File::from_raw_fd(file);
                extra = notes::of(&file);
                let to = bytes.as_mut_ptr().cast();
                !is_root() && libc::fgetxattr(file.as_raw_fd(), OWNER.as_ptr(), to, 12) == 12
            }
        };
    let number =
        |i: usize| u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
    let owner = match is_known {
        _ if is_root() => Owner {
            user: facts.st_uid,
            group: facts.st_gid,
            mode: facts.st_mode & !KIND,
        },
        true => Owner {
            user: number(0),
            group: number(4),
            mode: number(8) & !KIND,
        },
        // Nothing says who of the container it belongs to, so all may do what the owner here can.
        false => {
            let own = facts.st_mode >> 6 & 7;
            Owner {
                user: 0,
                group: 0,
                mode: own << 6 | own << 3 | own,
            }
        }
    };
    let what = match kind {
        DIRECTORY => What::Directory,
        FILE => What::File(facts.st_size.cast_unsigned()),
        SYMBOLIC_LINK => {
            let mut to = vec![0_u8; 4096];
            let at = directory.as_raw_fd();
            // SAFETY: it says how much room there is.
            let size =
                unsafe { libc::readlinkat(at, name.as_ptr(), to.as_mut_ptr().cast(), to.len()) };
            to.truncate(usize::try_from(size).map_err(|_| failure())?);
            What::Link(silobox_common::decode(&to))
        }
        // Devices, sockets and pipes of this computer are not for the container.
        _ => return Err(Errno::ACCES),
    };
    Ok(Entry {
        name: silobox_common::decode(name.to_bytes()),
        what,
        owner,
        written: ticks((facts.st_mtime, facts.st_mtime_nsec as u32)),
        names: if kind == DIRECTORY {
            1
        } else {
            facts.st_nlink as u32
        },
        index: facts.st_ino,
        extra,
    })
}

/// All that there is in a directory.
pub fn list(path: &str) -> Result<Vec<Entry>, Errno> {
    if wire::asks() {
        return wire::ask(&Want::List(path.into()));
    }
    let directory = open(path, libc::O_RDONLY | libc::O_DIRECTORY)?;
    let other = directory.try_clone().map_err(|e| from_windows(&e))?;
    let mut out = Vec::new();
    // SAFETY: the descriptor is only of the list from then on, and each entry is there until the
    // next one is asked for.
    unsafe {
        let all = libc::fdopendir(other.into_raw_fd());
        if all.is_null() {
            return Err(failure());
        }
        loop {
            let next = libc::readdir(all);
            if next.is_null() {
                break;
            }
            let name = std::ffi::CStr::from_ptr((&raw const (*next).d_name).cast());
            if !matches!(name.to_bytes(), b"." | b"..") {
                // It may have gone away meanwhile.
                out.extend(entry(&directory, name));
            }
        }
        libc::closedir(all);
    }
    Ok(out)
}

/// How something is now.
pub fn look(path: &str) -> Result<Entry, Errno> {
    if wire::asks() {
        return wire::ask(&Want::Look(path.into()));
    }
    let (directory, name) = place(path)?;
    entry(&directory, &name)
}

/// Opens a file to read it.
pub fn to_read(path: &str) -> Result<File, Errno> {
    if wire::asks() {
        return wire::ask_file(&Want::Read(path.into()));
    }
    open_file(path, libc::O_RDONLY)
}

/// Part of a file, and the size of all of it. What is past its end is not there.
pub fn read(path: &str, start: u64, size: usize) -> Result<(Vec<u8>, u64), Errno> {
    let file = to_read(path)?;
    let whole = file.metadata().map_err(|e| from_windows(&e))?.len();
    let mut buffer = vec![0; size];
    let mut done = 0;
    while done < size {
        match file.read_at(&mut buffer[done..], start + done as u64) {
            Ok(0) => break,
            Ok(part) => done += part,
            Err(error) => return Err(from_windows(&error)),
        }
    }
    buffer.truncate(done);
    Ok((buffer, whole))
}

/// Opens a file to read and run it.
pub fn to_run(path: &str) -> Result<File, Errno> {
    if wire::asks() {
        return wire::ask_file(&Want::Map(path.into()));
    }
    open_file(path, libc::O_RDONLY)
}

/// Makes something that is not there yet. Files are empty.
pub fn make(path: &str, what: &What, owner: Owner) -> Result<(), Errno> {
    if wire::asks() {
        return wire::ask(&Want::Make(path.into(), what.clone(), owner));
    }
    if matches!(what, What::File(_)) {
        return make_file(path, owner).map(drop);
    }
    let (directory, name) = place(path)?;
    let at = directory.as_raw_fd();
    let how = match what {
        What::File(_) => return Err(Errno::INVAL),
        What::Directory => {
            // SAFETY: the name is a text.
            done(unsafe { libc::mkdirat(at, name.as_ptr(), 0o777) })?;
            libc::O_RDONLY | libc::O_DIRECTORY
        }
        What::Link(to) => {
            let to = CString::new(silobox_common::encode(to)).map_err(|_| Errno::INVAL)?;
            // SAFETY: both are texts.
            done(unsafe { libc::symlinkat(to.as_ptr(), at, name.as_ptr()) })?;
            LINK
        }
    };
    if let Ok(new) = open_other(path, how) {
        set_owner(&new, owner, how == LINK);
    }
    Ok(())
}

/// How to open a link itself, only to know about it.
const LINK: i32 = libc::O_PATH | libc::O_NOFOLLOW;

/// Opens a link itself, or what is not one.
fn open_other(path: &str, how: i32) -> Result<File, Errno> {
    if how != LINK {
        return open(path, how);
    }
    let (directory, name) = place(path)?;
    // SAFETY: the name is a text, and nobody else has the new one.
    unsafe {
        let how = how | libc::O_CLOEXEC;
        let file = libc::openat(directory.as_raw_fd(), name.as_ptr(), how);
        if file < 0 {
            return Err(failure());
        }
        Ok(File::from_raw_fd(file))
    }
}

/// Makes a file that is not there yet, and leaves it open to change it.
pub fn make_file(path: &str, owner: Owner) -> Result<File, Errno> {
    if wire::asks() {
        return wire::ask_file(&Want::New(path.into(), owner));
    }
    let file = open(path, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL)?;
    set_owner(&file, owner, false);
    // What runs in the container also does here.
    if !is_root() && owner.mode & 0o111 != 0 {
        // SAFETY: takes no pointers.
        unsafe { libc::fchmod(file.as_raw_fd(), 0o755) };
    }
    Ok(file)
}

/// Whether the disk of a directory tells `a` from `A`: nearly all do in Linux.
pub fn tells_case(_path: &str) -> bool {
    true
}

/// What to change in a file.
#[derive(Default)]
pub struct Changes<'a> {
    /// Its size, after the smallest that it has had since the last time: what was above that is
    /// zeros.
    pub size: Option<(u64, u64)>,
    /// What it has, and where.
    pub parts: Vec<(u64, &'a [u8])>,
    /// Whose it is.
    pub owner: Option<Owner>,
    /// When it changed, if that has to be set.
    pub written: Option<i64>,
    /// Whether to wait until the disk has it.
    pub lasts: bool,
    /// With `lasts`: whether it may still be in the memory of the disk, as another file that lasts
    /// comes after it, and then the disk writes all.
    pub not_last: bool,
}

/// Takes away a file, or a directory with nothing in it.
pub fn remove(path: &str, is_directory: bool) -> Result<(), Errno> {
    if wire::asks() {
        return wire::ask(&Want::Remove(path.into(), is_directory));
    }
    let (directory, name) = place(path)?;
    let how = if is_directory { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: the name is a text.
    done(unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), how) })
}

/// Gives something another name, in the place of what had it.
pub fn rename(from: &str, to: &str) -> Result<(), Errno> {
    if wire::asks() {
        return wire::ask(&Want::Rename(from.into(), to.into()));
    }
    let ((a, old), (b, new)) = (place(from)?, place(to)?);
    // SAFETY: both names are texts.
    done(unsafe { libc::renameat(a.as_raw_fd(), old.as_ptr(), b.as_raw_fd(), new.as_ptr()) })
}

/// Gives a file one more name.
pub fn name(from: &str, to: &str) -> Result<(), Errno> {
    if wire::asks() {
        return wire::ask(&Want::Name(from.into(), to.into()));
    }
    let ((a, old), (b, new)) = (place(from)?, place(to)?);
    // SAFETY: both names are texts.
    done(unsafe { libc::linkat(a.as_raw_fd(), old.as_ptr(), b.as_raw_fd(), new.as_ptr(), 0) })
}

/// Opens a file to change it.
pub fn to_change(path: &str) -> Result<File, Errno> {
    if wire::asks() {
        return wire::ask_file(&Want::Change(path.into()));
    }
    open_file(path, libc::O_RDWR)
}

/// The kinds of things in the disk, as Linux says them in their modes.
pub const DIRECTORY: u32 = 0o040_000;
pub const FILE: u32 = 0o100_000;
pub const SYMBOLIC_LINK: u32 = 0o120_000;

/// Changes a file that is open. Who has no rights can write in it, but Linux does not let it change
/// whose it is nor its time, even so: that is asked for by its path.
pub fn change_file(path: &str, file: &File, changes: &Changes) -> Result<(u64, i64), Errno> {
    if !wire::asks() || changes.owner.is_none() && changes.written.is_none() {
        return change(file, FILE, changes);
    }
    let contents = Changes {
        size: changes.size,
        parts: changes.parts.clone(),
        ..Changes::default()
    };
    change(file, FILE, &contents)?;
    change_other(path, FILE, changes.owner, changes.written)?;
    let end = Changes {
        lasts: changes.lasts,
        not_last: changes.not_last,
        ..Changes::default()
    };
    change(file, FILE, &end)
}

/// Changes something without its contents: whose it is, and its time. Returns its size and its time as they
/// are left.
pub fn change_other(
    path: &str,
    kind: u32,
    owner: Option<Owner>,
    written: Option<i64>,
) -> Result<(u64, i64), Errno> {
    if wire::asks() {
        return wire::ask(&Want::ChangeOther(path.into(), kind, owner, written));
    }
    let other = match kind {
        SYMBOLIC_LINK => open_other(path, LINK)?,
        FILE => open_file(path, libc::O_RDONLY)?,
        _ => open(path, libc::O_RDONLY | libc::O_DIRECTORY)?,
    };
    let changes = Changes {
        owner,
        written,
        ..Changes::default()
    };
    change(&other, kind, &changes)
}

/// Leaves something with these extended attributes.
pub fn note(path: &str, extra: &Notes) -> Result<(), Errno> {
    if wire::asks() {
        return wire::ask(&Want::Note(path.into(), extra.clone()));
    }
    let file = open(path, libc::O_RDONLY)?;
    let kind = file.metadata().map_err(|e| from_windows(&e))?.file_type();
    if !kind.is_file() && !kind.is_dir() {
        return Err(Errno::ACCES);
    }
    notes::set(&file, extra)
}

/// Changes something of this kind. Returns its size and its time as they are left.
pub fn change(file: &File, kind: u32, changes: &Changes) -> Result<(u64, i64), Errno> {
    let bad = |e: Error| from_windows(&e);
    if let Some((least, size)) = changes.size {
        if least < size {
            file.set_len(least).map_err(bad)?;
        }
        file.set_len(size).map_err(bad)?;
    }
    for &(at, bytes) in &changes.parts {
        file.write_all_at(bytes, at).map_err(bad)?;
    }
    if let Some(owner) = changes.owner {
        set_owner(file, owner, kind == SYMBOLIC_LINK);
        if kind == FILE && !is_root() {
            // What runs in the container also does here.
            let mode = if owner.mode & 0o111 != 0 {
                0o755
            } else {
                0o644
            };
            // SAFETY: takes no pointers.
            unsafe { libc::fchmod(file.as_raw_fd(), mode) };
        }
    }
    if let Some(written) = changes.written {
        let (seconds, nanoseconds) = time(written);
        let time = libc::timespec {
            tv_sec: seconds,
            tv_nsec: nanoseconds.into(),
        };
        // SAFETY: there are the two that it wants, and the name is empty: it is about the file itself.
        unsafe {
            let (own, none) = (libc::AT_EMPTY_PATH, c"".as_ptr());
            libc::utimensat(file.as_raw_fd(), none, [time; 2].as_ptr(), own);
        }
    }
    if changes.lasts && kind == FILE {
        if changes.not_last {
            // SAFETY: takes no pointers.
            unsafe { libc::fsync(file.as_raw_fd()) };
        } else {
            file.sync_all().map_err(bad)?;
        }
    }
    let facts = file.metadata().map_err(bad)?;
    let written = ticks((facts.mtime(), facts.mtime_nsec() as u32));
    Ok((facts.len(), written))
}

/// The path that Linux gives to something that is there, for the rest of this file.
pub fn real(path: &Path) -> Result<String, String> {
    let bad = |what: String| format!("{}: {what}", path.display());
    if wire::asks() {
        // The other half has looked for it already.
        return Ok(path.to_string_lossy().into_owned());
    }
    let real = std::fs::canonicalize(path).map_err(|e| bad(e.to_string()))?;
    let real = real.into_os_string().into_string();
    real.map_err(|_| bad("not valid Unicode".into()))
}

/// Calls `f` each time that something changes under a directory, with the paths from it. With
/// nothing, there have been too many. Only returns if the directory cannot be watched any more.
pub fn watch(path: &str, mut f: impl FnMut(Vec<String>)) {
    if wire::asks() {
        return wire::follow(&Want::Watch(path.into()), f);
    }
    let Some(mut tree) = Watched::new(path) else {
        return;
    };
    let mut last: Option<Instant> = None;
    loop {
        // One change is told at once. Many are told together, most of them once: they are of the container
        // itself, that would have to stop for each.
        if last.is_some_and(|l| l.elapsed() < Duration::from_millis(20)) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let Some(paths) = tree.next() else { return };
        f(paths);
        last = Some(Instant::now());
    }
}

/// A directory that is looked at, with all that it has inside.
struct Watched {
    file: File,
    above: String,
    /// The path of each directory from the first, by the number that Linux gives it.
    names: std::collections::HashMap<i32, String>,
}

impl Watched {
    fn new(above: &str) -> Option<Self> {
        // SAFETY: takes no pointers, and nobody else has the new one.
        let file = unsafe {
            let file = libc::inotify_init1(libc::IN_CLOEXEC);
            if file < 0 {
                return None;
            }
            File::from_raw_fd(file)
        };
        let mut it = Self {
            file,
            above: above.trim_end_matches(SEPARATOR).to_owned(),
            names: std::collections::HashMap::new(),
        };
        it.add("").then_some(it)
    }

    /// Looks at one more directory, and at those that it has.
    fn add(&mut self, name: &str) -> bool {
        const WHAT: u32 = libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_MODIFY
            | libc::IN_ATTRIB
            | libc::IN_MOVED_FROM
            | libc::IN_MOVED_TO
            | libc::IN_ONLYDIR
            | libc::IN_DONT_FOLLOW;
        let path = match name {
            "" if self.above.is_empty() => SEPARATOR_TEXT.to_owned(),
            "" => self.above.clone(),
            name => format!("{}/{name}", self.above),
        };
        let Ok(own) = text(&path) else { return false };
        // SAFETY: the path is a text.
        let number = unsafe { libc::inotify_add_watch(self.file.as_raw_fd(), own.as_ptr(), WHAT) };
        if number < 0 {
            return false;
        }
        self.names.insert(number, name.to_owned());
        for entry in std::fs::read_dir(path).into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                let last = entry.file_name().to_string_lossy().into_owned();
                self.add(&join(name, &last));
            }
        }
        true
    }

    /// Waits for something to change. With nothing, there has been too much. `None` if the first one is
    /// not there any more.
    fn next(&mut self) -> Option<Vec<String>> {
        use std::io::Read;
        const HEADER: usize = size_of::<libc::inotify_event>();
        let mut bytes = vec![0; 64 << 10];
        let size = self.file.read(&mut bytes).ok()?;
        let mut rest = &bytes[..size];
        let (mut out, mut lost) = (Vec::new(), false);
        while let Some((header, after)) = rest.split_at_checked(HEADER) {
            let word = |i: usize| u32::from_ne_bytes(std::array::from_fn(|n| header[i * 4 + n]));
            let (number, what, length) = (word(0).cast_signed(), word(1), word(3) as usize);
            let (name, next) = after.split_at_checked(length)?;
            rest = next;
            lost |= what & libc::IN_Q_OVERFLOW != 0;
            if what & libc::IN_IGNORED != 0 {
                if self.names.remove(&number).is_some_and(|n| n.is_empty()) {
                    return None;
                }
                continue;
            }
            let Some(above) = self.names.get(&number) else {
                continue;
            };
            let name = name.split(|&b| b == 0).next().unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let path = join(above, &silobox_common::decode(name));
            let is_new = what & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0;
            if is_new && what & libc::IN_ISDIR != 0 {
                self.add(&path);
            }
            out.push(path);
        }
        out.sort_unstable();
        out.dedup();
        Some(if lost { Vec::new() } else { out })
    }
}

fn join(above: &str, name: &str) -> String {
    if above.is_empty() {
        name.to_owned()
    } else {
        format!("{above}/{name}")
    }
}

/// Opens a serial port, as `/dev/ttyUSB0`.
pub fn open_port(name: &str) -> Result<File, Errno> {
    use std::os::unix::fs::OpenOptionsExt;
    if !name.starts_with("/dev/tty") {
        return Err(Errno::NODEV);
    }
    let mut how = std::fs::OpenOptions::new();
    // Without waiting for somebody to be at the other end.
    how.read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    how.open(name).map_err(|e| match e.raw_os_error() {
        Some(libc::EBUSY) => Errno::BUSY,
        _ => Errno::NODEV,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_come_back() {
        for time in [(0, 0), (1_700_000_000, 999_999_999), (-1, 5)] {
            assert_eq!(super::time(ticks(time)), time);
        }
    }

    #[test]
    fn links_lead_nowhere() {
        let base = std::env::temp_dir().join(format!("silobox-disk-{}", std::process::id()));
        std::fs::create_dir_all(base.join("a")).unwrap();
        let base = real(&base).unwrap();
        let owner = Owner {
            user: 7,
            group: 8,
            mode: 0o640,
        };
        make_file(&format!("{base}/a/file"), owner).unwrap();
        make(&format!("{base}/link"), &What::Link("a".into()), owner).unwrap();
        assert_eq!(look(&format!("{base}/a/file")).unwrap().owner, owner);
        let link = look(&format!("{base}/link")).unwrap();
        assert_eq!(link.what, What::Link("a".into()));
        assert!(to_read(&format!("{base}/link/file")).is_err());
        assert_eq!(list(&base).unwrap().len(), 2);
        std::fs::remove_dir_all(base).unwrap();
    }
}
