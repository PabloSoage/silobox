//! The disk, for the folders of this computer that a container uses. Nothing leads out of them:
//! macOS does not open what has a link in its path when it is told so.
//!
//! Who something belongs to and its mode are in an attribute, as only the administrator could
//! change them, and they are not of the users of this computer.

use std::ffi::CString;
use std::fs::File;
use std::io::Error;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;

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
const OWNER: &std::ffi::CStr = c"silobox.owner";
/// `O_NOFOLLOW_ANY`: it fails if there is any link in the path.
const NO_LINKS: i32 = 0x2000_0000;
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

/// A name of Linux as macOS can have it: all of them.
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

/// The error of Linux for one of macOS.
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
    let how = how | NO_LINKS | libc::O_CLOEXEC | libc::O_NONBLOCK;
    // SAFETY: the path is a text, and nobody else has the new one.
    unsafe {
        let file = libc::open(path.as_ptr(), how, 0o666);
        if file < 0 {
            return Err(failure());
        }
        Ok(File::from_raw_fd(file))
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

/// Leaves noted who something belongs to. If the disk cannot have it, there is nothing to do.
fn set_owner(file: &File, owner: Owner) {
    let bytes = owner_bytes(owner);
    // SAFETY: the bytes say their size.
    unsafe {
        let from = bytes.as_ptr().cast();
        libc::fsetxattr(file.as_raw_fd(), OWNER.as_ptr(), from, bytes.len(), 0, 0);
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
    let kind = u32::from(facts.st_mode) & KIND;
    let how = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let how = how
        | if kind == SYMBOLIC_LINK {
            libc::O_SYMLINK
        } else {
            libc::O_NOFOLLOW
        };
    let mut bytes = [0_u8; 12];
    let mut extra = Notes::None;
    // SAFETY: the sizes are the ones of what there is.
    let is_known = unsafe {
        let file = libc::openat(directory.as_raw_fd(), name.as_ptr(), how);
        file >= 0 && {
            let file = File::from_raw_fd(file);
            if matches!(kind, FILE | DIRECTORY) {
                extra = notes::of(&file);
            }
            let to = bytes.as_mut_ptr().cast();
            libc::fgetxattr(file.as_raw_fd(), OWNER.as_ptr(), to, 12, 0, 0) == 12
        }
    };
    let number =
        |i: usize| u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
    let owner = match is_known {
        true => Owner {
            user: number(0),
            group: number(4),
            mode: number(8) & !KIND,
        },
        // Nothing says who of the container it belongs to, so all may do what the owner here can.
        false => {
            let own = u32::from(facts.st_mode) >> 6 & 7;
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
            facts.st_nlink.into()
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
    let (directory, name) = place(path)?;
    let at = directory.as_raw_fd();
    let how = match what {
        What::File(_) => return make_file(path, owner).map(drop),
        What::Directory => {
            // SAFETY: the name is a text.
            done(unsafe { libc::mkdirat(at, name.as_ptr(), 0o777) })?;
            libc::O_RDONLY | libc::O_DIRECTORY
        }
        What::Link(to) => {
            let to = CString::new(silobox_common::encode(to)).map_err(|_| Errno::INVAL)?;
            // SAFETY: both are texts.
            done(unsafe { libc::symlinkat(to.as_ptr(), at, name.as_ptr()) })?;
            libc::O_RDONLY | libc::O_SYMLINK
        }
    };
    if let Ok(new) = open_other(path, how) {
        set_owner(&new, owner);
    }
    Ok(())
}

/// Opens a link itself, or what is not one.
fn open_other(path: &str, how: i32) -> Result<File, Errno> {
    if how & libc::O_SYMLINK == 0 {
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
    set_owner(&file, owner);
    // What runs in the container also does here.
    if owner.mode & 0o111 != 0 {
        // SAFETY: takes no pointers.
        unsafe { libc::fchmod(file.as_raw_fd(), 0o755) };
    }
    Ok(file)
}

/// Whether the disk of a directory tells `a` from `A`.
pub fn tells_case(path: &str) -> bool {
    /// `_PC_CASE_SENSITIVE`
    const TELLS: i32 = 11;
    // SAFETY: the path is a text.
    text(path).is_ok_and(|path| unsafe { libc::pathconf(path.as_ptr(), TELLS) } == 1)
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

/// Changes a file that is open. Who has no rights can write in it, but macOS does not let it change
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
        SYMBOLIC_LINK => open_other(path, libc::O_RDONLY | libc::O_SYMLINK)?,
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
        set_owner(file, owner);
        if kind == FILE {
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
        // SAFETY: there are the two that it wants.
        unsafe { libc::futimens(file.as_raw_fd(), [time; 2].as_ptr()) };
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

/// The path that macOS gives to something that is there, for the rest of this file.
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
    let (send, events) = std::sync::mpsc::channel::<Option<String>>();
    let Some(_stream) = events::Stream::new(path, send) else {
        return;
    };
    let above = path.trim_end_matches(SEPARATOR);
    while let Ok(first) = events.recv() {
        let mut lost = false;
        let mut paths = Vec::new();
        for event in std::iter::once(first).chain(std::iter::from_fn(|| events.try_recv().ok())) {
            let Some(event) = event else {
                lost = true;
                continue;
            };
            let rest = event.strip_prefix(above);
            let rest = rest.map(|r| r.trim_matches(SEPARATOR));
            paths.extend(rest.filter(|r| !r.is_empty()).map(str::to_owned));
        }
        paths.sort_unstable();
        paths.dedup();
        if lost {
            f(Vec::new());
        } else if !paths.is_empty() {
            f(paths);
        }
    }
}

/// `FSEvents`, which tells what changes in the disk.
mod events {
    use std::ffi::{CStr, CString, c_char, c_void};
    use std::ptr::{null, null_mut};
    use std::sync::mpsc::Sender;

    type Told = Sender<Option<String>>;
    type Callback =
        unsafe extern "C" fn(*const c_void, *const c_void, usize, *const *const c_char, *const u32);

    #[repr(C)]
    struct Context {
        version: isize,
        info: *mut c_void,
        retain: *const c_void,
        release: *const c_void,
        describe: *const c_void,
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeArrayCallBacks: c_void;
        fn CFStringCreateWithCString(
            how: *const c_void,
            text: *const c_char,
            form: u32,
        ) -> *const c_void;
        fn CFArrayCreate(
            how: *const c_void,
            values: *const *const c_void,
            count: isize,
            calls: *const c_void,
        ) -> *const c_void;
        fn CFRelease(what: *const c_void);
    }

    #[link(name = "CoreServices", kind = "framework")]
    unsafe extern "C" {
        #[allow(clippy::too_many_arguments, reason = "it is of macOS")]
        fn FSEventStreamCreate(
            how: *const c_void,
            callback: Callback,
            context: *const Context,
            paths: *const c_void,
            since: u64,
            latency: f64,
            flags: u32,
        ) -> *mut c_void;
        fn FSEventStreamSetDispatchQueue(stream: *mut c_void, queue: *mut c_void);
        fn FSEventStreamStart(stream: *mut c_void) -> u8;
        fn FSEventStreamStop(stream: *mut c_void);
        fn FSEventStreamInvalidate(stream: *mut c_void);
        fn FSEventStreamRelease(stream: *mut c_void);
    }

    unsafe extern "C" {
        fn dispatch_queue_create(name: *const c_char, how: *const c_void) -> *mut c_void;
    }

    pub struct Stream {
        stream: *mut c_void,
        /// Who is told, for as long as it is there.
        told: *mut Told,
    }

    unsafe extern "C" fn tell(
        _stream: *const c_void,
        told: *const c_void,
        count: usize,
        paths: *const *const c_char,
        flags: *const u32,
    ) {
        /// That something in there, or anything, has to be looked at again.
        const LOST: u32 = 7;
        // SAFETY: there are as many as it says, and whoever is told is there.
        unsafe {
            for i in 0..count {
                let path = match flags.add(i).read() & LOST {
                    0 => Some(CStr::from_ptr(paths.add(i).read())),
                    _ => None,
                };
                let path = path.map(|p| p.to_string_lossy().into_owned());
                let _ = (*told.cast::<Told>()).send(path);
            }
        }
    }

    impl Stream {
        pub fn new(path: &str, told: Told) -> Option<Self> {
            const UTF8: u32 = 0x0800_0100;
            const NOW: u64 = u64::MAX;
            /// Without waiting for the first one, and with the names of the files.
            const HOW: u32 = 2 | 0x10;
            const LATENCY: f64 = 0.02;
            let path = CString::new(path).ok()?;
            // SAFETY: all are of the kind that each function wants, and are released once.
            unsafe {
                let text = CFStringCreateWithCString(null(), path.as_ptr(), UTF8);
                if text.is_null() {
                    return None;
                }
                let paths = CFArrayCreate(null(), &text, 1, &raw const kCFTypeArrayCallBacks);
                let told = Box::into_raw(Box::new(told));
                let context = Context {
                    version: 0,
                    info: told.cast(),
                    retain: null(),
                    release: null(),
                    describe: null(),
                };
                let stream = FSEventStreamCreate(null(), tell, &context, paths, NOW, LATENCY, HOW);
                CFRelease(paths);
                CFRelease(text);
                if stream.is_null() {
                    drop(Box::from_raw(told));
                    return None;
                }
                let queue = dispatch_queue_create(c"silobox".as_ptr(), null_mut::<c_void>());
                FSEventStreamSetDispatchQueue(stream, queue);
                FSEventStreamStart(stream);
                Some(Self { stream, told })
            }
        }
    }

    impl Drop for Stream {
        fn drop(&mut self) {
            // SAFETY: as in `new`. After the second one, nobody is told any more.
            unsafe {
                FSEventStreamStop(self.stream);
                FSEventStreamInvalidate(self.stream);
                FSEventStreamRelease(self.stream);
                drop(Box::from_raw(self.told));
            }
        }
    }
}

/// Opens a serial port, as `/dev/cu.usbserial-1`.
pub fn open_port(name: &str) -> Result<File, Errno> {
    use std::os::unix::fs::OpenOptionsExt;
    if !name.starts_with("/dev/cu.") && !name.starts_with("/dev/tty.") {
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
