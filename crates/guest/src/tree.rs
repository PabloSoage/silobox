//! The files that the container sees: what it has changed over the ones of its image, as
//! `overlayfs` does when somebody can use it.
//!
//! In the upper folder, something that has been deleted is a link to [`GONE`]. A folder that is made
//! again has one of them for each thing that there was, so what there is under an upper folder that
//! exists is always to be seen.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use linux_raw_sys::errno::{
    EACCES, EBADF, EEXIST, ELOOP, ENODATA, ENOENT, ENOSYS, ENOTDIR, ENOTEMPTY, EOPNOTSUPP, EPERM,
    EROFS, EXDEV,
};
use linux_raw_sys::general::*;

use crate::path::{Path, under};
use crate::raw::{Result, own};
use crate::state::{Place, groups, number, seen, state, user};

/// Where the link that says that something is not there any more goes.
const GONE: &[u8] = b".silobox-gone";
/// The owner and the permissions of a file, as the container has to see them.
const TAG: &[u8] = b"user.silobox\0";
/// What the kernel calls the folder where a process is, and the start of those of its files.
const HERE: &[u8] = b"/proc/self/cwd";
const FILES: &[u8] = b"/proc/self/fd/";

const TYPE: u32 = 0o170_000;
const FOLDER: u32 = 0o040_000;
const LINK: u32 = 0o120_000;
const REGULAR: u32 = 0o100_000;

/// Who the kernel says that owns what is of this container.
pub static SELF: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];

/// Where something was found.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum From {
    /// In what the container has changed, where it can go on.
    Upper,
    /// In its image, that nobody changes.
    Lower,
    /// Outside. It may be that it cannot be changed.
    Outside(bool),
    /// Nowhere, but the folder where it would be is there.
    Nowhere,
}

/// Something that a program asked for by its path.
pub struct Found {
    /// Its path for the container, without links. Nothing for the root.
    pub inside: Path,
    /// The one for the kernel.
    pub real: Path,
    /// Where it is.
    pub from: From,
    /// Its kind and permissions.
    pub mode: u32,
    /// If it is nowhere, whether its folder is in what the container changes, and nothing says there
    /// that it has gone: it can be made without looking at anything else.
    pub is_new: bool,
}

/// What the kernel says of a path, without going through it if it is a link.
pub fn look(real: &Path) -> Result<stat> {
    // SAFETY: all of it can be zero.
    let mut out: stat = unsafe { core::mem::zeroed() };
    let to = &raw mut out as u64;
    // SAFETY: the path ends in a zero, and there is room.
    unsafe { own(__NR_newfstatat, [AT, real.at(), to, NOFOLLOW, 0])? };
    Ok(out)
}

/// The same of a file that is open.
fn look_in(file: usize) -> Result<stat> {
    // SAFETY: all of it can be zero.
    let mut out: stat = unsafe { core::mem::zeroed() };
    // SAFETY: there is room.
    unsafe { own(__NR_fstat, [file as u64, &raw mut out as u64, 0, 0, 0])? };
    Ok(out)
}

/// The same of what a link leads to.
fn look_through(real: &Path) -> Result<stat> {
    // SAFETY: all of it can be zero.
    let mut out: stat = unsafe { core::mem::zeroed() };
    let to = &raw mut out as u64;
    // SAFETY: the path ends in a zero, and there is room.
    unsafe { own(__NR_newfstatat, [AT, real.at(), to, 0, 0])? };
    Ok(out)
}

const AT: u64 = AT_FDCWD as i64 as u64;
const NOFOLLOW: u64 = AT_SYMLINK_NOFOLLOW as u64;

fn is(mode: u32, what: u32) -> bool {
    mode & TYPE == what
}

/// Whether something is there to say that there is nothing.
fn is_gone(real: &Path, found: &stat) -> bool {
    if !is(found.st_mode, LINK) || found.st_size as usize != GONE.len() {
        return false;
    }
    let mut to = [0_u8; GONE.len()];
    // SAFETY: there is room.
    let size = unsafe {
        let [at, size] = [to.as_mut_ptr() as u64, to.len() as u64];
        own(__NR_readlinkat, [AT, real.at(), at, size, 0])
    };
    size == Ok(GONE.len()) && to == GONE
}

/// The place of outside where a path is, and what is left of it.
fn place_of(inside: &[u8]) -> Option<(&'static Place, &[u8])> {
    let all = crate::state::places();
    let found = all.filter_map(|p| Some((p, under(inside, p.inside)?)));
    found.max_by_key(|(p, _)| p.inside.len())
}

/// Whether something is in a place of outside, by where it is.
pub fn is_outside(real: &Path) -> bool {
    let mut place = Path::new();
    let at = if is_open(real) {
        // SAFETY: the path ends in a zero, and there is room.
        let read =
            place.fill(|at, size| unsafe { own(__NR_readlinkat, [AT, real.at(), at, size, 0]) });
        if read.is_err() {
            return false;
        }
        &place
    } else {
        real
    };
    crate::state::places().any(|p| under(at.text(), p.outside).is_some())
}

/// Whether something is a device of USB.
pub fn is_usb(found: &Found) -> bool {
    is(found.mode, REGULAR) && place_of(found.inside.text()).is_some_and(|(p, _)| p.is_usb)
}

/// A path in one of the folders of the container.
fn join(folder: &[u8], inside: &[u8], real: &mut Path) -> Result<()> {
    real.cut(0);
    real.add(folder)?;
    real.add(inside)
}

/// That something was in the image and has gone. For the program it is as if it had never been.
const HIDDEN: i32 = 4094;

/// Finds what is at a path that has no links before its last part.
fn find(inside: &Path, real: &mut Path) -> Result<(From, stat)> {
    find_or_hidden(inside, real).map_err(|e| if e == HIDDEN { ENOENT as i32 } else { e })
}

/// The same, but it can also be [`HIDDEN`].
fn find_or_hidden(inside: &Path, real: &mut Path) -> Result<(From, stat)> {
    if let Some((place, rest)) = place_of(inside.text()) {
        join(place.outside, rest, real)?;
        return Ok((From::Outside(place.is_fixed), look(real)?));
    }
    join(state().upper, inside.text(), real)?;
    match look(real) {
        Ok(found) if is_gone(real, &found) => return Err(HIDDEN),
        Ok(found) => return Ok((From::Upper, found)),
        Err(e) if e == ENOENT as i32 => {}
        Err(e) => return Err(e),
    }
    join(state().lower, inside.text(), real)?;
    Ok((From::Lower, look(real)?))
}

/// The path for the container of a file that a program has open, or of where it is.
pub fn inside_of(file: i32) -> Result<Path> {
    let mut name = Path::new();
    if file == AT_FDCWD {
        name.add(HERE)?;
    } else {
        let mut digits = [0; 10];
        name.add(FILES)?;
        name.add(crate::state::decimal(file as u32, &mut digits))?;
    }
    let mut real = Path::new();
    // SAFETY: the path ends in a zero, and there is room.
    real.fill(|at, size| unsafe { own(__NR_readlinkat, [AT, name.at(), at, size, 0]) })
        .map_err(|_| linux_raw_sys::errno::EBADF as i32)?;
    from_real(real.text()).ok_or(ENOTDIR as i32)
}

/// The path for the container of one of the kernel.
pub fn from_real(real: &[u8]) -> Option<Path> {
    let state = state();
    let mut best: Option<(usize, &[u8], &[u8])> = None;
    for place in crate::state::places() {
        if let Some(rest) = under(real, place.outside)
            && best.is_none_or(|b| b.0 < place.outside.len())
        {
            best = Some((place.outside.len(), place.inside, rest));
        }
    }
    let (_, first, rest) = best.or_else(|| {
        let layers = [state.upper, state.lower].into_iter();
        layers
            .filter_map(|l| Some((0, b"".as_slice(), under(real, l)?)))
            .next()
    })?;
    let mut out = Path::of(first).ok()?;
    out.add(rest).ok()?;
    Some(out)
}

/// Folders of the image that are so in all their path, without links. As images do not change, this is
/// true for ever, and only what the container has over them has to be looked at.
struct Known {
    /// How many there are. They are only added, and those that are there do not change.
    count: AtomicUsize,
    /// Held by who adds one. Nobody waits for it.
    is_busy: AtomicBool,
    /// The last ones that were not here. To know one costs more than to use it once, and programs that
    /// end at once do not come back.
    last: [AtomicU64; 16],
    sums: [AtomicU64; Self::MOST],
    names: UnsafeCell<[[u8; Self::LONGEST]; Self::MOST]>,
}

// SAFETY: names are written before the count tells that they are there, by who holds the mark.
unsafe impl Sync for Known {}

static KNOWN: Known = Known {
    count: AtomicUsize::new(0),
    is_busy: AtomicBool::new(false),
    last: [const { AtomicU64::new(0) }; 16],
    sums: [const { AtomicU64::new(0) }; Known::MOST],
    names: UnsafeCell::new([[0; Known::LONGEST]; Known::MOST]),
};

impl Known {
    const MOST: usize = 128;
    const LONGEST: usize = 128;

    fn sum(name: &[u8]) -> u64 {
        name.iter().fold(0xcbf2_9ce4_8422_2325, |sum, byte| {
            (sum ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3)
        })
    }

    /// Whether a folder is one of them.
    fn has(&self, name: &[u8]) -> bool {
        let sum = Self::sum(name);
        let count = self.count.load(Ordering::Acquire);
        let all = self.names.get().cast::<[u8; Self::LONGEST]>();
        self.sums[..count].iter().enumerate().any(|(i, s)| {
            // SAFETY: the ones before the count are written, and nobody changes them.
            s.load(Ordering::Relaxed) == sum && unsafe { &(&(*all.add(i)))[..name.len()] } == name
        })
    }

    /// Looks at one, the second time that it is asked for.
    fn learn(&self, name: &[u8]) {
        let sum = Self::sum(name);
        if name.is_empty()
            || name.len() >= Self::LONGEST
            || self.last[sum as usize % 16].swap(sum, Ordering::Relaxed) != sum
            || self.is_busy.swap(true, Ordering::Acquire)
        {
            return;
        }
        let count = self.count.load(Ordering::Relaxed);
        if count < Self::MOST && !self.has(name) && Self::is_so(name) {
            // SAFETY: nobody reads it before the count says so, and only who holds the mark writes.
            let to = unsafe { &mut *self.names.get().cast::<[u8; Self::LONGEST]>().add(count) };
            to[..name.len()].copy_from_slice(name);
            self.sums[count].store(sum, Ordering::Relaxed);
            self.count.store(count + 1, Ordering::Release);
        }
        self.is_busy.store(false, Ordering::Release);
    }

    fn is_so(name: &[u8]) -> bool {
        let mut real = Path::new();
        let ends = (1..=name.len()).filter(|i| *i == name.len() || name[*i] == b'/');
        { ends }.all(|end| {
            join(state().lower, &name[..end], &mut real).is_ok()
                && look(&real).is_ok_and(|found| is(found.st_mode, FOLDER))
        })
    }
}

/// Whether the container surely has nothing of a path, asking only once. What it has deleted is a
/// link, and here the kernel stops at any.
fn is_untouched(text: &[u8]) -> bool {
    // Before Linux 5.6 this does not exist, and there it may be a filter that says so, which takes as
    // long as the call.
    static IS_THERE: AtomicBool = AtomicBool::new(true);
    if !IS_THERE.load(Ordering::Relaxed) {
        return false;
    }
    let mut real = Path::new();
    if join(state().upper, text, &mut real).is_err() {
        return false;
    }
    let how = open_how {
        flags: u64::from(O_PATH | O_CLOEXEC),
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS.into(),
    };
    let size = size_of::<open_how>() as u64;
    // SAFETY: the path ends in a zero, and the rest is there with that size.
    match unsafe {
        own(
            __NR_openat2,
            [AT, real.at(), &raw const how as u64, size, 0],
        )
    } {
        Err(e) if e == ENOENT as i32 => return true,
        Ok(file) => drop(File(file as i32)),
        Err(e) if e == ENOSYS as i32 || e == EPERM as i32 => {
            IS_THERE.store(false, Ordering::Relaxed)
        }
        Err(_) => {}
    }
    false
}

/// [`resolve`] for what is in one of the [`Known`] folders and the container has not changed. It says
/// nothing of what is not so clear.
fn resolve_known(path: &Path, followed: bool) -> Option<Found> {
    let text = path.text();
    let above = path.above();
    if text[0] != b'/' || !KNOWN.has(&text[..above]) || place_of(text).is_some() {
        return None;
    }
    let last = &text[above + 1..];
    if matches!(last, b"" | b"." | b"..") {
        return None;
    }
    let mut real = Path::new();
    if !is_untouched(text) {
        // What the container has of it, up to where it has nothing.
        let ends = (1..=text.len()).filter(|i| *i == text.len() || text[*i] == b'/');
        for end in ends {
            join(state().upper, &text[..end], &mut real).ok()?;
            match look(&real) {
                Err(e) if e == ENOENT as i32 => break,
                Ok(found) if end < text.len() && is(found.st_mode, FOLDER) => {}
                _ => return None,
            }
        }
    }
    let inside = Path::of(text).ok()?;
    join(state().lower, text, &mut real).ok()?;
    let (from, mode) = match look(&real) {
        Ok(found) if is(found.st_mode, LINK) && followed => return None,
        Ok(found) => (From::Lower, found.st_mode),
        Err(e) if e == ENOENT as i32 => {
            join(state().upper, text, &mut real).ok()?;
            (From::Nowhere, FOLDER)
        }
        Err(_) => return None,
    };
    Some(Found {
        inside,
        real,
        from,
        mode,
        is_new: false,
    })
}

/// Finds what a program calls `path`, from the folder that it has open as `at`. The last part, if
/// it is a link, is only gone through if it is to be `followed`.
pub fn resolve(at: i32, path: &Path, followed: bool) -> Result<Found> {
    if path.is_empty() {
        return Err(ENOENT as i32);
    }
    if let Some(found) = resolve_known(path, followed) {
        return Ok(found);
    }
    let found = resolve_all(at, path, followed);
    if let Ok(Found {
        from: From::Lower,
        inside,
        ..
    }) = &found
    {
        KNOWN.learn(&inside.text()[..inside.above()]);
    }
    found
}

/// [`resolve`], looking at each part.
fn resolve_all(at: i32, path: &Path, followed: bool) -> Result<Found> {
    let mut left = Path::of(path.text())?;
    let mut inside = if path.text()[0] == b'/' {
        Path::new()
    } else {
        inside_of(at)?
    };
    let mut out = Found {
        inside: Path::new(),
        real: Path::new(),
        from: From::Upper,
        mode: FOLDER,
        is_new: false,
    };
    // Whether the folder where it is is known to be in what the container changes, as the root is.
    let mut is_upper = path.text()[0] == b'/';
    let mut links = 0;
    let mut start = 0;
    // Whether what it is at has been looked up, and by `find`.
    let mut is_known = false;
    let mut is_found = false;
    loop {
        let text = left.text();
        while text.get(start) == Some(&b'/') {
            start += 1;
        }
        if start == text.len() {
            break;
        }
        let end = text[start..].iter().position(|b| *b == b'/');
        let end = end.map_or(text.len(), |e| e + start);
        let part = &text[start..end];
        // After a `/` it has to be a folder, and so links are gone through.
        let is_last = end == text.len();
        start = end;
        if out.from == From::Nowhere {
            return Err(ENOENT as i32);
        }
        if is_known && !is(out.mode, FOLDER) {
            return Err(ENOTDIR as i32);
        }
        match part {
            b"." => continue,
            b".." => {
                inside.up();
                (is_known, is_found, is_upper) = (false, false, false);
                out.from = From::Upper;
                continue;
            }
            _ => {}
        }
        inside.add(b"/")?;
        inside.add(part)?;
        (is_known, is_found) = (true, false);
        let goes_on = !is_last || followed;
        if let Some((place, rest)) = place_of(inside.text()).filter(|p| p.0.is_system) {
            if goes_on && is_program(place, rest) {
                left.cut(0);
                start = 0;
                left.add(state().program)?;
                inside.cut(0);
                continue;
            }
            // The kernel goes through what is its own.
            (out.from, out.mode) = (From::Outside(place.is_fixed), FOLDER);
            continue;
        }
        let found = match find_or_hidden(&inside, &mut out.real) {
            Err(e) if e == ENOENT as i32 || e == HIDDEN => {
                out.from = From::Nowhere;
                out.is_new = is_upper && e != HIDDEN && place_of(inside.text()).is_none();
                continue;
            }
            found => found?,
        };
        (out.from, out.mode) = (found.0, found.1.st_mode);
        is_upper = out.from == From::Upper;
        is_found = true;
        if is(out.mode, LINK) && goes_on {
            links += 1;
            if links > 40 {
                return Err(ELOOP as i32);
            }
            let mut to = Path::new();
            // SAFETY: the path ends in a zero, and there is room.
            to.fill(|at, size| unsafe { own(__NR_readlinkat, [AT, out.real.at(), at, size, 0]) })?;
            to.add(&left.text()[start..])?;
            if to.text().first() == Some(&b'/') {
                inside.cut(0);
                is_upper = true;
            } else {
                inside.up();
                is_upper = false;
            }
            left = to;
            start = 0;
            (is_known, is_found) = (false, false);
        }
    }
    let asks_folder = matches!(path.text().last(), Some(b'/'));
    if out.from == From::Nowhere {
        join(state().upper, inside.text(), &mut out.real)?;
    } else if let Some((place, rest)) = place_of(inside.text()).filter(|p| p.0.is_system) {
        join(place.outside, rest, &mut out.real)?;
        out.from = From::Outside(place.is_fixed);
        let found = if followed {
            look_through(&out.real)
        } else {
            look(&out.real)
        };
        match found {
            Ok(found) => out.mode = found.st_mode,
            Err(e) if e == EACCES as i32 && place.inside == b"/proc" => {
                // Android does not let applications see much of it, and there are copies.
                let mut copy = Path::of(state().upper)?;
                copy.up();
                copy.add(b"/own/proc")?;
                copy.add(rest)?;
                if let Ok(found) = look(&copy) {
                    (out.real, out.mode) = (copy, found.st_mode);
                }
            }
            Err(_) => {}
        }
    } else {
        if !is_found {
            let (from, found) = find(&inside, &mut out.real)?;
            (out.from, out.mode) = (from, found.st_mode);
        }
        if asks_folder && !is(out.mode, FOLDER) {
            return Err(ENOTDIR as i32);
        }
    }
    out.inside = inside;
    Ok(out)
}

/// Whether a path is the link of `/proc` to the program of this process.
pub fn is_program(place: &Place, rest: &[u8]) -> bool {
    if place.inside != b"/proc" {
        return false;
    }
    let Some(who) = rest
        .strip_suffix(b"/exe")
        .and_then(|r| r.strip_prefix(b"/"))
    else {
        return false;
    };
    who == b"self" || {
        // SAFETY: takes nothing.
        let own = unsafe { own(__NR_getpid, [0; 5]) };
        crate::state::number(who).is_some_and(|n| own == Ok(n as usize))
    }
}

/// The owner and permissions that the container gave to something: user, group, mode and device.
pub type Tag = [u32; 4];

/// Whether a path is the link of the kernel to a file that is open, which has to be gone through.
pub fn is_open(real: &Path) -> bool {
    real.text().starts_with(FILES)
}

/// The one that something has.
pub fn tag(real: &Path) -> Option<Tag> {
    let mut out: Tag = [0; 4];
    // SAFETY: the texts end in a zero, and there is room.
    let size = unsafe {
        let [name, to] = [TAG.as_ptr() as u64, out.as_mut_ptr() as u64];
        // The usual one, and the quickest: the kernel does not have to look for its path.
        if let Some(file) = real.text().strip_prefix(FILES).and_then(number) {
            match own(__NR_fgetxattr, [file.into(), name, to, 16, 0]) {
                // It is open only as a path.
                Err(e) if e == EBADF as i32 => {}
                size => return (size == Ok(16)).then_some(out),
            }
        }
        let call = if is_open(real) {
            __NR_getxattr
        } else {
            __NR_lgetxattr
        };
        own(call, [real.at(), name, to, 16, 0])
    };
    (size == Ok(16)).then_some(out)
}

/// Gives it one. The disks of some clusters, as Lustre, have no place for it: there everything is of
/// root, as it is without this, and only a device cannot be made.
pub fn set_tag(real: &Path, tag: &Tag) -> Result<()> {
    // SAFETY: the texts end in a zero, and it is that long.
    let done = unsafe {
        let [name, from] = [TAG.as_ptr() as u64, tag.as_ptr() as u64];
        let number = if is_open(real) {
            __NR_setxattr
        } else {
            __NR_lsetxattr
        };
        own(number, [real.at(), name, from, 16, 0]).map(drop)
    };
    match done {
        Err(e) if e == EOPNOTSUPP as i32 && tag[3] == 0 => Ok(()),
        done => done,
    }
}

/// Whether a name is of what only this code uses.
pub fn is_tag(name: &[u8]) -> bool {
    name == &TAG[..TAG.len() - 1]
}

/// Whether a user of the container can do `what` with a file: read, write and run, as 4, 2 and 1.
/// For the kernel all are the same one.
fn allows(real: &Path, mode: u32, what: u32, who: u32, group: u32) -> Result<()> {
    if who == 0 || what == 0 {
        return Ok(());
    }
    let [own, its] = seen();
    let [user, its, mode, _] = tag(real).unwrap_or([own, its, mode, 0]);
    let all = if who == user {
        mode >> 6
    } else if group == its || groups().any(|g| g == its) {
        mode >> 3
    } else {
        mode
    };
    if all & what == what {
        Ok(())
    } else {
        Err(EACCES as i32)
    }
}

/// Changes what the kernel says of a file into what the container has to see.
pub fn dress(
    user: &mut u32,
    group: &mut u32,
    mode: &mut u32,
    device: Option<&mut u64>,
    tag: Option<Tag>,
) {
    let all = SELF.iter().zip(seen());
    for (who, (own, seen)) in [&mut *user, &mut *group].into_iter().zip(all) {
        let own = own.load(Ordering::Relaxed);
        *who = match *who {
            who if who == own => seen,
            0 => 0,
            _ => 65534,
        };
    }
    if let Some([u, g, m, d]) = tag {
        (*user, *group) = (u, g);
        *mode = m;
        if let Some(device) = device {
            *device = d.into();
        }
    }
}

/// Makes a folder of the image also be in what the container changes, and all those over it.
fn raise(inside: &[u8]) -> Result<()> {
    let mut at = 0;
    let (mut up, mut down) = (Path::new(), Path::new());
    while at < inside.len() {
        let end = inside[at + 1..].iter().position(|b| *b == b'/');
        at = end.map_or(inside.len(), |e| at + 1 + e);
        join(state().upper, &inside[..at], &mut up)?;
        match look(&up) {
            Err(e) if e == ENOENT as i32 => {}
            found => {
                found?;
                continue;
            }
        }
        join(state().lower, &inside[..at], &mut down)?;
        let from = look(&down)?;
        // SAFETY: the path ends in a zero.
        let made = unsafe { own(__NR_mkdirat, [AT, up.at(), 0o700, 0, 0]) };
        match made {
            // Another thread has been quicker.
            Err(e) if e == EEXIST as i32 => continue,
            made => drop(made?),
        }
        finish(&up, &down, &from)?;
    }
    Ok(())
}

/// Leaves a copy with the permissions, the time and the owner of the first one.
fn finish(up: &Path, down: &Path, from: &stat) -> Result<()> {
    if let Some(tag) = tag(down) {
        if !is(from.st_mode, LINK) {
            // It has to be able to write in it, and `umask` may have left nothing.
            // SAFETY: the path ends in a zero.
            unsafe { own(__NR_fchmodat, [AT, up.at(), 0o700, 0, 0])? };
        }
        set_tag(up, &tag)?;
    }
    let times = [
        from.st_atime,
        from.st_atime_nsec as _,
        from.st_mtime,
        from.st_mtime_nsec as _,
    ];
    // SAFETY: the paths end in a zero, and there are two times.
    unsafe {
        if !is(from.st_mode, LINK) {
            own(
                __NR_fchmodat,
                [AT, up.at(), (from.st_mode & 0o7777).into(), 0, 0],
            )?;
        }
        own(
            __NR_utimensat,
            [AT, up.at(), times.as_ptr() as u64, NOFOLLOW, 0],
        )?;
    }
    Ok(())
}

impl Found {
    /// Its folder in what the container changes, for something to be made there.
    pub fn raise_folder(&self) -> Result<()> {
        if let From::Outside(is_fixed) = self.from {
            return if is_fixed { Err(EROFS as i32) } else { Ok(()) };
        }
        raise(&self.inside.text()[..self.inside.above()])
    }

    /// Gets it ready to be changed: what is of the image is copied first. Without its contents, if
    /// they are not going to be `kept`.
    pub fn raise(&mut self, kept: bool) -> Result<()> {
        match self.from {
            From::Upper => return Ok(()),
            From::Outside(false) => return Ok(()),
            From::Outside(true) => return Err(EROFS as i32),
            From::Nowhere => return Err(ENOENT as i32),
            From::Lower => {}
        }
        if is(self.mode, FOLDER) {
            raise(self.inside.text())?;
        } else {
            self.raise_folder()?;
            let mut up = Path::new();
            join(state().upper, self.inside.text(), &mut up)?;
            copy(&self.real, &up, kept)?;
        }
        self.from = From::Upper;
        join(state().upper, self.inside.text(), &mut self.real)
    }

    /// Whether the image has something with this name.
    fn is_below(&self) -> bool {
        let mut down = Path::new();
        !matches!(self.from, From::Outside(_))
            && join(state().lower, self.inside.text(), &mut down).is_ok()
            && look(&down).is_ok()
    }

    /// Whether its user, or the one that it is if it is not `real`, can do that with it.
    pub fn allows(&self, what: u32, real: bool) -> Result<()> {
        if !matches!(self.from, From::Upper | From::Lower) {
            return Ok(());
        }
        let (who, group) = if real { (0, 3) } else { (1, 4) };
        allows(&self.real, self.mode, what, user(who), user(group))
    }

    /// Whether its user can change what there is in the folder where it is.
    pub fn allows_change(&self) -> Result<()> {
        if user(1) == 0 || place_of(self.inside.text()).is_some() {
            return Ok(());
        }
        let mut above = Path::of(self.inside.text())?;
        above.up();
        let mut real = Path::new();
        let (from, found) = find(&above, &mut real)?;
        if matches!(from, From::Outside(_)) {
            return Ok(());
        }
        allows(&real, found.st_mode, 3, user(1), user(4))
    }

    /// Leaves something new to its user, with the permissions that were asked for. This process can
    /// always use it, whatever they say and `umask` takes away. `file` is it, if it is open.
    pub fn give(&self, asked: u32, file: Option<usize>) -> Result<()> {
        let found = match file {
            Some(file) => look_in(file)?,
            None => look(&self.real)?,
        };
        let least = match found.st_mode & S_IFMT {
            FOLDER => 0o700,
            S_IFREG => 0o600,
            _ => return Ok(()),
        };
        // It was made with `least` too, and what is missing is because of `umask`.
        let mode = found.st_mode & (asked | !least);
        if found.st_mode & least != least {
            let whole = (found.st_mode & 0o7777 | least).into();
            // SAFETY: the path ends in a zero.
            unsafe { own(__NR_fchmodat, [AT, self.real.at(), whole, 0, 0])? };
        }
        let is_own = [0, seen()[0]].contains(&user(1)) || place_of(self.inside.text()).is_some();
        if is_own && mode & least == least {
            return Ok(());
        }
        let [user, group] = if is_own { seen() } else { [user(1), user(4)] };
        set_tag(&self.real, &[user, group, mode, 0])
    }

    /// Gets its name free for something new.
    pub fn make_room(&mut self) -> Result<()> {
        match self.from {
            From::Nowhere => {}
            _ => return Err(EEXIST as i32),
        }
        if self.is_new {
            // This is where it would be.
            return Ok(());
        }
        if let Some((place, rest)) = place_of(self.inside.text()) {
            if place.is_fixed {
                return Err(EROFS as i32);
            }
            return join(place.outside, rest, &mut self.real);
        }
        self.raise_folder()?;
        if look(&self.real).is_ok_and(|found| is_gone(&self.real, &found)) {
            remove(&self.real, 0)?;
        }
        Ok(())
    }

    /// After it has been made or put there, if it is a folder: nothing of the image is seen in it.
    pub fn cover(&self) -> Result<()> {
        if !self.is_below() {
            return Ok(());
        }
        let mut down = Path::new();
        join(state().lower, self.inside.text(), &mut down)?;
        if !is(look(&down)?.st_mode, FOLDER) {
            return Ok(());
        }
        let mut up = Path::new();
        join(state().upper, self.inside.text(), &mut up)?;
        let size = up.text().len();
        each(&down, |name| {
            up.cut(size);
            up.add(b"/")?;
            up.add(name)?;
            match hide(&up) {
                Err(e) if e != EEXIST as i32 => Err(e),
                _ => Ok(true),
            }
        })
    }

    /// Leaves its name with nothing, after what the container had there has gone.
    pub fn hide(&self) -> Result<()> {
        if !self.is_below() {
            return Ok(());
        }
        self.raise_folder()?;
        let mut up = Path::new();
        join(state().upper, self.inside.text(), &mut up)?;
        hide(&up)
    }

    /// Deletes it.
    pub fn remove(&mut self, is_folder: bool) -> Result<()> {
        let how = if is_folder { AT_REMOVEDIR } else { 0 };
        match self.from {
            From::Nowhere => return Err(ENOENT as i32),
            From::Outside(true) => return Err(EROFS as i32),
            From::Outside(false) => return remove(&self.real, how),
            _ => {}
        }
        if is(self.mode, FOLDER) != is_folder {
            let why = if is_folder {
                ENOTDIR
            } else {
                linux_raw_sys::errno::EISDIR
            };
            return Err(why as i32);
        }
        if is_folder {
            self.empty()?;
        }
        if self.from == From::Upper {
            remove(&self.real, how)?;
        }
        self.hide()
    }

    /// Makes sure that a folder has nothing to be seen, and takes away what says that it has gone.
    fn empty(&self) -> Result<()> {
        let mut up = Path::new();
        join(state().upper, self.inside.text(), &mut up)?;
        let size = up.text().len();
        let has_upper = self.from == From::Upper;
        let mut down = Path::new();
        join(state().lower, self.inside.text(), &mut down)?;
        if self.is_below() {
            each(&down, |name| {
                up.cut(size);
                up.add(b"/")?;
                up.add(name)?;
                let is_hidden = has_upper && look(&up).is_ok_and(|f| is_gone(&up, &f));
                if is_hidden {
                    Ok(true)
                } else {
                    Err(ENOTEMPTY as i32)
                }
            })?;
        }
        if !has_upper {
            return Ok(());
        }
        // First it has to be known that all of it can go.
        for deletes in [false, true] {
            up.cut(size);
            let folder = Path::of(up.text())?;
            each(&folder, |name| {
                up.cut(size);
                up.add(b"/")?;
                up.add(name)?;
                match look(&up) {
                    Ok(found) if !is_gone(&up, &found) => Err(ENOTEMPTY as i32),
                    _ if deletes => remove(&up, 0).map(|()| true),
                    _ => Ok(true),
                }
            })?;
        }
        Ok(())
    }

    /// Gives it another name.
    pub fn rename(&mut self, to: &mut Found, flags: u32) -> Result<()> {
        let is_folder = is(self.mode, FOLDER);
        if self.from == From::Nowhere {
            return Err(ENOENT as i32);
        }
        if to.from == From::Outside(true) {
            return Err(EROFS as i32);
        }
        let is_outside =
            |f: &Found| matches!(f.from, From::Outside(_)) || place_of(f.inside.text()).is_some();
        if is_outside(self) != is_outside(to) {
            return Err(EXDEV as i32);
        }
        if is_outside(self) {
            if to.from == From::Nowhere {
                to.make_room()?;
            }
            return rename(&self.real, &to.real, flags);
        }
        // As `overlayfs`: whoever moves a folder of the image copies it instead.
        if flags & RENAME_EXCHANGE != 0 || is_folder && self.is_below() {
            return Err(EXDEV as i32);
        }
        if flags & RENAME_NOREPLACE != 0 && to.from != From::Nowhere {
            return Err(EEXIST as i32);
        }
        if self.inside.text() == to.inside.text() {
            return Ok(());
        }
        self.raise(true)?;
        if to.from == From::Nowhere {
            to.make_room()?;
        } else if is(to.mode, FOLDER) != is_folder {
            let why = if is_folder {
                ENOTDIR
            } else {
                linux_raw_sys::errno::EISDIR
            };
            return Err(why as i32);
        } else {
            to.raise_folder()?;
            if is_folder {
                to.empty()?;
            }
            join(state().upper, to.inside.text(), &mut to.real)?;
        }
        rename(&self.real, &to.real, 0)?;
        if is_folder {
            to.cover()?;
        }
        self.hide()
    }
}

fn remove(real: &Path, how: u32) -> Result<()> {
    // SAFETY: the path ends in a zero.
    unsafe { own(__NR_unlinkat, [AT, real.at(), how.into(), 0, 0]).map(drop) }
}

fn rename(from: &Path, to: &Path, flags: u32) -> Result<()> {
    // SAFETY: the paths end in a zero.
    unsafe { own(__NR_renameat2, [AT, from.at(), AT, to.at(), flags.into()]).map(drop) }
}

/// Says that there is nothing at a path.
fn hide(up: &Path) -> Result<()> {
    let to = Path::of(GONE)?;
    // SAFETY: the paths end in a zero.
    unsafe { own(__NR_symlinkat, [to.at(), AT, up.at(), 0, 0]).map(drop) }
}

/// A file that closes itself.
pub struct File(pub i32);

impl File {
    /// Opens a path of the kernel.
    pub fn open(real: &Path, how: u32, mode: u32) -> Result<Self> {
        let how = how | O_CLOEXEC;
        // SAFETY: the path ends in a zero.
        let file = unsafe { own(__NR_openat, [AT, real.at(), how.into(), mode.into(), 0])? };
        Ok(Self(file as i32))
    }
}

impl Drop for File {
    fn drop(&mut self) {
        // SAFETY: it is of nobody else.
        let _ = unsafe { own(__NR_close, [self.0 as u64, 0, 0, 0, 0]) };
    }
}

/// Copies something that is not a folder, first with another name: nobody sees half of it.
pub fn copy(from: &Path, to: &Path, kept: bool) -> Result<()> {
    // One that is open is what the link of the kernel leads to.
    let (found, through) = if is_open(from) {
        (look_through(from)?, 0)
    } else {
        (look(from)?, O_NOFOLLOW)
    };
    let mut part = Path::of(&to.text()[..to.above()])?;
    let mut digits = [0; 10];
    // SAFETY: takes nothing.
    let thread = unsafe { own(__NR_gettid, [0; 5])? };
    part.add(b"/.silobox-part-")?;
    part.add(crate::state::decimal(thread as u32, &mut digits))?;
    let _ = remove(&part, 0);
    if is(found.st_mode, LINK) {
        let mut target = Path::new();
        // SAFETY: the paths end in a zero, and there is room.
        unsafe {
            target.fill(|at, size| own(__NR_readlinkat, [AT, from.at(), at, size, 0]))?;
            own(__NR_symlinkat, [target.at(), AT, part.at(), 0, 0])?;
        }
    } else if is(found.st_mode, REGULAR) {
        let new = File::open(&part, O_CREAT | O_EXCL | O_WRONLY, 0o600)?;
        if kept {
            let old = File::open(from, O_RDONLY | through, 0)?;
            // SAFETY: takes numbers.
            while unsafe { own(__NR_sendfile, [new.0 as u64, old.0 as u64, 0, 1 << 30, 0])? != 0 } {
            }
        }
    } else {
        // SAFETY: the path ends in a zero.
        unsafe {
            let mode = found.st_mode.into();
            own(__NR_mknodat, [AT, part.at(), mode, found.st_rdev, 0])?;
        }
    }
    finish(&part, from, &found)?;
    rename(&part, to, 0)
}

/// Goes through the names of a folder, until one is enough.
pub fn each(folder: &Path, mut what: impl FnMut(&[u8]) -> Result<bool>) -> Result<()> {
    let folder = File::open(folder, O_RDONLY | O_DIRECTORY | O_NOFOLLOW, 0)?;
    let mut buffer = [0_u64; 256];
    loop {
        let [at, size] = [buffer.as_mut_ptr() as u64, size_of_val(&buffer) as u64];
        // SAFETY: there is room.
        let size = unsafe { own(__NR_getdents64, [folder.0 as u64, at, size, 0, 0])? };
        if size == 0 {
            return Ok(());
        }
        let mut from = 0;
        while from < size {
            // SAFETY: the kernel has left whole entries.
            let (name, next, _) = unsafe { entry(at + from as u64) };
            from += next;
            if !matches!(name, b"." | b"..") && !what(name)? {
                return Ok(());
            }
        }
    }
}

/// The name, the size and the kind of an entry of a folder.
///
/// # Safety
///
/// There has to be one.
unsafe fn entry<'a>(at: u64) -> (&'a [u8], usize, u8) {
    // SAFETY: `linux_dirent64`: two numbers of 8 bytes, the size, the kind, and the name.
    unsafe {
        let size = (at as *const u8).add(16).cast::<u16>().read_unaligned() as usize;
        let kind = (at as *const u8).add(18).read();
        let name = core::ffi::CStr::from_ptr((at as *const core::ffi::c_char).add(19));
        (name.to_bytes(), size, kind)
    }
}

/// A folder that is being read, and has names in both sides.
#[derive(Clone, Copy)]
struct Reading {
    file: i32,
    number: u64,
    /// The one of the image, or nothing if it is over.
    below: i32,
}

const NOBODY: Reading = Reading {
    file: -1,
    number: 0,
    below: -1,
};

struct Readings(core::cell::UnsafeCell<[Reading; 32]>);
// SAFETY: only used by who has `TURN`.
unsafe impl Sync for Readings {}
static READINGS: Readings = Readings(core::cell::UnsafeCell::new([NOBODY; 32]));
static TURN: AtomicU32 = AtomicU32::new(0);

/// `getdents64`.
pub fn read_folder(file: i32, buffer: u64, size: u64) -> Result {
    // SAFETY: the program says that there is room.
    let plain = |file: i32| unsafe { own(__NR_getdents64, [file as u64, buffer, size, 0, 0]) };
    let mut real = Path::new();
    let (mut up, mut down) = (Path::new(), Path::new());
    let Ok(inside) = inside_of(file) else {
        return plain(file);
    };
    join(state().upper, inside.text(), &mut up)?;
    join(state().lower, inside.text(), &mut down)?;
    let mut digits = [0; 10];
    real.add(FILES)?;
    real.add(crate::state::decimal(file as u32, &mut digits))?;
    // SAFETY: all of it can be zero.
    let mut own_stat: stat = unsafe { core::mem::zeroed() };
    // SAFETY: there is room.
    unsafe { own(__NR_fstat, [file as u64, &raw mut own_stat as u64, 0, 0, 0])? };
    let is_merged = place_of(inside.text()).is_none()
        && look(&up).is_ok_and(|f| f.st_ino == own_stat.st_ino && f.st_dev == own_stat.st_dev)
        && look(&down).is_ok_and(|f| is(f.st_mode, FOLDER));
    if !is_merged {
        return plain(file);
    }
    // SAFETY: takes numbers.
    let is_start = unsafe { own(__NR_lseek, [file as u64, 0, SEEK_CUR.into(), 0, 0]) } == Ok(0);
    let known = with_readings(|all| {
        let place = all.iter_mut().find(|r| r.file == file)?;
        if is_start || place.number != own_stat.st_ino {
            let old = core::mem::replace(place, NOBODY);
            if old.number == own_stat.st_ino && old.below >= 0 {
                drop(File(old.below));
            }
            return None;
        }
        Some(place.below)
    });
    let below = match known {
        Some(-1) => return Ok(0),
        Some(below) => below,
        None => {
            loop {
                let got = plain(file)?;
                if got == 0 {
                    break;
                }
                let left = keep(buffer, got, |name, kind| {
                    if kind != DT_LNK as u8 && kind != DT_UNKNOWN as u8 {
                        return true;
                    }
                    let mut path = Path::new();
                    let done = path.add(up.text()).and(path.add(b"/")).and(path.add(name));
                    done.is_ok() && !look(&path).is_ok_and(|f| is_gone(&path, &f))
                });
                if left != 0 {
                    return Ok(left);
                }
            }
            let below = File::open(&down, O_RDONLY | O_DIRECTORY, 0)?;
            let number = own_stat.st_ino;
            let new = Reading {
                file,
                number,
                below: below.0,
            };
            let is_kept = with_readings(|all| {
                let place = all.iter_mut().find(|r| r.file == -1);
                place.map(|p| *p = new).is_some()
            });
            if !is_kept {
                return Err(linux_raw_sys::errno::EMFILE as i32);
            }
            let number = below.0;
            core::mem::forget(below);
            number
        }
    };
    loop {
        let got = plain(below)?;
        if got == 0 {
            with_readings(|all| {
                if let Some(place) = all.iter_mut().find(|r| r.file == file) {
                    place.below = -1;
                }
            });
            drop(File(below));
            return Ok(0);
        }
        let left = keep(buffer, got, |name, _| {
            let mut path = Path::new();
            let done = path.add(up.text()).and(path.add(b"/")).and(path.add(name));
            !matches!(name, b"." | b"..") && done.is_ok() && look(&path).is_err()
        });
        if left != 0 {
            return Ok(left);
        }
    }
}

/// Leaves in a buffer only the entries that are wanted, and returns what they take.
fn keep(buffer: u64, size: usize, is_wanted: impl Fn(&[u8], u8) -> bool) -> usize {
    let (mut from, mut to) = (0, 0);
    while from < size {
        // SAFETY: the kernel has left whole entries there.
        unsafe {
            let (name, next, kind) = entry(buffer + from as u64);
            if is_wanted(name, kind) {
                let place = buffer as *mut u8;
                core::ptr::copy(place.add(from), place.add(to), next);
                to += next;
            }
            from += next;
        }
    }
    to
}

/// Uses the list with nobody else in it, not even a signal of this thread.
fn with_readings<T>(what: impl FnOnce(&mut [Reading; 32]) -> T) -> T {
    let (all, mut old) = (u64::MAX, 0_u64);
    // SAFETY: there is room for both.
    unsafe {
        let _ = own(
            __NR_rt_sigprocmask,
            [
                SIG_BLOCK.into(),
                &raw const all as u64,
                &raw mut old as u64,
                8,
                0,
            ],
        );
    }
    while TURN
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    // SAFETY: nobody else is here.
    let out = what(unsafe { &mut *READINGS.0.get() });
    TURN.store(0, Ordering::Release);
    // SAFETY: it is there.
    unsafe {
        let _ = own(
            __NR_rt_sigprocmask,
            [SIG_SETMASK.into(), &raw const old as u64, 0, 8, 0],
        );
    }
    out
}

/// What the kernel answers when an attribute is not there.
pub const NO_ATTRIBUTE: i32 = ENODATA as i32;
