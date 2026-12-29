//! What closes a container without namespaces, when it is asked to be a sandbox.
//!
//! There, what makes a program see the files of its image lives in its own memory, so it keeps nobody
//! in. Here it is the kernel that does: a [filter](close) that nobody can take off refuses what has no
//! place in a sandbox, and leaves all that has a path, or another process, for this side to decide.
//! This side reads what is wanted, looks at whether it is of the container, and **does it itself**: what
//! the program writes in its memory meanwhile does not matter, as nobody reads it again.
//!
//! The kernel is only told to go on with what is a number, or with what only changes who asks.
//!
//! Paths come without links in them, as who asks has already gone through them, and so the folders are
//! opened one by one without following any. A link that is there now is one that somebody has just put.

use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use crate::asks::{self, Asked};
use crate::{seccomp, sys};

/// A folder or a file that the container sees, by its path here, and whether it can change it.
pub type Root = (Vec<u8>, bool);

/// How many at once. What may have to wait gets another one.
const WORKERS: usize = 4;

/// The calls with a path, or that change a file that may only be open to be read.
const PATHS: &[libc::c_long] = &[
    libc::SYS_openat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_readlinkat,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_mkdirat,
    libc::SYS_unlinkat,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_linkat,
    libc::SYS_symlinkat,
    libc::SYS_mknodat,
    libc::SYS_fchmodat,
    libc::SYS_fchmod,
    libc::SYS_fchownat,
    libc::SYS_fchown,
    libc::SYS_truncate,
    libc::SYS_utimensat,
    libc::SYS_statfs,
    libc::SYS_getxattr,
    libc::SYS_lgetxattr,
    libc::SYS_listxattr,
    libc::SYS_llistxattr,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_fsetxattr,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
    libc::SYS_fremovexattr,
    libc::SYS_inotify_add_watch,
    libc::SYS_bind,
    libc::SYS_connect,
];
/// Those that say another process.
const OTHERS: &[libc::c_long] = &[
    libc::SYS_kill,
    libc::SYS_tkill,
    libc::SYS_tgkill,
    libc::SYS_rt_sigqueueinfo,
    libc::SYS_rt_tgsigqueueinfo,
    libc::SYS_pidfd_open,
    libc::SYS_setpriority,
    libc::SYS_ioprio_set,
];
/// The same, but only when their first argument is not zero, which is themselves.
const MAYBE_OTHERS: &[libc::c_long] = &[
    libc::SYS_prlimit64,
    libc::SYS_sched_setaffinity,
    libc::SYS_sched_setscheduler,
    libc::SYS_sched_setparam,
    libc::SYS_sched_setattr,
    libc::SYS_setpgid,
];
/// Those that make one more.
const MORE: &[libc::c_long] = &[
    libc::SYS_clone,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_fork,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_vfork,
];
/// Those that nobody asks for here but to go around this: what loads the programs has the newer ones.
const REFUSED: &[libc::c_long] = &[
    libc::SYS_chroot,
    libc::SYS_openat2,
    libc::SYS_open_by_handle_at,
    libc::SYS_name_to_handle_at,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_pidfd_getfd,
    libc::SYS_pidfd_send_signal,
    libc::SYS_shmget,
    libc::SYS_shmat,
    libc::SYS_shmctl,
    libc::SYS_semget,
    libc::SYS_semctl,
    libc::SYS_semop,
    libc::SYS_msgget,
    libc::SYS_msgctl,
    libc::SYS_msgsnd,
    libc::SYS_msgrcv,
    libc::SYS_mq_open,
    libc::SYS_mq_unlink,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_open,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_creat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_stat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_lstat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_readlink,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_access,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_mkdir,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_rmdir,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_unlink,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_rename,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_link,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_symlink,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_chmod,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_chown,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_lchown,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_mknod,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_utime,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_utimes,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_futimesat,
];
/// Newer ways of the same: to say that this kernel does not have them makes programs use the others.
const UNKNOWN: &[u32] = &[
    // fchmodat2, and those of extended attributes by a folder.
    452, 463, 464, 465, 466,
];
/// What a terminal, or a file open only to be read, can be asked for and has no place here: to write in
/// a terminal as if from its keyboard, and to change how a file is.
const CONTROLS: &[u32] = &[0x5412, 0x541c, 0x4008_6602, 0x401c_5820];

/// The filter.
fn steps() -> Vec<libc::sock_filter> {
    use seccomp::{ALLOWED, ANSWER, ASKED, EQUAL, FIRST, KILLED, LOAD, NUMBER, PROCESSOR, step};
    use seccomp::{REFUSED as NO, UNKNOWN as NOT_THERE};
    const AND: u16 = 0x54;
    const SECOND: u32 = FIRST + 8;
    const OWN: u32 = if cfg!(target_arch = "aarch64") {
        0xc000_00b7
    } else {
        0xc000_003e
    };
    let mut out = vec![
        step(LOAD, PROCESSOR, 0, 0),
        step(EQUAL, OWN, 1, 0),
        step(ANSWER, KILLED, 0, 0),
        step(LOAD, NUMBER, 0, 0),
    ];
    let mut on = |number: u32, then: &[libc::sock_filter]| {
        out.push(step(EQUAL, number, 0, then.len() as u8));
        out.extend(then);
    };
    for &number in PATHS.iter().chain(OTHERS).chain(MORE) {
        on(number as u32, &[step(ANSWER, ASKED, 0, 0)]);
    }
    for &number in MAYBE_OTHERS {
        let then = [
            step(LOAD, FIRST, 0, 0),
            step(EQUAL, 0, 0, 1),
            step(ANSWER, ALLOWED, 0, 0),
            step(ANSWER, ASKED, 0, 0),
        ];
        on(number as u32, &then);
    }
    for &number in REFUSED {
        on(number as u32, &[step(ANSWER, NO, 0, 0)]);
    }
    for &number in UNKNOWN {
        on(number, &[step(ANSWER, NOT_THERE, 0, 0)]);
    }
    // Only those that are files. With messages alone, each could go somewhere else, and where is
    // something that a filter cannot see.
    for number in [libc::SYS_socket, libc::SYS_socketpair] {
        let then = [
            step(LOAD, FIRST, 0, 0),
            step(EQUAL, libc::AF_UNIX as u32, 0, 4),
            step(LOAD, SECOND, 0, 0),
            step(AND, 0xf, 0, 0),
            step(EQUAL, libc::SOCK_STREAM as u32, 2, 0),
            step(EQUAL, libc::SOCK_SEQPACKET as u32, 1, 0),
            step(ANSWER, NO, 0, 0),
            step(ANSWER, ALLOWED, 0, 0),
        ];
        on(number as u32, &then);
    }
    let mut then = vec![step(LOAD, SECOND, 0, 0)];
    for &control in CONTROLS {
        then.extend([step(EQUAL, control, 0, 1), step(ANSWER, NO, 0, 0)]);
    }
    then.push(step(ANSWER, ALLOWED, 0, 0));
    on(libc::SYS_ioctl as u32, &then);
    out.push(step(ANSWER, ALLOWED, 0, 0));
    out
}

/// Closes this process, and all that come from it, for ever. Returns where they ask.
pub fn close() -> io::Result<OwnedFd> {
    sys::process_control(libc::PR_SET_NO_NEW_PRIVS, 1)?;
    seccomp::apply_alone(0, true)?;
    seccomp::put_asking(&mut steps(), true).map_err(|e| match e.raw_os_error() {
        Some(libc::EBUSY) => io::Error::other(
            "somebody already looks at what its processes ask Linux for, as WSL does, and only one can",
        ),
        _ => e,
    })
}

/// The terminals of the container, by their number.
static TERMINALS: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());

/// Lets the containers of this process open this terminal by its path, given its other end.
pub fn has_terminal(end: &OwnedFd) {
    /// Which one it is. `libc` does not say it for Android.
    const TIOCGPTN: u32 = 0x8004_5430;
    let mut number = 0_u32;
    // SAFETY: Linux writes a number there.
    let done = unsafe { libc::ioctl(end.as_raw_fd(), TIOCGPTN as _, &raw mut number) };
    if done == 0 {
        let mut all = TERMINALS.lock().unwrap_or_else(PoisonError::into_inner);
        all.insert(number);
    }
}

fn is_own_terminal(number: u32) -> bool {
    let all = TERMINALS.lock().unwrap_or_else(PoisonError::into_inner);
    all.contains(&number)
}

/// Who answers.
struct Warden {
    line: OwnedFd,
    roots: Vec<(Vec<u8>, OwnedFd, bool)>,
    /// The most threads that there can be, and how many there may be now.
    most: Option<u64>,
    count: AtomicU64,
}

/// Something that a path leads to.
enum Spot {
    /// What has this name in a folder, or is the folder if it is `.`, and whether it can change.
    In(OwnedFd, CString, bool),
    /// What somebody has open, and whether it can change.
    Kept(OwnedFd, bool),
}

fn fails<T>(why: i32) -> io::Result<T> {
    Err(io::Error::from_raw_os_error(why))
}

/// Serves all that is asked through `line`, until nobody is left who can.
pub fn serve(line: OwnedFd, roots: Vec<Root>, most: Option<u64>) -> io::Result<()> {
    if !asks::can_give(&line) {
        return Err(io::Error::other(
            "this Linux is too old for --sandbox without namespaces: it needs 5.9",
        ));
    }
    let open = |(path, can_change): Root| {
        let text = sys::text(path.clone())?;
        let file = sys::open_at(libc::AT_FDCWD, &text, libc::O_PATH, 0)?;
        Ok::<_, io::Error>((path, file, can_change))
    };
    let mut roots = roots.into_iter().map(open).collect::<Result<Vec<_>, _>>()?;
    // The first one that has a path is the nearest.
    roots.sort_by_key(|r| std::cmp::Reverse(r.0.len()));
    let warden = Arc::new(Warden {
        line,
        roots,
        most,
        count: AtomicU64::new(1),
    });
    for _ in 0..WORKERS {
        let warden = warden.clone();
        spawn(move || {
            while let Some(asked) = asks::next(&warden.line) {
                warden.answer(asked);
            }
        })?;
    }
    Ok(())
}

/// A thread where what is made has exactly the permissions that are said.
fn spawn(what: impl FnOnce() + Send + 'static) -> io::Result<()> {
    let thread = thread::Builder::new().name("warden".into());
    thread
        .spawn(|| {
            // SAFETY: take numbers. From here on the mask is only of this thread.
            unsafe {
                if libc::unshare(libc::CLONE_FS) == 0 {
                    libc::umask(0);
                }
            }
            what();
        })
        .map(drop)
}

/// A path without `.` nor anything twice. One that goes up is not for here.
fn plain_path(path: &[u8]) -> io::Result<Vec<u8>> {
    if path.first() != Some(&b'/') {
        return fails(libc::EACCES);
    }
    let mut out = Vec::with_capacity(path.len());
    for part in path.split(|b| *b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => return fails(libc::EACCES),
            part => {
                out.push(b'/');
                out.extend(part);
            }
        }
    }
    Ok(out)
}

/// What is left of a path under another one.
fn under<'a>(path: &'a [u8], above: &[u8]) -> Option<&'a [u8]> {
    let rest = path.strip_prefix(above)?;
    (rest.is_empty() || rest[0] == b'/').then_some(rest)
}

/// Opens the folder where something is, without going through any link.
fn walk(from: &OwnedFd, rest: &[u8], can_change: bool) -> io::Result<Spot> {
    let how = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    let mut parts: Vec<_> = rest
        .split(|b| *b == b'/')
        .filter(|p| !p.is_empty())
        .collect();
    let last = parts.pop().unwrap_or(b".");
    let mut at = from.try_clone()?;
    if !parts.is_empty() && !cfg!(target_os = "android") {
        let path = sys::text(parts.join(&b'/'))?;
        let inside = rustix::fs::ResolveFlags::BENEATH | rustix::fs::ResolveFlags::NO_SYMLINKS;
        let flags = rustix::fs::OFlags::from_bits_retain((how | libc::O_CLOEXEC) as u32);
        let mode = rustix::fs::Mode::empty();
        match rustix::fs::openat2(from, &path, flags, mode, inside) {
            Err(rustix::io::Errno::NOSYS) => {}
            Ok(folder) => {
                at = folder;
                parts.clear();
            }
            Err(e) => return Err(e.into()),
        }
    }
    for part in parts {
        at = sys::open_at(at.as_raw_fd(), &sys::text(part)?, how, 0)?;
    }
    Ok(Spot::In(at, sys::text(last)?, can_change))
}

fn number(text: &[u8]) -> Option<u32> {
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// A line of what Linux says of a process.
fn status(process: u32, name: &str) -> io::Result<String> {
    let text = fs::read_to_string(format!("/proc/{process}/status"))?;
    let line = text.lines().find_map(|l| l.strip_prefix(name));
    line.map(|l| l.trim().to_owned())
        .ok_or_else(|| io::Error::from_raw_os_error(libc::ESRCH))
}

/// Whether a process comes from this one, as all those of the container do and nobody else.
fn is_ours(mut process: u32) -> bool {
    let own = std::process::id();
    for _ in 0..100_000 {
        let above = status(process, "PPid:");
        match above.ok().and_then(|p| p.parse().ok()) {
            Some(above) if above == own => return true,
            None | Some(0 | 1) => return false,
            Some(above) => process = above,
        }
    }
    false
}

/// Fails if a process is not of the container, as if it were not there.
fn check_ours(process: u32) -> io::Result<()> {
    if is_ours(process) {
        Ok(())
    } else {
        fails(libc::ESRCH)
    }
}

impl Spot {
    /// Opens it only to say what it is, which nobody can use to read it.
    fn hold(&self) -> io::Result<OwnedFd> {
        match self {
            Spot::In(folder, name, _) => {
                let how = libc::O_PATH | libc::O_NOFOLLOW;
                sys::open_at(folder.as_raw_fd(), name, how, 0)
            }
            Spot::Kept(file, _) => file.try_clone(),
        }
    }

    fn can_change(&self) -> bool {
        let (Spot::In(_, _, can_change) | Spot::Kept(_, can_change)) = self;
        *can_change
    }

    /// The same, for something that is going to change.
    fn hold_to_change(&self) -> io::Result<OwnedFd> {
        let file = self.hold()?;
        if self.can_change() {
            Ok(file)
        } else {
            fails(libc::EROFS)
        }
    }

    /// The folder where to make or take away something, and its name.
    fn name(&self) -> io::Result<(i32, &CStr)> {
        match self {
            Spot::In(folder, name, true) if name.as_bytes() != b"." => {
                Ok((folder.as_raw_fd(), name))
            }
            Spot::In(folder, name, _) => {
                // Something that is there already is that before anything else.
                let how = libc::O_PATH | libc::O_NOFOLLOW;
                match sys::open_at(folder.as_raw_fd(), name, how, 0) {
                    _ if name.as_bytes() == b"." => fails(libc::EBUSY),
                    _ => fails(libc::EROFS),
                }
            }
            Spot::Kept(..) => fails(libc::EPERM),
        }
    }
}

impl Warden {
    fn answer(self: &Arc<Self>, asked: Asked) {
        let done = self.decide(&asked);
        match done {
            Ok(Some(value)) => asked.answer(&self.line, Ok(value)),
            Ok(None) => {}
            Err(e) => asked.answer(&self.line, Err(e)),
        }
    }

    /// Reads a path of who asks.
    fn path(&self, asked: &Asked, mut at: u64) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        while out.len() < 4096 {
            // Up to where the memory may end.
            let mut part = [0; 256];
            let size = part.len().min(4096 - (at % 4096) as usize);
            asked.read(at, &mut part[..size])?;
            if let Some(end) = part[..size].iter().position(|b| *b == 0) {
                out.extend(&part[..end]);
                return Ok(out);
            }
            out.extend(&part[..size]);
            at += size as u64;
        }
        fails(libc::ENAMETOOLONG)
    }

    /// What is at a path. `follows` is only for the links of the kernel to what a process has.
    fn find(&self, asked: &Asked, path: &[u8], follows: bool) -> io::Result<Spot> {
        let mut path = plain_path(path)?;
        // Each time through a link of the kernel, which leads to a path without any.
        for _ in 0..4 {
            let mut all = self.roots.iter();
            let root = all.find_map(|(root, file, can)| Some((file, under(&path, root)?, *can)));
            if let Some((file, rest, can_change)) = root {
                if rest.is_empty() {
                    // It may be a file.
                    return Ok(Spot::Kept(file.try_clone()?, can_change));
                }
                return walk(file, rest, can_change);
            }
            if let Some(rest) = under(&path, b"/dev") {
                match self.device(asked, rest)? {
                    Ok(spot) => return Ok(spot),
                    Err(other) => path = other,
                }
            }
            if let Some(rest) = under(&path, b"/sys") {
                return system(rest);
            }
            let Some(rest) = under(&path, b"/proc") else {
                return fails(libc::EACCES);
            };
            match self.process(asked, rest, follows)? {
                Ok(spot) => return Ok(spot),
                Err(other) => path = plain_path(&other)?,
            }
        }
        fails(libc::ELOOP)
    }

    /// Something of `/dev`, or the path where it is.
    fn device(&self, asked: &Asked, rest: &[u8]) -> io::Result<Result<Spot, Vec<u8>>> {
        let own = |rest: &[u8]| Ok(Err([b"/proc/self/fd".as_slice(), rest].concat()));
        let open = |path: &str, can_change| {
            let how = libc::O_PATH | libc::O_NOFOLLOW;
            let file = sys::open_at(libc::AT_FDCWD, &sys::text(path)?, how, 0)?;
            Ok(Ok(Spot::Kept(file, can_change)))
        };
        let terminal = |number: u32| match is_own_terminal(number) {
            true => open(&format!("/dev/pts/{number}"), true),
            false => fails(libc::ENOENT),
        };
        match rest {
            b"" => open("/dev", false),
            b"/pts" => open("/dev/pts", false),
            b"/null" | b"/zero" | b"/full" | b"/random" | b"/urandom" | b"/ptmx" => {
                open(&format!("/dev{}", String::from_utf8_lossy(rest)), true)
            }
            // Where it is not a link to the other one.
            b"/pts/ptmx" => open("/dev/ptmx", true),
            b"/stdin" => own(b"/0"),
            b"/stdout" => own(b"/1"),
            b"/stderr" => own(b"/2"),
            b"/tty" => {
                let text = fs::read_to_string(format!("/proc/{}/stat", asked.process))?;
                let rest = text.rsplit_once(')').map_or("", |t| t.1);
                let which = rest.split_whitespace().nth(4).and_then(|n| n.parse().ok());
                let which: u32 = which.unwrap_or(0);
                match (which >> 8 & 0xfff, which & 0xff | which >> 12 & 0xf_ff00) {
                    (major @ 136..=143, minor) => terminal((major - 136) * 256 + minor),
                    _ => fails(libc::ENXIO),
                }
            }
            rest => {
                if let Some(rest) = under(rest, b"/fd") {
                    return own(rest);
                }
                match rest.strip_prefix(b"/pts/").and_then(number) {
                    Some(number) => terminal(number),
                    None => fails(libc::ENOENT),
                }
            }
        }
    }

    /// Something of `/proc`, or the path where one of its links leads.
    fn process(
        &self,
        asked: &Asked,
        rest: &[u8],
        follows: bool,
    ) -> io::Result<Result<Spot, Vec<u8>>> {
        /// What is of the whole computer and tells nothing of others.
        const COMMON: [&[u8]; 14] = [
            b"cpuinfo",
            b"meminfo",
            b"stat",
            b"uptime",
            b"loadavg",
            b"version",
            b"filesystems",
            b"vmstat",
            b"swaps",
            b"cgroups",
            b"devices",
            b"sys",
            b"cmdline",
            b"modules",
        ];
        let base = |path: &str| {
            let how = libc::O_PATH | libc::O_DIRECTORY;
            sys::open_at(libc::AT_FDCWD, &sys::text(path)?, how, 0)
        };
        let mut parts: Vec<_> = rest
            .split(|b| *b == b'/')
            .filter(|p| !p.is_empty())
            .collect();
        let Some(&first) = parts.first() else {
            return Ok(Ok(Spot::Kept(base("/proc")?, false)));
        };
        if matches!(first, b"mounts" | b"net") {
            parts.insert(0, b"self");
        }
        let who = match parts[0] {
            b"self" => status(asked.process, "Tgid:")?.parse().ok(),
            b"thread-self" => Some(asked.process),
            name => number(name),
        };
        let Some(who) = who else {
            if !COMMON.contains(&first) {
                return fails(if first == b"kcore" {
                    libc::EACCES
                } else {
                    libc::ENOENT
                });
            }
            return walk(&base("/proc")?, rest, false).map(Ok);
        };
        // First the folder: another with its number would not be in it.
        let folder = base(&format!("/proc/{who}"))?;
        if !is_ours(who) {
            return fails(libc::ENOENT);
        }
        parts.remove(0);
        if parts.len() > 2 && parts[0] == b"task" {
            // Those of a thread are of its process.
            parts.drain(..2);
        }
        let link = |name: &[u8]| -> io::Result<Vec<u8>> {
            let text = rustix::fs::readlinkat(&folder, name, Vec::new())?;
            Ok(text.into_bytes())
        };
        match parts[..] {
            [] => Ok(Ok(Spot::Kept(folder, false))),
            // Of the computer, and of its programs.
            [
                b"net" | b"mem" | b"map_files" | b"pagemap" | b"clear_refs",
                ..,
            ] => fails(libc::EACCES),
            [b"fd", which, ref more @ ..] => {
                let name = [b"fd/", which].concat();
                if !follows && more.is_empty() {
                    return walk(&folder, &name, false).map(Ok);
                }
                let to = link(&name)?;
                if !more.is_empty() {
                    let mut path = to;
                    for part in more {
                        path.push(b'/');
                        path.extend(*part);
                    }
                    return Ok(Err(path));
                }
                let file = sys::open_at(folder.as_raw_fd(), &sys::text(name)?, libc::O_PATH, 0)?;
                let can_change = self.can_change(&to);
                Ok(Ok(Spot::Kept(file, can_change)))
            }
            [b"exe" | b"cwd" | b"root", ref more @ ..] if follows || !more.is_empty() => {
                if parts[0] == b"root" {
                    return fails(libc::EACCES);
                }
                let mut path = link(parts[0])?;
                for part in more {
                    path.push(b'/');
                    path.extend(*part);
                }
                Ok(Err(path))
            }
            _ => {
                let can_change = matches!(parts[..], [b"comm" | b"oom_score_adj"]);
                walk(&folder, &parts.join(&b'/'), can_change).map(Ok)
            }
        }
    }

    /// Whether what somebody has open can change, given what Linux calls it. What has no path is of who
    /// has it.
    fn can_change(&self, name: &[u8]) -> bool {
        if name.first() != Some(&b'/') || name.starts_with(b"/memfd:") {
            return true;
        }
        if let Some((_, _, can)) = self.roots.iter().find(|r| under(name, &r.0).is_some()) {
            return *can;
        }
        let terminal = name.strip_prefix(b"/dev/pts/").and_then(number);
        terminal.is_some_and(is_own_terminal)
            || matches!(
                name,
                b"/dev/null" | b"/dev/zero" | b"/dev/full" | b"/dev/ptmx"
            )
    }

    /// What is at the path of an argument, from the folder of another.
    fn at(&self, asked: &Asked, folder: u64, path: u64, follows: bool) -> io::Result<Spot> {
        let path = self.path(asked, path)?;
        if path.is_empty() {
            return self.open_file(asked, folder);
        }
        self.find(asked, &path, follows)
    }

    /// What who asks has open with this number.
    fn open_file(&self, asked: &Asked, number: u64) -> io::Result<Spot> {
        if (number as i32) < 0 {
            return fails(libc::EBADF);
        }
        let path = format!("/proc/thread-self/fd/{}", number as i32);
        self.find(asked, path.as_bytes(), true)
            .map_err(|e| match e.raw_os_error() {
                Some(libc::ENOENT) => io::Error::from_raw_os_error(libc::EBADF),
                _ => e,
            })
    }

    /// Does what is asked. Nothing if it has also been answered.
    fn decide(self: &Arc<Self>, asked: &Asked) -> io::Result<Option<i64>> {
        let a = asked.arguments;
        let number = libc::c_long::from(asked.number);
        let nofollow = |flags: u64| flags as i32 & libc::AT_SYMLINK_NOFOLLOW != 0;
        let go_on = || {
            asked.go_on(&self.line);
            Ok(None)
        };
        let here = |done: io::Result<i64>| done.map(Some);
        match number {
            libc::SYS_openat => return self.open(asked),
            libc::SYS_newfstatat => {
                let file = self.at(asked, a[0], a[1], !nofollow(a[3]))?.hold()?;
                // SAFETY: zero is good for it, and Linux writes it whole.
                let mut out: libc::stat64 = unsafe { std::mem::zeroed() };
                // SAFETY: there is room.
                sys::check(unsafe { libc::fstat64(file.as_raw_fd(), &mut out) })?;
                self.leave(asked, a[2], &out)?;
                return Ok(Some(0));
            }
            libc::SYS_statx => {
                let spot = if a[1] == 0 {
                    self.open_file(asked, a[0])?
                } else {
                    self.at(asked, a[0], a[1], !nofollow(a[2]))?
                };
                let file = spot.hold()?;
                let mut out = [0_u64; 32];
                let flags = libc::AT_EMPTY_PATH as u64 | a[2] & 0x6000;
                // SAFETY: that is its size, and the text ends in NUL.
                sys::check(unsafe {
                    let to = out.as_mut_ptr();
                    let empty = c"".as_ptr();
                    libc::syscall(libc::SYS_statx, file.as_raw_fd(), empty, flags, a[3], to)
                })?;
                self.leave(asked, a[4], &out)?;
                return Ok(Some(0));
            }
            libc::SYS_readlinkat => {
                let spot = self.at(asked, a[0], a[1], false)?;
                let text = match &spot {
                    Spot::In(folder, name, _) => {
                        rustix::fs::readlinkat(folder, name.as_c_str(), Vec::new())?
                    }
                    Spot::Kept(file, _) => rustix::fs::readlinkat(file, c"", Vec::new())?,
                };
                let text = text.as_bytes();
                let size = text.len().min(a[3] as usize);
                asked.is_there(&self.line)?;
                asked.write(a[2], &text[..size])?;
                return Ok(Some(size as i64));
            }
            libc::SYS_faccessat | libc::SYS_faccessat2 => {
                let follows = number == libc::SYS_faccessat || !nofollow(a[3]);
                let spot = self.at(asked, a[0], a[1], follows)?;
                let file = spot.hold()?;
                let path = sys::path_of(&file);
                // SAFETY: the text ends in NUL.
                sys::check(unsafe { libc::access(path.as_ptr(), a[2] as i32) })?;
                if a[2] as i32 & libc::W_OK != 0 && !spot.can_change() {
                    return fails(libc::EROFS);
                }
                return Ok(Some(0));
            }
            libc::SYS_mkdirat | libc::SYS_mknodat => {
                let spot = self.at(asked, a[0], a[1], false)?;
                let mode = a[2] as u32 & !mask(asked)?;
                asked.is_there(&self.line)?;
                let (folder, name) = spot.name()?;
                // SAFETY: the text ends in NUL.
                return here(sys::check(unsafe {
                    if number == libc::SYS_mkdirat {
                        libc::mkdirat(folder, name.as_ptr(), mode as _)
                    } else {
                        let kind = mode & libc::S_IFMT;
                        if ![0, libc::S_IFREG, libc::S_IFIFO].contains(&(kind as _)) {
                            return fails(libc::EPERM);
                        }
                        libc::mknodat(folder, name.as_ptr(), mode as _, 0)
                    }
                }));
            }
            libc::SYS_unlinkat => {
                let spot = self.at(asked, a[0], a[1], false)?;
                asked.is_there(&self.line)?;
                let (folder, name) = spot.name()?;
                // SAFETY: the text ends in NUL.
                return here(sys::check(unsafe {
                    libc::unlinkat(folder, name.as_ptr(), a[2] as i32)
                }));
            }
            libc::SYS_renameat | libc::SYS_renameat2 | libc::SYS_linkat => {
                let from = self.at(asked, a[0], a[1], false)?;
                let to = self.at(asked, a[2], a[3], false)?;
                asked.is_there(&self.line)?;
                // Also where it was: another name for what cannot change would let it.
                let ((one, name), (other, new)) = (from.name()?, to.name()?);
                let (name, new) = (name.as_ptr(), new.as_ptr());
                // SAFETY: the texts end in NUL.
                return here(sys::check(unsafe {
                    match number {
                        libc::SYS_linkat => libc::linkat(one, name, other, new, 0).into(),
                        libc::SYS_renameat => libc::renameat(one, name, other, new).into(),
                        _ => libc::syscall(libc::SYS_renameat2, one, name, other, new, a[4]),
                    }
                }));
            }
            libc::SYS_symlinkat => {
                let to = sys::text(self.path(asked, a[0])?)?;
                let spot = self.at(asked, a[1], a[2], false)?;
                asked.is_there(&self.line)?;
                let (folder, name) = spot.name()?;
                // SAFETY: the texts end in NUL.
                return here(sys::check(unsafe {
                    libc::symlinkat(to.as_ptr(), folder, name.as_ptr())
                }));
            }
            libc::SYS_fchmodat | libc::SYS_fchmod => {
                let (spot, mode) = match number {
                    libc::SYS_fchmod => (self.open_file(asked, a[0])?, a[1]),
                    _ => (self.at(asked, a[0], a[1], true)?, a[2]),
                };
                let file = spot.hold_to_change()?;
                return self.on(asked, &sys::path_of(&file), |path| {
                    // SAFETY: the text ends in NUL.
                    unsafe { libc::chmod(path.as_ptr(), mode as _) }
                });
            }
            _ => {}
        }
        match number {
            libc::SYS_fchownat | libc::SYS_fchown => {
                let (spot, user, group) = match number {
                    libc::SYS_fchown => (self.open_file(asked, a[0])?, a[1], a[2]),
                    _ => (self.at(asked, a[0], a[1], !nofollow(a[4]))?, a[2], a[3]),
                };
                let file = spot.hold_to_change()?;
                return self.on(asked, &sys::path_of(&file), |path| {
                    // SAFETY: the text ends in NUL.
                    unsafe { libc::chown(path.as_ptr(), user as u32, group as u32) }
                });
            }
            libc::SYS_truncate => {
                let path = self.path(asked, a[0])?;
                let file = self.find(asked, &path, true)?.hold_to_change()?;
                return self.on(asked, &sys::path_of(&file), |path| {
                    // SAFETY: the text ends in NUL.
                    unsafe { libc::truncate64(path.as_ptr(), a[1] as i64) }
                });
            }
            libc::SYS_utimensat => {
                let spot = if a[1] == 0 {
                    self.open_file(asked, a[0])?
                } else {
                    self.at(asked, a[0], a[1], !nofollow(a[3]))?
                };
                let file = spot.hold_to_change()?;
                let mut bytes = [0_u8; 32];
                let has_times = a[2] != 0;
                if has_times {
                    asked.read(a[2], &mut bytes)?;
                }
                let times = if has_times {
                    bytes.as_ptr()
                } else {
                    std::ptr::null()
                };
                return self.on(asked, &sys::path_of(&file), |path| {
                    // SAFETY: the text ends in NUL, and the times are two if there are.
                    unsafe {
                        let at = libc::AT_FDCWD;
                        libc::syscall(libc::SYS_utimensat, at, path.as_ptr(), times, 0) as i32
                    }
                });
            }
            libc::SYS_statfs => {
                let path = self.path(asked, a[0])?;
                let file = self.find(asked, &path, true)?.hold()?;
                // SAFETY: zero is good for it, and Linux writes it whole.
                let mut out: libc::statfs64 = unsafe { std::mem::zeroed() };
                // SAFETY: there is room.
                sys::check(unsafe { libc::fstatfs64(file.as_raw_fd(), &mut out) })?;
                self.leave(asked, a[1], &out)?;
            }
            libc::SYS_getxattr
            | libc::SYS_lgetxattr
            | libc::SYS_listxattr
            | libc::SYS_llistxattr
            | libc::SYS_setxattr
            | libc::SYS_lsetxattr
            | libc::SYS_fsetxattr
            | libc::SYS_removexattr
            | libc::SYS_lremovexattr
            | libc::SYS_fremovexattr => return self.attribute(asked, number).map(Some),
            libc::SYS_inotify_add_watch => {
                let path = self.path(asked, a[1])?;
                let follows = a[2] as u32 & libc::IN_DONT_FOLLOW == 0;
                let file = self.find(asked, &path, follows)?.hold()?;
                let theirs = self.take(asked, a[0])?;
                let mask = a[2] as u32 & !libc::IN_DONT_FOLLOW;
                let path = sys::path_of(&file);
                // SAFETY: the text ends in NUL.
                return here(sys::check(unsafe {
                    libc::inotify_add_watch(theirs.as_raw_fd(), path.as_ptr(), mask)
                }));
            }
            libc::SYS_bind | libc::SYS_connect => return self.socket(asked, number),
            libc::SYS_kill => {
                match a[0] as i32 {
                    -1 => return fails(libc::EPERM),
                    0 => self.check_group(self.group(asked.process)?)?,
                    all if all < 0 => self.check_group(all.unsigned_abs())?,
                    one => check_ours(one as u32)?,
                }
                return go_on();
            }
            libc::SYS_setpriority | libc::SYS_ioprio_set => {
                // The number of one process, which these two count in another way.
                let one = u64::from(number == libc::SYS_ioprio_set);
                match (a[0] as u32 as u64 == one, a[1] as u32) {
                    (true, 0) => {}
                    (true, who) => check_ours(who)?,
                    _ => return fails(libc::EPERM),
                }
                return go_on();
            }
            libc::SYS_tkill
            | libc::SYS_tgkill
            | libc::SYS_rt_sigqueueinfo
            | libc::SYS_rt_tgsigqueueinfo
            | libc::SYS_pidfd_open => {
                check_ours(a[0] as u32)?;
                return go_on();
            }
            number if MAYBE_OTHERS.contains(&number) => {
                check_ours(a[0] as u32)?;
                return go_on();
            }
            number if MORE.contains(&number) => {
                self.has_room()?;
                return go_on();
            }
            _ => return fails(libc::ENOSYS),
        }
        Ok(Some(0))
    }

    /// Changes something that is held, by the path that it has while it is.
    fn on(
        &self,
        asked: &Asked,
        path: &CStr,
        what: impl FnOnce(&CStr) -> i32,
    ) -> io::Result<Option<i64>> {
        asked.is_there(&self.line)?;
        sys::check(what(path)).map(Some)
    }

    /// Leaves a structure in the memory of who asks.
    fn leave<T>(&self, asked: &Asked, at: u64, what: &T) -> io::Result<()> {
        asked.is_there(&self.line)?;
        // SAFETY: these are of the kernel, which has written them whole over zeros.
        let bytes =
            unsafe { std::slice::from_raw_parts((&raw const *what).cast(), size_of::<T>()) };
        asked.write(at, bytes)
    }

    fn open(self: &Arc<Self>, asked: &Asked) -> io::Result<Option<i64>> {
        let a = asked.arguments;
        let mut flags = a[2] as i32;
        let spot = self.at(asked, a[0], a[1], flags & libc::O_NOFOLLOW == 0)?;
        let is_path = flags & libc::O_PATH != 0;
        let makes = !is_path && flags & libc::O_CREAT != 0;
        let is_unnamed = !is_path && flags & libc::O_TMPFILE == libc::O_TMPFILE;
        let changes =
            !is_path && (flags & libc::O_ACCMODE != libc::O_RDONLY || flags & libc::O_TRUNC != 0);
        let mode = if makes || is_unnamed {
            a[3] as u32 & 0o7777 & !mask(asked)?
        } else {
            0
        };
        asked.is_there(&self.line)?;
        let held = spot.hold();
        let kind = held.as_ref().map(kind_of);
        if is_path {
            // Linux does not hand over one of those, so it is one that can also read.
            match kind {
                Ok(libc::S_IFREG | libc::S_IFDIR | libc::S_IFCHR) | Err(_) => {}
                Ok(libc::S_IFLNK) => return fails(libc::ELOOP),
                Ok(_) => return fails(libc::EACCES),
            }
            flags =
                flags & (libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW) | libc::O_NONBLOCK;
        }
        // This side must not get a terminal of its own by looking at one.
        let how = flags | libc::O_NOCTTY | libc::O_CLOEXEC;
        let is_device = matches!(kind, Ok(libc::S_IFCHR | libc::S_IFIFO));
        if (changes || is_unnamed) && !spot.can_change() && !is_device
            || makes && !spot.can_change() && held.is_err()
        {
            return fails(match kind {
                Ok(libc::S_IFDIR) if !is_unnamed => libc::EISDIR,
                _ => libc::EROFS,
            });
        }
        if is_device && !spot.can_change() && changes && kind.ok() == Some(libc::S_IFCHR) {
            // A device in a volume is not one that it has been given.
            return fails(libc::EACCES);
        }
        let open = move || match &spot {
            Spot::In(folder, name, can_change) => {
                let how = if *can_change {
                    how
                } else {
                    how & !libc::O_CREAT
                };
                sys::open_at(folder.as_raw_fd(), name, how | libc::O_NOFOLLOW, mode)
            }
            Spot::Kept(file, _) => {
                if flags & (libc::O_CREAT | libc::O_EXCL) == libc::O_CREAT | libc::O_EXCL {
                    return fails(libc::EEXIST);
                }
                let how = how & !(libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW);
                sys::open_at(libc::AT_FDCWD, &sys::path_of(file), how, mode)
            }
        };
        let is_queue = held.as_ref().is_ok_and(|f| kind_of(f) == libc::S_IFIFO);
        if is_queue && !is_path && flags & libc::O_NONBLOCK == 0 {
            // Until there is somebody at the other end.
            let (warden, asked) = (self.clone(), *asked);
            spawn(move || {
                let done = open().and_then(|file| warden.hand(&asked, &file, flags));
                asked.answer(&warden.line, done);
            })?;
            return Ok(None);
        }
        let file = open()?;
        if held.is_ok_and(|f| is_multiplexer(&f)) && !is_path {
            has_terminal(&file);
        }
        self.hand(asked, &file, flags).map(Some)
    }

    fn hand(&self, asked: &Asked, file: &OwnedFd, flags: i32) -> io::Result<i64> {
        asked.give(&self.line, file, flags & libc::O_CLOEXEC != 0)
    }

    fn attribute(&self, asked: &Asked, number: libc::c_long) -> io::Result<i64> {
        /// The most that Linux lets there be.
        const MOST: usize = 64 << 10;
        let a = asked.arguments;
        let is_open = [libc::SYS_fsetxattr, libc::SYS_fremovexattr].contains(&number);
        let is_link = [
            libc::SYS_lgetxattr,
            libc::SYS_llistxattr,
            libc::SYS_lsetxattr,
            libc::SYS_lremovexattr,
        ];
        let spot = if is_open {
            self.open_file(asked, a[0])?
        } else {
            let path = self.path(asked, a[0])?;
            self.find(asked, &path, !is_link.contains(&number))?
        };
        let is_list = [libc::SYS_listxattr, libc::SYS_llistxattr].contains(&number);
        if is_list || [libc::SYS_getxattr, libc::SYS_lgetxattr].contains(&number) {
            let file = spot.hold()?;
            let path = sys::path_of(&file);
            let (to, size) = if is_list { (a[1], a[2]) } else { (a[2], a[3]) };
            let mut out = vec![0_u8; (size as usize).min(MOST)];
            let place = out.as_mut_ptr();
            // SAFETY: there is that room, and the texts end in NUL.
            let done = sys::check(unsafe {
                if is_list {
                    libc::listxattr(path.as_ptr(), place.cast(), out.len()) as i64
                } else {
                    let name = sys::text(self.path(asked, a[1])?)?;
                    libc::getxattr(path.as_ptr(), name.as_ptr(), place.cast(), out.len()) as i64
                }
            })?;
            if size != 0 {
                asked.is_there(&self.line)?;
                asked.write(to, &out[..done as usize])?;
            }
            return Ok(done);
        }
        let file = spot.hold_to_change()?;
        let (path, name) = (sys::path_of(&file), sys::text(self.path(asked, a[1])?)?);
        let is_new =
            [libc::SYS_setxattr, libc::SYS_lsetxattr, libc::SYS_fsetxattr].contains(&number);
        let mut value = vec![0_u8; if is_new { a[3] as usize } else { 0 }.min(MOST + 1)];
        asked
            .read(a[2], &mut value)
            .or_else(|e| match value.len() {
                0 => Ok(()),
                _ => Err(e),
            })?;
        asked.is_there(&self.line)?;
        // SAFETY: the texts end in NUL, and the value has that length.
        sys::check(unsafe {
            if is_new {
                let (from, size) = (value.as_ptr().cast(), value.len());
                libc::setxattr(path.as_ptr(), name.as_ptr(), from, size, a[4] as i32)
            } else {
                libc::removexattr(path.as_ptr(), name.as_ptr())
            }
        })
    }

    /// Something that who asks has open, to use it from here.
    fn take(&self, asked: &Asked, number: u64) -> io::Result<OwnedFd> {
        let process: i32 = status(asked.process, "Tgid:")?
            .parse()
            .map_err(|_| io::Error::from_raw_os_error(libc::ESRCH))?;
        // SAFETY: take numbers, and what they give is of nobody else.
        unsafe {
            let process = sys::check(libc::syscall(libc::SYS_pidfd_open, process, 0))?;
            let process = OwnedFd::from_raw_fd(process as i32);
            let call = libc::SYS_pidfd_getfd;
            let file = sys::check(libc::syscall(call, process.as_raw_fd(), number as i32, 0))?;
            asked.is_there(&self.line)?;
            Ok(OwnedFd::from_raw_fd(file as i32))
        }
    }

    /// `bind` and `connect`, of the sockets that are files.
    fn socket(self: &Arc<Self>, asked: &Asked, number: libc::c_long) -> io::Result<Option<i64>> {
        let a = asked.arguments;
        let size = a[2] as usize;
        let mut address = [0_u8; 110];
        if !(3..=address.len()).contains(&size) {
            return fails(libc::EINVAL);
        }
        asked.read(a[1], &mut address[..size])?;
        let family = u16::from_ne_bytes([address[0], address[1]]);
        // Those without a path are of all the computer.
        if i32::from(family) != libc::AF_UNIX || address[2] == 0 {
            return fails(libc::EACCES);
        }
        let path = &address[2..size];
        let path = &path[..path.iter().position(|b| *b == 0).unwrap_or(path.len())];
        let is_bind = number == libc::SYS_bind;
        let spot = self.find(asked, path, !is_bind)?;
        let socket = self.take(asked, a[0])?;
        let mask = if is_bind { mask(asked)? } else { 0 };
        let (held, path) = if is_bind {
            let Spot::In(folder, name, _) = &spot else {
                return fails(libc::EADDRINUSE);
            };
            spot.name()?;
            let mut path = sys::path_of(folder).into_bytes();
            path.push(b'/');
            path.extend(name.as_bytes());
            (folder.try_clone()?, path)
        } else {
            let file = spot.hold()?;
            let path = sys::path_of(&file).into_bytes();
            (file, path)
        };
        // SAFETY: zero is good for it.
        let mut to: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        to.sun_family = libc::AF_UNIX as _;
        if path.len() >= to.sun_path.len() {
            return fails(libc::ENAMETOOLONG);
        }
        for (to, from) in to.sun_path.iter_mut().zip(&path) {
            *to = *from as _;
        }
        let call = move || {
            let _held = held;
            let size = size_of_val(&to) as libc::socklen_t;
            let place = (&raw const to).cast();
            // SAFETY: the address has that size.
            sys::check(unsafe {
                if is_bind {
                    let old = libc::umask(mask as _);
                    let done = libc::bind(socket.as_raw_fd(), place, size);
                    let why = io::Error::last_os_error();
                    libc::umask(old);
                    if done != 0 {
                        return Err(why);
                    }
                    done
                } else {
                    libc::connect(socket.as_raw_fd(), place, size)
                }
            })
        };
        if is_bind {
            return call().map(Some);
        }
        // There may be many waiting for the other end.
        let (warden, asked) = (self.clone(), *asked);
        spawn(move || asked.answer(&warden.line, call()))?;
        Ok(None)
    }

    fn group(&self, process: u32) -> io::Result<u32> {
        // SAFETY: takes a number.
        sys::check(unsafe { libc::getpgid(process as i32) }).map(|n| n as u32)
    }

    /// Fails if a group of processes has any that is not of the container.
    fn check_group(&self, group: u32) -> io::Result<()> {
        let mut has_any = false;
        for entry in fs::read_dir("/proc")?.flatten() {
            let Some(process) = number(entry.file_name().as_bytes()) else {
                continue;
            };
            if self.group(process).is_ok_and(|g| g == group) {
                has_any = true;
                if !is_ours(process) {
                    return fails(libc::EPERM);
                }
            }
        }
        if has_any { Ok(()) } else { fails(libc::ESRCH) }
    }

    /// Fails if there cannot be one more thread.
    fn has_room(&self) -> io::Result<()> {
        let Some(most) = self.most else {
            return Ok(());
        };
        if self.count.fetch_add(1, Ordering::Relaxed) < most {
            return Ok(());
        }
        // That was how many have been made. Now, how many there are.
        let all = crate::guard::below().into_iter();
        let threads = all.filter_map(|(_, status)| {
            let line = status.lines().find_map(|l| l.strip_prefix("Threads:"))?;
            line.trim().parse::<u64>().ok()
        });
        let now: u64 = threads.sum();
        self.count.store(now + 1, Ordering::Relaxed);
        if now < most {
            Ok(())
        } else {
            fails(libc::EAGAIN)
        }
    }
}

/// Something of `/sys`: how the processors and the memory are, and only to read it.
fn system(rest: &[u8]) -> io::Result<Spot> {
    const SEEN: [&[u8]; 3] = [
        b"/devices/system/cpu",
        b"/devices/system/node",
        b"/kernel/mm/transparent_hugepage",
    ];
    let is_seen = SEEN
        .iter()
        .any(|s| under(rest, s).is_some() || under(s, rest).is_some());
    if !is_seen {
        return fails(libc::ENOENT);
    }
    let base = sys::open_at(libc::AT_FDCWD, c"/sys", libc::O_PATH, 0)?;
    walk(&base, rest, false)
}

/// What `umask` takes away from what a process makes.
fn mask(asked: &Asked) -> io::Result<u32> {
    let text = status(asked.process, "Umask:")?;
    u32::from_str_radix(&text, 8).map_err(io::Error::other)
}

fn look(file: &OwnedFd) -> Option<libc::stat64> {
    // SAFETY: zero is good for it, and there is room.
    unsafe {
        let mut out: libc::stat64 = std::mem::zeroed();
        (libc::fstat64(file.as_raw_fd(), &mut out) == 0).then_some(out)
    }
}

fn kind_of(file: &OwnedFd) -> libc::mode_t {
    look(file).map_or(0, |s| s.st_mode as libc::mode_t & libc::S_IFMT)
}

/// Whether it is the device that makes terminals.
fn is_multiplexer(file: &OwnedFd) -> bool {
    let is_it =
        |s: libc::stat64| libc::major(s.st_rdev as _) == 5 && libc::minor(s.st_rdev as _) == 2;
    kind_of(file) == libc::S_IFCHR && look(file).is_some_and(is_it)
}

/// Tells who looks after the container where it asks, and what it can see.
pub fn tell(
    line: &UnixStream,
    asks: &OwnedFd,
    roots: Vec<Root>,
    most: Option<u64>,
) -> io::Result<()> {
    crate::wire::send(line, &crate::wire::Reply::Warden(roots, most), Some(asks))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_do_not_go_up() {
        assert_eq!(plain_path(b"//a/./b/").unwrap(), b"/a/b");
        assert!(plain_path(b"/a/../b").is_err() && plain_path(b"a").is_err());
        assert_eq!(under(b"/a/b", b"/a"), Some(b"/b".as_slice()));
        assert_eq!(under(b"/ab", b"/a"), None);
    }

    #[test]
    fn links_are_not_followed() {
        let folder = std::env::temp_dir().join(format!("silobox-warden-{}", std::process::id()));
        fs::create_dir_all(folder.join("a/b")).unwrap();
        fs::write(folder.join("a/b/c"), "x").unwrap();
        std::os::unix::fs::symlink("/etc", folder.join("a/out")).unwrap();
        let text = sys::text(folder.as_os_str().as_bytes()).unwrap();
        let root = sys::open_at(libc::AT_FDCWD, &text, libc::O_PATH, 0).unwrap();
        assert!(walk(&root, b"/a/b/c", true).unwrap().hold().is_ok());
        assert!(walk(&root, b"/a/out/passwd", true).is_err());
        let link = walk(&root, b"/a/out", true).unwrap().hold().unwrap();
        assert_eq!(kind_of(&link), libc::S_IFLNK);
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn only_who_comes_from_here_is_ours() {
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .unwrap();
        assert!(is_ours(child.id()));
        assert!(!is_ours(1) && !is_ours(std::process::id()));
        child.kill().unwrap();
        child.wait().unwrap();
    }
}
