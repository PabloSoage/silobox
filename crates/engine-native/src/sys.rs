//! What Linux is asked for and the standard library does not have.

use std::ffi::{CStr, CString, OsStr, c_int, c_long, c_ulong};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

pub type Result<T = ()> = io::Result<T>;

pub fn text(text: impl Into<Vec<u8>>) -> Result<CString> {
    CString::new(text).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// What a call gives, or its error.
pub fn check(value: impl Into<i64>) -> Result<i64> {
    match value.into() {
        -1 => Err(io::Error::last_os_error()),
        value => Ok(value),
    }
}

fn owned(value: impl Into<i64>) -> Result<OwnedFd> {
    let number = check(value)? as RawFd;
    // SAFETY: Linux has just made it for this process.
    Ok(unsafe { OwnedFd::from_raw_fd(number) })
}

/// Where Linux finds a file that is open, for the calls that only take paths.
pub fn path_of(file: &impl AsRawFd) -> CString {
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    CString::new(path).unwrap_or_default()
}

pub fn unshare(what: c_int) -> Result {
    // SAFETY: takes a number.
    check(unsafe { libc::unshare(what) }).map(drop)
}

pub fn setns(file: &impl AsRawFd, what: c_int) -> Result {
    // SAFETY: takes numbers.
    check(unsafe { libc::setns(file.as_raw_fd(), what) }).map(drop)
}

/// Goes to these namespaces of a process, and to who is root in it.
pub fn enter_all(process: i32, what: c_int) -> Result {
    let all = [
        (libc::CLONE_NEWUSER, "user"),
        (libc::CLONE_NEWIPC, "ipc"),
        (libc::CLONE_NEWUTS, "uts"),
        (libc::CLONE_NEWNET, "net"),
        (libc::CLONE_NEWPID, "pid"),
        (libc::CLONE_NEWCGROUP, "cgroup"),
        (libc::CLONE_NEWNS, "mnt"),
    ];
    let wanted = all
        .iter()
        .filter(|(kind, _)| (what | libc::CLONE_NEWUSER) & kind != 0);
    // All of them before entering any, as from there these paths are others.
    let open = |(kind, name): &(c_int, &str)| {
        Ok((File::open(format!("/proc/{process}/ns/{name}"))?, *kind))
    };
    let files: Vec<_> = wanted.map(open).collect::<Result<_>>()?;
    files.iter().try_for_each(|(file, kind)| setns(file, *kind))
}

/// Becomes root of new namespaces where nobody else is anybody.
pub fn be_root_alone() -> Result {
    // SAFETY: take no arguments.
    let (user, group) = unsafe { (libc::geteuid(), libc::getegid()) };
    unshare(libc::CLONE_NEWUSER)?;
    std::fs::write("/proc/self/setgroups", "deny")?;
    std::fs::write("/proc/self/uid_map", format!("0 {user} 1\n"))?;
    std::fs::write("/proc/self/gid_map", format!("0 {group} 1\n"))
}

/// Has a network with only this computer in it.
pub fn start_loopback() -> Result {
    // SAFETY: zero is good for the structure, which is the one of these calls.
    unsafe {
        let socket = owned(libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            0,
        ))?;
        let mut card: libc::ifreq = std::mem::zeroed();
        for (to, from) in card.ifr_name.iter_mut().zip(b"lo") {
            *to = *from as _;
        }
        card.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as _;
        check(libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCSIFFLAGS as _,
            &card,
        ))
        .map(drop)
    }
}

/// Makes a process that goes on from here, in new namespaces, and whose parent is the one of this
/// process. Returns its number, and nothing in the new one.
///
/// Only for processes with one thread: the others would not be in the new one.
pub fn fork_beside(namespaces: c_int) -> Result<Option<i32>> {
    let flags = libc::CLONE_PARENT | namespaces | libc::SIGCHLD;
    // SAFETY: without a stack, it goes on with a copy of this one, as `fork` does. The rest of
    // the arguments are not used with these flags.
    let number = unsafe { libc::syscall(libc::SYS_clone, flags as c_ulong, 0, 0, 0, 0) };
    Ok(match check(number)? as i32 {
        0 => None,
        number => Some(number),
    })
}

pub fn mount(
    source: Option<&CStr>,
    target: &CStr,
    kind: Option<&CStr>,
    flags: c_ulong,
    options: Option<&CStr>,
) -> Result {
    let of = |text: Option<&CStr>| text.map_or(null(), CStr::as_ptr);
    // SAFETY: all the texts end in NUL, or are null, which these calls take.
    check(unsafe {
        libc::mount(
            of(source),
            target.as_ptr(),
            of(kind),
            flags,
            of(options).cast(),
        )
    })
    .map(drop)
}

/// What is in a path, to be put elsewhere.
pub struct Tree {
    file: OwnedFd,
    /// Where Linux cannot copy it alone, how it has to be once it is put.
    later: Option<libc::c_ulong>,
}

/// A copy of what an open file is, with all that is mounted below it, to be put elsewhere with less
/// than it has if `flags`, `MOUNT_ATTR_*`, say so.
pub fn copy_tree(at: &OwnedFd, whole: bool, flags: u64) -> Result<Tree> {
    if crate::is_plain() {
        let mut later = 0;
        for (new, old) in [
            (crate::bionic::MOUNT_ATTR_RDONLY, libc::MS_RDONLY),
            (crate::bionic::MOUNT_ATTR_NODEV, libc::MS_NODEV),
        ] {
            later |= if flags & new == 0 { 0 } else { old };
        }
        let file = at.try_clone()?;
        let later = Some(later);
        return Ok(Tree { file, later });
    }
    let file = clone_tree(at, whole)?;
    if flags != 0 {
        restrict(&file, flags, true)?;
    }
    Ok(Tree { file, later: None })
}

fn clone_tree(at: &OwnedFd, whole: bool) -> Result<OwnedFd> {
    let empty = libc::AT_EMPTY_PATH as u32;
    let mut flags = libc::OPEN_TREE_CLONE | libc::OPEN_TREE_CLOEXEC | empty;
    if whole {
        flags |= libc::AT_RECURSIVE as u32;
    }
    // SAFETY: the text ends in NUL.
    owned(unsafe { libc::syscall(libc::SYS_open_tree, at.as_raw_fd(), c"".as_ptr(), flags) })
}

/// Takes from what is mounted, and `whole` for what is below too, what `flags` say:
/// `MOUNT_ATTR_*`.
pub fn restrict(tree: &OwnedFd, flags: u64, whole: bool) -> Result {
    let below = if whole { libc::AT_RECURSIVE } else { 0 };
    // SAFETY: zero is good for this structure.
    let mut wanted: crate::bionic::mount_attr = unsafe { std::mem::zeroed() };
    wanted.attr_set = flags;
    // SAFETY: the structure has the size that is said, and the text ends in NUL.
    check(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | below,
            &wanted,
            size_of_val(&wanted),
        )
    })
    .map(drop)
}

/// Puts a copied tree over a file or a directory that is open.
pub fn put_tree(tree: &Tree, over: &OwnedFd) -> Result {
    if let Some(flags) = tree.later {
        // Before Linux 5.2. Nothing of the container runs yet, so its paths stay as they are.
        let over = path_of(over);
        let how = libc::MS_BIND | libc::MS_REC;
        mount(Some(&path_of(&tree.file)), &over, None, how, None)?;
        return restrict_there(&over, flags, true).inspect_err(|_| {
            // Better nothing than something that can be changed.
            if let Ok(place) = std::fs::read_link(OsStr::from_bytes(over.to_bytes()))
                && let Ok(place) = text(place.as_os_str().as_bytes())
            {
                // SAFETY: the text ends in NUL.
                unsafe { libc::umount2(place.as_ptr(), libc::MNT_DETACH) };
            }
        });
    }
    let tree = &tree.file;
    /// The two empty texts are for the files themselves.
    const EMPTY: u32 = 0x04 | 0x40;
    // SAFETY: the texts end in NUL.
    check(unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree.as_raw_fd(),
            c"".as_ptr(),
            over.as_raw_fd(),
            c"".as_ptr(),
            EMPTY,
        )
    })
    .map(drop)
}

/// [`restrict`] before Linux 5.12, for what is mounted at what is open as `place`.
pub fn restrict_there(place: &CStr, flags: libc::c_ulong, whole: bool) -> Result {
    if flags == 0 {
        return Ok(());
    }
    let place = std::fs::read_link(OsStr::from_bytes(place.to_bytes()))?;
    let all = std::fs::read("/proc/self/mountinfo")?;
    // Of several in the same place, only the last one can be seen.
    let mut mounted = std::collections::BTreeMap::new();
    for line in all.split(|b| *b == b'\n') {
        // Its numbers, the one above, the disk, what is of it, where it is, and how.
        let mut parts = line.split(|b| *b == b' ').skip(4);
        let (Some(path), Some(how)) = (parts.next(), parts.next()) else {
            continue;
        };
        let path = std::path::PathBuf::from(OsStr::from_bytes(&unescape(path)));
        if path == place || whole && path.starts_with(&place) {
            mounted.insert(path, how);
        }
    }
    if !mounted.contains_key(&place) {
        // It would stay open without anybody knowing.
        return Err(io::Error::other("what has been mounted is not there"));
    }
    for (path, how) in mounted {
        // Linux does not let what somebody else has said be taken away.
        let mut kept = libc::MS_REMOUNT | libc::MS_BIND | flags;
        for word in how.split(|b| *b == b',') {
            kept |= match word {
                b"ro" => libc::MS_RDONLY,
                b"nosuid" => libc::MS_NOSUID,
                b"nodev" => libc::MS_NODEV,
                b"noexec" => libc::MS_NOEXEC,
                b"noatime" => libc::MS_NOATIME,
                b"nodiratime" => libc::MS_NODIRATIME,
                b"relatime" => libc::MS_RELATIME,
                _ => 0,
            };
        }
        match mount(None, &text(path.as_os_str().as_bytes())?, None, kept, None) {
            // It is in a folder where this user cannot go, or under something else, where nobody sees it.
            // Nor can anybody of the container, who is the same one.
            Err(e)
                if path != place
                    && matches!(
                        e.raw_os_error(),
                        Some(libc::EACCES | libc::ENOENT | libc::EINVAL)
                    ) => {}
            done => done?,
        }
    }
    Ok(())
}

/// A path of `/proc/self/mountinfo`, where spaces and the like are `\040`.
fn unescape(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = path;
    while let Some((byte, after)) = rest.split_first() {
        let digits = after
            .get(..3)
            .filter(|d| d.iter().all(|b| matches!(b, b'0'..=b'7')));
        if let (b'\\', Some(digits)) = (byte, digits) {
            out.push(
                digits
                    .iter()
                    .fold(0_u8, |n, b| n.wrapping_mul(8) + (b - b'0')),
            );
            rest = &after[3..];
        } else {
            out.push(*byte);
            rest = after;
        }
    }
    out
}

pub fn open_at(at: RawFd, path: &CStr, flags: c_int, mode: u32) -> Result<OwnedFd> {
    // SAFETY: the text ends in NUL.
    owned(unsafe { libc::openat(at, path.as_ptr(), flags | libc::O_CLOEXEC, mode) })
}

/// Opens what a path of the container is, seen from its root, whatever its links say.
pub fn open_in(root: &OwnedFd, path: &CStr, flags: c_int) -> Result<OwnedFd> {
    if crate::is_plain() {
        // Android ends whoever asks for what is under here, and an old kernel does not have it.
        let flags = rustix::fs::OFlags::from_bits_retain((flags | libc::O_CLOEXEC) as u32);
        let path = Path::new(OsStr::from_bytes(path.to_bytes()));
        return Ok(silobox_common::open_in(root, path, flags)?);
    }
    // SAFETY: zero is good for this structure.
    let mut how: crate::bionic::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = crate::bionic::RESOLVE_IN_ROOT | crate::bionic::RESOLVE_NO_MAGICLINKS;
    // SAFETY: the text ends in NUL, and the structure has the size that is said.
    owned(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how,
            size_of_val(&how),
        )
    })
}

/// Makes the root of this process the directory where it is, and forgets the one of before.
pub fn stay_here() -> Result {
    let here = c".".as_ptr();
    // SAFETY: the texts end in NUL.
    unsafe {
        check(libc::syscall(libc::SYS_pivot_root, here, here))?;
        check(libc::umount2(here, libc::MNT_DETACH))?;
        check(libc::chdir(c"/".as_ptr()))?;
    }
    Ok(())
}

/// Gives other numbers to the root of here and its group, that are then the only ones that there are.
pub fn be_somebody(user: u32, group: u32) -> Result {
    unshare(libc::CLONE_NEWUSER)?;
    std::fs::write("/proc/self/setgroups", "deny")?;
    std::fs::write("/proc/self/uid_map", format!("{user} 0 1\n"))?;
    std::fs::write("/proc/self/gid_map", format!("{group} 0 1\n"))
}

/// Becomes this user and this group for everything.
pub fn become_user(user: u32, group: u32) -> Result {
    // SAFETY: take numbers. The call of Linux and not of the library, which would tell the other
    // threads: there are none.
    unsafe {
        check(libc::syscall(libc::SYS_setresgid, group, group, group))?;
        check(libc::syscall(libc::SYS_setresuid, user, user, user))?;
    }
    Ok(())
}

pub fn set_groups(groups: &[u32]) -> Result {
    // SAFETY: the list has the size that is said.
    let done = unsafe { libc::syscall(libc::SYS_setgroups, groups.len(), groups.as_ptr()) };
    check(done).map(drop)
}

pub fn process_control(what: c_int, value: c_ulong) -> Result<i64> {
    // SAFETY: only used for what takes numbers.
    check(unsafe { libc::prctl(what, value, 0, 0, 0) })
}

/// Leaves these rights as the only ones that the process has, and can have.
pub fn keep_rights(rights: u64) -> Result {
    /// `_LINUX_CAPABILITY_VERSION_3`, and which process: this one.
    const HEADER: [u32; 2] = [0x2008_0522, 0];
    let (low, high) = (rights as u32, (rights >> 32) as u32);
    let sets = [low, low, 0, high, high, 0];
    // SAFETY: the two parts have the sizes of that version.
    check(unsafe { libc::syscall(libc::SYS_capset, HEADER.as_ptr(), sets.as_ptr()) }).map(drop)
}

/// Does something with no more rights than these, in this thread.
#[cfg(target_arch = "x86_64")]
pub fn with_rights<T>(rights: u64, does: impl FnOnce() -> T) -> Result<T> {
    const HEADER: [u32; 2] = [0x2008_0522, 0];
    let mut old = [0_u32; 6];
    // SAFETY: the two parts have the sizes of that version, here and below.
    check(unsafe { libc::syscall(libc::SYS_capget, HEADER.as_ptr(), old.as_mut_ptr()) })?;
    let mut new = old;
    (new[0], new[3]) = (old[1] & rights as u32, old[4] & (rights >> 32) as u32);
    let set = |sets: &[u32; 6]| {
        // SAFETY: as above.
        check(unsafe { libc::syscall(libc::SYS_capset, HEADER.as_ptr(), sets.as_ptr()) })
    };
    set(&new)?;
    let done = does();
    set(&old)?;
    Ok(done)
}

/// A file for a process, that does not change if another one takes its number.
pub fn open_process(number: i32) -> Result<OwnedFd> {
    // SAFETY: takes numbers.
    match owned(unsafe { libc::syscall(libc::SYS_pidfd_open, number, 0) }) {
        // Before Linux 5.3: its folder, which stays empty once it has ended.
        Err(e) if is_missing(&e) => Ok(File::open(format!("/proc/{number}"))?.into()),
        process => process,
    }
}

/// Closes what is open from this number on when this process becomes a program.
pub fn close_at_exec(first: RawFd) {
    let how = crate::bionic::CLOSE_RANGE_CLOEXEC;
    // SAFETY: takes numbers.
    if check(unsafe { libc::syscall(libc::SYS_close_range, first, u32::MAX, how) }).is_ok() {
        return;
    }
    // Before Linux 5.11, and in Android 12.
    let all = std::fs::read_dir("/proc/self/fd").into_iter().flatten();
    for number in all.filter_map(|f| f.ok()?.file_name().to_str()?.parse::<RawFd>().ok()) {
        if number >= first {
            // SAFETY: takes numbers.
            unsafe { libc::fcntl(number, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
    }
}

/// Whether Linux does not have what the files of a container need: it is before 5.12.
pub fn is_old() -> bool {
    // SAFETY: there is nothing to change at no path, and it says so where it knows this call.
    let done = check(unsafe {
        let none = null::<libc::c_char>();
        libc::syscall(libc::SYS_mount_setattr, -1, none, 0, null::<u8>(), 0)
    });
    done.is_err_and(|e| is_missing(&e))
}

fn is_missing(why: &io::Error) -> bool {
    why.raw_os_error() == Some(libc::ENOSYS)
}

pub fn send_signal(process: &OwnedFd, signal: u32) -> Result {
    let none = null::<libc::siginfo_t>();
    // SAFETY: takes numbers, and the null is for the usual information.
    let done = check(unsafe {
        let process = process.as_raw_fd();
        libc::syscall(libc::SYS_pidfd_send_signal, process, signal, none, 0)
    });
    match done {
        Err(e) if is_missing(&e) => {
            // Only what `open_process` gives in these kernels, and only while it is the same one.
            let path = std::fs::read_link(format!("/proc/self/fd/{}", process.as_raw_fd()))?;
            rustix::fs::openat(
                process,
                c"stat",
                rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )?;
            let number = path.file_name().and_then(OsStr::to_str);
            let number = number.and_then(|n| n.parse().ok()).filter(|n| *n > 0);
            let number: i32 = number.ok_or(io::ErrorKind::NotFound)?;
            // SAFETY: takes numbers.
            check(unsafe { libc::kill(number, signal as c_int) }).map(drop)
        }
        done => done.map(drop),
    }
}

/// Waits for a child to end, and returns how it did, as a shell says it.
pub fn wait_for(number: i32) -> Result<i32> {
    // While it is looked at as a debugger does, only its end is for this one.
    if let Ok(process) = open_process(number) {
        let mut about = libc::pollfd {
            fd: process.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: there is one, which can be written.
        while unsafe { libc::poll(&mut about, 1, -1) } < 0
            && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
        {}
    }
    let mut status = 0;
    loop {
        // SAFETY: `status` can be written.
        match check(unsafe { libc::waitpid(number, &mut status, 0) }) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
            Ok(_) if libc::WIFSIGNALED(status) => return Ok(128 + libc::WTERMSIG(status)),
            Ok(_) => return Ok(libc::WEXITSTATUS(status)),
        }
    }
}

/// Locks a file, or lets it go, as `how` says.
pub fn lock_shared(file: &impl AsRawFd, how: c_int) -> Result {
    loop {
        // SAFETY: takes numbers.
        match check(unsafe { libc::flock(file.as_raw_fd(), how) }) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other.map(drop),
        }
    }
}

/// Makes this process and those that it starts use only these processors.
pub fn use_processors(numbers: &[u32]) -> Result {
    // SAFETY: zero is good for this structure, which has the size that is said, and the numbers
    // fit in it.
    check(unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        for &number in numbers.iter().filter(|n| **n < libc::CPU_SETSIZE as u32) {
            libc::CPU_SET(number as usize, &mut set);
        }
        libc::sched_setaffinity(0, size_of_val(&set), &set)
    })
    .map(drop)
}

/// Sets a limit of this process and those that it starts.
pub fn limit(what: u32, soft: u64, hard: u64) -> Result {
    let limit = libc::rlimit {
        rlim_cur: soft,
        rlim_max: hard,
    };
    // SAFETY: the structure is the one of this call.
    check(unsafe { libc::setrlimit(what as _, &limit) }).map(drop)
}

/// Goes on in a new process, and stays before it as the first one: gives it the signals that
/// come, waits for the ones that nobody waits for, and ends as it does. `line` is not for it.
pub fn go_first(line: RawFd) -> Result {
    // SAFETY: there is only this thread, zero is good for the structures, and the calls only
    // take them and numbers.
    unsafe {
        let mut all: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&mut all);
        let mut before: libc::sigset_t = std::mem::zeroed();
        libc::sigprocmask(libc::SIG_SETMASK, &all, &mut before);
        let program = check(libc::fork())? as i32;
        if program == 0 {
            libc::sigprocmask(libc::SIG_SETMASK, &before, null_mut());
            return Ok(());
        }
        // Otherwise it has the number of the file that it was started from.
        libc::prctl(libc::PR_SET_NAME, c"silobox-init".as_ptr());
        libc::close(line);
        loop {
            let mut signal = 0;
            if libc::sigwait(&all, &mut signal) != 0 {
                continue;
            }
            if signal != libc::SIGCHLD {
                libc::kill(program, signal);
                continue;
            }
            let mut status = 0;
            loop {
                match libc::waitpid(-1, &mut status, libc::WNOHANG) {
                    0 | -1 => break,
                    ended if ended == program => {
                        // With it go all the others.
                        libc::_exit(if libc::WIFSIGNALED(status) {
                            128 + libc::WTERMSIG(status)
                        } else {
                            libc::WEXITSTATUS(status)
                        });
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Leaves the signals as a program expects them when it starts.
pub fn reset_signals() {
    // SAFETY: zero is good for the structures, and what is not a signal is only refused.
    unsafe {
        let usual: libc::sigaction = std::mem::zeroed();
        for signal in 1..=64 {
            libc::sigaction(signal, &usual, null_mut());
        }
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        libc::sigprocmask(libc::SIG_SETMASK, &none, null_mut());
    }
}

/// Whether this processor runs programs of 32 bits itself. Nearly all those of ARM since 2023 do
/// not.
pub fn runs_narrow() -> bool {
    const ASK: c_long = 0xffff_ffff;
    let old = personality(ASK);
    let can = be_narrow().is_ok();
    if can && let Ok(old) = old {
        let _ = personality(old as c_long);
    }
    can
}

/// The kind of processor and system that this process sees, and before.
fn personality(what: c_long) -> Result<i64> {
    // SAFETY: takes a number.
    check(unsafe { libc::syscall(libc::SYS_personality, what) })
}

/// Makes this process, and those that it starts, see a processor of 32 bits.
pub fn be_narrow() -> Result {
    const NARROW: c_long = 8;
    personality(NARROW).map(drop)
}

/// A copy of a program that nobody can change, whatever happens in the container that a process
/// that runs it goes in.
pub fn sealed(path: &std::path::Path) -> Result<OwnedFd> {
    /// `MFD_CLOEXEC | MFD_ALLOW_SEALING`, and that it is to be run, which the oldest ones do not
    /// know.
    const HOW: u32 = 0x1 | 0x2;
    const RUNS: u32 = 0x10;
    let make = |how: u32| {
        // SAFETY: the text ends in NUL.
        owned(unsafe { libc::syscall(libc::SYS_memfd_create, c"silobox".as_ptr(), how) })
    };
    let copy = make(HOW | RUNS).or_else(|_| make(HOW))?;
    let mut to = std::fs::File::from(copy);
    let mut from = std::fs::File::open(path)?;
    io::copy(&mut from, &mut to)?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    // SAFETY: takes numbers.
    check(unsafe { libc::fcntl(to.as_raw_fd(), libc::F_ADD_SEALS, seals) })?;
    // Linux does not run a file that somebody can write in.
    let path = path_of(&to);
    open_at(libc::AT_FDCWD, &path, libc::O_RDONLY, 0)
}
