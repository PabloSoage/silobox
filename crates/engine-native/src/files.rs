//! The files that a container sees.
//!
//! All this happens in its own namespace, before any program of it runs. The image can have any
//! link anywhere, so nothing of it is looked up as a path of the computer: only as Linux does it
//! when it is told to stay inside.

use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use silobox_common::{FILES, Folder, Program, WORK, encode};

use crate::sys;
use crate::wire::Start;

const DIRECTORY: i32 = libc::O_PATH | libc::O_DIRECTORY;
/// What nobody needs in what is mounted for the system.
const CLOSED: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;

/// What Linux itself says of the system, and may have to be in a container as it is somewhere else.
const TOLD: [&str; 10] = [
    "proc/cpuinfo",
    "proc/diskstats",
    "proc/loadavg",
    "proc/meminfo",
    "proc/slabinfo",
    "proc/stat",
    "proc/swaps",
    "proc/sys/crypto/fips_enabled",
    "proc/sys/kernel/ns_last_pid",
    "proc/uptime",
];

/// The root of a container that is being made.
pub struct Root {
    root: OwnedFd,
    /// What has been made for something to be mounted there.
    pub made: Vec<String>,
    /// The folders of the image that are in memory for something else to be in them: see [`Root::bare`].
    pub covered: Vec<String>,
}

pub fn open(path: &Path) -> io::Result<OwnedFd> {
    sys::open_at(
        libc::AT_FDCWD,
        &sys::text(path.as_os_str().as_bytes())?,
        libc::O_PATH,
        0,
    )
}

fn c(text: &str) -> io::Result<CString> {
    sys::text(&*encode(text))
}

impl Root {
    /// Puts the layers one over another.
    pub fn new(start: &Start) -> io::Result<Self> {
        let files = start.changes.join(FILES);
        if start.bare {
            return Self::bare(start);
        }
        let nothing = start.changes.join("nothing");
        let mut layers = Vec::new();
        for layer in &start.layers {
            layers.push(open(&layer.join(FILES))?);
        }
        if layers.is_empty() {
            fs::create_dir_all(&nothing)?;
            layers.push(open(&nothing)?);
        }
        let (upper, work) = (open(&files)?, open(&start.changes.join(WORK))?);
        let name = |file: &OwnedFd| format!("/proc/self/fd/{}", file.as_raw_fd());
        let lower: Vec<_> = layers.iter().map(name).collect();
        let options = format!(
            "userxattr,lowerdir={},upperdir={},workdir={}",
            lower.join(":"),
            name(&upper),
            name(&work)
        );
        let kind = Some(c"overlay");
        // Over the ones that it changes: in here nobody needs to see them alone.
        sys::mount(kind, &sys::path_of(&upper), kind, 0, Some(&c(&options)?))?;
        Ok(Self {
            root: open(&files)?,
            made: Vec::new(),
            covered: Vec::new(),
        })
    }

    /// The files of an image that cannot be changed, where Linux is too old to put others over them. What
    /// has to be in them is put in folders that are only in memory, with what the image has there.
    fn bare(start: &Start) -> io::Result<Self> {
        let place = open(&start.changes.join(FILES))?;
        let layer = start.layers.first();
        let layer = layer.ok_or_else(|| io::Error::other("the image has nothing"))?;
        // What is taken from there afterwards is as closed as this.
        let flags = crate::bionic::MOUNT_ATTR_NODEV | crate::bionic::MOUNT_ATTR_RDONLY;
        sys::put_tree(&sys::copy_tree(&open(layer)?, true, flags)?, &place)?;
        let place = open(&start.changes.join(FILES))?;
        Ok(Self {
            root: over(&place, &place, 0o755)?,
            made: Vec::new(),
            covered: Vec::new(),
        })
    }

    /// The one that this process is in.
    pub fn here() -> io::Result<Self> {
        Ok(Self {
            root: open(Path::new("/"))?,
            made: Vec::new(),
            covered: Vec::new(),
        })
    }

    /// Puts the copy of a file of the computer at a path.
    pub fn put(&mut self, tree: &sys::Tree, path: &str) -> io::Result<()> {
        let over = self.place(path, true)?;
        sys::put_tree(tree, &over)
    }

    /// Takes away what was put at a path.
    pub fn take(&self, path: &str) -> io::Result<()> {
        let (folder, name) = path.rsplit_once('/').unwrap_or(("/", path));
        let (folder, name) = (sys::open_in(&self.root, &c(folder)?, DIRECTORY)?, c(name)?);
        // SAFETY: the text ends in NUL. It goes from its directory, as what `/proc` has there is
        // not of this process.
        unsafe {
            sys::check(libc::fchdir(folder.as_raw_fd()))?;
            let how = libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW;
            sys::check(libc::umount2(name.as_ptr(), how))?;
            sys::check(libc::unlinkat(folder.as_raw_fd(), name.as_ptr(), 0)).map(drop)
        }
    }

    /// Finds where to put something that was asked for.
    ///
    /// What is not for the container is closed through `/proc`, `/sys` and `/dev`: nothing can be over
    /// them, and even less because a link of the image leads there.
    fn place_for(&mut self, path: &str, is_file: bool) -> io::Result<OwnedFd> {
        let place = self.place(path, is_file)?;
        let (root, there) = (
            fs::read_link(self::path(&self.root))?,
            fs::read_link(self::path(&place))?,
        );
        let there = there.strip_prefix(&root).map_err(io::Error::other)?;
        let parts = path.split('/').filter(|p| !p.is_empty() && *p != ".");
        let is_as_asked = there == parts.collect::<std::path::PathBuf>();
        let is_good = if there.starts_with("proc") {
            is_as_asked && TOLD.iter().any(|t| there == Path::new(t))
        } else {
            is_as_asked || !(there.starts_with("sys") || there == Path::new("dev"))
        };
        if is_good && !there.as_os_str().is_empty() {
            return Ok(place);
        }
        let there = there.display();
        Err(io::Error::other(format!(
            "{path}: nothing can be over /{there}"
        )))
    }

    /// Finds a place, and makes it if it is not there: a file or a directory.
    fn place(&mut self, path: &str, is_file: bool) -> io::Result<OwnedFd> {
        let parts: Vec<_> = path
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        if parts.contains(&"..") {
            return Err(io::Error::other("a path with .."));
        }
        let mut at = sys::open_in(&self.root, c"/", DIRECTORY)?;
        for (i, part) in parts.iter().enumerate() {
            let so_far = c(&parts[..=i].join("/"))?;
            let found = sys::open_in(&self.root, &so_far, libc::O_PATH);
            at = match found {
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                    let name = c(part)?;
                    if Self::is_closed(&at)? {
                        let mode = status(at.as_raw_fd(), c"")?.st_mode & 0o7777;
                        at = over(&at, &at, mode)?;
                        self.covered.push(parts[..i].join("/"));
                    }
                    if is_file && i + 1 == parts.len() {
                        let how = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY;
                        sys::open_at(at.as_raw_fd(), &name, how, 0o644)?;
                    } else {
                        // SAFETY: the text ends in NUL.
                        sys::check(unsafe { libc::mkdirat(at.as_raw_fd(), name.as_ptr(), 0o755) })?;
                    }
                    self.made.push(parts[..=i].join("/"));
                    sys::open_in(&self.root, &so_far, libc::O_PATH)?
                }
                found => found?,
            };
        }
        Ok(at)
    }

    /// Whether a folder is one of the image that cannot be changed: see [`Root::bare`].
    fn is_closed(folder: &OwnedFd) -> io::Result<bool> {
        if !crate::is_plain() {
            return Ok(false);
        }
        // SAFETY: zero is good for the structure, which is the one of this call.
        unsafe {
            let mut found: libc::statvfs = std::mem::zeroed();
            sys::check(libc::fstatvfs(folder.as_raw_fd(), &mut found))?;
            Ok(found.f_flag & libc::ST_RDONLY != 0)
        }
    }

    /// One of the directories of the system. It has to be so: a link would take what is there
    /// somewhere else.
    fn system(&mut self, name: &CStr) -> Result<OwnedFd, (String, Option<i32>)> {
        let text = name.to_string_lossy();
        let bad = |e: io::Error| (format!("/{text}: {e}"), None);
        // SAFETY: the text ends in NUL.
        let made = unsafe { libc::mkdirat(self.root.as_raw_fd(), name.as_ptr(), 0o755) };
        if made == 0 {
            self.made.push(text.clone().into_owned());
        }
        sys::open_at(self.root.as_raw_fd(), name, DIRECTORY | libc::O_NOFOLLOW, 0).map_err(bad)
    }

    /// Mounts something on one of them.
    fn mount(
        &mut self,
        name: &CStr,
        kind: &CStr,
        flags: libc::c_ulong,
        options: Option<&CStr>,
    ) -> Result<(), (String, Option<i32>)> {
        let place = self.system(name)?;
        sys::mount(
            Some(kind),
            &sys::path_of(&place),
            Some(kind),
            flags,
            options,
        )
        .map_err(|e| (format!("/{}: {e}", name.to_string_lossy()), None))
    }

    /// Puts what every Linux has.
    pub fn add_system(&mut self, program: &Program) -> Result<(), (String, Option<i32>)> {
        self.mount(c"proc", c"proc", CLOSED, None)?;
        let extra = &program.extra;
        let flags = if extra.privileged {
            CLOSED
        } else {
            CLOSED | libc::MS_RDONLY
        };
        // Where silobox is in another container, it may not be let. Few programs need it.
        let _ = if extra.same_network {
            // It only tells of a network to who made it.
            self.system(c"sys").and_then(|_| {
                self.bind(Path::new("/sys"), "sys", !extra.privileged)
                    .map_err(|e| (e.to_string(), None))
            })
        } else {
            self.mount(c"sys", c"sysfs", flags, None)
        };
        let options = Some(c"mode=755,size=65536k");
        let flags = libc::MS_NOSUID | libc::MS_STRICTATIME;
        self.mount(c"dev", c"tmpfs", flags, options)?;
        let shared = program.extra.shared.unwrap_or(64 << 20);
        self.add_devices(program.terminal.is_some(), shared)
            .map_err(|e| (format!("/dev: {e}"), None))
    }

    fn add_devices(&mut self, has_terminal: bool, shared: u64) -> io::Result<()> {
        let dev = sys::open_in(&self.root, c"dev", DIRECTORY)?;
        for name in [c"null", c"zero", c"full", c"random", c"urandom", c"tty"] {
            put_device(&dev, name, &c(&format!("/dev/{}", name.to_string_lossy()))?)?;
        }
        if has_terminal {
            // The terminal goes over it later.
            sys::open_at(dev.as_raw_fd(), c"console", libc::O_CREAT, 0o600)?;
        }
        for (name, to) in [
            (c"fd", c"/proc/self/fd"),
            (c"stdin", c"/proc/self/fd/0"),
            (c"stdout", c"/proc/self/fd/1"),
            (c"stderr", c"/proc/self/fd/2"),
            (c"ptmx", c"pts/ptmx"),
            (c"core", c"/proc/kcore"),
        ] {
            // SAFETY: the texts end in NUL.
            sys::check(unsafe { libc::symlinkat(to.as_ptr(), dev.as_raw_fd(), name.as_ptr()) })?;
        }
        let folder = |name: &CStr, mode| {
            // SAFETY: the text ends in NUL.
            sys::check(unsafe { libc::mkdirat(dev.as_raw_fd(), name.as_ptr(), mode) })?;
            let place = sys::open_at(dev.as_raw_fd(), name, DIRECTORY, 0)?;
            Ok::<_, io::Error>((sys::path_of(&place), place))
        };
        let (place, _pts) = folder(c"pts", 0o755)?;
        let kind = Some(c"devpts");
        let flags = libc::MS_NOSUID | libc::MS_NOEXEC;
        let mount = |options| sys::mount(kind, &place, kind, flags, Some(options));
        // Its group is `tty`, unless there is only root.
        mount(c"newinstance,ptmxmode=0666,mode=0620,gid=5")
            .or_else(|_| mount(c"newinstance,ptmxmode=0666,mode=0620"))?;
        let (place, _shm) = folder(c"shm", 0o1777)?;
        let kind = Some(c"tmpfs");
        let options = c(&format!("mode=1777,size={shared}"))?;
        sys::mount(kind, &place, kind, CLOSED, Some(&options))?;
        let (place, _queues) = folder(c"mqueue", 0o1777)?;
        let kind = Some(c"mqueue");
        sys::mount(kind, &place, kind, CLOSED, None)
    }

    /// Puts a file or a folder of the computer somewhere, with all that is mounted in it.
    pub fn bind(&mut self, from: &Path, to: &str, read_only: bool) -> io::Result<()> {
        let from = open(from)?;
        self.bind_open(&from, to, read_only)
    }

    /// Puts a device of the computer, or a folder of them.
    pub fn bind_devices(&mut self, from: &Path, to: &str) -> io::Result<()> {
        let from = open(from)?;
        let over = self.place_for(to, !fs::metadata(path(&from))?.is_dir())?;
        sys::put_tree(&sys::copy_tree(&from, true, 0)?, &over)
    }

    fn bind_open(&mut self, from: &OwnedFd, to: &str, read_only: bool) -> io::Result<()> {
        let is_device = {
            use std::os::unix::fs::FileTypeExt;
            let kind = fs::metadata(path(from))?.file_type();
            kind.is_char_device() || kind.is_block_device()
        };
        let is_folder = fs::metadata(path(from))?.is_dir();
        let over = self.place_for(to, !is_folder)?;
        let mut flags = if is_device {
            0
        } else {
            crate::bionic::MOUNT_ATTR_NODEV
        };
        if read_only {
            flags |= crate::bionic::MOUNT_ATTR_RDONLY;
        }
        sys::put_tree(&sys::copy_tree(from, true, flags)?, &over)
    }

    /// Puts one of the folders of the user.
    pub fn add_folder(&mut self, folder: &Folder) -> io::Result<()> {
        let from = open(&folder.path)?;
        if folder.fill && fs::read_dir(&folder.path)?.next().is_none() {
            let target = c(folder.target.trim_start_matches('/'))?;
            if let Ok(there) = sys::open_in(&self.root, &target, libc::O_RDONLY | libc::O_DIRECTORY)
            {
                let how = libc::O_RDONLY | libc::O_DIRECTORY;
                let to = sys::open_at(from.as_raw_fd(), c".", how, 0)?;
                copy_folder(&there, &to)?;
            }
        }
        self.bind_open(&from, &folder.target, folder.read_only)
    }

    /// Puts a directory that is empty and only in memory.
    pub fn add_empty(&mut self, to: &str) -> io::Result<()> {
        let place = self.place_for(to, false)?;
        let flags = libc::MS_NOSUID | libc::MS_NODEV;
        let kind = Some(c"tmpfs");
        sys::mount(kind, &sys::path_of(&place), kind, flags, Some(c"mode=1777"))
    }

    /// Makes it the root of this process. There is no way back.
    pub fn enter(self) -> io::Result<()> {
        // SAFETY: takes a number.
        sys::check(unsafe { libc::fchdir(self.root.as_raw_fd()) })?;
        sys::stay_here()
    }
}

/// Mounts in `at` a folder in memory that has what `from` has, which is mounted so that it can only be
/// read, and opens it.
fn over(from: &OwnedFd, at: &OwnedFd, mode: u32) -> io::Result<OwnedFd> {
    let kind = Some(c"tmpfs");
    let place = fs::read_link(path(at))?;
    let options = c(&format!("mode={mode:o},size=4m"))?;
    sys::mount(
        kind,
        &sys::path_of(at),
        kind,
        libc::MS_NODEV,
        Some(&options),
    )?;
    // What is mounted there is now that.
    let to = open(&place)?;
    for name in names(from)? {
        let found = status(from.as_raw_fd(), &name)?;
        let own = sys::open_at(from.as_raw_fd(), &name, libc::O_PATH | libc::O_NOFOLLOW, 0)?;
        match found.st_mode & libc::S_IFMT {
            libc::S_IFLNK => {
                let target = fs::read_link(format!(
                    "{}/{}",
                    path(from),
                    std::ffi::OsStr::from_bytes(name.to_bytes()).display()
                ))?;
                let target = sys::text(target.as_os_str().as_bytes())?;
                // SAFETY: the texts end in NUL.
                sys::check(unsafe {
                    libc::symlinkat(target.as_ptr(), to.as_raw_fd(), name.as_ptr())
                })?;
                continue;
            }
            libc::S_IFDIR => {
                // SAFETY: the text ends in NUL.
                sys::check(unsafe { libc::mkdirat(to.as_raw_fd(), name.as_ptr(), 0o755) })
                    .map(drop)?
            }
            _ => sys::open_at(
                to.as_raw_fd(),
                &name,
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                0o644,
            )
            .map(drop)?,
        }
        let there = sys::open_at(to.as_raw_fd(), &name, libc::O_PATH | libc::O_NOFOLLOW, 0)?;
        sys::put_tree(&sys::copy_tree(&own, true, 0)?, &there)?;
    }
    Ok(to)
}

fn path(file: &impl AsRawFd) -> String {
    format!("/proc/self/fd/{}", file.as_raw_fd())
}

/// Puts one of the computer's devices: only root can make others.
fn put_device(dev: &OwnedFd, name: &CStr, from: &CStr) -> io::Result<()> {
    let over = sys::open_at(dev.as_raw_fd(), name, libc::O_CREAT, 0o666)?;
    let from = sys::open_at(libc::AT_FDCWD, from, libc::O_PATH, 0)?;
    sys::put_tree(&sys::copy_tree(&from, false, 0)?, &over)
}

/// Puts the terminal of the program where programs look for the one of the computer.
pub fn put_console(terminal: &OwnedFd) -> io::Result<()> {
    let how = libc::O_PATH | libc::O_NOFOLLOW;
    let over = sys::open_at(libc::AT_FDCWD, c"/dev/console", how, 0)?;
    // It cannot be done with the file, as it may have been opened elsewhere.
    let name = fs::read_link(path(terminal))?;
    let name = sys::text(name.as_os_str().as_bytes())?;
    let from = sys::open_at(libc::AT_FDCWD, &name, libc::O_PATH, 0)?;
    sys::put_tree(&sys::copy_tree(&from, false, 0)?, &over)
}

/// Lets anybody in the container use the low ports and `ping`, as Docker does: the network is
/// only its own.
pub fn set_network() {
    let set = |name: &str, value: &str| fs::write(format!("/proc/sys/net/ipv4/{name}"), value);
    let _ = set("ip_unprivileged_port_start", "0");
    // As many as there are where only root is.
    if set("ping_group_range", "0 65535").is_err() {
        let _ = set("ping_group_range", "0 0");
    }
}

/// Closes what tells of the computer, or changes it.
pub fn hide() -> io::Result<()> {
    const HIDDEN: [&CStr; 12] = [
        c"/proc/acpi",
        c"/proc/asound",
        c"/proc/interrupts",
        c"/proc/kcore",
        c"/proc/keys",
        c"/proc/latency_stats",
        c"/proc/sched_debug",
        c"/proc/scsi",
        c"/proc/timer_list",
        c"/proc/timer_stats",
        c"/sys/devices/virtual/powercap",
        c"/sys/firmware",
    ];
    const ONLY_READ: [&CStr; 5] = [
        c"/proc/bus",
        c"/proc/fs",
        c"/proc/irq",
        c"/proc/sys",
        c"/proc/sysrq-trigger",
    ];
    let open = |path: &CStr| sys::open_at(libc::AT_FDCWD, path, libc::O_PATH, 0).ok();
    let how = libc::O_PATH | libc::O_NOFOLLOW;
    let null = sys::open_at(libc::AT_FDCWD, c"/dev/null", how, 0)?;
    // `/dev` may be a folder of somebody else, and what this is goes over what has to be closed.
    if status(null.as_raw_fd(), c"")?.st_rdev != libc::makedev(1, 3) {
        return Err(io::Error::other("/dev/null is not what it says"));
    }
    for name in HIDDEN {
        let Some(over) = open(name) else { continue };
        if fs::metadata(path(&over))?.is_dir() {
            let kind = Some(c"tmpfs");
            let flags = CLOSED | libc::MS_RDONLY;
            sys::mount(kind, &sys::path_of(&over), kind, flags, Some(c"size=0k"))?;
        } else {
            sys::put_tree(&sys::copy_tree(&null, false, 0)?, &over)?;
        }
    }
    for name in ONLY_READ {
        let Some(over) = open(name) else { continue };
        let tree = sys::copy_tree(&over, true, crate::bionic::MOUNT_ATTR_RDONLY)?;
        sys::put_tree(&tree, &over)?;
    }
    Ok(())
}

/// Lets nobody change the files of the image. What is mounted over them stays as it is.
pub fn close_root(covered: &[String]) -> io::Result<()> {
    let root = sys::open_at(libc::AT_FDCWD, c"/", libc::O_PATH, 0)?;
    if crate::is_plain() {
        for path in covered {
            let folder = sys::open_in(&root, &c(path)?, DIRECTORY)?;
            sys::restrict_there(&sys::path_of(&folder), libc::MS_RDONLY, false)?;
        }
        return sys::restrict_there(&sys::path_of(&root), libc::MS_RDONLY, false);
    }
    sys::restrict(&root, crate::bionic::MOUNT_ATTR_RDONLY, false)
}

/// Shows the container its own control group as if there were no others above.
pub fn see_groups(only_read: bool) {
    // Few programs look at it, and they live without it.
    if sys::unshare(libc::CLONE_NEWCGROUP).is_ok() {
        let flags = CLOSED | if only_read { libc::MS_RDONLY } else { 0 };
        let kind = Some(c"cgroup2");
        let _ = sys::mount(kind, c"/sys/fs/cgroup", kind, flags, None);
    }
}

fn names(folder: &OwnedFd) -> io::Result<Vec<CString>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(path(folder))? {
        names.push(sys::text(entry?.file_name().as_bytes())?);
    }
    Ok(names)
}

fn status(at: RawFd, name: &CStr) -> io::Result<libc::stat> {
    // SAFETY: zero is good for this structure, and the text ends in NUL.
    unsafe {
        let mut status: libc::stat = std::mem::zeroed();
        let flags = libc::AT_SYMLINK_NOFOLLOW | libc::AT_EMPTY_PATH;
        sys::check(libc::fstatat(at, name.as_ptr(), &mut status, flags))?;
        Ok(status)
    }
}

/// Copies what is in a folder to another one, with who owns it.
fn copy_folder(from: &OwnedFd, to: &OwnedFd) -> io::Result<()> {
    for name in names(from)? {
        let name = name.as_c_str();
        let found = status(from.as_raw_fd(), name)?;
        let (at, mode) = (to.as_raw_fd(), found.st_mode & 0o7777);
        let read = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        match found.st_mode & libc::S_IFMT {
            libc::S_IFDIR => {
                // SAFETY: the text ends in NUL.
                sys::check(unsafe { libc::mkdirat(at, name.as_ptr(), 0o700) })?;
                let how = read | libc::O_DIRECTORY;
                let inside = sys::open_at(from.as_raw_fd(), name, how, 0)?;
                copy_folder(&inside, &sys::open_at(at, name, how, 0)?)?;
                continue;
            }
            libc::S_IFREG => {
                let file = |fd: OwnedFd| {
                    // SAFETY: the number is of an open file that is given away.
                    unsafe { File::from_raw_fd(fd.into_raw_fd()) }
                };
                let mut from = file(sys::open_at(from.as_raw_fd(), name, read, 0)?);
                let how = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY;
                io::copy(&mut from, &mut file(sys::open_at(at, name, how, 0o600)?))?;
            }
            libc::S_IFLNK => {
                let link =
                    sys::open_at(from.as_raw_fd(), name, libc::O_PATH | libc::O_NOFOLLOW, 0)?;
                let mut target = vec![0_u8; 4096];
                // SAFETY: the buffer has the size that is said, and the empty text is for the
                // file itself.
                let size = sys::check(unsafe {
                    let (link, to) = (link.as_raw_fd(), target.as_mut_ptr().cast());
                    libc::readlinkat(link, c"".as_ptr(), to, 4095) as i64
                })?;
                target.truncate(size as usize);
                let target = sys::text(target)?;
                // SAFETY: the texts end in NUL.
                sys::check(unsafe { libc::symlinkat(target.as_ptr(), at, name.as_ptr()) })?;
            }
            libc::S_IFIFO => {
                // SAFETY: the text ends in NUL.
                sys::check(unsafe { crate::bionic::mkfifoat(at, name.as_ptr(), 0o600) })?;
            }
            _ => continue,
        }
        tag(at, name, &found, mode)?;
    }
    let found = status(from.as_raw_fd(), c"")?;
    tag(to.as_raw_fd(), c".", &found, found.st_mode & 0o7777)
}

/// Gives a copy the owner, the permissions and the time of what it is of.
fn tag(at: RawFd, name: &CStr, of: &libc::stat, mode: u32) -> io::Result<()> {
    let times = [
        (of.st_atime, of.st_atime_nsec),
        (of.st_mtime, of.st_mtime_nsec),
    ]
    .map(|(tv_sec, tv_nsec)| libc::timespec { tv_sec, tv_nsec });
    let name = name.as_ptr();
    // SAFETY: the text ends in NUL and there are two times. The copy has just been made in a
    // folder that nobody else has, so it is not a link where it is said that it is not.
    unsafe {
        let owner = libc::fchownat(at, name, of.st_uid, of.st_gid, libc::AT_SYMLINK_NOFOLLOW);
        sys::check(owner)?;
        if of.st_mode & libc::S_IFMT != libc::S_IFLNK {
            sys::check(libc::fchmodat(at, name, mode, 0))?;
        }
        sys::check(libc::utimensat(
            at,
            name,
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        ))?;
    }
    Ok(())
}
