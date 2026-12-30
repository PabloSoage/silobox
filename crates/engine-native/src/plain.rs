//! Containers where Linux does not let this user have namespaces, as in Android: the processes are
//! some more of the computer, and what makes each of them see the files of the container is the
//! program `silobox-guest`, which loads the others in itself.
//!
//! **It does not keep anybody in.** Programs see the network, the processes and the devices that
//! this user sees, and one that wants to can go around it. In Android what protects the rest is
//! that each application is already alone. In other places it has to be asked for.

use std::ffi::CString;
use std::fs;
use std::io;
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::thread;

use silobox_common::{FILES, Program, account, encode};

use crate::sys;
use crate::wire::Start;

/// What asks for it, where Linux has something better.
pub const ASKED: &str = "SILOBOX_PLAIN";
/// What the program is called: alone, and in an application of Android, that only gets to run what
/// looks like a library.
const NAMES: [&str; 2] = ["silobox-guest", "libsilobox-guest.so"];

/// Whether containers are of this kind.
pub fn is_on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        cfg!(target_os = "android") || std::env::var_os(ASKED).is_some() || crate::sys::is_old()
    })
}

/// Whether nobody has asked for it, and it is Linux that is too old.
pub fn is_old_alone() -> bool {
    is_on() && cfg!(not(target_os = "android")) && std::env::var_os(ASKED).is_none()
}

/// Whether a container can have namespaces even so: the one that only reads its image, with nobody
/// but root in it.
pub fn can_close(program: &Program) -> bool {
    let extra = &program.extra;
    let user = program.user.split(':').next().unwrap_or_default();
    is_on()
        && cfg!(not(target_os = "android"))
        && extra.read_only
        && !extra.sandbox
        && matches!(user, "" | "0" | "root")
        && {
            // As a test, in a process that ends.
            // SAFETY: between them it only makes calls of Linux.
            unsafe {
                let child = libc::fork();
                if child == 0 {
                    let done = libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS);
                    libc::_exit(i32::from(done != 0));
                }
                crate::sys::wait_for(child).is_ok_and(|code| code == 0)
            }
        }
}

/// The same for the one that runs programs for ARM of 32 bits.
const ARM_NAMES: [&str; 2] = ["silobox-arm", "libsilobox-arm.so"];

/// A program that is beside this one.
fn beside(names: [&str; 2]) -> Result<PathBuf, String> {
    let own = std::env::current_exe().map_err(|e| e.to_string())?;
    let folder = own.parent().unwrap_or(Path::new("/"));
    let mut all = names.iter().map(|n| folder.join(n));
    all.find(|p| p.is_file())
        .ok_or_else(|| format!("{} is not beside silobox", names[0]))
}

/// What loads the programs of a container of this kind.
pub fn guest() -> Result<PathBuf, String> {
    // One that is beside can be of an older version.
    carried().unwrap_or_else(|| beside(NAMES))
}

/// The folder of the user, where what this program carries inside is written to be run.
static HOME: OnceLock<PathBuf> = OnceLock::new();

/// Says which is the folder of the user, that nobody else can enter.
pub fn live_in(folder: &Path) {
    let _ = HOME.set(folder.to_owned());
}

/// The one that is inside this program, if there is one.
#[cfg(carries_guest)]
fn carried() -> Option<Result<PathBuf, String>> {
    use std::os::unix::fs::PermissionsExt;
    const PROGRAM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/guest"));
    // Another version has another name, as there can be containers that use it.
    let path = HOME.get()?.join(concat!("guest-", env!("GUEST_MARK")));
    let write = || {
        if fs::metadata(&path).is_ok_and(|m| m.len() == PROGRAM.len() as u64) {
            return Ok(());
        }
        // In clusters many computers do this at once, in the same folder.
        let random = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), 0);
        let part = path.with_extension(format!("{random:016x}"));
        let made = fs::write(&part, PROGRAM)
            .and_then(|()| fs::set_permissions(&part, PermissionsExt::from_mode(0o755)))
            .and_then(|()| fs::rename(&part, &path));
        if made.is_err() {
            let _ = fs::remove_file(&part);
        }
        made
    };
    let written = write().map_err(|e: io::Error| format!("{}: {e}", path.display()));
    Some(written.map(|()| path))
}

/// The one that is inside this program: this has none.
#[cfg(not(carries_guest))]
fn carried() -> Option<Result<PathBuf, String>> {
    None
}

/// What runs programs for ARM of 32 bits where the processor does not.
pub fn translator() -> Result<PathBuf, String> {
    beside(ARM_NAMES)
}

/// What runs programs for x86, of 64 and 32 bits, where the processor is of ARM.
pub fn intel_translator() -> Result<PathBuf, String> {
    beside(["silobox-x86", "libsilobox-x86.so"])
}

/// Where the steps of a build have their files together.
static GROWING: OnceLock<PathBuf> = OnceLock::new();

/// The containers of this process are steps of a build, which has its files in this folder. Each
/// step only adds its own: where files cannot have two names, as in Android, the others would be
/// copied each time.
pub fn build_in(folder: PathBuf) {
    let _ = GROWING.set(folder);
}

/// Ends a build that had its files in `folder`: they become those of its image, which has these
/// layers, the last one first. Does nothing if no step needed them.
pub fn built(layers: &[PathBuf], folder: &Path) -> Result<(), String> {
    if folder.is_dir() {
        let layers: Vec<_> = layers.iter().rev().cloned().collect();
        put_together(&layers, Some(folder))?;
    }
    let _ = fs::remove_file(folder.with_extension("layers"));
    Ok(())
}

/// Adds to a folder the layers that it does not have, or starts again if it has others.
fn grow(layers: &[PathBuf], folder: &Path) -> io::Result<()> {
    let list = folder.with_extension("layers");
    let text = fs::read_to_string(&list).unwrap_or_default();
    let known: Vec<_> = text.lines().map(PathBuf::from).collect();
    // Without this it is not whole.
    match fs::remove_file(&list) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let is_start = !known.is_empty() && folder.is_dir() && layers.starts_with(&known);
    let left = if is_start {
        &layers[known.len()..]
    } else {
        if folder.exists() {
            silobox_common::discard(folder)?;
        }
        layers
    };
    silobox_common::flatten(left, folder)?;
    let names: Vec<_> = layers.iter().map(|l| l.to_string_lossy()).collect();
    fs::write(&list, names.join("\n"))
}

/// The files of an image in only one folder, from the first layer on. The ones that have several
/// are put together once.
pub fn together(layers: &[PathBuf]) -> Result<PathBuf, String> {
    put_together(layers, None)
}

/// Where the files of an image are together, or would be: a layer that has all of them. The last
/// layer comes first, and there are several.
pub fn whole(layers: &[PathBuf]) -> PathBuf {
    // The name of a layer is the one of what it has.
    let names = layers.iter().rev().filter_map(|l| l.file_stem());
    let text: Vec<_> = names.map(|n| n.to_string_lossy()).collect();
    let mut sum = 0xcbf2_9ce4_8422_2325_u64;
    for byte in text.join(":").bytes() {
        sum = (sum ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
    }
    let last = text.last().map_or("", |t| t.get(..32).unwrap_or(t));
    let folder = layers.last().and_then(|l| l.parent());
    let folder = folder.unwrap_or(Path::new("."));
    folder.join(format!("{last}-{sum:016x}.whole"))
}

/// Puts the files of an image together where [`whole`] says.
pub fn make_whole(layers: &[PathBuf]) -> Result<(), String> {
    let layers: Vec<_> = layers.iter().rev().cloned().collect();
    put_together(&layers, None).map(|_| ())
}

/// Whether two names in a folder can be of the same file, so that putting an image together takes
/// no more disk. Android does not let applications do it.
pub fn shares_files(folder: &Path) -> bool {
    let [one, two] = ["a", "b"].map(|n| folder.join(format!("{}.{n}", std::process::id())));
    let done = fs::write(&one, "").and_then(|()| fs::hard_link(&one, &two));
    for path in [&one, &two] {
        let _ = fs::remove_file(path);
    }
    done.is_ok()
}

/// The same, from a folder that has a part of them, if there is one.
fn put_together(layers: &[PathBuf], from: Option<&Path>) -> Result<PathBuf, String> {
    let bad = |e: io::Error| format!("the files of the image: {e}");
    let [first, others @ ..] = layers else {
        return Err("the image has nothing".into());
    };
    if others.is_empty() {
        return Ok(first.join(FILES));
    }
    if let Some(folder) = GROWING.get() {
        grow(layers, folder).map_err(bad)?;
        return Ok(folder.clone());
    }
    let nearest_first: Vec<_> = layers.iter().rev().cloned().collect();
    let whole = whole(&nearest_first);
    if whole.is_dir() {
        return Ok(whole.join(FILES));
    }
    let part = whole.with_extension(format!("part{}", std::process::id()));
    fs::create_dir_all(&part).map_err(bad)?;
    let files = part.join(FILES);
    match from {
        // It may be in another disk, or have been taken away.
        Some(from) if grow(layers, from).is_ok() && fs::rename(from, &files).is_ok() => {}
        _ => silobox_common::flatten(layers, &files).map_err(bad)?,
    }
    match fs::rename(&part, &whole) {
        Ok(()) => {}
        // Another one has been quicker.
        Err(_) if whole.is_dir() => fs::remove_dir_all(&part).map_err(bad)?,
        Err(e) => return Err(bad(e)),
    }
    Ok(whole.join(FILES))
}

/// Leaves in `folder` something for each file of `/proc` that programs often read and that this
/// system does not let them see, as Android. What nobody can know is as in a system that does
/// nothing.
fn copy_proc(folder: &Path) -> io::Result<()> {
    let limits = [
        ("sys/kernel/cap_last_cap", "40"),
        ("sys/kernel/hostname", "localhost"),
        ("sys/kernel/ngroups_max", "65536"),
        ("sys/kernel/ostype", "Linux"),
        ("sys/kernel/overflowgid", "65534"),
        ("sys/kernel/overflowuid", "65534"),
        ("sys/kernel/pid_max", "32768"),
        ("sys/kernel/threads-max", "65536"),
        ("sys/vm/max_map_count", "65530"),
        ("sys/vm/overcommit_memory", "1"),
        ("sys/vm/swappiness", "60"),
        ("sys/net/core/somaxconn", "4096"),
        ("sys/net/ipv4/ip_local_port_range", "32768\t60999"),
        ("sys/net/ipv6/conf/all/disable_ipv6", "0"),
        ("sys/fs/file-max", "1048576"),
        ("sys/fs/inotify/max_user_watches", "65536"),
        ("sys/fs/nr_open", "1048576"),
        ("sys/fs/pipe-max-size", "1048576"),
        ("cmdline", ""),
        ("filesystems", "nodev\tproc\nnodev\ttmpfs\n\text4"),
        ("loadavg", "0.00 0.00 0.00 1/1 1"),
        ("modules", ""),
        ("partitions", "major minor  #blocks  name\n"),
        ("swaps", "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority"),
        (
            "net/dev",
            "Inter-|   Receive                                                |  Transmit\n \
             face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets \
             errs drop fifo colls carrier compressed",
        ),
    ];
    let is_hidden = |name: &str| {
        let seen = fs::File::open(Path::new("/proc").join(name));
        seen.is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied)
    };
    let write = |name: &str, text: &str| {
        let path = folder.join(name);
        fs::create_dir_all(path.parent().unwrap_or(folder))?;
        fs::write(path, format!("{text}\n"))
    };
    for (name, text) in limits {
        if is_hidden(name) {
            write(name, text)?;
        }
    }
    if is_hidden("uptime") || is_hidden("stat") {
        let since = |clock| {
            let now = rustix::time::clock_gettime(clock);
            now.tv_sec as f64 + now.tv_nsec as f64 / 1e9
        };
        let up = since(rustix::time::ClockId::Boottime);
        let count = std::fs::read_to_string("/sys/devices/system/cpu/possible")
            .ok()
            .and_then(|t| t.trim().rsplit('-').next()?.parse::<usize>().ok())
            .map_or(1, |last| last + 1);
        let idle = up * count as f64;
        write("uptime", &format!("{up:.2} {idle:.2}"))?;
        // In hundredths of a second.
        let line =
            |name: &str, idle: f64| format!("{name} 0 0 0 {:.0} 0 0 0 0 0 0\n", idle * 100.0);
        let mut text = line("cpu ", idle);
        for i in 0..count {
            text += &line(&format!("cpu{i}"), up);
        }
        let start = since(rustix::time::ClockId::Realtime) - up;
        text += &format!(
            "intr 0\nctxt 0\nbtime {start:.0}\nprocesses 1\nprocs_running 1\nprocs_blocked 0"
        );
        write("stat", &text)?;
    }
    if is_hidden("version") || is_hidden("sys/kernel/osrelease") {
        let system = rustix::system::uname();
        let (release, version) = (
            system.release().to_string_lossy(),
            system.version().to_string_lossy(),
        );
        write(
            "version",
            &format!("Linux version {release} (android@localhost) {version}"),
        )?;
        write("sys/kernel/osrelease", &release)?;
        write("sys/kernel/version", &version)?;
    }
    if is_hidden("vmstat") {
        write(
            "vmstat",
            "pgpgin 0\npgpgout 0\npswpin 0\npswpout 0\npgfault 0\npgmajfault 0",
        )?;
    }
    Ok(())
}

/// How a container sees its files and its network, for `silobox-guest`.
pub struct View {
    lower: PathBuf,
    upper: PathBuf,
    name: String,
    places: Vec<Vec<u8>>,
    network: String,
    guest: PathBuf,
    /// What has been made for something to be seen there.
    pub made: Vec<String>,
}

/// How many of outside `silobox-guest` takes.
const PLACES: usize = 128;

impl View {
    /// The one of a container that starts, or of another program in it.
    pub fn new(start: &Start, is_first: bool) -> io::Result<Self> {
        let program = &start.program;
        let lower = start.layers.first().ok_or(io::ErrorKind::NotFound)?;
        // As the kernel says them, which is how the paths of what is open come back.
        let changes = start.changes.canonicalize()?;
        let mut out = Self {
            lower: lower.canonicalize()?,
            upper: changes.join(FILES),
            name: start.name.clone(),
            places: Vec::new(),
            network: seen(program)
                + &network(program)
                + &start
                    .led
                    .iter()
                    .map(|l| format!(";{l}"))
                    .collect::<String>(),
            guest: start
                .guest
                .as_ref()
                .ok_or(io::ErrorKind::NotFound)?
                .canonicalize()?,
            made: Vec::new(),
        };
        let own = changes.join("own");
        for (how, inside, outside) in [
            ('s', "proc", "/proc"),
            ('k', "sys", "/sys"),
            ('s', "dev", "/dev"),
        ] {
            out.add(how, inside, Path::new(outside), true)?;
        }
        let empty = ["dev/shm".to_owned()].into_iter();
        for (i, path) in empty.chain(program.empty.iter().cloned()).enumerate() {
            let folder = own.join(format!("empty{i}"));
            if is_first && folder.exists() {
                fs::remove_dir_all(&folder)?;
            }
            fs::create_dir_all(&folder)?;
            out.add('w', &path, &folder, true)?;
        }
        for (from, to) in &start.own {
            out.add('w', to, from, false)?;
        }
        // The devices are already there.
        let files = start.graphics.iter();
        for (from, to) in files.filter(|(_, to)| !Path::new(to).starts_with("/dev")) {
            out.add('r', to, from, from.is_dir())?;
        }
        for (from, to) in program.extra.devices.iter().filter(|(from, to)| from != to) {
            out.add('w', to, from, from.is_dir())?;
        }
        // By the usual name, which is a link, and by where it leads.
        for knob in &program.extra.knobs {
            for path in [knob, &knob.canonicalize()?] {
                out.add('s', &path.to_string_lossy(), path, true)?;
            }
        }
        copy_proc(&own.join("proc"))?;
        if is_first && cfg!(target_os = "android") && !program.extra.usb.is_empty() {
            crate::usb::start(&own, &program.usb)?;
        } else if is_first {
            crate::usb::clear(&own)?;
        }
        for (how, inside, folder) in crate::usb::places(&own) {
            out.add(how, inside, &folder, true)?;
        }
        for folder in &program.folders {
            let how = if folder.read_only { 'r' } else { 'w' };
            let is_folder = folder.path.is_dir();
            if folder.fill && is_folder && fs::read_dir(&folder.path)?.next().is_none() {
                let target = encode(folder.target.trim_matches('/')).into_owned();
                let target = PathBuf::from(std::ffi::OsStr::from_bytes(&target));
                for from in [&out.lower, &out.upper].map(|f| f.join(&target)) {
                    if from.is_dir() {
                        silobox_common::lay(&from, &folder.path)?;
                    }
                }
            }
            out.add(how, &folder.target, &folder.path, is_folder)?;
        }
        if out.places.len() > PLACES {
            return Err(io::Error::other(format!(
                "without namespaces there can only be {PLACES} files and folders of outside"
            )));
        }
        Ok(out)
    }

    /// Something of outside, at a path of the container.
    fn add(&mut self, how: char, inside: &str, outside: &Path, is_folder: bool) -> io::Result<()> {
        let inside = inside.trim_matches('/');
        // For it to be in the list of the folder where it is.
        let mut so_far = String::new();
        let parts: Vec<_> = inside.split('/').filter(|p| !p.is_empty()).collect();
        if parts.iter().any(|p| matches!(*p, "." | "..")) {
            return Err(io::Error::other("a path with .."));
        }
        let is_of_system = matches!(parts.first(), Some(&"dev" | &"sys")) && parts.len() > 1;
        for (i, part) in parts.iter().enumerate().filter(|_| !is_of_system) {
            if i > 0 {
                so_far.push('/');
            }
            so_far += part;
            let name = PathBuf::from(std::ffi::OsStr::from_bytes(&encode(&so_far)));
            let is_there = |folder: &Path| folder.join(&name).symlink_metadata().is_ok();
            if is_there(&self.upper) || is_there(&self.lower) {
                continue;
            }
            // Those over it may only be in the image.
            for above in name.ancestors().skip(1).collect::<Vec<_>>().iter().rev() {
                let (old, new) = (self.lower.join(above), self.upper.join(above));
                if !new.is_dir() {
                    fs::create_dir(&new)?;
                    fs::set_permissions(&new, fs::metadata(old)?.permissions())?;
                }
            }
            let path = self.upper.join(&name);
            if i + 1 == parts.len() && !is_folder {
                fs::write(path, "")?;
            } else {
                fs::create_dir(path)?;
            }
            self.made.push(so_far.clone());
        }
        let mut place = vec![how as u8, b'/'];
        place.extend(&*encode(&parts.join("/")));
        place.push(b'=');
        // Those of the system have links that are different for each process.
        let real = match how {
            's' | 'k' => outside.to_owned(),
            _ => outside.canonicalize()?,
        };
        place.extend(real.as_os_str().as_bytes());
        self.places.push(place);
        Ok(())
    }

    /// A file of the container, for this process to know its users.
    fn read(&self, path: &str) -> String {
        let read = |folder: &Path| {
            // The image could have a link to one of the computer, or something that has no end.
            let how = rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK;
            let folder = crate::files::open(folder).ok()?;
            let file = silobox_common::open_in(&folder, Path::new(path), how).ok()?;
            let file = Some(fs::File::from(file));
            let file = file.filter(|f| f.metadata().is_ok_and(|m| m.is_file()))?;
            let mut text = String::new();
            let mut file = std::io::Read::take(file, silobox_common::MOST);
            std::io::Read::read_to_string(&mut file, &mut text).ok()?;
            Some(text)
        };
        read(&self.upper)
            .or_else(|| read(&self.lower))
            .unwrap_or_default()
    }

    /// What a sandbox can open, by its path here, and whether it can change it.
    fn roots(&self) -> Vec<crate::warden::Root> {
        let bytes = |path: &Path| path.as_os_str().as_bytes().to_vec();
        let mut out = vec![
            (bytes(&self.lower), false),
            (bytes(&self.upper), false),
            (bytes(&self.guest), false),
        ];
        if let Some(copies) = self.upper.parent().map(|p| p.join("own/proc"))
            && copies.is_dir()
        {
            out.push((bytes(&copies), false));
        }
        #[cfg(target_arch = "aarch64")]
        if let Ok(translator) =
            translator().and_then(|t| t.canonicalize().map_err(|e| e.to_string()))
        {
            out.push((bytes(&translator), false));
        }
        for place in &self.places {
            // How it is, and where: those of the system are looked at one by one.
            let real = place.iter().position(|b| *b == b'=');
            if let (b'r' | b'w', Some(at)) = (place[0], real) {
                out.push((place[at + 1..].to_vec(), place[0] == b'w'));
            }
        }
        out
    }

    /// Becomes a program of it. Only comes back if it could not.
    pub fn enter(&self, line: &UnixStream, program: &Program) -> Result<(), String> {
        let who = account(
            &self.read("etc/passwd"),
            &self.read("etc/group"),
            &program.extra.mine.as_ref().map_or_else(
                || program.user.clone(),
                |mine| format!("{}:{}", mine.user, mine.group),
            ),
        )?;
        let (user, group) = who.user;
        let name = program.arguments.first().ok_or("nothing to run")?;
        let mut state = b"SILOBOX_FIRST=".to_vec();
        for part in [&self.upper, &self.lower] {
            state.extend(part.as_os_str().as_bytes());
            state.push(1);
        }
        let mut groups = who.groups.clone();
        for name in &program.extra.groups {
            let one = account("", &self.read("etc/group"), &format!("0:{name}"))?;
            groups.push(one.user.1);
        }
        // More of them would not be kept.
        groups.truncate(64);
        let count = groups.len();
        let mut users = format!("{user}:{user}:{user}:{group}:{group}:{group}:{count}");
        for group in groups {
            users += &format!(":{group}");
        }
        users += &format!("\x01{}\x01", self.name);
        state.extend(users.bytes());
        state.extend(self.places.join(&2));
        state.extend(format!("\x01{}\x01", self.network).bytes());
        if cfg!(target_arch = "aarch64")
            && let Ok(translator) = translator()
        {
            state.extend(translator.as_os_str().as_bytes());
        }
        state.push(1);
        state.extend(&*encode(name));
        state.push(1);
        state.extend(&*encode(&program.directory));
        let mut environment = vec![state];
        environment.extend(program.environment.iter().map(|v| encode(v).into_owned()));
        if !program.environment.iter().any(|v| v.starts_with("HOME=")) {
            environment.push(format!("HOME={}", who.home).into_bytes());
        }
        let texts = |all: Vec<Vec<u8>>| -> Result<Vec<CString>, String> {
            let all = all.into_iter().map(CString::new).collect::<Result<_, _>>();
            all.map_err(|_| "a text with a NUL".to_owned())
        };
        let arguments = program.arguments.iter().map(|a| encode(a).into_owned());
        let (arguments, environment) = (texts(arguments.collect())?, texts(environment)?);
        let pointers = |all: &[CString]| -> Vec<_> {
            let all = all.iter().map(|a| a.as_ptr());
            all.chain([std::ptr::null()]).collect()
        };
        let guest = &self.guest;
        let path = CString::new(guest.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
        sys::reset_signals();
        if program.extra.sandbox {
            let roots = self.roots();
            let bad = |e: io::Error| format!("it cannot be closed: {e}");
            let asks = crate::warden::close().map_err(bad)?;
            crate::warden::tell(line, &asks, roots, program.extra.processes).map_err(bad)?;
        }
        // SAFETY: the texts end in NUL and the lists in a null, and they live until the end.
        unsafe {
            libc::umask(0o022);
            libc::execve(
                path.as_ptr(),
                pointers(&arguments).as_ptr(),
                pointers(&environment).as_ptr(),
            )
        };
        Err(format!(
            "{}: {}",
            guest.display(),
            io::Error::last_os_error()
        ))
    }
}

/// How the addresses of the containers start here. All those of `127.` are of this computer, and
/// one for each lets several have the same port, and find each other.
const START: &str = "127.30.";
/// How they start where they have a network.
const USUAL: &str = "172.30.";

/// The address of a container.
fn address(program: &Program) -> String {
    match program.address {
        Some(address) => address.to_string().replacen(USUAL, START, 1),
        None => {
            // Nobody looks for it: only not the one of another one.
            let [_, a, b, c] = std::process::id().to_be_bytes();
            format!("127.{}.{b}.{c}", 64 + a % 64)
        }
    }
}

/// The same, for the names that containers know.
pub fn hosts(text: &str) -> String {
    let lines = text.lines().map(|l| match l.strip_prefix(USUAL) {
        Some(rest) => format!("{START}{rest}\n"),
        None => format!("{l}\n"),
    });
    lines.collect()
}

/// Offers in the address of a container the ports that it has for others somewhere else, for the
/// containers that look for it by its name.
pub fn share_ports(program: &Program) {
    if program.address.is_none() || program.alone || program.extra.same_network {
        return;
    }
    for (from, to) in program.ports.clone() {
        let port = if to < 1024 { to + LOW } else { to };
        if from.ip().is_unspecified() && from.port() == port {
            continue;
        }
        let target = if from.ip().is_unspecified() {
            SocketAddr::from(([127, 0, 0, 1], from.port()))
        } else {
            from
        };
        let address = address(program);
        thread::spawn(move || {
            let Ok(listener) = TcpListener::bind((address.as_str(), port)) else {
                return;
            };
            for one in listener.incoming().flatten() {
                thread::spawn(move || join(&one, &TcpStream::connect(target)?));
            }
        });
    }
}

/// Where `silobox-guest` puts the ports that only root can have.
const LOW: u16 = 20_000;

/// Gives each of two what comes from the other.
fn join(one: &TcpStream, other: &TcpStream) -> io::Result<()> {
    let carry = |mut from: &TcpStream, mut to: &TcpStream| {
        // Without going through this process: the standard library asks the kernel to do it.
        let _ = io::copy(&mut from, &mut to);
        let _ = to.shutdown(Shutdown::Write);
    };
    thread::scope(|scope| {
        scope.spawn(|| carry(one, other));
        carry(other, one);
    });
    Ok(())
}

/// Who the files of this user are of, if it is not root.
fn seen(program: &Program) -> String {
    let mine = program.extra.mine.as_ref();
    mine.map_or_else(String::new, |m| format!("m{}:{};", m.user, m.group))
}

/// How it is in the network, for `silobox-guest`.
fn network(program: &Program) -> String {
    if program.alone {
        return "n".into();
    }
    if program.extra.same_network {
        return "h".into();
    }
    let mut out = format!("o0={}:0,", address(program));
    for (from, to) in program.ports.iter().chain(&program.packets) {
        let address = match from.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(ip) if ip.is_unspecified() => std::net::Ipv4Addr::UNSPECIFIED,
            IpAddr::V6(_) => continue,
        };
        let port = format!("{to}={address}:{},", from.port());
        if !out.contains(&port) {
            out += &port;
        }
    }
    out
}
