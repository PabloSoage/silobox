//! What the machine has before the container: its own few files.

use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

/// The image, as a layer of the engine: its files are in a folder of it.
pub const IMAGE: &str = "/image";

fn text(of: &str) -> CString {
    CString::new(of).unwrap_or_default()
}

fn mount(what: &str, at: &str, kind: &str, how: libc::c_ulong, with: &str) -> io::Result<()> {
    let (whole, what, target) = (format!("{at}: "), text(what), text(at));
    let (kind, with) = (text(kind), text(with));
    // SAFETY: they are texts that last until it comes back.
    let done = unsafe {
        libc::mount(
            what.as_ptr(),
            target.as_ptr(),
            kind.as_ptr(),
            how,
            with.as_ptr().cast(),
        )
    };
    match done {
        0 => Ok(()),
        _ => Err(io::Error::other(
            whole + &io::Error::last_os_error().to_string(),
        )),
    }
}

/// Goes to a root that can be left behind by the container, which the first one cannot, and mounts what all need.
pub fn first() -> io::Result<()> {
    fs::create_dir_all("/new")?;
    mount("root", "/new", "tmpfs", 0, "mode=755,size=100%")?;
    fs::copy("/init", "/new/init")?;
    fs::set_permissions("/new/init", fs::Permissions::from_mode(0o755))?;
    std::env::set_current_dir("/new")?;
    mount(".", "/", "", libc::MS_MOVE, "")?;
    std::os::unix::fs::chroot(".")?;
    std::env::set_current_dir("/")?;
    for folder in ["dev", "proc", "sys", "tmp", "box", "image/files"] {
        fs::create_dir_all(folder)?;
    }
    let plain = libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV;
    mount("dev", "/dev", "devtmpfs", libc::MS_NOSUID, "")?;
    mount("proc", "/proc", "proc", plain, "")?;
    mount("sys", "/sys", "sysfs", plain, "")?;
    fs::create_dir_all("/dev/pts")?;
    mount(
        "pts",
        "/dev/pts",
        "devpts",
        libc::MS_NOSUID,
        "ptmxmode=666,mode=620,gid=5",
    )?;
    mount("groups", "/sys/fs/cgroup", "cgroup2", plain, "")?;
    // What can be limited in the groups of below.
    let all = fs::read_to_string("/sys/fs/cgroup/cgroup.controllers")?;
    let all: Vec<_> = all.split_whitespace().map(|c| format!("+{c}")).collect();
    fs::write("/sys/fs/cgroup/cgroup.subtree_control", all.join(" "))
}

/// Where what the container changes is.
const BOX: &str = "/box";

/// Mounts the disk for it, which is new and is not used again.
pub fn scratch() -> io::Result<()> {
    mount("/dev/vda", BOX, "ext4", libc::MS_NOATIME, "")?;
    // Most of what is written there is gone soon, so there is no hurry to have it in the disk.
    fs::write("/proc/sys/vm/dirty_expire_centisecs", "12000")?;
    fs::write("/proc/sys/vm/dirty_background_ratio", "25")?;
    fs::write("/proc/sys/vm/dirty_ratio", "50")?;
    std::thread::spawn(give_back);
    Ok(())
}

/// Tells the computer from time to time what place it can have again, if something has been deleted.
fn give_back() {
    /// It is not worth it for less.
    const ENOUGH: u64 = 256 << 20;
    /// `FITRIM`.
    const TRIM: libc::c_ulong = 0xc018_5879;
    let Ok(folder) = fs::File::open(BOX) else {
        return;
    };
    let mut least = u64::MAX;
    loop {
        std::thread::sleep(std::time::Duration::from_secs(20));
        // SAFETY: zeros are right for it, and it writes only there.
        let free = unsafe {
            let mut about: libc::statvfs64 = std::mem::zeroed();
            if libc::fstatvfs64(folder.as_raw_fd(), &mut about) != 0 {
                return;
            }
            about.f_bfree * about.f_frsize
        };
        least = least.min(free);
        if free - least < ENOUGH {
            continue;
        }
        let mut range = [0, u64::MAX, 1 << 20];
        // SAFETY: it takes three numbers, and says in the second how much it was.
        if unsafe { libc::ioctl(folder.as_raw_fd(), TRIM as _, range.as_mut_ptr()) } != 0 {
            complain(&format!("giving back disk: {}", io::Error::last_os_error()));
            return;
        }
        least = free;
    }
}

/// Mounts the image, that is of the computer and cannot be changed.
pub fn image() -> io::Result<()> {
    let name = silobox_common::machine::IMAGE;
    mount(name, "/image/files", "virtiofs", libc::MS_RDONLY, "")
}

/// Where the folders of the computer are.
pub const FOLDERS: &str = "/folders";

/// Mounts them.
pub fn folders() -> io::Result<()> {
    fs::create_dir_all(FOLDERS)?;
    mount(silobox_common::machine::FOLDERS, FOLDERS, "virtiofs", 0, "")?;
    // Linux makes who writes wait if there is little to be written yet, as it does not trust who keeps it. This one is silobox.
    let device = fs::metadata(FOLDERS)?.dev();
    let about = format!(
        "/sys/class/bdi/{}:{}",
        libc::major(device),
        libc::minor(device)
    );
    fs::write(format!("{about}/strict_limit"), "0")?;
    fs::write(format!("{about}/max_ratio"), "100")
}

/// Gives its card an address, and who to go out by.
pub fn network(own: Ipv4Addr, gate: Ipv4Addr) -> io::Result<()> {
    fn address(of: Ipv4Addr) -> libc::sockaddr {
        let own = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from(of).to_be(),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: both are of the same size, and any bytes are right.
        unsafe { std::mem::transmute(own) }
    }
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    let ask = |what, with: *mut libc::c_void| {
        // SAFETY: each question gets what it wants, that lasts until it comes back.
        match unsafe { libc::ioctl(socket.as_raw_fd(), what, with) } {
            -1 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    };
    let card = |name: &[u8]| {
        // SAFETY: zeros are right for it.
        let mut card: libc::ifreq = unsafe { std::mem::zeroed() };
        for (to, from) in card.ifr_name.iter_mut().zip(name) {
            *to = *from as libc::c_char;
        }
        card
    };
    for (name, own) in [(&b"lo"[..], Ipv4Addr::LOCALHOST), (b"eth0", own)] {
        let mut one = card(name);
        one.ifr_ifru.ifru_addr = address(own);
        ask(libc::SIOCSIFADDR as _, (&raw mut one).cast())?;
        if name != b"lo" {
            one.ifr_ifru.ifru_netmask = address(Ipv4Addr::new(255, 255, 255, 0));
            ask(libc::SIOCSIFNETMASK as _, (&raw mut one).cast())?;
        }
        one.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        ask(libc::SIOCSIFFLAGS as _, (&raw mut one).cast())?;
    }
    // SAFETY: zeros are right for it.
    let mut way: libc::rtentry = unsafe { std::mem::zeroed() };
    way.rt_dst = address(Ipv4Addr::UNSPECIFIED);
    way.rt_genmask = address(Ipv4Addr::UNSPECIFIED);
    way.rt_gateway = address(gate);
    way.rt_flags = libc::RTF_UP | libc::RTF_GATEWAY;
    ask(libc::SIOCADDRT as _, (&raw mut way).cast())?;
    // The engine takes it from here.
    fs::create_dir_all("/etc")?;
    fs::write("/etc/resolv.conf", format!("nameserver {gate}\n"))
}

/// Says something where the machine says what it does.
pub fn complain(why: &str) {
    if let Ok(mut to) = fs::OpenOptions::new().write(true).open("/dev/kmsg") {
        // Each time that something is written there is a line.
        let _ = to.write_all(format!("<2>silobox: {why}\n").as_bytes());
    }
}

/// Ends the machine.
pub fn end() -> ! {
    // Only what is of the computer outlives it. The rest is not worth writing.
    if let Ok(folders) = fs::File::open(FOLDERS) {
        // SAFETY: it is a folder of ours.
        unsafe { libc::syncfs(folders.as_raw_fd()) };
    }
    // SAFETY: it does not touch the memory of this program.
    unsafe {
        libc::reboot(libc::RB_AUTOBOOT);
    }
    loop {
        std::thread::park();
    }
}
