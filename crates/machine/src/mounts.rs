//! What the machine has before the container: its own few files.

use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;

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

/// Mounts the image, that is of the computer and cannot be changed.
pub fn image() -> io::Result<()> {
    let name = silobox_common::machine::IMAGE;
    mount(name, "/image/files", "virtiofs", libc::MS_RDONLY, "")
}

/// Says something where the machine says what it does.
pub fn complain(why: &str) {
    if let Ok(mut to) = fs::OpenOptions::new().write(true).open("/dev/kmsg") {
        let _ = writeln!(to, "<2>silobox: {why}");
    }
}

/// Ends the machine.
pub fn end() -> ! {
    // SAFETY: it does not touch the memory of this program.
    unsafe {
        libc::sync();
        libc::reboot(libc::RB_AUTOBOOT);
    }
    loop {
        std::thread::park();
    }
}
