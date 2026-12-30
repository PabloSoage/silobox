//! Who puts containers in the network of a card, and mounts volumes of other computers.
//!
//! Also with root, silobox works where it has no right over the computer, and its cards and what is mounted
//! are of the computer. So for those that ask for it there is another process, that stays outside and can only do
//! this. The first silobox that needs it starts it, and it ends when there are no more.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use silobox_common::Lan;

use crate::{WORKER, hub, net, sys};

/// What its process is called.
pub const NAME: &str = "cards";
/// How often it looks at whether anybody is left.
const PATIENCE: Duration = Duration::from_secs(60);

#[derive(Serialize, Deserialize)]
enum Order {
    /// The container whose first process is this one.
    Join(i32, Lan, Ipv4Addr),
    /// Its VLAN is not needed any more.
    Forget(Lan),
    /// The kind, the options and the device of a volume, and its folder.
    Mount(String, String, String, PathBuf),
    Unmount(PathBuf),
}

/// Time for another computer to answer.
const FAR: Duration = Duration::from_secs(120);

fn place() -> io::Result<PathBuf> {
    Ok(silobox_host::runtime()?.join("cards"))
}

/// Starts it if it is not there. For who is still outside, and holds the hub.
pub fn start() -> Result<(), String> {
    let bad = |e: io::Error| format!("the cards of this computer cannot be shared: {e}");
    let place = place().map_err(bad)?;
    let turn = File::create(place.with_extension("new")).map_err(bad)?;
    turn.lock().map_err(bad)?;
    if UnixStream::connect(&place).is_ok() {
        return Ok(());
    }
    let mut other = Command::new("/proc/self/exe")
        .arg0("silobox")
        .args([WORKER, NAME])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .current_dir("/")
        .spawn()
        .map_err(bad)?;
    let mut answer = String::new();
    let from = other.stdout.take().ok_or("it has no pipes")?;
    BufReader::new(from).read_line(&mut answer).map_err(bad)?;
    match answer.as_str() {
        "\n" => Ok(()),
        why => Err(format!(
            "the cards of this computer cannot be shared: {why}"
        )),
    }
}

/// What it does.
pub fn run() -> Result<(), String> {
    let bad = |e: io::Error| e.to_string();
    let place = place().map_err(bad)?;
    let _ = fs::remove_file(&place);
    let door = UnixListener::bind(&place).map_err(bad)?;
    let hub = hub::file().map_err(bad)?;
    println!();
    // From here on it is on its own.
    // SAFETY: takes no arguments.
    unsafe { libc::setsid() };
    let nothing = File::options().write(true).open("/dev/null").map_err(bad)?;
    for number in 1..3 {
        // SAFETY: takes numbers of files.
        unsafe { libc::dup2(nothing.as_raw_fd(), number) };
    }
    loop {
        let mut wait = libc::pollfd {
            fd: door.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: there is one, that can be written.
        let count = unsafe { libc::poll(&mut wait, 1, PATIENCE.as_millis() as i32) };
        if count > 0 {
            if let Ok((line, _)) = door.accept() {
                // Another computer may not answer, and the rest do not wait for it.
                std::thread::spawn(|| answer(line));
            }
            continue;
        }
        if !place.exists() {
            return Ok(());
        }
        if sys::lock_shared(&hub, libc::LOCK_EX | libc::LOCK_NB).is_ok() {
            // Whoever comes now waits, and then finds nothing here.
            return fs::remove_file(&place).map_err(bad);
        }
    }
}

fn answer(mut line: UnixStream) -> io::Result<()> {
    line.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut text = String::new();
    BufReader::new(&line).read_line(&mut text)?;
    let done = match serde_json::from_str(&text)? {
        Order::Join(process, lan, address) => join(process, &lan, address),
        Order::Forget(lan) => net::forget_vlan(&lan),
        Order::Mount(kind, options, device, folder) => is_of_volume(&folder).and_then(|()| {
            silobox_host::mount(
                silobox_host::Mount {
                    kind: &kind,
                    options: &options,
                    device: &device,
                },
                &folder,
            )
        }),
        Order::Unmount(folder) => {
            is_of_volume(&folder).and_then(|()| silobox_host::unmount(&folder))
        }
    };
    let text = done.err().map_or(String::new(), |e| e.to_string());
    // Only the first line is read.
    let text = text.lines().next().unwrap_or_default();
    writeln!(line, "{text}")
}

fn join(process: i32, lan: &Lan, address: Ipv4Addr) -> io::Result<()> {
    let network = File::open(format!("/proc/{process}/ns/net"))?;
    // That of the computer is not of any container.
    if network.metadata()?.ino() == fs::metadata("/proc/self/ns/net")?.ino() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    net::join(&network, lan, address)
}

/// Fails if a folder is not one of those that silobox has for this.
fn is_of_volume(folder: &Path) -> io::Result<()> {
    let above = folder.parent().filter(|a| a.ends_with("mounts"));
    let is_real = |a: &Path| a.canonicalize().is_ok_and(|real| real == a);
    match above {
        Some(above) if is_real(above) && !folder.is_symlink() && folder.is_dir() => Ok(()),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

/// Mounts a volume in a folder of silobox, which is there.
pub fn mount(what: silobox_host::Mount, folder: &Path) -> io::Result<()> {
    if crate::plain::is_on() || !silobox_host::is_root() {
        return silobox_host::mount(what, folder);
    }
    let [kind, options, device] = [what.kind, what.options, what.device].map(String::from);
    ask(&Order::Mount(kind, options, device, folder.to_owned()))
}

/// Takes it away.
pub fn unmount(folder: &Path) -> io::Result<()> {
    if crate::plain::is_on() || !silobox_host::is_root() {
        return silobox_host::unmount(folder);
    }
    ask(&Order::Unmount(folder.to_owned()))
}

fn ask(order: &Order) -> io::Result<()> {
    let mut line = UnixStream::connect(place()?)?;
    line.set_read_timeout(Some(FAR))?;
    writeln!(line, "{}", serde_json::to_string(order)?)?;
    let mut answer = String::new();
    BufReader::new(line).read_line(&mut answer)?;
    match answer.as_str() {
        "\n" => Ok(()),
        "" => Err(io::ErrorKind::UnexpectedEof.into()),
        why => Err(io::Error::other(why.trim().to_owned())),
    }
}

/// Puts the container whose first process is this one in the network of a card.
pub fn connect(process: i32, lan: &Lan, address: Ipv4Addr) -> io::Result<()> {
    ask(&Order::Join(process, lan.clone(), address))
}

/// Takes away the interface of a VLAN, if it was silobox who made it.
pub fn forget_vlan(lan: &Lan) -> io::Result<()> {
    let is_there = |vlan| Path::new("/sys/class/net").join(net::vlan_name(&lan.parent, vlan));
    match lan.vlan {
        Some(vlan) if is_there(vlan).exists() => ask(&Order::Forget(lan.clone())),
        _ => Ok(()),
    }
}
