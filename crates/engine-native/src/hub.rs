//! Where all the containers of a user are: a namespace of users where the user is root and has more
//! numbers for the users of the containers, and one of network for them to find each other.
//!
//! A process that does nothing keeps both. The first silobox starts it, and it goes away by itself
//! when it has been a while with nobody using it.

use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

use crate::{WORKER, net, sys};

/// What its process is called.
pub const NAME: &str = "hub";
/// How long it stays with nobody using it.
const PATIENCE: Duration = Duration::from_secs(60);

/// While it is open, the hub stays.
static STAY: OnceLock<File> = OnceLock::new();
/// The process of the hub.
static HUB: OnceLock<i32> = OnceLock::new();

/// The network of the hub.
pub fn network() -> io::Result<File> {
    let hub = HUB.get().ok_or(io::ErrorKind::NotConnected)?;
    File::open(format!("/proc/{hub}/ns/net"))
}

fn users_of(process: &str) -> io::Result<String> {
    let link = fs::read_link(format!("/proc/{process}/ns/user"))?;
    Ok(link.to_string_lossy().into_owned())
}

/// The hub that the text of its file says, if it is still there.
fn known(file: &mut File) -> Option<(i32, String)> {
    let mut text = String::new();
    file.rewind().ok()?;
    file.read_to_string(&mut text).ok()?;
    let (number, users) = text.trim().split_once(' ')?;
    // Another process could have its number, but not its users.
    (users_of(number).ok()? == users).then_some((number.parse().ok()?, users.to_owned()))
}

/// The file that says who it is. Who uses it has it locked.
pub fn file() -> io::Result<File> {
    let mut options = File::options();
    options.read(true).write(true).create(true).truncate(false);
    options.open(silobox_host::runtime()?.join(NAME))
}

/// Goes in, making it if it is not there. With `cards`, first somebody stays outside for them.
pub fn enter(cards: bool) -> Result<(), String> {
    let bad = |e: io::Error| format!("the containers of this user cannot be reached: {e}");
    let folder = silobox_host::runtime().map_err(bad)?;
    let mut file = file().map_err(bad)?;
    sys::lock_shared(&file, libc::LOCK_SH).map_err(bad)?;
    let (number, users) = match known(&mut file) {
        Some(found) => found,
        None => {
            let turn = File::create(folder.join("hub.new")).map_err(bad)?;
            turn.lock().map_err(bad)?;
            match known(&mut file) {
                Some(found) => found,
                None => {
                    make()?;
                    known(&mut file).ok_or("the hub has ended")?
                }
            }
        }
    };
    let _ = HUB.set(number);
    let _ = STAY.set(file);
    // Those that another silobox starts are already in.
    if users_of("self").map_err(bad)? != users {
        if cards && silobox_host::is_root() {
            crate::cards::start()?;
        }
        go_in(number).map_err(bad)?;
    }
    Ok(())
}

fn go_in(number: i32) -> io::Result<()> {
    let users = File::open(format!("/proc/{number}/ns/user"))?;
    sys::setns(&users, libc::CLONE_NEWUSER)?;
    sys::become_user(0, 0)?;
    // Changing who it is would leave its own files in `/proc` for nobody.
    sys::process_control(libc::PR_SET_DUMPABLE, 1)?;
    Ok(())
}

/// The numbers that a user can give others, from `/etc/subuid` or `/etc/subgid`.
fn numbers(text: &str, name: &str, user: u32) -> Vec<(u32, u32)> {
    let user = user.to_string();
    let lines = text.lines().filter_map(|line| {
        let mut parts = line.trim().split(':');
        let owner = parts.next()?;
        let range = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
        (owner == name || owner == user).then_some(range)
    });
    lines.filter(|range| range.1 > 0).collect()
}

fn name_of(user: u32) -> String {
    let all = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let number = user.to_string();
    let line = all.lines().find(|l| l.split(':').nth(2) == Some(&number));
    let known = line.and_then(|l| l.split(':').next()).map(str::to_owned);
    known
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_default()
}

/// Says who the users of the hub are for the computer.
fn map(process: u32) -> Result<(), String> {
    // SAFETY: take no arguments.
    let (user, group) = unsafe { (libc::getuid(), libc::getgid()) };
    let bad = |e: io::Error| format!("the users of the containers: {e}");
    if user == 0 {
        // The same numbers. What it does not have is any right over the computer.
        for name in ["uid_map", "gid_map"] {
            let own = fs::read_to_string(format!("/proc/self/{name}")).map_err(bad)?;
            let same = own.lines().filter_map(|line| {
                let mut parts = line.split_whitespace();
                let (inside, _, count) = (parts.next()?, parts.next()?, parts.next()?);
                Some(format!("{inside} {inside} {count}\n"))
            });
            fs::write(format!("/proc/{process}/{name}"), same.collect::<String>()).map_err(bad)?;
        }
        return Ok(());
    }
    let name = name_of(user);
    let mut problem = None;
    for (program, file, own) in [
        ("newuidmap", "/etc/subuid", user),
        ("newgidmap", "/etc/subgid", group),
    ] {
        let text = fs::read_to_string(file).unwrap_or_default();
        let more = numbers(&text, &name, user);
        if more.is_empty() {
            problem = Some(format!("{file} has nothing for {name}"));
            break;
        }
        let mut arguments = vec![process, 0, own, 1];
        let mut next = 1;
        for (start, count) in more {
            arguments.extend([next, start, count]);
            next += count;
        }
        let arguments = arguments.iter().map(u32::to_string);
        match Command::new(program).args(arguments).output() {
            Ok(done) if done.status.success() => {}
            Ok(done) => {
                let why = String::from_utf8_lossy(&done.stderr).trim().to_owned();
                problem = Some(format!("{program}: {why}"));
                break;
            }
            Err(e) => {
                problem = Some(format!("{program}: {e}"));
                break;
            }
        }
    }
    let Some(problem) = problem else {
        return Ok(());
    };
    // Enough for programs that only want to be root.
    let place = |name: &str| format!("/proc/{process}/{name}");
    let done = fs::write(place("uid_map"), format!("0 {user} 1\n"))
        .and_then(|()| fs::write(place("setgroups"), "deny"))
        .and_then(|()| fs::write(place("gid_map"), format!("0 {group} 1\n")));
    if done.is_err() {
        return Err(problem);
    }
    eprintln!("silobox: containers have no users but root ({problem}); see silobox doctor");
    Ok(())
}

/// Starts the process that keeps it.
fn make() -> Result<(), String> {
    let bad = |e: io::Error| format!("the hub cannot be started: {e}");
    let mut hub = Command::new("/proc/self/exe")
        .arg0("silobox")
        .args([WORKER, NAME])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .current_dir("/")
        .spawn()
        .map_err(bad)?;
    let (Some(mut to), Some(mut from)) = (hub.stdin.take(), hub.stdout.take()) else {
        return Err("the hub has no pipes".into());
    };
    let mut answer = [0];
    let mut go_on = || {
        let read = from.read_exact(&mut answer);
        // It has said why.
        read.map_err(|_| "the hub cannot be made; see silobox doctor".to_owned())
    };
    go_on()?;
    map(hub.id())?;
    to.write_all(&[0]).map_err(bad)?;
    go_on()
}

/// What the process of the hub does.
pub fn run() -> Result<(), String> {
    let bad = |e: io::Error| format!("the hub cannot be made: {e}");
    sys::unshare(libc::CLONE_NEWUSER).map_err(|e| match e.raw_os_error() {
        Some(libc::EPERM | libc::ENOSPC) => {
            format!("this Linux does not let its users make namespaces ({e}); see silobox doctor")
        }
        _ => bad(e),
    })?;
    let (mut from, mut to) = (io::stdin(), io::stdout());
    let mut tell = move || to.write_all(&[0]).and_then(|()| to.flush());
    tell().map_err(bad)?;
    from.read_exact(&mut [0]).map_err(bad)?;
    sys::become_user(0, 0).map_err(bad)?;
    sys::process_control(libc::PR_SET_DUMPABLE, 1).map_err(bad)?;
    // AppArmor lets it be made, and takes all the rights away from it.
    sys::unshare(libc::CLONE_NEWNET).map_err(|e| {
        format!(
            "this Linux gives no rights in the namespaces of its users ({e}); see silobox doctor"
        )
    })?;
    net::make_bridge().map_err(|e| format!("the network of the containers: {e}"))?;

    let folder = silobox_host::runtime().map_err(bad)?;
    let own = users_of("self").map_err(bad)?;
    let path = folder.join(NAME);
    let mut options = File::options();
    let mut file = options.read(true).write(true).open(&path).map_err(bad)?;
    file.set_len(0).map_err(bad)?;
    let text = format!("{} {own}\n", std::process::id());
    file.write_all(text.as_bytes()).map_err(bad)?;
    // From here on it is on its own.
    // SAFETY: takes no arguments.
    unsafe { libc::setsid() };
    let nothing = File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .map_err(bad)?;
    tell().map_err(bad)?;
    for number in 0..3 {
        // SAFETY: takes numbers of files.
        unsafe { libc::dup2(nothing.as_raw_fd(), number) };
    }
    sys::process_control(libc::PR_SET_NAME, c"silobox-hub".as_ptr() as libc::c_ulong)
        .map_err(bad)?;
    loop {
        std::thread::sleep(PATIENCE);
        // Without its folder nobody can find it.
        if !Path::new(&path).exists() {
            return Ok(());
        }
        if sys::lock_shared(&file, libc::LOCK_EX | libc::LOCK_NB).is_ok() {
            // Whoever comes now waits, and then finds nothing here.
            return file.set_len(0).map_err(bad);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_found_by_name_and_by_number() {
        let text = "ana:100000:65536\n1000:300000:10\neve:5:5\nana:bad:1\n";
        assert_eq!(
            numbers(text, "ana", 1000),
            [(100_000, 65536), (300_000, 10)]
        );
        assert!(numbers(text, "bob", 7).is_empty());
    }
}
