//! Starts the program as the user that asks, stopped until all is ready to look at it.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use super::jail;

/// Who the program is going to be.
#[derive(Debug, Clone)]
pub struct User {
    pub id: u32,
    group: u32,
    groups: Vec<libc::gid_t>,
    pub home: PathBuf,
    variables: BTreeMap<OsString, OsString>,
}

/// The user that asked for the rights of root, by its number in the variables that who gives them leaves.
fn asked() -> Option<u32> {
    let one = |name| std::env::var(name).ok()?.parse().ok();
    one("SUDO_UID")
        .or_else(|| one("PKEXEC_UID"))
        .or_else(|| {
            // doas only tells the name.
            let name = CString::new(std::env::var("DOAS_USER").ok()?).ok()?;
            find(|it, room, out| {
                // SAFETY: see `find`.
                unsafe { libc::getpwnam_r(name.as_ptr(), it, room.as_mut_ptr(), room.len(), out) }
            })
            .map(|u| u.0)
        })
        .filter(|id| *id != 0)
}

type Found = (u32, u32, CString, PathBuf, OsString);

fn find(
    ask: impl Fn(*mut libc::passwd, &mut [libc::c_char], *mut *mut libc::passwd) -> libc::c_int,
) -> Option<Found> {
    let mut room = vec![0; 1 << 16];
    // SAFETY: zero is good for the structure. If it is found, its texts are in the room.
    unsafe {
        let mut one: libc::passwd = std::mem::zeroed();
        let mut found = std::ptr::null_mut();
        if ask(&mut one, &mut room, &mut found) != 0 || found.is_null() {
            return None;
        }
        let text =
            |at: *const libc::c_char| OsString::from_vec(CStr::from_ptr(at).to_bytes().to_vec());
        let name = CStr::from_ptr(one.pw_name).to_owned();
        Some((
            one.pw_uid,
            one.pw_gid,
            name,
            text(one.pw_dir).into(),
            text(one.pw_shell),
        ))
    }
}

fn by_number(id: u32) -> Option<Found> {
    find(|it, room, out| {
        // SAFETY: there is so much room, and the others are of this process.
        unsafe { libc::getpwuid_r(id, it, room.as_mut_ptr(), room.len(), out) }
    })
}

impl User {
    /// Whoever runs silobox, with all its rights.
    pub fn same() -> Self {
        // SAFETY: they take nothing.
        let (id, group) = unsafe { (libc::geteuid(), libc::getegid()) };
        Self {
            id,
            group,
            groups: Vec::new(),
            home: std::env::var_os("HOME").map_or("/".into(), Into::into),
            variables: std::env::vars_os().collect(),
        }
    }

    /// The one that has asked for the rights of root, as it was before that. Nothing if root is who asks.
    pub fn before() -> Option<Self> {
        let id = asked()?;
        let (_, group, name, home, shell) = by_number(id)?;
        let mut groups = vec![0; 1 << 10];
        let mut count = groups.len() as libc::c_int;
        // SAFETY: there is so much room.
        let done =
            unsafe { libc::getgrouplist(name.as_ptr(), group, groups.as_mut_ptr(), &mut count) };
        groups.truncate(if done < 0 { 0 } else { count as usize });
        let name = OsString::from_vec(name.into_bytes());
        // sudo takes away nearly all its variables, but the one that called it has them.
        let mut variables = above(id).unwrap_or_else(|| {
            let all = std::env::vars_os();
            all.filter(|(n, _)| {
                !n.as_bytes().starts_with(b"SUDO_") && !n.as_bytes().starts_with(b"PKEXEC_")
            })
            .collect()
        });
        variables.insert("HOME".into(), home.clone().into());
        variables.insert("USER".into(), name.clone());
        variables.insert("LOGNAME".into(), name);
        variables.entry("SHELL".into()).or_insert(shell);
        Some(Self {
            id,
            group,
            groups,
            home,
            variables,
        })
    }
}

/// The variables of the closest process of the user over this one.
fn above(user: u32) -> Option<BTreeMap<OsString, OsString>> {
    use std::os::unix::fs::MetadataExt;
    let mut id = std::process::id();
    for _ in 0..32 {
        let about = fs::read_to_string(format!("/proc/{id}/status")).ok()?;
        let line = about.lines().find_map(|l| l.strip_prefix("PPid:"))?;
        id = line.trim().parse().ok().filter(|id| *id > 1)?;
        let at = PathBuf::from(format!("/proc/{id}"));
        // That of what has more rights than its user is of root.
        if fs::metadata(at.join("environ")).ok()?.uid() == user {
            let all = fs::read(at.join("environ")).ok()?;
            let all = all.split(|b| *b == 0).filter_map(|one| {
                let at = one.iter().position(|b| *b == b'=').filter(|at| *at > 0)?;
                let text = |b: &[u8]| OsString::from_vec(b.to_vec());
                Some((text(&one[..at]), text(&one[at + 1..])))
            });
            return Some(all.collect());
        }
    }
    None
}

/// A program that waits to be let run.
pub struct Waiting {
    pub process: u32,
    go: io::PipeWriter,
    child: Receiver<io::Result<Child>>,
}

/// Starts it as that user. If it is closed, it can write only in these devices and in what goes away with it.
pub fn start(
    program: &Path,
    arguments: &[String],
    user: &User,
    closed: Option<&[PathBuf]>,
) -> io::Result<Waiting> {
    let (mut told, tell) = io::pipe()?;
    let (wait, go) = io::pipe()?;
    let mut command = Command::new(program);
    command.args(arguments).env_clear().envs(&user.variables);
    let who = user.clone();
    let walls = closed
        .map(|devices| jail::Walls::new(user.id, devices))
        .transpose()?;
    if walls.as_ref().is_some_and(|walls| walls.hides(program)) {
        let why = "with --sandbox its folder is an empty one: put it in another place";
        return Err(io::Error::other(why));
    }
    let other_end = go.as_raw_fd();
    let prepare = move || {
        let id = std::process::id().to_ne_bytes();
        // SAFETY: only calls of the system, with places that outlive them.
        unsafe {
            // With it open here, it would wait for ever once nobody else has it.
            libc::close(other_end);
            if libc::write(tell.as_raw_fd(), id.as_ptr().cast(), id.len()) != id.len() as isize {
                return Err(io::Error::last_os_error());
            }
            if let Some(walls) = &walls {
                walls.outer()?;
            }
            if who.id != libc::geteuid() {
                let count = who.groups.len();
                if libc::setgroups(count as _, who.groups.as_ptr()) != 0
                    || libc::setresgid(who.group, who.group, who.group) != 0
                    || libc::setresuid(who.id, who.id, who.id) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            if let Some(walls) = &walls {
                walls.inner()?;
            }
            let mut word = 0_u8;
            // If who looks goes away before, it does not run.
            match libc::read(wait.as_raw_fd(), (&raw mut word).cast(), 1) {
                1 => Ok(()),
                _ => Err(io::Error::from_raw_os_error(libc::ECANCELED)),
            }
        }
    };
    // SAFETY: it only makes calls that can be made in a process that has just been born.
    unsafe { command.pre_exec(prepare) };
    let (send, child) = channel();
    std::thread::spawn(move || {
        let _ = send.send(command.spawn());
        // With it go the ends of the pipes that the program had.
        drop(command);
    });
    let mut id = [0; 4];
    if told.read_exact(&mut id).is_err() {
        let failed = child.recv().ok().and_then(Result::err);
        return Err(failed.unwrap_or_else(|| io::ErrorKind::BrokenPipe.into()));
    }
    Ok(Waiting {
        process: u32::from_ne_bytes(id),
        go,
        child,
    })
}

impl Waiting {
    /// Lets it run.
    pub fn go(mut self) -> io::Result<Child> {
        self.go.write_all(&[1])?;
        let gone = || io::Error::from(io::ErrorKind::BrokenPipe);
        self.child
            .recv_timeout(Duration::from_secs(30))
            .map_err(|_| gone())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_waits_and_then_runs() {
        let user = User::same();
        let waiting = start(
            Path::new("/bin/sh"),
            &["-c".into(), "exit 7".into()],
            &user,
            None,
        );
        let waiting = waiting.unwrap();
        assert!(Path::new(&format!("/proc/{}", waiting.process)).exists());
        let mut child = waiting.go().unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(7));
        let none = start(Path::new("/nothing"), &[], &user, None).unwrap();
        assert_eq!(none.go().unwrap_err().kind(), io::ErrorKind::NotFound);
    }
}
