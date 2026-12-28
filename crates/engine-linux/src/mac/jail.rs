//! What the processes of a container cannot do in macOS: with its sandbox, the ones of the programs
//! have nothing but what they already had when they started, and the supervisor only the network
//! besides. Each container is a group of processes of macOS.

use std::ffi::{CStr, CString, c_char};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::ptr::null_mut;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, PoisonError};

use crate::errno::Errno;
use crate::wire::{self, CHANNEL, HANDLE, Want};
use crate::{limits, ports, shared};

/// What makes jails.
pub struct Cell;

/// How to start one of the processes.
pub struct Jail {
    /// What it has from the start.
    handles: Vec<HANDLE>,
    /// Where the supervisor tells mistakes. The others tell them where the guard does.
    errors: Option<File>,
}

impl Cell {
    pub fn new() -> Result<Self, String> {
        ports::serve()?;
        Ok(Self)
    }

    /// For the programs.
    #[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
    pub fn for_programs(
        &self,
        _job: HANDLE,
        handles: Vec<HANDLE>,
        _graphics: bool,
        _narrow: bool,
    ) -> Result<Jail, String> {
        Ok(Jail {
            handles,
            errors: None,
        })
    }

    /// For the inner half of the supervisor.
    #[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
    pub fn for_supervisor(
        &self,
        _job: HANDLE,
        handles: Vec<HANDLE>,
        errors: File,
        _alone: bool,
    ) -> Result<Jail, String> {
        Ok(Jail {
            handles,
            errors: Some(errors),
        })
    }
}

fn failed(error: &std::io::Error) -> String {
    format!("a process of the container cannot be started: {error}")
}

impl Jail {
    /// Starts one with these arguments, which have to be simple words.
    pub fn start(&self, arguments: &[&str]) -> Result<Prisoner, String> {
        let failed = |e: std::io::Error| failed(&e);
        let mut ends = [0; 2];
        // SAFETY: there is room for both ends, which are new.
        let (own, theirs) = unsafe {
            if libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, ends.as_mut_ptr()) != 0 {
                return Err(failed(std::io::Error::last_os_error()));
            }
            libc::fcntl(ends[0], libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(ends[1], libc::F_SETFD, libc::FD_CLOEXEC);
            (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1]))
        };
        let program = std::env::current_exe().map_err(failed)?;
        let text = |t: &[u8]| CString::new(t).map_err(|e| failed(e.into()));
        let mut words = vec![text(program.as_os_str().as_bytes())?];
        for argument in arguments {
            words.push(text(argument.as_bytes())?);
        }
        let mut variables = vec![text(
            format!("{CHANNEL}={}", theirs.as_raw_fd()).as_bytes(),
        )?];
        for (name, value) in std::env::vars_os() {
            // What the user has there is not for programs.
            if self.errors.is_some() || name == "SILOBOX_TRACE" {
                let both = [name.as_bytes(), b"=", value.as_bytes()].concat();
                variables.push(text(&both)?);
            }
        }
        let mut given: Vec<RawFd> = self.handles.iter().map(|&h| h as RawFd).collect();
        given.push(theirs.as_raw_fd());
        let errors = self.errors.as_ref().map(AsRawFd::as_raw_fd);
        // Away from the terminal: `Ctrl+C` is for whoever looks after it. The group is of the
        // supervisor.
        let group = match errors {
            Some(_) => 0,
            None => limits::GROUP.load(Ordering::Relaxed),
        };
        let process = spawn(&words, &variables, &given, errors, group).map_err(failed)?;
        let leads = errors.is_some();
        if leads {
            limits::GROUP.store(process, Ordering::Relaxed);
        }
        Ok(Prisoner {
            process,
            leads,
            channel: Some(own),
            ended: Some(Mutex::new(None)),
        })
    }
}

/// Starts a process with nothing open but some files, and where to tell mistakes.
fn spawn(
    words: &[CString],
    variables: &[CString],
    given: &[RawFd],
    errors: Option<RawFd>,
    group: u32,
) -> std::io::Result<u32> {
    /// `_POSIX_SPAWN_DISABLE_ASLR`: the state of the container has addresses of this program, so
    /// it has to be at the same ones in all its processes.
    const SAME_PLACE: i32 = 0x100;
    const FLAGS: i32 = SAME_PLACE
        | libc::POSIX_SPAWN_CLOEXEC_DEFAULT
        | libc::POSIX_SPAWN_SETPGROUP
        | libc::POSIX_SPAWN_SETSIGDEF;
    unsafe extern "C" {
        fn posix_spawn_file_actions_addinherit_np(
            actions: *mut libc::posix_spawn_file_actions_t,
            file: RawFd,
        ) -> i32;
    }
    let list = |all: &[CString]| {
        let all = all.iter().map(|t| t.as_ptr().cast_mut());
        all.chain([null_mut()]).collect::<Vec<_>>()
    };
    let (words, variables) = (list(words), list(variables));
    let good = |result: i32| match result {
        0 => Ok(()),
        error => Err(std::io::Error::from_raw_os_error(error)),
    };
    let nothing = c"/dev/null".as_ptr();
    // SAFETY: both structures are made before they are used and taken back later, and the lists end
    // with a null and last until then.
    unsafe {
        let (mut actions, mut how) = (null_mut(), null_mut());
        good(libc::posix_spawn_file_actions_init(&mut actions))?;
        good(libc::posix_spawnattr_init(&mut how))?;
        let mut process = 0;
        let result = (|| {
            for (file, rights) in [(0, libc::O_RDONLY), (1, libc::O_WRONLY)] {
                let to = &mut actions;
                good(libc::posix_spawn_file_actions_addopen(
                    to, file, nothing, rights, 0,
                ))?;
            }
            good(match errors {
                Some(errors) => libc::posix_spawn_file_actions_adddup2(&mut actions, errors, 2),
                None => posix_spawn_file_actions_addinherit_np(&mut actions, 2),
            })?;
            for &file in given {
                good(posix_spawn_file_actions_addinherit_np(&mut actions, file))?;
            }
            let mut all = 0;
            libc::sigfillset(&mut all);
            good(libc::posix_spawnattr_setsigdefault(&mut how, &all))?;
            good(libc::posix_spawnattr_setpgroup(
                &mut how,
                group.cast_signed(),
            ))?;
            good(libc::posix_spawnattr_setflags(&mut how, FLAGS as i16))?;
            let (actions, how) = (&actions, &how);
            good(libc::posix_spawn(
                &mut process,
                words[0],
                actions,
                how,
                words.as_ptr(),
                variables.as_ptr(),
            ))
        })();
        libc::posix_spawn_file_actions_destroy(&mut actions);
        libc::posix_spawnattr_destroy(&mut how);
        result.map(|()| process.cast_unsigned())
    }
}

/// A process of the container.
pub struct Prisoner {
    process: u32,
    /// Whether its group goes with it.
    leads: bool,
    /// Where the guard gives it files.
    channel: Option<OwnedFd>,
    /// How it ended, for the guard, which is who started it.
    ended: Option<Mutex<Option<i32>>>,
}

impl AsRawFd for Prisoner {
    fn as_raw_fd(&self) -> RawFd {
        self.channel.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }
}

impl Prisoner {
    /// Asks the guard for one, to run programs.
    pub fn ask(slot: usize) -> Result<Self, Errno> {
        let process: usize = wire::ask(&Want::Worker(slot))?;
        Ok(Self {
            process: process as u32,
            leads: false,
            channel: None,
            ended: None,
        })
    }

    /// How the guard tells the other half which one it is.
    #[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
    pub fn tell(&self, _give: impl FnOnce(&Self) -> Result<usize, Errno>) -> Result<usize, Errno> {
        Ok(self.process as usize)
    }

    /// Lets go of one that has ended.
    pub fn forget(self) {}

    pub fn handle(&self) -> HANDLE {
        self.as_raw_fd() as HANDLE
    }

    /// Sees whether it has ended, or waits for it.
    fn look(&self, ended: &Mutex<Option<i32>>, how: i32) -> Option<i32> {
        let mut ended = ended.lock().unwrap_or_else(PoisonError::into_inner);
        if ended.is_none() {
            let mut status = 0;
            // SAFETY: there is room for it, and it is a child that nobody has waited for.
            let found = unsafe { libc::waitpid(self.process.cast_signed(), &mut status, how) };
            if found != 0 {
                *ended = Some(status);
            }
        }
        *ended
    }

    /// How it ended, if it has. Only the guard knows how.
    pub fn status(&self) -> Option<u32> {
        match &self.ended {
            Some(ended) => {
                let mut status = self.look(ended, libc::WNOHANG);
                // While it ends, others do not find it any more, but it cannot be waited for without
                // stopping yet. It is a moment.
                if status.is_none() && shared::is_over(self.process) {
                    status = self.look(ended, 0);
                }
                status.map(i32::cast_unsigned)
            }
            None => shared::is_over(self.process).then_some(0),
        }
    }

    fn send(&self, signal: i32) {
        // SAFETY: takes no pointers. While the guard has not waited for it, which it only does when
        // it is asked for another in its place, its number is not of another.
        unsafe { libc::kill(self.process.cast_signed(), signal) };
    }

    /// Stops it where it is, or lets it go on.
    pub fn pause(&self, paused: bool) {
        self.send(if paused { libc::SIGSTOP } else { libc::SIGCONT });
    }

    /// Ends it, and all its group if it leads it.
    pub fn kill(&self) {
        if self.ended.is_some() && self.status().is_some() {
            return;
        }
        if self.leads {
            // SAFETY: as in `send`.
            unsafe { libc::killpg(self.process.cast_signed(), libc::SIGKILL) };
        } else {
            self.send(libc::SIGKILL);
        }
        if let Some(ended) = &self.ended {
            self.look(ended, 0);
        }
    }

    /// Waits for its end.
    pub fn wait(&self) {
        while !shared::is_over(self.process) {
            std::thread::yield_now();
        }
    }
}

impl Drop for Prisoner {
    fn drop(&mut self) {
        if self.ended.is_some() {
            self.kill();
        }
    }
}

/// What all of them can do: to know about themselves, and to end each other. Of the rest of the
/// computer they cannot even know which processes there are, which has to be said: `default` leaves
/// it out. Those of the same group are not `others`.
const COMMON: &str = "(version 1)(deny default)\
    (allow process-fork)\
    (allow signal (target pgrp))\
    (deny process-info* (target others))\
    (deny process-info-listpids)\
    (allow sysctl-read)\
    (deny sysctl-read (sysctl-name-prefix \"kern.proc\"))\
    (allow system-info)\
    (allow mach-per-user-lookup)";

/// Leaves this process only with what a profile says.
fn enter(profile: &str) -> Result<(), String> {
    unsafe extern "C" {
        fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> i32;
    }
    let profile = CString::new(profile).map_err(|e| e.to_string())?;
    let mut error = null_mut();
    // SAFETY: both are texts, and the second is only read if there is one.
    unsafe {
        if sandbox_init(profile.as_ptr(), 0, &mut error) == 0 {
            return Ok(());
        }
        let why = if error.is_null() {
            "it is not told why".into()
        } else {
            CStr::from_ptr(error).to_string_lossy()
        };
        Err(format!("the container cannot be isolated: {why}"))
    }
}

/// For those that run programs.
pub fn lock_programs() -> Result<(), String> {
    enter(COMMON)
}

/// For the supervisor, which has the network of the container, if there is one.
pub fn lock() -> Result<(), String> {
    end_with_guard();
    let (alone, address) = crate::shared::kernel(|k| (k.net.alone, k.net.address));
    if alone {
        return enter(COMMON);
    }
    if let Some(address) = address {
        crate::near::clean(address);
    }
    let near = address.map(crate::near::rules).unwrap_or_default();
    // The other containers are found in the system of files.
    let network = if crate::shared::kernel(|k| k.net.inside) {
        "(allow network-outbound (remote unix-socket))\
         (allow network-bind network-inbound (local unix-socket))"
    } else {
        "(allow network*)"
    };
    enter(&format!("{COMMON}{network}(allow system-socket){near}"))
}

/// Ends all the group when the [guard](crate::guard) does, however it was.
fn end_with_guard() {
    // SAFETY: takes nothing.
    let guard = unsafe { libc::getppid() };
    std::thread::spawn(move || {
        // SAFETY: the structures are right, and the group is this one's.
        unsafe {
            let queue = libc::kqueue();
            let mut event: libc::kevent = std::mem::zeroed();
            event.ident = guard as usize;
            event.filter = libc::EVFILT_PROC;
            event.flags = libc::EV_ADD;
            event.fflags = libc::NOTE_EXIT;
            // If it has already ended, this fails.
            if libc::kevent(queue, &event, 1, null_mut(), 0, std::ptr::null()) == 0 {
                while libc::kevent(queue, std::ptr::null(), 0, &mut event, 1, std::ptr::null()) < 1
                {
                }
            }
            libc::killpg(libc::getpgrp(), libc::SIGKILL);
        }
    });
}
