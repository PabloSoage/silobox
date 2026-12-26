//! What the processes of a container cannot do in macOS: with its sandbox, the ones of the programs
//! have nothing but what they already had when they started, and the supervisor only the network
//! besides. Each container is a group of processes of macOS.

use std::ffi::{CStr, CString, c_char};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, Stdio};
use std::ptr::null_mut;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, MutexGuard, PoisonError};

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
    ) -> Result<Jail, String> {
        Ok(Jail {
            handles,
            errors: Some(errors),
        })
    }
}

static STARTING: Mutex<()> = Mutex::new(());

/// Makes the processes that this one starts have some files, or not.
fn keep_open(files: &[RawFd], open: bool) -> std::io::Result<()> {
    let flags = if open { 0 } else { libc::FD_CLOEXEC };
    for &file in files {
        // SAFETY: takes no pointers.
        if unsafe { libc::fcntl(file, libc::F_SETFD, flags) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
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
        let errors = match &self.errors {
            Some(errors) => errors.try_clone().map_err(failed)?.into(),
            None => Stdio::inherit(),
        };
        let leads = self.errors.is_some();
        let group = limits::GROUP.load(Ordering::Relaxed);
        let mut given: Vec<RawFd> = self.handles.iter().map(|&h| h as RawFd).collect();
        given.push(theirs.as_raw_fd());
        let mut command = Command::new(program);
        command
            .args(arguments)
            .env(CHANNEL, theirs.as_raw_fd().to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(errors)
            // Away from the terminal: `Ctrl+C` is for whoever looks after it. The group is of the
            // supervisor.
            .process_group(if leads { 0 } else { group.cast_signed() });
        if !leads {
            // What the user has there is not for programs.
            command.env_clear();
            command.envs(std::env::vars_os().filter(|(name, _)| name == "SILOBOX_TRACE"));
        }
        // Nobody else starts processes here meanwhile. In the child, between `fork` and `exec`, it
        // would have to be `fork`, and then macOS does not give it the ports.
        let one = STARTING.lock().unwrap_or_else(PoisonError::into_inner);
        let child = keep_open(&given, true).and_then(|()| command.spawn());
        let closed = keep_open(&given, false);
        drop(one);
        let child = child.map_err(failed)?;
        closed.map_err(failed)?;
        if leads {
            limits::GROUP.store(child.id(), Ordering::Relaxed);
        }
        Ok(Prisoner {
            process: child.id(),
            leads,
            channel: Some(own),
            child: Some(Mutex::new(child)),
        })
    }
}

/// A process of the container.
pub struct Prisoner {
    process: u32,
    /// Whether its group goes with it.
    leads: bool,
    /// Where the guard gives it files.
    channel: Option<OwnedFd>,
    /// What the guard has of it, which is who started it.
    child: Option<Mutex<Child>>,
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
            child: None,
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

    fn child(&self) -> Option<MutexGuard<'_, Child>> {
        let child = self.child.as_ref()?;
        Some(child.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// How it ended, if it has. Only the guard knows how.
    pub fn status(&self) -> Option<u32> {
        match self.child() {
            Some(mut child) => {
                let status = child.try_wait().ok()??;
                Some(status.into_raw().cast_unsigned())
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
        let child = self.child();
        if self.leads {
            // SAFETY: as in `send`.
            unsafe { libc::killpg(self.process.cast_signed(), libc::SIGKILL) };
        } else {
            self.send(libc::SIGKILL);
        }
        if let Some(mut child) = child {
            let _ = child.wait();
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
        // The guard ends all of them with the first.
        if self.leads {
            self.kill();
        }
    }
}

/// What all of them can do: to know about themselves, and to end each other.
const COMMON: &str = "(version 1)(deny default)\
    (allow process-fork)\
    (allow signal (target pgrp))\
    (allow process-info*)\
    (allow sysctl-read)\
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

/// For the supervisor, which has the network of the container.
pub fn lock() -> Result<(), String> {
    end_with_guard();
    enter(&format!("{COMMON}(allow network*)(allow system-socket)"))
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
