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

use crate::limits;
use crate::wire::{CHANNEL, HANDLE};

/// What makes jails.
pub struct Cell;

/// How to start one of the processes.
pub struct Jail {
    /// What it has from the start.
    handles: Vec<HANDLE>,
    errors: Option<File>,
}

impl Cell {
    #[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
    pub fn new() -> Result<Self, String> {
        Ok(Self)
    }

    /// For the programs, which here are made by the supervisor.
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
            None => Stdio::null(),
        };
        let mut given: Vec<RawFd> = self.handles.iter().map(|&h| h as RawFd).collect();
        given.push(theirs.as_raw_fd());
        let mut command = Command::new(program);
        command
            .args(arguments)
            .env(CHANNEL, theirs.as_raw_fd().to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(errors)
            // Away from the terminal: `Ctrl+C` is for whoever looks after it.
            .process_group(0);
        // SAFETY: only makes calls to the system that can be made there.
        unsafe {
            command.pre_exec(move || {
                for &file in &given {
                    if libc::fcntl(file, libc::F_SETFD, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let child = command.spawn().map_err(failed)?;
        limits::GROUP.store(child.id(), Ordering::Relaxed);
        Ok(Prisoner {
            channel: own,
            child: Mutex::new(child),
        })
    }
}

/// A process of the container, as the guard knows it, and all those of its group.
pub struct Prisoner {
    /// Where files are given to it.
    channel: OwnedFd,
    child: Mutex<Child>,
}

impl AsRawFd for Prisoner {
    fn as_raw_fd(&self) -> RawFd {
        self.channel.as_raw_fd()
    }
}

impl Prisoner {
    fn child(&self) -> MutexGuard<'_, Child> {
        self.child.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn handle(&self) -> HANDLE {
        self.channel.as_raw_fd() as HANDLE
    }

    /// How it ended, if it has.
    pub fn status(&self) -> Option<u32> {
        let status = self.child().try_wait().ok()??;
        Some(status.into_raw().cast_unsigned())
    }

    /// Ends all its group.
    pub fn kill(&self) {
        let mut child = self.child();
        // SAFETY: takes no pointers. While nobody has waited for it, its number is not of another.
        unsafe { libc::killpg(child.id().cast_signed(), libc::SIGKILL) };
        let _ = child.wait();
    }
}

impl Drop for Prisoner {
    fn drop(&mut self) {
        self.kill();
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

/// For the process that makes those of the programs, and so for all of them.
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
