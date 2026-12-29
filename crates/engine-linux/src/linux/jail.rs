//! What the processes of a container cannot do in Linux: with a filter for their system calls, those
//! of the programs have only what they need to change their own memory and to wait for each other, and
//! the supervisor only the network besides. They cannot open anything, nor look at who is not one of
//! them.

use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use crate::errno::Errno;
use crate::limits;
use crate::wire::{CHANNEL, HANDLE};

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
    #[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
    pub fn new() -> Result<Self, String> {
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

impl Jail {
    /// Starts one with these arguments, which have to be simple words.
    pub fn start(&self, arguments: &[&str]) -> Result<Prisoner, String> {
        let failed =
            |e: std::io::Error| format!("a process of the container cannot be started: {e}");
        let mut ends = [0; 2];
        // SAFETY: there is room for both ends, which are new.
        let (own, theirs) = unsafe {
            let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
            if libc::socketpair(libc::AF_UNIX, kind, 0, ends.as_mut_ptr()) != 0 {
                return Err(failed(std::io::Error::last_os_error()));
            }
            (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1]))
        };
        // This same program, also where it cannot be seen by its name.
        let mut command = Command::new("/proc/self/exe");
        command.args(arguments).stdin(Stdio::null());
        command.stdout(Stdio::null());
        match &self.errors {
            Some(errors) => {
                command.stderr(errors.try_clone().map_err(failed)?);
                command.envs(crate::near::key().map(|k| (crate::near::VARIABLE, k)));
            }
            None => {
                // What the user has there is not for programs.
                let trace = std::env::var_os("SILOBOX_TRACE");
                command.env_clear();
                command.envs(trace.map(|t| ("SILOBOX_TRACE", t)));
            }
        }
        command.env(CHANNEL, theirs.as_raw_fd().to_string());
        let mut given: Vec<RawFd> = self.handles.iter().map(|&h| h as RawFd).collect();
        given.push(theirs.as_raw_fd());
        // The group is of the supervisor.
        let leads = self.errors.is_some();
        let group = if leads {
            0
        } else {
            limits::GROUP.load(Ordering::Relaxed)
        };
        // SAFETY: between `fork` and `exec` it only makes calls.
        unsafe {
            command.pre_exec(move || {
                /// `ADDR_NO_RANDOMIZE`: the state of the container has addresses of this program, so it
                /// has to be at the same ones in all its processes.
                const SAME_PLACE: libc::c_ulong = 0x4_0000;
                let mut good = libc::setpgid(0, group.cast_signed()) == 0;
                good &= libc::personality(SAME_PLACE) != -1;
                {
                    // Nothing of the container goes to the computer when a process ends in a wrong way. When it
                    // is a program that takes it, Linux does not heed zero, but this.
                    let none = libc::rlimit {
                        rlim_cur: 1,
                        rlim_max: 1,
                    };
                    good &= libc::setrlimit(libc::RLIMIT_CORE, &none) == 0;
                }
                if !leads {
                    // If there is not enough memory, they end before who looks after them.
                    let path = c"/proc/self/oom_score_adj".as_ptr();
                    let file = libc::open(path, libc::O_WRONLY | libc::O_CLOEXEC);
                    libc::write(file, c"500".as_ptr().cast(), 3);
                    libc::close(file);
                }
                for &file in &given {
                    good &= libc::fcntl(file, libc::F_SETFD, 0) != -1;
                }
                match good {
                    true => Ok(()),
                    false => Err(std::io::Error::last_os_error()),
                }
            });
        }
        let child = command.spawn().map_err(failed)?;
        if leads {
            limits::GROUP.store(child.id(), Ordering::Relaxed);
        }
        let new = Prisoner {
            child: Mutex::new(child),
            leads,
            is_over: AtomicBool::new(false),
            channel: own,
        };
        limits::keep(new.hold().id())?;
        // It waits for this.
        // SAFETY: there is one byte.
        unsafe { libc::write(new.as_raw_fd(), [1_u8].as_ptr().cast(), 1) };
        Ok(new)
    }
}

/// A process of the container that the guard has started.
pub struct Prisoner {
    child: Mutex<Child>,
    /// Whether its group goes with it.
    leads: bool,
    /// Its group has gone already.
    is_over: AtomicBool,
    /// Where the guard gives it files.
    channel: OwnedFd,
}

impl AsRawFd for Prisoner {
    fn as_raw_fd(&self) -> RawFd {
        self.channel.as_raw_fd()
    }
}

impl Prisoner {
    /// How the guard tells the other half which one it is.
    #[allow(clippy::unnecessary_wraps, reason = "in other systems it can fail")]
    pub fn tell(&self, _give: impl FnOnce(&Self) -> Result<usize, Errno>) -> Result<usize, Errno> {
        Ok(self.hold().id() as usize)
    }

    pub fn handle(&self) -> HANDLE {
        self.as_raw_fd() as HANDLE
    }

    fn hold(&self) -> std::sync::MutexGuard<'_, Child> {
        self.child.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends its group if it leads it and has ended, or after waiting for that. Before anybody is told of
    /// its end, as its number could be of another group later.
    fn end_group(&self, child: &Child, waits: bool) {
        if !self.leads || self.is_over.load(Ordering::Relaxed) {
            return;
        }
        let number = child.id();
        let how = libc::WEXITED | libc::WNOWAIT | if waits { 0 } else { libc::WNOHANG };
        // SAFETY: zeros are right for it, Linux writes in it, and nobody has waited for the process.
        unsafe {
            let mut facts: libc::siginfo_t = std::mem::zeroed();
            while libc::waitid(libc::P_PID, number, &mut facts, how) == -1 {
                if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    return;
                }
            }
            if facts.si_pid() != 0 {
                libc::killpg(number.cast_signed(), libc::SIGKILL);
                self.is_over.store(true, Ordering::Relaxed);
            }
        }
    }

    /// How it ended, if it has.
    pub fn status(&self) -> Option<u32> {
        use std::os::unix::process::ExitStatusExt;
        let mut child = self.hold();
        self.end_group(&child, false);
        let status = child.try_wait();
        match status {
            Ok(None) => None,
            Ok(Some(status)) => Some(status.into_raw().cast_unsigned()),
            Err(_) => Some(0),
        }
    }

    /// Waits for it to end.
    pub fn wait(&self) {
        let mut child = self.hold();
        self.end_group(&child, true);
        let _ = child.wait();
    }

    /// Ends it, and all its group if it leads it.
    pub fn kill(&self) {
        if self.status().is_some() {
            return;
        }
        let mut child = self.hold();
        if self.leads {
            // SAFETY: takes no pointers, and nobody has waited for it.
            unsafe { libc::killpg(child.id().cast_signed(), libc::SIGKILL) };
        } else {
            let _ = child.kill();
        }
        let _ = child.wait();
    }
}

impl Drop for Prisoner {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Waits until the guard has put this process where it is limited.
pub fn wait_for_guard() -> Result<(), String> {
    let channel = std::env::var(CHANNEL)
        .ok()
        .and_then(|c| c.parse::<i32>().ok());
    let mut byte = 0_u8;
    // SAFETY: there is room for one byte.
    let size = channel.map(|c| unsafe { libc::read(c, (&raw mut byte).cast(), 1) });
    if size == Some(1) {
        return Ok(());
    }
    Err("this has to be started by silobox".into())
}

/// What all of them need: their memory, their threads, the time, and to wait for each other.
const COMMON: &[libc::c_long] = &[
    libc::SYS_mmap,
    libc::SYS_munmap,
    libc::SYS_mprotect,
    libc::SYS_mremap,
    libc::SYS_madvise,
    libc::SYS_brk,
    libc::SYS_futex,
    libc::SYS_set_robust_list,
    libc::SYS_set_tid_address,
    libc::SYS_rseq,
    libc::SYS_membarrier,
    libc::SYS_gettid,
    libc::SYS_getpid,
    libc::SYS_getuid,
    libc::SYS_tgkill,
    libc::SYS_tkill,
    libc::SYS_kill,
    libc::SYS_rt_sigqueueinfo,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    libc::SYS_sched_yield,
    libc::SYS_sched_getaffinity,
    libc::SYS_sched_setaffinity,
    libc::SYS_getcpu,
    libc::SYS_clock_gettime,
    libc::SYS_clock_getres,
    libc::SYS_clock_nanosleep,
    libc::SYS_nanosleep,
    libc::SYS_getrusage,
    libc::SYS_sysinfo,
    libc::SYS_getrandom,
    libc::SYS_pidfd_open,
    // Linux itself makes it, to go on with a wait after a stop.
    libc::SYS_restart_syscall,
    libc::SYS_poll,
    libc::SYS_ppoll,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    // Of what is already open.
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_writev,
    libc::SYS_pread64,
    libc::SYS_close,
    libc::SYS_fcntl,
];

/// What the supervisor needs besides: the network, and what the guard gives it.
const NETWORK: &[libc::c_long] = &[
    libc::SYS_socket,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_accept4,
    libc::SYS_accept,
    libc::SYS_connect,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_getsockopt,
    libc::SYS_setsockopt,
    libc::SYS_sendto,
    libc::SYS_recvfrom,
    libc::SYS_sendmsg,
    libc::SYS_recvmsg,
    libc::SYS_shutdown,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_wait,
    libc::SYS_epoll_pwait,
    libc::SYS_pipe2,
    libc::SYS_readv,
    libc::SYS_pwrite64,
    libc::SYS_lseek,
    libc::SYS_fstat,
    libc::SYS_statx,
    libc::SYS_ftruncate,
    libc::SYS_fsync,
    libc::SYS_fdatasync,
    libc::SYS_ioctl,
];

/// The rest of the calls end the process, and tell which one it was.
fn rules(all: &[&[libc::c_long]]) -> Vec<libc::sock_filter> {
    const LOAD: u16 = 0x20;
    const EQUAL: u16 = 0x15;
    const ANY_BIT: u16 = 0x45;
    const ANSWER: u16 = 0x06;
    const ALLOWED: u32 = 0x7fff_0000;
    const REFUSED: u32 = 0x0005_0001;
    const UNKNOWN: u32 = 0x0005_0026;
    const TOLD: u32 = 0x0003_0000;
    const KILLED: u32 = 0x8000_0000;
    /// Where the number, the processor and the low half of the first argument are.
    const NUMBER: u32 = 0;
    const PROCESSOR: u32 = 4;
    const FIRST: u32 = 16;
    const NAMESPACES: u32 = 0x7e02_0000;
    /// The largest number of a call of this processor: over it there are those of others.
    const MOST: u32 = 0x3fff_ffff;
    let step = |code, k, jt, jf| libc::sock_filter { code, jt, jf, k };
    let mut out = vec![
        step(LOAD, PROCESSOR, 0, 0),
        step(EQUAL, crate::facts::FILTERS, 1, 0),
        step(ANSWER, KILLED, 0, 0),
        step(LOAD, NUMBER, 0, 0),
        step(0x25, MOST, 0, 1),
        step(ANSWER, KILLED, 0, 0),
    ];
    for number in all.iter().copied().flatten() {
        out.push(step(EQUAL, *number as u32, 0, 1));
        out.push(step(ANSWER, ALLOWED, 0, 0));
    }
    // It cannot be seen what it asks for: the library then uses the other one.
    out.push(step(EQUAL, libc::SYS_clone3 as u32, 0, 1));
    out.push(step(ANSWER, UNKNOWN, 0, 0));
    for number in [libc::SYS_clone, libc::SYS_fork, libc::SYS_vfork] {
        out.push(step(EQUAL, number as u32, 0, 4));
        out.push(step(LOAD, FIRST, 0, 0));
        // The other two have no argument, and make nothing new.
        let which = if number == libc::SYS_clone {
            NAMESPACES
        } else {
            0
        };
        out.push(step(ANY_BIT, which, 0, 1));
        out.push(step(ANSWER, REFUSED, 0, 0));
        out.push(step(ANSWER, ALLOWED, 0, 0));
    }
    out.push(step(EQUAL, libc::SYS_prctl as u32, 0, 8));
    out.push(step(LOAD, FIRST, 0, 0));
    // To catch the calls of programs, to let the others of the container read this, to give a name to a thread and to memory, and what filters ask.
    for what in [59, libc::PR_SET_NAME as u32, libc::PR_SET_PTRACER as u32] {
        out.push(step(EQUAL, what, 0, 1));
        out.push(step(ANSWER, ALLOWED, 0, 0));
    }
    out.push(step(ANSWER, REFUSED, 0, 0));
    out.push(step(ANSWER, TOLD, 0, 0));
    out
}

/// Leaves this process without the right to open files, nor to look at others that have not done the
/// same with it. If this Linux does not have it, the filter is enough.
fn leave_files() {
    const VERSION: u64 = 1;
    /// What the first version knows, which are all the ways to use a file.
    const ALL: u64 = 0x1fff;
    // SAFETY: the structure has the size that it says, and the new file is only of this.
    unsafe {
        let none = std::ptr::null::<u64>();
        if libc::syscall(libc::SYS_landlock_create_ruleset, none, 0, VERSION) < 1 {
            return;
        }
        let all = ALL;
        let what = &raw const all;
        let rules = libc::syscall(libc::SYS_landlock_create_ruleset, what, 8, 0) as i32;
        if rules >= 0 {
            libc::syscall(libc::SYS_landlock_restrict_self, rules, 0);
            libc::close(rules);
        }
    }
}

/// Leaves this process without any right over the computer.
fn leave_rights() -> bool {
    const VERSION: u32 = 0x2008_0522;
    let who = [VERSION, 0];
    let none = [0_u32; 6];
    // SAFETY: the structures are the ones of that version.
    unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
            && libc::syscall(libc::SYS_capset, who.as_ptr(), none.as_ptr()) == 0
    }
}

/// Leaves this process only with some calls.
fn enter(all: &[&[libc::c_long]]) -> Result<(), String> {
    let rules = rules(all);
    let program = libc::sock_fprog {
        len: rules.len() as u16,
        filter: rules.as_ptr().cast_mut(),
    };
    // SAFETY: the structure is right, and Linux copies it.
    let done = unsafe {
        /// For all the threads of the process: `SECCOMP_FILTER_FLAG_TSYNC`.
        const ALL_THREADS: u64 = 1;
        libc::syscall(libc::SYS_seccomp, 1, ALL_THREADS, &program) == 0
    };
    if done {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    Err(format!("the container cannot be isolated: {error}"))
}

fn failed() -> String {
    let error = std::io::Error::last_os_error();
    format!("the rights cannot be left: {error}")
}

/// Has the others of the container be able to read the memory of this process, also where Linux only
/// lets those above. Each process has to say it, as those that it makes do not have it.
pub fn let_others_look() {
    // SAFETY: takes no pointers.
    unsafe { libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0) };
}

/// For those that run programs.
pub fn lock_programs() -> Result<(), String> {
    let_others_look();
    if !leave_rights() {
        return Err(failed());
    }
    leave_files();
    enter(&[COMMON])
}

/// For the supervisor, which has the network of the container, if there is one.
pub fn lock() -> Result<(), String> {
    // SAFETY: takes no pointers. Nobody may read its memory.
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    end_with_guard();
    if !leave_rights() {
        return Err(failed());
    }
    enter(&[COMMON, NETWORK])
}

/// Ends all the group when the [guard](crate::guard) does, however it was.
fn end_with_guard() {
    // SAFETY: takes nothing.
    let guard = unsafe { libc::getppid() };
    // SAFETY: takes no pointers, and the new file is only of this.
    let file = unsafe { libc::syscall(libc::SYS_pidfd_open, guard, 0) as i32 };
    std::thread::spawn(move || {
        let mut wait = libc::pollfd {
            fd: file,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: there is one, and the group is this one's.
        unsafe {
            if file >= 0 {
                while libc::poll(&mut wait, 1, -1) < 1 {}
            }
            libc::kill(0, libc::SIGKILL);
        }
    });
}
