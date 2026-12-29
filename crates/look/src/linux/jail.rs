//! What a program of `audit --run --sandbox` cannot do: change anything of the computer, nor ask another
//! program to do it. It has the network, and files of its own that go away with it.

use std::ffi::{CStr, CString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Where the program has an empty folder of its own.
const OWN: [&CStr; 3] = [c"/tmp", c"/var/tmp", c"/dev/shm"];
/// What it can write in, of what is not a file.
const PLAIN: [&CStr; 7] = [
    c"/dev/null",
    c"/dev/zero",
    c"/dev/full",
    c"/dev/random",
    c"/dev/urandom",
    c"/dev/tty",
    c"/dev/pts",
];

/// All of it, ready to be put in a process that has just been born.
pub struct Walls {
    /// What it can write in, of what is of others.
    devices: Vec<CString>,
    folders: Vec<CString>,
    /// How much this kernel knows of Landlock.
    version: libc::c_long,
    filter: Vec<libc::sock_filter>,
}

#[repr(C)]
struct Rules {
    files: u64,
    network: u64,
    scoped: u64,
}

/// Of `struct landlock_path_beneath_attr`, that has no padding.
#[repr(C, packed)]
struct Beneath {
    allowed: u64,
    at: i32,
}

const VERSION: libc::c_uint = 1;
/// To write, make, delete and move files, change their size, and give orders to devices.
const CHANGES: u64 = 1 << 1 | 0x1ff0 | 1 << 13 | 1 << 14 | 1 << 15;

fn last() -> io::Error {
    io::Error::last_os_error()
}

fn plain(code: u32, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    }
}

/// Goes on if what was read is `k`, and otherwise jumps over so many.
fn only(k: u32, over: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt: 0,
        jf: over,
        k,
    }
}

/// Calls that would be a way out: sockets to other programs, which files can be asked through, the keys that
/// the kernel keeps for the user, and writing in their terminal as if they did.
fn filter() -> Vec<libc::sock_filter> {
    #[cfg(target_arch = "x86_64")]
    const MACHINE: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const MACHINE: u32 = 0xc000_00b7;
    const PRETEND: libc::c_ulong = 0x5412;
    const PASTE: libc::c_ulong = 0x541c;
    let read = |at: u32| plain(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, at);
    let answer = |k: u32| plain(libc::BPF_RET | libc::BPF_K, k);
    let refuse = |error: libc::c_int| answer(libc::SECCOMP_RET_ERRNO | error as u32);
    // The number of the call, the machine, and the low halves of the first arguments.
    let (number, machine, first, second) = (0, 4, 16, 24);
    vec![
        read(machine),
        only(MACHINE, 1),
        plain(libc::BPF_JMP | libc::BPF_JA, 1),
        refuse(libc::ENOSYS),
        read(number),
        // Those of x32 have this bit.
        libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: 0x4000_0000,
        },
        refuse(libc::ENOSYS),
        only(libc::SYS_io_uring_setup as u32, 1),
        refuse(libc::ENOSYS),
        only(libc::SYS_socket as u32, 4),
        read(first),
        only(libc::AF_UNIX as u32, 1),
        refuse(libc::EACCES),
        answer(libc::SECCOMP_RET_ALLOW),
        only(libc::SYS_add_key as u32, 1),
        refuse(libc::EPERM),
        only(libc::SYS_request_key as u32, 1),
        refuse(libc::EPERM),
        only(libc::SYS_keyctl as u32, 1),
        refuse(libc::EPERM),
        only(libc::SYS_ioctl as u32, 5),
        read(second),
        only(PRETEND as u32, 1),
        refuse(libc::EPERM),
        only(PASTE as u32, 1),
        refuse(libc::EPERM),
        answer(libc::SECCOMP_RET_ALLOW),
    ]
}

impl Walls {
    pub fn new(user: u32, devices: &[PathBuf]) -> io::Result<Self> {
        // SAFETY: with this flag it takes nothing and gives a number.
        let version = unsafe {
            let nothing = std::ptr::null::<libc::c_void>();
            libc::syscall(libc::SYS_landlock_create_ruleset, nothing, 0_usize, VERSION)
        };
        // Before the third one it could empty files.
        if version < 3 {
            let why = "--sandbox needs Linux 6.2 or later, with Landlock";
            return Err(io::Error::new(io::ErrorKind::Unsupported, why));
        }
        if version < 6 {
            eprintln!(
                "silobox: with this Linux, before 6.12, it could end other programs of yours"
            );
        }
        let mut folders: Vec<_> = OWN.iter().map(|&f| f.to_owned()).collect();
        folders.extend(CString::new(format!("/run/user/{user}")));
        let devices = devices
            .iter()
            .map(|d| CString::new(d.as_os_str().as_bytes()));
        Ok(Self {
            devices: devices.collect::<Result<_, _>>()?,
            folders,
            version,
            filter: filter(),
        })
    }

    /// Whether a file will be hidden by an empty folder.
    pub fn hides(&self, path: &Path) -> bool {
        let mut all = self.folders.iter().filter_map(|f| f.to_str().ok());
        all.any(|folder| path.starts_with(folder))
    }

    /// While it still is root: sees all the drives without being able to write in them.
    pub fn outer(&self) -> io::Result<()> {
        const READ_ONLY: u64 = 1;
        const EVERYWHERE: libc::c_uint = 0x8000;
        // SAFETY: takes numbers, and texts that end in NUL.
        unsafe {
            if libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWIPC) != 0 {
                return Err(last());
            }
            let none = std::ptr::null();
            let how = libc::MS_REC | libc::MS_PRIVATE;
            if libc::mount(none, c"/".as_ptr(), none, how, none.cast()) != 0 {
                return Err(last());
            }
            // `struct mount_attr`: what to put, what to take away, and two more.
            let change = [READ_ONLY, 0, 0, 0_u64];
            let done = libc::syscall(
                libc::SYS_mount_setattr,
                libc::AT_FDCWD,
                c"/".as_ptr(),
                EVERYWHERE,
                change.as_ptr(),
                size_of_val(&change),
            );
            if done != 0 {
                return Err(last());
            }
            for folder in &self.folders {
                let how = libc::MS_NOSUID | libc::MS_NODEV;
                let kind = c"tmpfs".as_ptr();
                let with = c"mode=1777".as_ptr().cast();
                if libc::mount(kind, folder.as_ptr(), kind, how, with) != 0
                    && last().raw_os_error() != Some(libc::ENOENT)
                {
                    return Err(last());
                }
            }
        }
        Ok(())
    }

    /// Once it is the user: nothing gives it those rights back.
    pub fn inner(&self) -> io::Result<()> {
        // SAFETY: the structures have the sizes that are said, and all outlives the calls.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(last());
            }
            // To give orders to devices, since the fifth. Signals and sockets without a file, since the sixth.
            let known = if self.version >= 5 {
                CHANGES
            } else {
                CHANGES & !(1 << 15)
            };
            let rules = Rules {
                files: known,
                network: 0,
                scoped: if self.version >= 6 { 3 } else { 0 },
            };
            let size = if self.version >= 6 { 24_usize } else { 8 };
            let set = libc::syscall(libc::SYS_landlock_create_ruleset, &raw const rules, size, 0);
            if set < 0 {
                return Err(last());
            }
            let set = set as libc::c_int;
            let folders = self.folders.iter().map(|f| f.as_c_str());
            for (path, is_folder) in folders
                .map(|f| (f, true))
                .chain(PLAIN.iter().map(|&p| (p, p == c"/dev/pts")))
                .chain(self.devices.iter().map(|d| (d.as_c_str(), false)))
            {
                let at = libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
                if at < 0 {
                    continue;
                }
                // Only these are for what is not a folder.
                const OF_FILES: u64 = 1 << 1 | 1 << 14 | 1 << 15;
                let beneath = Beneath {
                    allowed: if is_folder { known } else { known & OF_FILES },
                    at,
                };
                const UNDER_A_PATH: libc::c_int = 1;
                let rule = &raw const beneath;
                let done = libc::syscall(libc::SYS_landlock_add_rule, set, UNDER_A_PATH, rule, 0);
                libc::close(at);
                if done != 0 {
                    return Err(last());
                }
            }
            if libc::syscall(libc::SYS_landlock_restrict_self, set, 0) != 0 {
                return Err(last());
            }
            libc::close(set);
            let program = libc::sock_fprog {
                len: self.filter.len() as u16,
                filter: self.filter.as_ptr().cast_mut(),
            };
            let filter = libc::PR_SET_SECCOMP;
            if libc::prctl(filter, libc::SECCOMP_MODE_FILTER, &raw const program, 0, 0) != 0 {
                return Err(last());
            }
        }
        Ok(())
    }
}
