//! System calls that most programs can do without, but not all.

use windows_sys::Win32::System::Threading::FlushProcessWriteBuffers;

use crate::Answer;
use crate::calls::{Call, Structure, clock_time};
use crate::errno::Errno;
use crate::files::{self, CLOSE_ON_EXEC, READ_WRITE, What};
use crate::memory::PAGE;
use crate::tree::{Id, Kind, Node, now};

impl Call<'_> {
    /// `statfs`: enough room, whatever it is.
    fn room(&mut self, id: Option<Id>, to: u64) -> Answer {
        let path = id.map_or(String::new(), |id| self.tree.path_of(id));
        let kind: u64 = if path.starts_with("/proc") {
            0x9fa0
        } else if path.starts_with("/dev/shm") {
            0x0102_1994
        } else if path.starts_with("/sys/fs/cgroup") {
            0x6367_7270
        } else {
            // overlayfs
            0x794c_7630
        };
        let blocks = 1_u64 << 28;
        let out = Structure::default().u64(kind).u64(PAGE).u64(blocks);
        let out = out
            .u64(blocks / 2)
            .u64(blocks / 2)
            .u64(1 << 26)
            .u64(1 << 25);
        let out = out.u64(0).u64(255).u64(PAGE).u64(0x20);
        self.memory.put(to, &out.zeros(120).0).map(|()| 0)
    }

    /// Moves bytes from a file to anything, without the program seeing them.
    fn send_file(&mut self, to: u64, from: u64, at: u64, count: u64) -> Answer {
        let mut place = match at {
            0 => None,
            at => Some(self.memory.number(at)?),
        };
        if let Ok(id) = self.files.node(to) {
            self.tree.ready_to_write(id)?;
        }
        let start = self.files.place(self.tree, from, 1)?;
        let mut buffer = vec![0; (count as usize).min(256 << 10)];
        let size = self.files.read(self.tree, from, &mut buffer, place)?;
        let bytes = &buffer[..size as usize];
        let sent = if matches!(self.files.what(to)?, What::Socket(_)) {
            self.send_bytes(to, bytes)
        } else {
            self.files.write(self.tree, to, bytes, None)
        };
        let sent = match sent {
            Ok(sent) => sent,
            Err(error) => {
                // As if nothing had been read.
                if place.is_none() {
                    self.files.go_to(from, start)?;
                }
                return Err(error);
            }
        };
        match &mut place {
            Some(place) => self.memory.put(at, &(*place + sent).to_le_bytes())?,
            None => self.files.go_to(from, start + sent)?,
        }
        Ok(sent)
    }

    fn copy_range(&mut self, a: [u64; 6]) -> Answer {
        let get = |at| match at {
            0 => Ok(None),
            at => self.memory.number(at).map(Some),
        };
        let (from, to) = (get(a[1])?, get(a[3])?);
        // For nothing to stop it when it has already read.
        self.tree.ready_to_write(self.files.node(a[2])?)?;
        let mut buffer = vec![0; (a[4] as usize).min(4 << 20)];
        let size = self.files.read(self.tree, a[0], &mut buffer, from)?;
        self.files
            .write(self.tree, a[2], &buffer[..size as usize], to)?;
        for (at, place) in [(a[1], from), (a[3], to)] {
            if let Some(place) = place {
                self.memory.put(at, &(place + size).to_le_bytes())?;
            }
        }
        Ok(size)
    }

    fn allocate(&mut self, number: u64, mode: u64, start: u64, size: u64) -> Answer {
        const KEEP_SIZE: u64 = 1;
        const PUNCH: u64 = 2;
        const ZERO: u64 = 0x10;
        let id = self.files.node(number)?;
        let end = start.checked_add(size).ok_or(Errno::FBIG)?;
        let Kind::File(contents) = &self.tree.node(id).kind else {
            return Err(Errno::NODEV);
        };
        let old = contents.size();
        if mode & (PUNCH | ZERO) != 0 && start < old {
            let zeros = vec![0; (end.min(old) - start) as usize];
            self.files.write(self.tree, number, &zeros, Some(start))?;
        } else if mode & !KEEP_SIZE & !PUNCH & !ZERO != 0 {
            return Err(Errno::OPNOTSUPP);
        }
        if mode & KEEP_SIZE == 0 && end > old {
            files::resize(self.tree, id, end)?;
        }
        Ok(0)
    }

    /// A file with no name.
    pub fn unnamed(&mut self, flags: u32, mode: u32) -> Answer {
        let node = Node::new(Kind::File(Vec::new().into()), mode);
        let id = self.tree.add_unnamed(node);
        self.tree.hold(id);
        self.files
            .add(What::Node(id), flags & !CLOSE_ON_EXEC, flags)
    }

    fn set_times(&mut self, number: u64, a: [u64; 6]) -> Answer {
        let (id, at) = match number {
            261 => (self.find(a[0], a[1], true)?, a[2]),
            _ => (self.find(files::HERE, a[0], true)?, a[1]),
        };
        let time = match (number, at) {
            (_, 0) => now(),
            (132, at) => (self.memory.number(at + 8)?.cast_signed(), 0),
            (_, at) => {
                let micro = self.memory.number(at + 24)? as u32;
                (self.memory.number(at + 16)?.cast_signed(), micro * 1000)
            }
        };
        self.tree.may_change(id)?;
        self.tree.node_mut(id).changed = time;
        self.tree.restyled(id);
        self.tree.tell(id, crate::notify::ATTRIBUTES);
        Ok(0)
    }

    /// The system calls of this file. `None` if it is another one.
    pub fn more(&mut self, number: u64, a: [u64; 6]) -> Option<Answer> {
        Some(match number {
            // close_range
            436 => self
                .files
                .close_range(self.tree, a[0], a[1], a[2] & 4 != 0)
                .map(|()| 0),
            137 => self
                .find(files::HERE, a[0], true)
                .and_then(|id| self.room(Some(id), a[1])),
            138 => {
                let id = self.files.node(a[0]).ok();
                self.files.what(a[0]).and_then(|_| self.room(id, a[1]))
            }
            // sync, syncfs, msync
            162 | 306 | 26 => self.tree.sync_all(),
            // sync_file_range, readahead, personality, io_priority
            277 | 187 | 135 | 251 | 252 => Ok(0),
            // mincore: all there
            27 => {
                let pages = a[1].div_ceil(PAGE);
                if self.memory.allows(a[0], 1, false) {
                    self.memory.put(a[2], &vec![1; pages as usize]).map(|()| 0)
                } else {
                    Err(Errno::NOMEM)
                }
            }
            40 => self.send_file(a[0], a[1], a[2], a[3]),
            326 => self.copy_range(a),
            285 => self.allocate(a[0], a[1], a[2], a[3]),
            // preadv, pwritev, and the second ones
            295 | 296 | 327 | 328 => {
                let mut at = (a[3] != u64::MAX).then_some(a[3]);
                let reads = matches!(number, 295 | 327);
                if reads && let Err(error) = self.ready_for(a[0], a[1], a[2], at) {
                    return Some(Err(error));
                }
                self.vector(a[1], a[2], |p, address, size| {
                    let done = if reads {
                        p.read(a[0], address, size, at)
                    } else {
                        p.write(a[0], address, size, at)
                    }?;
                    if let Some(at) = &mut at {
                        *at += done;
                    }
                    Ok(done)
                })
            }
            // Extended attributes: there are none.
            188..=190 | 197..=199 => Err(Errno::OPNOTSUPP),
            191..=193 => Err(Errno::NODATA),
            194..=196 => Ok(0),
            // memfd_create
            319 => {
                let close = if a[1] & 1 != 0 { CLOSE_ON_EXEC } else { 0 };
                self.unnamed(READ_WRITE | close, 0o777)
            }
            132 | 235 | 261 => self.set_times(number, a),
            // clock_getres
            229 => clock_time(a[0]).and_then(|_| {
                if a[1] == 0 {
                    return Ok(0);
                }
                let time = Structure::default().u64(0).u64(1);
                self.memory.put(a[1], &time.0).map(|()| 0)
            }),
            // setrlimit
            160 => Ok(0),
            // membarrier: what it can do, being registered, and doing it
            324 => match a[0] {
                0 => Ok(1 | 2 | 8 | 16 | 32 | 64),
                2 | 16 | 64 | 4 => Ok(0),
                1 | 8 | 32 => {
                    // SAFETY: takes no arguments.
                    unsafe { FlushProcessWriteBuffers() };
                    Ok(0)
                }
                _ => Err(Errno::INVAL),
            },
            // mount, umount2, pivot_root, unshare, setns, ptrace, reboot, sethostname,
            // setdomainname, swapon, swapoff, clock_settime, settimeofday, bpf
            165 | 166 | 155 | 272 | 308 | 101 | 169 | 170 | 171 | 167 | 168 | 227 | 164 | 321 => {
                Err(Errno::PERM)
            }
            // syslog, vhangup, adjtimex, acct, iopl, ioperm, create_module and its family,
            // quotactl, kexec_load, add_key, request_key, keyctl, fanotify_init, fanotify_mark,
            // open_by_handle_at, clock_adjtime, finit_module, kexec_file_load, userfaultfd,
            // and to mount in the new way. Docker does not let them either.
            103
            | 153
            | 159
            | 163
            | 172
            | 173..=176
            | 179
            | 246
            | 248..=250
            | 300
            | 301
            | 304
            | 305
            | 313
            | 320
            | 323
            | 428..=433
            | 442 => Err(Errno::PERM),
            // name_to_handle_at: files have none.
            303 => Err(Errno::OPNOTSUPP),
            // sched_rr_get_interval
            148 => {
                let time = Structure::default().time((0, 4_000_000));
                self.memory.put(a[1], &time.0).map(|()| 0)
            }
            // sched_setattr: any that does not go before the others.
            314 => self.memory.number(a[1]).and_then(|start| {
                matches!(start >> 32, 0 | 3 | 5)
                    .then_some(0)
                    .ok_or(Errno::PERM)
            }),
            // sched_getattr
            315 => {
                let size = (a[2] as usize).min(56);
                if size < 48 {
                    return Some(Err(Errno::INVAL));
                }
                let out = Structure::default().u32(size as u32).zeros(size);
                self.memory.put(a[1], &out.0).map(|()| 0)
            }
            // pkey_mprotect with no key, pkey_alloc, pkey_free
            329 if a[3] == u64::MAX => self.serve(10, a),
            329 | 331 => Err(Errno::INVAL),
            330 => Err(Errno::NOSPC),
            // perf_event_open, and io_uring: programs do without
            298 => Err(Errno::ACCES),
            // rt_sigpending
            127 => {
                let pending = self.signals.pending(self.mask) & self.mask.blocked;
                self.memory.put(a[0], &pending.to_le_bytes()).map(|()| 0)
            }
            _ => return None,
        })
    }
}
