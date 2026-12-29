//! System calls that most programs can do without, but not all.

use crate::Answer;
use crate::calls::{Call, Structure, clock_time, only};
use crate::errno::Errno;
use crate::files::{self, CLOSE_ON_EXEC, READ_WRITE, What};
use crate::memory::PAGE;
use crate::pipe::{Common, Pipe, key};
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
        } else if path.starts_with("/sys") {
            0x6265_6572
        } else {
            // overlayfs
            0x794c_7630
        };
        let blocks = match self.tree.shared_size {
            Some(size) if kind == 0x0102_1994 => size.div_ceil(PAGE),
            _ => 1_u64 << 28,
        };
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
        if place.is_some_and(|at| at > i64::MAX as u64) {
            return Err(Errno::INVAL);
        }
        if let Ok(id) = self.files.node(to) {
            self.tree.ready_to_write(id)?;
        }
        let start = self.files.place(self.tree, from, 1)?;
        // Only what is left, as this is done with all the others waiting.
        let most = match self.files.what(from)? {
            What::Node(id) => match &self.tree.node(id).kind {
                Kind::File(contents) => contents.size().saturating_sub(place.unwrap_or(start)),
                _ => count,
            },
            What::Text(..) | What::Memory(_) => count,
            // Linux wants something where it can go back. Programs then copy by themselves.
            _ => return Err(Errno::INVAL),
        };
        let mut buffer = vec![0; count.min(most).min(256 << 10) as usize];
        let size = self.files.read(self.tree, from, &mut buffer, place)?;
        let bytes = &buffer[..size as usize];
        let sent = if matches!(self.files.what(to)?, What::Socket(_)) {
            let sent = self.send_bytes(to, bytes);
            self.part_of(sent)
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

    /// For calls that can go on by themselves with what has not been written: only the part that
    /// has.
    fn part_of(&mut self, sent: Answer) -> Answer {
        match (sent, self.written.take()) {
            (Err(Errno::WAIT), part) if part > 0 => {
                self.files.waits.keys.clear();
                Ok(part)
            }
            (sent, _) => sent,
        }
    }

    /// Moves bytes from or to a pipe. Not from a socket: programs then copy by themselves.
    fn splice(&mut self, a: [u64; 6]) -> Answer {
        const DO_NOT_WAIT: u64 = 2;
        let (from, to) = (self.files.what(a[0])?, self.files.what(a[2])?);
        // Opened to read, and to write.
        let can = [
            self.files.flags(a[0])? & 3 != 1,
            self.files.flags(a[2])? & 3 != 0,
        ];
        if can.contains(&false) {
            return Err(Errno::BADF);
        }
        let waits = |p: &Self, number: u64| {
            let flags = p.files.flags(number)?;
            Ok::<_, Errno>(a[5] & DO_NOT_WAIT == 0 && flags & files::NO_WAIT == 0)
        };
        let later = |p: &mut Self, number: u64, pipe: &Common<Pipe>| {
            if !waits(p, number)? {
                return Err(Errno::AGAIN);
            }
            p.files.waits.keys.push(key(pipe));
            Err(Errno::WAIT)
        };
        let place = |p: &Self, at: u64, is_node: bool| match at {
            0 => Ok(None),
            _ if !is_node => Err(Errno::SPIPE),
            at => p.memory.number(at).map(Some),
        };
        let mut offsets = [
            place(self, a[1], matches!(from, What::Node(_)))?,
            place(self, a[3], matches!(to, What::Node(_)))?,
        ];
        let mut size = (a[4] as usize).min(256 << 10);
        if size == 0 {
            return Ok(0);
        }
        match (&from, &to) {
            (_, What::Writer(pipe) | What::Both(pipe)) => {
                let p = pipe.borrow();
                if p.readers == 0 {
                    return Err(Errno::PIPE);
                }
                if !p.can_write() {
                    drop(p);
                    return later(self, a[2], pipe);
                }
                size = p.room(size);
            }
            (What::Reader(_) | What::Both(_), What::Node(id)) => {
                if self.files.flags(a[2])? & files::APPEND != 0 {
                    return Err(Errno::INVAL);
                }
                self.tree.ready_to_write(*id)?;
            }
            (What::Reader(_) | What::Both(_), What::Socket(_)) => {}
            _ => return Err(Errno::INVAL),
        }
        let mut buffer = vec![0; size];
        let start = match &from {
            What::Reader(pipe) | What::Both(pipe) => {
                let taken = pipe.borrow_mut().take(&mut buffer, true);
                match taken {
                    Ok(taken) => buffer.truncate(taken.size),
                    Err(Errno::WAIT) => return later(self, a[0], pipe),
                    Err(error) => return Err(error),
                }
                0
            }
            What::Node(id) => {
                if matches!(self.tree.node(*id).kind, Kind::Directory(..)) {
                    return Err(Errno::INVAL);
                }
                let start = self.files.place(self.tree, a[0], 1)?;
                let size = self.files.read(self.tree, a[0], &mut buffer, offsets[0])?;
                buffer.truncate(size as usize);
                start
            }
            _ => return Err(Errno::INVAL),
        };
        if buffer.is_empty() {
            return Ok(0);
        }
        let sent = if matches!(to, What::Socket(_)) {
            let sent = self.send_bytes(a[2], &buffer);
            self.part_of(sent)
        } else {
            self.files.write(self.tree, a[2], &buffer, offsets[1])
        };
        // What has not gone is still there.
        let gone = *sent.as_ref().unwrap_or(&0);
        if let What::Reader(pipe) | What::Both(pipe) = &from {
            let taken = pipe
                .borrow_mut()
                .take(&mut buffer[..gone as usize], false)?;
            if taken.was_full {
                self.files.wakes.push(key(pipe));
            }
        } else if offsets[0].is_none() {
            self.files.go_to(a[0], start + gone)?;
        }
        for (offset, at) in offsets.iter_mut().zip([a[1], a[3]]) {
            if let Some(offset) = offset {
                self.memory.put(at, &(*offset + gone).to_le_bytes())?;
            }
        }
        sent
    }

    /// Copies what a pipe has to another one, and leaves it there too.
    fn tee(&mut self, a: [u64; 6]) -> Answer {
        const DO_NOT_WAIT: u64 = 2;
        let (What::Reader(from) | What::Both(from)) = self.files.what(a[0])? else {
            return Err(Errno::INVAL);
        };
        let (What::Writer(to) | What::Both(to)) = self.files.what(a[1])? else {
            return Err(Errno::INVAL);
        };
        if std::rc::Rc::ptr_eq(&from, &to) || a[3] > 0xf {
            return Err(Errno::INVAL);
        }
        if a[2] == 0 {
            return Ok(0);
        }
        if to.borrow().readers == 0 {
            return Err(Errno::PIPE);
        }
        let is_full = !to.borrow().can_write();
        let mut buffer = vec![0; to.borrow().room((a[2] as usize).min(crate::pipe::SIZE))];
        let taken = match is_full {
            true => Err(Errno::WAIT),
            false => from.borrow_mut().take(&mut buffer, true),
        };
        let size = match taken {
            Ok(taken) => taken.size,
            Err(Errno::WAIT) if a[3] & DO_NOT_WAIT != 0 => return Err(Errno::AGAIN),
            Err(error) => {
                self.files
                    .waits
                    .keys
                    .push(key(if is_full { &to } else { &from }));
                return Err(error);
            }
        };
        if size > 0 {
            let none = crate::pipe::Address::None;
            to.borrow_mut().give(&buffer[..size], none, Vec::new())?;
            self.files.wakes.push(key(&to));
        }
        Ok(size as u64)
    }

    /// `vmsplice`: from memory to a pipe, or the other way.
    fn splice_memory(&mut self, a: [u64; 6]) -> Answer {
        const DO_NOT_WAIT: u64 = 2;
        if a[3] > 0xf {
            return Err(Errno::INVAL);
        }
        match self.files.what(a[0])? {
            What::Writer(pipe) => {
                if a[2] == 0 {
                    return Ok(0);
                }
                if a[2] > 1024 {
                    return Err(Errno::INVAL);
                }
                if pipe.borrow().readers == 0 {
                    return Err(Errno::PIPE);
                }
                if !pipe.borrow().can_write() {
                    if a[3] & DO_NOT_WAIT != 0 {
                        return Err(Errno::AGAIN);
                    }
                    self.files.waits.keys.push(key(&pipe));
                    return Err(Errno::WAIT);
                }
                // Only what fits, without waiting for more room.
                let room = pipe.borrow().room(crate::pipe::SIZE);
                let mut bytes = Vec::new();
                for at in (0..a[2]).map(|i| a[1] + i * 16) {
                    let (start, size) = (self.memory.number(at)?, self.memory.number(at + 8)?);
                    let size = size.min((room - bytes.len()) as u64);
                    bytes.extend_from_slice(self.memory.read(start, size)?);
                }
                if !bytes.is_empty() {
                    let none = crate::pipe::Address::None;
                    pipe.borrow_mut().give(&bytes, none, Vec::new())?;
                    self.files.wakes.push(key(&pipe));
                }
                Ok(bytes.len() as u64)
            }
            What::Reader(pipe) => {
                if a[3] & DO_NOT_WAIT != 0 && !pipe.borrow().can_read() {
                    return Err(Errno::AGAIN);
                }
                self.serve(19, a)
            }
            _ => Err(Errno::BADF),
        }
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
        let id = self.files.node(number).map_err(|e| match e {
            Errno::INVAL => Errno::SPIPE,
            other => other,
        })?;
        if self.files.flags(number)? & 3 == 0 {
            return Err(Errno::BADF);
        }
        if start > i64::MAX as u64 || size > i64::MAX as u64 || size == 0 {
            return Err(Errno::INVAL);
        }
        if mode & !KEEP_SIZE & !PUNCH & !ZERO != 0 || mode & PUNCH != 0 && mode != PUNCH | KEEP_SIZE
        {
            return Err(Errno::OPNOTSUPP);
        }
        let end = start.checked_add(size).filter(|&e| e <= i64::MAX as u64);
        let end = end.ok_or(Errno::FBIG)?;
        let Kind::File(contents) = &self.tree.node(id).kind else {
            return Err(Errno::NODEV);
        };
        let old = contents.size();
        if mode & (PUNCH | ZERO) != 0 && start < old {
            let zeros = vec![0; (end.min(old) - start) as usize];
            self.files.write(self.tree, number, &zeros, Some(start))?;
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
        let times = match (number, at) {
            (_, 0) => [now(); 2],
            (132, at) => [
                (self.memory.number(at)?.cast_signed(), 0),
                (self.memory.number(at + 8)?.cast_signed(), 0),
            ],
            (_, at) => {
                let time = |at| match self.memory.number(at + 8)? {
                    micro if micro >= 1_000_000 => Err(Errno::INVAL),
                    micro => Ok((self.memory.number(at)?.cast_signed(), micro as u32 * 1000)),
                };
                [time(at)?, time(at + 16)?]
            }
        };
        self.set_times_of(id, times.map(Some))
    }

    /// The system calls of this file. `None` if it is another one.
    pub fn more(&mut self, number: u64, a: [u64; 6]) -> Option<Answer> {
        Some(match number {
            // close_range
            436 if a[2] & !6 != 0 => Err(Errno::INVAL),
            436 => self
                .files
                .close_range(self.tree, a[0], a[1], a[2] & 4 != 0)
                .map(|()| 0),
            137 => self
                .find(files::HERE, a[0], true)
                .and_then(|id| self.room(Some(id), a[1])),
            138 => {
                let id = self.files.node_there(a[0]).ok();
                self.files
                    .what_there(a[0])
                    .and_then(|_| self.room(id, a[1]))
            }
            // sync, syncfs, msync
            26 if !a[0].is_multiple_of(PAGE) || a[2] > 7 || a[2] & 5 == 5 => Err(Errno::INVAL),
            26 => {
                let end = a[0].checked_add(a[1].next_multiple_of(PAGE));
                let range = a[0]..end.unwrap_or(u64::MAX);
                self.memory
                    .is_all(&range)
                    .and_then(|_| self.tree.sync_all())
            }
            306 => match self.files.what(a[0]) {
                Ok(_) => self.tree.sync_all(),
                Err(error) => Err(error),
            },
            162 => self.tree.sync_all(),
            // sync_file_range, readahead, fadvise64: Windows reads and writes when it wants.
            277 | 187 | 221 => self.files.what(a[0]).and_then(|what| {
                let kind = match what {
                    What::Node(id) | What::Text(id, _) => Some(&self.tree.node(id).kind),
                    _ => None,
                };
                let is_node = kind.is_some_and(|k| !matches!(k, Kind::Device(_)));
                let is_directory = matches!(kind, Some(Kind::Directory(..)));
                match number {
                    187 if is_directory => Err(Errno::INVAL),
                    187 if self.files.flags(a[0])? & 3 == 1 => Err(Errno::BADF),
                    187 if !is_node => Err(Errno::INVAL),
                    _ if !is_node => Err(Errno::SPIPE),
                    277 if a[3] > 7 || (a[1] | a[2]) >> 63 != 0 => Err(Errno::INVAL),
                    221 if a[3] > 5 => Err(Errno::INVAL),
                    _ => Ok(0),
                }
            }),
            // cachestat: all of a file is in memory, or as good as there.
            451 => self.files.what(a[0]).and_then(|what| {
                let (What::Node(id) | What::Text(id, _)) = what else {
                    return Err(Errno::OPNOTSUPP);
                };
                if a[3] != 0 {
                    return Err(Errno::INVAL);
                }
                let (from, count) = (self.memory.number(a[1])?, self.memory.number(a[1] + 8)?);
                let size = match &self.tree.node(id).kind {
                    Kind::File(contents) => contents.size(),
                    _ => 0,
                };
                let end = match count {
                    0 => size,
                    _ => size.min(from.saturating_add(count)),
                };
                let there = if from < end {
                    end.div_ceil(4096) - from / 4096
                } else {
                    0
                };
                let mut out = [0; 40];
                out[..8].copy_from_slice(&there.to_le_bytes());
                self.memory.put(a[2], &out).map(|()| 0)
            }),
            // personality
            135 => {
                let old = self.user.likes;
                if a[0] as u32 != u32::MAX {
                    self.user.likes = a[0] as u32;
                }
                Ok(old.into())
            }
            // ioprio_set, ioprio_get
            251 | 252 if !(1..=3).contains(&a[0]) => Err(Errno::INVAL),
            251 => match (a[2] >> 13 & 7, a[2] & 0x1fff) {
                (0, 1..) | (2, 8..) | (4.., _) => Err(Errno::INVAL),
                (1, _) => Err(Errno::PERM),
                _ => {
                    self.user.disk = a[2] as u32;
                    Ok(0)
                }
            },
            // The one of a process that has not said: in the middle of the usual ones.
            252 if self.user.disk == 0 => Ok(2 << 13 | 4),
            252 => Ok(self.user.disk.into()),
            // mincore: all there
            27 if !a[0].is_multiple_of(PAGE) => Err(Errno::INVAL),
            27 => {
                let pages = a[1].div_ceil(PAGE);
                let end = a[0].checked_add(pages.saturating_mul(PAGE));
                self.memory
                    .is_all(&(a[0]..end.unwrap_or(u64::MAX)))
                    .and_then(|_| self.memory.put(a[2], &vec![1; pages as usize]).map(|()| 0))
            }
            40 => self.send_file(a[0], a[1], a[2], a[3]),
            326 => self.copy_range(a),
            275 => self.splice(a),
            276 => self.tee(a),
            278 => self.splice_memory(a),
            285 => self.allocate(a[0], a[1], a[2], a[3]),
            // preadv, pwritev, and the second ones
            327 | 328 if a[5] & !0x7f != 0 => Err(Errno::OPNOTSUPP),
            295 | 296 if a[3] > i64::MAX as u64 => Err(Errno::INVAL),
            295 | 296 | 327 | 328 => {
                let mut at = (a[3] != u64::MAX).then_some(a[3]);
                let reads = matches!(number, 295 | 327);
                let what = match self.files.what(a[0]) {
                    Ok(what) => what,
                    Err(error) => return Some(Err(error)),
                };
                if at.is_some() && !matches!(what, What::Node(_) | What::Text(..)) {
                    return Some(Err(Errno::SPIPE));
                }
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
            188..=199 => {
                let found = match number {
                    190 | 193 | 196 | 199 => self.files.what(a[0]).map(drop),
                    189 | 192 | 195 | 198 => self.find(files::HERE, a[0], false).map(drop),
                    _ => self.find(files::HERE, a[0], true).map(drop),
                };
                found.and(match number {
                    191..=193 => Err(Errno::NODATA),
                    194..=196 => Ok(0),
                    _ => Err(Errno::OPNOTSUPP),
                })
            }
            // memfd_create
            319 => {
                let name = self.memory.long_text(a[0]);
                if let Err(error) = only(a[1], 0x1f).and(name.map(drop)) {
                    return Some(Err(error));
                }
                let close = if a[1] & 1 != 0 { CLOSE_ON_EXEC } else { 0 };
                let made = self.unnamed(READ_WRITE | close, 0o777);
                // Without `MFD_ALLOW_SEALING`, nothing can be sealed.
                if let Ok(id) = made.and_then(|number| self.files.node(number)) {
                    self.tree.node_mut(id).seals = u32::from(a[1] & 2 == 0) * files::SEALS;
                }
                made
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
            160 => self.limits(a[0], a[1], 0),
            // membarrier: what it can do, being registered, and doing it
            324 if a[1] != 0 => Err(Errno::INVAL),
            324 => match a[0] {
                0 => Ok(1 | 2 | 8 | 16 | 32 | 64),
                2 | 16 | 64 | 4 => Ok(0),
                1 | 8 | 32 => {
                    crate::facts::settle_writes();
                    Ok(0)
                }
                _ => Err(Errno::INVAL),
            },
            // pivot_root, unshare, setns, ptrace, reboot, sethostname,
            // setdomainname, swapon, swapoff, clock_settime, settimeofday, bpf
            165 => self.mount(a),
            166 => self.unmount(a),
            // sethostname
            170 if self.may_mount().is_ok() => {
                let name = self.memory.read(a[0], a[1].min(64));
                name.map(|name| {
                    self.net.name = String::from_utf8_lossy(name).into_owned();
                    0
                })
            }
            155 | 272 | 308 | 101 | 169 | 170 | 171 | 167 | 168 | 227 | 164 | 321 => {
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
            314 if a[1] == 0 || a[2] != 0 => Err(Errno::INVAL),
            314 => self.memory.number(a[1]).and_then(|start| {
                matches!(start >> 32, 0 | 3 | 5)
                    .then_some(0)
                    .ok_or(Errno::PERM)
            }),
            // sched_getattr
            315 if a[1] == 0 || a[3] != 0 => Err(Errno::INVAL),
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
            127 if a[1] > 8 => Err(Errno::INVAL),
            127 => {
                let pending = self.signals.pending(self.mask) & self.mask.blocked;
                self.memory.put(a[0], &pending.to_le_bytes()).map(|()| 0)
            }
            _ => return None,
        })
    }
}
