//! What a program says through a library that encrypts, before it does, and what it gets, once it is not.
//!
//! Two small programs run in the kernel each time that one of those functions starts and ends. They
//! only copy what it was given. For that the kernel changes the first byte of the function in the memory of all
//! that use the library, so it is only done if it is asked for.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

use object::{Object, ObjectSegment, ObjectSymbol};

/// How a function is told what to say and how much of it has been said.
#[derive(Clone, Copy, PartialEq, Debug)]
enum How {
    /// It gives how many bytes.
    Gives,
    /// It gives one if all went well, and writes how many where its fourth argument says.
    Writes,
    /// It ends the conversation.
    Ends,
}

/// The functions, and whether what they have is said by the program. The first argument is always the
/// conversation, and the second one the bytes.
const FUNCTIONS: [(&str, bool, How); 10] = [
    // Of OpenSSL, and those that look like it.
    ("SSL_write", true, How::Gives),
    ("SSL_read", false, How::Gives),
    ("SSL_write_ex", true, How::Writes),
    ("SSL_read_ex", false, How::Writes),
    ("SSL_free", true, How::Ends),
    // Of GnuTLS.
    ("gnutls_record_send", true, How::Gives),
    ("gnutls_record_send2", true, How::Gives),
    ("gnutls_record_recv", false, How::Gives),
    ("gnutls_record_recv_seq", false, How::Gives),
    ("gnutls_deinit", true, How::Ends),
];

/// Where the libraries of the computer are.
const FOLDERS: [&str; 8] = [
    "/usr/lib/x86_64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
    "/usr/lib64",
    "/usr/lib",
    "/lib/x86_64-linux-gnu",
    "/lib/aarch64-linux-gnu",
    "/lib64",
    "/usr/local/lib",
];

/// How much is copied at once, and how many times: 256 KB of each call.
const PIECE: i32 = 16 << 10;
const PIECES: i32 = 16;
/// The head of each piece: who, which conversation, how many bytes there were in all, where this one starts and
/// how it goes.
const HEAD: i32 = 40;
/// The memory for what has not been read yet.
const ROOM: usize = 64 << 20;

/// Where the arguments of a function and what it gives are among the registers.
#[cfg(target_arch = "x86_64")]
mod at {
    pub const FIRST: i16 = 112;
    pub const SECOND: i16 = 104;
    pub const FOURTH: i16 = 88;
    pub const GIVEN: i16 = 80;
}
#[cfg(target_arch = "aarch64")]
mod at {
    pub const FIRST: i16 = 0;
    pub const SECOND: i16 = 8;
    pub const FOURTH: i16 = 24;
    pub const GIVEN: i16 = 0;
}

/// Writes a program for the kernel (eBPF).
#[derive(Default)]
struct Writer {
    words: Vec<u64>,
    /// The jumps that go to the end.
    outs: Vec<usize>,
}

/// What it can be asked for, by its number.
mod ask {
    pub const FIND: i32 = 1;
    pub const PUT: i32 = 2;
    pub const TAKE_AWAY: i32 = 3;
    pub const WHO: i32 = 14;
    pub const IS_IN_GROUP: i32 = 37;
    pub const COPY: i32 = 112;
    pub const TELL: i32 = 130;
}

impl Writer {
    fn put(&mut self, code: u8, to: u8, from: u8, far: i16, number: i32) {
        self.words.push(
            u64::from(code)
                | u64::from(to | from << 4) << 8
                | u64::from(far.cast_unsigned()) << 16
                | u64::from(number.cast_unsigned()) << 32,
        );
    }

    fn set(&mut self, to: u8, number: i32) {
        self.put(0xb7, to, 0, 0, number);
    }

    fn copy(&mut self, to: u8, from: u8) {
        self.put(0xbf, to, from, 0, 0);
    }

    fn add(&mut self, to: u8, number: i32) {
        self.put(0x07, to, 0, 0, number);
    }

    fn load(&mut self, to: u8, from: u8, far: i16) {
        self.put(0x79, to, from, far, 0);
    }

    fn store(&mut self, to: u8, far: i16, from: u8) {
        self.put(0x7b, to, from, far, 0);
    }

    fn map(&mut self, to: u8, map: &OwnedFd) {
        const IS_A_MAP: u8 = 1;
        self.put(0x18, to, IS_A_MAP, 0, map.as_raw_fd());
        self.words.push(0);
    }

    fn ask(&mut self, what: i32) {
        self.put(0x85, 0, 0, 0, what);
    }

    /// Goes to the end if a register compares so with a number.
    fn out_if(&mut self, code: u8, one: u8, number: i32) {
        self.outs.push(self.words.len());
        self.put(code, one, 0, 0, number);
    }

    /// Counts one more where the sixth register says, if what was just asked for could not be.
    fn count_if_failed(&mut self) {
        self.put(IS, 0, 0, 2, 0);
        self.set(1, 1);
        const ADD_ALL_AT_ONCE: u8 = 0xdb;
        self.put(ADD_ALL_AT_ONCE, 6, 1, 0, 0);
    }

    fn finish(mut self) -> Vec<u64> {
        let end = self.words.len();
        self.set(0, 0);
        self.put(0x95, 0, 0, 0, 0);
        for at in self.outs {
            let far = (end - at - 1) as u64;
            self.words[at] |= far << 16;
        }
        self.words
    }
}

/// Ways to compare.
const IS: u8 = 0x15;
const IS_NOT: u8 = 0x55;
/// With a sign.
const IS_AT_MOST: u8 = 0xd5;

/// What the programs share.
struct Maps {
    group: OwnedFd,
    /// What each thread was given.
    begun: OwnedFd,
    /// Where each processor puts a piece together.
    piece: OwnedFd,
    told: OwnedFd,
    /// How many pieces could not be read or told.
    lost: OwnedFd,
}

/// The end of the stack of a program.
const STACK: u8 = 10;

/// When a function starts: keeps what it was given.
fn starts(maps: &Maps) -> Vec<u64> {
    let mut w = Writer::default();
    w.copy(6, 1);
    is_ours(&mut w, maps);
    w.ask(ask::WHO);
    w.store(STACK, -8, 0);
    for (far, register) in [(-32, at::FIRST), (-24, at::SECOND), (-16, at::FOURTH)] {
        w.load(1, 6, register);
        w.store(STACK, far, 1);
    }
    w.map(1, &maps.begun);
    w.copy(2, STACK);
    w.add(2, -8);
    w.copy(3, STACK);
    w.add(3, -32);
    w.set(4, 0);
    w.ask(ask::PUT);
    w.finish()
}

fn is_ours(w: &mut Writer, maps: &Maps) {
    w.map(1, &maps.group);
    w.set(2, 0);
    w.ask(ask::IS_IN_GROUP);
    w.out_if(IS_NOT, 0, 1);
}

/// Finds where to put a piece together, in the eighth register.
fn room(w: &mut Writer, maps: &Maps) {
    w.set(1, 0);
    w.store(STACK, -56, 1);
    w.map(1, &maps.piece);
    w.copy(2, STACK);
    w.add(2, -56);
    w.ask(ask::FIND);
    w.out_if(IS, 0, 0);
    w.copy(8, 0);
}

/// When a conversation is over.
fn ends(maps: &Maps) -> Vec<u64> {
    let mut w = Writer::default();
    w.copy(6, 1);
    is_ours(&mut w, maps);
    room(&mut w, maps);
    w.ask(ask::WHO);
    w.store(8, 0, 0);
    w.load(1, 6, at::FIRST);
    w.store(8, 8, 1);
    w.set(1, 0);
    for far in [16, 24, 32] {
        w.store(8, far, 1);
    }
    w.map(1, &maps.told);
    w.copy(2, 8);
    w.set(3, HEAD);
    w.set(4, 0);
    w.ask(ask::TELL);
    w.finish()
}

/// When a function gives something back: tells what there is where it was said.
fn gives(maps: &Maps, goes: bool, how: How) -> Vec<u64> {
    let mut w = Writer::default();
    w.copy(6, 1);
    w.ask(ask::WHO);
    w.store(STACK, -8, 0);
    w.map(1, &maps.begun);
    w.copy(2, STACK);
    w.add(2, -8);
    w.ask(ask::FIND);
    w.out_if(IS, 0, 0);
    // The conversation, the bytes, and where it says how many.
    w.load(1, 0, 0);
    w.store(STACK, -48, 1);
    w.load(7, 0, 8);
    w.load(9, 0, 16);
    w.map(1, &maps.begun);
    w.copy(2, STACK);
    w.add(2, -8);
    w.ask(ask::TAKE_AWAY);
    w.load(1, 6, at::GIVEN);
    // Only the low half, with its sign.
    w.put(0x67, 1, 0, 0, 32);
    w.put(0xc7, 1, 0, 0, 32);
    w.out_if(IS_AT_MOST, 1, 0);
    if how == How::Writes {
        w.set(1, 0);
        w.store(STACK, -16, 1);
        w.copy(1, STACK);
        w.add(1, -16);
        w.set(2, 8);
        w.copy(3, 9);
        w.ask(ask::COPY);
        w.load(9, STACK, -16);
        w.out_if(IS_AT_MOST, 9, 0);
    } else {
        w.copy(9, 1);
    }
    room(&mut w, maps);
    // What was in the registers is not needed any more. The key is still in the stack.
    w.map(1, &maps.lost);
    w.copy(2, STACK);
    w.add(2, -56);
    w.ask(ask::FIND);
    w.out_if(IS, 0, 0);
    w.copy(6, 0);
    w.load(1, STACK, -8);
    w.store(8, 0, 1);
    w.load(1, STACK, -48);
    w.store(8, 8, 1);
    w.store(8, 16, 9);
    w.set(1, i32::from(goes));
    w.store(8, 32, 1);
    // How many are left, no more than a piece.
    let left = |w: &mut Writer, to: u8, start: i32| {
        const IS_MORE: u8 = 0x25;
        w.copy(to, 9);
        w.add(to, -start);
        w.out_if(IS_AT_MOST, to, 0);
        w.put(IS_MORE, to, 0, 1, PIECE);
        w.put(0x05, 0, 0, 1, 0);
        w.set(to, PIECE);
    };
    for i in 0..PIECES {
        let start = i * PIECE;
        w.set(1, start);
        w.store(8, 24, 1);
        left(&mut w, 2, start);
        w.copy(1, 8);
        w.add(1, HEAD);
        w.copy(3, 7);
        w.add(3, start);
        w.ask(ask::COPY);
        w.count_if_failed();
        left(&mut w, 3, start);
        w.add(3, HEAD);
        w.map(1, &maps.told);
        w.copy(2, 8);
        w.set(4, 0);
        w.ask(ask::TELL);
        w.count_if_failed();
    }
    w.finish()
}

/// Asks something of the part of the kernel that runs those programs.
fn bpf(what: libc::c_int, with: &mut [u32; 32]) -> io::Result<OwnedFd> {
    // SAFETY: the structure has the size that is said, and what it leads to outlives the call.
    let fd = unsafe { libc::syscall(libc::SYS_bpf, what, with.as_mut_ptr(), size_of_val(with)) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both of the things that are asked for give a new file.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

fn map(kind: u32, key: u32, value: u32, count: u32) -> io::Result<OwnedFd> {
    let mut with = [0; 32];
    with[..4].copy_from_slice(&[kind, key, value, count]);
    bpf(0, &mut with)
}

/// Puts an address in two of the numbers of a structure.
fn lead<T>(with: &mut [u32], to: *const T) {
    let at = to as u64;
    // Both computers where this runs start by the low half.
    with[0] = at as u32;
    with[1] = (at >> 32) as u32;
}

fn load(words: &[u64]) -> io::Result<OwnedFd> {
    const PROBE: u32 = 2;
    let license = c"GPL";
    let mut log = vec![0_u8; 1 << 16];
    let mut with = [0; 32];
    with[0] = PROBE;
    with[1] = words.len() as u32;
    lead(&mut with[2..], words.as_ptr());
    lead(&mut with[4..], license.as_ptr());
    let done = bpf(5, &mut with);
    if done.is_err() {
        // Again, to know why.
        with[6] = 1;
        with[7] = log.len() as u32;
        lead(&mut with[8..], log.as_mut_ptr());
        return bpf(5, &mut with).map_err(|e| {
            let text = String::from_utf8_lossy(&log);
            let text = text.trim_end_matches('\0').trim();
            let last = text.lines().rev().take(3).collect::<Vec<_>>().join("; ");
            io::Error::new(e.kind(), format!("{e} ({last})"))
        });
    }
    done
}

/// What has been told and not read yet, that the kernel writes and this reads.
struct Told {
    at: *mut u8,
}

impl Told {
    fn new(map: &OwnedFd) -> io::Result<Self> {
        let page = page();
        let fd = map.as_raw_fd();
        let (none, shared) = (ptr::null_mut(), libc::MAP_SHARED);
        // SAFETY: the kernel chooses the place of all of it. Only the first page can be written.
        unsafe {
            let size = 2 * page + 2 * ROOM;
            let at = libc::mmap(none, size, libc::PROT_READ, shared, fd, 0);
            if at == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            let it = Self { at: at.cast() };
            let both = libc::PROT_READ | libc::PROT_WRITE;
            if libc::mmap(at, page, both, shared | libc::MAP_FIXED, fd, 0) == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            Ok(it)
        }
    }

    fn take(&self, mut each: impl FnMut(&[u8])) {
        const IS_BEING_WRITTEN: u32 = 1 << 31;
        const IS_NOTHING: u32 = 1 << 30;
        let page = page();
        // SAFETY: that is how the kernel writes it: up to where it was read, up to where it is written, and
        // the bytes twice, one after another, so that none is cut.
        unsafe {
            let read = &*self.at.cast::<AtomicU64>();
            let written = &*self.at.add(page).cast::<AtomicU64>();
            let mut at = read.load(Ordering::Relaxed);
            while at < written.load(Ordering::Acquire) {
                let one = self.at.add(2 * page + (at as usize & (ROOM - 1)));
                let head = (*one.cast::<std::sync::atomic::AtomicU32>()).load(Ordering::Acquire);
                if head & IS_BEING_WRITTEN != 0 {
                    break;
                }
                let size = (head & !IS_NOTHING) as usize;
                if head & IS_NOTHING == 0 && size <= ROOM {
                    each(std::slice::from_raw_parts(one.add(8), size));
                }
                at += (size as u64 + 8).next_multiple_of(8);
                read.store(at, Ordering::Release);
            }
        }
    }
}

impl Drop for Told {
    fn drop(&mut self) {
        // SAFETY: mapped with this size.
        unsafe { libc::munmap(self.at.cast(), 2 * page() + 2 * ROOM) };
    }
}

fn page() -> usize {
    // SAFETY: takes a number.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

/// Something that was said: by whom, in which conversation, and whether the program said it. It is over if there is
/// nothing.
pub struct Said {
    pub process: u32,
    pub conversation: u64,
    pub goes: bool,
    pub bytes: Vec<u8>,
}

/// All that is needed to know what is said.
pub struct Plain {
    told: Told,
    begins: OwnedFd,
    ends: OwnedFd,
    /// The programs for when a function gives something, for each way and sense.
    gives: Vec<(bool, How, OwnedFd)>,
    looked: HashSet<PathBuf>,
    maps: Maps,
    _probes: Vec<OwnedFd>,
    /// How many bytes were not copied, as there were too many at once.
    pub cut: u64,
}

impl Plain {
    /// Listens to a group. Nothing is looked at yet.
    pub fn new(group: &File) -> io::Result<Self> {
        const HASH: u32 = 1;
        const ARRAY: u32 = 2;
        const OF_EACH_PROCESSOR: u32 = 6;
        const GROUPS: u32 = 8;
        const RING: u32 = 27;
        let maps = Maps {
            group: map(GROUPS, 4, 4, 1)?,
            begun: map(HASH, 8, 24, 10_000)?,
            piece: map(OF_EACH_PROCESSOR, 4, (HEAD + PIECE) as u32, 1)?,
            told: map(RING, 0, 0, ROOM as u32)?,
            lost: map(ARRAY, 4, 8, 1)?,
        };
        set(&maps.group, group)?;
        let begins = load(&starts(&maps))?;
        let over = load(&ends(&maps))?;
        let mut all = Vec::new();
        for how in [How::Gives, How::Writes] {
            for goes in [true, false] {
                all.push((goes, how, load(&gives(&maps, goes, how))?));
            }
        }
        let mut it = Self {
            told: Told::new(&maps.told)?,
            begins,
            ends: over,
            gives: all,
            looked: HashSet::new(),
            maps,
            _probes: Vec::new(),
            cut: 0,
        };
        for folder in FOLDERS {
            for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with("libssl.so") || name.starts_with("libgnutls.so") {
                    it.look(&entry.path());
                }
            }
        }
        Ok(it)
    }

    /// Whether a file that a program has in its memory may be such a library, by its name.
    pub fn is_likely(path: &str) -> bool {
        let name = path.rsplit('/').next().unwrap_or_default().to_lowercase();
        ["ssl", "tls"].iter().any(|part| name.contains(part))
    }

    /// Looks for the functions in a file, that may have them inside.
    pub fn look(&mut self, path: &Path) {
        const LARGEST: u64 = 512 << 20;
        let Ok(path) = path.canonicalize() else {
            return;
        };
        let size = path.metadata().map_or(0, |about| about.len());
        if !self.looked.insert(path.clone()) || size > LARGEST {
            return;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            return;
        };
        for (at, goes, how) in functions(&bytes) {
            // A file that says something that is not so has nothing there.
            let _ = self.probe(&path, at, goes, how);
        }
    }

    fn probe(&mut self, path: &Path, at: u64, goes: bool, how: How) -> io::Result<()> {
        if how == How::Ends {
            let one = attach(path, at, false, &self.ends)?;
            self._probes.push(one);
            return Ok(());
        }
        let program = self.gives.iter().find(|(g, h, _)| (*g, *h) == (goes, how));
        let program = &program.ok_or(io::ErrorKind::NotFound)?.2;
        let end = attach(path, at, true, program)?;
        let start = attach(path, at, false, &self.begins)?;
        self._probes.extend([start, end]);
        Ok(())
    }

    /// How many pieces of what was said are not known, as there was no room or they were not in memory.
    pub fn lost(&self) -> u64 {
        const LOOK_UP: libc::c_int = 1;
        let (key, mut value) = (0_u32, 0_u64);
        let mut with = [0_u32; 32];
        with[0] = self.maps.lost.as_raw_fd().cast_unsigned();
        lead(&mut with[2..], &raw const key);
        lead(&mut with[4..], &raw mut value);
        // SAFETY: as in `set`. It writes the eight bytes that the map was made with.
        unsafe {
            libc::syscall(
                libc::SYS_bpf,
                LOOK_UP,
                with.as_mut_ptr(),
                size_of_val(&with),
            )
        };
        value
    }

    /// What has been said since the last time.
    pub fn said(&mut self) -> Vec<Said> {
        let mut out: Vec<Said> = Vec::new();
        let mut cut = 0;
        self.told.take(|bytes| {
            let eight = |at: usize| {
                let bytes = bytes.get(at..).and_then(|b| b.first_chunk());
                bytes.map_or(0, |b| u64::from_ne_bytes(*b))
            };
            let (total, start) = (eight(16), eight(24));
            let inside = bytes.get(HEAD as usize..).unwrap_or_default();
            let most = (PIECE * PIECES) as u64;
            if start == 0 && total > most {
                cut += total - most;
            }
            out.push(Said {
                process: (eight(0) >> 32) as u32,
                conversation: eight(8),
                goes: eight(32) == 1,
                bytes: inside.to_vec(),
            });
        });
        self.cut += cut;
        out
    }
}

/// Puts a group in the first place of a map of them.
fn set(map: &OwnedFd, group: &File) -> io::Result<()> {
    const UPDATE: libc::c_int = 2;
    let (key, value) = (0_u32, group.as_raw_fd());
    let mut with = [0_u32; 32];
    with[0] = map.as_raw_fd().cast_unsigned();
    lead(&mut with[2..], &raw const key);
    lead(&mut with[4..], &raw const value);
    // SAFETY: as in `bpf`, but this one gives no file.
    match unsafe { libc::syscall(libc::SYS_bpf, UPDATE, with.as_mut_ptr(), size_of_val(&with)) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Runs a program each time that some code of a file starts, or ends.
fn attach(path: &Path, at: u64, is_end: bool, program: &OwnedFd) -> io::Result<OwnedFd> {
    const CLOSE_ON_EXEC: libc::c_ulong = 8;
    const SET_PROGRAM: u32 = 0x4004_2408;
    const ENABLE: u32 = 0x2400;
    let kind = std::fs::read_to_string("/sys/bus/event_source/devices/uprobe/type")?;
    let kind = kind.trim().parse::<u32>().map_err(io::Error::other)?;
    let path = CString::new(path.as_os_str().as_bytes())?;
    // `struct perf_event_attr`: the kind and the size, whether it is the end, the path and the place.
    let mut with = [0_u64; 14];
    with[0] = u64::from(kind) | (size_of_val(&with) as u64) << 32;
    with[1] = u64::from(is_end);
    with[7] = path.as_ptr() as u64;
    with[8] = at;
    // SAFETY: the structure has the size that it says, and the path outlives the call.
    let one = unsafe {
        let nobody: libc::pid_t = -1;
        let (processor, group) = (0 as libc::c_int, -1 as libc::c_int);
        let what = libc::SYS_perf_event_open;
        let fd = libc::syscall(what, with.as_ptr(), nobody, processor, group, CLOSE_ON_EXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(fd as libc::c_int)
    };
    // SAFETY: they take numbers.
    unsafe {
        let fd = one.as_raw_fd();
        if libc::ioctl(fd, SET_PROGRAM as _, program.as_raw_fd()) != 0
            || libc::ioctl(fd, ENABLE as _, 0) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(one)
}

/// Where the functions are in a file.
fn functions(bytes: &[u8]) -> Vec<(u64, bool, How)> {
    let Ok(file) = object::File::parse(bytes) else {
        return Vec::new();
    };
    let place = |address: u64| {
        file.segments().find_map(|one| {
            let far = address.checked_sub(one.address())?;
            let (start, size) = one.file_range();
            (far < size).then_some(start + far)
        })
    };
    let mut out = Vec::new();
    for symbol in file.dynamic_symbols().chain(file.symbols()) {
        let Ok(name) = symbol.name() else {
            continue;
        };
        if let Some(&(_, goes, how)) = FUNCTIONS.iter().find(|f| f.0 == name)
            && symbol.is_definition()
            && let Some(at) = place(symbol.address())
        {
            out.push((at, goes, how));
        }
    }
    // The same function may be in both lists.
    out.sort_by_key(|f| f.0);
    out.dedup_by_key(|f| f.0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_jumps_to_its_end() {
        let mut w = Writer::default();
        w.out_if(IS, 0, 0);
        w.set(1, 5);
        let words = w.finish();
        assert_eq!(words, [0x0001_0015, 0x0000_0005_0000_01b7, 0xb7, 0x95]);
        assert!(functions(b"nothing").is_empty());
        assert!(Plain::is_likely("/a/libssl.so.3") && !Plain::is_likely("/a/ssl/libm.so.6"));
    }
}
