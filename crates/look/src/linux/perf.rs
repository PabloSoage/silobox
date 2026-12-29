//! What the kernel tells through `perf`: probes in its own functions, for a process and those that it
//! starts, each processor in its own memory.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

/// The kinds of what comes.
const LOST: u32 = 2;
const COMM: u32 = 3;
/// What a name has when it is of another program: `PERF_RECORD_MISC_COMM_EXEC`.
const EXEC: u16 = 1 << 13;
const EXIT: u32 = 4;
const FORK: u32 = 7;
const SAMPLE: u32 = 9;
const MMAP2: u32 = 10;

/// What a sample has: from which probe it is, which process, when, who had called and its own things.
const IDENTIFIER: u64 = 0x1_0000;
const TASK: u64 = 0x2;
const TIME: u64 = 0x4;
const RAW: u64 = 0x400;
const REGISTERS: u64 = 0x1000;
const STACK: u64 = 0x2000;
/// How much of the stack goes with those that have it.
const DEEP: u32 = 16 << 10;

/// `struct perf_event_attr`, as it was in Linux 4.17.
#[repr(C)]
#[derive(Default)]
struct Attributes {
    kind: u32,
    size: u32,
    config: u64,
    period: u64,
    sample: u64,
    read: u64,
    flags: u64,
    wake_up: u32,
    point_kind: u32,
    point: [u64; 2],
    branches: u64,
    registers: u64,
    stack: u32,
    clock: i32,
    registers_inside: u64,
    more: [u32; 2],
}

/// The registers that are asked for: the end of the stack, the frame, the next instruction and, in ARM,
/// where the function goes back to. In the order of their numbers.
#[cfg(target_arch = "x86_64")]
const WANTED: u64 = 1 << 6 | 1 << 7 | 1 << 8;
#[cfg(target_arch = "aarch64")]
const WANTED: u64 = 1 << 29 | 1 << 30 | 1 << 31 | 1 << 32;

/// Where each thing that a probe tells is.
#[derive(Debug, Default)]
pub struct Shape {
    /// The number of the probe.
    pub number: u64,
    /// By its name: where, how long, whether it can be negative, and whether that is only where it is.
    fields: HashMap<String, (usize, usize, bool, bool)>,
}

impl Shape {
    /// Reads the file `format` of a probe.
    pub fn read(text: &str) -> Option<Self> {
        let mut it = Self::default();
        for line in text.lines() {
            if let Some(number) = line.strip_prefix("ID: ") {
                it.number = number.trim().parse().ok()?;
            }
            let Some(rest) = line.trim_start().strip_prefix("field:") else {
                continue;
            };
            let mut parts = rest.split(';').map(str::trim);
            let what = parts.next()?;
            let mut number = |name: &str| parts.next()?.strip_prefix(name)?.parse::<usize>().ok();
            let (at, size) = (number("offset:")?, number("size:")?);
            let is_signed = number("signed:") == Some(1);
            let name = what
                .split(['[', ' '])
                .rfind(|w| !w.is_empty() && !w.ends_with(']'))?;
            it.fields.insert(
                name.to_owned(),
                (at, size, is_signed, what.starts_with("__data_loc")),
            );
        }
        (it.number > 0).then_some(it)
    }
}

/// Where a program was when it asked for something.
#[derive(Debug, Clone)]
pub struct Place {
    /// The next instruction, the end of the stack, the frame, and in ARM where the function goes back to.
    pub registers: [u64; 4],
    pub stack: Vec<u8>,
}

/// Something that a probe has told.
#[derive(Debug)]
pub struct Event {
    /// The name of the probe.
    pub name: &'static str,
    shape: Rc<Shape>,
    bytes: Vec<u8>,
    pub place: Option<Place>,
}

impl Event {
    /// One of its numbers. Zero if it is not there.
    pub fn number(&self, name: &str) -> i64 {
        let Some(&(at, size, is_signed, _)) = self.shape.fields.get(name) else {
            return 0;
        };
        let Some(bytes) = self.bytes.get(at..at + size.min(8)) else {
            return 0;
        };
        let mut all = [0; 8];
        all[..bytes.len()].copy_from_slice(bytes);
        let value = i64::from_ne_bytes(all);
        let unused = 64 - 8 * bytes.len() as u32;
        if is_signed {
            value.wrapping_shl(unused).wrapping_shr(unused)
        } else {
            value
        }
    }

    /// The bytes of one of its things.
    pub fn bytes(&self, name: &str) -> &[u8] {
        let Some(&(at, size, _, is_elsewhere)) = self.shape.fields.get(name) else {
            return &[];
        };
        let bytes = self.bytes.get(at..at + size).unwrap_or_default();
        if !is_elsewhere {
            return bytes;
        }
        let place = bytes.first_chunk().map_or(0, |b| u32::from_ne_bytes(*b));
        let (at, size) = (place as usize & 0xffff, place as usize >> 16);
        self.bytes.get(at..at + size).unwrap_or_default()
    }

    /// The bytes of several that go one after another, with their numbers after this name.
    pub fn all(&self, start: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0.. {
            match self.bytes(&format!("{start}{i}")) {
                [] => break,
                more => out.extend(more),
            }
        }
        out
    }

    /// One of its texts. Nothing if it could not be read.
    pub fn text(&self, name: &str) -> Option<String> {
        let bytes = self.bytes(name).split(|b| *b == 0).next()?;
        let is_there = !bytes.is_empty() && bytes != b"(fault)";
        is_there.then(|| String::from_utf8_lossy(bytes).into_owned())
    }
}

/// What the kernel tells.
#[derive(Debug)]
pub enum Told {
    Event(Event),
    /// A process is born from another.
    Born {
        from: u32,
    },
    Ends,
    /// It is another program now.
    Becomes,
    /// It has code of a file: where, how much, from where in the file, and which.
    Has(u64, u64, u64, String),
}

/// With its moment, in nanoseconds of the clock that only goes on, and its process.
#[derive(Debug)]
pub struct Moment {
    pub time: u64,
    pub process: u32,
    pub thread: u32,
    pub told: Told,
}

/// The memory where a processor writes.
struct Ring {
    at: *mut u8,
    /// Of what is written, without the first page.
    size: usize,
    _file: OwnedFd,
}

fn page() -> usize {
    // SAFETY: takes a number.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

impl Ring {
    fn new(file: OwnedFd, size: usize) -> io::Result<Self> {
        // SAFETY: the kernel chooses where, and the file is one of `perf`.
        let at = unsafe {
            let how = libc::PROT_READ | libc::PROT_WRITE;
            let fd = file.as_raw_fd();
            libc::mmap(
                std::ptr::null_mut(),
                page() + size,
                how,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if at == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            at: at.cast(),
            size,
            _file: file,
        })
    }

    /// Up to where the kernel has written, and up to where it was read.
    fn ends(&self) -> (&AtomicU64, &AtomicU64) {
        const HEAD: usize = 1024;
        // SAFETY: `struct perf_event_mmap_page` has them there, and they last as long as this.
        unsafe {
            let at = self.at.add(HEAD).cast::<AtomicU64>();
            (&*at, &*at.add(1))
        }
    }

    /// Takes all that has come.
    fn take(&self, mut each: impl FnMut(u32, &[u8])) {
        let (head, tail) = self.ends();
        let (end, mut at) = (head.load(Ordering::Acquire), tail.load(Ordering::Relaxed));
        let mut whole = Vec::new();
        while at < end {
            let mut start = [0; 8];
            self.copy(at, &mut start);
            let kind = u32::from_ne_bytes([start[0], start[1], start[2], start[3]]);
            let size = usize::from(u16::from_ne_bytes([start[6], start[7]]));
            if size < 8 {
                // It cannot be: nothing after it would be right.
                at = end;
                break;
            }
            whole.resize(size - 8, 0);
            self.copy(at + 8, &mut whole);
            // A thread may take another name and be the same program.
            if kind != COMM || u16::from_ne_bytes([start[4], start[5]]) & EXEC != 0 {
                each(kind, &whole);
            }
            at += size as u64;
        }
        tail.store(at, Ordering::Release);
    }

    fn copy(&self, from: u64, to: &mut [u8]) {
        let start = from as usize & (self.size - 1);
        let first = to.len().min(self.size - start);
        // SAFETY: both parts are inside of what was mapped, and the kernel does not write in what has
        // not been read yet.
        unsafe {
            let base = self.at.add(page());
            std::ptr::copy_nonoverlapping(base.add(start), to.as_mut_ptr(), first);
            std::ptr::copy_nonoverlapping(base, to.as_mut_ptr().add(first), to.len() - first);
        }
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        // SAFETY: it was mapped with this size.
        unsafe { libc::munmap(self.at.cast(), page() + self.size) };
    }
}

/// One probe to listen to.
pub struct Wanted {
    pub name: &'static str,
    pub shape: Shape,
    /// Which ones, as `ftrace` writes it.
    pub filter: Option<String>,
    /// Whether to know where the program was.
    pub with_place: bool,
}

/// A probe, with its filter as the kernel wants it.
type Ready = (&'static str, Rc<Shape>, Option<std::ffi::CString>, bool);

/// All that is listened to.
pub struct Listener {
    wanted: Vec<Ready>,
    rings: Vec<Ring>,
    /// They stop once closed.
    _files: Vec<OwnedFd>,
    by_id: HashMap<u64, (&'static str, Rc<Shape>, bool)>,
    /// What came in the last round, that may have something before it in another processor.
    held: Vec<Moment>,
    pub lost: u64,
}

/// Whom to listen to.
#[derive(Clone, Copy)]
pub enum Whom<'a> {
    /// A group, by its folder.
    Group(&'a File),
    /// A thread, and those that it starts.
    Thread(u32),
}

fn open(attributes: &Attributes, whom: Whom, processor: usize) -> io::Result<OwnedFd> {
    const GROUP: u64 = 4;
    const CLOSE_ON_EXEC: u64 = 8;
    let (number, flags) = match whom {
        Whom::Group(folder) => (folder.as_raw_fd(), CLOSE_ON_EXEC | GROUP),
        Whom::Thread(number) => (number as libc::pid_t, CLOSE_ON_EXEC),
    };
    // SAFETY: the structure has the size that it says.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            attributes,
            number,
            processor as libc::c_int,
            -1 as libc::c_int,
            flags,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn control(file: &OwnedFd, code: u32, argument: libc::c_ulong) -> io::Result<()> {
    // SAFETY: who calls gives what the order wants.
    match unsafe { libc::ioctl(file.as_raw_fd(), code as _, argument) } {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// The processors that work.
fn processors() -> Vec<usize> {
    let text = std::fs::read_to_string("/sys/devices/system/cpu/online").unwrap_or_default();
    let mut out = Vec::new();
    for part in text.trim().split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        if let (Ok(first), Ok(last)) = (first.parse::<usize>(), last.parse::<usize>()) {
            out.extend(first..=last);
        }
    }
    if out.is_empty() {
        out.push(0);
    }
    out
}

impl Listener {
    /// Nobody yet.
    pub fn new(wanted: Vec<Wanted>) -> Self {
        let wanted = wanted.into_iter().map(|w| {
            let filter = w.filter.and_then(|f| std::ffi::CString::new(f).ok());
            (w.name, Rc::new(w.shape), filter, w.with_place)
        });
        Self {
            wanted: wanted.collect(),
            rings: Vec::new(),
            _files: Vec::new(),
            by_id: HashMap::new(),
            held: Vec::new(),
            lost: 0,
        }
    }

    /// Listens to one more from now on, with this memory for all the processors together.
    pub fn listen(&mut self, whom: Whom, memory: usize) -> io::Result<()> {
        const SET_FILTER: u32 = 0x4008_2406;
        const SET_OUTPUT: u32 = 0x2405;
        const ID: u32 = 0x8008_2407;
        const TRACE_POINT: u32 = 2;
        const SOFTWARE: u32 = 1;
        const NOTHING: u64 = 9;
        const INHERIT: u64 = 1 << 1;
        // The time in all, by a clock that is known.
        const FLAGS: u64 = 1 << 18 | 1 << 25;
        // Memory with code, names, those that are born and end, and more of that memory.
        const ALL: u64 = 1 << 8 | 1 << 9 | 1 << 13 | 1 << 23;
        let flags = match whom {
            Whom::Group(_) => FLAGS,
            Whom::Thread(_) => FLAGS | INHERIT,
        };
        let base = || Attributes {
            size: size_of::<Attributes>() as u32,
            period: 1,
            sample: IDENTIFIER | TASK | TIME,
            flags,
            wake_up: 1 << 16,
            clock: libc::CLOCK_MONOTONIC,
            ..Attributes::default()
        };
        let processors = processors();
        let size = (memory / processors.len()).clamp(1 << 20, 32 << 20);
        let size = 1 << size.ilog2();
        for processor in processors {
            let first = Attributes {
                kind: SOFTWARE,
                config: NOTHING,
                flags: flags | ALL,
                ..base()
            };
            let first = open(&first, whom, processor)?;
            let leader = first.as_raw_fd();
            self.rings.push(Ring::new(first, size)?);
            for (name, shape, filter, with_place) in &self.wanted {
                let mut one = Attributes {
                    kind: TRACE_POINT,
                    config: shape.number,
                    ..base()
                };
                // It is not listened to until its filter is there.
                one.flags |= 1;
                one.sample |= RAW;
                if *with_place {
                    one.sample |= REGISTERS | STACK;
                    one.registers = WANTED;
                    one.stack = DEEP;
                }
                let file = open(&one, whom, processor)?;
                const ENABLE: u32 = 0x2400;
                control(&file, SET_OUTPUT, leader as libc::c_ulong)?;
                if let Some(filter) = filter {
                    control(&file, SET_FILTER, filter.as_ptr() as libc::c_ulong)?;
                }
                let mut id = 0_u64;
                control(&file, ID, &raw mut id as libc::c_ulong)?;
                control(&file, ENABLE, 0)?;
                self.by_id
                    .insert(id, (*name, Rc::clone(shape), *with_place));
                self._files.push(file);
            }
        }
        Ok(())
    }

    /// What has happened since the last time, in order. What may still have something before it waits,
    /// unless it is the last time.
    pub fn next(&mut self, is_last: bool) -> Vec<Moment> {
        // All that is before this is in some of the rings when they are read.
        let now = clock(libc::CLOCK_MONOTONIC);
        let mut all = std::mem::take(&mut self.held);
        let mut lost = 0;
        for ring in &self.rings {
            ring.take(|kind, bytes| {
                if kind == LOST {
                    lost += eight(bytes, 8).unwrap_or(0);
                } else if let Some(one) = understand(&self.by_id, kind, bytes) {
                    all.push(one);
                }
            });
        }
        self.lost += lost;
        // The sort keeps the order of those of the same moment.
        all.sort_by_key(|m| m.time);
        let ready = if is_last {
            all.len()
        } else {
            all.partition_point(|m| m.time < now)
        };
        self.held = all.split_off(ready);
        all
    }
}

/// A clock, in nanoseconds.
pub fn clock(which: libc::clockid_t) -> u64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: writes in the structure.
    unsafe { libc::clock_gettime(which, &mut time) };
    time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64
}

fn eight(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn four(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn understand(
    by_id: &HashMap<u64, (&'static str, Rc<Shape>, bool)>,
    kind: u32,
    bytes: &[u8],
) -> Option<Moment> {
    if kind == SAMPLE {
        let (name, shape, with_place) = by_id.get(&eight(bytes, 0)?)?;
        let (process, time) = (four(bytes, 8)?, eight(bytes, 16)?);
        let size = four(bytes, 24)? as usize;
        let raw = bytes.get(28..28 + size)?;
        let place = with_place.then(|| place(bytes.get(28 + size..)?)).flatten();
        let event = Event {
            name,
            shape: Rc::clone(shape),
            bytes: raw.to_vec(),
            place,
        };
        return Some(Moment {
            time,
            process,
            thread: four(bytes, 12)?,
            told: Told::Event(event),
        });
    }
    // The process and the thread, the moment, and from which one.
    let end = bytes.len().checked_sub(24)?;
    let time = eight(bytes, end + 8)?;
    let process = four(bytes, 0)?;
    let told = match kind {
        // Not when only a thread does.
        FORK if process != four(bytes, 4)? => Told::Born {
            from: four(bytes, 4)?,
        },
        EXIT if process == four(bytes, 8)? => Told::Ends,
        COMM => Told::Becomes,
        MMAP2 => {
            let name = bytes.get(64..end)?.split(|b| *b == 0).next()?;
            Told::Has(
                eight(bytes, 8)?,
                eight(bytes, 16)?,
                eight(bytes, 24)?,
                String::from_utf8_lossy(name).into_owned(),
            )
        }
        _ => return None,
    };
    Some(Moment {
        time,
        process,
        thread: four(bytes, end + 4)?,
        told,
    })
}

fn place(bytes: &[u8]) -> Option<Place> {
    let count = WANTED.count_ones() as usize;
    // Without registers there is no stack, and that of programs of 32 bits is another one.
    const WIDE: u64 = 2;
    if eight(bytes, 0)? != WIDE {
        return None;
    }
    let mut all = [0; 4];
    for (i, one) in all.iter_mut().enumerate().take(count) {
        *one = eight(bytes, 8 + 8 * i)?;
    }
    // In the order of their numbers: in x86-64 the frame, the stack and the instruction; in ARM the frame,
    // where it goes back to, the stack and the instruction.
    let registers = if cfg!(target_arch = "x86_64") {
        [all[2], all[1], all[0], 0]
    } else {
        [all[3], all[2], all[0], all[1]]
    };
    let at = 8 + 8 * count;
    let size = eight(bytes, at)? as usize;
    let used = eight(bytes, at + 8 + size).unwrap_or(0) as usize;
    let stack = bytes.get(at + 8..at + 8 + used.min(size))?.to_vec();
    Some(Place { registers, stack })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FORMAT: &str = "name: open\nID: 1834\nformat:\n\
        \tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n\
        \tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;\n\n\
        \tfield:unsigned long __probe_ip;\toffset:8;\tsize:8;\tsigned:0;\n\
        \tfield:__data_loc char[] n0;\toffset:16;\tsize:4;\tsigned:1;\n\
        \tfield:s32 mount;\toffset:20;\tsize:4;\tsigned:1;\n\
        \tfield:u64 data[2];\toffset:24;\tsize:16;\tsigned:0;\n\nprint fmt: \"x\"\n";

    #[test]
    fn what_a_probe_tells_is_read() {
        let shape = Shape::read(FORMAT).unwrap();
        assert_eq!(shape.number, 1834);
        let mut bytes = vec![0; 40];
        bytes[16..20].copy_from_slice(&(5_u32 << 16 | 40).to_ne_bytes());
        bytes[20..24].copy_from_slice(&(-7_i32).to_ne_bytes());
        bytes[24] = 9;
        bytes.extend(b"name\0");
        let event = Event {
            name: "open",
            shape: Rc::new(shape),
            bytes,
            place: None,
        };
        assert_eq!(event.text("n0").as_deref(), Some("name"));
        assert_eq!((event.number("mount"), event.number("nothing")), (-7, 0));
        assert_eq!(event.bytes("data").len(), 16);
        assert_eq!(event.bytes("data")[0], 9);
    }

    #[test]
    fn what_is_cut_is_not_understood() {
        for size in 0..60 {
            for kind in [FORK, EXIT, COMM, MMAP2, SAMPLE] {
                let _ = understand(&HashMap::new(), kind, &vec![0xff; size]);
            }
            assert!(place(&vec![1; size]).is_none() || size > 40);
        }
    }
}
