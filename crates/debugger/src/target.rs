//! The program that is looked at: its threads, its registers and its memory, with `ptrace`.

use std::collections::BTreeMap;
use std::ffi::{CString, c_void};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::ptr::null_mut;

use crate::registers::{Kind, Register, Values};

/// The set of the general registers.
const GENERAL: i32 = 1;
/// A thread that has stopped only because it was asked to, or that is new.
const ASKED: i32 = libc::PTRACE_EVENT_STOP;

/// How a thread goes on.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Way {
    Go(i32),
    Step(i32),
    Stay,
}

/// Why everything has stopped.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Why {
    Signal(i32),
    /// One of the breakpoints that are written in the code.
    Break,
    /// One of the debug registers: the kind that it was asked with, and its address.
    Watch(char, u64),
    /// It runs another program.
    Exec,
}

/// Something to tell.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Event {
    Stopped(i32, Why),
    Exited(i32),
    Killed(i32),
}

#[derive(Debug, Default)]
struct Thread {
    is_stopped: bool,
    /// What it stopped with, if nobody has been told.
    pending: Option<Why>,
    /// Whether it does one instruction because it was asked for only one.
    is_step: bool,
}

/// What is told of a thread that has done one instruction: `TRAP_TRACE`.
const STEPPED: u8 = 2;

/// A debug register in use.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Watch {
    kind: char,
    at: u64,
    size: u64,
}

pub struct Target {
    pub process: i32,
    /// Whether it was started for this.
    pub is_own: bool,
    pub kind: Kind,
    pub registers: Vec<Register>,
    threads: BTreeMap<i32, Thread>,
    memory: File,
    /// What there was where each breakpoint is.
    breaks: BTreeMap<u64, Vec<u8>>,
    watches: [Option<Watch>; 4],
    /// Those that the processor cannot look at, and what was there. The program goes instruction by
    /// instruction while there is any.
    slow: Vec<(Watch, Vec<u8>)>,
    /// Signals that go to the program without telling.
    pub passes: Vec<i32>,
    /// What to tell without anything else having to happen.
    ready: Option<Event>,
}

fn request(what: libc::c_uint, thread: i32, address: usize, data: usize) -> io::Result<()> {
    // SAFETY: those that write do it in what the caller gives, that is large enough.
    let done = unsafe {
        libc::ptrace(
            what as _,
            thread,
            address as *mut c_void,
            data as *mut c_void,
        )
    };
    match done {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

fn get_set(thread: i32, which: i32) -> io::Result<Vec<u8>> {
    let mut out = vec![0_u8; 4096];
    let mut piece = libc::iovec {
        iov_base: out.as_mut_ptr().cast(),
        iov_len: out.len(),
    };
    let place = &raw mut piece as usize;
    request(libc::PTRACE_GETREGSET as _, thread, which as usize, place)?;
    out.truncate(piece.iov_len);
    Ok(out)
}

fn put_set(thread: i32, which: i32, new: &mut [u8]) -> io::Result<()> {
    let mut piece = libc::iovec {
        iov_base: new.as_mut_ptr().cast(),
        iov_len: new.len(),
    };
    let place = &raw mut piece as usize;
    request(libc::PTRACE_SETREGSET as _, thread, which as usize, place)
}

fn memory_of(process: i32) -> io::Result<File> {
    let path = format!("/proc/{process}/mem");
    OpenOptions::new().read(true).write(true).open(path)
}

fn options(is_own: bool) -> usize {
    let mut all = libc::PTRACE_O_TRACECLONE | libc::PTRACE_O_TRACEEXEC;
    if is_own {
        all |= libc::PTRACE_O_EXITKILL;
    }
    all as usize
}

/// Waits for a thread to change. With `waits`, for as long as it takes.
fn wait(thread: i32, waits: bool) -> Option<(i32, i32)> {
    let mut status = 0;
    let how = libc::__WALL | if waits { 0 } else { libc::WNOHANG };
    loop {
        // SAFETY: there is room for the status.
        let who = unsafe { libc::waitpid(thread, &mut status, how) };
        if who > 0 {
            return Some((who, status));
        }
        let error = io::Error::last_os_error().raw_os_error();
        if who == 0 || error != Some(libc::EINTR) {
            return None;
        }
    }
}

impl Target {
    fn new(process: i32, is_own: bool) -> io::Result<Self> {
        let size = get_set(process, GENERAL)?.len();
        let kind = Kind::of(size).ok_or_else(|| {
            io::Error::other("programs for this kind of processor cannot be looked at")
        })?;
        Ok(Self {
            process,
            is_own,
            kind,
            registers: kind.registers(),
            threads: BTreeMap::new(),
            memory: memory_of(process)?,
            breaks: BTreeMap::new(),
            watches: [None; 4],
            slow: Vec::new(),
            passes: Vec::new(),
            ready: None,
        })
    }

    /// Looks at a program that already runs, which stops.
    pub fn attach(process: i32) -> io::Result<Self> {
        let mut known = BTreeMap::new();
        // Others may start while the first ones are asked.
        loop {
            let mut any = false;
            for entry in std::fs::read_dir(format!("/proc/{process}/task"))? {
                let name = entry?.file_name();
                let Some(thread) = name.to_str().and_then(|n| n.parse().ok()) else {
                    continue;
                };
                if known.contains_key(&thread) {
                    continue;
                }
                match request(libc::PTRACE_SEIZE as _, thread, 0, options(false)) {
                    Ok(_) => {}
                    // It has just ended.
                    Err(_) if thread != process => continue,
                    Err(error) => return Err(error),
                }
                request(libc::PTRACE_INTERRUPT as _, thread, 0, 0)?;
                known.insert(thread, Thread::default());
                any = true;
            }
            if !any {
                break;
            }
        }
        // Nothing can be asked until the first one has stopped.
        let first = wait(process, true).filter(|(_, status)| libc::WIFSTOPPED(*status));
        let (_, status) = first.ok_or_else(|| io::Error::other("it has ended"))?;
        let mut it = Self::new(process, false)?;
        it.threads = known;
        it.halted(process, status);
        it.stop_all();
        it.ready
            .get_or_insert(Event::Stopped(process, Why::Signal(0)));
        Ok(it)
    }

    /// Starts a program, which stops before its first instruction. What it writes goes to `out`.
    pub fn start(words: &[String], out: i32) -> io::Result<Self> {
        let texts: Vec<_> = words
            .iter()
            .map(|w| CString::new(w.as_str()))
            .collect::<Result<_, _>>()?;
        let mut list: Vec<_> = texts.iter().map(|t| t.as_ptr()).collect();
        list.push(std::ptr::null());
        // SAFETY: this process has only this thread yet. The child only makes calls, with texts that
        // were made before.
        let child = unsafe {
            let child = libc::fork();
            if child == 0 {
                let nothing = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                libc::dup2(nothing, 0);
                libc::dup2(out, 1);
                libc::dup2(out, 2);
                libc::setpgid(0, 0);
                // Until it is looked at.
                libc::raise(libc::SIGSTOP);
                libc::execvp(list[0], list.as_ptr());
                libc::_exit(127);
            }
            child
        };
        if child < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut status = 0;
        // SAFETY: there is room for the status.
        unsafe { libc::waitpid(child, &mut status, libc::WUNTRACED) };
        request(libc::PTRACE_SEIZE as _, child, 0, options(true))?;
        // SAFETY: the child is there until somebody waits for its end.
        unsafe { libc::kill(child, libc::SIGCONT) };
        let missing = || io::Error::other(format!("{}: it cannot be run", words[0]));
        loop {
            let (_, status) = wait(child, true).ok_or_else(missing)?;
            if !libc::WIFSTOPPED(status) {
                return Err(missing());
            }
            if status >> 16 == libc::PTRACE_EVENT_EXEC {
                break;
            }
            let signal = match libc::WSTOPSIG(status) {
                signal if status >> 16 == 0 && signal != libc::SIGCONT => signal,
                _ => 0,
            };
            request(libc::PTRACE_CONT as _, child, 0, signal as usize)?;
        }
        let mut it = Self::new(child, true)?;
        let thread = Thread {
            is_stopped: true,
            is_step: false,
            pending: None,
        };
        it.threads.insert(child, thread);
        it.ready = Some(Event::Stopped(child, Why::Signal(libc::SIGTRAP)));
        Ok(it)
    }

    pub fn threads(&self) -> impl Iterator<Item = i32> {
        self.threads.keys().copied()
    }

    pub fn has(&self, thread: i32) -> bool {
        self.threads.contains_key(&thread)
    }

    /// The registers of a thread that has stopped.
    pub fn values(&self, thread: i32) -> io::Result<Values> {
        Ok(Values {
            general: get_set(thread, GENERAL)?,
            // An old processor may only have the first ones.
            vectors: get_set(thread, self.kind.vectors())
                .or_else(|_| get_set(thread, 2))
                .unwrap_or_default(),
        })
    }

    pub fn set_values(&self, thread: i32, values: &mut Values) -> io::Result<()> {
        put_set(thread, GENERAL, &mut values.general)?;
        if values.vectors.is_empty() {
            return Ok(());
        }
        put_set(thread, self.kind.vectors(), &mut values.vectors)
            .or_else(|_| put_set(thread, 2, &mut values.vectors))
    }

    /// Where a thread is.
    fn place(&self, thread: i32) -> io::Result<u64> {
        let all = get_set(thread, GENERAL)?;
        let (at, size) = self.kind.place();
        let mut word = [0; 8];
        word[..size].copy_from_slice(&all[at..at + size]);
        Ok(u64::from_le_bytes(word))
    }

    fn set_place(&self, thread: i32, place: u64) -> io::Result<()> {
        let mut all = get_set(thread, GENERAL)?;
        let (at, size) = self.kind.place();
        all[at..at + size].copy_from_slice(&place.to_le_bytes()[..size]);
        put_set(thread, GENERAL, &mut all)
    }

    /// Why a thread stopped, as `siginfo_t`.
    pub fn info(&self, thread: i32) -> io::Result<[u8; 128]> {
        let mut out = [0_u8; 128];
        let place = out.as_mut_ptr() as usize;
        request(libc::PTRACE_GETSIGINFO as _, thread, 0, place)?;
        Ok(out)
    }

    /// Reads as much as there is, without what this has written.
    pub fn read(&self, at: u64, size: usize) -> io::Result<Vec<u8>> {
        let mut out = vec![0; size];
        let mut done = 0;
        while done < size {
            match self.memory.read_at(&mut out[done..], at + done as u64) {
                Ok(0) => break,
                Ok(more) => done += more,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if done == 0 => return Err(error),
                Err(_) => break,
            }
        }
        out.truncate(done);
        let end = at.saturating_add(done as u64);
        for (&place, old) in self.breaks.range(at.saturating_sub(3)..end) {
            for (byte, there) in old.iter().zip(place..) {
                if (at..end).contains(&there) {
                    out[(there - at) as usize] = *byte;
                }
            }
        }
        Ok(out)
    }

    pub fn write(&mut self, at: u64, bytes: &[u8]) -> io::Result<()> {
        self.memory.write_all_at(bytes, at)?;
        // The breakpoints stay, over what is new.
        let mark = self.kind.stop().0;
        let end = at.saturating_add(bytes.len() as u64);
        for (&place, old) in self.breaks.range_mut(at.saturating_sub(3)..end) {
            for (byte, there) in old.iter_mut().zip(place..) {
                if (at..end).contains(&there) {
                    *byte = bytes[(there - at) as usize];
                }
            }
            self.memory.write_all_at(mark, place)?;
        }
        Ok(())
    }

    /// Makes the program stop when it gets to an address.
    pub fn add_break(&mut self, at: u64) -> io::Result<()> {
        if self.breaks.contains_key(&at) {
            return Ok(());
        }
        let mark = self.kind.stop().0;
        let mut old = vec![0; mark.len()];
        self.memory.read_exact_at(&mut old, at)?;
        self.memory.write_all_at(mark, at)?;
        self.breaks.insert(at, old);
        Ok(())
    }

    pub fn remove_break(&mut self, at: u64) -> io::Result<()> {
        match self.breaks.remove(&at) {
            Some(old) => self.memory.write_all_at(&old, at),
            None => Ok(()),
        }
    }

    /// The same with the processor, that also knows when something is written or used. `None` if
    /// this one cannot.
    pub fn add_watch(&mut self, kind: char, at: u64, size: u64) -> Option<io::Result<()>> {
        let size = if kind == '1' { 1 } else { size };
        let longest = if self.kind == Kind::Narrow { 4 } else { 8 };
        if !matches!(size, 1 | 2 | 4 | 8) || size > longest {
            return None;
        }
        if !at.is_multiple_of(size) {
            return None;
        }
        let new = Watch { kind, at, size };
        if self.watches.contains(&Some(new)) || self.slow.iter().any(|(w, _)| *w == new) {
            return Some(Ok(()));
        }
        let mut done = Err(io::Error::other("the processor has no more of these"));
        if let Some(free) = self.watches.iter_mut().find(|w| w.is_none()) {
            *free = Some(new);
            done = self.set_watches();
            if done.is_err() {
                self.remove_watch(kind, at, size).ok();
            }
        }
        if done.is_err() && kind == '2' {
            done = self
                .read(at, size as usize)
                .map(|now| self.slow.push((new, now)));
        }
        Some(done)
    }

    pub fn remove_watch(&mut self, kind: char, at: u64, size: u64) -> io::Result<()> {
        let size = if kind == '1' { 1 } else { size };
        let old = Some(Watch { kind, at, size });
        for watch in self.watches.iter_mut().filter(|w| **w == old) {
            *watch = None;
        }
        self.slow.retain(|(w, _)| Some(*w) != old);
        self.set_watches()
    }

    fn set_watches(&self) -> io::Result<()> {
        let mut threads = self.threads.iter().filter(|(_, t)| t.is_stopped);
        threads.try_for_each(|(&t, _)| self.watch_in(t))
    }

    /// Gives a thread its debug registers.
    #[cfg(target_arch = "x86_64")]
    fn watch_in(&self, thread: i32) -> io::Result<()> {
        // None is in use while they change.
        set_debug(thread, 7, 0)?;
        let mut control = 0;
        for (i, watch) in self.watches.iter().enumerate() {
            let Some(watch) = watch else {
                continue;
            };
            set_debug(thread, i, watch.at)?;
            // To run, to write, and to read or write.
            let kind = match watch.kind {
                '1' => 0,
                '2' => 1,
                _ => 3,
            };
            let size = match watch.size {
                8 => 2,
                other => other - 1,
            };
            control |= 1 << (2 * i) | (kind | size << 2) << (16 + 4 * i);
        }
        if control != 0 {
            set_debug(thread, 7, control)?;
        }
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    fn watch_in(&self, thread: i32) -> io::Result<()> {
        let mut to_run = Vec::new();
        let mut to_use = Vec::new();
        for watch in self.watches.iter().flatten() {
            // Of the eight bytes, which ones, and what for.
            let (bytes, kind) = match watch.kind {
                '1' => (0xf, 0),
                kind => {
                    let bytes = ((1 << watch.size) - 1) << (watch.at % 8);
                    (bytes, if kind == '2' { 2 } else { 3 })
                }
            };
            let at = match watch.kind {
                '1' => watch.at,
                _ => watch.at & !7,
            };
            // Of the programs, and in use.
            let control: u32 = bytes << 5 | kind << 3 | 2 << 1 | 1;
            let all = if kind == 0 { &mut to_run } else { &mut to_use };
            all.push((at, control));
        }
        for (which, all) in [(HARD_BREAKS, to_run), (HARD_WATCHES, to_use)] {
            let there = get_set(thread, which)
                .map_or(0, |set| usize::from(set[0]))
                .min(4);
            if all.len() > there {
                return Err(io::Error::other("the processor has no more of these"));
            }
            let mut set = vec![0; 8 + there * 16];
            for (piece, (at, control)) in set[8..].as_chunks_mut::<16>().0.iter_mut().zip(all) {
                piece[..8].copy_from_slice(&at.to_le_bytes());
                piece[8..12].copy_from_slice(&control.to_le_bytes());
            }
            if there != 0 {
                put_set(thread, which, &mut set)?;
            }
        }
        Ok(())
    }
    /// Which debug register has stopped a thread, if one has.
    #[cfg(target_arch = "x86_64")]
    fn watched(&self, thread: i32) -> Option<Watch> {
        if self.watches.iter().all(Option::is_none) {
            return None;
        }
        let why = get_debug(thread, 6).ok()?;
        set_debug(thread, 6, 0).ok()?;
        let mut all = self.watches.iter().enumerate();
        all.find_map(|(i, w)| w.filter(|_| why >> i & 1 != 0))
    }

    #[cfg(target_arch = "aarch64")]
    fn watched(&self, thread: i32) -> Option<Watch> {
        /// `TRAP_HWBKPT`
        const HARD: i32 = 4;
        let info = self.info(thread).ok()?;
        if info[8..12] != HARD.to_le_bytes() {
            return None;
        }
        let at = u64::from_le_bytes(info[16..24].try_into().ok()?);
        // An instruction may use more than what is watched, and then it tells where that starts.
        let distance = |w: &&Watch| match at {
            _ if at < w.at => w.at - at,
            _ => at.saturating_sub(w.at + w.size - 1),
        };
        self.watches.iter().flatten().min_by_key(distance).copied()
    }

    /// Lets the threads go on, each in its way. Those that had something to tell do it first.
    pub fn resume(&mut self, way: impl Fn(i32) -> Way) -> io::Result<()> {
        // Signals that nobody has to be told of.
        let mut passed = BTreeMap::new();
        for (&number, thread) in &mut self.threads {
            if let Some(Why::Signal(signal)) = thread.pending
                && self.passes.contains(&signal)
            {
                passed.insert(number, signal);
                thread.pending = None;
            }
        }
        let way = |number: i32| match (way(number), passed.get(&number)) {
            (Way::Go(0), Some(&signal)) => Way::Go(signal),
            (Way::Step(0), Some(&signal)) => Way::Step(signal),
            (way, _) => way,
        };
        let goes = |t: &i32| way(*t) != Way::Stay;
        for (&number, thread) in &mut self.threads {
            if goes(&number)
                && let Some(why) = thread.pending.take()
            {
                self.ready = Some(Event::Stopped(number, why));
                return Ok(());
            }
        }
        // Whoever asks may have changed them.
        self.changed_slow();
        let stopped = self.threads.iter().filter(|(_, t)| t.is_stopped);
        let all: Vec<_> = stopped.map(|(&n, _)| n).filter(goes).collect();
        for number in all {
            let (is_step, signal) = match way(number) {
                Way::Step(signal) => (true, signal),
                Way::Go(signal) => (false, signal),
                Way::Stay => continue,
            };
            if let Some(thread) = self.threads.get_mut(&number) {
                thread.is_step = is_step;
            }
            self.let_go(number, signal)?;
        }
        Ok(())
    }

    /// The first of the watched that nobody but us can see that has changed since the last time.
    fn changed_slow(&mut self) -> Option<Watch> {
        let mut found = None;
        for i in 0..self.slow.len() {
            let watch = self.slow[i].0;
            if let Ok(now) = self.read(watch.at, watch.size as usize)
                && now != self.slow[i].1
            {
                self.slow[i].1 = now;
                found = found.or(Some(watch));
            }
        }
        found
    }

    /// Lets a thread go on, with a signal if it is not 0.
    fn let_go(&mut self, number: i32, signal: i32) -> io::Result<()> {
        let is_step = self.threads.get(&number).is_some_and(|t| t.is_step);
        let what = if is_step || !self.slow.is_empty() {
            libc::PTRACE_SINGLESTEP
        } else {
            libc::PTRACE_CONT
        } as libc::c_uint;
        match request(what, number, 0, signal as usize) {
            // Somebody has killed it, which will be known.
            Err(error) if error.raw_os_error() != Some(libc::ESRCH) => return Err(error),
            _ => {}
        }
        if let Some(thread) = self.threads.get_mut(&number) {
            thread.is_stopped = false;
        }
        Ok(())
    }

    /// Asks the program to stop.
    pub fn interrupt(&mut self) {
        let mut all = self.threads.iter().filter(|(_, t)| !t.is_stopped);
        if let Some((&number, _)) = all.next() {
            self.stop_all();
            self.ready = Some(Event::Stopped(number, Why::Signal(libc::SIGINT)));
        }
    }

    /// Sees what has happened, without waiting. When there is something to tell, all has stopped.
    pub fn look(&mut self) -> Option<Event> {
        loop {
            if let Some(event) = self.ready.take() {
                return Some(event);
            }
            let (number, status) = wait(-1, false)?;
            if let Some(event) = self.changed(number, status) {
                if let Event::Stopped(..) = event {
                    self.stop_all();
                }
                return Some(event);
            }
        }
    }

    /// What a change of a thread means, if it is to be told. If not, the thread goes on.
    fn changed(&mut self, number: i32, status: i32) -> Option<Event> {
        if !libc::WIFSTOPPED(status) {
            let is_last = number == self.process;
            self.threads.remove(&number);
            return match libc::WIFEXITED(status) {
                _ if !is_last => None,
                true => Some(Event::Exited(libc::WEXITSTATUS(status))),
                false => Some(Event::Killed(libc::WTERMSIG(status))),
            };
        }
        let is_new = !self.threads.contains_key(&number);
        self.threads.entry(number).or_default().is_stopped = true;
        let (signal, event) = (libc::WSTOPSIG(status), status >> 16);
        if is_new {
            // If it cannot be done, the thread is not watched, and that is all.
            let _ = self.watch_in(number);
        }
        let why = match event {
            ASKED if signal != libc::SIGTRAP => Why::Signal(signal),
            libc::PTRACE_EVENT_EXEC => {
                self.breaks.clear();
                self.watches = [None; 4];
                self.slow.clear();
                self.threads.retain(|&n, _| n == number);
                if let Ok(memory) = memory_of(number) {
                    self.memory = memory;
                }
                Why::Exec
            }
            0 if signal == libc::SIGTRAP => match self.trapped(number) {
                why if !self.is_only_ours(number, why) => why,
                _ => match self.changed_slow() {
                    Some(watch) => Why::Watch(watch.kind, watch.at),
                    None => {
                        let _ = self.let_go(number, 0);
                        return None;
                    }
                },
            },
            0 if self.passes.contains(&signal) => {
                let _ = self.let_go(number, signal);
                return None;
            }
            0 => Why::Signal(signal),
            // A thread that starts, or that has made another one.
            _ => {
                let _ = self.let_go(number, 0);
                return None;
            }
        };
        Some(Event::Stopped(number, why))
    }

    /// Whether a thread has stopped after an instruction only for us to look.
    fn is_only_ours(&self, number: i32, why: Why) -> bool {
        why == Why::Signal(libc::SIGTRAP)
            && !self.slow.is_empty()
            && self.threads.get(&number).is_some_and(|t| !t.is_step)
            && self.has_stepped(number)
    }

    /// Whether it stopped because it has done one instruction. Of one that asks for something, Linux
    /// tells in another way, that depends on the processor.
    fn has_stepped(&self, number: i32) -> bool {
        self.info(number).is_ok_and(|i| match i[8] {
            STEPPED => true,
            1 => cfg!(target_arch = "x86_64"),
            // As if somebody had sent it, but nobody has.
            0 => cfg!(target_arch = "aarch64") && i[9..12] == [0; 3] && i[16..20] == [0; 4],
            _ => false,
        })
    }

    fn trapped(&self, number: i32) -> Why {
        if let Some(watch) = self.watched(number) {
            return Why::Watch(watch.kind, watch.at);
        }
        let after = self.kind.stop().1;
        let Ok(place) = self.place(number) else {
            return Why::Signal(libc::SIGTRAP);
        };
        let start = place.wrapping_sub(after);
        // A step may end just after one that has not been reached.
        let is_step = match cfg!(target_arch = "aarch64") {
            true => self.has_stepped(number),
            false => self.info(number).is_ok_and(|i| i[8] == STEPPED),
        };
        if !is_step && self.breaks.contains_key(&start) {
            if after != 0 {
                let _ = self.set_place(number, start);
            }
            return Why::Break;
        }
        Why::Signal(libc::SIGTRAP)
    }

    /// Stops all the threads that run. What they had to tell waits.
    fn stop_all(&mut self) {
        loop {
            let running: Vec<_> = self.threads.iter().filter(|(_, t)| !t.is_stopped).collect();
            let running: Vec<_> = running.into_iter().map(|(&n, _)| n).collect();
            if running.is_empty() {
                return;
            }
            for number in running {
                let _ = request(libc::PTRACE_INTERRUPT as _, number, 0, 0);
                let Some((_, status)) = wait(number, true) else {
                    self.threads.remove(&number);
                    continue;
                };
                self.halted(number, status);
            }
        }
    }

    /// Notes how a thread stopped when all had to.
    fn halted(&mut self, number: i32, status: i32) {
        if !libc::WIFSTOPPED(status) {
            if let Some(event) = self.changed(number, status) {
                self.ready = Some(event);
            }
            return;
        }
        let (signal, event) = (libc::WSTOPSIG(status), status >> 16);
        let pending = match event {
            0 if signal == libc::SIGTRAP => match self.trapped(number) {
                // It goes there again, if it is still there.
                Why::Break => None,
                why if self.is_only_ours(number, why) => None,
                other => Some(other),
            },
            0 => Some(Why::Signal(signal)),
            libc::PTRACE_EVENT_CLONE => {
                let mut child = 0_u64;
                let place = &raw mut child as usize;
                let asked = request(libc::PTRACE_GETEVENTMSG as _, number, 0, place);
                // It has to stop too, by itself.
                if asked.is_ok() {
                    self.threads.entry(child as i32).or_default();
                }
                None
            }
            _ => None,
        };
        let thread = self.threads.entry(number).or_default();
        (thread.is_stopped, thread.pending) = (true, pending);
        let _ = self.watch_in(number);
    }

    /// Leaves the program as it was, and lets it go on by itself.
    pub fn leave(&mut self) {
        self.stop_all();
        for at in self.breaks.keys().copied().collect::<Vec<_>>() {
            let _ = self.remove_break(at);
        }
        self.watches = [None; 4];
        self.slow.clear();
        let _ = self.set_watches();
        for (&number, thread) in &self.threads {
            let signal = match thread.pending {
                Some(Why::Signal(signal)) if signal != libc::SIGTRAP => signal,
                _ => 0,
            };
            let _ = request(libc::PTRACE_DETACH as _, number, 0, signal as usize);
        }
        self.threads.clear();
    }

    pub fn kill(&mut self) {
        // SAFETY: nobody else waits for it, so the number is still its own.
        unsafe { libc::kill(self.process, libc::SIGKILL) };
        while let Some((number, status)) = wait(-1, true) {
            if number == self.process && !libc::WIFSTOPPED(status) {
                break;
            }
        }
        self.threads.clear();
    }
}

/// `NT_ARM_HW_BREAK` and `NT_ARM_HW_WATCH`: how many there are, and an address and what for of each.
#[cfg(target_arch = "aarch64")]
const HARD_BREAKS: i32 = 0x402;
#[cfg(target_arch = "aarch64")]
const HARD_WATCHES: i32 = 0x403;

#[cfg(target_arch = "x86_64")]
const DEBUG: usize = std::mem::offset_of!(libc::user, u_debugreg);

#[cfg(target_arch = "x86_64")]
fn set_debug(thread: i32, which: usize, value: u64) -> io::Result<()> {
    let place = DEBUG + which * 8;
    request(libc::PTRACE_POKEUSER as _, thread, place, value as usize)
}

#[cfg(target_arch = "x86_64")]
fn get_debug(thread: i32, which: usize) -> io::Result<u64> {
    let mut value = 0_u64;
    // SAFETY: the call itself leaves the word where it is told, not as its answer.
    let done = unsafe {
        libc::syscall(
            libc::SYS_ptrace,
            libc::PTRACE_PEEKUSER as libc::c_long,
            libc::c_long::from(thread),
            DEBUG + which * 8,
            &raw mut value,
        )
    };
    match done {
        0 => Ok(value),
        _ => Err(io::Error::last_os_error()),
    }
}

/// A pipe, whose ends no other program gets.
pub fn pipe() -> io::Result<[i32; 2]> {
    let mut ends = [0; 2];
    // SAFETY: there is room for both.
    match unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } {
        0 => Ok(ends),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Reads all that there is now in a pipe.
pub fn drain(end: i32) -> Vec<u8> {
    let mut out = Vec::new();
    let mut piece = [0_u8; 4096];
    loop {
        // SAFETY: there is that room.
        let size = unsafe { libc::read(end, piece.as_mut_ptr().cast(), piece.len()) };
        match size {
            1.. => out.extend(&piece[..size as usize]),
            _ => return out,
        }
    }
}

/// Makes something come out of a pipe each time that a thread changes. Returns that end.
pub fn changes() -> io::Result<i32> {
    use std::sync::atomic::{AtomicI32, Ordering};
    static TO: AtomicI32 = AtomicI32::new(-1);
    extern "C" fn tell(_signal: i32) {
        // SAFETY: it can be done in a handler, and it does not wait.
        unsafe {
            let error = *libc::__errno_location();
            libc::write(TO.load(Ordering::Relaxed), [0_u8].as_ptr().cast(), 1);
            *libc::__errno_location() = error;
        }
    }
    let [from, to] = pipe()?;
    TO.store(to, Ordering::Relaxed);
    let handler: extern "C" fn(i32) = tell;
    // SAFETY: zeros are right, and the handler only does what can be done there.
    let done = unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler as usize;
        action.sa_flags = libc::SA_RESTART;
        libc::sigaction(libc::SIGCHLD, &action, null_mut())
    };
    match done {
        0 => Ok(from),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Waits until there is something in one of these. Tells in which.
pub fn wait_for<const N: usize>(all: [i32; N]) -> io::Result<[bool; N]> {
    let mut list = all.map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    // SAFETY: there are as many as it says.
    if unsafe { libc::poll(list.as_mut_ptr(), N as _, -1) } < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    Ok(list.map(|l| l.revents != 0))
}
