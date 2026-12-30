//! What the program has open.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use crate::aio::Ring;
use crate::data::Data;
use crate::errno::Errno;
use crate::kernel::{Handle, Key};
use crate::locks::Owner;
use crate::net::Socket;
use crate::notify::{self, Notifier};
use crate::pipe::{Address, Common, Pipe, SIZE, common, key};
use crate::poll::{self, Counter, List, Timer, Waits};
use crate::proc::{Live, Text, Topic};
use crate::processes;
use crate::queues::Queue;
use crate::signals::{HANG_UP, Info};
use crate::terminal::Terminal;
use crate::tree::{Device, Id, Kind, ROOT, Tree, now};
use crate::usb::{self, Opened, Reader};
use crate::users::{READ, RUN, WRITE};

/// Stands for the current directory in the place of a descriptor.
pub const HERE: u64 = -100_i64 as u64;
/// Most descriptors at once, as `ulimit -n` tells.
pub const MOST: usize = 1 << 16;
/// The most that the limit can be: `/proc/sys/fs/nr_open`.
pub const MOST_OPEN: u64 = 1 << 20;
/// The number of that limit.
pub const OPEN: usize = 7;
/// The one of the size of stacks.
const STACK: usize = 3;
/// The largest file that a process can write.
pub const LENGTH: usize = 1;
/// How many processes a user can have.
pub const PROCESSES: usize = 6;

/// What a file with no name does not let anybody do any more: `F_SEAL_SEAL` and the others.
pub const SEALS: u32 = 1;
const SHRINKS: u32 = 2;
const GROWS: u32 = 4;
/// Also the one for what is written from then on.
pub const WRITES: u32 = 8 | 16;

/// The limits of the first process.
const LIMITS: [[u64; 2]; 16] = {
    let mut all = [[u64::MAX; 2]; 16];
    // Everyone can ask for more, as in Linux.
    all[STACK][0] = crate::elf::STACK;
    all[OPEN] = [MOST as u64; 2];
    // Nobody goes before the others.
    all[13] = [0; 2];
    all[14] = [0; 2];
    all
};
/// The largest file, for a mistake of the program not to take all the memory.
const LARGEST: u64 = 1 << 34;

/// To read and write.
pub const READ_WRITE: u32 = 2;
/// Only to write.
pub const WRITE_ONLY: u32 = 1;
/// Make it if it is not there.
pub const CREATE: u32 = 0o100;
/// Fail if it is there.
pub const EXCLUSIVE: u32 = 0o200;
/// Empty it.
pub const TRUNCATE: u32 = 0o1000;
/// Always write at the end.
pub const APPEND: u32 = 0o2000;
/// The disk has to have what is written before the call ends.
pub const LASTS: u32 = 0o10_000;
/// Fail instead of waiting.
pub const NO_WAIT: u32 = 0o4000;
/// Fail if it is not a directory.
pub const DIRECTORY: u32 = 0o200_000;
/// Only to have it: nothing is read or written.
pub const ONLY_PATH: u32 = 0o10_000_000;
/// Reading does not change when it was read.
const NO_READ_TIME: u32 = 0o1_000_000;
/// A file with no name, in the directory that the path says.
pub const UNNAMED: u32 = 0o20_000_000;
/// Fail if it is a link.
pub const NO_FOLLOW: u32 = 0o400_000;
/// Close it when running another program.
pub const CLOSE_ON_EXEC: u32 = 0o2_000_000;

/// What an open file leads to.
#[derive(Debug, Clone)]
pub enum What {
    /// A terminal, as programs have it.
    Terminal(Common<Terminal>),
    /// The other end, of who has made it.
    Master(Common<Terminal>),
    /// Something in the tree.
    Node(Id),
    /// A live file, and what it said when it was read.
    Text(Id, Text),
    /// The end of a pipe to read.
    Reader(Common<Pipe>),
    /// The end of a pipe to write.
    Writer(Common<Pipe>),
    /// A pipe with a name, opened for both things.
    Both(Common<Pipe>),
    /// A socket.
    Socket(Common<Socket>),
    /// `eventfd`.
    Counter(Common<Counter>),
    /// `timerfd`.
    Timer(Common<Timer>),
    /// `signalfd`: a bit for each signal.
    Signals(u64),
    /// `epoll`.
    List(Common<List>),
    /// `inotify`.
    Notifier(Common<Notifier>),
    /// Messages with a name: `mq_open`.
    Queue(Common<Queue>),
    /// A process: `pidfd_open`.
    Process(Common<Handle>),
    /// The memory of one: `/proc/PID/mem`.
    Memory(u32),
    /// A device of USB.
    Usb(Common<Opened>),
    /// The reports of one.
    Reports(Common<Reader>),
    /// Something of the cards that processes share, by its number.
    #[cfg_attr(unix, expect(dead_code, reason = "only for Windows"))]
    Lent(Rc<u64>),
}

/// An open file. Copies of a descriptor share it, and with it the position.
#[derive(Debug)]
pub struct Open {
    /// Where it leads.
    pub what: What,
    /// How it was opened.
    pub flags: u32,
    offset: u64,
    /// Of a directory: its entries when it began to be read.
    listing: Vec<(String, u64, u8)>,
    /// Whether it may have locks.
    pub locked: bool,
}

/// A number of the program for an open file.
#[derive(Debug, Clone)]
pub struct Descriptor {
    open: Rc<RefCell<Open>>,
    close_on_exec: bool,
}

/// What the program has open, and where it is.
#[derive(Debug)]
pub struct Files {
    table: Vec<Option<Descriptor>>,
    /// What it can use at most, now and if it asks, in the order of Linux.
    pub limits: [[u64; 2]; 16],
    /// The current directory.
    pub current: Id,
    /// Where paths start for it: `chroot`.
    pub root: Id,
    /// Permissions that new files do not get.
    pub mask: u32,
    /// What the last call has changed, for those who wait for it.
    pub wakes: Vec<Key>,
    /// What the last call has to wait for.
    pub waits: Waits,
    /// The group and the session of the process.
    pub place: (u32, u32),
    /// Signals to send, and to which group.
    pub signals: Vec<(u32, u32)>,
    /// Signals to send to a process, with their cause.
    pub told: Vec<(u32, Info)>,
    /// Locks that go away with what the last call has closed.
    pub released: Vec<(Owner, Option<Id>)>,
    /// What the disk has to have before the current call ends.
    pub must_last: Option<Id>,
    /// Whether the process may have locks of its own.
    pub has_locks: bool,
    /// Named pipes that threads are waiting to open: which thread, the pipe, and whether to
    /// write.
    opening: Vec<(u32, Common<Pipe>, bool)>,
    opened_before: u64,
    /// Whether the process that made this one waits for it to run another program.
    pub holds_parent: bool,
    /// Which of the spaces of mounts it is in, by its node, or the root for the first one. All see the same, but
    /// programs look at whether theirs is another.
    pub space: Id,
    /// What waits for the answers of `io_submit`, by the address of its context.
    pub rings: BTreeMap<u64, Common<Ring>>,
}

/// Fills `buffer` with random bytes.
pub fn random(buffer: &mut [u8]) -> Result<(), Errno> {
    let done = crate::facts::random(buffer);
    if done { Ok(()) } else { Err(Errno::IO) }
}

impl Files {
    /// With the three standard ones.
    pub fn new() -> Self {
        Self {
            table: Vec::new(),
            limits: LIMITS,
            current: ROOT,
            root: ROOT,
            mask: 0o022,
            wakes: Vec::new(),
            waits: Waits::default(),
            released: Vec::new(),
            must_last: None,
            place: (0, 0),
            signals: Vec::new(),
            told: Vec::new(),
            has_locks: false,
            opening: Vec::new(),
            opened_before: 0,
            holds_parent: true,
            space: ROOT,
            rings: BTreeMap::new(),
        }
    }

    fn descriptor(&self, number: u64) -> Result<&Descriptor, Errno> {
        // Only the low half counts: programs pass an `int`.
        let entry = self.table.get(number as u32 as usize);
        entry.and_then(Option::as_ref).ok_or(Errno::BADF)
    }

    /// How large the stack of a program can be. All of it is there from the beginning, so for one with no
    /// limit it is some size.
    pub fn stack(&self) -> u64 {
        match self.limits[STACK][0] {
            u64::MAX => 64 << 20,
            size => size.min(1 << 30) & !0xffff,
        }
    }

    /// Where a descriptor leads, if it is good for more than having it.
    pub fn what(&self, number: u64) -> Result<What, Errno> {
        if self.flags(number)? & ONLY_PATH != 0 {
            return Err(Errno::BADF);
        }
        self.what_there(number)
    }

    /// The same, also for one opened with `O_PATH`.
    pub fn what_there(&self, number: u64) -> Result<What, Errno> {
        Ok(self.descriptor(number)?.open.borrow().what.clone())
    }

    /// The node of a descriptor, which has to have one.
    pub fn node(&self, number: u64) -> Result<Id, Errno> {
        self.what(number)?;
        self.node_there(number)
    }

    /// The same, also for one opened with `O_PATH`.
    pub fn node_there(&self, number: u64) -> Result<Id, Errno> {
        match self.what_there(number)? {
            What::Node(id) => Ok(id),
            _ => Err(Errno::INVAL),
        }
    }

    /// How it was opened.
    pub fn flags(&self, number: u64) -> Result<u32, Errno> {
        Ok(self.descriptor(number)?.open.borrow().flags)
    }

    /// Changes what can be changed of how it was opened.
    pub fn set_flags(&mut self, number: u64, flags: u32) -> Result<(), Errno> {
        const CAN: u32 = APPEND | NO_WAIT;
        let mut open = self.descriptor(number)?.open.borrow_mut();
        if open.flags & ONLY_PATH != 0 {
            return Err(Errno::BADF);
        }
        open.flags = open.flags & !CAN | flags & CAN;
        Ok(())
    }

    /// Whether it closes when running another program.
    pub fn closes_on_exec(&self, number: u64) -> Result<bool, Errno> {
        Ok(self.descriptor(number)?.close_on_exec)
    }

    /// Changes whether it closes when running another program.
    pub fn set_close_on_exec(&mut self, number: u64, close: bool) -> Result<(), Errno> {
        self.descriptor(number)?;
        if let Some(Some(descriptor)) = self.table.get_mut(number as u32 as usize) {
            descriptor.close_on_exec = close;
        }
        Ok(())
    }

    fn put(&mut self, lowest: usize, descriptor: Descriptor) -> Result<u64, Errno> {
        let free = (lowest..self.table.len()).find(|&n| self.table[n].is_none());
        let number = free.unwrap_or(self.table.len().max(lowest));
        if number >= MOST || number as u64 >= self.limits[OPEN][0] {
            return Err(Errno::MFILE);
        }
        if number >= self.table.len() {
            self.table.resize(number + 1, None);
        }
        self.table[number] = Some(descriptor);
        Ok(number as u64)
    }

    /// Opens a path from `from`.
    pub fn open(
        &mut self,
        tree: &mut Tree,
        from: Id,
        path: &str,
        flags: u32,
        mode: u32,
    ) -> Result<u64, Errno> {
        let writes = flags & 3 != 0;
        let mut made = false;
        if flags & CREATE != 0 && path.ends_with('/') {
            return Err(Errno::ISDIR);
        }
        // What only is for having it takes no other flags.
        let flags = if flags & ONLY_PATH != 0 {
            flags & (ONLY_PATH | DIRECTORY | NO_FOLLOW | CLOSE_ON_EXEC)
        } else {
            flags
        };
        let found = match tree.find(from, path, flags & NO_FOLLOW == 0) {
            Err(Errno::NOENT) if flags & CREATE != 0 => {
                // The name may be a link to something that is not there yet.
                let mut path = path.to_owned();
                let mut from = from;
                while let Ok(link) = tree.find(from, &path, false)
                    && let Kind::Link(target) = &tree.node(link).kind
                {
                    from = tree.place(from, &path)?.0;
                    path.clone_from(target);
                }
                let (directory, name) = tree.place(from, &path)?;
                let node =
                    crate::tree::Node::new(Kind::File(Data::default()), mode & 0o7777 & !self.mask);
                made = true;
                tree.add(directory, name, node)?
            }
            Ok(_) if flags & CREATE != 0 && flags & EXCLUSIVE != 0 => return Err(Errno::EXIST),
            other => {
                let id = other?;
                if flags & UNNAMED == UNNAMED {
                    tree.entries(id)?;
                    tree.allow(id, WRITE | RUN)?;
                    let kind = Kind::File(Data::default());
                    let node = crate::tree::Node::new(kind, mode & 0o7777 & !self.mask);
                    let id = tree.add_unnamed(node);
                    tree.hold(id);
                    return self.add(What::Node(id), flags & !(UNNAMED | CLOSE_ON_EXEC), flags);
                }
                let rights = match flags & 3 {
                    _ if flags & ONLY_PATH != 0 => 0,
                    0 => READ,
                    1 => WRITE,
                    _ => READ | WRITE,
                };
                tree.allow(id, rights)?;
                if flags & CREATE != 0 && matches!(tree.node(id).kind, Kind::Directory(..)) {
                    return Err(Errno::ISDIR);
                }
                if flags & NO_READ_TIME != 0 && flags & ONLY_PATH == 0 {
                    tree.allow_owner(id)?;
                }
                id
            }
        };
        let node = tree.node(found);
        match (&node.live, &node.kind) {
            _ if flags & ONLY_PATH != 0 => {}
            (live, kind)
                if flags & DIRECTORY != 0
                    && !matches!(live, Some(Live::Open(_)))
                    && !matches!(kind, Kind::Directory(..)) =>
            {
                return Err(Errno::NOTDIR);
            }
            // A link of `/proc` to something that is not in the tree: the same, opened again.
            (Some(Live::Open(what)), _) => {
                let what = what.clone();
                return self.open_again(tree, what, flags);
            }
            (Some(Live::About(Topic::Memory, process, _)), _) => {
                return self.add(What::Memory(*process), flags & !CLOSE_ON_EXEC, flags);
            }
            (Some(_), Kind::File(_)) => {
                tree.need(found)?;
                let text = Rc::new(Vec::new());
                let number = self.add(What::Text(found, text), flags & !CLOSE_ON_EXEC, flags)?;
                tree.hold(found);
                return Ok(number);
            }
            (_, &Kind::Device(device)) if device.is_terminal() => {
                return self.open_terminal(tree, device, flags);
            }
            (_, &Kind::Device(device @ (Device::Usb(..) | Device::Reports(_)))) => {
                return self.open_usb(tree, found, device, flags);
            }
            (_, &Kind::Device(device @ (Device::Serial(..) | Device::Port(_)))) => {
                return self.open_port(tree, device, flags);
            }
            (_, Kind::Fifo(pipe)) => {
                let pipe = pipe.clone();
                pipe.borrow_mut().node = Some(found);
                return self.open_fifo(&pipe, flags);
            }
            _ => {}
        }
        if writes && flags & ONLY_PATH == 0 && matches!(tree.node(found).kind, Kind::File(_)) {
            tree.may_change(found)?;
            if !made {
                tree.no_more_rights(found)?;
            }
            if flags & TRUNCATE != 0 && !made {
                tree.cut(found, 0)?;
            }
            tree.keep(found);
        }
        match &tree.node(found).kind {
            Kind::Directory(..) if writes => return Err(Errno::ISDIR),
            Kind::Directory(..) => {}
            _ if flags & DIRECTORY != 0 => return Err(Errno::NOTDIR),
            _ if flags & ONLY_PATH != 0 => {}
            Kind::Link(_) => return Err(Errno::LOOP),
            Kind::Socket => return Err(Errno::NXIO),
            Kind::File(_) | Kind::Device(_) | Kind::Fifo(_) => {}
        }
        let open = Open {
            what: What::Node(found),
            flags: flags & !(CREATE | EXCLUSIVE | TRUNCATE | CLOSE_ON_EXEC),
            offset: 0,
            listing: Vec::new(),
            locked: false,
        };
        let number = self.put(
            0,
            Descriptor {
                open: Rc::new(RefCell::new(open)),
                close_on_exec: flags & CLOSE_ON_EXEC != 0,
            },
        )?;
        tree.hold(found);
        if flags & ONLY_PATH == 0 {
            tree.tell(found, notify::OPEN);
        }
        Ok(number)
    }

    /// Closes a descriptor.
    pub fn close(&mut self, tree: &mut Tree, number: u64) -> Result<(), Errno> {
        self.descriptor(number)?;
        if let Some(descriptor) = self.table[number as u32 as usize].take() {
            if self.has_locks
                && let What::Node(id) = descriptor.open.borrow().what
            {
                // Whatever descriptor they were asked with.
                let owner = Owner::Process(processes::current());
                self.released.push((owner, Some(id)));
            }
            if let What::Queue(queue) = &descriptor.open.borrow().what {
                queue.borrow_mut().forget(processes::current());
            }
            self.drop_descriptor(tree, descriptor);
        }
        Ok(())
    }

    /// Closes all the descriptors from one to another, or leaves them to be closed on `exec`.
    pub fn close_range(
        &mut self,
        tree: &mut Tree,
        from: u64,
        to: u64,
        on_exec: bool,
    ) -> Result<(), Errno> {
        if from > to {
            return Err(Errno::INVAL);
        }
        for number in from..=to.min(self.table.len() as u64) {
            if on_exec {
                let _ = self.set_close_on_exec(number, true);
            } else {
                let _ = self.close(tree, number);
            }
        }
        Ok(())
    }

    /// All that is open.
    pub fn all(&self) -> Vec<(usize, What)> {
        let all = self.table.iter().enumerate();
        all.filter_map(|(n, d)| Some((n, d.as_ref()?.open.borrow().what.clone())))
            .collect()
    }

    /// Position and flags of an open file.
    pub fn position(&self, number: u64) -> (u64, u32) {
        self.descriptor(number).map_or((0, 0), |d| {
            let open = d.open.borrow();
            (open.offset, open.flags)
        })
    }

    /// What tells an open file from the others.
    pub fn address(&self, number: u64) -> Result<usize, Errno> {
        let open = &self.descriptor(number)?.open;
        open.borrow_mut().locked = true;
        Ok(Rc::as_ptr(open) as usize)
    }

    /// Where positions count from: 0, the start; 1, where it is; 2, the end.
    pub fn place(&self, tree: &Tree, number: u64, from: u64) -> Result<u64, Errno> {
        let open = self.descriptor(number)?.open.borrow();
        match (from, &open.what) {
            (0, _) => Ok(0),
            (1, _) => Ok(open.offset),
            (2, What::Node(id)) => match &tree.node(*id).kind {
                Kind::File(contents) => Ok(contents.size()),
                _ => Ok(0),
            },
            (2, _) => Ok(0),
            _ => Err(Errno::INVAL),
        }
    }

    /// Changes the position.
    pub fn go_to(&self, number: u64, offset: u64) -> Result<(), Errno> {
        self.descriptor(number)?.open.borrow_mut().offset = offset;
        Ok(())
    }

    /// Opens again what is not in the tree.
    fn open_again(&mut self, tree: &Tree, what: What, flags: u32) -> Result<u64, Errno> {
        let writes = flags & 3 != 0;
        let what = match what {
            What::Reader(pipe) | What::Writer(pipe) | What::Both(pipe) => {
                if flags & 3 == READ_WRITE {
                    return self.open_both(&pipe, flags);
                }
                let mut p = pipe.borrow_mut();
                if writes {
                    p.writers += 1;
                } else {
                    p.readers += 1;
                }
                drop(p);
                if writes {
                    What::Writer(pipe)
                } else {
                    What::Reader(pipe)
                }
            }
            What::Socket(_) | What::Master(_) => return Err(Errno::NXIO),
            What::Terminal(terminal) => {
                self.use_terminal(&terminal, tree, false);
                What::Terminal(terminal)
            }
            other => other,
        };
        let how = flags & (3 | NO_WAIT | APPEND);
        self.add(what, how, flags)
    }

    /// Opens a pipe to read and write, which never waits.
    fn open_both(&mut self, pipe: &Common<Pipe>, flags: u32) -> Result<u64, Errno> {
        let mut p = pipe.borrow_mut();
        p.readers += 1;
        p.writers += 1;
        p.opened = p.opened.map(|n| n + 1);
        p.changes += 1;
        drop(p);
        self.wakes.push(key(pipe));
        self.add(What::Both(pipe.clone()), flags & (3 | NO_WAIT), flags)
    }

    /// Opens a pipe with a name, which waits until somebody has the other end.
    fn open_fifo(&mut self, pipe: &Common<Pipe>, flags: u32) -> Result<u64, Errno> {
        if flags & 3 == READ_WRITE {
            return self.open_both(pipe, flags);
        }
        let thread = processes::thread();
        let writes = flags & 3 == WRITE_ONLY;
        let is_mine = |o: &(u32, Common<Pipe>, bool)| o.0 == thread && Rc::ptr_eq(&o.1, pipe);
        let mut p = pipe.borrow_mut();
        if !self.opening.iter().any(is_mine) {
            if writes && flags & NO_WAIT != 0 && p.readers == 0 {
                return Err(Errno::NXIO);
            }
            if writes {
                p.writers += 1;
            } else {
                p.readers += 1;
            }
            p.opened[usize::from(writes)] += 1;
            p.changes += 1;
            self.wakes.push(key(pipe));
            let other = p.opened[usize::from(!writes)];
            self.opening.push((thread, pipe.clone(), writes));
            self.opened_before = other;
        }
        let others = if writes { p.readers } else { p.writers };
        // Somebody may have come and gone.
        let came = p.opened[usize::from(!writes)] != self.opened_before;
        if others == 0 && !came && flags & NO_WAIT == 0 {
            self.waits.keys.push(key(pipe));
            return Err(Errno::WAIT);
        }
        drop(p);
        self.opening.retain(|o| !is_mine(o));
        let what = if writes {
            What::Writer(pipe.clone())
        } else {
            What::Reader(pipe.clone())
        };
        self.add(what, flags & (3 | NO_WAIT), flags)
    }

    /// Forgets the pipe that a thread was opening, when a signal has interrupted it.
    pub fn stop_opening(&mut self) {
        let thread = processes::thread();
        while let Some(at) = self.opening.iter().position(|o| o.0 == thread) {
            let (_, pipe, writes) = self.opening.remove(at);
            let mut p = pipe.borrow_mut();
            if writes {
                p.writers -= 1;
            } else {
                p.readers -= 1;
            }
            p.changes += 1;
            self.wakes.push(key(&pipe));
        }
    }

    /// Closes what a descriptor had, if it was the last one for it.
    pub fn drop_descriptor(&mut self, tree: &mut Tree, descriptor: Descriptor) {
        let mut left = vec![descriptor];
        while let Some(descriptor) = left.pop() {
            let address = Rc::as_ptr(&descriptor.open) as usize;
            let Some(open) = Rc::into_inner(descriptor.open) else {
                continue;
            };
            let open = open.into_inner();
            if open.locked {
                self.released.push((Owner::Open(address), None));
                self.released.push((Owner::Whole(address), None));
            }
            match open.what {
                What::Node(id) => {
                    match open.flags {
                        flags if flags & ONLY_PATH != 0 => {}
                        flags if flags & 3 != 0 => tree.tell(id, notify::CLOSE_WRITE),
                        _ => tree.tell(id, notify::CLOSE_OTHER),
                    }
                    tree.release(id);
                }
                What::Text(id, _) => tree.release(id),
                What::Notifier(notifier) => {
                    drop(notifier);
                    tree.watches.clean();
                }
                What::Reader(pipe) => {
                    let mut p = pipe.borrow_mut();
                    p.readers -= 1;
                    p.freed += 1;
                    self.wakes.push(key(&pipe));
                }
                What::Writer(pipe) => {
                    let mut p = pipe.borrow_mut();
                    p.writers -= 1;
                    p.changes += 1;
                    self.wakes.push(key(&pipe));
                }
                What::Both(pipe) => {
                    let mut p = pipe.borrow_mut();
                    p.readers -= 1;
                    p.writers -= 1;
                    p.changes += 1;
                    p.freed += 1;
                    self.wakes.push(key(&pipe));
                }
                What::Terminal(terminal) => {
                    terminal.borrow_mut().close();
                    let port = terminal.borrow().port;
                    self.wakes
                        .extend(port.and_then(|p| tree.ports.closed(p, &terminal)));
                    self.wakes.push(key(&terminal));
                }
                What::Master(terminal) => {
                    if let Some(group) = tree.close_terminal(&terminal) {
                        self.signals.push((group, HANG_UP));
                    }
                    self.wakes.push(key(&terminal));
                }
                What::Usb(opened) => tree.usb.close(&opened.borrow(), &mut self.wakes),
                What::Reports(reader) => {
                    tree.usb.close_reader(&reader.borrow(), &mut self.wakes);
                }
                What::Socket(socket) => {
                    left.extend(socket.borrow_mut().close(&mut self.wakes));
                }
                _ => {}
            }
        }
    }

    /// The open file of a descriptor.
    pub fn open_file(&self, number: u64) -> Result<Common<Open>, Errno> {
        self.what(number)?;
        Ok(self.descriptor(number)?.open.clone())
    }

    /// Opens something that has no path. `how` are the flags that it keeps, and `flags` the ones
    /// that it was made with.
    pub fn add(&mut self, what: What, how: u32, flags: u32) -> Result<u64, Errno> {
        let open = Open {
            what,
            flags: how,
            offset: 0,
            listing: Vec::new(),
            locked: false,
        };
        self.put(
            0,
            Descriptor {
                open: common(open),
                close_on_exec: flags & CLOSE_ON_EXEC != 0,
            },
        )
    }

    /// A descriptor to send to another process.
    pub fn share(&self, number: u64) -> Result<Descriptor, Errno> {
        self.descriptor(number).cloned()
    }

    /// Takes a descriptor that another process has sent.
    pub fn receive(&mut self, descriptor: Descriptor, close_on_exec: bool) -> Result<u64, Errno> {
        self.put(
            0,
            Descriptor {
                close_on_exec,
                ..descriptor
            },
        )
    }

    /// What a child has.
    pub fn fork(&self) -> Self {
        Self {
            limits: self.limits,
            table: self.table.clone(),
            current: self.current,
            root: self.root,
            mask: self.mask,
            wakes: Vec::new(),
            waits: Waits::default(),
            released: Vec::new(),
            must_last: None,
            place: self.place,
            signals: Vec::new(),
            told: Vec::new(),
            has_locks: false,
            opening: Vec::new(),
            opened_before: 0,
            holds_parent: true,
            space: self.space,
            rings: BTreeMap::new(),
        }
    }

    /// Closes everything.
    pub fn close_all(&mut self, tree: &mut Tree) {
        for number in 0..self.table.len() {
            let _ = self.close(tree, number as u64);
        }
    }

    /// Closes what the next program is not to have.
    pub fn exec(&mut self, tree: &mut Tree) {
        self.holds_parent = false;
        self.rings.clear();
        for number in 0..self.table.len() {
            if self.table[number].as_ref().is_some_and(|d| d.close_on_exec) {
                let _ = self.close(tree, number as u64);
            }
        }
    }

    /// Makes a pipe, and returns its two ends.
    pub fn pipe(&mut self, tree: &mut Tree, flags: u32) -> Result<(u64, u64), Errno> {
        let pipe = common(Pipe::new(SIZE, false));
        let reader = self.add(What::Reader(pipe.clone()), flags & NO_WAIT, flags)?;
        let how = WRITE_ONLY | flags & NO_WAIT;
        match self.add(What::Writer(pipe), how, flags) {
            Ok(writer) => Ok((reader, writer)),
            Err(error) => {
                self.close(tree, reader)?;
                Err(error)
            }
        }
    }

    /// Ends a call that would have to wait, if the file was opened not to.
    fn or_again(open: &Open, answer: Result<u64, Errno>) -> Result<u64, Errno> {
        match answer {
            Err(Errno::WAIT) if open.flags & NO_WAIT != 0 => Err(Errno::AGAIN),
            other => other,
        }
    }

    /// Another descriptor for the same, the first free from `lowest`.
    pub fn copy(&mut self, number: u64, lowest: u64, close_on_exec: bool) -> Result<u64, Errno> {
        self.descriptor(number)?;
        if lowest >= self.limits[OPEN][0].min(MOST as u64) {
            return Err(Errno::INVAL);
        }
        let open = self.descriptor(number)?.open.clone();
        self.put(
            lowest as usize,
            Descriptor {
                open,
                close_on_exec,
            },
        )
    }

    /// Another descriptor for the same, with a given number.
    pub fn copy_to(
        &mut self,
        tree: &mut Tree,
        number: u64,
        to: u64,
        close_on_exec: bool,
    ) -> Result<u64, Errno> {
        self.descriptor(number)?;
        if to >= self.limits[OPEN][0].min(MOST as u64) {
            return Err(Errno::BADF);
        }
        if number != to {
            let _ = self.close(tree, to);
            self.copy(number, to, close_on_exec)?;
        }
        Ok(to)
    }

    /// Reads at `at`, or where the file goes, which then moves on.
    pub fn read(
        &mut self,
        tree: &Tree,
        number: u64,
        buffer: &mut [u8],
        at: Option<u64>,
    ) -> Result<u64, Errno> {
        let open = self.descriptor(number)?.open.clone();
        let mut open = open.borrow_mut();
        if open.flags & 3 == WRITE_ONLY || open.flags & ONLY_PATH != 0 {
            return Err(Errno::BADF);
        }
        let id = match &open.what {
            What::Node(id) => *id,
            What::Text(id, text) => {
                let start = at.unwrap_or(open.offset);
                let new = if start == 0 {
                    // From the start, it says how things are now.
                    tree.need(*id)?;
                    match &tree.node(*id).kind {
                        Kind::File(contents) => Rc::new(contents.to_vec()),
                        _ => return Err(Errno::INVAL),
                    }
                } else {
                    text.clone()
                };
                let left = new.get(start as usize..).unwrap_or_default();
                let size = left.len().min(buffer.len());
                buffer[..size].copy_from_slice(&left[..size]);
                open.what = What::Text(*id, new);
                if at.is_none() {
                    open.offset += size as u64;
                }
                return Ok(size as u64);
            }
            What::Memory(_) => return Err(Errno::ELSEWHERE),
            _ if at.is_some() => return Err(Errno::SPIPE),
            What::Terminal(_) | What::Master(_) => {
                let what = open.what.clone();
                let answer = self.read_terminal(&what, buffer);
                return Self::or_again(&open, answer);
            }
            What::Writer(_) => return Err(Errno::BADF),
            What::Reader(pipe) | What::Both(pipe) => {
                let taken = pipe.borrow_mut().take(buffer, false);
                let answer = match taken {
                    _ if buffer.is_empty() => Ok(0),
                    Ok(taken) => {
                        if taken.was_full {
                            self.wakes.push(key(pipe));
                        }
                        Ok(taken.size as u64)
                    }
                    Err(error) => {
                        self.waits.keys.push(key(pipe));
                        Err(error)
                    }
                };
                return Self::or_again(&open, answer);
            }
            What::Usb(opened) => {
                let all = tree.usb.described(&opened.borrow())?;
                let start = (open.offset as usize).min(all.len());
                let size = buffer.len().min(all.len() - start);
                buffer[..size].copy_from_slice(&all[start..start + size]);
                open.offset += size as u64;
                return Ok(size as u64);
            }
            What::Reports(reader) => {
                let answer = usb::read(reader, buffer, &mut self.waits);
                return Self::or_again(&open, answer);
            }
            other => {
                let answer = poll::read(other, buffer, &mut self.waits, &mut self.wakes);
                return Self::or_again(&open, answer);
            }
        };
        let start = at.unwrap_or(open.offset);
        tree.ready(id, start, start.saturating_add(buffer.len() as u64))?;
        match &tree.node(id).kind {
            Kind::File(contents) => {
                let start = usize::try_from(at.unwrap_or(open.offset)).unwrap_or(usize::MAX);
                let left = contents.get(start..).unwrap_or_default();
                let size = left.len().min(buffer.len());
                buffer[..size].copy_from_slice(&left[..size]);
                if at.is_none() {
                    open.offset += size as u64;
                }
                if size > 0 {
                    tree.tell(id, notify::ACCESS);
                }
                Ok(size as u64)
            }
            Kind::Directory(..) => Err(Errno::ISDIR),
            Kind::Link(_) | Kind::Socket | Kind::Fifo(_) => Err(Errno::INVAL),
            Kind::Device(Device::Null) => Ok(0),
            Kind::Device(Device::Zero | Device::Full) => {
                buffer.fill(0);
                Ok(buffer.len() as u64)
            }
            Kind::Device(Device::Random) => {
                random(buffer)?;
                Ok(buffer.len() as u64)
            }
            // Opening them leads to something else.
            Kind::Device(_) => Err(Errno::IO),
        }
    }

    /// Writes at `at`, or where the file goes, which then moves on.
    pub fn write(
        &mut self,
        tree: &mut Tree,
        number: u64,
        bytes: &[u8],
        at: Option<u64>,
    ) -> Result<u64, Errno> {
        let open = self.descriptor(number)?.open.clone();
        let mut open = open.borrow_mut();
        if open.flags & 3 == 0 {
            return Err(Errno::BADF);
        }
        let id = match &open.what {
            What::Node(id) => *id,
            // What can be changed there is of no use here.
            What::Text(..) => return Ok(bytes.len() as u64),
            What::Memory(_) => return Err(Errno::ELSEWHERE),
            _ if at.is_some() => return Err(Errno::SPIPE),
            What::Terminal(_) | What::Master(_) => {
                let what = open.what.clone();
                let answer = self.write_terminal(&what, bytes);
                return Self::or_again(&open, answer);
            }
            What::Reader(_) => return Err(Errno::BADF),
            What::Writer(pipe) | What::Both(pipe) => {
                let size = pipe.borrow().room(bytes.len());
                let part = &bytes[..size];
                let given = pipe.borrow_mut().give(part, Address::None, Vec::new());
                let answer = match given {
                    Ok(()) => {
                        self.wakes.push(crate::pipe::data(pipe));
                        Ok(size as u64)
                    }
                    Err(error) => {
                        self.waits.keys.push(key(pipe));
                        Err(error)
                    }
                };
                return Self::or_again(&open, answer);
            }
            other => {
                let answer = poll::write(other, bytes, &mut self.waits, &mut self.wakes);
                return Self::or_again(&open, answer);
            }
        };
        tree.ready_to_write(id)?;
        let node = tree.node_mut(id);
        if matches!(node.kind, Kind::Device(Device::Full)) {
            return Err(Errno::NOSPC);
        }
        let Kind::File(contents) = &mut node.kind else {
            // Directories do not open to write, and the devices take everything.
            return Ok(bytes.len() as u64);
        };
        let start = if open.flags & APPEND != 0 {
            contents.len() as u64
        } else {
            at.unwrap_or(open.offset)
        };
        let end = start
            .checked_add(bytes.len() as u64)
            .filter(|&end| end <= LARGEST)
            .ok_or(Errno::FBIG)?;
        if !bytes.is_empty() {
            let old = contents.size();
            if node.seals & WRITES != 0 || end > old && node.seals & GROWS != 0 {
                return Err(Errno::PERM);
            }
            let most = self.limits[LENGTH][0];
            let bytes = match most.checked_sub(start) {
                _ if end <= most => bytes,
                None | Some(0) => return Err(Errno::TOO_LONG),
                Some(room) => &bytes[..room as usize],
            };
            let end = start + bytes.len() as u64;
            contents.write(start, bytes)?;
            node.changed = now();
            tree.wrote(id, start.min(old), end);
            tree.tell(id, notify::MODIFY);
            if open.flags & LASTS != 0 {
                self.must_last = Some(id);
            }
            if at.is_none() {
                open.offset = end;
            }
            return Ok(bytes.len() as u64);
        }
        if at.is_none() {
            open.offset = end;
        }
        Ok(bytes.len() as u64)
    }

    /// Changes the size of an open file.
    pub fn resize(&self, tree: &mut Tree, number: u64, size: u64) -> Result<(), Errno> {
        if self.flags(number)? & 3 == 0 {
            return Err(Errno::INVAL);
        }
        if size > self.limits[LENGTH][0] {
            return Err(Errno::TOO_LONG);
        }
        resize(tree, self.node(number)?, size)
    }

    /// Moves the position of an open file.
    pub fn seek(&self, tree: &Tree, number: u64, by: i64, from: u64) -> Result<u64, Errno> {
        let mut open = self.descriptor(number)?.open.borrow_mut();
        let id = match open.what {
            _ if open.flags & ONLY_PATH != 0 => return Err(Errno::BADF),
            What::Node(id) | What::Text(id, _) => id,
            What::Memory(_) => {
                open.offset = match from {
                    0 => by.cast_unsigned(),
                    1 => open.offset.wrapping_add_signed(by),
                    _ => return Err(Errno::INVAL),
                };
                return Ok(open.offset);
            }
            _ => return Err(Errno::SPIPE),
        };
        let start = match (from, &tree.node(id).kind) {
            // The next data, and the next hole: there is only the one at the end.
            (3 | 4, Kind::File(contents)) => {
                let (at, size) = (by.cast_unsigned(), contents.size());
                if at >= size {
                    return Err(Errno::NXIO);
                }
                open.offset = if from == 3 { at } else { size };
                return Ok(open.offset);
            }
            (0, _) => 0,
            (1, _) => open.offset,
            (2, Kind::File(contents)) => contents.size(),
            (2, _) => 0,
            _ => return Err(Errno::INVAL),
        };
        open.offset = start
            .checked_add_signed(by)
            .filter(|&at| at <= i64::MAX as u64)
            .ok_or(Errno::INVAL)?;
        Ok(open.offset)
    }

    /// The next entries of a directory, for `getdents64`, in at most `size` bytes.
    pub fn list(&self, tree: &Tree, number: u64, size: usize) -> Result<Vec<u8>, Errno> {
        let mut open = self.descriptor(number)?.open.borrow_mut();
        let What::Node(id) = open.what else {
            return Err(Errno::NOTDIR);
        };
        let entries = tree.entries(id)?;
        if open.offset == 0 {
            // Reading goes on from a copy, for nothing to be missed if entries go meanwhile.
            open.listing = [(".", id), ("..", tree.parent(id))]
                .into_iter()
                .chain(entries.iter().map(|(name, &id)| (name.as_str(), id)))
                .map(|(name, id)| {
                    let node = tree.node(id);
                    let kind = (node.type_bits() >> 12) as u8;
                    (name.to_owned(), node.number, kind)
                })
                .collect();
        }
        let mut out = Vec::new();
        while let Some((name, node, kind)) = open.listing.get(open.offset as usize) {
            let name = silobox_common::encode(name);
            let length = (19 + name.len() + 1).next_multiple_of(8);
            if out.len() + length > size {
                if out.is_empty() {
                    return Err(Errno::INVAL);
                }
                break;
            }
            let end = out.len() + length;
            out.extend(node.to_le_bytes());
            out.extend((open.offset + 1).to_le_bytes());
            out.extend((length as u16).to_le_bytes());
            out.push(*kind);
            out.extend(&name[..]);
            out.resize(end, 0);
            open.offset += 1;
        }
        tree.tell(id, notify::ACCESS);
        Ok(out)
    }
}

/// Changes the size of a file.
pub fn resize(tree: &mut Tree, id: Id, size: u64) -> Result<(), Errno> {
    if size > LARGEST {
        return Err(Errno::FBIG);
    }
    let node = tree.node(id);
    if let Kind::File(contents) = &node.kind {
        let old = contents.size();
        if size < old && node.seals & SHRINKS != 0 || size > old && node.seals & GROWS != 0 {
            return Err(Errno::PERM);
        }
    }
    match &tree.node(id).kind {
        Kind::File(_) => tree.cut(id, size),
        Kind::Directory(..) => Err(Errno::ISDIR),
        _ => Err(Errno::INVAL),
    }
}
