//! Folders of Windows inside a container.
//!
//! Their files are kept in memory like the others, as Linux does with those of a disk. What is
//! not there yet is asked for: the call stops with `HOST`, a thread of the supervisor looks at
//! the disk without the lock, and the call is tried again. Names are made and taken away in the
//! disk before the call ends. Contents and owners are written soon after, or when the program
//! says that it needs them there. Other threads watch what Windows changes.
//!
//! Only the supervisor touches the disk.

use std::cell::Cell;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::c_void;
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::ptr::null_mut;
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_CLOSE_SOURCE, DuplicateHandle, HANDLE,
};
use windows_sys::Win32::System::Memory::{
    MEMORY_MAPPED_VIEW_ADDRESS, PrefetchVirtualMemory, SECTION_MAP_EXECUTE, SECTION_MAP_READ,
    SECTION_QUERY, UnmapViewOfFile2, WIN32_MEMORY_RANGE_ENTRY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, INFINITE, PROCESS_DUP_HANDLE, PROCESS_VM_OPERATION, WaitForSingleObject,
};

use crate::data::{Data, Pages, SMALL, STORE};
use crate::disk::{self, Changes, Entry, Owner, What};
use crate::errno::Errno;
use crate::kernel::Kernel;
use crate::notify;
use crate::processes::{self, me};
use crate::shared::{self, kernel};
use crate::tree::{Id, Kind, Node, ROOT, Tree};

/// Threads that look at the disk.
const THREADS: usize = 8;
/// How long changes wait to be written, for more to come.
const PATIENCE: Duration = Duration::from_millis(10);
/// The least that is read of a large file, and what is read when it goes on.
const PIECE: u64 = 256 << 10;
const AHEAD: u64 = 2 << 20;
/// Files of this size or more are not copied while nobody changes them: Windows puts them in the
/// memory of the processes.
const LARGE: u64 = 4 << 20;
/// The most that is read at once.
const LARGEST: u64 = 4 << 20;
/// Files that programs change in their memory are written every second only up to this size.
const OFTEN: u64 = 16 << 20;

/// Pieces of a file, in order and apart from each other.
#[derive(Debug, Default)]
pub struct Ranges(Vec<(u64, u64)>);

impl Ranges {
    /// Adds a piece, joined to those that it touches.
    fn add(&mut self, mut start: u64, mut end: u64) {
        if start >= end {
            return;
        }
        let from = self.0.partition_point(|r| r.1 < start);
        let to = self.0.partition_point(|r| r.0 <= end);
        if from < to {
            start = start.min(self.0[from].0);
            end = end.max(self.0[to - 1].1);
        }
        self.0.splice(from..to, [(start, end)]);
    }

    fn has(&self, start: u64, end: u64) -> bool {
        let at = self.0.partition_point(|r| r.1 < end);
        start >= end || self.0.get(at).is_some_and(|r| r.0 <= start)
    }

    /// What is missing in a piece.
    fn gaps(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut at = start;
        for &(from, to) in &self.0 {
            if from >= end {
                break;
            }
            if from > at {
                out.push((at, from));
            }
            at = at.max(to);
        }
        if at < end {
            out.push((at, end));
        }
        out
    }

    fn cut(&mut self, size: u64) {
        self.0.retain(|r| r.0 < size);
        if let Some(last) = self.0.last_mut() {
            last.1 = last.1.min(size);
        }
    }
}

/// What a node has if it is also in the disk of Windows.
#[derive(Debug, Default)]
pub struct Host {
    /// The folder that it is in.
    mount: u32,
    /// The directories where it is, with its name in each. None for the folder itself.
    at: Vec<(Id, String)>,
    /// How many more names it has in the disk, in directories that nobody has looked at yet.
    elsewhere: u32,
    /// Whether it is not in the disk yet, as it is new. It has to be written.
    missing: bool,
    /// For directories: whether their entries are here.
    known: bool,
    /// For files: what is here, and what of it the disk does not have.
    loaded: Ranges,
    dirty: Ranges,
    /// The smallest size that it has had since the disk has not had it. There, what was above it
    /// has to become zeros.
    resized: Option<u64>,
    /// Whether the disk does not have its owner, mode and time.
    restyled: bool,
    /// Whether it is in the list of what has to be written, and whether it is being written.
    queued: bool,
    writing: bool,
    /// Whether the disk has another time, as setting it is slow.
    untimed: bool,
    /// Whether programs may change it in their memory.
    mapped: bool,
    /// For files: whether their contents have to be in the memory of the container, as a program
    /// changes them, or Windows cannot put them there.
    kept: bool,
    /// Whether somebody has wanted it since the last time that this was looked at.
    wanted: Cell<bool>,
    /// Its size and its time in the disk, when they were last seen.
    seen: (u64, i64),
}

/// A folder of Windows.
#[derive(Debug)]
struct Mount {
    root: Id,
    path: String,
    read_only: bool,
    /// Where it is in the container.
    target: String,
    /// Whether what is new can get to the disk a little later, as nobody else looks at it.
    alone: bool,
}

/// Something to ask the disk.
#[derive(Debug, Clone, Hash)]
pub enum Ask {
    /// The entries of a directory.
    List(Id, String),
    /// A piece of a file, that has this size.
    Load(Id, String, (u64, u64), u64),
    /// To have a file, that has this size, without a copy.
    Map(Id, String, u64),
    /// To have in the process that asks the file that is in this place.
    Give(u64),
    Make(String, What, Owner),
    /// `true` for a directory.
    Remove(String, bool),
    Rename(String, String),
    /// Another name for a file.
    Name(String, String),
    /// To write all that a file has, and wait until the disk has it.
    Sync(Id),
    SyncAll,
    /// To have in the disk something new.
    Settle(Id),
    /// The same with what is new in a directory.
    SettleIn(Id),
}

impl Ask {
    /// The paths whose names it changes.
    fn changes(&self) -> Vec<&str> {
        match self {
            Self::Make(p, ..) | Self::Remove(p, _) => vec![p],
            Self::Rename(from, to) | Self::Name(from, to) => vec![from, to],
            _ => Vec::new(),
        }
    }
}

#[derive(Debug)]
struct Asked {
    ask: Ask,
    /// Who waits for it: its process, or 0 for the supervisor, and its event.
    process: u32,
    event: usize,
    answer: Option<Result<u64, Errno>>,
    /// Whether the disk has refused, as there was already something.
    refused: bool,
    /// Whether the disk may have done it already.
    started: bool,
}

/// What a thread has to do.
#[derive(Debug, Clone)]
enum Work {
    Ask(u64),
    /// To write a file: its place and its number.
    Write(Id, u64),
    /// To see how something is, in the folder with this number and at this path of the disk.
    See(String),
}

/// The folders of a container.
#[derive(Debug, Default)]
pub struct Folders {
    mounts: Vec<Mount>,
    asks: BTreeMap<u64, Asked>,
    last: u64,
    work: VecDeque<Work>,
    /// The events of the threads with nothing to do.
    idle: Vec<usize>,
    /// What has changed, by its place and its number.
    dirty: Vec<(Id, u64)>,
    /// What programs may change in their memory.
    mapped: Vec<(Id, u64)>,
    /// The files that Windows has put in memory, by their place in the tree and their number.
    there: Vec<(Id, u64)>,
    /// Which processes of Windows have the files that are in each place: the handle of the process,
    /// and the one that it has.
    given: Vec<(u64, usize, u64)>,
    /// The files with several names: by their folder and what tells them apart in the disk, their
    /// place and their number.
    several: BTreeMap<(u32, u64), (Id, u64)>,
    /// The event of the thread that sends to write, if it has nothing to do.
    writer: Option<usize>,
    /// How many bytes of files are in memory, and how many there may be.
    cached: u64,
    most: u64,
}

/// What the disk has answered in the call that is being tried.
#[derive(Debug, Clone, Copy, Default)]
pub struct Answers([Option<(u64, Result<u64, Errno>)>; 8]);

fn number_of(ask: &Ask) -> u64 {
    let mut hasher = DefaultHasher::new();
    ask.hash(&mut hasher);
    hasher.finish()
}

impl Folders {
    fn push(&mut self, work: Work) {
        self.work.push_back(work);
        if let Some(event) = self.idle.pop() {
            shared::wake(event);
        }
    }

    /// The folders, for `/proc/mounts`: where they are, and whether they can be changed.
    pub fn all(&self) -> impl Iterator<Item = (&str, bool)> {
        self.mounts.iter().map(|m| (&*m.target, !m.read_only))
    }

    /// Whether somebody is about to say here that this path has changed, or something above it.
    fn expects(&self, path: &str) -> bool {
        let mut waiting = self.asks.values().filter(|a| !a.refused);
        waiting.any(|asked| asked.ask.changes().iter().any(|p| is_in(path, p)))
    }

    /// Whether this path is changing: the disk may have it, or something above it, with a name
    /// that is not here yet.
    fn moves(&self, path: &str) -> bool {
        let mut going = self.asks.values().filter(|a| a.started && !a.refused);
        going.any(|asked| asked.ask.changes().iter().any(|p| is_in(path, p)))
    }

    /// Whether somebody else is changing the names that this would change, or what is above or
    /// under them.
    fn crosses(&self, ask: &Ask) -> bool {
        let own = ask.changes();
        !own.is_empty()
            && self
                .asks
                .values()
                .filter(|a| a.started && !a.refused)
                .any(|other| {
                    let theirs = other.ask.changes();
                    let cross = |a: &str| theirs.iter().any(|b| is_in(a, b) || is_in(b, a));
                    own.iter().any(|a| cross(a))
                })
    }

    /// Forgets what a process that has ended was waiting for. What it did in the disk has to be
    /// seen by the others.
    pub fn end(&mut self, process: u32) {
        let mut left = Vec::new();
        self.asks.retain(|_, asked| {
            if asked.process == process {
                left.extend(asked.ask.changes().iter().map(|&p| p.to_owned()));
            }
            asked.process != process
        });
        for path in left {
            self.push(Work::See(path));
        }
    }

    /// The folder of a path of the disk, and the rest of the path.
    fn split<'a>(&self, path: &'a str) -> Option<(usize, &'a str)> {
        self.mounts.iter().enumerate().find_map(|(i, m)| {
            let rest = path.strip_prefix(m.path.as_str())?;
            Some((i, rest.strip_prefix('\\')?))
        })
    }
}

/// Whether a path is this one, or is under it.
fn is_in(path: &str, above: &str) -> bool {
    let rest = path.strip_prefix(above);
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

fn owner(node: &Node) -> Owner {
    Owner {
        user: node.user,
        group: node.group,
        mode: node.mode,
    }
}

impl Tree {
    /// Asks the disk something, or says what it has answered.
    fn ask(&self, ask: Ask) -> Result<u64, Errno> {
        let number = number_of(&ask);
        let known = self.answers.0.iter().flatten().find(|a| a.0 == number);
        if let Some((_, answer)) = known
            && (answer.is_err() || !matches!(ask, Ask::List(..) | Ask::Load(..)))
        {
            return *answer;
        }
        *self.asked.borrow_mut() = Some(ask);
        Err(Errno::HOST)
    }

    /// Whether the disk has already done something in this call. Then it only has to be said here,
    /// and asking for anything else before would let others see it half done.
    fn is_done(&self, ask: &Ask) -> bool {
        let number = number_of(ask);
        let mut known = self.answers.0.iter().flatten();
        known.any(|a| a.0 == number && a.1.is_ok())
    }

    /// How many names something has in directories that nobody has looked at yet.
    pub fn names_elsewhere(&self, id: Id) -> u32 {
        self.node(id).host.as_ref().map_or(0, |h| h.elsewhere)
    }

    /// Where something is in the disk.
    fn there(&self, mut id: Id) -> Result<String, Errno> {
        let mut parts = Vec::new();
        loop {
            let host = self.node(id).host.as_ref().ok_or(Errno::NOENT)?;
            let Some((above, name)) = host.at.first() else {
                let mut path = self.folders.mounts[host.mount as usize].path.clone();
                for part in parts.into_iter().rev() {
                    path = path + "\\" + part;
                }
                return Ok(path);
            };
            parts.push(name.as_str());
            id = *above;
        }
    }

    fn there_in(&self, directory: Id, name: &str) -> Result<String, Errno> {
        Ok(self.there(directory)? + "\\" + &disk::name_there(name))
    }

    /// Makes sure that the entries of a directory are here.
    pub fn need_entries(&self, id: Id) -> Result<(), Errno> {
        if let Some(host) = &self.node(id).host
            && !host.known
            && matches!(self.node(id).kind, Kind::Directory(..))
        {
            self.ask(Ask::List(id, self.there(id)?))?;
        }
        Ok(())
    }

    /// The pages of a file that Windows has put in memory.
    pub fn there_now(&self, id: Id) -> Option<&Rc<Pages>> {
        match &self.node(id).kind {
            Kind::File(data) => data.there(),
            _ => None,
        }
    }

    /// Makes sure that this process has a file that Windows has put in memory.
    pub fn take_file(&self, place: u64, size: u64) -> Result<(), Errno> {
        if !shared::has_file(place) {
            let section = self.ask(Ask::Give(place))? as HANDLE;
            shared::take_file(place, size, section).map_err(|_| Errno::NOMEM)?;
        }
        Ok(())
    }

    /// If a file is large and nobody is changing it, makes Windows put it in memory, and in this
    /// process, instead of having a copy. Its contents may not be there yet.
    pub fn take_there(&self, id: Id) -> Result<(), Errno> {
        let node = self.node(id);
        if let Some(pages) = self.there_now(id) {
            if let Some(host) = &node.host {
                host.wanted.set(true);
            }
            return self.take_file(pages.offset(), pages.size());
        }
        if can_be_there(node) {
            let Kind::File(data) = &node.kind else {
                return Ok(());
            };
            // If it cannot be, it is read as the small ones.
            if self.ask(Ask::Map(id, self.there(id)?, data.size())) == Err(Errno::HOST) {
                return Err(Errno::HOST);
            }
        }
        Ok(())
    }

    /// Makes the contents of a file be in the memory of the container from now on, for them to be
    /// changed.
    pub fn keep(&mut self, id: Id) {
        let node = self.node_mut(id);
        let (Some(host), Kind::File(data)) = (&mut node.host, &mut node.kind) else {
            return;
        };
        host.kept = true;
        if data.there().is_some() {
            *data = Data::away(data.size());
            host.loaded = Ranges::default();
        }
    }

    /// Makes sure that a piece of a file is here.
    pub fn ready(&self, id: Id, start: u64, end: u64) -> Result<(), Errno> {
        self.take_there(id)?;
        let node = self.node(id);
        let (Some(host), Kind::File(data)) = (&node.host, &node.kind) else {
            return Ok(());
        };
        let size = data.size();
        let (mut start, mut end) = (start.min(size), end.min(size));
        if size <= SMALL as u64 {
            (start, end) = (0, size);
        }
        if host.loaded.has(start, end) && !matches!(data, Data::Away(1..)) {
            return Ok(());
        }
        // More than asked if it is being read in order.
        let goes_on = start > 0 && host.loaded.has(start - 1, start);
        start = start / PIECE * PIECE;
        end = end.max(start + if goes_on { AHEAD } else { PIECE });
        end = end.next_multiple_of(PIECE).min(size);
        self.ask(Ask::Load(id, self.there(id)?, (start, end), size))?;
        Ok(())
    }

    /// Makes sure that a file is all here.
    pub fn ready_all(&self, id: Id) -> Result<(), Errno> {
        self.ready(id, 0, u64::MAX)
    }

    /// Makes sure that a file can be written.
    pub fn ready_to_write(&mut self, id: Id) -> Result<(), Errno> {
        self.may_change(id)?;
        self.keep(id);
        let node = self.node_mut(id);
        let (Some(_), Kind::File(data)) = (&node.host, &mut node.kind) else {
            return Ok(());
        };
        let size = data.size();
        if size <= SMALL as u64 {
            return self.ready_all(id);
        }
        if matches!(data, Data::Away(_)) {
            *data = Data::blank(size)?;
        }
        Ok(())
    }

    /// Fails if it is in a folder that is only to be read.
    pub fn may_change(&self, id: Id) -> Result<(), Errno> {
        match &self.node(id).host {
            Some(h) if self.folders.mounts[h.mount as usize].read_only => Err(Errno::ROFS),
            _ => Ok(()),
        }
    }

    /// The number of the folder where it is, or 0.
    pub fn mount_of(&self, id: Id) -> u32 {
        self.node(id).host.as_ref().map_or(0, |h| h.mount + 1)
    }

    /// Takes note of something that the disk does not have yet.
    fn changed(&mut self, id: Id, change: impl FnOnce(&mut Host)) {
        let node = self.node_mut(id);
        let number = node.number;
        let Some(host) = &mut node.host else {
            return;
        };
        change(host);
        if !std::mem::replace(&mut host.queued, true) {
            self.folders.dirty.push((id, number));
            if let Some(event) = self.folders.writer.take() {
                shared::wake(event);
            }
        }
    }

    /// To be called after writing in a file.
    pub fn wrote(&mut self, id: Id, start: u64, end: u64) {
        self.changed(id, |host| {
            host.loaded.add(start, end);
            host.dirty.add(start, end);
        });
    }

    /// To be called after changing the owner, the mode or the time of something.
    pub fn restyled(&mut self, id: Id) {
        self.changed(id, |host| host.restyled = true);
    }

    /// To be called when a program is going to change a file, all of it here, in its memory.
    pub fn maps(&mut self, id: Id) {
        let node = self.node_mut(id);
        let number = node.number;
        if let Some(host) = &mut node.host
            && !std::mem::replace(&mut host.mapped, true)
        {
            self.folders.mapped.push((id, number));
        }
    }

    /// Changes the size of a file.
    pub fn cut(&mut self, id: Id, size: u64) -> Result<(), Errno> {
        self.may_change(id)?;
        if size > 0 {
            self.ready_to_write(id)?;
        }
        let node = self.node_mut(id);
        let Kind::File(data) = &mut node.kind else {
            return Err(Errno::INVAL);
        };
        let old = data.size();
        if size == 0 && matches!(data, Data::Away(_)) {
            *data = Data::default();
        }
        data.resize(size)?;
        node.changed = crate::tree::now();
        self.changed(id, |host| {
            host.loaded.cut(size);
            host.dirty.cut(size);
            host.loaded.add(old, size);
            host.resized = Some(host.resized.map_or(size, |least| least.min(size)));
        });
        self.tell(id, notify::MODIFY);
        Ok(())
    }

    /// Makes in the disk what is going to be added to a directory, if it is of a folder.
    /// Sockets and pipes are only here.
    pub fn make_there(
        &self,
        directory: Id,
        name: &str,
        node: &Node,
    ) -> Result<Option<Box<Host>>, Errno> {
        let Some(above) = &self.node(directory).host else {
            return Ok(None);
        };
        self.may_change(directory)?;
        let what = match &node.kind {
            Kind::File(_) => What::File(0),
            Kind::Directory(..) => What::Directory,
            Kind::Link(to) => What::Link(to.clone()),
            _ => return Ok(None),
        };
        let missing = self.folders.mounts[above.mount as usize].alone;
        if !missing {
            self.settled(directory)?;
            self.ask(Ask::Make(
                self.there_in(directory, name)?,
                what,
                owner(node),
            ))?;
        }
        Ok(Some(Box::new(Host {
            mount: above.mount,
            at: vec![(directory, disk::name_there(name))],
            known: true,
            missing,
            ..Host::default()
        })))
    }

    /// To be called after adding what [`Tree::make_there`] has not made.
    pub fn made(&mut self, id: Id) {
        if self.node(id).host.as_ref().is_some_and(|h| h.missing) {
            self.restyled(id);
        }
    }

    /// Whether something is not in the disk, nor on its way.
    fn is_only_here(&self, id: Id) -> bool {
        let host = self.node(id).host.as_ref();
        host.is_some_and(|h| h.missing && !h.writing)
    }

    /// Makes sure that something new is in the disk.
    fn settled(&self, id: Id) -> Result<(), Errno> {
        if self.node(id).host.as_ref().is_some_and(|h| h.missing) {
            self.ask(Ask::Settle(id))?;
        }
        Ok(())
    }

    /// Gives something another name in the disk too.
    pub fn name_there(&mut self, directory: Id, name: &str, id: Id) -> Result<(), Errno> {
        let node = self.node(id);
        let (to, from) = (&self.node(directory).host, &node.host);
        match (to, from) {
            (None, None) => Ok(()),
            (Some(to), Some(from)) if to.mount == from.mount && !from.at.is_empty() => {
                self.may_change(directory)?;
                self.settled(id)?;
                self.settled(directory)?;
                self.ask(Ask::Name(self.there(id)?, self.there_in(directory, name)?))?;
                let place = (directory, disk::name_there(name));
                if let Some(host) = &mut self.node_mut(id).host {
                    host.at.push(place);
                }
                Ok(())
            }
            // One that had no name.
            (Some(_), None) if node.names == node.held => {
                let host = self.make_there(directory, name, node)?;
                let node = self.node_mut(id);
                node.host = host;
                let size = match &node.kind {
                    Kind::File(data) => data.size(),
                    _ => 0,
                };
                self.wrote(id, 0, size);
                Ok(())
            }
            _ => Err(Errno::XDEV),
        }
    }

    /// Makes sure that a file can go from the disk: whoever has it open keeps it.
    fn ready_to_go(&self, id: Id) -> Result<(), Errno> {
        let node = self.node(id);
        match &node.host {
            Some(host) if host.at.is_empty() => Err(Errno::BUSY),
            Some(host) if host.at.len() == 1 && node.held > 0 => {
                self.take_there(id)?;
                match self.there_now(id) {
                    Some(_) => Ok(()),
                    None => self.ready_all(id),
                }
            }
            _ => Ok(()),
        }
    }

    /// Before a file loses a name, makes sure that the disk has all of it if there are more names,
    /// that are not known here.
    fn written_for_others(&self, id: Id) -> Result<(), Errno> {
        if let Some(host) = &self.node(id).host
            && host.elsewhere > 0
            && (host.queued || host.writing)
        {
            self.ask(Ask::Settle(id))?;
        }
        Ok(())
    }

    /// Takes something away from the disk, before doing it here.
    pub fn remove_there(&self, directory: Id, name: &str, id: Id) -> Result<(), Errno> {
        self.may_change(directory)?;
        if self.is_only_here(id) {
            return Ok(());
        }
        if self.node(id).host.is_some() {
            let is_directory = matches!(self.node(id).kind, Kind::Directory(..));
            let ask = Ask::Remove(self.there_in(directory, name)?, is_directory);
            if !self.is_done(&ask) {
                self.written_for_others(id)?;
                self.settled(id)?;
                self.ready_to_go(id)?;
            }
            match self.ask(ask) {
                // Windows was quicker.
                Err(Errno::NOENT) => {}
                other => drop(other?),
            }
        }
        Ok(())
    }

    /// Moves something in the disk, before doing it here.
    pub fn rename_there(&self, from: (Id, &str), to: (Id, &str), id: Id) -> Result<(), Errno> {
        self.may_change(from.0)?;
        self.may_change(to.0)?;
        if self.mount_of(from.0) != self.mount_of(to.0) {
            return Err(Errno::XDEV);
        }
        let node = self.node(id);
        if node.host.as_ref().is_some_and(|h| h.at.is_empty()) {
            return Err(Errno::BUSY);
        }
        let old = self.entries(to.0)?.get(to.1).copied();
        if self.is_only_here(id) && old.is_none_or(|old| self.is_only_here(old)) {
            return Ok(());
        }
        if node.host.is_none() {
            return Ok(());
        }
        let ask = Ask::Rename(self.there_in(from.0, from.1)?, self.there_in(to.0, to.1)?);
        if self.is_done(&ask) {
            return Ok(());
        }
        // The disk has one of them, so it has to see it: what was there is not lost until the new
        // one is whole, and nobody finds it empty.
        if let Some(host) = &node.host
            && (host.missing || host.queued && matches!(node.kind, Kind::File(_)))
        {
            self.ask(Ask::Settle(id))?;
        }
        self.settled(to.0)?;
        if let Some(old) = old {
            if !self.is_only_here(old) || matches!(self.node(old).kind, Kind::Directory(..)) {
                self.settled(old)?;
            }
            self.written_for_others(old)?;
            self.ready_to_go(old)?;
        }
        self.ask(ask)?;
        Ok(())
    }

    /// Forgets that something was in a place of the disk.
    pub fn leave(&mut self, directory: Id, name: &str, id: Id) {
        let node = self.node_mut(id);
        if let Some(host) = &mut node.host {
            let name = disk::name_there(name);
            host.at.retain(|p| p.0 != directory || p.1 != name);
            if host.at.is_empty() {
                node.host = None;
            }
        }
    }

    /// Takes note of another place.
    pub fn arrive(&mut self, directory: Id, name: &str, id: Id) {
        if let Some(host) = &mut self.node_mut(id).host {
            host.at.push((directory, disk::name_there(name)));
        }
    }

    /// Waits until the disk has all that a file has.
    pub fn sync(&self, id: Id) -> Result<u64, Errno> {
        match &self.node(id).host {
            Some(_) if matches!(self.node(id).kind, Kind::File(_)) => self.ask(Ask::Sync(id)),
            Some(host) if self.folders.mounts[host.mount as usize].alone => {
                self.ask(Ask::SettleIn(id))
            }
            _ => Ok(0),
        }
    }

    /// The same, for all the files.
    pub fn sync_all(&self) -> Result<u64, Errno> {
        if self.folders.mounts.is_empty() {
            return Ok(0);
        }
        self.ask(Ask::SyncAll)
    }

    /// Puts here something that has been found in the disk.
    fn found(&mut self, directory: Id, mount: u32, entry: &Entry) {
        let key = (mount, entry.index);
        if entry.names > 1
            && let Some(&(id, number)) = self.folders.several.get(&key)
            && self.node(id).number == number
            && self.node(id).host.is_some()
            && self.name(directory, &entry.name, id).is_ok()
        {
            // Another name of one that is here.
            self.arrive(directory, &entry.name, id);
            if let Some(host) = &mut self.node_mut(id).host {
                host.elsewhere = host.elsewhere.saturating_sub(1);
            }
            return;
        }
        let (kind, size) = match &entry.what {
            What::File(size) => (Kind::File(Data::away(*size)), *size),
            What::Directory => (self.directory(directory), 0),
            What::Link(to) => (Kind::Link(to.clone()), 0),
        };
        let node = Node {
            user: entry.owner.user,
            group: entry.owner.group,
            changed: disk::time(entry.written),
            host: Some(Box::new(Host {
                mount,
                at: vec![(directory, disk::name_there(&entry.name))],
                seen: (size, entry.written),
                elsewhere: entry.names.saturating_sub(1),
                ..Host::default()
            })),
            ..Node::new(kind, entry.owner.mode)
        };
        let id = self.put_found(directory, &entry.name, node);
        if entry.names > 1 {
            let number = self.node(id).number;
            self.folders.several.insert(key, (id, number));
        }
    }

    /// The same, for something that somebody has just made in Windows.
    fn found_now(&mut self, directory: Id, mount: u32, entry: &Entry) {
        self.found(directory, mount, entry);
        let made = self.entries_as_they_are(directory);
        if let Some(&id) = made.and_then(|e| e.get(&entry.name)) {
            self.tell_entry(directory, &entry.name, id, notify::CREATE);
            if matches!(entry.what, What::File(_)) {
                self.tell(id, notify::CLOSE_WRITE);
            }
        }
    }

    /// Makes something be as it is in the disk, unless what is here is newer.
    fn renew(&mut self, id: Id, entry: &Entry) {
        let node = self.node_mut(id);
        let Some(host) = &mut node.host else {
            return;
        };
        if host.queued || host.writing || host.mapped {
            return;
        }
        host.elsewhere = entry.names.saturating_sub(host.at.len() as u32);
        let size = match entry.what {
            What::File(size) => size,
            _ => 0,
        };
        (node.mode, node.user, node.group) =
            (entry.owner.mode, entry.owner.user, entry.owner.group);
        if host.seen == (size, entry.written) {
            return;
        }
        host.seen = (size, entry.written);
        node.changed = disk::time(entry.written);
        if let Kind::File(data) = &mut node.kind {
            *data = Data::away(size);
            host.loaded = Ranges::default();
            host.kept = false;
            // Who did it in Windows has already closed it, or will write more.
            self.tell(id, notify::MODIFY);
            self.tell(id, notify::CLOSE_WRITE);
        }
    }

    /// Frees the contents of the files that can be read again.
    fn spare(&mut self, but: Id) {
        let mut left = 0;
        for id in 0..self.count() {
            let node = self.node_mut(id);
            let (Some(host), Kind::File(data)) = (&mut node.host, &mut node.kind) else {
                continue;
            };
            let shared = match data {
                Data::Pages(pages) if pages.is_there() => continue,
                Data::Pages(pages) => Rc::strong_count(pages) > 1 || pages.mapped.get(),
                Data::Away(_) => continue,
                _ => false,
            };
            let used =
                shared || host.missing || host.queued || host.writing || host.mapped || id == but;
            if used {
                left += data.size();
            } else {
                *data = Data::away(data.size());
                host.loaded = Ranges::default();
                host.kept = false;
            }
        }
        self.folders.cached = left;
    }

    /// Puts here a piece of a file that has come from the disk.
    fn load(&mut self, id: Id, size: u64, start: u64, end: u64, bytes: &[u8]) -> Result<(), Errno> {
        let node = self.node_mut(id);
        let (Some(host), Kind::File(data)) = (&mut node.host, &mut node.kind) else {
            return Ok(());
        };
        if data.size() != size {
            // It has changed meanwhile, and whoever wants it will ask again.
            return Ok(());
        }
        if data.there().is_some() {
            host.loaded.add(start, end);
            return Ok(());
        }
        if bytes.is_empty() {
            // It was in memory by Windows, and is not any more.
            return Ok(());
        }
        if matches!(data, Data::Away(_)) {
            *data = Data::blank(size)?;
        }
        for (from, to) in host.loaded.gaps(start, end) {
            data.write(from, &bytes[(from - start) as usize..(to - start) as usize])?;
        }
        host.loaded.add(start, end);
        self.folders.cached += bytes.len() as u64;
        if self.folders.cached > self.folders.most {
            self.spare(id);
        }
        Ok(())
    }
}

/// Whether Windows may put a file in memory instead of having a copy.
fn can_be_there(node: &Node) -> bool {
    let (Some(host), Kind::File(data)) = (&node.host, &node.kind) else {
        return false;
    };
    let is_free = match data {
        Data::Away(_) => true,
        Data::Pages(pages) => {
            !pages.is_fixed() && !pages.mapped.get() && Rc::strong_count(pages) == 1
        }
        _ => false,
    };
    let changes = host.missing
        || host.kept
        || host.queued
        || host.writing
        || host.mapped
        || host.resized.is_some();
    is_free && !changes && data.size() >= LARGE
}

/// Makes Windows put a file in memory, for whoever wants it.
fn put_there(id: Id, path: &str, size: u64) -> Result<u64, Errno> {
    let section = disk::to_map(path, size).and_then(|f| shared::section_of(&f));
    let left = kernel(|k| {
        let node = k.tree.node_mut(id);
        let good = can_be_there(node);
        let number = node.number;
        let (Some(host), Kind::File(data)) = (&mut node.host, &mut node.kind) else {
            return section;
        };
        if !good || data.size() != size {
            return section;
        }
        let done = section.and_then(|section| {
            let place = shared::store().place(size)?;
            shared::take_file(place, size, section).ok()?;
            Some(place)
        });
        let Some(place) = done else {
            host.kept = true;
            return section;
        };
        *data = Data::Pages(Pages::there(place, size));
        host.loaded = Ranges::default();
        host.wanted.set(true);
        k.tree.folders.there.push((id, number));
        None
    });
    if let Some(section) = left {
        // SAFETY: just made, and nobody else has it.
        unsafe { CloseHandle(section) };
    }
    Ok(0)
}

/// Gives a process the section of the file that is in a place.
fn give(place: u64, process: Option<u32>) -> Result<u64, Errno> {
    let section = kernel(|_| shared::section(place)).ok_or(Errno::IO)?.0;
    let mut out = null_mut();
    // SAFETY: the handles are right. The process may end at any time, and then this fails.
    unsafe {
        let rights = PROCESS_DUP_HANDLE | PROCESS_VM_OPERATION;
        let process = shared::open_process(process.unwrap_or(0), rights);
        if process.is_null() {
            return Err(Errno::IO);
        }
        let rights = SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_EXECUTE;
        let me = GetCurrentProcess();
        if DuplicateHandle(me, section, process, &mut out, rights, 0, 0) == 0 {
            CloseHandle(process);
            return Err(Errno::IO);
        }
        let item = (place, process as usize, out as u64);
        kernel(|k| k.tree.folders.given.push(item));
    }
    Ok(out as u64)
}

/// Lets the files go that nobody uses, for Windows to do what it wants with them. With `idle`,
/// also those that nobody has wanted for a while.
fn let_files_go(idle: bool) {
    let given = kernel(|k| {
        let tree = &mut k.tree;
        let mut there = std::mem::take(&mut tree.folders.there);
        there.retain(|&(id, number)| {
            let node = tree.node_mut(id);
            let same = node.number == number;
            let (Some(host), Kind::File(data)) = (&mut node.host, &mut node.kind) else {
                return false;
            };
            let Some(pages) = data.there().filter(|_| same) else {
                return false;
            };
            let wanted = !idle || host.wanted.take() || Rc::strong_count(pages) > 1;
            if !wanted {
                *data = Data::away(data.size());
                host.loaded = Ranges::default();
            }
            wanted
        });
        tree.folders.there = there;
        let gone = shared::store().gone();
        if gone.is_empty() {
            return Vec::new();
        }
        for &place in &gone {
            if let Some(section) = shared::leave_file(place) {
                // SAFETY: nobody uses it any more.
                unsafe { CloseHandle(section) };
            }
        }
        let given = &mut tree.folders.given;
        let out = shared::privately(|| {
            let of_those = given.iter().filter(|g| gone.contains(&g.0));
            of_those.copied().collect::<Vec<_>>()
        });
        given.retain(|g| !gone.contains(&g.0));
        out
    });
    for (place, process, section) in given {
        let process = process as HANDLE;
        // SAFETY: the process has them for this place, which nobody uses any more nor will be used
        // again. If it has ended, this does nothing. Only the list had the handle.
        unsafe {
            let view = MEMORY_MAPPED_VIEW_ADDRESS {
                Value: (STORE as u64 + place) as *mut c_void,
            };
            UnmapViewOfFile2(process, view, 0);
            let none = null_mut();
            let section = section as HANDLE;
            DuplicateHandle(
                process,
                section,
                none,
                none.cast(),
                0,
                0,
                DUPLICATE_CLOSE_SOURCE,
            );
            CloseHandle(process);
        }
    }
}

/// Brings a piece of a file that Windows has put in memory, without the lock.
fn bring(place: u64, start: u64, end: u64) {
    const PAGE: u64 = crate::memory::PAGE;
    let range = WIN32_MEMORY_RANGE_ENTRY {
        VirtualAddress: (STORE as u64 + place + start) as *mut c_void,
        NumberOfBytes: (end - start) as usize,
    };
    // SAFETY: whoever calls this has the pages, so they stay there. If the disk fails, so does
    // the read, and there is nothing to do.
    unsafe {
        PrefetchVirtualMemory(GetCurrentProcess(), 1, &range, 0);
        for at in (start..end).step_by(PAGE as usize) {
            ((STORE as u64 + place + at) as *const u8).read_volatile();
        }
    }
}

/// A call that may have to ask the disk.
#[derive(Default)]
pub struct Asking {
    answers: Answers,
    ticket: Option<u64>,
}

impl Asking {
    /// Tries the call. If the answer is `HOST`, [`Asking::wait`] has to be called, without the
    /// lock, and then this again.
    pub fn attempt<T>(
        &mut self,
        k: &mut Kernel,
        f: impl FnOnce(&mut Kernel) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        k.tree.answers = self.answers;
        let result = f(k);
        k.tree.answers = Answers::default();
        if let Some(ticket) = self.ticket.take() {
            k.tree.folders.asks.remove(&ticket);
        }
        if !matches!(result, Err(Errno::HOST)) {
            return result;
        }
        let Some(ask) = k.tree.asked.borrow_mut().take() else {
            return Err(Errno::IO);
        };
        let is_first = shared::is_first();
        let (process, event) = if is_first {
            (0, 0)
        } else {
            let event = me(k, |p| processes::split(p).0.event);
            (processes::current(), event)
        };
        let folders = &mut k.tree.folders;
        folders.last += 1;
        let ticket = folders.last;
        let asked = Asked {
            ask,
            process,
            event,
            answer: None,
            refused: false,
            started: false,
        };
        folders.asks.insert(ticket, asked);
        if !is_first {
            folders.push(Work::Ask(ticket));
        }
        self.ticket = Some(ticket);
        result
    }

    /// Waits until the disk has answered.
    pub fn wait(&mut self) {
        let Some(ticket) = self.ticket else {
            return;
        };
        let is_first = shared::is_first();
        if is_first {
            serve(ticket);
        }
        let (number, answer) = loop {
            let done = kernel(|k| match k.tree.folders.asks.get(&ticket) {
                Some(asked) => match asked.answer {
                    Some(answer) => Ok((number_of(&asked.ask), answer)),
                    None => Err(asked.event),
                },
                None => Ok((0, Err(Errno::IO))),
            });
            match done {
                Ok(done) => break done,
                // SAFETY: the handle is never closed.
                Err(event) => unsafe { WaitForSingleObject(shared::event(event), INFINITE) },
            };
        };
        if answer == Err(Errno::HOST) {
            // It has to be asked again.
            return;
        }
        let all = &mut self.answers.0;
        // One that is asked again takes the place of the old one.
        let old = all.iter().position(|a| a.is_some_and(|a| a.0 == number));
        let place = old.or_else(|| all.iter().position(Option::is_none));
        all[place.unwrap_or(0)] = Some((number, answer));
    }
}

/// Does something with the state that may need the disk.
pub fn settle<T>(mut f: impl FnMut(&mut Kernel) -> Result<T, Errno>) -> Result<T, Errno> {
    let mut asking = Asking::default();
    loop {
        match kernel(|k| asking.attempt(k, &mut f)) {
            Err(Errno::HOST) => asking.wait(),
            other => return other,
        }
    }
}

/// Answers something that has been asked.
fn serve(ticket: u64) {
    let mut waited = false;
    let ask = loop {
        let ask = kernel(|k| {
            let folders = &mut k.tree.folders;
            let ask = &folders.asks.get(&ticket)?.ask;
            if folders.crosses(ask) {
                return Some(None);
            }
            let ask = shared::privately(|| ask.clone());
            if let Some(asked) = folders.asks.get_mut(&ticket) {
                if waited {
                    // Its paths may be others now.
                    asked.answer = Some(Err(Errno::HOST));
                    shared::wake(asked.event);
                    return None;
                }
                // From now on nobody begins to use those names.
                asked.started = true;
            }
            Some(Some(ask))
        });
        match ask {
            None => return,
            Some(Some(ask)) => break ask,
            Some(None) => {
                waited = true;
                wait_for_some();
            }
        }
    };
    let changes: Vec<String> = ask.changes().into_iter().map(str::to_owned).collect();
    let process = kernel(|k| {
        let asked = k.tree.folders.asks.get(&ticket)?;
        let process = k.processes.get(&asked.process)?;
        Some(k.slots[process.slot].process)
    });
    let answer = look(ask, process);
    if answer == Err(Errno::EXIST)
        && let Some(path) = changes.last()
    {
        wait_for_name(path, ticket);
    }
    let gone = kernel(|k| {
        let asked = k.tree.folders.asks.get_mut(&ticket);
        let gone = asked.is_none();
        if let Some(asked) = asked {
            asked.answer = Some(answer);
            shared::wake(asked.event);
        }
        gone
    });
    if gone {
        changes.iter().for_each(|path| see(path));
    }
}

/// The disk has a name that was not here. Waits until it is, for whoever is told that it exists
/// to find it.
fn wait_for_name(path: &str, ticket: u64) {
    kernel(|k| {
        if let Some(asked) = k.tree.folders.asks.get_mut(&ticket) {
            asked.refused = true;
        }
    });
    // Another program may have just made it, and be about to say it.
    for _ in 0..1000 {
        if !kernel(|k| k.tree.folders.expects(path)) {
            break;
        }
        std::thread::sleep(Duration::from_micros(500));
    }
    see(path);
}

/// Makes something here be as it is in the disk.
fn see(path: &str) {
    let split = kernel(|k| {
        let split = k.tree.folders.split(path);
        split.map(|(mount, rest)| (mount, shared::privately(|| rest.to_owned())))
    });
    if let Some((mount, rest)) = split {
        noticed(mount, &[rest]);
    }
}

/// Does what `ask` says. `process` is the one of Windows that wants it.
fn look(ask: Ask, process: Option<u32>) -> Result<u64, Errno> {
    for path in ask.changes() {
        wait_for_users(path);
        let_go(path);
    }
    match ask {
        Ask::List(id, _) => {
            let all = with_path(id, disk::list)?;
            kernel(|k| {
                let tree = &mut k.tree;
                let Some(host) = &mut tree.node_mut(id).host else {
                    return Ok(0);
                };
                if std::mem::replace(&mut host.known, true) {
                    return Ok(0);
                }
                let mount = host.mount;
                for entry in &all {
                    if !tree.has_live(id, &entry.name) {
                        tree.found(id, mount, entry);
                    }
                }
                Ok(0)
            })
        }
        Ask::Map(id, _, size) => with_path(id, |path| put_there(id, path, size)),
        Ask::Give(place) => give(place, process),
        Ask::Load(id, _, (mut start, end), size) => {
            // With the pages in the hand, for them not to go away.
            let there = kernel(|k| k.tree.there_now(id).cloned());
            if let Some(pages) = there {
                if end <= pages.size() {
                    bring(pages.offset(), start, end);
                }
                return kernel(|k| {
                    drop(pages);
                    k.tree.load(id, size, start, end, &[]).map(|()| 0)
                });
            }
            while start < end {
                let part = (end - start).min(LARGEST) as usize;
                let (mut bytes, whole) = with_path(id, |path| disk::read(path, start, part))?;
                if whole != size && is_other(id, size)? {
                    // Whoever wants it asks again.
                    return Ok(0);
                }
                // It may be shorter by now. Whoever watches it will tell.
                bytes.resize(part, 0);
                kernel(|k| k.tree.load(id, size, start, start + part as u64, &bytes))?;
                start += part as u64;
            }
            Ok(0)
        }
        Ask::Make(path, what, owner) => disk::make(&path, &what, owner).map(|()| 0),
        Ask::Remove(path, true) => disk::remove(&path, true).map(|()| 0),
        Ask::Remove(path, false) => disk::remove(&path, false).map(|()| 0),
        Ask::Rename(from, to) => disk::rename(&from, &to).map(|()| 0),
        Ask::Name(from, to) => disk::name(&from, &to).map(|()| 0),
        Ask::Sync(id) => {
            let number = kernel(|k| k.tree.node(id).number);
            write(id, number, true).map(|()| 0)
        }
        Ask::Settle(id) => {
            let number = kernel(|k| k.tree.node(id).number);
            write_so(id, number, Hurry::Waits).map(|()| 0)
        }
        Ask::SettleIn(id) => {
            let all = kernel(|k| {
                let inside = k.tree.entries_as_they_are(id).into_iter().flatten();
                let all = std::iter::once(id).chain(inside.map(|(_, &id)| id));
                let new = |&id: &Id| k.tree.node(id).host.as_ref().is_some_and(|h| h.missing);
                let all = all.filter(new).map(|id| (id, k.tree.node(id).number));
                shared::privately(|| all.collect::<Vec<_>>())
            });
            for (id, number) in all {
                write_so(id, number, Hurry::Waits)?;
            }
            Ok(0)
        }
        Ask::SyncAll => {
            let all = kernel(|k| {
                let tree = &k.tree;
                let left = |id: &Id| {
                    let host = tree.node(*id).host.as_ref();
                    host.is_some_and(|h| h.queued || h.writing || h.mapped || h.missing)
                };
                let all = (0..tree.count()).filter(left);
                shared::privately(|| all.map(|id| (id, tree.node(id).number)).collect::<Vec<_>>())
            });
            for (id, number) in all {
                write(id, number, true)?;
            }
            Ok(0)
        }
    }
}

/// Looks at a file that does not have in the disk the size that it has here, as directories do not
/// always know it. Returns whether it has another one here now.
fn is_other(id: Id, size: u64) -> Result<bool, Errno> {
    let entry = with_path(id, disk::look)?;
    Ok(kernel(|k| {
        k.tree.renew(id, &entry);
        match &k.tree.node(id).kind {
            Kind::File(data) => data.size() != size,
            _ => true,
        }
    }))
}

/// Files by their path, and when each was last used.
type OpenFiles = HashMap<String, (Arc<File>, Instant)>;

/// Files that programs want in the disk often. They stay open for a while.
static OPEN: Mutex<Option<OpenFiles>> = Mutex::new(None);
/// The paths of the disk that are being used, which cannot get another name meanwhile, and a way
/// to wait for them.
static USED: (Mutex<Vec<String>>, Condvar) = (Mutex::new(Vec::new()), Condvar::new());

/// A path that is being used.
struct Use(String);

impl Use {
    /// To be called with the lock of the kernel, after seeing that the path does not move.
    fn new(path: &str) -> Self {
        shared::privately(|| {
            let mut all = USED.0.lock().unwrap_or_else(PoisonError::into_inner);
            all.push(path.to_owned());
            Self(path.to_owned())
        })
    }
}

impl Drop for Use {
    fn drop(&mut self) {
        let mut all = USED.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(i) = all.iter().position(|p| *p == self.0) {
            all.swap_remove(i);
        }
        USED.1.notify_all();
    }
}

/// Waits a moment, or until somebody ends using a path.
fn wait_for_some() {
    let turn = USED.0.lock().unwrap_or_else(PoisonError::into_inner);
    drop(USED.1.wait_timeout(turn, Duration::from_millis(1)));
}

/// Waits until nobody uses a path, nor what is under it.
fn wait_for_users(path: &str) {
    let mut all = USED.0.lock().unwrap_or_else(PoisonError::into_inner);
    while all.iter().any(|p| is_in(p, path)) {
        all = USED.1.wait(all).unwrap_or_else(PoisonError::into_inner);
    }
}

/// Does something with the path where a file is now, which stays the same meanwhile.
fn with_path<T>(id: Id, f: impl FnOnce(&str) -> Result<T, Errno>) -> Result<T, Errno> {
    loop {
        let path = kernel(|k| {
            let path = k.tree.there(id)?;
            let moves = k.tree.folders.moves(&path);
            Ok::<_, Errno>((!moves).then(|| Use::new(&path)))
        })?;
        match path {
            Some(path) => return f(&path.0),
            None => wait_for_some(),
        }
    }
}

fn open_files<T>(f: impl FnOnce(&mut OpenFiles) -> T) -> T {
    let mut all = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
    f(all.get_or_insert_default())
}

/// Closes what is kept open at a path and under it, before it changes.
fn let_go(path: &str) {
    open_files(|all| {
        all.retain(|p, _| !is_in(p, path));
    });
}

/// What has to be written of a file.
struct Plan {
    path: String,
    /// What to make first, if it is new.
    new: Option<(What, Owner)>,
    /// While the disk is being changed.
    using: Option<Use>,
    kind: u32,
    size: Option<(u64, u64)>,
    /// A copy of a small one, or the pages of a large one.
    copy: Vec<u8>,
    pages: Option<Rc<Pages>>,
    parts: Vec<(u64, u64)>,
    owner: Option<Owner>,
    written: Option<i64>,
}

/// How to write something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hurry {
    /// Without waiting for others. It may be left for later.
    None,
    /// It is in the disk when this ends.
    Waits,
    /// And it is there even if the computer is turned off.
    Lasts,
}

enum Next {
    Nothing,
    /// The directory where it goes is not there.
    First(Id, u64),
    /// Another thread is writing it.
    Later,
    Write(Plan),
}

fn plan(tree: &mut Tree, id: Id, number: u64, hurry: Hurry) -> Next {
    let lasts = hurry == Hurry::Lasts;
    if tree.node(id).number != number {
        return Next::Nothing;
    }
    let path = match tree.there(id) {
        Ok(path) => shared::privately(|| path.clone()),
        Err(_) => {
            // It has no name. If it gets one again, what changes then has to come here.
            if let Some(host) = &mut tree.node_mut(id).host {
                host.queued = false;
            }
            return Next::Nothing;
        }
    };
    if tree.folders.moves(&path) {
        if hurry != Hurry::None {
            return Next::Later;
        }
        // This thread may be needed for something else.
        if let Some(host) = &mut tree.node_mut(id).host {
            host.queued = true;
        }
        tree.folders.dirty.push((id, number));
        if let Some(event) = tree.folders.writer.take() {
            shared::wake(event);
        }
        return Next::Nothing;
    }
    // The highest one that is not there.
    let (mut first, mut above) = (None, id);
    while let Some(host) = &tree.node(above).host
        && let Some(&(directory, _)) = host.at.first()
        && let Some(theirs) = &tree.node(directory).host
    {
        if theirs.missing {
            first = Some(directory);
        }
        above = directory;
    }
    if let Some(first) = first {
        return Next::First(first, tree.node(first).number);
    }
    let node = tree.node_mut(id);
    let (own, changed) = (owner(node), node.changed);
    let Some(host) = &mut node.host else {
        return Next::Nothing;
    };
    if host.writing {
        return Next::Later;
    }
    host.queued = false;
    let mut plan = Plan {
        path,
        new: None,
        using: None,
        kind: match node.kind {
            Kind::Directory(..) => disk::DIRECTORY,
            Kind::Link(_) => disk::SYMBOLIC_LINK,
            _ => disk::FILE,
        },
        size: None,
        copy: Vec::new(),
        pages: None,
        parts: Vec::new(),
        owner: std::mem::take(&mut host.restyled).then_some(own),
        written: (!lasts).then(|| disk::ticks(changed)),
    };
    host.untimed = lasts;
    if let Kind::File(data) = &node.kind {
        let size = data.size();
        if host.mapped {
            host.dirty.add(0, size);
        }
        let dirty = std::mem::take(&mut host.dirty);
        plan.size = host.resized.take().map(|least| (least, size));
        plan.parts = shared::privately(|| dirty.0.clone());
        match data {
            Data::Pages(pages) => plan.pages = Some(pages.clone()),
            _ if !plan.parts.is_empty() => plan.copy = shared::privately(|| data.to_vec()),
            _ => {}
        }
    }
    if host.missing {
        plan.owner = None;
        let what = match &node.kind {
            Kind::Directory(..) => What::Directory,
            Kind::Link(to) => What::Link(shared::privately(|| to.clone())),
            _ => What::File(0),
        };
        plan.new = Some((what, own));
    }
    let nothing = plan.size.is_none() && plan.parts.is_empty() && plan.owner.is_none();
    let nothing = nothing && plan.new.is_none();
    if nothing && !lasts {
        return Next::Nothing;
    }
    host.writing = true;
    plan.using = Some(Use::new(&plan.path));
    Next::Write(plan)
}

fn open_to_change(plan: &Plan, lasts: bool) -> Result<Arc<File>, Errno> {
    if let Some((_, owner)) = plan.new {
        return Ok(Arc::new(disk::make_file(&plan.path, owner)?));
    }
    let known = open_files(|all| {
        let (file, used) = all.get_mut(&plan.path)?;
        *used = Instant::now();
        Some(file.clone())
    });
    if let Some(file) = known {
        return Ok(file);
    }
    let file = Arc::new(disk::to_change(&plan.path)?);
    if lasts {
        let kept = (file.clone(), Instant::now());
        open_files(|all| all.insert(plan.path.clone(), kept));
    }
    Ok(file)
}

/// Writes what the disk does not have of a file.
fn write(id: Id, number: u64, lasts: bool) -> Result<(), Errno> {
    let hurry = if lasts { Hurry::Lasts } else { Hurry::None };
    write_so(id, number, hurry)
}

fn write_so(id: Id, number: u64, hurry: Hurry) -> Result<(), Errno> {
    let lasts = hurry == Hurry::Lasts;
    let mut plan = loop {
        match kernel(|k| plan(&mut k.tree, id, number, hurry)) {
            Next::First(above, number) => write_so(above, number, Hurry::Waits)?,
            Next::Nothing => return Ok(()),
            Next::Later => wait_for_some(),
            Next::Write(plan) => break plan,
        }
    };
    let bytes = plan.pages.as_ref().map_or(&plan.copy[..], |p| p.bytes());
    let part = |&(start, end): &(u64, u64)| {
        let end = (end as usize).min(bytes.len());
        Some((start, bytes.get(start as usize..end)?))
    };
    let changes = Changes {
        size: plan.size,
        parts: plan.parts.iter().filter_map(part).collect(),
        owner: plan.owner,
        written: plan.written,
        lasts,
    };
    if plan.size.is_some() {
        // Windows does not make a file smaller while it is in memory.
        let_files_go(false);
    }
    let result = if let Some((what, owner)) = &plan.new
        && plan.kind != disk::FILE
    {
        disk::make(&plan.path, what, *owner).map(|()| (0, 0))
    } else if plan.kind != disk::FILE {
        disk::change_other(&plan.path, plan.kind, plan.owner, plan.written)
    } else {
        open_to_change(&plan, lasts).and_then(|file| disk::change(&file, disk::FILE, &changes))
    };
    drop(changes);
    plan.using = None;
    let (pages, path) = (plan.pages, plan.path);
    let result = kernel(|k| {
        drop(pages);
        let node = k.tree.node_mut(id);
        let same = node.number == number;
        let Some(host) = node.host.as_mut().filter(|_| same) else {
            // It has been taken away meanwhile.
            return Ok(());
        };
        host.writing = false;
        let seen = match result {
            Ok(seen) => seen,
            Err(error) => {
                let moved = k.tree.there(id).is_ok_and(|now| now != path);
                // A program still has it in memory as it was.
                let held = error == Errno::BUSY && plan.size.is_some() && !lasts;
                if moved && error == Errno::NOENT || held {
                    // All of it again, at its new place.
                    let size = match &k.tree.node(id).kind {
                        Kind::File(data) => data.size(),
                        _ => 0,
                    };
                    let parts = plan.parts.clone();
                    k.tree.changed(id, |host| {
                        host.restyled = true;
                        if let Some((least, _)) = plan.size {
                            host.resized = Some(host.resized.map_or(least, |l| l.min(least)));
                        }
                        for (start, end) in parts {
                            host.dirty.add(start, end.min(size));
                        }
                    });
                    return Ok(());
                }
                return Err(error);
            }
        };
        host.seen = seen;
        host.missing = false;
        Ok(())
    });
    USED.1.notify_all();
    if let Err(error) = result {
        eprintln!("silobox: {}: cannot be written: {error:?}", &path[4..]);
    }
    result
}

/// Waits for an event of a thread of the supervisor.
fn pause(event: usize, time: u32) {
    // SAFETY: the handle is never closed.
    unsafe { WaitForSingleObject(shared::event(event) as HANDLE, time) };
}

/// Looks at the disk for others.
fn work() {
    let Some(event) = kernel(|k| k.events.pop()) else {
        return;
    };
    loop {
        let next = kernel(|k| {
            let folders = &mut k.tree.folders;
            let next = folders.work.pop_front();
            if next.is_none() && !folders.idle.contains(&event) {
                folders.idle.push(event);
            }
            next
        });
        match next {
            Some(Work::Ask(ticket)) => serve(ticket),
            Some(Work::Write(id, number)) => drop(write(id, number, false)),
            Some(Work::See(path)) => {
                see(&path);
                // It is of the memory of all.
                kernel(|_| drop(path));
            }
            None => pause(event, INFINITE),
        }
    }
}

/// Sends to write what changes.
fn send_to_write() {
    let Some(event) = kernel(|k| k.events.pop()) else {
        return;
    };
    let mut seconds = Instant::now();
    let mut turns = 0_u32;
    loop {
        let nothing = kernel(|k| {
            let folders = &mut k.tree.folders;
            let nothing = folders.dirty.is_empty();
            folders.writer = nothing.then_some(event);
            nothing
        });
        if nothing {
            pause(event, 1000);
        }
        // For the changes that come together to be written together.
        std::thread::sleep(PATIENCE);
        let every_second = seconds.elapsed() >= Duration::from_secs(1);
        if every_second {
            seconds = Instant::now();
            open_files(|all| all.retain(|_, f| f.1.elapsed() < Duration::from_secs(5)));
            turns += 1;
            let_files_go(turns.is_multiple_of(5));
        }
        kernel(|k| {
            for (id, number) in std::mem::take(&mut k.tree.folders.dirty) {
                k.tree.folders.push(Work::Write(id, number));
            }
            if every_second {
                look_at_mapped(&mut k.tree);
            }
        });
    }
}

/// Sends to write the files that programs change in their memory.
fn look_at_mapped(tree: &mut Tree) {
    let mut all = std::mem::take(&mut tree.folders.mapped);
    all.retain(|&(id, number)| {
        let node = tree.node_mut(id);
        let (Some(host), Kind::File(data)) = (&mut node.host, &node.kind) else {
            return false;
        };
        if node.number != number {
            return false;
        }
        let used = data.pages().is_some_and(|p| Rc::strong_count(p) > 1);
        let size = data.size();
        if !used && !host.writing {
            // For the last time.
            host.mapped = false;
            tree.changed(id, |host| host.dirty.add(0, size));
            return false;
        }
        if size <= OFTEN {
            tree.folders.push(Work::Write(id, number));
        }
        true
    });
    tree.folders.mapped.extend(all);
}

/// Writes all that is left, when there are no programs any more.
pub fn finish() {
    if kernel(|k| k.tree.folders.mounts.is_empty()) {
        return;
    }
    kernel(|k| {
        for id in 0..k.tree.count() {
            let host = k.tree.node(id).host.as_ref();
            if host.is_some_and(|h| h.untimed || h.missing && !h.queued) {
                k.tree.restyled(id);
            }
        }
    });
    loop {
        let all = kernel(|k| {
            let folders = &mut k.tree.folders;
            let mut all = std::mem::take(&mut folders.dirty);
            all.append(&mut folders.mapped);
            all.extend(folders.work.drain(..).filter_map(|w| match w {
                Work::Write(id, number) => Some((id, number)),
                Work::Ask(_) | Work::See(_) => None,
            }));
            // Also what a thread has taken from the list and has not begun to write.
            let left = |id: Id| {
                let host = k.tree.node(id).host.as_ref();
                host.is_some_and(|h| h.queued || h.writing)
            };
            all.extend(
                (0..k.tree.count())
                    .filter(|&id| left(id))
                    .map(|id| (id, k.tree.node(id).number)),
            );
            shared::privately(|| all.clone())
        });
        if all.is_empty() {
            return;
        }
        let next = std::sync::Mutex::new(all.into_iter());
        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    loop {
                        let one = next.lock().ok().and_then(|mut n| n.next());
                        let Some((id, number)) = one else {
                            return;
                        };
                        let _ = write(id, number, false);
                    }
                });
            }
        });
    }
}

/// From now on others can use the volumes: what is new goes to the disk at once.
pub fn share() {
    kernel(|k| {
        for mount in &mut k.tree.folders.mounts {
            mount.alone = false;
        }
    });
    loop {
        let all = kernel(|k| {
            let tree = &k.tree;
            let new = |id: &Id| tree.node(*id).host.as_ref().is_some_and(|h| h.missing);
            let all = (0..tree.count())
                .filter(new)
                .map(|id| (id, tree.node(id).number));
            shared::privately(|| all.collect::<Vec<_>>())
        });
        // What cannot be written has been told.
        let failed = all
            .iter()
            .filter(|(id, n)| write_so(*id, *n, Hurry::Waits).is_err());
        if failed.count() == all.len() {
            break;
        }
    }
    let _ = look(Ask::SyncAll, None);
}

/// Looks at what Windows has changed, at these paths from a folder. With nothing, at all.
fn noticed(mount: usize, paths: &[String]) {
    if paths.is_empty() {
        return look_at_all(mount);
    }
    // First without the lock, as most are changes of the container itself.
    for path in paths {
        let Some(whole) = kernel(|k| differs(&k.tree, mount, path, None)) else {
            continue;
        };
        let now = disk::look(&whole);
        if kernel(|k| differs(&k.tree, mount, path, Some(&now)).is_none()) {
            continue;
        }
        let_go(&whole);
        kernel(|k| {
            // It may have changed again.
            let now = shared::privately(|| disk::look(&whole));
            let tree = &mut k.tree;
            if tree.folders.expects(&whole) {
                return;
            }
            let Some((directory, name, id)) = place(tree, mount, path) else {
                return;
            };
            match (id, now) {
                (None, Ok(entry)) => tree.found_now(directory, mount as u32, &entry),
                (Some(id), Err(Errno::NOENT)) => {
                    tree.tell_entry(directory, &name, id, notify::DELETE);
                    tree.lost(directory, &name, id);
                }
                (Some(id), Ok(entry)) if same_kind(tree.node(id), &entry) => tree.renew(id, &entry),
                (Some(id), Ok(entry)) => {
                    tree.tell_entry(directory, &name, id, notify::DELETE);
                    tree.lost(directory, &name, id);
                    tree.found_now(directory, mount as u32, &entry);
                }
                _ => {}
            }
            k.wake(&[]);
        });
    }
}

fn same_kind(node: &Node, entry: &Entry) -> bool {
    match (&node.kind, &entry.what) {
        (Kind::File(_), What::File(_)) | (Kind::Directory(..), What::Directory) => true,
        (Kind::Link(a), What::Link(b)) => a == b,
        _ => false,
    }
}

/// The directory of a path of a folder, its name there and what it is here. `None` if nobody has
/// looked at that directory yet, or it is only here.
fn place(tree: &Tree, mount: usize, path: &str) -> Option<(Id, String, Option<Id>)> {
    let mut at = tree.folders.mounts.get(mount)?.root;
    let mut parts = path.split('\\').map(disk::name_here).peekable();
    while let Some(part) = parts.next() {
        if !tree.node(at).host.as_ref()?.known {
            return None;
        }
        let next = tree.entries_as_they_are(at)?.get(&part).copied();
        if parts.peek().is_none() {
            let only_here = next.is_some_and(|id| {
                let host = tree.node(id).host.as_ref();
                host.is_none_or(|h| h.at.is_empty() || h.missing)
            });
            return (!only_here).then_some((at, part, next));
        }
        at = next?;
    }
    None
}

/// Where a path is in the disk, if what is there may be other than what is here.
fn differs(
    tree: &Tree,
    mount: usize,
    path: &str,
    now: Option<&Result<Entry, Errno>>,
) -> Option<String> {
    let (_, _, id) = place(tree, mount, path)?;
    let whole = format!(r"{}\{path}", tree.folders.mounts[mount].path);
    let same = match (id, now) {
        (_, None) => false,
        (None, Some(now)) => now.is_err(),
        (Some(id), Some(Ok(entry))) if same_kind(tree.node(id), entry) => {
            let node = tree.node(id);
            let host = node.host.as_ref()?;
            let seen = match entry.what {
                What::File(size) => host.seen == (size, entry.written),
                _ => true,
            };
            host.queued || host.writing || seen && owner(node) == entry.owner
        }
        _ => false,
    };
    (!same && !tree.folders.expects(&whole)).then_some(whole)
}

/// Looks again at all the directories that are here.
fn look_at_all(mount: usize) {
    let mut left = vec![String::new()];
    while let Some(path) = left.pop() {
        let found = kernel(|k| {
            let tree = &k.tree;
            let root = &tree.folders.mounts[mount];
            let mut at = root.root;
            for part in path.split('\\').filter(|p| !p.is_empty()) {
                at = *tree.entries_as_they_are(at)?.get(&disk::name_here(part))?;
            }
            if !tree.node(at).host.as_ref()?.known {
                return None;
            }
            let names = tree.entries_as_they_are(at)?;
            let directories = names.iter().filter(|(_, id)| {
                let node = tree.node(**id);
                matches!(node.kind, Kind::Directory(..)) && node.host.is_some()
            });
            shared::privately(|| {
                Some((
                    format!(r"{}\{path}", root.path),
                    names.keys().cloned().collect::<Vec<_>>(),
                    directories.map(|(n, _)| n.clone()).collect::<Vec<_>>(),
                ))
            })
        });
        let Some((whole, names, directories)) = found else {
            continue;
        };
        let inside = |name: &str| {
            let name = disk::name_there(name);
            if path.is_empty() {
                name
            } else {
                format!(r"{path}\{name}")
            }
        };
        let there = disk::list(whole.trim_end_matches('\\')).unwrap_or_default();
        let mut all: Vec<_> = names.iter().map(|n| inside(n)).collect();
        all.extend(there.iter().map(|e| inside(&e.name)));
        all.sort_unstable();
        all.dedup();
        if !all.is_empty() {
            noticed(mount, &all);
        }
        left.extend(directories.iter().map(|n| inside(n)));
    }
}

/// A folder to put in a container.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Folder {
    /// Where it is in Windows. It has to be there.
    pub path: std::path::PathBuf,
    /// Where it goes in the container.
    pub target: String,
    /// Whether programs cannot change it.
    pub read_only: bool,
    /// Whether it gets what the image has in its place, if there is nothing in it.
    pub fill: bool,
    /// Whether nobody else uses it, and so what is new can get to the disk a little later.
    pub alone: bool,
}

/// Copies to the disk what the image has in a directory.
fn fill(id: Id, path: &str) -> Result<(), Errno> {
    type Found = (String, What, Owner, i64, Id);
    let all: Vec<Found> = kernel(|k| {
        let tree = &k.tree;
        let entries = tree.entries_as_they_are(id).into_iter().flatten();
        shared::privately(|| {
            entries
                .filter_map(|(name, &id)| {
                    let node = tree.node(id);
                    let what = match &node.kind {
                        Kind::File(_) => What::File(0),
                        Kind::Directory(..) => What::Directory,
                        Kind::Link(to) => What::Link(to.clone()),
                        _ => return None,
                    };
                    let written = disk::ticks(node.changed);
                    Some((name.clone(), what, owner(node), written, id))
                })
                .collect()
        })
    });
    for (name, what, owner, written, id) in all {
        let path = format!(r"{path}\{}", disk::name_there(&name));
        disk::make(&path, &what, owner)?;
        match what {
            What::Directory => fill(id, &path)?,
            What::Link(_) => {}
            What::File(_) => {
                let bytes = kernel(|k| match &k.tree.node(id).kind {
                    Kind::File(data) => shared::privately(|| data.to_vec()),
                    _ => Vec::new(),
                });
                let changes = Changes {
                    parts: vec![(0, &bytes)],
                    written: Some(written),
                    ..Changes::default()
                };
                disk::change(&disk::to_change(&path)?, disk::FILE, &changes)?;
            }
        }
    }
    Ok(())
}

/// Puts the folders in the container, before it starts.
pub fn mount(folders: &[Folder]) -> Result<(), String> {
    let mut folders: Vec<_> = folders.iter().collect();
    // The ones that are inside others have to come later.
    folders.sort_by_key(|f| f.target.split('/').filter(|p| !p.is_empty()).count());
    // And they get what the image has there, which the others may hide.
    let mut filled = BTreeMap::new();
    for (i, folder) in folders.iter().enumerate().filter(|(_, f)| f.fill) {
        let bad = |e: Errno| format!("{}: {e:?}", folder.target);
        let path = disk::real(&folder.path)?;
        let path = path.trim_end_matches('\\');
        if disk::list(path).is_ok_and(|all| all.is_empty())
            && let Ok(old) = settle(|k| k.tree.find(ROOT, &folder.target, true))
        {
            fill(old, path).map_err(bad)?;
            let own = kernel(|k| owner(k.tree.node(old)));
            disk::change_other(path, disk::DIRECTORY, Some(own), None).map_err(bad)?;
            filled.insert(i, own);
        }
    }
    for (i, folder) in folders.iter().enumerate() {
        let bad = |e: Errno| format!("{}: {e:?}", folder.target);
        let path = disk::real(&folder.path)?;
        let path = path.trim_end_matches('\\').to_owned();
        let entry = disk::look(&path).map_err(bad)?;
        let is_file = matches!(entry.what, What::File(_));
        let target = folder.target.trim_end_matches('/');
        let (above, name) = target.rsplit_once('/').ok_or_else(|| bad(Errno::INVAL))?;
        if name.is_empty() {
            return Err(bad(Errno::INVAL));
        }
        // The directory of the container that it hides, if it is one.
        let (directory, old) = settle(|k| {
            let directory = k.tree.make_path(above)?;
            let old = match k.tree.find(directory, name, true) {
                Ok(id) => Some(id),
                Err(Errno::NOENT) => None,
                Err(error) => return Err(error),
            };
            Ok((directory, old))
        })
        .map_err(bad)?;
        let own = filled.get(&i).copied().unwrap_or(entry.owner);
        let watched = if is_file {
            path.rsplit_once('\\').map_or("", |p| p.0).to_owned()
        } else {
            path.clone()
        };
        kernel(|k| {
            let tree = &mut k.tree;
            let kind = match entry.what {
                What::File(size) => Kind::File(Data::away(size)),
                _ => tree.directory(directory),
            };
            let seen = match entry.what {
                What::File(size) => (size, entry.written),
                _ => (0, 0),
            };
            let node = Node {
                user: own.user,
                group: own.group,
                changed: disk::time(entry.written),
                host: Some(Box::new(Host {
                    mount: i as u32,
                    seen,
                    ..Host::default()
                })),
                ..Node::new(kind, own.mode)
            };
            // What a link leads to is what is hidden, not the link.
            let (directory, name) = match old.and_then(|id| tree.place_of(id)) {
                Some((directory, name)) => (directory, name),
                None => (directory, name.to_owned()),
            };
            let root = tree.put_found(directory, &name, node);
            tree.folders.mounts.push(Mount {
                root,
                path: path.clone(),
                read_only: folder.read_only,
                target: target.to_owned(),
                alone: folder.alone,
            });
        });
        let name = is_file.then(|| path[watched.len() + 1..].to_owned());
        std::thread::spawn(move || {
            disk::watch(&watched, |paths| match &name {
                None => noticed(i, &paths),
                // Only that file.
                Some(name) if paths.is_empty() || paths.contains(name) => look_at_file(i, &path),
                Some(_) => {}
            });
        });
    }
    if folders.is_empty() {
        return Ok(());
    }
    let (memory, _) = crate::calls::physical_memory();
    kernel(|k| k.tree.folders.most = (memory / 8).max(256 << 20));
    for _ in 0..THREADS {
        std::thread::spawn(work);
    }
    std::thread::spawn(send_to_write);
    Ok(())
}

/// Looks at the file of a folder that is only one.
fn look_at_file(mount: usize, path: &str) {
    if let Ok(entry) = disk::look(path)
        && matches!(entry.what, What::File(_))
    {
        kernel(|k| {
            let root = k.tree.folders.mounts[mount].root;
            k.tree.renew(root, &entry);
            k.wake(&[]);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_join_and_split() {
        let mut all = Ranges::default();
        all.add(10, 20);
        all.add(30, 40);
        assert_eq!(all.gaps(0, 50), [(0, 10), (20, 30), (40, 50)]);
        assert!(all.has(12, 20) && !all.has(12, 21) && all.has(5, 5));
        all.add(20, 30);
        assert_eq!(all.0, [(10, 40)]);
        all.add(0, 5);
        all.cut(12);
        assert_eq!(all.0, [(0, 5), (10, 12)]);
        all.add(3, 100);
        assert_eq!(all.0, [(0, 100)]);
        assert!(all.gaps(5, 50).is_empty());
    }
}
