//! Folders and files of this computer that a machine can use, and change if it is let. How they are kept is the same as in the
//! engine that runs without a machine, so a container can go from one to the other.
//!
//! What the machine says is not trusted: names have only one part, and nothing out of what is lent is ever opened.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::time::SystemTime;

use silobox_common::{Folder as Lent, decode, encode};
use silobox_engine_linux::disk::{self, Changes, Entry, NEVER, Owner, SEPARATOR, What as Kind};
use silobox_engine_linux::errno::Errno;

use crate::fuse::{ANSWERED, Answer, FOR_EVER, Facts, Folder, Question, What, error, list, sized};
use crate::moves;

/// The number of the root, that has each folder with its number as its name.
const ROOT: u64 = 1;
/// For how many seconds what is said of what others can change is good.
const SOON: u64 = 1;
/// The right to do as another that a file can give, that goes away when it is changed.
const RIGHTS: &str = "security.capability";
/// The modes that give the same.
const AS_OTHER: u32 = 0o6000;

/// What is lent.
struct Place {
    path: String,
    read_only: bool,
    /// Nobody else changes it, so all can be kept.
    alone: bool,
}

/// What is only in the memory of the machine: pipes with names, sockets and devices. They are of no use to others.
#[derive(Clone, Copy)]
struct Special {
    kind: u32,
    device: (u32, u32),
    written: (i64, u32),
}

/// Something that the machine knows.
struct Node {
    /// Where it is, by its names. Nothing if it has been removed.
    places: Vec<(u64, String)>,
    /// Which of the folders it is in.
    folder: usize,
    kind: u32,
    owner: Owner,
    has_rights: bool,
    special: Option<Special>,
    /// Its size and time when it was last opened.
    seen: Option<(u64, SystemTime)>,
    /// How many times it has been told of, how many it is open, and how many known things are in it.
    told: u64,
    open: u32,
    inside: u32,
}

/// Something that is open.
enum Open {
    File(u64, File, bool),
    Folder(u64, Vec<(String, Option<Entry>)>),
}

/// All that is lent to a machine.
pub struct Folders {
    lent: Vec<Place>,
    nodes: HashMap<u64, Node>,
    by_name: BTreeMap<(u64, String), u64>,
    /// Those that have more than one name.
    by_index: HashMap<(usize, u64), u64>,
    open: HashMap<u64, Open>,
    next: u64,
}

fn number(e: Errno) -> i32 {
    // The ones over this are only of the engine.
    if (1..512).contains(&e.0) {
        e.0
    } else {
        error::IO
    }
}

fn failed(e: std::io::Error) -> i32 {
    number(disk::from_windows(&e))
}

fn kind_of(what: &Kind) -> u32 {
    match what {
        Kind::File(_) => disk::FILE,
        Kind::Directory => disk::DIRECTORY,
        Kind::Link(_) => disk::SYMBOLIC_LINK,
    }
}

/// A name of only one part.
fn name(question: &Question, at: usize) -> Result<(String, usize), i32> {
    let rest = question.body.get(at..).ok_or(error::INVAL)?;
    let end = rest.iter().position(|b| *b == 0).ok_or(error::INVAL)?;
    let name = decode(&rest[..end]);
    if matches!(&*name, "" | "." | "..") || name.contains('/') {
        return Err(error::INVAL);
    }
    Ok((name, at + end + 1))
}

impl Folders {
    /// From now on, nothing else can be opened in this process with what the engine has for its disk.
    pub fn new(lent: &[Lent]) -> Result<Self, String> {
        let mut all = Vec::new();
        for one in lent {
            let path = disk::real(&one.path)?;
            let path = path.trim_end_matches(SEPARATOR).to_owned();
            all.push(Place {
                read_only: one.read_only,
                alone: one.alone && disk::tells_case(&path),
                path,
            });
        }
        disk::keep_to(all.iter().map(|p| p.path.as_str()))?;
        let owner = Owner {
            user: 0,
            group: 0,
            mode: 0o755,
        };
        let root = Node {
            places: Vec::new(),
            folder: 0,
            kind: disk::DIRECTORY,
            owner,
            has_rights: false,
            special: None,
            seen: None,
            told: 1,
            open: 0,
            inside: 0,
        };
        Ok(Self {
            lent: all,
            nodes: HashMap::from([(ROOT, root)]),
            by_name: BTreeMap::new(),
            by_index: HashMap::new(),
            open: HashMap::new(),
            next: ROOT + 1,
        })
    }

    fn node(&self, at: u64) -> Result<&Node, i32> {
        self.nodes.get(&at).ok_or(error::STALE)
    }

    fn seconds(&self, folder: usize) -> u64 {
        if self.lent[folder].alone {
            FOR_EVER
        } else {
            SOON
        }
    }

    /// Where something is in this computer.
    fn path(&self, at: u64) -> Result<String, i32> {
        let mut names = Vec::new();
        let mut now = self.node(at)?;
        loop {
            let (above, name) = now.places.first().ok_or(error::NOENT)?;
            if *above == ROOT {
                break;
            }
            names.push(disk::name_there(name));
            now = self.node(*above)?;
        }
        let mut path = self.lent[now.folder].path.clone();
        for name in names.iter().rev() {
            path.push(SEPARATOR);
            path.push_str(name);
        }
        Ok(path)
    }

    /// The path of something in a folder, that may not be there, and which of those that are lent it is in.
    fn below(&self, above: u64, name: &str) -> Result<(String, usize), i32> {
        let folder = self.node(above)?;
        if folder.kind != disk::DIRECTORY {
            return Err(error::NOTDIR);
        }
        if above == ROOT {
            let which = name.parse::<usize>().ok().filter(|n| *n < self.lent.len());
            let which = which.ok_or(error::NOENT)?;
            return Ok((self.lent[which].path.clone(), which));
        }
        let there = disk::name_there(name);
        if there.contains(NEVER) || there.contains(SEPARATOR) {
            return Err(error::INVAL);
        }
        let mut path = self.path(above)?;
        path.push(SEPARATOR);
        path.push_str(&there);
        Ok((path, folder.folder))
    }

    /// The same, to change it.
    fn to_change(&self, above: u64, name: &str) -> Result<(String, usize), i32> {
        if above == ROOT {
            return Err(error::ROFS);
        }
        let (path, folder) = self.below(above, name)?;
        self.can_change(folder)?;
        Ok((path, folder))
    }

    fn can_change(&self, folder: usize) -> Result<(), i32> {
        if self.lent[folder].read_only {
            return Err(error::ROFS);
        }
        Ok(())
    }

    /// Gives a name to something that is known.
    fn put(&mut self, at: u64, above: u64, name: &str) {
        let key = (above, name.to_owned());
        if self.by_name.get(&key) == Some(&at) {
            return;
        }
        self.take_name(above, name);
        if let Some(node) = self.nodes.get_mut(&at) {
            node.places.push(key.clone());
            self.by_name.insert(key, at);
            if let Some(folder) = self.nodes.get_mut(&above) {
                folder.inside += 1;
            }
        }
    }

    /// Takes away a name.
    fn take_name(&mut self, above: u64, name: &str) {
        let Some(at) = self.by_name.remove(&(above, name.to_owned())) else {
            return;
        };
        if let Some(node) = self.nodes.get_mut(&at) {
            node.places.retain(|(a, n)| *a != above || n != name);
        }
        if let Some(folder) = self.nodes.get_mut(&above) {
            folder.inside = folder.inside.saturating_sub(1);
        }
        self.forget(at);
        self.forget(above);
    }

    /// Forgets something, and then what it was in, if nobody can ask for it any more.
    fn forget(&mut self, at: u64) {
        let is_over = |node: &Node| {
            let stays = node.special.is_some() && !node.places.is_empty();
            node.told == 0 && node.open == 0 && node.inside == 0 && !stays
        };
        if at == ROOT || !self.nodes.get(&at).is_some_and(is_over) {
            return;
        }
        let Some(node) = self.nodes.remove(&at) else {
            return;
        };
        self.by_index.retain(|_, one| *one != at);
        for key in node.places {
            self.by_name.remove(&key);
            if let Some(folder) = self.nodes.get_mut(&key.0) {
                folder.inside = folder.inside.saturating_sub(1);
            }
            self.forget(key.0);
        }
    }

    fn add(&mut self, node: Node) -> u64 {
        let at = self.next;
        self.next += 1;
        self.nodes.insert(at, node);
        at
    }

    /// The number of something that has been seen.
    fn know(&mut self, above: u64, name: &str, folder: usize, entry: &Entry) -> u64 {
        let kind = kind_of(&entry.what);
        let index = (entry.names > 1 && entry.index != 0).then_some((folder, entry.index));
        let same = index.and_then(|i| self.by_index.get(&i).copied());
        let named = self.by_name.get(&(above, name.to_owned())).copied();
        let known = same.or(named).filter(|at| {
            let node = self.nodes.get(at);
            node.is_some_and(|n| n.kind == kind && n.special.is_none())
        });
        let at = known.unwrap_or_else(|| {
            self.add(Node {
                places: Vec::new(),
                folder,
                kind,
                owner: entry.owner,
                has_rights: false,
                special: None,
                seen: None,
                // Until it has a name.
                told: 1,
                open: 0,
                inside: 0,
            })
        });
        self.put(at, above, name);
        if let Some(index) = index {
            self.by_index.insert(index, at);
        }
        if let Some(node) = self.nodes.get_mut(&at) {
            if known.is_none() {
                node.told = 0;
            }
            node.owner = entry.owner;
            node.has_rights = entry.extra.as_ref().is_some_and(|e| e.contains_key(RIGHTS));
        }
        at
    }

    fn facts(at: u64, entry: &Entry) -> Facts {
        let size = match &entry.what {
            Kind::File(size) => *size,
            Kind::Link(to) => encode(to).len() as u64,
            Kind::Directory => 0,
        };
        Facts {
            node: at,
            size,
            changed: disk::time(entry.written),
            mode: kind_of(&entry.what) | entry.owner.mode & 0o7777,
            names: entry.names.max(1),
            user: entry.owner.user,
            group: entry.owner.group,
            device: (0, 0),
        }
    }

    /// How something is now.
    fn look(&self, at: u64) -> Result<Facts, i32> {
        let node = self.node(at)?;
        let mut facts = Facts {
            node: at,
            mode: node.kind | node.owner.mode & 0o7777,
            names: node.places.len() as u32,
            user: node.owner.user,
            group: node.owner.group,
            ..Facts::default()
        };
        if at == ROOT {
            facts.names = 2;
            return Ok(facts);
        }
        if let Some(special) = node.special {
            facts.mode |= special.kind;
            (facts.device, facts.changed) = (special.device, special.written);
            return Ok(facts);
        }
        if !node.places.is_empty() {
            let entry = disk::look(&self.path(at)?).map_err(number)?;
            return Ok(Self::facts(at, &entry));
        }
        // It has no name, but somebody has it open.
        if let Ok(file) = self.still_open(at, false) {
            let about = file.metadata().map_err(failed)?;
            facts.size = about.len();
            facts.changed = seconds(about.modified().unwrap_or(SystemTime::UNIX_EPOCH));
        }
        Ok(facts)
    }

    /// Something that is open, open once more.
    fn still_open(&self, at: u64, to_change: bool) -> Result<File, i32> {
        let file = self.open.values().find_map(|open| match open {
            Open::File(of, file, changes) if *of == at && *changes >= to_change => Some(file),
            _ => None,
        });
        file.ok_or(error::NOENT)?.try_clone().map_err(failed)
    }

    fn told(&mut self, at: u64) {
        if let Some(node) = self.nodes.get_mut(&at) {
            node.told += 1;
        }
    }

    /// What is said of something that has been found or made.
    fn entry(&mut self, above: u64, name: &str) -> Result<Vec<u8>, i32> {
        let mut all = Vec::with_capacity(144);
        let known = self.by_name.get(&(above, name.to_owned())).copied();
        if let Some(at) = known
            && self.node(at)?.special.is_some()
        {
            self.told(at);
            self.look(at)?.entry(&mut all, FOR_EVER);
            return Ok(all);
        }
        let (path, folder) = self.below(above, name)?;
        let entry = match disk::look(&path) {
            Ok(entry) => entry,
            Err(e) => {
                if e == Errno::NOENT {
                    self.take_name(above, name);
                    if self.lent[folder].alone {
                        // That it is not there can be kept too.
                        Facts::default().entry(&mut all, FOR_EVER);
                        return Ok(all);
                    }
                }
                return Err(number(e));
            }
        };
        let at = self.know(above, name, folder, &entry);
        self.told(at);
        Self::facts(at, &entry).entry(&mut all, self.seconds(folder));
        Ok(all)
    }

    /// Whose something new is: its group can be that of the folder.
    fn owner(&self, question: &Question, mode: u32, is_folder: bool) -> Result<Owner, i32> {
        let above = self.node(question.node)?.owner;
        let goes_on = above.mode & 0o2000 != 0;
        let more = if goes_on && is_folder { 0o2000 } else { 0 };
        Ok(Owner {
            user: question.user,
            group: if goes_on { above.group } else { question.group },
            mode: mode & 0o7777 | more,
        })
    }

    fn keep(&mut self, open: Open) -> u64 {
        let (Open::File(at, ..) | Open::Folder(at, _)) = &open;
        if let Some(node) = self.nodes.get_mut(at) {
            node.open += 1;
        }
        let handle = self.next;
        self.next += 1;
        self.open.insert(handle, open);
        handle
    }

    /// `struct fuse_open_out`.
    fn opened(&mut self, at: u64, file: File, changes: bool) -> Result<Vec<u8>, i32> {
        const KEEPS: u32 = 1 << 1;
        const NO_FLUSH: u32 = 1 << 5;
        let about = file.metadata().map_err(failed)?;
        let now = about.modified().ok().map(|time| (about.len(), time));
        let node = self.nodes.get_mut(&at).ok_or(error::STALE)?;
        let is_same = now.is_some() && node.seen == now || self.lent[node.folder].alone;
        node.seen = now;
        let how = NO_FLUSH | if is_same { KEEPS } else { 0 };
        let mut all = self
            .keep(Open::File(at, file, changes))
            .to_le_bytes()
            .to_vec();
        all.extend(u64::from(how).to_le_bytes());
        Ok(all)
    }

    fn file(&self, handle: u64) -> Result<(u64, &File, bool), i32> {
        match self.open.get(&handle) {
            Some(Open::File(at, file, changes)) => Ok((*at, file, *changes)),
            _ => Err(error::BADF),
        }
    }

    /// Changes who something is of, its size or its time.
    fn change(&mut self, at: u64, handle: Option<u64>, changes: &Changes) -> Result<(), i32> {
        let node = self.node(at)?;
        if node.special.is_none() {
            if at == ROOT {
                return Err(error::ROFS);
            }
            self.can_change(node.folder)?;
            let kind = node.kind;
            let path = self.path(at);
            if kind != disk::FILE {
                disk::change_other(&path?, kind, changes.owner, changes.written).map_err(number)?;
            } else if let Some((_, file, true)) = handle.and_then(|h| self.file(h).ok()) {
                disk::change_file(&path.unwrap_or_default(), file, changes).map_err(number)?;
            } else {
                let path = path?;
                let file = disk::to_change(&path).map_err(number)?;
                disk::change_file(&path, &file, changes).map_err(number)?;
            }
        }
        if let Some(node) = self.nodes.get_mut(&at)
            && let Some(owner) = changes.owner
        {
            node.owner = owner;
        }
        Ok(())
    }

    /// `struct fuse_setattr_in`.
    fn set(&mut self, question: &Question) -> Result<Answer, i32> {
        const MODE: u32 = 1;
        const USER: u32 = 1 << 1;
        const GROUP: u32 = 1 << 2;
        const SIZE: u32 = 1 << 3;
        const WRITTEN: u32 = 1 << 5;
        const HANDLE: u32 = 1 << 6;
        const WRITTEN_NOW: u32 = 1 << 8;
        const NO_RIGHTS: u32 = 1 << 11;
        let at = question.node;
        let word = |at| question.word(at).ok_or(error::INVAL);
        let which = word(0)?;
        let has = |bit| which & bit != 0;
        let handle = has(HANDLE).then(|| question.long(8)).flatten();
        if has(NO_RIGHTS) {
            self.tame(at)?;
        }
        let mut owner = self.node(at)?.owner;
        if has(MODE) {
            owner.mode = word(68)? & 0o7777;
        }
        if has(USER) {
            owner.user = word(76)?;
        }
        if has(GROUP) {
            owner.group = word(80)?;
        }
        let long = |at| question.long(at).ok_or(error::INVAL);
        let time = if has(WRITTEN_NOW) {
            Some(seconds(SystemTime::now()))
        } else if has(WRITTEN) {
            Some((long(40)?.cast_signed(), word(60)?))
        } else {
            None
        };
        let size = has(SIZE).then(|| long(16)).transpose()?;
        let changes = Changes {
            size: size.map(|size| (size, size)),
            owner: has(MODE | USER | GROUP).then_some(owner),
            written: time.map(disk::ticks),
            ..Changes::default()
        };
        if changes.size.is_some() || changes.owner.is_some() || changes.written.is_some() {
            self.change(at, handle, &changes)?;
        }
        let facts = self.look(at)?;
        Ok(facts.answer(self.seconds(self.node(at)?.folder)))
    }

    /// Something that is changed does not give rights any more.
    fn tame(&mut self, at: u64) -> Result<(), i32> {
        let node = self.node(at)?;
        let mut owner = node.owner;
        if owner.mode & AS_OTHER != 0 && node.kind == disk::FILE {
            // The one of the group means something else in a file that the group cannot run.
            let group = if owner.mode & 0o010 != 0 { 0o2000 } else { 0 };
            owner.mode &= !(0o4000 | group);
            let changes = Changes {
                owner: Some(owner),
                ..Changes::default()
            };
            self.change(at, None, &changes)?;
        }
        if self.node(at)?.has_rights {
            self.note(at, RIGHTS, None, 0)?;
        }
        Ok(())
    }

    /// Changes an extended attribute, or takes it away.
    fn note(&mut self, at: u64, name: &str, value: Option<&[u8]>, how: u32) -> Result<(), i32> {
        const ONLY_NEW: u32 = 1;
        const ONLY_OLD: u32 = 2;
        let node = self.node(at)?;
        if at == ROOT || node.special.is_some() {
            return Err(error::OPNOTSUPP);
        }
        self.can_change(node.folder)?;
        let path = self.path(at)?;
        let mut all = disk::look(&path).map_err(number)?.extra.unwrap_or_default();
        let is_there = all.contains_key(name);
        match value {
            Some(_) if is_there && how & ONLY_NEW != 0 => return Err(Errno::EXIST.0),
            Some(_) if !is_there && how & ONLY_OLD != 0 => return Err(error::NODATA),
            Some(value) => _ = all.insert(name.to_owned(), value.to_vec()),
            None if !is_there => return Err(error::NODATA),
            None => _ = all.remove(name),
        }
        let has_rights = all.contains_key(RIGHTS);
        disk::note(&path, &Some(all)).map_err(number)?;
        if let Some(node) = self.nodes.get_mut(&at) {
            node.has_rights = has_rights;
        }
        Ok(())
    }

    /// Makes what is not a file, a folder or a link.
    fn make_special(&mut self, question: &Question) -> Result<Answer, i32> {
        let mode = question.word(0).ok_or(error::INVAL)?;
        let device = question.word(4).ok_or(error::INVAL)?;
        let (name, _) = name(question, 16)?;
        let (path, folder) = self.to_change(question.node, &name)?;
        let owner = self.owner(question, mode, false)?;
        let kind = mode & 0o170_000;
        if matches!(kind, 0 | disk::FILE) {
            disk::make_file(&path, owner).map_err(number)?;
            return Ok(Answer::Bytes(self.entry(question.node, &name)?));
        }
        let is_there = self.by_name.get(&(question.node, name.clone()));
        let is_special = is_there.is_some_and(|at| self.nodes[at].special.is_some());
        if is_special || disk::look(&path).is_ok() {
            return Err(Errno::EXIST.0);
        }
        let special = Special {
            kind,
            device: (device >> 8 & 0xfff, device & 0xff | device >> 12 & 0xf_ff00),
            written: seconds(SystemTime::now()),
        };
        let at = self.add(Node {
            places: Vec::new(),
            folder,
            kind: 0,
            owner,
            has_rights: false,
            special: Some(special),
            seen: None,
            told: 0,
            open: 0,
            inside: 0,
        });
        self.put(at, question.node, &name);
        Ok(Answer::Bytes(self.entry(question.node, &name)?))
    }

    fn special_at(&self, above: u64, name: &str) -> Option<u64> {
        let at = *self.by_name.get(&(above, name.to_owned()))?;
        self.nodes.get(&at)?.special.map(|_| at)
    }

    fn remove(&mut self, question: &Question, is_folder: bool) -> Result<Answer, i32> {
        let (name, _) = name(question, 0)?;
        let above = question.node;
        let (path, _) = self.to_change(above, &name)?;
        if self.special_at(above, &name).is_none() {
            let at = self.by_name.get(&(above, name.clone())).copied();
            if let Some(at) = at.filter(|_| is_folder)
                && self.names_in(at).next().is_some()
            {
                return Err(Errno::NOTEMPTY.0);
            }
            disk::remove(&path, is_folder).map_err(number)?;
        }
        self.take_name(above, &name);
        Ok(Answer::Bytes(Vec::new()))
    }

    /// The names of what is only in memory in a folder.
    fn names_in(&self, above: u64) -> impl Iterator<Item = (&str, u64)> {
        let all = self
            .by_name
            .range((above, String::new())..(above + 1, String::new()));
        all.filter(|(_, at)| self.nodes.get(at).is_some_and(|n| n.special.is_some()))
            .map(|((_, name), at)| (name.as_str(), *at))
    }

    fn rename(&mut self, question: &Question, how: u32, names: usize) -> Result<Answer, i32> {
        const NOT_OVER: u32 = 1;
        if how & !NOT_OVER != 0 {
            return Err(error::INVAL);
        }
        let to = question.long(0).ok_or(error::INVAL)?;
        let from = question.node;
        let (old, next) = name(question, names)?;
        let (new, _) = name(question, next)?;
        let (old_path, _) = self.to_change(from, &old)?;
        let (new_path, folder) = self.to_change(to, &new)?;
        let over = self.special_at(to, &new);
        let there = disk::look(&new_path).ok();
        if how & NOT_OVER != 0 && (over.is_some() || there.is_some()) {
            return Err(Errno::EXIST.0);
        }
        let moved = match self.special_at(from, &old) {
            Some(at) => {
                if there.is_some() {
                    disk::remove(&new_path, false).map_err(number)?;
                }
                Some(at)
            }
            None => {
                let is_folder = there.is_some_and(|e| e.what == Kind::Directory);
                if cfg!(windows) && is_folder && old_path != new_path {
                    // Windows does not put one in the place of another, though it is empty.
                    let source = disk::look(&old_path).map_err(number)?;
                    if source.what != Kind::Directory {
                        return Err(Errno::ISDIR.0);
                    }
                    if !old_path.eq_ignore_ascii_case(&new_path) {
                        disk::remove(&new_path, true).map_err(number)?;
                    }
                }
                disk::rename(&old_path, &new_path).map_err(number)?;
                self.by_name.get(&(from, old.clone())).copied()
            }
        };
        // Both are names of something that goes on being known.
        if let Some(at) = moved {
            self.told(at);
            self.take_name(from, &old);
            self.put(at, to, &new);
            if let Some(node) = self.nodes.get_mut(&at) {
                node.told -= 1;
                node.folder = folder;
            }
        } else {
            self.take_name(to, &new);
        }
        Ok(Answer::Bytes(Vec::new()))
    }

    /// The list of a folder, as it is when it is opened.
    fn open_folder(&mut self, at: u64) -> Result<Answer, i32> {
        let mut all: Vec<(String, Option<Entry>)> = if at == ROOT {
            let names = (0..self.lent.len()).map(|n| (n.to_string(), None));
            names.collect()
        } else {
            let found = disk::list(&self.path(at)?).map_err(number)?;
            found
                .into_iter()
                .map(|entry| (entry.name.clone(), Some(entry)))
                .collect()
        };
        all.extend(self.names_in(at).map(|(name, _)| (name.to_owned(), None)));
        let mut answer = self.keep(Open::Folder(at, all)).to_le_bytes().to_vec();
        answer.extend([0; 8]);
        Ok(Answer::Bytes(answer))
    }

    fn read_folder(&mut self, question: &Question, full: bool) -> Result<Answer, i32> {
        let long = |at| question.long(at).ok_or(error::INVAL);
        let (handle, from) = (long(0)?, long(8)? as usize);
        let room = question.word(16).ok_or(error::INVAL)? as usize;
        let room = room.min(question.room());
        let Some(Open::Folder(at, names)) = self.open.get_mut(&handle) else {
            return Err(error::BADF);
        };
        let (at, names) = (*at, std::mem::take(names));
        let folder = self.node(at)?.folder;
        let above = self.node(at)?.places.first().map_or(ROOT, |p| p.0);
        let seconds = full.then(|| self.seconds(folder));
        let mut all = Vec::new();
        let mut is_full = false;
        for (i, (name, number)) in [(".", at), ("..", above)]
            .into_iter()
            .enumerate()
            .skip(from)
        {
            let facts = Facts {
                node: number,
                mode: disk::DIRECTORY,
                ..Facts::default()
            };
            is_full |= !list(&mut all, room, (name, &facts, i as u64 + 1), seconds);
        }
        for (i, (name, entry)) in names.iter().enumerate().skip(from.saturating_sub(2)) {
            if is_full {
                break;
            }
            let mut told = None;
            let facts = match entry {
                Some(entry) if full => {
                    let number = self.know(at, name, folder, entry);
                    told = Some(number);
                    // The list does not know how those that are being written are.
                    let is_open = self.nodes.get(&number).is_some_and(|n| n.open > 0);
                    let now = is_open.then(|| self.look(number).ok()).flatten();
                    now.unwrap_or_else(|| Self::facts(number, entry))
                }
                Some(entry) => Facts {
                    // It is not known which one it will be.
                    node: 0xffff_ffff,
                    ..Self::facts(0, entry)
                },
                None => match self.by_name.get(&(at, name.clone())).copied() {
                    Some(number) => {
                        told = Some(number);
                        self.look(number)?
                    }
                    // With a zero, it is asked for by its name when it is needed.
                    None => Facts {
                        mode: disk::DIRECTORY,
                        ..Facts::default()
                    },
                },
            };
            let next = i as u64 + 3;
            is_full = !list(&mut all, room, (name, &facts, next), seconds);
            if let Some(number) = told {
                if !is_full && full {
                    self.told(number);
                }
                self.forget(number);
            }
        }
        if let Some(Open::Folder(_, place)) = self.open.get_mut(&handle) {
            *place = names;
        }
        Ok(Answer::Bytes(all))
    }

    /// What is asked for of a file goes to the memory of the machine, or comes from it.
    fn carry(&self, question: &Question, writes: bool) -> Result<Answer, i32> {
        let long = |at| question.long(at).ok_or(error::INVAL);
        let (_, file, changes) = self.file(long(0)?)?;
        let (start, size) = (long(8)?, question.word(16).ok_or(error::INVAL)? as usize);
        if writes && !changes {
            return Err(error::BADF);
        }
        let mut done = 0;
        let mut each = |at: *mut u8, size: usize| -> Result<bool, i32> {
            let mut here = 0;
            while here < size {
                let place = start.checked_add(done as u64).ok_or(error::INVAL)?;
                // SAFETY: it is a piece of the memory of the machine.
                let now = unsafe {
                    let at = at.add(here);
                    if writes {
                        moves::write(file, at, size - here, place)
                    } else {
                        moves::read(file, at, size - here, place)
                    }
                };
                let now = now.map_err(failed)?;
                if now == 0 {
                    return Ok(false);
                }
                here += now;
                done += now;
            }
            Ok(true)
        };
        if writes {
            for (at, size) in question.contents(40, size) {
                if !each(at, size)? {
                    break;
                }
            }
            return Ok(Answer::Bytes((done as u64).to_le_bytes().to_vec()));
        }
        for (at, size) in question.chain.wanted_from(ANSWERED, size) {
            if !each(at, size)? {
                break;
            }
        }
        Ok(Answer::Written(done))
    }

    fn release(&mut self, handle: u64) {
        let Some(open) = self.open.remove(&handle) else {
            return;
        };
        let (Open::File(at, ..) | Open::Folder(at, _)) = &open;
        let about = match &open {
            Open::File(_, file, true) => file.metadata().ok(),
            _ => None,
        };
        if let Some(node) = self.nodes.get_mut(at) {
            node.open -= 1;
            // What it wrote itself is what it knows.
            if let Some(about) = about {
                node.seen = about.modified().ok().map(|time| (about.len(), time));
            }
        }
        self.forget(*at);
    }
}

/// A time as Linux says it.
fn seconds(time: SystemTime) -> (i64, u32) {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => (since.as_secs() as i64, since.subsec_nanos()),
        Err(before) => (-(before.duration().as_secs() as i64), 0),
    }
}

impl Folder for Folders {
    fn how(&self) -> u32 {
        const NEW_IF_CHANGED: u32 = 1 << 12;
        const WRITES_LATER: u32 = 1 << 16;
        const TAKES_RIGHTS_AWAY: u32 = 1 << 28;
        let alone = self.lent.iter().all(|one| one.alone || one.read_only);
        NEW_IF_CHANGED | TAKES_RIGHTS_AWAY | if alone { WRITES_LATER } else { 0 }
    }

    fn forget(&mut self, node: u64, times: u64) {
        if let Some(one) = self.nodes.get_mut(&node) {
            one.told = one.told.saturating_sub(times);
        }
        Folders::forget(self, node);
    }

    fn answer(&mut self, question: &Question) -> Result<Answer, i32> {
        let at = question.node;
        let word = |at| question.word(at).ok_or(error::INVAL);
        let long = |at| question.long(at).ok_or(error::INVAL);
        let nothing = Ok(Answer::Bytes(Vec::new()));
        match question.what {
            What::Lookup => {
                let (name, _) = name(question, 0).map_err(|_| error::NOENT)?;
                Ok(Answer::Bytes(self.entry(at, &name)?))
            }
            What::Attributes => {
                let facts = self.look(at)?;
                Ok(facts.answer(self.seconds(self.node(at)?.folder)))
            }
            What::Set => self.set(question),
            What::ReadLink => match disk::look(&self.path(at)?).map_err(number)?.what {
                Kind::Link(to) => Ok(Answer::Bytes(encode(&to).into_owned())),
                _ => Err(error::INVAL),
            },
            What::MakeLink => {
                let (name, next) = name(question, 0)?;
                let to = question.body.get(next..).unwrap_or_default();
                let to = to.split(|b| *b == 0).next().unwrap_or_default();
                let (path, _) = self.to_change(at, &name)?;
                let owner = self.owner(question, 0o777, false)?;
                let what = Kind::Link(decode(to));
                disk::make(&path, &what, owner).map_err(number)?;
                Ok(Answer::Bytes(self.entry(at, &name)?))
            }
            What::Make => self.make_special(question),
            What::MakeFolder => {
                let (name, _) = name(question, 8)?;
                let (path, folder) = self.to_change(at, &name)?;
                if self.special_at(at, &name).is_some() {
                    return Err(Errno::EXIST.0);
                }
                let owner = self.owner(question, word(0)?, true)?;
                disk::make(&path, &Kind::Directory, owner).map_err(number)?;
                if self.lent[folder].alone {
                    disk::tells_case(&path);
                }
                Ok(Answer::Bytes(self.entry(at, &name)?))
            }
            What::Remove { folder } => self.remove(question, folder),
            What::Rename { asks } => {
                let how = if asks { word(8)? } else { 0 };
                self.rename(question, how, if asks { 16 } else { 8 })
            }
            What::Name => {
                let from = long(0)?;
                let (name, _) = name(question, 8)?;
                let (path, folder) = self.to_change(at, &name)?;
                let node = self.node(from)?;
                if node.special.is_some() || node.folder != folder {
                    return Err(Errno::XDEV.0);
                }
                let old = self.path(from)?;
                disk::name(&old, &path).map_err(number)?;
                // So that both names are of the same one.
                let index = disk::look(&path).map_err(number)?.index;
                if index != 0 {
                    self.by_index.insert((folder, index), from);
                }
                Ok(Answer::Bytes(self.entry(at, &name)?))
            }
            What::Open => {
                const NO_RIGHTS: u32 = 1;
                let changes = word(0)? & 3 != 0;
                let node = self.node(at)?;
                if changes {
                    self.can_change(node.folder)?;
                }
                if word(4)? & NO_RIGHTS != 0 {
                    self.tame(at)?;
                }
                let node = self.node(at)?;
                let file = if node.places.is_empty() {
                    // It has no name any more, but it is still open.
                    self.still_open(at, changes)?
                } else if changes {
                    disk::to_change(&self.path(at)?).map_err(number)?
                } else {
                    disk::to_read(&self.path(at)?).map_err(number)?
                };
                Ok(Answer::Bytes(self.opened(at, file, changes)?))
            }
            What::Create => {
                const ONLY_NEW: u32 = 0o200;
                let (name, _) = name(question, 16)?;
                let (path, _) = self.to_change(at, &name)?;
                if self.special_at(at, &name).is_some() {
                    return Err(Errno::EXIST.0);
                }
                let owner = self.owner(question, word(4)?, false)?;
                let file = match disk::make_file(&path, owner) {
                    Err(Errno::EXIST) if word(0)? & ONLY_NEW == 0 => disk::to_change(&path),
                    made => made,
                };
                let file = file.map_err(number)?;
                let mut all = self.entry(at, &name)?;
                let new = u64::from_le_bytes(all[..8].try_into().unwrap_or_default());
                all.extend(self.opened(new, file, true)?);
                Ok(Answer::Bytes(all))
            }
            What::Read => self.carry(question, false),
            What::Write => {
                const NO_RIGHTS: u32 = 1 << 2;
                if word(20)? & NO_RIGHTS != 0 {
                    let (of, ..) = self.file(long(0)?)?;
                    self.tame(of)?;
                }
                self.carry(question, true)
            }
            What::Release => {
                self.release(long(0)?);
                nothing
            }
            What::Save => {
                if let Ok((_, file, true)) = self.file(long(0)?) {
                    // The rest does not matter to who only reads what it wrote.
                    let only_contents = word(8)? & 1 != 0;
                    let done = if only_contents {
                        file.sync_data()
                    } else {
                        file.sync_all()
                    };
                    done.map_err(failed)?;
                }
                nothing
            }
            What::Grow => {
                const SAME_SIZE: u32 = 1;
                let (_, file, changes) = self.file(long(0)?)?;
                let end = long(8)?.checked_add(long(16)?).ok_or(error::INVAL)?;
                match word(24)? {
                    SAME_SIZE => {}
                    0 if changes => {
                        if file.metadata().map_err(failed)?.len() < end {
                            file.set_len(end).map_err(failed)?;
                        }
                    }
                    _ => return Err(error::OPNOTSUPP),
                }
                nothing
            }
            What::OpenFolder => self.open_folder(at),
            What::ReadFolder { full } => self.read_folder(question, full),
            What::Attribute => {
                let name = question.text(8).ok_or(error::INVAL)?;
                if at == ROOT || self.node(at)?.special.is_some() {
                    return Err(error::NODATA);
                }
                let extra = disk::look(&self.path(at)?).map_err(number)?.extra;
                let value = extra.and_then(|mut all| all.remove(name));
                sized(question, value.ok_or(error::NODATA)?)
            }
            What::Names => {
                let mut all = Vec::new();
                if at != ROOT && self.node(at)?.special.is_none() {
                    let extra = disk::look(&self.path(at)?).map_err(number)?.extra;
                    for name in extra.iter().flat_map(|all| all.keys()) {
                        all.extend(name.as_bytes());
                        all.push(0);
                    }
                }
                sized(question, all)
            }
            What::SetAttribute => {
                let name = question.text(8).ok_or(error::INVAL)?;
                let start = 8 + name.len() + 1;
                let value = question.body.get(start..start + word(0)? as usize);
                self.note(at, name, Some(value.ok_or(error::INVAL)?), word(4)?)?;
                nothing
            }
            What::RemoveAttribute => {
                let name = question.text(0).ok_or(error::INVAL)?;
                self.note(at, name, None, 0)?;
                nothing
            }
            What::Statistics => {
                let folder = self.node(at)?.folder;
                let (all, free) = moves::space(&self.lent[folder].path).unwrap_or((0, 0));
                let mut out = Vec::with_capacity(80);
                for one in [all / 4096, free / 4096, free / 4096, 1 << 30, 1 << 30] {
                    out.extend(u64::to_le_bytes(one));
                }
                for one in [4096, 255, 4096, 0] {
                    out.extend(u32::to_le_bytes(one));
                }
                out.resize(80, 0);
                Ok(Answer::Bytes(out))
            }
            What::Other(_) => Err(error::NOSYS),
        }
    }
}
