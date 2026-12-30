//! The files of a container, in memory.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
#[cfg(not(windows))]
use std::time::{SystemTime, UNIX_EPOCH};

use crate::data::Data;
use crate::errno::Errno;
use crate::folders::{Answers, Ask, Folders, Host};
use crate::mounts::Mounted;
use crate::notify::{self, Watches};
use crate::pipe::{Common, Pipe, common};
use crate::proc::Live;
use crate::serial::Ports;
use crate::terminal::Terminal;
use crate::usb::Usb;
use crate::users::{RUN, User, WRITE};
pub use silobox_common::Device;
use silobox_common::{Item, Notes, Piece};

/// A file, directory... by its place in the list. On Linux, its inode.
pub type Id = usize;
/// The directory that has all the others.
pub const ROOT: Id = 0;
/// Links followed before giving up.
const MOST_LINKS: u32 = 40;

/// What a node is.
#[derive(Debug)]
pub enum Kind {
    /// Its contents.
    File(Data),
    /// Its entries, and the directory it is in.
    Directory(BTreeMap<String, Id>, Id),
    /// Where it leads.
    Link(String),
    /// A device.
    Device(Device),
    /// The name of a socket.
    Socket,
    /// A pipe with a name.
    Fifo(Common<Pipe>),
}

/// Something that has a name in the tree.
#[derive(Debug)]
pub struct Node {
    /// What it is.
    pub kind: Kind,
    /// Permission bits, without the type.
    pub mode: u32,
    /// Its owner.
    pub user: u32,
    /// Its group.
    pub group: u32,
    /// When it last changed, in seconds and nanoseconds.
    pub changed: (i64, u32),
    /// When it was last read, if a program has said so. Otherwise, nobody looks at that.
    pub read: Option<(i64, u32)>,
    /// What tells it from any other that there is, was or will be.
    pub number: u64,
    /// How many names it has, and how many open files.
    pub names: u32,
    /// How many of them are open files.
    pub held: u32,
    /// The directory where it got the last of them.
    pub above: Id,
    /// Set if it has to be made each time that a program looks.
    pub live: Option<Live>,
    /// Set if it is in a folder of Windows.
    pub host: Option<Box<Host>>,
    /// What cannot be done with it any more, with the numbers of `F_ADD_SEALS`.
    pub seals: u32,
    /// What it says besides, by name.
    pub extra: Notes,
    /// Another number each time that somebody may have changed it.
    pub version: u64,
}

impl Node {
    /// A new one, that belongs to root.
    pub fn new(kind: Kind, mode: u32) -> Self {
        Self {
            kind,
            mode,
            user: 0,
            group: 0,
            changed: now(),
            read: None,
            number: 0,
            names: 0,
            held: 0,
            above: ROOT,
            live: None,
            host: None,
            seals: 0,
            extra: None,
            version: 0,
        }
    }

    /// The bits of its mode that tell its type.
    pub fn type_bits(&self) -> u32 {
        match self.kind {
            Kind::File(_) => 0o100_000,
            Kind::Directory(..) => 0o040_000,
            Kind::Link(_) => 0o120_000,
            Kind::Device(_) => 0o020_000,
            Kind::Socket => 0o140_000,
            Kind::Fifo(_) => 0o010_000,
        }
    }
}

/// The time, in seconds and nanoseconds.
#[cfg(windows)]
pub use crate::day::of_day as now;

/// The time, in seconds and nanoseconds.
#[cfg(not(windows))]
pub fn now() -> (i64, u32) {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (time.as_secs().cast_signed(), time.subsec_nanos())
}

/// What a path cannot do on its way, as `openat2` asks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    /// The directory that it starts from, which it cannot leave.
    pub top: Option<Id>,
    /// Whether that directory is as the root for it, instead of a mistake to try to leave it.
    pub is_root: bool,
    /// Whether it goes through links.
    pub no_links: bool,
    /// Whether it goes through those of `/proc` that lead to what a program has open.
    pub no_live_links: bool,
    /// The folder of Windows that it stays in, or 0 for the ones of the container.
    pub only_in: Option<u32>,
}

/// The files of a container.
#[derive(Debug)]
pub struct Tree {
    /// What the paths of the current call cannot do.
    pub limits: Cell<Limits>,
    /// The terminals, by number.
    pub terminals: Vec<Option<Common<Terminal>>>,
    /// The directory where they are.
    pub pts: Option<Id>,
    nodes: Vec<Node>,
    /// Places in the list that can be used again.
    free: Vec<Id>,
    /// The last number given to a node.
    last: u64,
    /// The last version given to one.
    version: u64,
    /// Who makes the current call, unless it may do everything.
    pub user: Option<User>,
    /// The directories that started empty, as those of `tmpfs`.
    pub empties: Vec<String>,
    /// The size of `/dev/shm`, if somebody said it.
    pub shared_size: Option<u64>,
    /// The group of what it makes, if it may do everything. Without a call, as each thing says.
    pub group: Option<u32>,
    /// Where paths start for it.
    pub root: Id,
    /// What has to be made before trying again, after `REFRESH`.
    pub wanted: Cell<Option<Id>>,
    /// What has been made for the current call.
    pub fresh: Vec<Id>,
    /// The folders of Windows.
    pub folders: Folders,
    /// What programs share of the cards.
    #[cfg_attr(unix, expect(dead_code, reason = "only for Windows"))]
    pub lent: Vec<Rc<u64>>,
    /// What has to be asked before trying again, after `HOST`.
    pub asked: RefCell<Option<Ask>>,
    /// What has been answered to the current call.
    pub answers: Answers,
    /// The devices of USB.
    pub usb: Usb,
    /// The serial ports.
    pub ports: Ports,
    /// Who watches what.
    pub watches: Watches,
    /// What programs have mounted.
    pub mounted: Vec<Mounted>,
    /// If programs cannot change the files that were there, the last number of those, and the ones that
    /// they can.
    closed: Option<(u64, BTreeSet<Id>)>,
    /// The directories whose entries also have to be in another, once somebody looks at it.
    pub below: BTreeMap<Id, Vec<Id>>,
    /// What the names in `/proc/PID/ns` lead to, and after them the other spaces of mounts.
    pub spaces: Vec<Id>,
}

impl Default for Tree {
    fn default() -> Self {
        let mut root = Node::new(Kind::Directory(BTreeMap::new(), ROOT), 0o755);
        root.names = 1;
        root.number = 1;
        Self {
            limits: Cell::default(),
            nodes: vec![root],
            free: Vec::new(),
            last: 1,
            version: 0,
            user: None,
            empties: Vec::new(),
            shared_size: None,
            group: None,
            root: ROOT,
            wanted: Cell::new(None),
            fresh: Vec::new(),
            folders: Folders::default(),
            lent: Vec::new(),
            asked: RefCell::new(None),
            answers: Answers::default(),
            usb: Usb::default(),
            ports: Ports::default(),
            watches: Watches::default(),
            terminals: Vec::new(),
            pts: None,
            mounted: Vec::new(),
            closed: None,
            below: BTreeMap::new(),
            spaces: Vec::new(),
        }
    }
}

fn parts(path: &str) -> impl DoubleEndedIterator<Item = &str> {
    path.split('/').filter(|p| !p.is_empty() && *p != ".")
}

/// Whether a name can be as long as it is.
fn check_name(name: &str) -> Result<(), Errno> {
    if name.len() > 255 && silobox_common::encode(name).len() > 255 {
        return Err(Errno::NAMETOOLONG);
    }
    Ok(())
}

impl Tree {
    /// Does what an entry of a layer says. `data` is what its file has.
    pub fn apply(&mut self, mut item: Item, data: Data) -> Result<(), Errno> {
        let path = std::mem::take(&mut item.path);
        let all: Vec<_> = parts(&path).collect();
        let Some((&name, above)) = all.split_last() else {
            // The root itself.
            if item.what == Piece::Directory {
                let root = self.node_mut(ROOT);
                (root.mode, root.user, root.group) = (item.mode, item.user, item.group);
            } else if item.what == Piece::Empty {
                self.empty(ROOT);
            }
            return Ok(());
        };
        let removes = matches!(item.what, Piece::Gone | Piece::Empty);
        let mut directory = ROOT;
        for part in above {
            directory = match self.child(directory, part) {
                Ok(id) => match self.node(id).kind {
                    // A lower layer may have a link where this one has a directory.
                    Kind::Link(_) => self.find(directory, part, true)?,
                    _ => id,
                },
                Err(_) if removes => return Ok(()),
                Err(_) => self.add(directory, part, Node::new(self.directory(directory), 0o755))?,
            };
        }
        // Its time is the one that a layer says, and not that of now.
        let changed = self.node(directory).changed;
        let done = self.apply_in(directory, name, item, data);
        self.node_mut(directory).changed = changed;
        done
    }

    fn apply_in(&mut self, directory: Id, name: &str, item: Item, data: Data) -> Result<(), Errno> {
        let kind = match item.what {
            Piece::Gone => {
                if let Ok(id) = self.child(directory, name) {
                    self.empty(id);
                    self.entries_mut(directory)?.remove(name);
                    self.forget(id);
                }
                return Ok(());
            }
            Piece::Empty => {
                if let Ok(id) = self.child(directory, name) {
                    self.empty(id);
                }
                return Ok(());
            }
            Piece::Name(of) => {
                let id = self.find(ROOT, &of, false)?;
                return self.name(directory, name, id);
            }
            Piece::Directory => {
                if let Ok(id) = self.child(directory, name)
                    && let node = self.node_mut(id)
                    && matches!(node.kind, Kind::Directory(..))
                {
                    (node.mode, node.user, node.group) = (item.mode, item.user, item.group);
                    (node.changed, node.extra) = (item.changed, item.extra);
                    return Ok(());
                }
                self.directory(directory)
            }
            Piece::File(..) => Kind::File(data),
            Piece::Link(target) => Kind::Link(target),
            Piece::Fifo => Kind::Fifo(common(Pipe::unopened())),
            Piece::Device(device) => Kind::Device(device),
        };
        if let Ok(old) = self.child(directory, name) {
            self.empty(old);
        }
        let node = Node {
            user: item.user,
            group: item.group,
            changed: item.changed,
            extra: item.extra,
            ..Node::new(kind, item.mode)
        };
        self.add(directory, name, node).map(drop)
    }

    /// Takes away all that there is in a directory. Nothing if it is not one.
    fn empty(&mut self, id: Id) {
        let Kind::Directory(entries, _) = &mut self.nodes[id].kind else {
            return;
        };
        for id in std::mem::take(entries).into_values() {
            self.empty(id);
            self.forget(id);
        }
    }

    /// Takes away what there is at a path, with all that is in it.
    pub fn prune(&mut self, path: &str) {
        let Some((directory, name)) = path.rsplit_once('/') else {
            return;
        };
        let Ok(directory) = self.find(ROOT, directory, true) else {
            return;
        };
        let found = self
            .entries_mut(directory)
            .ok()
            .and_then(|all| all.remove(name));
        if let Some(id) = found {
            self.empty(id);
            self.forget(id);
            self.tell_entry(directory, name, id, notify::DELETE);
        }
    }

    /// Adds the devices of every container.
    pub fn add_devices(&mut self) -> Result<(), String> {
        let bad = |e: Errno| format!("/dev cannot be made: {e:?}");
        let directory = match self.child(ROOT, "dev") {
            Ok(id) => id,
            Err(_) => self
                .add(ROOT, "dev", Node::new(self.directory(ROOT), 0o755))
                .map_err(bad)?,
        };
        for (name, device) in [
            ("null", Device::Null),
            ("full", Device::Full),
            ("zero", Device::Zero),
            ("random", Device::Random),
            ("urandom", Device::Random),
            ("tty", Device::Control),
            ("ptmx", Device::Multiplexer),
        ] {
            self.add(directory, name, Node::new(Kind::Device(device), 0o666))
                .map_err(bad)?;
        }
        for (name, target) in [
            ("fd", "/proc/self/fd"),
            ("stdin", "/proc/self/fd/0"),
            ("stdout", "/proc/self/fd/1"),
            ("stderr", "/proc/self/fd/2"),
        ] {
            self.add(directory, name, Node::new(Kind::Link(target.into()), 0o777))
                .map_err(bad)?;
        }
        for (name, mode) in [("shm", 0o1777), ("mqueue", 0o1777), ("pts", 0o755)] {
            let node = Node::new(self.directory(directory), mode);
            let id = self.add(directory, name, node).map_err(bad)?;
            if name == "pts" {
                self.pts = Some(id);
            }
        }
        Ok(())
    }

    /// Puts the terminal of the container as `/dev/console`.
    pub fn add_console(&mut self, terminal: u32) -> Result<(), Errno> {
        let directory = self.child(ROOT, "dev")?;
        let node = Node::new(Kind::Device(Device::Terminal(terminal)), 0o620);
        self.add(directory, "console", node).map(drop)
    }

    /// Makes a directory and the ones above it.
    pub fn make_path(&mut self, path: &str) -> Result<Id, Errno> {
        let mut id = ROOT;
        for part in parts(path) {
            id = match self.find(id, part, true) {
                Err(Errno::NOENT) => self.add(id, part, Node::new(self.directory(id), 0o755))?,
                other => other?,
            };
        }
        Ok(id)
    }

    /// Whether something may be put over a path. What the system tells is not to be hidden, and even less
    /// because a link of the image leads there.
    pub fn is_open_place(&self, path: &str) -> Result<bool, Errno> {
        let mut asked = String::from("/");
        for part in parts(path) {
            if asked.len() > 1 {
                asked.push('/');
            }
            asked += part;
            let there = match self.find(ROOT, &asked, true) {
                Ok(id) => self.path_of(id),
                Err(Errno::NOENT) => return Ok(true),
                // Only `/proc` is made each time.
                Err(Errno::REFRESH) => return Ok(false),
                Err(error) => return Err(error),
            };
            let is_as_asked = there == asked;
            let is_in = |top: &str| there == top || there.starts_with(&format!("{top}/"));
            if there == "/proc" && asked.len() == path.trim_end_matches('/').len()
                || !is_as_asked && (is_in("/proc") || is_in("/sys") || there == "/dev")
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Has a directory at this path with nothing in it, where anybody can write.
    pub fn make_empty(&mut self, path: &str) -> Result<(), Errno> {
        let id = self.make_path(path)?;
        self.empty(id);
        self.node_mut(id).mode = 0o1777;
        self.empties.push(path.to_owned());
        Ok(())
    }

    /// Programs cannot change what there is now, but for what the system has and what is in these
    /// directories. All that they make later is there.
    pub fn close(&mut self, open: &[String]) {
        let paths = ["/dev", "/proc", "/sys"].into_iter();
        let paths = paths.chain(open.iter().map(String::as_str));
        let mut left: Vec<_> = paths
            .filter_map(|p| self.find(ROOT, p, true).ok())
            .collect();
        let mut all = BTreeSet::new();
        while let Some(id) = left.pop() {
            if all.insert(id) {
                left.extend(
                    self.entries_as_they_are(id)
                        .into_iter()
                        .flat_map(|e| e.values()),
                );
            }
        }
        self.closed = Some((self.last, all));
    }

    /// Whether the program that makes the current call cannot change this, whoever it is.
    pub fn is_closed(&self, id: Id) -> bool {
        let node = &self.nodes[id];
        if self.group.is_some()
            && node.mode & 0o222 == 0
            && node.host.is_none()
            && matches!(node.kind, Kind::File(_))
            && self.path_of(id).starts_with("/proc/sys")
        {
            return true;
        }
        let Some((last, open)) = &self.closed else {
            return false;
        };
        self.group.is_some()
            && node.number <= *last
            && node.host.is_none()
            && matches!(node.kind, Kind::File(_) | Kind::Directory(..))
            && !open.contains(&id)
    }

    /// Puts a file in a directory of the root, which is made if needed.
    pub fn put_file(&mut self, directory: &str, name: &str, bytes: &[u8]) -> Result<(), String> {
        self.put_with(directory, name, bytes, 0o644)
    }

    /// The same, for one that can be run.
    pub fn put_program(&mut self, directory: &str, name: &str, bytes: &[u8]) -> Result<(), String> {
        self.put_with(directory, name, bytes, 0o755)
    }

    fn put_with(
        &mut self,
        directory: &str,
        name: &str,
        bytes: &[u8],
        mode: u32,
    ) -> Result<(), String> {
        self.with_all_rights(|tree| tree.put_as_root(directory, name, bytes, mode))
    }

    /// Does something that no program has asked for, and so with all the rights. The last one that
    /// did a call may have fewer.
    pub fn with_all_rights<T>(&mut self, what: impl FnOnce(&mut Self) -> T) -> T {
        let (user, group) = (self.user.take(), self.group.take());
        let done = what(self);
        (self.user, self.group) = (user, group);
        done
    }

    fn put_as_root(
        &mut self,
        directory: &str,
        name: &str,
        bytes: &[u8],
        mode: u32,
    ) -> Result<(), String> {
        let id = match self.child(ROOT, directory) {
            Ok(id) => Ok(id),
            Err(_) => self.add(ROOT, directory, Node::new(self.directory(ROOT), 0o755)),
        };
        id.and_then(|id| {
            let changed = self.node(id).changed;
            let node = Node::new(Kind::File(bytes.to_vec().into()), mode);
            let done = self.add(id, name, node);
            // The program has not done it.
            self.node_mut(id).changed = changed;
            done
        })
        .map(drop)
        .map_err(|e| format!("/{directory}/{name} cannot be made: {e:?}"))
    }

    /// An empty directory, to add to `parent`.
    #[allow(clippy::unused_self, reason = "it belongs with the others")]
    pub fn directory(&self, parent: Id) -> Kind {
        Kind::Directory(BTreeMap::new(), parent)
    }

    /// A node.
    pub fn node(&self, id: Id) -> &Node {
        &self.nodes[id]
    }

    /// A node, to change it.
    pub fn node_mut(&mut self, id: Id) -> &mut Node {
        self.version += 1;
        let node = &mut self.nodes[id];
        node.version = self.version;
        node
    }

    /// Another number each time that something may have changed, but for what is in large files.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The entries of a directory.
    pub fn entries(&self, id: Id) -> Result<&BTreeMap<String, Id>, Errno> {
        self.need(id)?;
        self.entries_as_they_are(id).ok_or(Errno::NOTDIR)
    }

    /// The same, even if they are old.
    pub fn entries_as_they_are(&self, id: Id) -> Option<&BTreeMap<String, Id>> {
        match &self.nodes[id].kind {
            Kind::Directory(entries, _) => Some(entries),
            _ => None,
        }
    }

    /// Stops the call if something live has not been made for it.
    pub fn need(&self, id: Id) -> Result<(), Errno> {
        if self.nodes[id].live.is_some() && !self.fresh.contains(&id) {
            self.wanted.set(Some(id));
            return Err(Errno::REFRESH);
        }
        self.need_entries(id)
    }

    /// The names in a live directory.
    pub fn live_names(&self, id: Id) -> Vec<String> {
        let entries = self.entries_as_they_are(id);
        entries.map_or(Vec::new(), |e| e.keys().cloned().collect())
    }

    /// Whether a live directory has a name.
    pub fn has_live(&self, id: Id, name: &str) -> bool {
        self.entries_as_they_are(id)
            .is_some_and(|e| e.contains_key(name))
    }

    /// Puts something in a live directory.
    pub fn add_live(&mut self, directory: Id, name: &str, mut node: Node) -> Result<Id, Errno> {
        node.names = 1;
        node.above = directory;
        // All that is about a process is of whoever runs it.
        (node.user, node.group) = (self.nodes[directory].user, self.nodes[directory].group);
        if let Kind::Directory(_, parent) = &mut node.kind {
            *parent = directory;
        }
        let id = self.put_node(node);
        let Kind::Directory(entries, _) = &mut self.nodes[directory].kind else {
            return Err(Errno::NOTDIR);
        };
        if let Some(old) = entries.insert(name.to_owned(), id) {
            self.forget(old);
        }
        Ok(id)
    }

    /// Gives a live directory, and all in it, to somebody else.
    pub fn give_live(&mut self, id: Id, owner: (u32, u32)) {
        let node = &mut self.nodes[id];
        if (node.user, node.group) == owner {
            return;
        }
        (node.user, node.group) = owner;
        let below: Vec<_> = match self.entries_as_they_are(id) {
            Some(entries) => entries.values().copied().collect(),
            None => return,
        };
        for id in below {
            self.give_live(id, owner);
        }
    }

    /// Takes something out of a live directory.
    pub fn take_live(&mut self, directory: Id, name: &str) {
        if let Kind::Directory(entries, _) = &mut self.nodes[directory].kind
            && let Some(old) = entries.remove(name)
        {
            for name in self.live_names(old) {
                self.take_live(old, &name);
            }
            self.forget(old);
        }
    }

    /// Changes what a live file says.
    pub fn set_text(&mut self, id: Id, text: Vec<u8>) {
        self.nodes[id].kind = Kind::File(text.into());
    }

    /// Puts something that is in a folder of Windows, in the place of what had that name.
    pub fn put_found(&mut self, directory: Id, name: &str, mut node: Node) -> Id {
        node.names = 1;
        node.above = directory;
        let id = self.put_node(node);
        let old = match &mut self.nodes[directory].kind {
            Kind::Directory(entries, _) => entries.insert(name.to_owned(), id),
            _ => None,
        };
        if let Some(old) = old {
            self.empty(old);
            self.forget(old);
        }
        id
    }

    /// Takes away something that is not in its folder of Windows any more.
    pub fn lost(&mut self, directory: Id, name: &str, id: Id) {
        self.empty(id);
        if let Kind::Directory(entries, _) = &mut self.nodes[directory].kind {
            entries.remove(name);
        }
        self.leave(directory, name, id);
        self.forget(id);
    }

    /// How many places there are for nodes.
    pub fn count(&self) -> usize {
        self.nodes.len()
    }

    /// The directory of something, and its name there.
    pub fn place_of(&self, id: Id) -> Option<(Id, String)> {
        let directory = match self.nodes[id].kind {
            Kind::Directory(_, parent) => parent,
            _ => self.nodes[id].above,
        };
        let entries = self.entries_as_they_are(directory)?;
        let (name, _) = entries.iter().find(|(_, child)| **child == id)?;
        Some((directory, name.clone()))
    }

    fn put_node(&mut self, mut node: Node) -> Id {
        self.last += 1;
        node.number = self.last;
        self.version += 1;
        node.version = self.version;
        if let Some(id) = self.free.pop() {
            self.nodes[id] = node;
            return id;
        }
        self.nodes.push(node);
        self.nodes.len() - 1
    }

    /// Adds something without a name. It has to be held.
    pub fn add_unnamed(&mut self, mut node: Node) -> Id {
        self.set_owner(&mut node, None);
        self.put_node(node)
    }

    fn set_owner(&self, node: &mut Node, directory: Option<Id>) {
        (node.user, node.group) = match (&self.user, self.group) {
            (Some(user), _) => user.effective,
            (None, Some(group)) => (0, group),
            (None, None) => return,
        };
        // The group of the directory goes to what is made in it, if it says so.
        if let Some(above) = directory.map(|d| self.node(d))
            && above.mode & 0o2000 != 0
        {
            node.group = above.group;
            if matches!(node.kind, Kind::Directory(..)) {
                node.mode |= 0o2000;
            }
        }
    }

    fn entries_mut(&mut self, id: Id) -> Result<&mut BTreeMap<String, Id>, Errno> {
        self.version += 1;
        let node = &mut self.nodes[id];
        if node.live.is_some() {
            return Err(Errno::PERM);
        }
        node.changed = now();
        match &mut node.kind {
            Kind::Directory(entries, _) => Ok(entries),
            _ => Err(Errno::NOTDIR),
        }
    }

    /// The directory that has this one.
    pub fn parent(&self, id: Id) -> Id {
        match self.nodes[id].kind {
            Kind::Directory(_, parent) => parent,
            _ => ROOT,
        }
    }

    fn child(&self, directory: Id, name: &str) -> Result<Id, Errno> {
        let entries = self.entries(directory)?;
        if name == ".." {
            let limits = self.limits.get();
            let is_top = directory == self.root || limits.top == Some(directory);
            if is_top && limits.top.is_some() && !limits.is_root {
                return Err(Errno::XDEV);
            }
            return Ok(if is_top {
                directory
            } else {
                self.parent(directory)
            });
        }
        self.allow(directory, RUN)?;
        let found = entries.get(name).map(|&id| self.seen(id));
        found.ok_or_else(|| check_name(name).err().unwrap_or(Errno::NOENT))
    }

    /// Looks for a path, from `from` if it is relative. `follow` tells whether a link at its end
    /// counts as what it leads to.
    pub fn find(&self, from: Id, path: &str, follow: bool) -> Result<Id, Errno> {
        self.walk(from, path, follow, &mut 0)
    }

    fn walk(&self, from: Id, path: &str, follow: bool, links: &mut u32) -> Result<Id, Errno> {
        if path.is_empty() {
            return Err(Errno::NOENT);
        }
        let limits = self.limits.get();
        let stays = |id: Id| limits.only_in.is_none_or(|m| self.mount_of(id) == m);
        let mut at = match limits.top {
            _ if !path.starts_with('/') => from,
            Some(top) if limits.is_root => top,
            Some(_) => return Err(Errno::XDEV),
            None => self.root,
        };
        if !stays(at) {
            return Err(Errno::XDEV);
        }
        let mut left = parts(path).peekable();
        while let Some(part) = left.next() {
            let next = self.child(at, part)?;
            let last = left.peek().is_none();
            at = match &self.nodes[next].kind {
                Kind::Link(target) if !last || follow || path.ends_with('/') => {
                    *links += 1;
                    if *links > MOST_LINKS {
                        return Err(Errno::LOOP);
                    }
                    let is_live =
                        matches!(self.nodes[next].live, Some(Live::To(_) | Live::Open(_)));
                    if limits.no_links || is_live && limits.no_live_links {
                        return Err(Errno::LOOP);
                    }
                    if is_live && limits.top.is_some() {
                        return Err(Errno::XDEV);
                    }
                    match self.nodes[next].live {
                        Some(Live::To(id)) => id,
                        Some(Live::Open(_)) => next,
                        _ => self.walk(at, target, true, links)?,
                    }
                }
                _ => next,
            };
            if !stays(at) {
                return Err(Errno::XDEV);
            }
        }
        if path.ends_with('/') {
            self.entries(at)?;
        }
        Ok(at)
    }

    /// The directory where a path would be, and its name there.
    pub fn place<'a>(&self, from: Id, path: &'a str) -> Result<(Id, &'a str), Errno> {
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(if path.is_empty() {
                Errno::NOENT
            } else {
                Errno::EXIST
            });
        }
        let (above, name) = match trimmed.rfind('/') {
            Some(at) => (&trimmed[..=at], &trimmed[at + 1..]),
            None => (".", trimmed),
        };
        if name == "." || name == ".." {
            return Err(Errno::INVAL);
        }
        let directory = self.find(from, above, true)?;
        self.entries(directory)?;
        check_name(name)?;
        Ok((directory, name))
    }

    /// Adds a node, in the place of what had that name.
    pub fn add(&mut self, directory: Id, name: &str, node: Node) -> Result<Id, Errno> {
        self.entries(directory)?;
        let mut node = node;
        if self.nodes[directory].live.is_some() {
            return Err(Errno::PERM);
        }
        self.allow(directory, WRITE | RUN)?;
        self.set_owner(&mut node, Some(directory));
        node.host = self.make_there(directory, name, &node)?;
        let id = self.put_node(node);
        self.name(directory, name, id)?;
        self.made(id);
        self.tell_entry(directory, name, id, notify::CREATE);
        Ok(id)
    }

    /// Gives a node one more name, in the place of what had it.
    pub fn name(&mut self, directory: Id, name: &str, id: Id) -> Result<(), Errno> {
        let old = self.entries_mut(directory)?.insert(name.to_owned(), id);
        self.nodes[id].names += 1;
        self.nodes[id].above = directory;
        if let Some(old) = old {
            self.forget(old);
        }
        Ok(())
    }

    /// Frees the contents of what has no name. Whoever has it open keeps it: that is counted by
    /// [`Tree::hold`].
    fn forget(&mut self, id: Id) {
        let node = &mut self.nodes[id];
        node.names -= 1;
        // Directories may be the current one of somebody.
        let stays = node.live.is_none() && matches!(node.kind, Kind::Directory(..));
        if node.names == node.held {
            node.host = None;
        }
        if node.names == 0 {
            self.watches.gone(id);
        }
        let node = &mut self.nodes[id];
        if node.names == 0 && !stays {
            node.kind = Kind::File(Data::default());
            node.live = None;
            self.free.push(id);
        }
    }

    /// Counts an open file as one more name, for its contents to stay.
    pub fn hold(&mut self, id: Id) {
        self.nodes[id].held += 1;
        self.nodes[id].names += 1;
    }

    /// Undoes [`Tree::hold`].
    pub fn release(&mut self, id: Id) {
        self.nodes[id].held -= 1;
        self.forget(id);
    }

    /// Takes a name away. `directory_wanted` tells what it has to be.
    pub fn remove(
        &mut self,
        directory: Id,
        name: &str,
        directory_wanted: bool,
    ) -> Result<(), Errno> {
        let id = self.child(directory, name)?;
        self.need_entries(id)?;
        match (&self.nodes[id].kind, directory_wanted) {
            (Kind::Directory(..), false) => return Err(Errno::ISDIR),
            (Kind::Directory(entries, _), true) if !entries.is_empty() => {
                return Err(Errno::NOTEMPTY);
            }
            (Kind::Directory(..), true) | (_, false) => {}
            (_, true) => return Err(Errno::NOTDIR),
        }
        self.allow_remove(directory, id)?;
        self.remove_there(directory, name, id)?;
        self.entries_mut(directory)?.remove(name);
        self.leave(directory, name, id);
        if !directory_wanted {
            self.tell_names(id);
        }
        self.forget(id);
        self.tell_entry(directory, name, id, notify::DELETE);
        Ok(())
    }

    /// Moves a name to another place.
    pub fn rename(&mut self, from: (Id, &str), to: (Id, &str)) -> Result<(), Errno> {
        let id = self.child(from.0, from.1)?;
        let is_directory = matches!(self.nodes[id].kind, Kind::Directory(..));
        if is_directory {
            let mut above = to.0;
            loop {
                if above == id {
                    return Err(Errno::INVAL);
                }
                if above == ROOT {
                    break;
                }
                above = self.parent(above);
            }
        }
        if let Ok(old) = self.child(to.0, to.1) {
            if old == id {
                return Ok(());
            }
            self.need_entries(old)?;
            match (is_directory, self.entries(old)) {
                (true, Err(_)) => return Err(Errno::NOTDIR),
                (false, Ok(_)) => return Err(Errno::ISDIR),
                (true, Ok(entries)) if !entries.is_empty() => return Err(Errno::NOTEMPTY),
                _ => {}
            }
        }
        self.allow_remove(from.0, id)?;
        self.allow(to.0, WRITE | RUN)?;
        self.rename_there(from, to, id)?;
        if let Ok(old) = self.child(to.0, to.1) {
            self.leave(to.0, to.1, old);
        }
        self.name(to.0, to.1, id)?;
        self.arrive(to.0, to.1, id);
        self.entries_mut(from.0)?.remove(from.1);
        self.leave(from.0, from.1, id);
        self.nodes[id].names -= 1;
        if let Kind::Directory(_, parent) = &mut self.nodes[id].kind {
            *parent = to.0;
        }
        self.tell_move(from, to, id);
        Ok(())
    }

    /// Puts each of two names in the place of the other.
    pub fn exchange(&mut self, one: (Id, &str), other: (Id, &str)) -> Result<(), Errno> {
        /// It has to be for one of them for a moment.
        const MEANWHILE: &str = ".silobox-exchange";
        let (a, b) = (self.child(one.0, one.1)?, self.child(other.0, other.1)?);
        if a == b {
            return Ok(());
        }
        for (id, to) in [(a, other.0), (b, one.0)] {
            self.need_entries(id)?;
            let mut above = to;
            while above != ROOT {
                if above == id {
                    return Err(Errno::INVAL);
                }
                above = self.parent(above);
            }
        }
        self.rename(one, (one.0, MEANWHILE))?;
        if let Err(error) = self.rename(other, one) {
            self.rename((one.0, MEANWHILE), one)?;
            return Err(error);
        }
        self.rename((one.0, MEANWHILE), other)
    }

    /// The path of a directory, as whoever makes the current call sees it.
    pub fn path(&self, id: Id) -> String {
        self.path_under(id, self.root)
    }

    /// The path of a directory from another one that has it.
    pub fn path_under(&self, mut id: Id, top: Id) -> String {
        let mut names = Vec::new();
        while id != ROOT && id != top {
            let parent = self.parent(id);
            let id_there = self.hidden_by(id).filter(|_| {
                let own = self.entries(parent);
                !own.is_ok_and(|all| all.values().any(|child| *child == id))
            });
            let id_there = id_there.unwrap_or(id);
            let name = self
                .entries(parent)
                .ok()
                .and_then(|all| all.iter().find(|(_, child)| **child == id_there));
            let Some((name, _)) = name else { break };
            names.push(name.as_str());
            id = parent;
        }
        names.reverse();
        format!("/{}", names.join("/"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree() -> Tree {
        let mut tree = Tree::default();
        let a = tree.add(ROOT, "a", Node::new(tree.directory(ROOT), 0o755));
        let a = a.unwrap();
        tree.add(a, "f", Node::new(Kind::File(b"hi".to_vec().into()), 0o644))
            .unwrap();
        tree.add(ROOT, "l", Node::new(Kind::Link("a".into()), 0o777))
            .unwrap();
        tree.add(ROOT, "loop", Node::new(Kind::Link("loop".into()), 0o777))
            .unwrap();
        tree
    }

    #[test]
    fn links_are_followed_only_where_they_should() {
        let tree = tree();
        let a = tree.find(ROOT, "/a", true).unwrap();
        assert_eq!(tree.find(ROOT, "/l", true), Ok(a));
        assert_ne!(tree.find(ROOT, "/l", false), Ok(a));
        assert_eq!(tree.find(ROOT, "l/", false), Ok(a));
        assert_eq!(tree.find(ROOT, "/l/f", false), tree.find(a, "f", false));
        assert_eq!(tree.find(ROOT, "/loop", true), Err(Errno::LOOP));
        assert_eq!(tree.find(a, "../../../a", true), Ok(a));
        assert_eq!(tree.find(ROOT, "/a/f/x", true), Err(Errno::NOTDIR));
        assert_eq!(tree.path(a), "/a");
    }

    #[test]
    fn what_is_open_keeps_its_contents() {
        let mut tree = tree();
        let a = tree.find(ROOT, "a", true).unwrap();
        let f = tree.find(a, "f", true).unwrap();
        tree.hold(f);
        tree.remove(a, "f", false).unwrap();
        assert!(matches!(&tree.node(f).kind, Kind::File(c) if **c == *b"hi"));
        tree.release(f);
        assert!(matches!(&tree.node(f).kind, Kind::File(c) if c.is_empty()));
        assert_eq!(tree.free, [f]);
    }

    #[test]
    fn a_directory_does_not_go_into_itself() {
        let mut tree = tree();
        let a = tree.find(ROOT, "a", true).unwrap();
        assert_eq!(tree.rename((ROOT, "a"), (a, "b")), Err(Errno::INVAL));
        assert_eq!(tree.remove(ROOT, "a", true), Err(Errno::NOTEMPTY));
        tree.rename((ROOT, "a"), (ROOT, "z")).unwrap();
        assert_eq!(tree.path(a), "/z");
        assert_eq!(tree.node(a).names, 1);
    }
}
