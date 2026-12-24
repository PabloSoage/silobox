//! The files of a container, in memory.

use std::collections::BTreeMap;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::data::Data;
use crate::errno::Errno;

/// A file, directory... by its place in the list. On Linux, its inode.
pub type Id = usize;
/// The directory that has all the others.
pub const ROOT: Id = 0;
/// Links followed before giving up.
const MOST_LINKS: u32 = 40;

/// Devices that every container has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Device {
    /// Nothing to read, and takes everything.
    Null,
    /// Endless zeros.
    Zero,
    /// Endless random bytes.
    Random,
}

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
    /// How many names it has.
    pub names: u32,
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
            names: 0,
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
        }
    }
}

/// The time, in seconds and nanoseconds.
pub fn now() -> (i64, u32) {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (time.as_secs().cast_signed(), time.subsec_nanos())
}

/// The files of a container.
#[derive(Debug)]
pub struct Tree {
    nodes: Vec<Node>,
}

impl Default for Tree {
    fn default() -> Self {
        let mut root = Node::new(Kind::Directory(BTreeMap::new(), ROOT), 0o755);
        root.names = 1;
        Self { nodes: vec![root] }
    }
}

fn parts(path: &str) -> impl DoubleEndedIterator<Item = &str> {
    path.split('/').filter(|p| !p.is_empty() && *p != ".")
}

impl Tree {
    /// The files in a tar, over the ones there are.
    pub fn add_tar(&mut self, tar: impl Read) -> std::io::Result<()> {
        let mut archive = tar::Archive::new(tar);
        for entry in archive.entries()? {
            let mut entry = entry?;
            let bad = |e: Errno| std::io::Error::other(format!("a wrong entry in the tar: {e:?}"));
            let path = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            let Some(name) = parts(&path).next_back() else {
                continue;
            };
            let mut directory = ROOT;
            let above: Vec<_> = parts(&path).collect();
            for part in &above[..above.len() - 1] {
                directory = match self.child(directory, part) {
                    Ok(id) => id,
                    Err(_) => self
                        .add(directory, part, Node::new(self.directory(directory), 0o755))
                        .map_err(bad)?,
                };
            }
            let target = entry
                .link_name_bytes()
                .map(|l| String::from_utf8_lossy(&l).into_owned());
            let header = entry.header();
            let kind = header.entry_type();
            let mode = header.mode()? & 0o7777;
            let user = header.uid()? as u32;
            let group = header.gid()? as u32;
            let changed = (header.mtime()?.cast_signed(), 0);
            if kind.is_hard_link() {
                let id = self
                    .find(ROOT, &target.unwrap_or_default(), false)
                    .map_err(bad)?;
                self.name(directory, name, id).map_err(bad)?;
                continue;
            }
            let kind = if kind.is_dir() {
                if let Ok(id) = self.child(directory, name) {
                    let node = self.node_mut(id);
                    (node.mode, node.user, node.group) = (mode, user, group);
                    continue;
                }
                self.directory(directory)
            } else if kind.is_symlink() {
                Kind::Link(target.unwrap_or_default())
            } else if kind.is_file() {
                let size = entry.size();
                Kind::File(Data::read(&mut entry, size)?)
            } else {
                continue;
            };
            let node = Node {
                user,
                group,
                changed,
                ..Node::new(kind, mode)
            };
            self.add(directory, name, node).map_err(bad)?;
        }
        Ok(())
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
            ("zero", Device::Zero),
            ("random", Device::Random),
            ("urandom", Device::Random),
        ] {
            self.add(directory, name, Node::new(Kind::Device(device), 0o666))
                .map_err(bad)?;
        }
        Ok(())
    }

    /// Puts a file in a directory of the root, which is made if needed.
    pub fn put_file(&mut self, directory: &str, name: &str, bytes: &[u8]) -> Result<(), String> {
        let id = match self.child(ROOT, directory) {
            Ok(id) => Ok(id),
            Err(_) => self.add(ROOT, directory, Node::new(self.directory(ROOT), 0o755)),
        };
        id.and_then(|id| {
            self.add(
                id,
                name,
                Node::new(Kind::File(bytes.to_vec().into()), 0o644),
            )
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
        &mut self.nodes[id]
    }

    /// The entries of a directory.
    pub fn entries(&self, id: Id) -> Result<&BTreeMap<String, Id>, Errno> {
        match &self.nodes[id].kind {
            Kind::Directory(entries, _) => Ok(entries),
            _ => Err(Errno::NOTDIR),
        }
    }

    fn entries_mut(&mut self, id: Id) -> Result<&mut BTreeMap<String, Id>, Errno> {
        let node = &mut self.nodes[id];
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
            return Ok(self.parent(directory));
        }
        entries.get(name).copied().ok_or(Errno::NOENT)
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
        let mut at = if path.starts_with('/') { ROOT } else { from };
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
                    self.walk(at, target, true, links)?
                }
                _ => next,
            };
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
        Ok((directory, name))
    }

    /// Adds a node, in the place of what had that name.
    pub fn add(&mut self, directory: Id, name: &str, node: Node) -> Result<Id, Errno> {
        self.entries(directory)?;
        let id = self.nodes.len();
        self.nodes.push(node);
        self.name(directory, name, id)?;
        Ok(id)
    }

    /// Gives a node one more name, in the place of what had it.
    pub fn name(&mut self, directory: Id, name: &str, id: Id) -> Result<(), Errno> {
        let old = self.entries_mut(directory)?.insert(name.to_owned(), id);
        self.nodes[id].names += 1;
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
        if node.names == 0
            && let Kind::File(contents) = &mut node.kind
        {
            *contents = Data::default();
        }
    }

    /// Counts an open file as one more name, for its contents to stay.
    pub fn hold(&mut self, id: Id) {
        self.nodes[id].names += 1;
    }

    /// Undoes [`Tree::hold`].
    pub fn release(&mut self, id: Id) {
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
        match (&self.nodes[id].kind, directory_wanted) {
            (Kind::Directory(..), false) => return Err(Errno::ISDIR),
            (Kind::Directory(entries, _), true) if !entries.is_empty() => {
                return Err(Errno::NOTEMPTY);
            }
            (Kind::Directory(..), true) | (_, false) => {}
            (_, true) => return Err(Errno::NOTDIR),
        }
        self.entries_mut(directory)?.remove(name);
        self.forget(id);
        Ok(())
    }

    /// Moves a name to another place.
    pub fn rename(&mut self, from: (Id, &str), to: (Id, &str)) -> Result<(), Errno> {
        let id = self.child(from.0, from.1)?;
        let is_directory = self.entries(id).is_ok();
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
            match (is_directory, self.entries(old)) {
                (true, Err(_)) => return Err(Errno::NOTDIR),
                (false, Ok(_)) => return Err(Errno::ISDIR),
                (true, Ok(entries)) if !entries.is_empty() => return Err(Errno::NOTEMPTY),
                _ => {}
            }
        }
        self.name(to.0, to.1, id)?;
        self.entries_mut(from.0)?.remove(from.1);
        self.nodes[id].names -= 1;
        if let Kind::Directory(_, parent) = &mut self.nodes[id].kind {
            *parent = to.0;
        }
        Ok(())
    }

    /// The path of a directory.
    pub fn path(&self, mut id: Id) -> String {
        let mut names = Vec::new();
        while id != ROOT {
            let parent = self.parent(id);
            let name = self
                .entries(parent)
                .ok()
                .and_then(|all| all.iter().find(|(_, child)| **child == id));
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
