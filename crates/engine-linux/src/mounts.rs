//! What programs mount inside the container, if they have the right to do it. All of its processes see
//! it, as there is only one tree of files.

use crate::Answer;
use crate::calls::Call;
use crate::errno::Errno;
use crate::files::HERE;
use crate::tree::{Id, Kind, Node, ROOT, Tree};
use crate::users::right;

/// Something that is seen in the place of a directory.
#[derive(Debug)]
pub struct Mounted {
    /// What it hides.
    over: Id,
    /// What is seen.
    root: Id,
    /// What `/proc/mounts` says of it.
    pub what: String,
    /// See above.
    pub kind: String,
    /// See above.
    pub at: String,
}

/// The options of `mount` for something that is already there: who sees what is mounted in it, which is
/// all in here, or other options.
const OF_BEFORE: u64 = 0x20 | 1 << 17 | 1 << 18 | 1 << 19 | 1 << 20;
const BIND: u64 = 0x1000;
const MOVE: u64 = 0x2000;

impl Tree {
    /// What is seen where this directory is.
    pub fn seen(&self, mut id: Id) -> Id {
        for mounted in &self.mounted {
            if mounted.over == id {
                id = mounted.root;
            }
        }
        id
    }

    /// What something hides, if it is mounted.
    pub fn hidden_by(&self, id: Id) -> Option<Id> {
        let found = self.mounted.iter().rev().find(|m| m.root == id);
        found.map(|m| m.over)
    }

    fn put_over(&mut self, over: Id, root: Id, [what, kind, at]: [String; 3]) {
        self.hold(over);
        self.hold(root);
        self.mounted.push(Mounted {
            over,
            root,
            what,
            kind,
            at,
        });
    }

    /// Takes away the last that was mounted there.
    fn uncover(&mut self, root: Id) -> bool {
        let Some(place) = self.mounted.iter().rposition(|m| m.root == root) else {
            return false;
        };
        let mounted = self.mounted.remove(place);
        self.release(mounted.over);
        self.release(mounted.root);
        true
    }

    /// Puts in another place what is mounted, with all that is mounted in it.
    fn move_over(&mut self, root: Id, over: Id) -> Result<(), Errno> {
        let place = self.mounted.iter().rposition(|m| m.root == root);
        let place = place.ok_or(Errno::INVAL)?;
        // An overlay is here the same directory as its upper one, where it can go.
        let is_own = over == root && self.mounted[place].kind == "overlay";
        let mut above = (!is_own).then_some(over);
        while let Some(id) = above {
            if id == root {
                return Err(Errno::LOOP);
            }
            above = (id != ROOT).then(|| self.parent(id));
        }
        let at = self.path(over);
        // The last one is what is seen.
        let mut moved = self.mounted.remove(place);
        let before = format!("{}/", moved.at);
        for mounted in &mut self.mounted {
            if let Some(rest) = mounted.at.strip_prefix(&before) {
                mounted.at = format!("{at}/{rest}");
            }
        }
        self.hold(over);
        self.release(std::mem::replace(&mut moved.over, over));
        moved.at = at;
        self.mounted.push(moved);
        Ok(())
    }

    /// Makes sure that a directory has what is seen in it of those below.
    pub fn need_below(&self, id: Id) -> Result<(), Errno> {
        if self.below.is_empty() {
            return Ok(());
        }
        let Some(all) = self.below.get(&id) else {
            return Ok(());
        };
        for &lower in all {
            self.need_entries(lower)?;
        }
        self.wanted.set(Some(id));
        Err(Errno::REFRESH)
    }

    fn put_below(&mut self, upper: Id, lower: Id) {
        self.hold(lower);
        self.below.entry(upper).or_default().push(lower);
    }

    /// Puts in a directory what those below have and it does not, as `overlay` shows them. Files are
    /// copied when they change, and what is new goes to the first directory. The directories in it
    /// wait for somebody to look at them, as there may be thousands.
    pub fn lay_over(&mut self, upper: Id) -> Result<(), Errno> {
        for lower in self.below.get(&upper).cloned().unwrap_or_default() {
            let all = self.entries_as_they_are(lower).ok_or(Errno::NOTDIR)?;
            let all: Vec<_> = all.iter().map(|(name, &id)| (name.clone(), id)).collect();
            for (name, from) in all {
                let own = self.entries_as_they_are(upper);
                let there = own.and_then(|all| all.get(&name).copied());
                let node = self.node(from);
                let is_directory = matches!(node.kind, Kind::Directory(..));
                if let Some(there) = there {
                    let is_waiting = self.below.get(&there).is_some_and(|b| b.contains(&from));
                    if is_directory
                        && !is_waiting
                        && matches!(self.node(there).kind, Kind::Directory(..))
                    {
                        self.put_below(there, from);
                    }
                    continue;
                }
                let kind = match &node.kind {
                    Kind::File(data) => Kind::File(data.same()),
                    Kind::Link(to) => Kind::Link(to.clone()),
                    Kind::Directory(..) => self.directory(upper),
                    // Nobody has those in what does not change.
                    _ => continue,
                };
                let mut new = Node::new(kind, node.mode);
                (new.user, new.group, new.changed) = (node.user, node.group, node.changed);
                if is_directory {
                    new.host = self.make_there(upper, &name, &new)?;
                }
                let new = self.put_found(upper, &name, new);
                if is_directory {
                    self.made(new);
                    self.put_below(new, from);
                }
            }
        }
        for lower in self.below.remove(&upper).unwrap_or_default() {
            self.release(lower);
        }
        Ok(())
    }
}

impl Call<'_> {
    /// Whether this process may mount.
    pub fn may_mount(&self) -> Result<(), Errno> {
        match self.user.has(right::ALL) {
            true => Ok(()),
            false => Err(Errno::PERM),
        }
    }

    /// `mount`
    pub fn mount(&mut self, a: [u64; 6]) -> Answer {
        self.may_mount()?;
        let text = |at| match at {
            0 => Ok(String::new()),
            at => self.memory.text(at),
        };
        let (what, at, kind, options) = (text(a[0])?, text(a[1])?, text(a[2])?, text(a[4])?);
        let over = self.find(HERE, a[1], true)?;
        if a[3] & OF_BEFORE != 0 && a[3] & BIND == 0 {
            return Ok(0);
        }
        if a[3] & MOVE != 0 && a[3] & BIND == 0 {
            let root = self.find(HERE, a[0], true)?;
            let is_directory = |id| matches!(self.tree.node(id).kind, Kind::Directory(..));
            if is_directory(root) != is_directory(over) {
                return Err(Errno::NOTDIR);
            }
            return self.tree.move_over(root, over).map(|()| 0);
        }
        let option = |name: &str| {
            let mut all = options.split(',').filter_map(|o| o.split_once('='));
            all.find(|o| o.0 == name).map(|o| o.1)
        };
        let is_directory = |tree: &Tree, id| matches!(tree.node(id).kind, Kind::Directory(..));
        let own = |name| self.tree.find(ROOT, name, true);
        let root = if a[3] & BIND != 0 {
            let root = self.find(HERE, a[0], true)?;
            if is_directory(self.tree, root) != is_directory(self.tree, over) {
                return Err(Errno::NOTDIR);
            }
            root
        } else {
            self.tree.entries(over)?;
            match &*kind {
                "proc" => own("/proc")?,
                "sysfs" => own("/sys")?,
                "devtmpfs" => own("/dev")?,
                "tmpfs" | "ramfs" => {
                    let mode = option("mode").and_then(|m| u32::from_str_radix(m, 8).ok());
                    let kind = self.tree.directory(self.tree.parent(over));
                    let root = Node::new(kind, mode.unwrap_or(0o1777));
                    self.tree.add_unnamed(root)
                }
                "overlay" => {
                    let from = self.files.current;
                    let find = |path: &str| self.tree.find(from, path, true);
                    let lower = option("lowerdir").ok_or(Errno::INVAL)?;
                    let lower: Vec<_> = lower.split(':').map(find).collect::<Result<_, _>>()?;
                    let upper = match option("upperdir") {
                        Some(upper) => find(upper)?,
                        None => {
                            let kind = self.tree.directory(self.tree.parent(over));
                            self.tree.add_unnamed(Node::new(kind, 0o755))
                        }
                    };
                    for lower in lower {
                        self.tree.entries(lower)?;
                        self.tree.put_below(upper, lower);
                    }
                    upper
                }
                _ => return Err(Errno::NODEV),
            }
        };
        let at = match is_directory(self.tree, over) {
            true => self.tree.path(over),
            false => at,
        };
        self.tree.put_over(over, root, [what, kind, at]);
        Ok(0)
    }

    /// `umount2`
    pub fn unmount(&mut self, a: [u64; 6]) -> Answer {
        self.may_mount()?;
        let root = self.find(HERE, a[0], a[1] & 8 == 0)?;
        if !self.tree.uncover(root) {
            // What silobox has put there stays, but nobody has to know.
            let at = self.tree.path(root);
            return match crate::proc::is_mounted(&at) {
                true => Ok(0),
                false => Err(Errno::INVAL),
            };
        }
        Ok(0)
    }
}
