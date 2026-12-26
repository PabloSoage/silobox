//! `inotify`: telling programs what changes in the files that they watch. Also what programs of
//! Windows change in the folders of a container.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::{Rc, Weak};

use crate::Answer;
use crate::calls::{Call, Structure};
use crate::errno::Errno;
use crate::files::What;
use crate::kernel::Key;
use crate::pipe::{Common, common, key};
use crate::poll::{IN, Ready};
use crate::tree::{Id, Kind, ROOT, Tree};
use crate::users::READ;

/// Somebody has read it.
pub const ACCESS: u32 = 1;
/// It has other contents.
pub const MODIFY: u32 = 2;
/// It has another owner, mode, time or number of names.
pub const ATTRIBUTES: u32 = 4;
/// Somebody that could write in it has closed it.
pub const CLOSE_WRITE: u32 = 8;
/// Somebody that could not has closed it.
pub const CLOSE_OTHER: u32 = 0x10;
/// Somebody has opened it.
pub const OPEN: u32 = 0x20;
const MOVED_FROM: u32 = 0x40;
const MOVED_TO: u32 = 0x80;
/// There is something new in the directory.
pub const CREATE: u32 = 0x100;
/// Something is not in the directory any more.
pub const DELETE: u32 = 0x200;
const DELETE_SELF: u32 = 0x400;
const MOVE_SELF: u32 = 0x800;
const OVERFLOW: u32 = 0x4000;
const IGNORED: u32 = 0x8000;
const DIRECTORY: u32 = 0x4000_0000;

const ONLY_DIRECTORY: u32 = 0x0100_0000;
const NO_FOLLOW: u32 = 0x0200_0000;
const ONLY_NEW: u32 = 0x1000_0000;
const ADD: u32 = 0x2000_0000;
const ONCE: u32 = 0x8000_0000;
const ALL: u32 = 0xfff;

/// Events that are kept for who does not read them, as in Linux.
const MOST: usize = 16384;

#[derive(Debug, PartialEq, Eq)]
struct Event {
    watch: i32,
    mask: u32,
    /// The same in the two halves of a change of name.
    cookie: u32,
    name: String,
}

impl Event {
    /// What the name takes, with zeros after it.
    fn name_size(&self) -> usize {
        match self.name.len() {
            0 => 0,
            size => (size + 1).next_multiple_of(16),
        }
    }

    fn size(&self) -> usize {
        16 + self.name_size()
    }
}

/// What `inotify_init` makes.
#[derive(Debug, Default)]
pub struct Notifier {
    events: VecDeque<Event>,
    /// Last number given to a watch.
    last: i32,
    changes: u64,
}

impl Notifier {
    fn push(&mut self, event: Event) {
        if self.events.back() == Some(&event) || self.events.len() > MOST {
            return;
        }
        self.events.push_back(if self.events.len() < MOST {
            event
        } else {
            Event {
                watch: -1,
                mask: OVERFLOW,
                cookie: 0,
                name: String::new(),
            }
        });
        self.changes += 1;
    }

    /// Whether there is something to read.
    pub fn ready(&self) -> Ready {
        Ready {
            events: if self.events.is_empty() { 0 } else { IN },
            changes: self.changes,
        }
    }

    /// The size of all that there is to read.
    pub fn size(&self) -> usize {
        self.events.iter().map(Event::size).sum()
    }

    /// Reads as many events as there is room for.
    pub fn read(&mut self, buffer: &mut [u8]) -> Answer {
        let mut at = 0;
        while let Some(event) = self.events.front() {
            let end = at + event.size();
            if end > buffer.len() {
                break;
            }
            let bytes = Structure::default()
                .u32(event.watch.cast_unsigned())
                .u32(event.mask)
                .u32(event.cookie)
                .u32(event.name_size() as u32)
                .bytes(&silobox_common::encode(&event.name))
                .zeros(event.size());
            buffer[at..end].copy_from_slice(&bytes.0);
            at = end;
            self.events.pop_front();
        }
        match (at, self.events.is_empty()) {
            (0, true) => Err(Errno::WAIT),
            (0, false) => Err(Errno::INVAL),
            _ => Ok(at as u64),
        }
    }
}

#[derive(Debug)]
struct Watch {
    of: Weak<RefCell<Notifier>>,
    number: i32,
    mask: u32,
}

/// Who watches what in a tree.
#[derive(Debug, Default)]
pub struct Watches(RefCell<All>);

#[derive(Debug, Default)]
struct All {
    by_node: BTreeMap<Id, Vec<Watch>>,
    wakes: Vec<Key>,
    cookie: u32,
    /// The last name that was looked for, as the same file tends to come again: its directory,
    /// what it is, and the name.
    named: Option<(Id, Id, String)>,
}

impl Watches {
    /// Whether nobody watches anything.
    fn none(&self) -> bool {
        self.0.borrow().by_node.is_empty()
    }

    fn has(&self, id: Id) -> bool {
        self.0.borrow().by_node.contains_key(&id)
    }

    /// Whether there is somebody to wake for what has been told.
    pub fn any_wakes(&self) -> bool {
        !self.0.borrow().wakes.is_empty()
    }

    /// Whom to wake for what has been told.
    pub fn take_wakes(&self) -> Vec<Key> {
        std::mem::take(&mut self.0.borrow_mut().wakes)
    }

    fn send(&self, id: Id, mask: u32, cookie: u32, name: &str) {
        let All { by_node, wakes, .. } = &mut *self.0.borrow_mut();
        let Some(watches) = by_node.get_mut(&id) else {
            return;
        };
        watches.retain(|watch| {
            let Some(notifier) = watch.of.upgrade() else {
                return false;
            };
            if watch.mask & mask & ALL == 0 {
                return true;
            }
            let mut n = notifier.borrow_mut();
            n.push(Event {
                watch: watch.number,
                mask,
                cookie,
                name: name.to_owned(),
            });
            let stays = watch.mask & ONCE == 0;
            if !stays {
                n.push(ignored(watch.number));
            }
            wakes.push(key(&notifier));
            stays
        });
        if watches.is_empty() {
            by_node.remove(&id);
        }
    }

    /// Ends the watches of something that is not there any more.
    pub fn gone(&self, id: Id) {
        if !self.has(id) {
            return;
        }
        self.send(id, DELETE_SELF, 0, "");
        let All { by_node, wakes, .. } = &mut *self.0.borrow_mut();
        for watch in by_node.remove(&id).unwrap_or_default() {
            if let Some(notifier) = watch.of.upgrade() {
                notifier.borrow_mut().push(ignored(watch.number));
                wakes.push(key(&notifier));
            }
        }
    }

    /// Forgets the watches of who has gone.
    pub fn clean(&self) {
        self.0.borrow_mut().by_node.retain(|_, watches| {
            watches.retain(|w| w.of.strong_count() > 0);
            !watches.is_empty()
        });
    }

    fn add(&self, notifier: &Common<Notifier>, id: Id, mask: u32) -> Answer {
        let mut all = self.0.borrow_mut();
        let watches = all.by_node.entry(id).or_default();
        let same = |w: &&mut Watch| std::ptr::eq(w.of.as_ptr(), Rc::as_ptr(notifier));
        if let Some(watch) = watches.iter_mut().find(same) {
            if mask & ONLY_NEW != 0 {
                return Err(Errno::EXIST);
            }
            watch.mask = if mask & ADD == 0 {
                mask
            } else {
                watch.mask | mask
            };
            return Ok(u64::from(watch.number.cast_unsigned()));
        }
        let mut n = notifier.borrow_mut();
        n.last += 1;
        watches.push(Watch {
            of: Rc::downgrade(notifier),
            number: n.last,
            mask,
        });
        Ok(u64::from(n.last.cast_unsigned()))
    }

    fn remove(&self, notifier: &Common<Notifier>, number: i32) -> Answer {
        let All { by_node, wakes, .. } = &mut *self.0.borrow_mut();
        let is_it =
            |w: &Watch| w.number == number && std::ptr::eq(w.of.as_ptr(), Rc::as_ptr(notifier));
        let found = by_node.iter().find(|(_, all)| all.iter().any(is_it));
        let id = *found.ok_or(Errno::INVAL)?.0;
        if let Some(watches) = by_node.get_mut(&id) {
            watches.retain(|w| !is_it(w));
            if watches.is_empty() {
                by_node.remove(&id);
            }
        }
        notifier.borrow_mut().push(ignored(number));
        wakes.push(key(notifier));
        Ok(0)
    }
}

fn ignored(watch: i32) -> Event {
    Event {
        watch,
        mask: IGNORED,
        cookie: 0,
        name: String::new(),
    }
}

impl Tree {
    fn directory_bit(&self, id: Id) -> u32 {
        match self.node(id).kind {
            Kind::Directory(..) => DIRECTORY,
            _ => 0,
        }
    }

    /// Tells that something has happened to a node, to who watches it or its directory.
    pub fn tell(&self, id: Id, mask: u32) {
        if self.watches.none() {
            return;
        }
        let mask = mask | self.directory_bit(id);
        let directory = match self.node(id).kind {
            Kind::Directory(_, parent) => parent,
            _ => self.node(id).above,
        };
        if id != ROOT && self.watches.has(directory) {
            let entries = self.entries_as_they_are(directory);
            let named = self.watches.0.borrow_mut().named.take();
            let named = named.filter(|(d, i, name)| {
                (*d, *i) == (directory, id) && entries.and_then(|e| e.get(name)) == Some(&id)
            });
            let named = named.or_else(|| {
                let (name, _) = entries?.iter().find(|(_, child)| **child == id)?;
                Some((directory, id, name.clone()))
            });
            if let Some((_, _, name)) = &named {
                self.watches.send(directory, mask, 0, name);
            }
            self.watches.0.borrow_mut().named = named;
        }
        self.watches.send(id, mask, 0, "");
    }

    /// Tells that something has one name more, or less. Not to who watches its directory.
    pub fn tell_names(&self, id: Id) {
        self.watches.send(id, ATTRIBUTES, 0, "");
    }

    /// Tells that something has come to a directory, or gone from it.
    pub fn tell_entry(&self, directory: Id, name: &str, id: Id, mask: u32) {
        if self.watches.has(directory) {
            let mask = mask | self.directory_bit(id);
            self.watches.send(directory, mask, 0, name);
        }
    }

    /// Tells that something has another name.
    pub fn tell_move(&self, from: (Id, &str), to: (Id, &str), id: Id) {
        if self.watches.none() {
            return;
        }
        let bit = self.directory_bit(id);
        let cookie = {
            let mut all = self.watches.0.borrow_mut();
            all.cookie = all.cookie.wrapping_add(1).max(1);
            all.cookie
        };
        self.watches.send(from.0, MOVED_FROM | bit, cookie, from.1);
        self.watches.send(to.0, MOVED_TO | bit, cookie, to.1);
        self.watches.send(id, MOVE_SELF, 0, "");
    }
}

impl Call<'_> {
    /// `inotify_init`.
    pub fn notifier(&mut self, flags: u32) -> Answer {
        self.special(What::Notifier(common(Notifier::default())), flags)
    }

    /// `inotify_add_watch`.
    pub fn watch(&mut self, notifier: u64, path: u64, mask: u32) -> Answer {
        let What::Notifier(notifier) = self.files.what(notifier)? else {
            return Err(Errno::INVAL);
        };
        if mask & ALL == 0 || mask & ADD != 0 && mask & ONLY_NEW != 0 {
            return Err(Errno::INVAL);
        }
        let id = self.find(crate::files::HERE, path, mask & NO_FOLLOW == 0)?;
        if mask & ONLY_DIRECTORY != 0 && self.tree.directory_bit(id) == 0 {
            return Err(Errno::NOTDIR);
        }
        self.tree.allow(id, READ)?;
        // Of a folder of Windows only what is known here is looked at.
        self.tree.need_entries(id)?;
        self.tree.watches.add(&notifier, id, mask)
    }

    /// `inotify_rm_watch`.
    pub fn unwatch(&mut self, notifier: u64, number: u64) -> Answer {
        let What::Notifier(notifier) = self.files.what(notifier)? else {
            return Err(Errno::INVAL);
        };
        self.tree.watches.remove(&notifier, number as i32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::Node;

    fn read(notifier: &Common<Notifier>) -> Vec<(i32, u32, u32, String)> {
        let mut buffer = [0; 4096];
        let size = notifier.borrow_mut().read(&mut buffer).unwrap_or(0) as usize;
        let mut left = &buffer[..size];
        let mut out = Vec::new();
        while !left.is_empty() {
            let number = |at: usize| u32::from_le_bytes(*left[at..].first_chunk().unwrap());
            let (head, size) = (
                (number(0).cast_signed(), number(4), number(8)),
                number(12) as usize,
            );
            let name = String::from_utf8(left[16..16 + size].to_vec()).unwrap();
            out.push((head.0, head.1, head.2, name.trim_end_matches('\0').into()));
            left = &left[16 + size..];
        }
        out
    }

    #[test]
    fn a_directory_tells_what_happens_in_it() {
        let mut tree = Tree::default();
        let d = tree.make_path("/d").unwrap();
        let n = common(Notifier::default());
        assert_eq!(tree.watches.add(&n, d, ALL), Ok(1));
        let file = Node::new(Kind::File(Vec::new().into()), 0o644);
        let f = tree.add(d, "f", file).unwrap();
        tree.tell(f, MODIFY);
        tree.tell(f, MODIFY);
        tree.rename((d, "f"), (ROOT, "g")).unwrap();
        tree.tell(f, MODIFY);
        tree.rename((ROOT, "g"), (d, "h")).unwrap();
        tree.remove(d, "h", false).unwrap();
        let sub = tree.make_path("/d/s").unwrap();
        assert_eq!(tree.watches.add(&n, sub, DELETE_SELF), Ok(2));
        tree.remove(d, "s", true).unwrap();
        let told = |watch, mask, cookie, name: &str| (watch, mask, cookie, name.to_owned());
        assert_eq!(
            read(&n),
            [
                told(1, CREATE, 0, "f"),
                told(1, MODIFY, 0, "f"),
                told(1, MOVED_FROM, 1, "f"),
                told(1, MOVED_TO, 2, "h"),
                told(1, DELETE, 0, "h"),
                told(1, CREATE | DIRECTORY, 0, "s"),
                told(2, DELETE_SELF, 0, ""),
                told(2, IGNORED, 0, ""),
                told(1, DELETE | DIRECTORY, 0, "s"),
            ]
        );
        assert_eq!(n.borrow_mut().read(&mut [0; 64]), Err(Errno::WAIT));
        drop(n);
        tree.watches.clean();
        assert!(tree.watches.none());
    }

    #[test]
    fn small_buffers_and_too_many_events() {
        let tree = Tree::default();
        let n = common(Notifier::default());
        tree.watches.add(&n, ROOT, ALL | ONCE).unwrap();
        tree.tell(ROOT, OPEN);
        tree.tell(ROOT, OPEN);
        assert_eq!(n.borrow_mut().read(&mut [0; 15]), Err(Errno::INVAL));
        assert_eq!(n.borrow().size(), 32);
        assert_eq!(read(&n).len(), 2);
        let mut n = n.borrow_mut();
        for i in 0..20_000 {
            n.push(ignored(i));
        }
        assert_eq!(n.events.len(), MOST + 1);
        assert_eq!(
            n.events.back().map(|e| (e.watch, e.mask)),
            Some((-1, OVERFLOW))
        );
    }
}
