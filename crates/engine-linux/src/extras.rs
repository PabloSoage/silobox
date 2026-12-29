//! Extended attributes: what files say besides what all of them do, by name. The packages of some
//! distributions give in them to a program a right of root, instead of all of them.

use crate::Answer;
use crate::calls::Call;
use crate::errno::Errno;
use crate::files::{HERE, What};
use crate::notify;
use crate::tree::{Id, Kind, Node, Tree};
use crate::users::{READ, User, WRITE, right};

use silobox_common::{Notes, RIGHTS};

/// The most that the names of a file take, and also what they have, as in `ext4` more or less.
const MOST: usize = 64 << 10;

/// The rights that a file gives to who runs it, and whether it has them from the start.
fn given(value: &[u8]) -> Option<(u64, bool)> {
    let (words, rest) = value.as_chunks::<4>();
    let words: Vec<u32> = words.iter().map(|w| u32::from_le_bytes(*w)).collect();
    // The third version also says of which root they are.
    let well = matches!((words.first()? >> 24, words.len()), (2, 5) | (3, 6));
    let all = u64::from(*words.get(1)?) | u64::from(*words.get(3)?) << 32;
    (well && rest.is_empty()).then_some((all, words[0] & 1 != 0))
}

fn without(extra: &Notes, name: &str) -> Notes {
    let mut extra = extra.clone();
    if let Some(all) = &mut extra {
        all.remove(name);
    }
    extra.filter(|e| !e.is_empty())
}

impl User {
    /// Takes the rights that a program gives to whoever runs it, of those that it may have.
    pub fn take_from(&mut self, program: &Node) {
        let value = program.extra.as_ref().and_then(|all| all.get(RIGHTS));
        if self.effective.0 != 0
            && let Some((all, at_once)) = value.and_then(|v| given(v))
        {
            self.allowed = all & self.most;
            self.rights = if at_once { self.allowed } else { 0 };
        }
    }
}

impl Tree {
    /// A program that somebody changes does not give the rights that it gave.
    pub fn no_more_rights(&mut self, id: Id) -> Result<(), Errno> {
        self.gives_nothing(id)?;
        let node = self.node(id);
        let may = self.user.as_ref().is_none_or(|u| u.has(right::MARKS));
        let marks = if node.mode & 0o10 == 0 {
            0o4000
        } else {
            0o6000
        };
        let has_marks = !may && node.mode & marks != 0;
        if matches!(node.kind, Kind::File(_)) && has_marks {
            self.node_mut(id).mode &= !marks;
            self.restyled(id);
        }
        Ok(())
    }

    /// The same, but only about what its attributes give.
    pub fn gives_nothing(&mut self, id: Id) -> Result<(), Errno> {
        let extra = self.node(id).extra.as_ref();
        if extra.is_some_and(|e| e.contains_key(RIGHTS)) {
            self.note(id, without(&self.node(id).extra, RIGHTS))?;
        }
        Ok(())
    }

    /// Fails if this user may not read, or change, what a file has with this name.
    fn allow_extra(&self, id: Id, name: &str, writes: bool) -> Result<(), Errno> {
        let node = self.node(id);
        if name == RIGHTS {
            let may = self.user.as_ref().is_none_or(|u| u.has(right::GIVEN));
            return match writes && !may {
                true => Err(Errno::PERM),
                false => Ok(()),
            };
        }
        if !name.starts_with("user.") || name.len() == 5 {
            return Err(Errno::OPNOTSUPP);
        }
        if !matches!(node.kind, Kind::File(_) | Kind::Directory(..)) {
            return Err(if writes { Errno::PERM } else { Errno::NODATA });
        }
        // In a directory for all, only of its owner.
        if writes && matches!(node.kind, Kind::Directory(..)) && node.mode & 0o1000 != 0 {
            self.allow_owner(id)?;
        }
        self.allow(id, if writes { WRITE } else { READ })
    }
}

impl Call<'_> {
    /// `setxattr`, `getxattr`, `listxattr`, `removexattr` and those like them.
    pub fn extras(&mut self, number: u64, a: [u64; 6]) -> Answer {
        let id = match (number - 188) % 3 {
            2 => match self.files.what(a[0])? {
                What::Node(id) => Some(id),
                _ => None,
            },
            kind => Some(self.find(HERE, a[0], kind == 0)?),
        };
        // Those that are made when somebody looks have none.
        let id = id.filter(|&id| self.tree.node(id).live.is_none());
        let what = (number - 188) / 3;
        if what == 2 {
            let extra = id.and_then(|id| self.tree.node(id).extra.as_ref());
            let mut names = Vec::new();
            for name in extra.iter().flat_map(|e| e.keys()) {
                names.extend_from_slice(&silobox_common::encode(name));
                names.push(0);
            }
            return self.give(a[1], a[2], &names);
        }
        let name = self.memory.text(a[1])?;
        if name.is_empty() || name.len() > 255 {
            return Err(Errno::RANGE);
        }
        let Some(id) = id else {
            return Err(match what {
                1 => Errno::NODATA,
                _ => Errno::OPNOTSUPP,
            });
        };
        if what == 1 {
            self.tree
                .allow_extra(id, &name, false)
                .map_err(|e| match e {
                    // Who asks for those of others wants to know whether there are.
                    Errno::OPNOTSUPP => Errno::NODATA,
                    e => e,
                })?;
            let extra = self.tree.node(id).extra.as_ref();
            let value = extra.and_then(|e| e.get(&name)).ok_or(Errno::NODATA)?;
            let value = value.clone();
            return self.give(a[2], a[3], &value);
        }
        self.tree.may_change(id)?;
        self.tree.allow_extra(id, &name, true)?;
        let extra = self.tree.node(id).extra.as_ref();
        let is_there = extra.is_some_and(|e| e.contains_key(&name));
        if what == 3 {
            if !is_there {
                return Err(Errno::NODATA);
            }
            let extra = without(&self.tree.node(id).extra, &name);
            self.tree.note(id, extra)?;
        } else {
            match a[4] {
                0 => {}
                1 if is_there => return Err(Errno::EXIST),
                2 if !is_there => return Err(Errno::NODATA),
                1 | 2 => {}
                _ => return Err(Errno::INVAL),
            }
            if a[3] > MOST as u64 {
                return Err(Errno::TOOBIG);
            }
            let value = self.memory.read(a[2], a[3])?.to_vec();
            if name == RIGHTS && given(&value).is_none() {
                return Err(Errno::INVAL);
            }
            let others = extra.iter().flat_map(|e| e.iter());
            let others = others.filter(|(other, _)| **other != name);
            let size: usize = others.map(|(name, value)| name.len() + value.len()).sum();
            if size + name.len() + value.len() > MOST {
                return Err(Errno::NOSPC);
            }
            let mut extra = self.tree.node(id).extra.clone();
            extra.get_or_insert_default().insert(name, value);
            self.tree.note(id, extra)?;
        }
        self.tree.tell(id, notify::ATTRIBUTES);
        Ok(0)
    }

    /// Gives something of which the program may first ask the size.
    fn give(&mut self, to: u64, size: u64, bytes: &[u8]) -> Answer {
        if size != 0 {
            if size < bytes.len() as u64 {
                return Err(Errno::RANGE);
            }
            self.memory.put(to, bytes)?;
        }
        Ok(bytes.len() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_rights_that_are_well_written_count() {
        let value =
            |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() };
        let ping = value(&[0x0200_0001, 1 << 13, 0, 1 << 6, 0]);
        assert_eq!(given(&ping), Some((1 << 13 | 1 << 38, true)));
        assert_eq!(
            given(&value(&[0x0300_0000, 2, 0, 0, 0, 7])),
            Some((2, false))
        );
        assert_eq!(given(&value(&[0x0100_0001, 2, 0])), None);
        assert_eq!(given(&ping[..19]), None);
        assert_eq!(given(&[]), None);

        let mut user = User::new((5, 5), Vec::new(), 1 << 13);
        let mut node = Node::new(Kind::Socket, 0o755);
        user.take_from(&node);
        assert_eq!(user.rights, 0);
        node.extra
            .get_or_insert_default()
            .insert(RIGHTS.into(), ping);
        user.take_from(&node);
        assert_eq!((user.rights, user.allowed), (1 << 13, 1 << 13));
    }
}
