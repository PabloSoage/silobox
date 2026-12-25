//! Who a process runs as, and what that lets it do with files.

use std::rc::Rc;

use crate::Answer;
use crate::calls::{Call, Structure};
use crate::errno::Errno;
use crate::tree::{Id, Kind, Node, Tree};

/// Asks for these rights: run or search, write, read.
pub const RUN: u32 = 1;
/// To write.
pub const WRITE: u32 = 2;
/// To read.
pub const READ: u32 = 4;

/// A user and a group.
pub type Pair = (u32, u32);

/// Who a process runs as.
#[derive(Debug, Clone, Default)]
pub struct User {
    /// Who started it.
    pub real: Pair,
    /// Who it acts as.
    pub effective: Pair,
    /// Who it can go back to.
    pub saved: Pair,
    /// More groups.
    pub groups: Rc<Vec<u32>>,
    /// It can still change who it is, though it is not root any more: what `PR_SET_KEEPCAPS` is
    /// for.
    pub able: bool,
    /// Whether that is going to be so.
    pub keeps: bool,
    /// Whether it has asked for others not to see its memory.
    pub is_closed: bool,
    /// How much it leaves the processor to others.
    pub nice: i32,
}

/// CAP_SETGID and CAP_SETUID.
const CHANGES_WHO: u32 = 1 << 6 | 1 << 7;

impl User {
    /// Whether it can be anyone.
    fn changes_who(&self) -> bool {
        self.effective.0 == 0 || self.able
    }

    /// Whether it may do something with a node.
    pub fn may(&self, node: &Node, rights: u32) -> bool {
        let (user, group) = self.effective;
        if user == 0 {
            let is_file = matches!(node.kind, Kind::File(_));
            return rights & RUN == 0 || !is_file || node.mode & 0o111 != 0;
        }
        let shift = if node.user == user {
            6
        } else if node.group == group || self.groups.contains(&node.group) {
            3
        } else {
            0
        };
        node.mode >> shift & rights == rights
    }
}

/// What `/etc/passwd` and `/etc/group` say about someone.
pub struct Account {
    /// Who it is.
    pub user: Pair,
    /// Its other groups.
    pub groups: Vec<u32>,
    /// Its directory.
    pub home: String,
}

/// Finds out who `who` is with the texts of `/etc/passwd` and `/etc/group`.
pub fn account(users: &str, groups: &str, who: &str) -> Result<Account, String> {
    let lines = |text: &str| -> Vec<Vec<String>> {
        let split = |l: &str| l.split(':').map(str::to_owned).collect::<Vec<_>>();
        text.lines().map(split).filter(|l| l.len() > 3).collect()
    };
    let (users, groups) = (lines(users), lines(groups));
    let find = |all: &[Vec<String>], name: &str| {
        let by_name = all.iter().find(|l| l[0] == name);
        by_name
            .or_else(|| all.iter().find(|l| l[2] == name))
            .cloned()
    };
    let (user, group) = match who.split_once(':') {
        Some((user, group)) => (user, Some(group)),
        None => (who, None),
    };
    let user = if user.is_empty() { "0" } else { user };
    let line = find(&users, user);
    let number = |line: &Option<Vec<String>>, name: &str, kind: &str| {
        let known = line.as_ref().map_or(name, |l| &l[2]);
        known
            .parse::<u32>()
            .map_err(|_| format!("the image has no {kind} called {name}"))
    };
    let main = line.as_ref().and_then(|l| l[3].parse().ok()).unwrap_or(0);
    let name = line.as_ref().map_or(user, |l| &l[0]);
    let is_member = |l: &&Vec<String>| l[3].split(',').any(|m| m == name);
    Ok(Account {
        user: (
            number(&line, user, "user")?,
            match group {
                Some(group) => number(&find(&groups, group), group, "group")?,
                None => main,
            },
        ),
        groups: match group {
            Some(_) => Vec::new(),
            None => {
                let mine = groups.iter().filter(is_member);
                mine.filter_map(|l| l[2].parse().ok()).collect()
            }
        },
        home: line
            .and_then(|l| l.get(5).cloned())
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "/".into()),
    })
}

impl Tree {
    /// Finds out who `who` is: `USER` or `USER:GROUP`, by name or by number. Nothing is root.
    pub fn account(&self, who: &str) -> Result<Account, String> {
        let text = |path: &str| {
            let id = self.find(crate::tree::ROOT, path, true)?;
            self.ready_all(id)?;
            Ok(match &self.node(id).kind {
                Kind::File(contents) => String::from_utf8_lossy(contents).into_owned(),
                _ => String::new(),
            })
        };
        let text = |path: &str| match text(path) {
            Err(Errno::HOST) => Err("the disk has to be asked first".to_owned()),
            other => Ok(other.unwrap_or_default()),
        };
        account(&text("/etc/passwd")?, &text("/etc/group")?, who)
    }

    /// Fails if the program that makes the current call may not do this.
    pub fn allow(&self, id: Id, rights: u32) -> Result<(), Errno> {
        match &self.user {
            Some(user) if !user.may(self.node(id), rights) => Err(Errno::ACCES),
            _ => Ok(()),
        }
    }

    /// Fails if it is not the owner, or root.
    pub fn allow_owner(&self, id: Id) -> Result<(), Errno> {
        match &self.user {
            Some(user) if user.effective.0 != self.node(id).user => Err(Errno::PERM),
            _ => Ok(()),
        }
    }

    /// Fails if it cannot take away or rename what is in a directory.
    pub fn allow_remove(&self, directory: Id, id: Id) -> Result<(), Errno> {
        self.allow(directory, WRITE | RUN)?;
        let above = self.node(directory);
        match &self.user {
            Some(user)
                if above.mode & 0o1000 != 0
                    && user.effective.0 != above.user
                    && user.effective.0 != self.node(id).user =>
            {
                Err(Errno::PERM)
            }
            _ => Ok(()),
        }
    }
}

impl Call<'_> {
    /// The system calls of this file. `None` if it is another one.
    pub fn users(&mut self, number: u64, a: [u64; 6]) -> Option<Answer> {
        const SAME: u32 = u32::MAX;
        let [x, y, z] = [a[0] as u32, a[1] as u32, a[2] as u32];
        let u = &*self.user;
        Some(match number {
            102 => Ok(u.real.0.into()),
            104 => Ok(u.real.1.into()),
            107 => Ok(u.effective.0.into()),
            108 => Ok(u.effective.1.into()),
            // setuid, setgid
            105 if u.changes_who() => self.set(true, [x, x, x]),
            105 => self.set(true, [SAME, x, SAME]),
            106 if u.changes_who() => self.set(false, [x, x, x]),
            106 => self.set(false, [SAME, x, SAME]),
            // setreuid, setregid
            113 | 114 => {
                let saved = if x != SAME || y != SAME { y } else { SAME };
                self.set(number == 113, [x, y, saved])
            }
            117 | 119 => self.set(number == 117, [x, y, z]),
            118 | 120 => {
                let pick = |p: Pair| if number == 118 { p.0 } else { p.1 };
                let values = [pick(u.real), pick(u.effective), pick(u.saved)];
                let mut put = a.iter().zip(values);
                put.try_for_each(|(&at, value)| self.memory.put(at, &value.to_le_bytes()))
                    .map(|()| 0)
            }
            115 => {
                let groups = u.groups.clone();
                let count = groups.len();
                if a[0] == 0 {
                    return Some(Ok(count as u64));
                }
                if (a[0] as usize) < count {
                    return Some(Err(Errno::INVAL));
                }
                let bytes: Vec<u8> = groups.iter().flat_map(|g| g.to_le_bytes()).collect();
                self.memory.put(a[1], &bytes).map(|()| count as u64)
            }
            116 if !u.changes_who() => Err(Errno::PERM),
            116 if a[0] > 65_536 => Err(Errno::INVAL),
            116 => self.memory.read(a[1], a[0] * 4).map(|bytes| {
                let groups = bytes.as_chunks().0.iter().map(|b| u32::from_le_bytes(*b));
                self.user.groups = Rc::new(groups.collect());
                0
            }),
            // setfsuid, setfsgid: they tell the old one.
            122 => Ok(u.effective.0.into()),
            123 => Ok(u.effective.1.into()),
            // capget, capset
            125 => {
                let version = 0x2008_0522_u32;
                let can = u.changes_who();
                let all = if can { u32::MAX } else { 0 };
                let high = if can { 0x1ff } else { 0 };
                let sets = Structure::default().u32(all).u32(all).u32(0);
                let sets = sets.u32(high).u32(high).u32(0);
                self.memory
                    .put(a[0], &version.to_le_bytes())
                    .and_then(|()| {
                        if a[1] == 0 {
                            Ok(())
                        } else {
                            self.memory.put(a[1], &sets.0)
                        }
                    })
                    .map(|()| 0)
            }
            126 => {
                // The first word of the two sets: what it can do now. Programs that kept it take
                // it away from them here.
                let effective = self.memory.number(a[1]).map(|n| n as u32);
                effective.map(|e| {
                    self.user.able &= e & CHANGES_WHO == CHANGES_WHO;
                    0
                })
            }
            _ => return None,
        })
    }

    /// Changes who the process is: the real one, the one it acts as and the saved one.
    fn set(&mut self, users: bool, new: [u32; 3]) -> Answer {
        let user = &mut *self.user;
        let pick = |p: Pair| if users { p.0 } else { p.1 };
        let old = [pick(user.real), pick(user.effective), pick(user.saved)];
        let allowed = |&n: &u32| n == u32::MAX || old.contains(&n);
        if !user.changes_who() && !new.iter().all(allowed) {
            return Err(Errno::PERM);
        }
        let was_root = old.contains(&0) && users;
        let places = [&mut user.real, &mut user.effective, &mut user.saved];
        for (place, value) in places.into_iter().zip(new) {
            if value != u32::MAX {
                *(if users { &mut place.0 } else { &mut place.1 }) = value;
            }
        }
        if was_root && user.real.0 != 0 && user.effective.0 != 0 && user.saved.0 != 0 {
            user.able = user.keeps;
        }
        Ok(0)
    }
}
