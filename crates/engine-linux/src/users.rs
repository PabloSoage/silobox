//! Who a process runs as, and what that lets it do with files.

use std::rc::Rc;

use silobox_common::{Account, Pair, account};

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

/// Who a process runs as.
#[derive(Debug, Clone, Default)]
pub struct User {
    /// Who started it.
    pub real: Pair,
    /// Who it acts as.
    pub effective: Pair,
    /// Who it can go back to.
    pub saved: Pair,
    /// Who it is for the files, if it is somebody else.
    pub files: (Option<u32>, Option<u32>),
    /// More groups.
    pub groups: Rc<Vec<u32>>,
    /// What it can do besides, one bit for each: what Linux calls effective capabilities.
    pub rights: u64,
    /// What it could take of that: the permitted ones.
    pub allowed: u64,
    /// The most that any program that it runs may have: the bounding ones.
    pub most: u64,
    /// Whether it still could when it is not root any more: `PR_SET_KEEPCAPS`.
    pub keeps: bool,
    /// Whether it has asked for others not to see its memory.
    pub is_closed: bool,
    /// How much it leaves the processor to others.
    pub nice: i32,
    /// The same for the disk, as `ioprio_set` has it. 0 if it has not said.
    pub disk: u32,
    /// What it wants to be like: `personality`.
    pub likes: u32,
    /// How exact its clocks have to be, in nanoseconds. 0 if it has not said.
    pub slack: u64,
    /// The signal that it wants when its parent ends.
    pub at_end: u32,
    /// Whether it is the new parent of those below it that lose theirs.
    pub adopts: bool,
}

/// The rights that somebody asks for here, by the number that they have in Linux.
pub mod right {
    /// To give files to others.
    pub const OWNERS: u32 = 0;
    /// To use files whatever their mode is.
    pub const FILES: u32 = 1;
    /// To change those of others as if they were its own.
    pub const OTHERS: u32 = 3;
    /// To leave the marks of a program that runs as its owner.
    pub const MARKS: u32 = 4;
    /// To send signals to anybody.
    pub const SIGNALS: u32 = 5;
    /// To be of any group.
    pub const GROUPS: u32 = 6;
    /// To be anyone.
    pub const USERS: u32 = 7;
    /// To see what goes by the network.
    pub const PACKETS: u32 = 13;
    /// To change what `/` is.
    pub const ROOTS: u32 = 18;
    /// To look at the programs of others.
    pub const LOOK: u32 = 19;
    /// Almost anything.
    pub const ALL: u32 = 21;
    /// To have more than its limits.
    pub const MORE: u32 = 24;
    /// To make devices.
    pub const DEVICES: u32 = 27;
    /// To make files that give rights.
    pub const GIVEN: u32 = 31;
}

/// Those that are about files.
const ABOUT_FILES: u64 = 1 << right::OWNERS | 1 << right::FILES | 1 << right::OTHERS;

impl User {
    /// Somebody that a program starts as, who may have as much as this.
    pub fn new((user, group): Pair, groups: Vec<u32>, most: u64) -> Self {
        let mut new = Self {
            groups: Rc::new(groups),
            real: (user, group),
            effective: (user, group),
            saved: (user, group),
            most,
            ..Self::default()
        };
        new.begin();
        new
    }

    /// Gives it what a new program has.
    pub fn begin(&mut self) {
        let is_root = self.effective.0 == 0;
        self.allowed = if is_root { self.most } else { 0 };
        self.rights = self.allowed;
        self.keeps = false;
    }

    /// Whether it can do something.
    pub fn has(&self, right: u32) -> bool {
        self.rights >> right & 1 == 1
    }

    /// Who it is for the files. Nothing if it can do everything with them.
    pub fn about_files(&self) -> Option<Self> {
        let who = self.for_files();
        let mut own = self.clone();
        own.effective = who;
        if who.0 != 0 && self.effective.0 == 0 {
            own.rights &= !ABOUT_FILES;
        }
        (own.rights & ABOUT_FILES != ABOUT_FILES).then_some(own)
    }

    /// Who it is for the files.
    pub fn for_files(&self) -> Pair {
        let (user, group) = self.files;
        (
            user.unwrap_or(self.effective.0),
            group.unwrap_or(self.effective.1),
        )
    }

    /// What a child has.
    pub fn child(&self) -> Self {
        Self {
            at_end: 0,
            adopts: false,
            ..self.clone()
        }
    }

    /// Whether it may send a signal to one that runs as `other`.
    pub fn may_signal(&self, other: &Self) -> bool {
        let mine = [self.real.0, self.effective.0];
        self.has(right::SIGNALS) || mine.contains(&other.real.0) || mine.contains(&other.saved.0)
    }

    /// Whether it may do something with a node.
    pub fn may(&self, node: &Node, rights: u32) -> bool {
        let (user, group) = self.effective;
        if self.has(right::FILES) {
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

impl Tree {
    /// Finds out who `who` is: `USER` or `USER:GROUP`, by name or by number. Nothing is root.
    pub fn account(&self, who: &str) -> Result<Account, String> {
        let text = |path: &str| {
            let id = self.find(crate::tree::ROOT, path, true)?;
            self.ready_all(id)?;
            Ok(match &self.node(id).kind {
                Kind::File(contents) if contents.len() as u64 <= silobox_common::MOST => {
                    String::from_utf8_lossy(contents).into_owned()
                }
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
            _ if rights & WRITE != 0 && self.is_closed(id) => Err(Errno::ROFS),
            _ => Ok(()),
        }
    }

    /// Fails if it is not the owner, or root.
    pub fn allow_owner(&self, id: Id) -> Result<(), Errno> {
        match &self.user {
            Some(user) if user.effective.0 != self.node(id).user && !user.has(right::OTHERS) => {
                Err(Errno::PERM)
            }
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
                    && user.effective.0 != self.node(id).user
                    && !user.has(right::OTHERS) =>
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
            105 if u.has(right::USERS) => self.set(true, [x, x, x]),
            105 => self.set(true, [SAME, x, SAME]),
            106 if u.has(right::GROUPS) => self.set(false, [x, x, x]),
            106 => self.set(false, [SAME, x, SAME]),
            // setreuid, setregid
            113 | 114 => {
                let pick = |p: Pair| if number == 113 { p.0 } else { p.1 };
                let (real, effective) = (pick(u.real), pick(u.effective));
                // It can be the one that it was, but not go for good to the saved one.
                let may = u.has(if number == 113 {
                    right::USERS
                } else {
                    right::GROUPS
                });
                if x != SAME && !may && x != real && x != effective {
                    return Some(Err(Errno::PERM));
                }
                let changes = x != SAME || y != SAME && y != real;
                let new = if y == SAME { effective } else { y };
                let saved = if changes { new } else { SAME };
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
                if (a[0] as i32) < 0 {
                    return Some(Err(Errno::INVAL));
                }
                if a[0] == 0 {
                    return Some(Ok(count as u64));
                }
                if (a[0] as usize) < count {
                    return Some(Err(Errno::INVAL));
                }
                let bytes: Vec<u8> = groups.iter().flat_map(|g| g.to_le_bytes()).collect();
                self.memory.put(a[1], &bytes).map(|()| count as u64)
            }
            116 if !u.has(right::GROUPS) => Err(Errno::PERM),
            116 if a[0] as u32 > 65_536 => Err(Errno::INVAL),
            116 => self.memory.read(a[1], a[0] * 4).map(|bytes| {
                let groups = bytes.as_chunks().0.iter().map(|b| u32::from_le_bytes(*b));
                self.user.groups = Rc::new(groups.collect());
                0
            }),
            // setfsuid, setfsgid: they tell the old one.
            122 | 123 => {
                let (user, group) = u.for_files();
                let pick = |p: Pair| if number == 122 { p.0 } else { p.1 };
                let known = [u.real, u.effective, u.saved, (user, group)].map(pick);
                let may = u.has(if number == 122 {
                    right::USERS
                } else {
                    right::GROUPS
                });
                if x != SAME && (may || known.contains(&x)) {
                    match number {
                        122 => self.user.files.0 = Some(x),
                        _ => self.user.files.1 = Some(x),
                    }
                }
                Ok(pick((user, group)).into())
            }
            // capget, capset
            125 => {
                let (rights, allowed) = (u.rights, u.allowed);
                let sets = match self.sets(a[0]) {
                    // To ask which one there is.
                    Err(Errno::INVAL) if a[1] == 0 => return Some(Ok(0)),
                    Ok(sets) => sets,
                    Err(error) => return Some(Err(error)),
                };
                if a[1] == 0 {
                    return Some(Ok(0));
                }
                let out = Structure::default().u32(rights as u32).u32(allowed as u32);
                let out = out.u32(0).u32((rights >> 32) as u32);
                let out = out.u32((allowed >> 32) as u32).u32(0);
                self.memory.put(a[1], &out.0[..sets * 12]).map(|()| 0)
            }
            126 => {
                let sets = match self.sets(a[0]) {
                    Ok(sets) => sets,
                    Err(error) => return Some(Err(error)),
                };
                let whose = self.memory.number(a[0]).map(|n| (n >> 32) as u32);
                if whose.is_ok_and(|w| w != 0 && w != crate::processes::current()) {
                    return Some(Err(Errno::PERM));
                }
                let words = self.memory.read(a[1], sets as u64 * 12).map(<[u8]>::to_vec);
                words.and_then(|bytes| {
                    let words = bytes.as_chunks().0.iter().map(|b| u32::from_le_bytes(*b));
                    let words: Vec<_> = words.collect();
                    let whole = |i: usize| {
                        let high = words.get(3 + i).copied().unwrap_or(0);
                        u64::from(words[i]) | u64::from(high) << 32
                    };
                    let (rights, allowed) = (whole(0), whole(1));
                    // It cannot use what it does not have.
                    if allowed & !self.user.allowed != 0 || rights & !allowed != 0 {
                        return Err(Errno::PERM);
                    }
                    (self.user.rights, self.user.allowed) = (rights, allowed);
                    Ok(0)
                })
            }
            _ => return None,
        })
    }

    /// How many parts the sets of `capget` and `capset` have, in the version that the program
    /// uses. If it is not known, it is told which one is.
    fn sets(&mut self, header: u64) -> Result<usize, Errno> {
        const LAST: u32 = 0x2008_0522;
        let start = self.memory.number(header)?;
        let sets = match start as u32 {
            0x1998_0330 => 1,
            0x2007_1026 | LAST => 2,
            _ => {
                self.memory.put(header, &LAST.to_le_bytes())?;
                return Err(Errno::INVAL);
            }
        };
        if (start >> 32) as i32 >= 0 {
            Ok(sets)
        } else {
            Err(Errno::INVAL)
        }
    }

    /// Changes who the process is: the real one, the one it acts as and the saved one.
    fn set(&mut self, users: bool, new: [u32; 3]) -> Answer {
        let user = &mut *self.user;
        let pick = |p: Pair| if users { p.0 } else { p.1 };
        let old = [pick(user.real), pick(user.effective), pick(user.saved)];
        let allowed = |&n: &u32| n == u32::MAX || old.contains(&n);
        let right = if users { right::USERS } else { right::GROUPS };
        if !user.has(right) && !new.iter().all(allowed) {
            return Err(Errno::PERM);
        }
        let was_root = old.contains(&0) && users;
        *(if users {
            &mut user.files.0
        } else {
            &mut user.files.1
        }) = None;
        let places = [&mut user.real, &mut user.effective, &mut user.saved];
        for (place, value) in places.into_iter().zip(new) {
            if value != u32::MAX {
                *(if users { &mut place.0 } else { &mut place.1 }) = value;
            }
        }
        if users {
            let is_root = [user.real.0, user.effective.0, user.saved.0].contains(&0);
            if was_root && !is_root && !user.keeps {
                user.allowed = 0;
            }
            match (old[1], user.effective.0) {
                (0, 1..) => user.rights = 0,
                (1.., 0) => user.rights = user.allowed,
                _ => user.rights &= user.allowed,
            }
        }
        Ok(0)
    }
}
