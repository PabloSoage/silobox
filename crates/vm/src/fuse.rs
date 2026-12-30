//! Folders for a machine ("File System Device" in the specification of virtio). What is asked for is what Linux says in
//! `include/uapi/linux/fuse.h`.

use silobox_common::{decode, encode};

use crate::pci::Device;
use crate::queue::Chain;

/// The size of what goes before each question, and before each answer.
const ASKED: usize = 40;
pub const ANSWERED: usize = 16;
/// The most that a question can have, without what is written in a file.
const MOST: usize = 128 << 10;
/// The most that is read or written at once.
pub const PIECE: u32 = 1 << 20;

/// What is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum What {
    Lookup,
    Attributes,
    ReadLink,
    Open,
    Read,
    Write,
    Create,
    Release,
    Save,
    Grow,
    Set,
    Make,
    MakeFolder,
    MakeLink,
    Name,
    Rename { asks: bool },
    Remove { folder: bool },
    SetAttribute,
    RemoveAttribute,
    Statistics,
    OpenFolder,
    ReadFolder { full: bool },
    Attribute,
    Names,
    Other(u32),
}

/// The errors of Linux that are said.
pub mod error {
    pub const NOENT: i32 = 2;
    pub const IO: i32 = 5;
    pub const BADF: i32 = 9;
    pub const NOTDIR: i32 = 20;
    pub const INVAL: i32 = 22;
    pub const ROFS: i32 = 30;
    pub const RANGE: i32 = 34;
    pub const NOSYS: i32 = 38;
    pub const NODATA: i32 = 61;
    pub const OPNOTSUPP: i32 = 95;
    pub const STALE: i32 = 116;
}

/// A question.
pub struct Question<'a> {
    pub what: What,
    /// What it is about.
    pub node: u64,
    /// Who asks.
    pub user: u32,
    pub group: u32,
    /// What it says, without the contents of files.
    pub body: Vec<u8>,
    /// Where the answer goes, after `ANSWERED`.
    pub chain: &'a Chain<'a>,
}

impl Question<'_> {
    pub fn word(&self, at: usize) -> Option<u32> {
        let four = self.body.get(at..at + 4)?;
        Some(u32::from_le_bytes([four[0], four[1], four[2], four[3]]))
    }

    pub fn long(&self, at: usize) -> Option<u64> {
        Some(u64::from(self.word(at)?) | u64::from(self.word(at + 4)?) << 32)
    }

    /// A text that ends with a zero.
    pub fn text(&self, at: usize) -> Option<&str> {
        let rest = self.body.get(at..)?;
        let end = rest.iter().position(|b| *b == 0)?;
        std::str::from_utf8(&rest[..end]).ok()
    }

    /// A name of a file, that may be not even text.
    pub fn name(&self, at: usize) -> Option<String> {
        let rest = self.body.get(at..)?;
        let end = rest.iter().position(|b| *b == 0)?;
        Some(decode(&rest[..end]))
    }

    /// What has to be written, that is not in the rest, after so much of the question.
    pub fn contents(&self, from: usize, size: usize) -> impl Iterator<Item = (*mut u8, usize)> {
        self.chain.given_from(ASKED + from, size)
    }

    /// How much fits in the answer.
    pub fn room(&self) -> usize {
        let all: usize = self.chain.wanted.iter().map(|p| p.size).sum();
        all.saturating_sub(ANSWERED)
    }
}

/// An answer.
pub enum Answer {
    Bytes(Vec<u8>),
    /// It has already been left in its place, and it is this long.
    Written(usize),
}

/// What there is in a folder.
pub trait Folder: Send {
    /// What it does, besides what all do, as Linux asks when it starts.
    fn how(&self) -> u32;
    /// The machine does not know something any more that it was told of so many times.
    fn forget(&mut self, _node: u64, _times: u64) {}
    fn answer(&mut self, question: &Question) -> Result<Answer, i32>;
}

/// What is said of a file.
#[derive(Clone, Copy, Default)]
pub struct Facts {
    pub node: u64,
    pub size: u64,
    pub changed: (i64, u32),
    /// With what it is.
    pub mode: u32,
    pub names: u32,
    pub user: u32,
    pub group: u32,
    pub device: (u32, u32),
}

/// For how long what is said is good, in seconds. What cannot change is good for ever.
pub const FOR_EVER: u64 = 1 << 30;

fn put(all: &mut Vec<u8>, words: &[u32]) {
    all.extend(words.iter().flat_map(|w| w.to_le_bytes()));
}

fn put_long(all: &mut Vec<u8>, words: &[u64]) {
    all.extend(words.iter().flat_map(|w| w.to_le_bytes()));
}

impl Facts {
    /// `struct fuse_attr`.
    fn write(&self, all: &mut Vec<u8>) {
        let time = self.changed.0.cast_unsigned();
        put_long(all, &[self.node, self.size, self.size.div_ceil(512)]);
        put_long(all, &[time; 3]);
        let (major, minor) = self.device;
        let device = minor & 0xff | major << 8 | (minor & !0xff) << 12;
        let (nano, block) = (self.changed.1, 4096);
        put(all, &[nano, nano, nano, self.mode, self.names]);
        put(all, &[self.user, self.group, device, block, 0]);
    }

    /// `struct fuse_attr_out`.
    pub fn answer(&self, seconds: u64) -> Answer {
        let mut all = Vec::with_capacity(104);
        put_long(&mut all, &[seconds, 0]);
        self.write(&mut all);
        Answer::Bytes(all)
    }

    /// `struct fuse_entry_out`, for who asks for a name.
    pub fn entry(&self, all: &mut Vec<u8>, seconds: u64) {
        put_long(all, &[self.node, 0, seconds, seconds, 0]);
        self.write(all);
    }
}

/// Adds something to the list of a folder, if there is room for it. `next` is where to go on after it.
pub fn list(
    all: &mut Vec<u8>,
    room: usize,
    (name, facts, next): (&str, &Facts, u64),
    full: Option<u64>,
) -> bool {
    let before = if full.is_some() { 128 } else { 0 };
    let bytes = encode(name);
    let size = before + (24 + bytes.len()).next_multiple_of(8);
    if all.len() + size > room {
        return false;
    }
    let end = all.len() + size;
    if let Some(seconds) = full {
        // Who asks does not have to forget those two.
        let is_known = matches!(name, "." | "..");
        let facts = if is_known { Facts::default() } else { *facts };
        facts.entry(all, seconds);
    }
    put_long(all, &[facts.node, next]);
    put(all, &[bytes.len() as u32, facts.mode >> 12 & 15]);
    all.extend(&*bytes);
    all.resize(end, 0);
    true
}

/// What a machine sees of one.
pub struct Share<F> {
    folder: F,
    about: [u8; 40],
}

impl<F: Folder> Share<F> {
    /// The name is for who mounts it.
    pub fn new(name: &str, folder: F, processors: u32) -> Self {
        let mut about = [0; 40];
        let size = name.len().min(36);
        about[..size].copy_from_slice(&name.as_bytes()[..size]);
        // A queue for each processor, so that the answer comes to who has asked, besides the one of what cannot wait.
        about[36] = processors.clamp(1, 60) as u8;
        Self { folder, about }
    }

    fn answer(&mut self, head: &[u8; ASKED], chain: &Chain) -> Result<Option<Answer>, i32> {
        let word =
            |at: usize| u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
        // What is written in a file stays where it is.
        let most = if word(4) == 16 { 40 } else { MOST };
        let size = (word(0) as usize).saturating_sub(ASKED).min(most);
        let mut body = vec![0; size];
        let done = chain.take(ASKED, &mut body);
        body.truncate(done);
        let what = match word(4) {
            // What is forgotten, or not wanted any more, is not answered.
            2 | 42 => {
                let long = |at: usize| {
                    let eight = body.get(at..at + 8)?;
                    Some(u64::from_le_bytes(eight.try_into().ok()?))
                };
                if word(4) == 2 {
                    let node = u64::from(word(16)) | u64::from(word(20)) << 32;
                    self.folder.forget(node, long(0).unwrap_or(0));
                    return Ok(None);
                }
                let mut at = 8;
                while let (Some(node), Some(times)) = (long(at), long(at + 8)) {
                    self.folder.forget(node, times);
                    at += 16;
                }
                return Ok(None);
            }
            36 => return Ok(None),
            1 => What::Lookup,
            3 => What::Attributes,
            4 => What::Set,
            5 => What::ReadLink,
            6 => What::MakeLink,
            8 => What::Make,
            9 => What::MakeFolder,
            10 => What::Remove { folder: false },
            11 => What::Remove { folder: true },
            12 => What::Rename { asks: false },
            45 => What::Rename { asks: true },
            13 => What::Name,
            14 => What::Open,
            15 => What::Read,
            16 => What::Write,
            17 => What::Statistics,
            18 | 29 => What::Release,
            20 | 30 => What::Save,
            21 => What::SetAttribute,
            24 => What::RemoveAttribute,
            35 => What::Create,
            43 => What::Grow,
            22 => What::Attribute,
            23 => What::Names,
            27 => What::OpenFolder,
            28 => What::ReadFolder { full: false },
            44 => What::ReadFolder { full: true },
            26 => {
                let minor = body.get(4..8).ok_or(error::INVAL)?;
                return Ok(Some(start(minor[0], self.folder.how())));
            }
            // The end: nothing has to be saved.
            38 => return Ok(Some(Answer::Bytes(Vec::new()))),
            other => What::Other(other),
        };
        let node = u64::from(word(16)) | u64::from(word(20)) << 32;
        let question = Question {
            what,
            node,
            user: word(24),
            group: word(28),
            body,
            chain,
        };
        self.folder.answer(&question).map(Some)
    }
}

/// `struct fuse_init_out`: what this knows how to do.
fn start(minor: u8, more: u32) -> Answer {
    const ASYNC_READ: u32 = 1;
    const BIG_WRITES: u32 = 1 << 5;
    const FULL_LISTS: u32 = 1 << 13;
    const FULL_IF_USEFUL: u32 = 1 << 14;
    const LISTS_AT_ONCE: u32 = 1 << 18;
    const PAGES: u32 = 1 << 22;
    const KEEP_LINKS: u32 = 1 << 23;
    let how = ASYNC_READ
        | BIG_WRITES
        | FULL_LISTS
        | FULL_IF_USEFUL
        | LISTS_AT_ONCE
        | PAGES
        | KEEP_LINKS
        | more;
    let mut all = Vec::with_capacity(64);
    put(&mut all, &[7, u32::from(minor).min(38), PIECE, how]);
    // How many can wait at once, and from how many on it is told that it is late.
    put(&mut all, &[64 | 48 << 16, PIECE, 1, PIECE / 4096]);
    all.resize(64, 0);
    Answer::Bytes(all)
}

/// An attribute, or only how long it is if there is no place for it.
pub fn sized(question: &Question, value: Vec<u8>) -> Result<Answer, i32> {
    match question.word(0).ok_or(error::INVAL)? as usize {
        0 => {
            let mut all = (value.len() as u32).to_le_bytes().to_vec();
            all.extend([0; 4]);
            Ok(Answer::Bytes(all))
        }
        room if room < value.len() => Err(error::RANGE),
        _ => Ok(Answer::Bytes(value)),
    }
}

impl<F: Folder> Device for Share<F> {
    fn kind(&self) -> u16 {
        26
    }

    fn class(&self) -> u32 {
        0x01_8000
    }

    fn features(&self) -> u64 {
        0
    }

    fn queues(&self) -> usize {
        1 + usize::from(self.about[36])
    }

    fn about(&self) -> &[u8] {
        &self.about
    }

    fn serve(&mut self, _: usize, chain: &Chain) -> Option<u32> {
        let mut head = [0; ASKED];
        if chain.take(0, &mut head) < ASKED {
            return Some(0);
        }
        let (error, size) = match self.answer(&head, chain) {
            Ok(None) => return Some(0),
            Ok(Some(Answer::Bytes(all))) => (0, chain.put(ANSWERED, &all)),
            Ok(Some(Answer::Written(size))) => (0, size),
            Err(error) => (-error, 0),
        };
        let all = (ANSWERED + size) as u32;
        let mut answer = [0; ANSWERED];
        answer[..4].copy_from_slice(&all.to_le_bytes());
        answer[4..8].copy_from_slice(&error.to_le_bytes());
        answer[8..].copy_from_slice(&head[8..16]);
        chain.put(0, &answer);
        Some(all)
    }
}
