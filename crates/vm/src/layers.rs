//! What the layers of an image say, all together, for a machine to read it. They are never changed, so it can keep all that
//! it sees.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io;
use std::path::Path;

use silobox_common::{Below, Item, Piece, packed};

use crate::Error;
use crate::fuse::{ANSWERED, Answer, FOR_EVER, Facts, Folder, Question, What, error, list};
use crate::moves;

/// The number of the root in the questions.
const ROOT: u64 = 1;
/// How much of the numbers of the contents is for each layer.
const APART: u64 = 1 << 44;

/// Something that there is.
struct Node {
    item: Item,
    parent: usize,
    names: u32,
    all: BTreeMap<String, usize>,
}

fn add(
    nodes: &mut Vec<Node>,
    known: &mut HashMap<String, usize>,
    parent: usize,
    (path, name): (String, String),
    item: Item,
) -> usize {
    let at = nodes.len();
    let is_folder = item.what == Piece::Directory;
    nodes[parent].all.insert(name, at);
    nodes[parent].names += u32::from(is_folder);
    nodes.push(Node {
        item,
        parent,
        names: 1 + u32::from(is_folder),
        all: BTreeMap::new(),
    });
    known.insert(path, at);
    at
}

/// A folder, that layers do not always tell of.
fn folder(nodes: &mut Vec<Node>, known: &mut HashMap<String, usize>, path: &str) -> usize {
    if let Some(&at) = known.get(path) {
        return at;
    }
    let (above, name) = path.rsplit_once('/').unwrap_or(("", path));
    let parent = folder(nodes, known, above);
    let names = (path.to_owned(), name.to_owned());
    add(nodes, known, parent, names, plain_folder())
}

fn plain_folder() -> Item {
    Item {
        path: String::new(),
        mode: 0o755,
        user: 0,
        group: 0,
        changed: (0, 0),
        what: Piece::Directory,
        extra: None,
    }
}

/// All of them.
pub struct Layers {
    nodes: Vec<Node>,
    files: Vec<File>,
}

impl Layers {
    /// From the one of the base on, each one in a file.
    pub fn open(paths: &[impl AsRef<Path>]) -> Result<Self, Error> {
        let (mut lists, mut files) = (Vec::new(), Vec::new());
        for (i, path) in paths.iter().enumerate() {
            let (items, _) = packed::Pack::open(path.as_ref())?;
            lists.push((items, i as u64 * APART));
            files.push(File::open(path)?);
        }
        Ok(Self::new(silobox_common::below(lists), files))
    }

    fn new(all: Below, files: Vec<File>) -> Self {
        let mut nodes = vec![Node {
            item: plain_folder(),
            parent: 0,
            names: 2,
            all: BTreeMap::new(),
        }];
        let mut known = HashMap::from([(String::new(), 0)]);
        // Names of the same file have the same contents, and no other has them.
        let mut same = HashMap::new();
        // Folders go before what is in them, as they are in order.
        for (path, item) in all {
            if path.is_empty() {
                nodes[0].item = item;
                continue;
            }
            let (parent, name) = path.rsplit_once('/').unwrap_or(("", &path));
            let parent = folder(&mut nodes, &mut known, parent);
            if let Piece::File(from, 1..) = item.what
                && let Some(&at) = same.get(&from)
            {
                nodes[parent].all.insert(name.to_owned(), at);
                nodes[at].names += 1;
                continue;
            }
            if let Piece::File(from, 1..) = item.what {
                same.insert(from, nodes.len());
            }
            let name = name.to_owned();
            add(&mut nodes, &mut known, parent, (path, name), item);
        }
        Self { nodes, files }
    }

    fn node(&self, number: u64) -> Result<(usize, &Node), i32> {
        let at = number.wrapping_sub(ROOT) as usize;
        let node = self.nodes.get(at).ok_or(error::NOENT)?;
        Ok((at, node))
    }

    fn facts(&self, at: usize) -> Facts {
        let node = &self.nodes[at];
        let (kind, size, device) = match &node.item.what {
            Piece::Directory => (0o040_000, 0, (0, 0)),
            Piece::File(_, size) => (0o100_000, *size, (0, 0)),
            Piece::Link(to) => (0o120_000, to.len() as u64, (0, 0)),
            Piece::Device(device) => (0o020_000, 0, device.numbers()),
            _ => (0o010_000, 0, (0, 0)),
        };
        Facts {
            node: at as u64 + ROOT,
            size,
            changed: node.item.changed,
            mode: kind | node.item.mode & 0o7777,
            names: node.names,
            user: node.item.user,
            group: node.item.group,
            device,
        }
    }

    /// Leaves what is asked for of a file in the memory of the machine.
    fn read(&self, node: &Node, question: &Question) -> Result<Answer, i32> {
        let Piece::File(from, size) = node.item.what else {
            return Err(error::INVAL);
        };
        let at = question.long(8).ok_or(error::INVAL)?;
        let wanted = question.word(16).ok_or(error::INVAL)? as usize;
        let left = usize::try_from(size.saturating_sub(at)).unwrap_or(usize::MAX);
        let file = &self.files[(from / APART) as usize];
        let mut place = from % APART + at;
        let mut done = 0;
        for (to, size) in question.chain.wanted_from(ANSWERED, wanted.min(left)) {
            let mut here = 0;
            while here < size {
                // SAFETY: it is a piece of the memory of the machine.
                let now = unsafe { moves::read(file, to.add(here), size - here, place) };
                let now = now.map_err(|_: io::Error| error::IO)?;
                if now == 0 {
                    return Err(error::IO);
                }
                here += now;
                place += now as u64;
            }
            done += here;
        }
        Ok(Answer::Written(done))
    }
}

impl Folder for Layers {
    fn answer(&mut self, question: &Question) -> Result<Answer, i32> {
        let (at, node) = self.node(question.node)?;
        let is_folder = node.item.what == Piece::Directory;
        match question.what {
            What::Lookup => {
                if !is_folder {
                    return Err(error::NOTDIR);
                }
                let name = question.text(0).ok_or(error::NOENT)?;
                let mut all = Vec::with_capacity(128);
                // That it is not there can be kept too.
                let facts = match node.all.get(name) {
                    Some(&at) => self.facts(at),
                    None => Facts::default(),
                };
                facts.entry(&mut all, FOR_EVER);
                Ok(Answer::Bytes(all))
            }
            What::Attributes => Ok(self.facts(at).answer(FOR_EVER)),
            What::ReadLink => match &node.item.what {
                Piece::Link(to) => Ok(Answer::Bytes(to.clone().into_bytes())),
                _ => Err(error::INVAL),
            },
            What::Read => self.read(node, question),
            What::ReadFolder { full } => {
                if !is_folder {
                    return Err(error::NOTDIR);
                }
                let from = question.long(8).ok_or(error::INVAL)? as usize;
                let room = question.word(16).ok_or(error::INVAL)? as usize;
                let room = room.min(question.room());
                let mut all = Vec::new();
                let own = [(".", at), ("..", node.parent)].into_iter();
                let rest = node.all.iter().map(|(name, at)| (name.as_str(), *at));
                for (i, (name, at)) in own.chain(rest).enumerate().skip(from) {
                    let one = (name, &self.facts(at), i as u64 + 1);
                    if !list(&mut all, room, one, full.then_some(FOR_EVER)) {
                        break;
                    }
                }
                Ok(Answer::Bytes(all))
            }
            What::Attribute => {
                let name = question.text(8).ok_or(error::INVAL)?;
                let found = node.item.extra.as_ref().and_then(|all| all.get(name));
                let value = found.ok_or(error::NODATA)?;
                sized(question, value.clone())
            }
            What::Names => {
                let mut all = Vec::new();
                for name in node.item.extra.iter().flat_map(|all| all.keys()) {
                    all.extend(name.as_bytes());
                    all.push(0);
                }
                sized(question, all)
            }
            What::Statistics => {
                // Blocks, free ones, files, and their sizes. All that there is, is taken.
                let mut all = Vec::with_capacity(80);
                for one in [0, 0, 0, self.nodes.len() as u64, 0] {
                    all.extend(u64::to_le_bytes(one));
                }
                for one in [4096, 255, 4096, 0] {
                    all.extend(u32::to_le_bytes(one));
                }
                all.resize(80, 0);
                Ok(Answer::Bytes(all))
            }
            // There is nothing to do, and with this it is not asked again.
            What::Open | What::OpenFolder | What::Other(_) => Err(error::NOSYS),
        }
    }
}

/// An attribute, or only how long it is if there is no place for it.
fn sized(question: &Question, value: Vec<u8>) -> Result<Answer, i32> {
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
