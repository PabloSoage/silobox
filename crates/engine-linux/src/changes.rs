//! What a container has changed in the files of its image.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use crate::data::Data;
use crate::errno::Errno;
use crate::pack::{self, Item, Piece, Writer};
use crate::shared::{self, kernel};
use crate::tree::{Id, Kind, ROOT, Tree};
use crate::wire::{self, Want};

/// What is of the engine, and not of the container.
const OURS: [&str; 6] = [
    "dev",
    "proc",
    "sys",
    "etc/hostname",
    "etc/hosts",
    "etc/resolv.conf",
];

/// Directories that are of the container only while it runs.
pub static EMPTY: OnceLock<Vec<String>> = OnceLock::new();

/// What the layers have at each path. The places of the files are addresses.
pub type Below = BTreeMap<String, Item>;

/// Takes a path and all that is under it.
fn remove(below: &mut Below, path: &str, itself: bool) {
    let start = format!("{path}/");
    // `0` comes right after `/`.
    let end = format!("{path}0");
    let gone: Vec<_> = below.range(start..end).map(|(p, _)| p.clone()).collect();
    for path in gone {
        below.remove(&path);
    }
    if itself {
        below.remove(path);
    }
}

/// The path without links above its last part, as the layers may go through them.
pub fn direct(below: &Below, path: &str) -> String {
    let mut left: Vec<String> = path
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .rev()
        .map(str::to_owned)
        .collect();
    let mut out: Vec<String> = Vec::new();
    let mut links = 0;
    while let Some(part) = left.pop() {
        if part == ".." {
            out.pop();
            continue;
        }
        out.push(part);
        if left.is_empty() || links == 40 {
            continue;
        }
        if let Some(Piece::Link(to)) = below.get(&out.join("/")).map(|i| &i.what) {
            links += 1;
            out.pop();
            if to.starts_with('/') {
                out.clear();
            }
            let parts = to.split('/').filter(|p| !p.is_empty() && *p != ".");
            left.extend(parts.rev().map(str::to_owned));
        }
    }
    out.join("/")
}

/// All that the layers have. Each one is its list, and where its contents start.
pub fn below(layers: Vec<(Vec<Item>, u64)>) -> Below {
    let mut below = Below::new();
    for (items, start) in layers {
        for mut item in items {
            let path = direct(&below, &item.path);
            match &mut item.what {
                Piece::Gone => {
                    remove(&mut below, &path, true);
                    continue;
                }
                Piece::Empty => {
                    remove(&mut below, &path, false);
                    continue;
                }
                Piece::Name(of) => {
                    let of = direct(&below, of);
                    if let Some(same) = below.get(&of).cloned() {
                        below.insert(path, same);
                    }
                    continue;
                }
                Piece::File(at, _) => *at += start,
                _ => {}
            }
            if item.what != Piece::Directory {
                remove(&mut below, &path, false);
            }
            below.insert(path, item);
        }
    }
    below
}

struct Changes<'a> {
    tree: &'a Tree,
    below: Below,
    /// Files with several names, and the first of them.
    named: HashMap<Id, String>,
    writer: Writer,
}

impl Changes<'_> {
    fn walk(&mut self, id: Id, above: &str) -> std::io::Result<()> {
        let Some(entries) = self.tree.entries_as_they_are(id) else {
            return Ok(());
        };
        for (name, &id) in entries {
            let path = if above.is_empty() {
                name.clone()
            } else {
                format!("{above}/{name}")
            };
            let old = self.below.remove(&path);
            let mut empty = EMPTY.get().into_iter().flatten();
            if OURS.contains(&path.as_str()) || empty.any(|e| e.trim_matches('/') == path) {
                remove(&mut self.below, &path, false);
                continue;
            }
            let node = self.tree.node(id);
            if node.live.is_some() {
                continue;
            }
            if node.host.is_some() {
                // A folder of Windows. What it hides is as it was.
                remove(&mut self.below, &path, false);
                continue;
            }
            let what = match &node.kind {
                Kind::File(data) => Piece::File(place(data), data.len() as u64),
                Kind::Directory(..) => Piece::Directory,
                Kind::Link(to) => Piece::Link(to.clone()),
                Kind::Fifo(_) => Piece::Fifo,
                Kind::Device(device) => Piece::Device(*device),
                // Nobody is behind it any more.
                Kind::Socket => continue,
            };
            let mut item = Item {
                path: path.clone(),
                mode: node.mode,
                user: node.user,
                group: node.group,
                changed: node.changed,
                what,
            };
            let first = self.named.get(&id).cloned();
            let same = old.is_some_and(|old| {
                item.path.clone_from(&old.path);
                old == item
            });
            item.path.clone_from(&path);
            if node.names - node.held > 1 && first.is_none() && item.what != Piece::Directory {
                self.named.insert(id, path.clone());
            }
            if !same {
                if let Some(first) = first {
                    item.what = Piece::Name(first);
                } else if let (Piece::File(at, size), Kind::File(data)) =
                    (&mut item.what, &node.kind)
                {
                    *at = self.writer.contents(&mut &data[..], *size)?;
                }
                self.writer.add(item);
            }
            self.walk(id, &path)?;
        }
        Ok(())
    }
}

/// Where the contents of a file are, if they are of a layer. Empty ones are all the same.
fn place(data: &Data) -> u64 {
    if data.is_fixed() && !data.is_empty() {
        data.as_ptr() as u64
    } else {
        0
    }
}

/// Writes a pack with all that is different from the layers: where the container will go on from,
/// or a copy.
pub fn save(copy: bool) -> std::io::Result<()> {
    let refused = |e: Errno| std::io::Error::other(format!("{e:?}"));
    let file = wire::ask_file(&Want::Changes(copy)).map_err(refused)?;
    let layers = pack::lists();
    kernel(|k| {
        shared::privately(|| {
            let mut below = below(layers);
            for item in below.values_mut() {
                if let Piece::File(at, 0) = &mut item.what {
                    *at = 0;
                }
            }
            let mut changes = Changes {
                tree: &k.tree,
                below,
                named: HashMap::new(),
                writer: Writer::new(file)?,
            };
            changes.walk(ROOT, "")?;
            // What is left is not there any more. With a directory goes all that was in it.
            let Changes {
                below, mut writer, ..
            } = changes;
            let mut last: Option<String> = None;
            for path in below.into_keys() {
                if last.as_ref().is_some_and(|l| {
                    path.strip_prefix(l.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
                }) {
                    continue;
                }
                last = Some(path.clone());
                writer.add(Item {
                    path,
                    mode: 0,
                    user: 0,
                    group: 0,
                    changed: (0, 0),
                    what: Piece::Gone,
                });
            }
            writer.finish()
        })
    })?;
    wire::ask(&Want::ChangesDone(copy)).map_err(refused)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(path: &str, what: Piece) -> Item {
        Item {
            path: path.into(),
            mode: 0o755,
            user: 0,
            group: 0,
            changed: (0, 0),
            what,
        }
    }

    #[test]
    fn layers_go_through_the_links_of_others() {
        let base = vec![
            item("usr/lib/", Piece::Directory),
            item("lib", Piece::Link("usr/lib".into())),
            item("usr/lib/a", Piece::File(0, 1)),
            item("usr/lib/b", Piece::File(1, 1)),
        ];
        let upper = vec![
            item("lib/a", Piece::Gone),
            item("lib/c", Piece::File(5, 1)),
            item("lib/d", Piece::Name("lib/c".into())),
        ];
        let below = below(vec![(base, 100), (upper, 200)]);
        let paths: Vec<_> = below.keys().map(String::as_str).collect();
        assert_eq!(
            paths,
            ["lib", "usr/lib", "usr/lib/b", "usr/lib/c", "usr/lib/d"]
        );
        assert_eq!(below["usr/lib/d"].what, Piece::File(205, 1));
    }
}
