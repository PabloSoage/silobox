//! What a container had changed when it was killed, from what it was saving as it ran.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, empty};
use std::path::Path;

use crate::file::Pack;
use crate::item::{Item, Piece};
use crate::{Writer, discard};

/// What the name of a file ends in, if it goes over the one with what the container has changed.
pub const MORE: &str = "more";
/// The same, if it has all that the container has changed where layers are folders.
pub const KEPT: &str = "kept";

/// Of which file something is.
type From = usize;

/// What two packs have, one over another: what they take away, and what they put.
fn over(all: Vec<Item>, more: Vec<Item>) -> (Vec<Item>, Vec<(Item, From)>) {
    let (mut gone, mut left) = (Vec::new(), BTreeMap::new());
    let mut order = 0_usize;
    for (from, items) in [all, more].into_iter().enumerate() {
        for item in items {
            let start = format!("{}/", item.path);
            // `0` comes right after `/`.
            let end = format!("{}0", item.path);
            if item.what != Piece::Directory {
                let under: Vec<String> = left.range(start..end).map(|(p, _)| p).cloned().collect();
                under.iter().for_each(|path| drop(left.remove(path)));
            }
            if item.what == Piece::Gone {
                left.remove(&item.path);
                gone.push(item);
                continue;
            }
            // In the place of the one that there was, for a directory to come before what is in it.
            order += 1;
            let at = left.get(&item.path).map_or(order, |(at, _, _)| *at);
            left.insert(item.path.clone(), (at, item, from));
        }
    }
    let mut left: Vec<_> = left.into_values().collect();
    left.sort_by_key(|(at, _, _)| *at);
    // Other names go after what they name.
    left.sort_by_key(|(_, item, _)| matches!(item.what, Piece::Name(_)));
    (
        gone,
        left.into_iter().map(|(_, i, from)| (i, from)).collect(),
    )
}

fn join(all: &Path, more: Option<&Path>, to: &Path) -> io::Result<()> {
    let (items, pack) = Pack::open(all)?;
    let mut packs = vec![pack];
    let mut above = Vec::new();
    if let Some(more) = more {
        let (items, pack) = Pack::open(more)?;
        above = items;
        packs.push(pack);
    }
    let (gone, left) = over(items, above);
    let mut writer = Writer::create(to)?;
    for item in gone {
        writer.put(item, &mut empty())?;
    }
    for (item, from) in left {
        match item.what {
            Piece::File(at, size) => writer.put(item, &mut packs[from].part(at, size)?)?,
            _ => writer.put(item, &mut empty())?,
        };
    }
    writer.finish()
}

/// Puts together what a container was saving in its folder, if it was killed. It must not be running.
pub fn recover(container: &Path) -> io::Result<()> {
    let all = match fs::read_dir(container) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        all => all?,
    };
    let mut found = Vec::new();
    for entry in all {
        let path = entry?.path();
        let end = path.extension().and_then(|e| e.to_str());
        match end {
            // It was being written.
            Some("new") => fs::remove_file(&path)?,
            Some(MORE | KEPT) => found.push(path.with_extension("")),
            _ => {}
        }
    }
    found.sort();
    found.dedup();
    for path in found {
        let (more, kept) = (path.with_extension(MORE), path.with_extension(KEPT));
        let whole = path.with_extension("pack");
        let from = if kept.exists() { &kept } else { &whole };
        // Without the other one it is worth nothing. A folder is one that is whole already.
        if from.is_file() {
            let partial = path.with_extension(format!("{}.partial", std::process::id()));
            join(from, more.exists().then_some(&more), &partial)?;
            if whole.is_dir() {
                discard(&whole)?;
            }
            fs::rename(partial, &whole)?;
        }
        // If it goes over it again nothing changes.
        for old in [more, kept] {
            if old.exists() {
                fs::remove_file(old)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file;

    fn item(path: &str, what: Piece) -> Item {
        Item {
            path: path.into(),
            mode: 0o755,
            user: 0,
            group: 0,
            changed: (0, 0),
            extra: None,
            what,
        }
    }

    #[test]
    fn what_is_above_wins() {
        let all = vec![
            item("old", Piece::Gone),
            item("d", Piece::Directory),
            item("d/a", Piece::File(1, 1)),
            item("d/b", Piece::Name("d/a".into())),
            item("e", Piece::Directory),
            item("e/x", Piece::File(2, 1)),
        ];
        let mut directory = item("d", Piece::Directory);
        directory.mode = 0o700;
        let more = vec![
            item("e", Piece::Gone),
            directory,
            item("d/c", Piece::File(1, 1)),
        ];
        let (gone, left) = over(all, more);
        let gone: Vec<_> = gone.iter().map(|i| i.path.as_str()).collect();
        assert_eq!(gone, ["old", "e"]);
        let left: Vec<_> = left.iter().map(|(i, f)| (i.path.as_str(), *f)).collect();
        assert_eq!(left, [("d", 1), ("d/a", 0), ("d/c", 1), ("d/b", 0)]);
    }

    #[test]
    fn a_container_that_was_killed_has_what_it_saved() {
        let folder = std::env::temp_dir().join(format!("silobox-recover-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let write = |name: &str, items: &[(&str, &[u8])]| {
            let mut writer = file::Writer::create(&folder.join(name)).unwrap();
            for (path, text) in items {
                let what = Piece::File(0, text.len() as u64);
                writer.put(item(path, what), &mut &text[..]).unwrap();
            }
            writer.finish().unwrap();
        };
        write("2.kept", &[("a", b"one"), ("b", b"two")]);
        write("2.more", &[("b", b"three")]);
        fs::write(folder.join("2.more.new"), "half").unwrap();
        recover(&folder).unwrap();
        let names: Vec<_> = fs::read_dir(&folder).unwrap().flatten().collect();
        assert_eq!(names.len(), 1, "{names:?}");
        let (items, pack) = crate::Pack::open(&folder.join("2.pack")).unwrap();
        let mut texts = Vec::new();
        for item in items {
            if let Piece::File(at, size) = item.what {
                let text = io::read_to_string(pack.part(at, size).unwrap()).unwrap();
                texts.push((item.path, text));
            }
        }
        texts.sort();
        let expected = [("a", "one"), ("b", "three")];
        assert_eq!(texts, expected.map(|(a, b)| (a.to_owned(), b.to_owned())));
        // Once is enough.
        recover(&folder).unwrap();
        discard(&folder.join("2.pack")).unwrap();
        fs::remove_dir_all(&folder).unwrap();
    }
}
