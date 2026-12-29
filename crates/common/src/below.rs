//! All that some layers have, one over another.

use std::collections::BTreeMap;

use crate::item::{Item, Piece};

/// What the layers have at each path. The places of the files are addresses.
pub type Below = BTreeMap<String, Item>;

/// Takes away all that is under a path, and the path `itself`.
pub fn remove(below: &mut Below, path: &str, itself: bool) {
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
            extra: None,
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
