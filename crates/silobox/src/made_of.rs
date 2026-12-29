//! What programs say that they are made of: archives of Java, each with the libraries inside of it, and
//! programs of Rust built with `cargo auditable`. All of it comes from an image, so nothing is trusted.

use std::io::Read;

use flate2::read::{DeflateDecoder, ZlibDecoder};
use serde_json::Value;

/// An ecosystem as OSV calls it, a name, and a version.
pub type Part = (&'static str, String, String);

/// How many archives there can be one inside another.
const DEEPEST: u32 = 4;

fn number(bytes: &[u8], at: usize, size: usize) -> Option<usize> {
    let bytes = bytes.get(at..at.checked_add(size)?)?;
    let all = bytes.iter().rev();
    Some(all.fold(0, |all, b| all << 8 | usize::from(*b)))
}

/// What an archive of Java is made of, and how many of the ones in it, or itself, do not say what they
/// are. No more than `most` bytes are taken out of it.
pub fn of_java(archive: &[u8], most: u64) -> (Vec<Part>, usize) {
    let (mut out, mut silent, mut left) = (Vec::new(), 0, most);
    look(archive, 0, &mut left, &mut out, &mut silent);
    (out, silent)
}

fn look(archive: &[u8], depth: u32, left: &mut u64, out: &mut Vec<Part>, silent: &mut usize) {
    let (before, mut is_whole) = (out.len(), false);
    for (name, content) in files(archive) {
        let is_archive = is_java(name);
        let is_about = name.starts_with("META-INF/maven/") && name.ends_with("/pom.properties");
        if !is_archive && !is_about {
            continue;
        }
        let Some(content) = content.read(left) else {
            continue;
        };
        if is_archive {
            is_whole = true;
            if depth < DEEPEST {
                look(&content, depth + 1, left, out, silent);
            }
            continue;
        }
        let text = String::from_utf8_lossy(&content);
        let field = |name: &str| {
            let find = |l: &str| {
                Some(
                    l.strip_prefix(name)?
                        .trim_start()
                        .strip_prefix('=')?
                        .trim()
                        .to_owned(),
                )
            };
            text.lines().find_map(find)
        };
        if let (Some(group), Some(name), Some(version)) =
            (field("groupId"), field("artifactId"), field("version"))
        {
            out.push(("Maven", format!("{group}:{name}"), version));
        }
    }
    // One that only carries others has nothing to say of itself.
    *silent += usize::from(out.len() == before && !is_whole);
}

/// Whether it is an archive of Java, by its name.
pub fn is_java(path: &str) -> bool {
    [".jar", ".war", ".ear"]
        .iter()
        .any(|end| path.ends_with(end))
}

/// A file in an archive.
struct Packed<'a> {
    bytes: &'a [u8],
    is_small: bool,
}

impl Packed<'_> {
    fn read(&self, left: &mut u64) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        if self.is_small {
            DeflateDecoder::new(self.bytes)
                .take(*left)
                .read_to_end(&mut out)
                .ok()?;
        } else {
            self.bytes.take(*left).read_to_end(&mut out).ok()?;
        }
        *left -= out.len() as u64;
        // If nothing is left, it may be only half of it.
        (*left > 0).then_some(out)
    }
}

/// The files of an archive of the kind of `zip`, from the list at its end.
fn files(archive: &[u8]) -> impl Iterator<Item = (&str, Packed<'_>)> {
    // After it there can only be a text of 64 KB.
    let from = archive.len().saturating_sub(22 + 0xffff);
    let end = archive[from..].windows(4).rposition(|w| w == b"PK\x05\x06");
    let list = end.and_then(|end| {
        let end = from + end;
        let start = end.checked_sub(number(archive, end + 12, 4)?)?;
        // There may be a script before all of it.
        Some((start, start.checked_sub(number(archive, end + 16, 4)?)?))
    });
    let (mut at, before) = list.unwrap_or((archive.len(), 0));
    std::iter::from_fn(move || {
        let head = archive.get(at..)?;
        if !head.starts_with(b"PK\x01\x02") {
            return None;
        }
        let size = number(head, 28, 2)?;
        let name = head.get(46..46 + size)?;
        at += 46 + size + number(head, 30, 2)? + number(head, 32, 2)?;
        let start = before.checked_add(number(head, 42, 4)?)?;
        let skip =
            30 + number(archive, start.checked_add(26)?, 2)? + number(archive, start + 28, 2)?;
        let bytes = archive.get(start + skip..)?.get(..number(head, 20, 4)?)?;
        let is_small = match number(head, 10, 2)? {
            0 => false,
            8 => true,
            // Of a kind that Java does not know. It is left empty.
            _ => {
                return Some((
                    "",
                    Packed {
                        bytes: b"",
                        is_small: false,
                    },
                ));
            }
        };
        let name = std::str::from_utf8(name).unwrap_or_default();
        Some((name, Packed { bytes, is_small }))
    })
}

/// What a program of Linux of 64 bits written in Rust is made of, if it says it.
pub fn of_rust(program: &[u8], most: u64) -> Option<Vec<Part>> {
    if !program.starts_with(b"\x7fELF\x02\x01") {
        return None;
    }
    let (start, size) = (number(program, 40, 8)?, number(program, 58, 2)?);
    let section = |i: usize| {
        program
            .get(start.checked_add(i.checked_mul(size)?)?..)?
            .get(..64)
    };
    let content = |section: &[u8]| {
        program
            .get(number(section, 24, 8)?..)?
            .get(..number(section, 32, 8)?)
    };
    let names = content(section(number(program, 62, 2)?)?)?;
    let is_it = |section: &&[u8]| {
        let name = number(section, 0, 4).and_then(|at| names.get(at..));
        name.is_some_and(|n| n.starts_with(b".dep-v0\0"))
    };
    let own = (0..number(program, 60, 2)?)
        .filter_map(section)
        .find(is_it)?;
    let mut text = Vec::new();
    ZlibDecoder::new(content(own)?)
        .take(most)
        .read_to_end(&mut text)
        .ok()?;
    let about: Value = serde_json::from_slice(&text).ok()?;
    let one = |package: &Value| {
        let field = |name: &str| package[name].as_str();
        // What only builds it is not in it, and nobody tells of what is not published.
        if field("source") != Some("crates.io") || field("kind") == Some("build") {
            return None;
        }
        Some((
            "crates.io",
            field("name")?.to_owned(),
            field("version")?.to_owned(),
        ))
    };
    Some(
        about["packages"]
            .as_array()?
            .iter()
            .filter_map(one)
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::{DeflateEncoder, ZlibEncoder};

    fn archive(files: &[(&str, &[u8])]) -> Vec<u8> {
        let (mut out, mut list) = (b"#!/bin/sh\n".to_vec(), Vec::new());
        for (i, (name, content)) in files.iter().enumerate() {
            let mut small = DeflateEncoder::new(Vec::new(), Compression::default());
            small.write_all(content).unwrap();
            // Of both kinds.
            let (method, bytes) = if i % 2 == 0 {
                (8, small.finish().unwrap())
            } else {
                (0, content.to_vec())
            };
            let mut head = [0; 46];
            head[..4].copy_from_slice(b"PK\x01\x02");
            head[10] = method;
            head[20..24].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
            head[28] = name.len() as u8;
            head[42..46].copy_from_slice(&(out.len() as u32 - 10).to_le_bytes());
            list.extend([&head[..], name.as_bytes()].concat());
            let mut own = [0; 30];
            own[26] = name.len() as u8;
            out.extend([&own[..], name.as_bytes(), &bytes].concat());
        }
        let mut end = [0; 22];
        end[..4].copy_from_slice(b"PK\x05\x06");
        end[12..16].copy_from_slice(&(list.len() as u32).to_le_bytes());
        end[16..20].copy_from_slice(&(out.len() as u32 - 10).to_le_bytes());
        [out, list, end.to_vec()].concat()
    }

    #[test]
    fn archives_of_java_are_read_with_those_inside() {
        let about =
            |name: &str| format!("#Made\ngroupId=org.x\nartifactId={name}\nversion = 1.2\n");
        let inner = archive(&[(
            "META-INF/maven/org.x/b/pom.properties",
            about("b").as_bytes(),
        )]);
        let quiet = archive(&[("X.class", b"x")]);
        let all = archive(&[
            (
                "META-INF/maven/org.x/a/pom.properties",
                about("a").as_bytes(),
            ),
            ("BOOT-INF/lib/b.jar", &inner),
            ("BOOT-INF/lib/c.jar", &quiet),
        ]);
        let part = |name: &str| ("Maven", format!("org.x:{name}"), "1.2".to_owned());
        assert_eq!(of_java(&all, 1 << 20), (vec![part("a"), part("b")], 1));
        for size in 0..all.len() {
            of_java(&all[..size], 1 << 20);
        }
        // One that would be too much is left.
        assert!(of_java(&all, 40).0.is_empty());
    }

    #[test]
    fn programs_of_rust_are_read() {
        let text = br#"{"packages":[{"name":"time","version":"0.1.0","source":"crates.io"},
            {"name":"cc","version":"1.0.0","source":"crates.io","kind":"build"},
            {"name":"own","version":"0.0.1","source":"local"}]}"#;
        let mut small = ZlibEncoder::new(Vec::new(), Compression::default());
        small.write_all(text).unwrap();
        let small = small.finish().unwrap();
        let names = b"\0.dep-v0\0";
        let mut file = vec![0; 64 * 3];
        file[..6].copy_from_slice(b"\x7fELF\x02\x01");
        (file[40], file[58], file[60], file[62]) = (64, 64, 2, 1);
        (file[64], file[64 + 24], file[64 + 32]) = (1, 192, small.len() as u8);
        (file[128 + 24], file[128 + 25]) =
            ((192 + small.len()) as u8, ((192 + small.len()) >> 8) as u8);
        file[128 + 32] = names.len() as u8;
        file.extend(small);
        file.extend(names);
        let wanted = vec![("crates.io", "time".to_owned(), "0.1.0".to_owned())];
        assert_eq!(of_rust(&file, 1 << 20), Some(wanted));
        for size in 0..file.len() {
            assert_eq!(of_rust(&file[..size], 1 << 20), None);
        }
    }
}
