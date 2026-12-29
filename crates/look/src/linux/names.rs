//! Which path something has, from what the kernel gives of it.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

use super::perf::Event;
use super::probes::PARTS;

/// A drive, or a part of it, and where it is.
#[derive(Debug, PartialEq)]
struct Mount {
    number: i64,
    drive: u32,
    /// The folder of the drive that is seen there.
    root: String,
    at: String,
}

/// Where all the drives are.
#[derive(Default)]
pub struct Names {
    all: Vec<Mount>,
    /// Those that are not in any place, as the memory of a pipe.
    nowhere: HashSet<i64>,
    /// Whose places they are.
    process: u32,
    /// Folders under too many others, that the kernel would not tell whole, by their last names.
    deep: HashMap<String, String>,
}

/// How many of the last names of a folder tell it from others.
const LAST: usize = 5;
/// The most that are remembered.
const MOST: usize = 50_000;

/// The last names of a folder, if it has so many.
fn last(folder: &str) -> Option<&str> {
    let at = folder.rmatch_indices('/').nth(LAST - 1)?.0;
    Some(&folder[at + 1..])
}

/// The number of a device as the kernel has it inside.
pub const fn number(major: u32, minor: u32) -> u32 {
    major << 20 | minor
}

/// The two parts of it.
pub const fn both(device: u32) -> (u32, u32) {
    (device >> 20, device & 0xf_ffff)
}

/// A path as `/proc` writes it, with what would break the lines in octal.
fn unescape(text: &str) -> String {
    let mut out = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((&first, more)) = rest.split_first() {
        let code = (first == b'\\').then(|| more.get(..3)).flatten();
        let code = code.and_then(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 8).ok());
        match code {
            Some(code) => {
                out.push(code);
                rest = &more[3..];
            }
            None => {
                out.push(first);
                rest = more;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn understand(text: &str) -> Vec<Mount> {
    let one = |line: &str| {
        let mut words = line.split(' ');
        let number = words.next()?.parse().ok()?;
        let (major, minor) = words.nth(1)?.split_once(':')?;
        Some(Mount {
            number,
            drive: self::number(major.parse().ok()?, minor.parse().ok()?),
            root: unescape(words.next()?),
            at: unescape(words.next()?),
        })
    };
    text.lines().filter_map(one).collect()
}

/// The rest of a path, if it is in a folder. Without a slash at the start.
fn inside<'a>(path: &'a str, folder: &str) -> Option<&'a str> {
    if folder == "/" {
        return path.strip_prefix('/');
    }
    let rest = path.strip_prefix(folder)?;
    if rest.is_empty() {
        Some(rest)
    } else {
        rest.strip_prefix('/')
    }
}

impl Mount {
    /// Where a path of the drive is, if it is seen there.
    fn place(&self, path: &str) -> Option<String> {
        let rest = inside(path, &self.root)?;
        let at = self.at.trim_end_matches('/');
        Some(if rest.is_empty() {
            self.at.clone()
        } else {
            format!("{at}/{rest}")
        })
    }
}

impl Names {
    /// Looks at the drives as a process sees them.
    pub fn of(process: u32) -> Self {
        let mut it = Self {
            process,
            ..Self::default()
        };
        it.read();
        it
    }

    fn read(&mut self) {
        let of = |who: String| fs::read_to_string(format!("/proc/{who}/mountinfo")).ok();
        // It may have ended.
        let text = of(self.process.to_string()).or_else(|| of("self".into()));
        self.all = understand(&text.unwrap_or_default());
    }

    /// The program has said this path whole.
    pub fn learn(&mut self, path: &str) {
        if self.deep.len() < MOST {
            // It may be a folder itself.
            for folder in [Some(path), path.rsplit_once('/').map(|p| p.0)] {
                let folder = folder.map(|f| f.trim_end_matches('/'));
                if let Some((folder, last)) = folder.and_then(|f| Some((f, last(f)?))) {
                    self.deep.insert(last.to_owned(), folder.to_owned());
                }
            }
        }
    }

    /// The whole path of something that is under too many folders.
    fn whole(&mut self, end: &str) -> Option<String> {
        let (folder, name) = end.rsplit_once('/')?;
        if let Some(found) = last(&format!("/{folder}")).and_then(|l| self.deep.get(l)) {
            return Some(format!("{found}/{name}"));
        }
        let found = deep(self.process, end)?;
        self.learn(&found);
        Some(found)
    }

    /// The path that some parts of an event make. Nothing if it is in no folder.
    pub fn path(&mut self, event: &Event, start: &str) -> Option<String> {
        let (parts, is_whole) = parts(event, start);
        if parts.is_empty() && !is_whole {
            return None;
        }
        let path = format!("/{}", parts.join("/"));
        let path = if is_whole {
            path
        } else {
            return Some(self.whole(&path[1..]).unwrap_or_else(|| format!("…{path}")));
        };
        let mount = event.number("mount");
        if mount > 0 {
            if !self.nowhere.contains(&mount) && !self.all.iter().any(|m| m.number == mount) {
                self.read();
                if !self.all.iter().any(|m| m.number == mount) {
                    self.nowhere.insert(mount);
                }
            }
            return self
                .all
                .iter()
                .find(|m| m.number == mount)
                .and_then(|m| m.place(&path));
        }
        let drive = event.number("drive") as u32;
        let seen = self.all.iter().filter(|m| m.drive == drive);
        // Of several places, the one that shows more of the drive.
        let mut seen: Vec<_> = seen.filter(|m| inside(&path, &m.root).is_some()).collect();
        seen.sort_by_key(|m| (m.root.len(), m.at.len()));
        seen.first().and_then(|m| m.place(&path))
    }
}

/// The names of a path in order, and whether they come from its start.
fn parts(event: &Event, start: &str) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    for i in 0..PARTS {
        match event.text(&format!("{start}{i}")) {
            // The start of a drive is over itself.
            Some(name) if name == "/" => {
                out.reverse();
                return (out, true);
            }
            Some(name) => out.push(name),
            None => break,
        }
    }
    out.reverse();
    (out, false)
}

/// The whole path of something that is under too many folders, if a process has it open or is there.
fn deep(process: u32, end: &str) -> Option<String> {
    let of = PathBuf::from(format!("/proc/{process}"));
    let open = fs::read_dir(of.join("fd")).into_iter().flatten().flatten();
    let open = open.filter_map(|e| fs::read_link(e.path()).ok());
    let mut all = open.filter_map(|p| Some(p.to_str()?.to_owned()));
    let found = all.find(|p| p.ends_with(end));
    found.or_else(|| {
        let here = fs::read_link(of.join("cwd")).ok()?;
        let here = here.to_str()?;
        // Where the folder in which it is ends as the start of the names.
        let mut cuts = end.match_indices('/').map(|(at, _)| at).rev();
        let cut = cuts.find(|&at| here.ends_with(&end[..at]))?;
        Some(format!("{here}{}", &end[cut..]))
    })
}

/// What people call a device: what it says of itself, if it does.
pub fn title(device: u32, is_block: bool, path: &str) -> String {
    let kind = if is_block { "block" } else { "char" };
    let (major, minor) = both(device);
    let at = PathBuf::from(format!("/sys/dev/{kind}/{major}:{minor}"));
    // That of a partition is in that of its disk.
    let all = ["device/model", "../device/model", "model", "device/name"];
    let model = all.iter().find_map(|f| fs::read_to_string(at.join(f)).ok());
    match model.as_deref().map(str::trim) {
        Some(model) if !model.is_empty() => format!("{path} ({model})"),
        _ => path.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "25 30 0:23 / /sys rw - sysfs sysfs rw\n\
        30 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n\
        91 30 8:2 /srv/a\\040b /mnt/it rw shared:1 - ext4 /dev/sda2 rw\n";

    #[test]
    fn what_is_deep_is_remembered() {
        let mut names = Names::default();
        names.learn("/home/a/b/c/d/e/f/file");
        let found = names.whole("b/c/d/e/f/other");
        assert_eq!(found.as_deref(), Some("/home/a/b/c/d/e/f/other"));
        names.learn("/short");
        assert_eq!(last("/a/b"), None);
    }

    #[test]
    fn a_path_is_the_one_of_its_place() {
        let all = understand(TEXT);
        assert_eq!(all.len(), 3);
        assert_eq!(all[1].drive, number(8, 2));
        assert_eq!(all[1].place("/etc/a").as_deref(), Some("/etc/a"));
        assert_eq!(all[2].place("/srv/a b/c").as_deref(), Some("/mnt/it/c"));
        assert_eq!(all[2].place("/srv/a b").as_deref(), Some("/mnt/it"));
        assert_eq!(all[2].place("/srv/a bc"), None);
        assert_eq!(all[0].place("/").as_deref(), Some("/sys"));
        assert_eq!(both(number(189, 300)), (189, 300));
    }
}
