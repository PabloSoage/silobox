//! The files that `COPY` brings: which ones, and where each goes.
//!
//! Files are put in place by silobox itself running inside a container, so that a link in the
//! image can never lead a copy to the files of the host.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Failure;

/// Whether capital letters are others in the names of files.
const EXACT: bool = cfg!(not(windows));

/// What to do inside the container.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    /// Folder the sources are relative to.
    pub from: PathBuf,
    /// Files and folders to look for, copied with their whole path under `to`. For taking
    /// them out of an image.
    pub gather: Vec<String>,
    /// Where `gather` puts them.
    pub to: PathBuf,
    /// Folders to make.
    pub folders: Vec<PathBuf>,
    /// Files to copy.
    pub files: Vec<Copy>,
}

/// A file to copy.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Copy {
    /// Relative to the folder of the plan.
    pub from: PathBuf,
    /// Where to. If it is a folder there, it goes into it.
    pub to: PathBuf,
    /// It is a link, and goes as it is. Only for images of Linux from a computer with it.
    #[serde(default)]
    pub link: bool,
}

/// Does what the plan in the file `path` says.
pub fn place(path: &Path) -> Result<(), Failure> {
    let plan: Plan = serde_json::from_slice(&fs::read(path)?)?;
    let failed = |path: &Path| {
        let path = path.display().to_string();
        move |e: io::Error| format!("{path}: {e}")
    };
    for folder in &plan.folders {
        fs::create_dir_all(folder).map_err(failed(folder))?;
    }
    for file in &plan.files {
        let mut to = file.to.clone();
        if to.is_dir() {
            to.push(file.from.file_name().ok_or("a file without a name")?);
        }
        if let Some(folder) = to.parent() {
            fs::create_dir_all(folder).map_err(failed(folder))?;
        }
        fs::copy(plan.from.join(&file.from), &to).map_err(failed(&to))?;
    }
    for source in &plan.gather {
        for found in find(&plan.from, source)? {
            let mut all = vec![found];
            while let Some(path) = all.pop() {
                let from = plan.from.join(&path);
                let to = plan.to.join(&path);
                if entry(&from)?.is_dir() {
                    fs::create_dir_all(&to).map_err(failed(&to))?;
                    for name in names(&from)? {
                        all.push(path.join(name));
                    }
                } else {
                    if let Some(folder) = to.parent() {
                        fs::create_dir_all(folder).map_err(failed(folder))?;
                    }
                    fs::copy(&from, &to).map_err(failed(&from))?;
                }
            }
        }
    }
    Ok(())
}

/// Plans the copy of `sources`, relative to `from`, to `target`, which is absolute.
/// `ignored` tells what to leave out.
pub fn plan(
    from: &Path,
    sources: &[String],
    target: &str,
    ignored: &Ignored,
) -> Result<Plan, Failure> {
    let mut found = Vec::new();
    for source in sources {
        let matches: Vec<_> = find(from, source)?
            .into_iter()
            .filter(|path| !ignored.contains(path))
            .collect();
        if matches.is_empty() {
            return Err(format!("{source}: not found").into());
        }
        found.extend(matches);
    }
    let folder = target.ends_with(std::path::MAIN_SEPARATOR) || found.len() > 1;
    let target = PathBuf::from(target);
    let mut plan = Plan::default();
    for path in found {
        if !named(from, &path)?.is_dir() {
            let to = match path.file_name() {
                Some(name) if folder => target.join(name),
                _ => target.clone(),
            };
            plan.files.push(Copy {
                from: path,
                to,
                link: false,
            });
            continue;
        }
        // What is inside, and not the folder itself.
        plan.folders.push(target.clone());
        let mut inside = vec![PathBuf::new()];
        while let Some(relative) = inside.pop() {
            for name in names(&from.join(&path).join(&relative))? {
                let relative = relative.join(name);
                let source = path.join(&relative);
                let info = entry(&from.join(&source))?;
                let is_folder = info.is_dir();
                if ignored.contains(&source) {
                    // Something inside may be wanted again.
                    if is_folder && ignored.has_exceptions {
                        inside.push(relative);
                    }
                } else if is_folder {
                    plan.folders.push(target.join(&relative));
                    inside.push(relative);
                } else if info.is_file() || info.is_symlink() {
                    plan.files.push(Copy {
                        link: info.is_symlink(),
                        to: target.join(&relative),
                        from: source,
                    });
                }
            }
        }
    }
    Ok(plan)
}

/// What is at a path that somebody has written. A link counts as what it leads to, that has to be
/// in the same folder.
fn named(root: &Path, path: &Path) -> Result<fs::Metadata, Failure> {
    let whole = root.join(path);
    if cfg!(windows) {
        return entry(&whole);
    }
    let bad = |e| format!("{}: {e}", path.display());
    let real = whole.canonicalize().map_err(bad)?;
    if !real.starts_with(root.canonicalize()?) {
        return Err(format!("{}: leads out of the folder", path.display()).into());
    }
    Ok(fs::metadata(real).map_err(bad)?)
}

/// What is at `path`. In Windows it cannot be a link: where it leads would depend on who looks.
fn entry(path: &Path) -> Result<fs::Metadata, Failure> {
    let info = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if info.is_symlink() && cfg!(windows) {
        return Err(format!("{}: links are not supported", path.display()).into());
    }
    Ok(info)
}

/// Names in a folder, in order.
fn names(folder: &Path) -> io::Result<Vec<std::ffi::OsString>> {
    let mut names = fs::read_dir(folder)?
        .map(|entry| Ok(entry?.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort();
    Ok(names)
}

/// Paths under `root` that match `pattern`, relative to it. It cannot lead outside.
fn find(root: &Path, pattern: &str) -> Result<Vec<PathBuf>, Failure> {
    let pattern = if cfg!(windows) {
        pattern.replace('\\', "/")
    } else {
        pattern.to_owned()
    };
    // `C:/x` and `/x` both start at the root.
    let pattern = match pattern.split_once(':') {
        Some((drive, rest)) if cfg!(windows) && drive.eq_ignore_ascii_case("c") => rest,
        _ => &pattern,
    };
    let mut found = vec![PathBuf::new()];
    for part in pattern.split('/').filter(|p| !p.is_empty() && *p != ".") {
        if part == ".." || cfg!(windows) && part.contains(':') {
            return Err(format!("{pattern}: leads out of the folder").into());
        }
        let mut next = Vec::new();
        for path in found {
            let folder = root.join(&path);
            if part.contains(['*', '?']) {
                if folder.is_dir() {
                    for name in names(&folder)? {
                        if matches(part, &name.to_string_lossy(), EXACT) {
                            next.push(path.join(name));
                        }
                    }
                }
            } else if fs::symlink_metadata(folder.join(part)).is_ok() {
                next.push(path.join(part));
            }
        }
        found = next;
        // Each step on the way is checked too.
        for path in &found {
            named(root, path)?;
        }
    }
    Ok(found)
}

/// Whether `name` is as `pattern` says, where `*` is anything and `?` any one character. `exact`
/// tells whether capital letters are others.
pub fn matches(pattern: &str, name: &str, exact: bool) -> bool {
    let letters = |text: &str| -> Vec<char> {
        if exact {
            text.chars().collect()
        } else {
            text.to_lowercase().chars().collect()
        }
    };
    let (pattern, name) = (letters(pattern), letters(name));
    // `reach[j]`: the pattern so far can match the first `j` characters.
    let mut reach = vec![false; name.len() + 1];
    reach[0] = true;
    for p in pattern {
        let mut next = vec![false; name.len() + 1];
        for j in 0..=name.len() {
            next[j] = if p == '*' {
                reach[j] || (j > 0 && next[j - 1])
            } else {
                j > 0 && reach[j - 1] && (p == '?' || p == name[j - 1])
            };
        }
        reach = next;
    }
    reach[name.len()]
}

/// What `.dockerignore` says to leave out.
#[derive(Debug, Default)]
pub struct Ignored {
    /// Whether it is left out or wanted again, and the parts of the path.
    rules: Vec<(bool, Vec<String>)>,
    has_exceptions: bool,
}

impl Ignored {
    /// Reads the text of a `.dockerignore`.
    pub fn parse(text: &str) -> Self {
        let rules: Vec<_> = text
            .trim_start_matches('\u{feff}')
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|line| {
                let (out, pattern) = match line.strip_prefix('!') {
                    Some(pattern) => (false, pattern),
                    None => (true, line),
                };
                let parts = pattern
                    .split(|c| c == '/' || cfg!(windows) && c == '\\')
                    .filter(|p| !p.is_empty() && *p != ".")
                    .map(Into::into)
                    .collect();
                (out, parts)
            })
            .collect();
        Self {
            has_exceptions: rules.iter().any(|(out, _)| !out),
            rules,
        }
    }

    /// Whether to leave `path` out. The last rule that says something about it decides.
    fn contains(&self, path: &Path) -> bool {
        let parts: Vec<_> = path
            .components()
            .filter_map(|c| match c {
                Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        self.rules
            .iter()
            .rev()
            // A rule about a folder is also about what it has inside.
            .find(|(_, rule)| (1..=parts.len()).any(|n| covers(rule, &parts[..n])))
            .is_some_and(|(out, _)| *out)
    }
}

fn covers(rule: &[String], path: &[String]) -> bool {
    match rule.split_first() {
        None => path.is_empty(),
        Some((first, rest)) if first == "**" => (0..=path.len()).any(|n| covers(rest, &path[n..])),
        Some((first, rest)) => path
            .split_first()
            .is_some_and(|(name, path)| matches(first, name, EXACT) && covers(rest, path)),
    }
}

/// An absolute path in the container for `path`, seen from the folder `current`. It keeps a
/// `\` at its end, which says that it is a folder.
pub fn absolute(current: &str, path: &str) -> String {
    let path = path.replace('/', "\\");
    let folder = path.ends_with('\\') || path == "." || path.ends_with("\\.");
    let current = if current.is_empty() { "C:\\" } else { current };
    let has_drive = |p: &str| p.as_bytes().get(1) == Some(&b':');
    let whole = if has_drive(&path) {
        path
    } else if path.starts_with('\\') {
        format!("C:{path}")
    } else if has_drive(current) {
        format!("{current}\\{path}")
    } else {
        format!("C:\\{current}\\{path}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in whole[2..].split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let mut out = format!("{}\\{}", &whole[..2], parts.join("\\"));
    if folder && !out.ends_with('\\') {
        out.push('\\');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match_whole_names() {
        for (pattern, name) in [
            ("*.txt", "A.TXT"),
            ("a?c", "abc"),
            ("*", ""),
            ("a*b*c", "aXbXbc"),
        ] {
            assert!(matches(pattern, name, false), "{pattern} {name}");
        }
        for (pattern, name) in [("*.txt", "a.txt.bak"), ("a?c", "ac"), ("", "a")] {
            assert!(!matches(pattern, name, false), "{pattern} {name}");
        }
        assert!(!matches("A*", "ab", true));
    }

    #[test]
    fn paths_are_made_absolute() {
        assert_eq!(absolute("", "app"), r"C:\app");
        assert_eq!(absolute(r"C:\app", "."), r"C:\app\");
        assert_eq!(absolute(r"C:\app\", "../x/"), r"C:\x\");
        assert_eq!(absolute(r"C:\app", "/x"), r"C:\x");
        assert_eq!(absolute(r"C:\app", r"D:\x\..\y"), r"D:\y");
        assert_eq!(absolute("", r"..\..\"), r"C:\");
    }

    #[test]
    fn the_last_rule_decides() {
        let ignored = Ignored::parse("# x\n*.log\n**/obj\nbin/\n!bin/keep.txt\n");
        for out in ["a.log", "obj", r"x\y\obj\z", r"bin\other"] {
            assert!(ignored.contains(Path::new(&own(out))), "{out}");
        }
        for not_out in [r"x\a.log", r"bin\keep.txt", "object"] {
            assert!(!ignored.contains(Path::new(&own(not_out))), "{not_out}");
        }
    }

    /// A path with the separators of this computer.
    fn own(path: &str) -> String {
        path.replace('\\', std::path::MAIN_SEPARATOR_STR)
    }

    #[test]
    fn folders_are_copied_by_what_they_have() {
        let root = std::env::temp_dir().join(format!("silobox-context-{}", std::process::id()));
        fs::create_dir_all(root.join("src/sub")).unwrap();
        for file in ["src/a.txt", "src/sub/b.txt", "src/c.log", "one.txt"] {
            fs::write(root.join(file), file).unwrap();
        }
        let ignored = Ignored::parse("**/*.log");
        let sources = |list: &[&str]| list.iter().map(|&s| s.into()).collect::<Vec<String>>();
        let mut made = plan(&root, &sources(&["src/"]), &own(r"C:\app"), &ignored).unwrap();
        assert_eq!(
            made.folders,
            [r"C:\app", r"C:\app\sub"].map(|p| PathBuf::from(own(p)))
        );
        let to: Vec<_> = made.files.iter().map(|f| f.to.to_str().unwrap()).collect();
        assert_eq!(to, [r"C:\app\a.txt", r"C:\app\sub\b.txt"].map(own));

        // A file to a name, to a folder, and with others.
        let to = |list: &[&str], target: &str| {
            let plan = plan(&root, &sources(list), &own(target), &ignored).unwrap();
            plan.files[0].to.to_str().unwrap().to_owned()
        };
        assert_eq!(to(&["one.txt"], r"C:\x"), own(r"C:\x"));
        assert_eq!(to(&["one.txt"], r"C:\x\"), own(r"C:\x\one.txt"));
        assert_eq!(to(&["*.txt", "src/a.txt"], r"C:\x"), own(r"C:\x\one.txt"));
        for bad in ["../x", "missing", "src/c.log", "D:/x"] {
            assert!(
                plan(&root, &sources(&[bad]), r"C:\x", &ignored).is_err(),
                "{bad}"
            );
        }

        // And the same done for real, to another folder of the host.
        let out = root.join("out");
        made.from = root.clone();
        made.gather = sources(&["src/sub"]);
        made.to = root.join("gathered");
        for folder in &mut made.folders {
            *folder = out.join(folder.strip_prefix(own(r"C:\")).unwrap());
        }
        for file in &mut made.files {
            file.to = out.join(file.to.strip_prefix(own(r"C:\")).unwrap());
        }
        fs::write(root.join("plan"), serde_json::to_vec(&made).unwrap()).unwrap();
        place(&root.join("plan")).unwrap();
        assert!(out.join("app/sub/b.txt").is_file());
        assert!(root.join("gathered/src/sub/b.txt").is_file());
        fs::remove_dir_all(&root).unwrap();
    }
}
