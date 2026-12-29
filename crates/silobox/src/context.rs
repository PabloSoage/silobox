//! The files that `COPY` brings: which ones, and where each goes.
//!
//! Files are put in place by silobox itself running inside a container, so that a link in the
//! image can never lead a copy to the files of the host.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::Failure;
use crate::unzip;

/// Whether capital letters are others in the names of files.
const EXACT: bool = cfg!(not(windows));

/// What to do inside the container.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    /// Folder the sources are relative to.
    pub from: PathBuf,
    /// Files and folders to look for, to take them out of an image.
    #[serde(default)]
    pub gather: Option<Gather>,
    /// Folders to make.
    pub folders: Vec<PathBuf>,
    /// Files to copy.
    pub files: Vec<Copy>,
    /// Archives, and the folder where each one is unpacked.
    #[serde(default)]
    pub archives: Vec<(PathBuf, PathBuf)>,
}

/// What to take out of an image.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Gather {
    /// As they were written.
    pub sources: Vec<String>,
    /// Where they will go in the other one.
    pub target: String,
    /// The folder to leave them in, with a [`PLAN`] that says where each one goes.
    pub to: PathBuf,
}

/// The file with a plan.
pub const PLAN: &str = "plan.json";

/// A file to copy.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Copy {
    /// Relative to the folder of the plan.
    pub from: PathBuf,
    /// Where to. If it is a folder there, it goes into it.
    pub to: PathBuf,
    /// It is a link, and goes as it is. Only for images of Linux from a computer with it.
    #[serde(default)]
    pub link: bool,
    /// Where that link leads, in Windows, where only the plan is seen inside.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leads: Option<PathBuf>,
    /// Whether it was written by its name, and did not come with its folder.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_named: bool,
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
    // Links last: what they lead to says of which kind they have to be.
    let mut links = Vec::new();
    for file in &plan.files {
        let mut to = file.to.clone();
        if to.is_dir() {
            to.push(file.from.file_name().ok_or("a file without a name")?);
        }
        if let Some(folder) = to.parent() {
            fs::create_dir_all(folder).map_err(failed(folder))?;
        }
        if let Some(leads) = &file.leads {
            links.push((to, leads.clone()));
            continue;
        }
        fs::copy(plan.from.join(&file.from), &to).map_err(failed(&to))?;
    }
    for (archive, folder) in &plan.archives {
        let file = fs::File::open(archive).map_err(failed(archive))?;
        fs::create_dir_all(folder).map_err(failed(folder))?;
        unpack(unzip::open(file)?, folder, &mut links)
            .map_err(|e| format!("{}: {e}", archive.display()))?;
    }
    for (at, leads) in links {
        link(&leads, &at).map_err(failed(&at))?;
    }
    if let Some(gather) = &plan.gather {
        take_out(&plan.from, gather)?;
    }
    Ok(())
}

/// Takes files out of an image. Each one goes to a folder of its own, with no links.
fn take_out(from: &Path, gather: &Gather) -> Result<(), Failure> {
    let mut found = plan(from, &gather.sources, &gather.target, &Ignored::default())?;
    for (i, file) in found.files.iter_mut().enumerate() {
        let name = file.from.file_name().ok_or("a file without a name")?;
        let to = Path::new(&i.to_string()).join(name);
        if file.leads.is_none() {
            fs::create_dir(gather.to.join(i.to_string()))?;
            fs::copy(from.join(&file.from), gather.to.join(&to))
                .map_err(|e| format!("{}: {e}", file.from.display()))?;
        }
        file.from = to;
    }
    Ok(fs::write(
        gather.to.join(PLAN),
        serde_json::to_vec(&found)?,
    )?)
}

/// Reads the plan that was made while taking files out of an image, which may not be of trust: it
/// can only bring files of `folder`, and only to where it was asked.
pub fn taken_out(folder: &Path, target: &str) -> Result<Plan, Failure> {
    const MOST: u64 = 256 << 20;
    let path = folder.join(PLAN);
    let info = fs::symlink_metadata(&path)?;
    if !info.is_file() || info.len() > MOST {
        return Err("the image does not tell which files it has".into());
    }
    let read: Plan = serde_json::from_slice(&fs::read(&path)?)?;
    let is_plain = |path: &Path| {
        let mut parts = path.components();
        parts.all(|c| matches!(c, Component::Normal(name) if !name.to_string_lossy().contains(':')))
    };
    // Without the `\` that says that it is a folder.
    let target: PathBuf = Path::new(target).components().collect();
    let is_in = |path: &Path| path.strip_prefix(&target).is_ok_and(is_plain);
    let are_right = read.folders.iter().all(|path| is_in(path))
        && read
            .files
            .iter()
            .all(|file| is_in(&file.to) && is_plain(&file.from));
    if !are_right {
        return Err("the image wants its files somewhere else".into());
    }
    Ok(Plan {
        folders: read.folders,
        files: read.files,
        ..Plan::default()
    })
}

/// Makes a link, in place of what there was.
fn link(leads: &Path, at: &Path) -> io::Result<()> {
    if at.symlink_metadata().is_ok_and(|info| !info.is_dir()) {
        fs::remove_file(at)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{symlink_dir, symlink_file};
        // As the image sees it: `/x` is of its disk.
        let real = at.parent().unwrap_or(at).join(leads);
        if real.is_dir() {
            symlink_dir(leads, at)
        } else {
            symlink_file(leads, at)
        }
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(leads, at)
}

/// The path of an archive below the folder where it is unpacked.
fn below(folder: &Path, path: &Path) -> Result<PathBuf, String> {
    let mut out = folder.to_owned();
    for part in path.components() {
        match part {
            Component::Normal(part) => {
                // In Windows it would be the stream of another file.
                if cfg!(windows) && part.to_string_lossy().contains(':') {
                    return Err(format!("{}: not a name of Windows", path.display()));
                }
                out.push(part);
            }
            Component::CurDir | Component::RootDir => {}
            _ => return Err(format!("{}: leads out of the folder", path.display())),
        }
    }
    Ok(out)
}

/// Unpacks an archive. It is done inside the container, where nothing leads to the computer.
fn unpack(
    from: impl io::Read,
    folder: &Path,
    links: &mut Vec<(PathBuf, PathBuf)>,
) -> Result<(), Failure> {
    let mut archive = tar::Archive::new(from);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let to = below(folder, &path)?;
        let bad = |e: io::Error| format!("{}: {e}", path.display());
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            fs::create_dir_all(&to).map_err(bad)?;
            continue;
        }
        if let Some(above) = to.parent() {
            fs::create_dir_all(above).map_err(bad)?;
        }
        let leads = entry.link_name()?.map(std::borrow::Cow::into_owned);
        match (leads, kind.is_symlink(), kind.is_hard_link()) {
            (Some(leads), true, _) => links.push((to, leads)),
            (Some(first), _, true) => {
                fs::copy(below(folder, &first)?, &to).map_err(bad)?;
            }
            _ if kind.is_file() || kind.is_contiguous() || kind.is_gnu_sparse() => {
                let mut file = fs::File::create(&to).map_err(bad)?;
                io::copy(&mut entry, &mut file).map_err(bad)?;
                let time = entry.header().mtime().unwrap_or(0);
                let time = UNIX_EPOCH.checked_add(Duration::from_secs(time));
                file.set_modified(time.unwrap_or(UNIX_EPOCH)).map_err(bad)?;
            }
            // Devices and the like, that Windows does not have.
            _ => {}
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
                is_named: true,
                ..Copy::default()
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
                    let leads = match info.is_symlink() && cfg!(windows) {
                        true => Some(leads(&from.join(&source))?),
                        false => None,
                    };
                    plan.files.push(Copy {
                        link: info.is_symlink(),
                        to: target.join(&relative),
                        from: source,
                        leads,
                        is_named: false,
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
    let bad = |e| format!("{}: {e}", path.display());
    let real = whole.canonicalize().map_err(bad)?;
    if !real.starts_with(root.canonicalize()?) {
        return Err(format!("{}: leads out of the folder", path.display()).into());
    }
    Ok(fs::metadata(real).map_err(bad)?)
}

/// What is at `path`, that may be a link.
fn entry(path: &Path) -> Result<fs::Metadata, Failure> {
    Ok(fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?)
}

/// Where a link leads, as it is written in it.
fn leads(path: &Path) -> Result<PathBuf, Failure> {
    let leads = fs::read_link(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // Those of whole folders have the name that the kernel uses.
    let text = leads.to_string_lossy();
    let plain = text
        .strip_prefix(r"\\?\")
        .or_else(|| text.strip_prefix(r"\??\"));
    Ok(plain.map_or_else(|| leads.clone(), PathBuf::from))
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
    fn files_go_out_of_an_image_and_into_another() {
        let root = std::env::temp_dir().join(format!("silobox-taken-{}", std::process::id()));
        for folder in ["image/src/sub", "out", "new/old"] {
            fs::create_dir_all(root.join(folder)).unwrap();
        }
        fs::write(root.join("image/src/a.txt"), "a").unwrap();
        fs::write(root.join("image/src/sub/b.txt"), "b").unwrap();
        let target = root.join("new/app").to_str().unwrap().to_owned();
        let run = |plan: &Plan, name: &str| {
            fs::write(root.join(name), serde_json::to_vec(plan).unwrap()).unwrap();
            place(&root.join(name)).unwrap();
        };
        let gather = |source: &str, target: &str| Plan {
            from: root.join("image"),
            gather: Some(Gather {
                sources: vec![source.into()],
                target: target.into(),
                to: root.join("out"),
            }),
            ..Plan::default()
        };
        run(&gather("src", &target), "first");
        let mut plan = taken_out(&root.join("out"), &target).unwrap();
        assert!(taken_out(&root.join("out"), root.join("new/ap").to_str().unwrap()).is_err());
        plan.from = root.join("out");
        run(&plan, "second");
        assert_eq!(
            fs::read_to_string(root.join("new/app/sub/b.txt")).unwrap(),
            "b"
        );

        // One file, to a folder that is there.
        fs::remove_dir_all(root.join("out")).unwrap();
        fs::create_dir(root.join("out")).unwrap();
        let old = root.join("new/old").to_str().unwrap().to_owned();
        run(&gather("src/a.txt", &old), "first");
        let mut plan = taken_out(&root.join("out"), &old).unwrap();
        plan.from = root.join("out");
        run(&plan, "second");
        assert_eq!(fs::read_to_string(root.join("new/old/a.txt")).unwrap(), "a");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn archives_do_not_go_out_of_their_folder() {
        let root = std::env::temp_dir().join(format!("silobox-unpack-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let archive = |name: &str| {
            let mut tar = tar::Builder::new(Vec::new());
            let mut head = tar::Header::new_ustar();
            // The library does not let such names in.
            head.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
            head.set_size(2);
            head.set_mtime(86400);
            head.set_cksum();
            tar.append(&head, &b"hi"[..]).unwrap();
            tar.into_inner().unwrap()
        };
        let mut links = Vec::new();
        unpack(&archive("/sub/a")[..], &root.join("in"), &mut links).unwrap();
        let info = fs::metadata(root.join("in/sub/a")).unwrap();
        assert_eq!(
            info.modified().unwrap(),
            UNIX_EPOCH + Duration::from_secs(86400)
        );
        for bad in ["../a", "x/../../a"] {
            assert!(unpack(&archive(bad)[..], &root.join("in"), &mut links).is_err());
        }
        if cfg!(windows) {
            assert!(unpack(&archive("a:b")[..], &root.join("in"), &mut links).is_err());
        }
        assert!(!root.join("a").exists());
        fs::remove_dir_all(root).unwrap();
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
        for folder in &mut made.folders {
            *folder = out.join(folder.strip_prefix(own(r"C:\")).unwrap());
        }
        for file in &mut made.files {
            file.to = out.join(file.to.strip_prefix(own(r"C:\")).unwrap());
        }
        fs::write(root.join("plan"), serde_json::to_vec(&made).unwrap()).unwrap();
        place(&root.join("plan")).unwrap();
        assert!(out.join("app/sub/b.txt").is_file());
        fs::remove_dir_all(&root).unwrap();
    }
}
