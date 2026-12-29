//! `cp`: files from this computer to a container and back. If the container is running, its `tar`
//! does its half, as only its programs see its volumes. If not, or if it has none, the files are
//! looked for in its layers. One of a Windows image is started for this, without its program: what
//! a link in it means can only be known inside.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use silobox_engine_linux::{Image, ImageKind, Layer};

use crate::Failure;
use crate::arguments::UsageError;
use crate::attach::raw;
use crate::build_linux::Temporary;
use crate::container::new_id;
use crate::home::{Home, Os, lock_container};
use crate::linux;
use crate::more::Visit;
use crate::record::Record;

/// A path in a container.
struct Inside {
    home: Home,
    record: Record,
    os: Os,
    path: String,
    /// Whether what follows can be done by the programs of the container.
    runs: bool,
    /// Keeps it up, if it was not running.
    _visit: Option<Visit>,
}

/// Splits `NAME:PATH`. A letter alone is a disk of this computer.
fn split(text: &str) -> Option<(&str, &str)> {
    let (name, path) = text.split_once(':')?;
    (name.len() > 1 && !name.contains(['/', '\\'])).then_some((name, path))
}

/// The directory where something is, and its name there. What ends in `.` is all that a directory
/// has.
fn place(path: &str, separators: &[char]) -> (String, String) {
    let whole = path.trim_end_matches(separators);
    match whole.rfind(separators) {
        Some(i) if whole[i + 1..] == *"." => (whole[..=i].into(), ".".into()),
        Some(i) => (whole[..=i].into(), whole[i + 1..].into()),
        None => (path.into(), ".".into()),
    }
}

impl Inside {
    fn new(name: &str, path: &str) -> Result<Self, Failure> {
        let (home, record) = Home::having(name)?;
        let runs = home.is_running(&record);
        let visit = match home.os() {
            Os::Windows if !runs => Some(home.visit(&record)?),
            _ => None,
        };
        let runs = runs || visit.is_some();
        let path = match home.os() {
            // From the root, as Docker does.
            Os::Linux => format!("/{}", path.trim_start_matches('/')),
            Os::Windows => path.into(),
        };
        let mut inside = Self {
            os: home.os(),
            runs,
            home,
            record,
            path,
            _visit: visit,
        };
        // Some images have nothing but their program.
        inside.runs = runs && inside.has_tar()?;
        Ok(inside)
    }

    fn has_tar(&self) -> Result<bool, Failure> {
        let mut exec = match self.os {
            Os::Linux => self.exec(&["tar", "--help"])?,
            Os::Windows => return Ok(true),
        };
        exec.stdin(Stdio::null()).stdout(Stdio::null());
        Ok(exec.stderr(Stdio::null()).status()?.success())
    }

    /// Its files, for when its programs cannot be asked.
    fn files(&self, folder: &Temporary) -> Result<Image, Failure> {
        self.home.files(&self.record, folder)
    }

    fn separators(&self) -> &'static [char] {
        match self.os {
            Os::Linux => &['/'],
            Os::Windows => &['/', '\\'],
        }
    }

    fn exec(&self, command: &[&str]) -> Result<Command, Failure> {
        let mut exec = Command::new(std::env::current_exe()?);
        exec.args(["exec", "-i"]);
        // Whoever can write anywhere, as in Docker.
        let user = match self.os {
            Os::Linux => "0",
            Os::Windows => "ContainerAdministrator",
        };
        exec.args(["-u", user]);
        exec.arg(&self.record.id).args(command);
        Ok(exec)
    }

    fn is_directory(&self) -> Result<bool, Failure> {
        if !self.runs {
            let folder = Temporary::new(&self.home)?;
            let image = self.files(&folder)?;
            let real = image.find(&self.path).and_then(|at| image.at(&at));
            return Ok(matches!(real, Some((ImageKind::Directory, _))));
        }
        let line = format!("if exist \"{}\\\" (exit 0) else (exit 1)", self.path);
        let mut exec = match self.os {
            Os::Linux => self.exec(&["test", "-d", &self.path])?,
            Os::Windows => self.exec(&["cmd", "/c", &line])?,
        };
        Ok(exec.stdin(Stdio::null()).status()?.success())
    }
}

/// What the `tar` of the container says at the end.
fn check(status: ExitStatus) -> Result<(), Failure> {
    match status.code() {
        Some(0) => Ok(()),
        _ => Err("the tar of the container failed".into()),
    }
}

/// Copies from one to the other. One of them, `NAME:PATH`, is in a container, and `-` is a tar.
pub fn copy(from: &str, to: &str) -> Result<(), Failure> {
    match (split(from), split(to)) {
        (Some((name, path)), None) => take(&Inside::new(name, path)?, to),
        (None, Some((name, path))) => put(from, &Inside::new(name, path)?),
        _ => Err(UsageError("cp needs a path here and another one as NAME:PATH".into()).into()),
    }
}

fn put(from: &str, to: &Inside) -> Result<(), Failure> {
    let is_directory = to.is_directory()?;
    if from == "-" {
        if !is_directory {
            return Err(format!("{}: not a directory of the container", to.path).into());
        }
        if !to.runs {
            return add(to, &to.path, |out| {
                io::copy(&mut io::stdin(), out)?;
                Ok(())
            });
        }
        let status = to.exec(&["tar", "-xf", "-", "-C", &to.path])?.status()?;
        return check(status);
    }
    let what = fs::metadata(from).map_err(|e| format!("{from}: {e}"))?;
    let contents = Path::new(from).ends_with(".") || from.ends_with("/.") || from.ends_with(r"\.");
    let (directory, name) = if is_directory {
        let real = fs::canonicalize(from)?;
        let own = real.file_name().map(|n| n.to_string_lossy().into_owned());
        let name = own.filter(|_| !contents).unwrap_or_else(|| ".".into());
        (to.path.clone(), name)
    } else if to.path.ends_with(to.separators()) && what.is_file() {
        return Err(format!("{}: no such directory in the container", to.path).into());
    } else {
        place(&to.path, to.separators())
    };
    let send = |out: &mut dyn Write| send(out, Path::new(from), &name, what.is_dir());
    if !to.runs {
        return add(to, &directory, send);
    }
    let mut tar = to
        .exec(&["tar", "-xf", "-", "-C", &directory])?
        .stdin(Stdio::piped())
        .spawn()?;
    let mut input = tar.stdin.take().ok_or("no way to write")?;
    let sent = send(&mut input);
    drop(input);
    let status = tar.wait()?;
    // If it ended before time, that is the reason, and not that nobody was reading.
    check(status)?;
    sent
}

/// Puts a tar in the files of a container that does not run.
fn add(
    to: &Inside,
    directory: &str,
    write: impl FnOnce(&mut dyn Write) -> Result<(), Failure>,
) -> Result<(), Failure> {
    let path = to.home.container(&to.record.id);
    let name = to.record.title();
    let _lock = lock_container(&path)
        .map_err(|_| format!("{name} has no tar, and cannot be changed while it runs"))?;
    let folder = Temporary::new(&to.home)?;
    let tar = folder.0.join("tar");
    let mut out = File::create(&tar)?;
    write(&mut out)?;
    let (last, next) = linux::changes(&path);
    fs::create_dir_all(&path)?;
    let mut layers: Vec<_> = last.iter().cloned().collect();
    layers.extend_from_slice(&to.record.layers);
    let mut layer = Layer::new(Image::open(&layers)?, &folder.0.join("layer"))?;
    if let Some(last) = &last {
        layer.repeat(last)?;
    }
    layer.archive(directory, Some((0, 0)), File::open(&tar)?)?;
    layer.finish()?;
    Ok(fs::rename(folder.0.join("layer"), next)?)
}

fn send(input: &mut dyn Write, from: &Path, name: &str, is_directory: bool) -> Result<(), Failure> {
    let mut archive = tar::Builder::new(io::BufWriter::with_capacity(256 << 10, input));
    archive.follow_symlinks(false);
    if is_directory {
        archive.append_dir_all(name, from)?;
    } else {
        archive.append_file(name, &mut File::open(from)?)?;
    }
    archive.into_inner()?.flush()?;
    Ok(())
}

fn take(from: &Inside, to: &str) -> Result<(), Failure> {
    let (directory, name) = place(&from.path, from.separators());
    if name == ".." {
        return Err(format!("{}: say the name of the directory", from.path).into());
    }
    if to == "-" {
        if !from.runs {
            return read(from, &name, raw(false)?);
        }
        let mut tar = from.exec(&["tar", "-cf", "-", "-C", &directory, &name])?;
        return check(tar.stdin(Stdio::null()).status()?);
    }
    let to = Path::new(to);
    let target = if to.is_dir() && name != "." {
        to.join(&name)
    } else {
        to.to_owned()
    };
    let above = std::path::absolute(&target)?;
    let above = above.parent().filter(|p| p.is_dir());
    let above = above.ok_or_else(|| format!("{}: no such folder", to.display()))?;
    // Put together beside its place, so that nothing is left half done there.
    let partial = above.join(format!(".silobox-{}", new_id()));
    fs::create_dir(&partial)?;
    let received = || -> Result<(), Failure> {
        if !from.runs {
            let folder = Temporary::new(&from.home)?;
            let all = folder.0.join("tar");
            read(from, &name, File::create(&all)?)?;
            return receive(File::open(&all)?, &partial);
        }
        let mut tar = from.exec(&["tar", "-cf", "-", "-C", &directory, &name])?;
        let mut tar = tar.stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?;
        let received = receive(tar.stdout.take().ok_or("no way to read")?, &partial);
        check(tar.wait()?).and(received)
    };
    let result = received().and_then(|()| {
        let whole = if name == "." {
            partial.clone()
        } else {
            partial.join(&name)
        };
        // What the user has written may be a link, but not what an earlier copy brought.
        let follows = target == to;
        settle(&whole, &target, follows)
    });
    let _ = fs::remove_dir_all(&partial);
    result
}

/// Writes a tar with something of a container, without asking its programs.
fn read(from: &Inside, name: &str, to: File) -> Result<(), Failure> {
    let folder = Temporary::new(&from.home)?;
    let image = from.files(&folder)?;
    // Only a link at the end is copied as it is.
    let mut clean = from.path.as_str();
    while let Some(rest) = clean.strip_suffix('/').or(clean.strip_suffix("/.")) {
        clean = rest;
    }
    let (above, last) = clean.rsplit_once('/').unwrap_or_default();
    let real = image.find(above).map(|above| format!("{above}/{last}"));
    let real = real.as_deref().map(|r| r.trim_matches('/'));
    let real = real.filter(|r| r.is_empty() || image.at(r).is_some());
    let real = real.ok_or_else(|| format!("{}: not in the container", from.path))?;
    let name = if name == "." { "" } else { name };
    Ok(image.write_part(real, name, io::BufWriter::with_capacity(1 << 20, to))?)
}

/// Writes an archive in a folder, and nothing out of it.
pub fn receive(output: impl Read, to: &Path) -> Result<(), Failure> {
    let mut archive = tar::Archive::new(io::BufReader::with_capacity(256 << 10, output));
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path: PathBuf = entry.path()?.into_owned();
        let is_link = entry.header().entry_type().is_symlink();
        // This never writes out of the directory.
        match entry.unpack_in(to) {
            Ok(_) => {}
            // Windows only lets administrators make them.
            Err(_) if is_link => eprintln!("silobox: link left out: {}", path.display()),
            Err(e) => return Err(format!("{}: {e}", path.display()).into()),
        }
    }
    Ok(())
}

/// Moves something to its place. A directory joins the one that is there. A link to one is only
/// as good as it if it `follows`: it may be of the same container, and lead anywhere.
fn settle(from: &Path, to: &Path, follows: bool) -> Result<(), Failure> {
    let failed = |e: io::Error| format!("{}: {e}", to.display());
    let is_directory = |path: &Path| fs::symlink_metadata(path).is_ok_and(|m| m.is_dir());
    if is_directory(from) {
        if is_directory(to) || follows && to.is_dir() {
            for entry in fs::read_dir(from)? {
                let entry = entry?;
                settle(&entry.path(), &to.join(entry.file_name()), false)?;
            }
            return Ok(());
        }
        if fs::symlink_metadata(to).is_ok_and(|m| m.is_symlink()) {
            // In Windows those to directories are deleted as such.
            fs::remove_file(to)
                .or_else(|_| fs::remove_dir(to))
                .map_err(failed)?;
        }
    }
    Ok(fs::rename(from, to).map_err(failed)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disk_is_not_a_container() {
        assert_eq!(split("web:/etc"), Some(("web", "/etc")));
        assert_eq!(split(r"web:C:\x"), Some(("web", r"C:\x")));
        for here in [r"C:\x", "file", r".\a:b", "./a:b", "-"] {
            assert_eq!(split(here), None, "{here}");
        }
    }

    /// A container that sends a link, and later a directory with its name.
    #[cfg(unix)]
    #[test]
    fn a_copy_does_not_go_through_links_of_another() {
        use std::os::unix::fs::symlink;
        let top = std::env::temp_dir().join(format!("silobox-settle-{}", std::process::id()));
        for folder in ["new/x", "own", "to"] {
            fs::create_dir_all(top.join(folder)).unwrap();
        }
        fs::write(top.join("new/x/f"), "").unwrap();
        symlink("../own", top.join("to/x")).unwrap();
        settle(&top.join("new"), &top.join("to"), true).unwrap();
        assert!(!top.join("own/f").exists());
        assert!(top.join("to/x/f").is_file());

        // The user may write in a link of theirs.
        fs::create_dir(top.join("again")).unwrap();
        fs::write(top.join("again/g"), "").unwrap();
        symlink("own", top.join("mine")).unwrap();
        settle(&top.join("again"), &top.join("mine"), true).unwrap();
        assert!(top.join("own/g").is_file());
        fs::remove_dir_all(top).unwrap();
    }

    #[test]
    fn paths_have_a_directory_and_a_name() {
        for (path, directory, name) in [
            ("/etc/hosts", "/etc/", "hosts"),
            ("/etc/", "/", "etc"),
            ("/etc/.", "/etc/", "."),
            ("/", "/", "."),
        ] {
            assert_eq!(
                place(path, &['/']),
                (directory.into(), name.into()),
                "{path}"
            );
        }
    }
}
