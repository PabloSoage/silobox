//! `silobox update`: looks for a newer version, and puts it in the place of this one.

use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use silobox_oci::{Asset, Release, Releases, seal, version};

use crate::Failure;
use crate::arguments::{Options, UsageError};
use crate::home::Home;
use crate::print_line;

const REPOSITORY: &str = "PabloSoage/silobox";
const OWN: &str = env!("CARGO_PKG_VERSION");
/// What a version can have for this computer. The first one is always there.
const PROGRAMS: [&str; 8] = [
    "silobox",
    "silobox-gui",
    "silobox-guest",
    "silobox-arm",
    "silobox-x86",
    crate::debug::PROGRAM,
    crate::machine::FILES[0],
    crate::machine::FILES[1],
];
/// The most that a program can be.
const MOST: u64 = 1 << 30;
/// With this in the environment, `--daily` does not look.
const OFF: &str = "SILOBOX_NO_UPDATE_CHECK";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// What there is, as `--format json` tells it.
#[derive(Debug, Default, Serialize, Deserialize)]
struct News {
    current: String,
    /// The newest one, if it is newer than this.
    latest: Option<String>,
    /// What all of them that are newer bring.
    notes: String,
    page: String,
    /// Whether `silobox update` can put it here.
    can_install: bool,
}

pub fn update(arguments: &[String]) -> Result<(), Failure> {
    let known = ["--check", "--pre", "--daily", "--clean"];
    let options = Options::parse(arguments, &known, &["--format"])?;
    options.names(0..=0)?;
    let json = match options.value("--format") {
        None => false,
        Some("json") => true,
        Some(other) => return Err(UsageError(format!("--format {other}: only json")).into()),
    };
    if options.has("--clean") {
        return clean(&own_path()?);
    }
    if options.has("--daily") {
        // For the window, which does it by itself.
        let news = daily()?;
        print_line(&serde_json::to_string(&news)?);
        return Ok(());
    }
    let releases = Releases::new(REPOSITORY);
    // Who has one that is to be tried wants to know of the others.
    let is_tried = version(OWN).is_some_and(|v| !v.1);
    let all = releases.list(options.has("--pre") || is_tried)?;
    let newer = newer(&all, OWN);
    let news = tell(&newer);
    if options.has("--check") {
        match (json, &news.latest) {
            (true, _) => print_line(&serde_json::to_string(&news)?),
            (_, None) => print_line(&format!("silobox {OWN} is the newest one")),
            (_, Some(latest)) => {
                print_line(&format!("silobox {latest} is out, and this is {OWN}"));
                print_line(&format!("\n{}\n\n{}", news.notes, news.page));
                if news.can_install {
                    print_line("\nsilobox update puts it here");
                }
            }
        }
        return Ok(());
    }
    let Some(&last) = newer.first() else {
        print_line(&format!("silobox {OWN} is the newest one"));
        return Ok(());
    };
    let Some(asset) = asset(last) else {
        return Err(format!(
            "{} has nothing that can be put here for this computer; see {}",
            last.tag, last.html_url
        )
        .into());
    };
    let own = own_path()?;
    nobody_runs()?;
    clean(&own)?;
    let work = Work::new(&own)?;
    let package = work.0.join("package");
    let signatures = signatures(&releases, last, asset)?;
    fetch(&releases, asset, &package)?;
    // What has come has the hash that GitHub tells, and this is about that hash.
    if let Some(signatures) = signatures {
        let digest = asset.digest.as_deref().unwrap_or_default();
        let digest = digest.strip_prefix("sha256:").unwrap_or_default();
        seal::check(&asset.name, digest, &signatures)?;
    }
    let new = unpack(&package, &work.0)?;
    let wanted = last.tag.strip_prefix('v').unwrap_or(&last.tag);
    let is_it = |program: &Path| says(program).is_some_and(|v| v == wanted);
    replace(&own, &new, is_it)?;
    print_line(&format!("silobox {OWN} is now {wanted}"));
    drop(work);
    // This one cannot be deleted while it runs in Windows.
    if clean(&own).is_err() || old_of(&own).exists() {
        let mut cleaner = Command::new(&own);
        cleaner.args(["update", "--clean"]).stdin(Stdio::null());
        let _ = cleaner.stdout(Stdio::null()).stderr(Stdio::null()).spawn();
    }
    Ok(())
}

/// Those that are newer than `own`, the last one first.
fn newer<'a>(all: &'a [Release], own: &str) -> Vec<&'a Release> {
    let own = version(own);
    all.iter().filter(|r| version(&r.tag) > own).collect()
}

fn tell(newer: &[&Release]) -> News {
    let mut news = News {
        current: OWN.into(),
        ..News::default()
    };
    if let Some(last) = newer.first() {
        news.latest = Some(last.tag.strip_prefix('v').unwrap_or(&last.tag).to_owned());
        news.page.clone_from(&last.html_url);
        news.can_install = asset(last).is_some();
    }
    let note = |r: &&Release| {
        let body = r.body.as_deref().unwrap_or_default().trim();
        match newer.len() {
            1 => body.to_owned(),
            _ => format!("## {}\n\n{body}", r.tag),
        }
    };
    let notes = newer.iter().map(note).collect::<Vec<_>>().join("\n\n");
    // Nothing that moves a terminal.
    let is_text = |c: &char| *c == '\n' || !c.is_control();
    news.notes = notes.trim().chars().filter(is_text).collect();
    news
}

/// The file of a version that is for this computer. In Android there is none: its applications
/// are only changed by Android.
fn asset(release: &Release) -> Option<&Asset> {
    let end = match std::env::consts::OS {
        "windows" => "windows.zip",
        "macos" => "macos.tar.gz",
        "linux" => "linux.tar.gz",
        _ => return None,
    };
    let name = format!("silobox-{}-{}-{end}", release.tag, std::env::consts::ARCH);
    release.assets.iter().find(|a| a.name == name)
}

/// What there is, asked only once each day.
fn daily() -> Result<News, Failure> {
    let nothing = News {
        current: OWN.into(),
        ..News::default()
    };
    if std::env::var_os(OFF).is_some_and(|v| !v.is_empty()) {
        return Ok(nothing);
    }
    let file = Home::linux()?.folder("update.json");
    let is_new = |file: &Path| -> io::Result<bool> {
        let age = SystemTime::now().duration_since(fs::metadata(file)?.modified()?);
        Ok(age.is_ok_and(|a| a < DAY))
    };
    if is_new(&file).unwrap_or(false)
        && let Ok(text) = fs::read(&file)
        && let Ok(news) = serde_json::from_slice::<News>(&text)
        && news.current == OWN
    {
        return Ok(news);
    }
    let all = Releases::new(REPOSITORY).list(version(OWN).is_some_and(|v| !v.1));
    // Without network it is not a mistake, and it does not insist.
    let news = all.map_or(nothing, |all| tell(&newer(&all, OWN)));
    let _ = fs::write(&file, serde_json::to_vec(&news)?);
    Ok(news)
}

fn own_path() -> Result<PathBuf, Failure> {
    // Where it is for real, and not a link to it.
    Ok(std::env::current_exe()?.canonicalize()?)
}

/// Those that run go on with this version, and start programs with the one that there is.
fn nobody_runs() -> Result<(), Failure> {
    let mut all = Vec::new();
    for home in Home::all()? {
        let records = home.records()?;
        let running = records.iter().filter(|r| home.is_running(r));
        all.extend(running.map(|r| r.name.clone().unwrap_or_else(|| r.id.clone())));
    }
    match all.is_empty() {
        true => Ok(()),
        false => Err(format!(
            "these containers are running; stop them first: {}",
            all.join(", ")
        )
        .into()),
    }
}

/// A folder beside the program, which goes away with this. What is there can be moved to its place
/// at once.
struct Work(PathBuf);

impl Work {
    fn new(own: &Path) -> Result<Self, Failure> {
        let folder = own.with_file_name(format!(".silobox-update-{}", std::process::id()));
        fs::create_dir(&folder).map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => {
                let place = own.parent().unwrap_or(own).display();
                format!("{place} cannot be changed by this user: run it as an administrator")
            }
            _ => format!("{}: {e}", folder.display()),
        })?;
        Ok(Self(folder))
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What is signed of a package, if the versions of silobox are.
fn signatures(
    releases: &Releases,
    release: &Release,
    asset: &Asset,
) -> Result<Option<String>, Failure> {
    if !seal::is_needed() {
        return Ok(None);
    }
    let name = format!("{}{}", asset.name, seal::END);
    let found = release.assets.iter().find(|a| a.name == name);
    let found = found.filter(|a| a.size <= seal::MOST);
    let found =
        found.ok_or_else(|| format!("{} is not signed, so it is not put here", asset.name))?;
    let mut text = Vec::new();
    releases.fetch(found, &mut text, |_| {})?;
    Ok(Some(String::from_utf8(text)?))
}

fn fetch(releases: &Releases, asset: &Asset, to: &Path) -> Result<(), Failure> {
    let mut file = File::create_new(to)?;
    let shows = io::stderr().is_terminal();
    let mut last = u64::MAX;
    let done = releases.fetch(asset, &mut file, |done| {
        let part = done * 100 / asset.size.max(1);
        if shows && part != last {
            last = part;
            eprint!("\rsilobox: downloading {} {part} %", asset.name);
        }
    });
    if shows {
        eprintln!();
    }
    done?;
    Ok(file.sync_all()?)
}

fn name_of(program: &str) -> String {
    if program == crate::debug::PROGRAM || crate::machine::FILES.contains(&program) {
        // They run in the containers, or in their machines.
        return program.to_owned();
    }
    format!("{program}{}", std::env::consts::EXE_SUFFIX)
}

/// Takes the programs out of a package. Gives which they are, and where they have been left.
fn unpack(package: &Path, to: &Path) -> Result<Vec<(&'static str, PathBuf)>, Failure> {
    let mut all = Vec::new();
    // They are in only one folder. Only these names count, whatever else there is.
    let which = |path: &str| {
        let (_, name) = path.split_once(['/', '\\'])?;
        PROGRAMS.into_iter().find(|p| name_of(p) == name)
    };
    let mut leave = |program: &'static str, from: &mut dyn Read| -> io::Result<()> {
        let path = to.join(name_of(program));
        let mut file = File::create_new(&path)?;
        if io::copy(&mut from.take(MOST), &mut file)? == MOST {
            return Err(io::Error::other(format!("{program} is too large")));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
        file.sync_all()?;
        all.push((program, path));
        Ok(())
    };
    let mut file = File::open(package)?;
    let mut start = [0; 2];
    file.read_exact(&mut start)?;
    file.rewind()?;
    if start == *b"PK" {
        for entry in zip(&mut file)? {
            if let Some(program) = which(&entry.name) {
                leave(program, &mut *entry.open(&mut file)?)?;
            }
        }
    } else {
        let mut archive = tar::Archive::new(crate::unzip::open(file)?);
        for entry in archive.entries()? {
            let mut entry = entry?;
            let path = entry.path()?.to_string_lossy().into_owned();
            if let Some(program) = which(&path)
                && entry.header().entry_type().is_file()
            {
                leave(program, &mut entry)?;
            }
        }
    }
    if !all.iter().any(|(program, _)| *program == PROGRAMS[0]) {
        return Err("what was published has no silobox".into());
    }
    Ok(all)
}

/// A file of a zip.
struct Entry {
    name: String,
    /// How it is compressed: 0 for nothing, and 8 for what `flate2` reads.
    method: u16,
    size: u64,
    start: u64,
}

fn number(bytes: &[u8], at: usize, size: usize) -> io::Result<u64> {
    let part = bytes
        .get(at..at + size)
        .ok_or(io::ErrorKind::UnexpectedEof)?;
    Ok(part.iter().rev().fold(0, |all, b| all << 8 | u64::from(*b)))
}

/// The files that a zip says that it has. Those of more than 4 GB are not known here.
fn zip(file: &mut File) -> io::Result<Vec<Entry>> {
    const END: &[u8] = b"PK\x05\x06";
    const FILE: &[u8] = b"PK\x01\x02";
    let wrong = || io::Error::other("what was published is not a good zip");
    // The list is at the end, and what says where, after it, with a text of at most 64 KB.
    let size = file.seek(SeekFrom::End(0))?;
    file.seek(SeekFrom::Start(size.saturating_sub((64 << 10) + 22)))?;
    let mut end = Vec::new();
    file.read_to_end(&mut end)?;
    let at = end.windows(4).rposition(|w| w == END).ok_or_else(wrong)?;
    let (count, whole) = (number(&end, at + 10, 2)?, number(&end, at + 12, 4)?);
    file.seek(SeekFrom::Start(number(&end, at + 16, 4)?))?;
    let mut list = Vec::new();
    file.take(whole).read_to_end(&mut list)?;
    let mut rest = list.as_slice();
    let mut all = Vec::new();
    for _ in 0..count {
        if !rest.starts_with(FILE) {
            return Err(wrong());
        }
        let length = |at| number(rest, at, 2).map(|n| n as usize);
        let (name, more, note) = (length(28)?, length(30)?, length(32)?);
        let text = rest.get(46..46 + name).ok_or_else(wrong)?;
        all.push(Entry {
            name: String::from_utf8_lossy(text).into_owned(),
            method: number(rest, 10, 2)? as u16,
            size: number(rest, 20, 4)?,
            start: number(rest, 42, 4)?,
        });
        rest = rest.get(46 + name + more + note..).ok_or_else(wrong)?;
    }
    Ok(all)
}

impl Entry {
    fn open<'a>(&self, file: &'a mut File) -> io::Result<Box<dyn Read + 'a>> {
        let mut head = [0; 30];
        file.seek(SeekFrom::Start(self.start))?;
        file.read_exact(&mut head)?;
        let skip = number(&head, 26, 2)? + number(&head, 28, 2)?;
        file.seek(SeekFrom::Current(skip as i64))?;
        let bytes = file.take(self.size);
        match self.method {
            0 => Ok(Box::new(bytes)),
            8 => Ok(Box::new(flate2::read::DeflateDecoder::new(bytes))),
            other => Err(io::Error::other(format!(
                "{}: compressed as {other}",
                self.name
            ))),
        }
    }
}

/// The version that a program says that it is.
fn says(program: &Path) -> Option<String> {
    let done = Command::new(program)
        .arg("version")
        .stdin(Stdio::null())
        .output();
    let text = String::from_utf8(done.ok()?.stdout).ok()?;
    Some(text.trim().strip_prefix("silobox ")?.to_owned())
}

/// Where the program that there was waits for the new one to be good.
fn old_of(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".old");
    path.with_file_name(name)
}

/// Puts the new programs in the place of those that there are, or leaves all as it was.
fn replace(
    own: &Path,
    new: &[(&'static str, PathBuf)],
    is_good: impl Fn(&Path) -> bool,
) -> Result<(), Failure> {
    let place = |program: &str| match program == PROGRAMS[0] {
        // It may have another name.
        true => own.to_owned(),
        false => own.with_file_name(name_of(program)),
    };
    let first = new.iter().find(|(program, _)| *program == PROGRAMS[0]);
    if !first.is_some_and(|(_, path)| is_good(path)) {
        return Err("the new version does not run in this computer; nothing has changed".into());
    }
    // The window is only for who had it. The others are parts of silobox.
    let new = new
        .iter()
        .filter(|(p, _)| *p != PROGRAMS[1] || place(p).exists());
    let mut done = Vec::new();
    let change = || -> io::Result<()> {
        for (program, from) in new {
            let to = place(program);
            let had = to.exists();
            if had {
                fs::rename(&to, old_of(&to))?;
            }
            done.push((to.clone(), had));
            fs::rename(from, &to)?;
        }
        Ok(())
    };
    let changed = change();
    if changed.is_ok() && is_good(own) {
        return Ok(());
    }
    for (path, had) in done.iter().rev() {
        let back = match had {
            true => fs::rename(old_of(path), path),
            false => fs::remove_file(path),
        };
        if let Err(error) = back {
            let old = old_of(path);
            eprintln!(
                "silobox: {}: {error}; the old one is {}",
                path.display(),
                old.display()
            );
        }
    }
    Err(match changed {
        Ok(()) => "the new version does not run where this one is; it is as it was".into(),
        Err(error) => format!("the new version could not be put here: {error}").into(),
    })
}

/// Deletes what is left of the version that there was.
fn clean(own: &Path) -> Result<(), Failure> {
    const PATIENCE: usize = 50;
    let others = PROGRAMS[1..].iter().map(|p| own.with_file_name(name_of(p)));
    for path in others.chain([own.to_owned()]) {
        let old = old_of(&path);
        for left in (0..PATIENCE).rev() {
            match fs::remove_file(&old) {
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied && left > 0 => {
                    // It is still running.
                    std::thread::sleep(Duration::from_millis(20));
                }
                _ => break,
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn release(tag: &str, body: &str) -> Release {
        let asset = |end: &str| Asset {
            name: format!("silobox-{tag}-{end}"),
            ..Asset::default()
        };
        let all = [
            "x86_64-windows.zip",
            "aarch64-macos.tar.gz",
            "x86_64-linux.tar.gz",
        ];
        Release {
            tag: tag.into(),
            body: Some(body.into()),
            html_url: format!("https://github.com/{tag}"),
            assets: all
                .into_iter()
                .chain(["aarch64-linux.tar.gz"])
                .map(asset)
                .collect(),
            ..Release::default()
        }
    }

    #[test]
    fn all_that_is_newer_is_told() {
        let all = [
            release("v9.1.0", "three\x1b[2J"),
            release("v9.0.0", "two"),
            release("v0.0.1", "one"),
        ];
        let found = newer(&all, "0.1.0");
        let news = tell(&found);
        assert_eq!(news.latest.as_deref(), Some("9.1.0"));
        assert_eq!(news.notes, "## v9.1.0\n\nthree[2J\n\n## v9.0.0\n\ntwo");
        assert!(news.can_install);
        assert_eq!(tell(&newer(&all, "9.0.0")).notes, "three[2J");
        assert!(tell(&newer(&all, "9.1.0")).latest.is_none());
    }

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("silobox-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(path.join("new")).unwrap();
            Self(path)
        }

        fn write(&self, name: &str, text: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, text).unwrap();
            path
        }

        fn read(&self, program: &str) -> Option<String> {
            fs::read_to_string(self.0.join(name_of(program))).ok()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn new_ones(folder: &Folder) -> Vec<(&'static str, PathBuf)> {
        let one = |p: &'static str| (p, folder.write(&format!("new/{p}"), "new"));
        PROGRAMS.map(one).into()
    }

    #[test]
    fn the_new_one_goes_in_the_place_of_the_old_one() {
        let folder = Folder::new("replace");
        let own = folder.write(&name_of("silobox"), "old");
        folder.write(&name_of("silobox-guest"), "old");
        replace(&own, &new_ones(&folder), |_| true).unwrap();
        for program in ["silobox", "silobox-guest", "silobox-arm"] {
            assert_eq!(folder.read(program).as_deref(), Some("new"), "{program}");
        }
        assert_eq!(folder.read("silobox-gui"), None);
        assert!(old_of(&own).exists());
        clean(&own).unwrap();
        assert!(!old_of(&own).exists());
    }

    #[test]
    fn one_that_does_not_run_changes_nothing() {
        let folder = Folder::new("back");
        let own = folder.write(&name_of("silobox"), "old");
        folder.write(&name_of("silobox-guest"), "old");
        assert!(replace(&own, &new_ones(&folder), |_| false).is_err());
        // It runs where it was unpacked, and not in its place.
        assert!(replace(&own, &new_ones(&folder), |p| p != own).is_err());
        for program in ["silobox", "silobox-guest"] {
            assert_eq!(folder.read(program).as_deref(), Some("old"), "{program}");
        }
        assert_eq!(folder.read("silobox-arm"), None);
        assert!(!old_of(&own).exists());
    }

    #[test]
    fn only_the_programs_come_out_of_a_package() {
        let folder = Folder::new("unpack");
        let names = ["README.md", &name_of("silobox"), "more/silobox"];
        let mut archive = tar::Builder::new(Vec::new());
        for name in names {
            let mut header = tar::Header::new_gnu();
            header.set_size(4);
            header.set_mode(0o644);
            archive
                .append_data(&mut header, format!("silobox-v1/{name}"), &b"text"[..])
                .unwrap();
        }
        let package = folder.0.join("package");
        fs::write(&package, archive.into_inner().unwrap()).unwrap();
        let to = folder.0.join("new");
        let all = unpack(&package, &to).unwrap();
        assert_eq!(all, [("silobox", to.join(name_of("silobox")))]);
        assert_eq!(fs::read(&all[0].1).unwrap(), b"text");
    }

    /// A zip with one file, stored or compressed.
    fn zip_with(name: &str, text: &[u8], compressed: bool) -> Vec<u8> {
        let bytes = if compressed {
            let mut to =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
            to.write_all(text).unwrap();
            to.finish().unwrap()
        } else {
            text.to_vec()
        };
        let method = if compressed { 8_u16 } else { 0 };
        let mut all = b"PK\x03\x04".to_vec();
        all.extend([0; 22]);
        all.extend((name.len() as u16).to_le_bytes());
        all.extend([0; 2]);
        all.extend(name.as_bytes());
        all.extend(&bytes);
        let list = all.len() as u32;
        let mut entry = vec![0; 46];
        entry[..4].copy_from_slice(b"PK\x01\x02");
        entry[10..12].copy_from_slice(&method.to_le_bytes());
        entry[20..24].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        entry[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
        entry.extend(name.as_bytes());
        all.extend(&entry);
        all.extend(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        all.extend((entry.len() as u32).to_le_bytes());
        all.extend(list.to_le_bytes());
        all.extend([0; 2]);
        all
    }

    #[test]
    fn a_zip_is_read() {
        let text = b"the program ".repeat(1000);
        for compressed in [false, true] {
            let folder = Folder::new(&format!("zip-{compressed}"));
            let name = format!("silobox-v1/{}", name_of("silobox"));
            let whole = zip_with(&name, &text, compressed);
            let package = folder.0.join("package");
            fs::write(&package, &whole).unwrap();
            let all = unpack(&package, &folder.0.join("new")).unwrap();
            assert_eq!(fs::read(&all[0].1).unwrap(), text);
            // Cut in any place, it is a mistake and nothing worse.
            // What follows is only how long a text is that there is not.
            for size in (2..whole.len() - 2).step_by(whole.len() / 50) {
                fs::write(&package, &whole[..size]).unwrap();
                assert!(zip(&mut File::open(&package).unwrap()).is_err(), "{size}");
            }
        }
    }
}
