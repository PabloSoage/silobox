//! Unpacks the layers of a Windows image.
//!
//! A layer is a tar whose entries carry the Windows metadata in PAX records. Files are under
//! `Files/` and changes to the registry under `Hives/`; `UtilityVM/` is a small system for
//! Hyper-V isolation, which silobox does not use and leaves out.
//!
//! The base layer is restored as it is. The others are first written to a staging directory
//! in the format `ImportLayer` reads: every file holds its attributes and backup streams, and
//! those of the directory `x` are in a file `x.$wcidirs$` beside it.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError, mpsc};
use std::thread;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use tar::EntryType;
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, CreateHardLinkW, DELETE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_READ, FileBasicInfo, FileDispositionInfoEx, OPEN_EXISTING,
    SetFileInformationByHandle, WRITE_DAC, WRITE_OWNER,
};

use crate::backup::BackupWriter;
use crate::storage::{Parents, import_layer};
use crate::types::Error;
use crate::win::{check, last_error, verbatim, wide};

const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
const WRITE_EVERYTHING: u32 =
    GENERIC_READ | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY;
/// Prefix of the entries that say that a file of a lower layer is gone.
const WHITEOUT: &str = ".wh.";
/// Files up to this size wait in memory for a thread to write them; larger ones are written
/// as they are read.
const IN_MEMORY: u64 = 2 << 20;
/// How many files may be waiting.
const QUEUE: usize = 128;

windows_link::link!("vmcompute.dll" "system" fn ProcessBaseImage(path: *const u16) -> i32);

/// Unpacks the uncompressed tar `source` into the new directory `target`, and has Windows
/// prepare it for containers. `parents` are the layers under it, nearest first; none for a
/// base layer. Needs [`crate::enable_layer_privileges`].
pub fn import(source: impl Read, target: &Path, parents: &[PathBuf]) -> Result<(), Error> {
    if parents.is_empty() {
        import_base(source, target)
    } else {
        Staged::unpack(source, target)?.finish(parents)
    }
}

/// [`import`] for a base layer.
fn import_base(source: impl Read, target: &Path) -> Result<(), Error> {
    fs::create_dir(target)?;
    let root = verbatim(target);
    let rest = unpack(source, &root, true)?;
    rest.link(|path, existing| hard_link(&root.join(existing), &root.join(path)))?;
    rest.restore_times(&root)?;
    // SAFETY: the path is NUL-terminated.
    let code = unsafe { ProcessBaseImage(wide(target).as_ptr()) };
    check("ProcessBaseImage", code)
}

/// A layer that goes on others, unpacked but not yet joined to them. This part does not need
/// them, so it can be done while they are still being unpacked.
pub struct Staged {
    target: PathBuf,
    staging: PathBuf,
    rest: Rest,
}

impl Staged {
    /// Unpacks the uncompressed tar `source`, for the layer `target`.
    pub fn unpack(source: impl Read, target: &Path) -> Result<Self, Error> {
        let staging = target.with_extension("staging");
        match fs::remove_dir_all(&staging) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => fs::create_dir(&staging)?,
        }
        let rest = unpack(source, &verbatim(&staging), false)?;
        Ok(Self {
            target: target.into(),
            staging,
            rest,
        })
    }

    /// Makes the layer, over `parents`, nearest first.
    pub fn finish(self, parents: &[PathBuf]) -> Result<(), Error> {
        let Self {
            target,
            staging,
            rest,
        } = self;
        fs::create_dir(&target)?;
        import_layer(&target, &staging, &Parents::new(parents)?)?;
        let root = verbatim(&target);
        thread::scope(|scope| {
            // Thousands of files that nobody needs any more.
            let deleted = scope.spawn(|| fs::remove_dir_all(verbatim(&staging)));
            in_parallel(&rest.removed, |path| remove(&root, path))?;
            rest.link(|path, existing| {
                // The file is in this layer, or else in the nearest one that has it.
                let own = rest.added.contains(&folded(existing));
                let from = std::iter::once(root.clone())
                    .filter(|_| own)
                    .chain(parents.iter().filter(|_| !own).map(|p| verbatim(p)))
                    .find(|layer| fs::symlink_metadata(layer.join(existing)).is_ok())
                    .ok_or_else(|| {
                        Error::Layer(format!("{}: a link to nothing", path.display()))
                    })?;
                no_links_on_the_way(&from, existing)?;
                remove(&root, path)?;
                hard_link(&from.join(existing), &root.join(path))
            })?;
            rest.restore_times(&root)?;
            Ok(join(deleted)?)
        })
    }
}

/// How many threads write files. Opening and closing them takes most of the time.
fn writers() -> usize {
    // More than these get in each other's way.
    const MOST: usize = 8;
    thread::available_parallelism().map_or(1, |n| n.get().min(MOST))
}

/// Calls `f` with every item, from several threads. Fails with the first error.
fn in_parallel<T: Sync>(
    items: &[T],
    f: impl Fn(&T) -> Result<(), Error> + Sync,
) -> Result<(), Error> {
    let next = AtomicUsize::new(0);
    let work = || {
        while let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
            if let Err(e) = f(item) {
                // Nobody takes more.
                next.store(items.len(), Ordering::Relaxed);
                return Err(e);
            }
        }
        Ok(())
    };
    thread::scope(|scope| {
        let threads: Vec<_> = (0..writers().min(items.len()))
            .map(|_| scope.spawn(work))
            .collect();
        threads.into_iter().try_for_each(join)
    })
}

fn join<T>(thread: thread::ScopedJoinHandle<'_, T>) -> T {
    thread
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// What is left to do once the files of a layer are in place. Paths are relative.
#[derive(Default)]
struct Rest {
    directories: Vec<(PathBuf, FILE_BASIC_INFO)>,
    removed: Vec<PathBuf>,
    /// The new name, and the existing one.
    hard_links: Vec<(PathBuf, PathBuf)>,
    /// Everything the layer brings, folded.
    added: HashSet<PathBuf>,
}

impl Rest {
    /// Creating files changed the times of the directories around them.
    fn restore_times(&self, root: &Path) -> Result<(), Error> {
        in_parallel(&self.directories, |(path, info)| {
            no_links_on_the_way(root, path)?;
            let directory = open(&root.join(path), WRITE_EVERYTHING, OPEN_EXISTING)?;
            set_basic_info(&directory, info)
        })
    }

    /// Calls `f` with the new and the existing name of every hard link.
    fn link(&self, f: impl Fn(&Path, &Path) -> Result<(), Error> + Sync) -> Result<(), Error> {
        let new: HashSet<_> = self
            .hard_links
            .iter()
            .map(|(path, _)| folded(path))
            .collect();
        // One to another link has to wait for it.
        let (later, now): (Vec<_>, Vec<_>) = self
            .hard_links
            .iter()
            .partition(|(_, existing)| new.contains(&folded(existing)));
        in_parallel(&now, |(path, existing)| f(path, existing))?;
        later
            .into_iter()
            .try_for_each(|(path, existing)| f(path, existing))
    }
}

/// What a file is made of, apart from its attributes and times.
enum Part {
    Security(Vec<u8>),
    Attributes(Vec<(String, Vec<u8>)>),
    Reparse { target: String, mount_point: bool },
    Data(Vec<u8>),
    Alternate { name: String, data: Vec<u8> },
}

/// How a file is to be written.
#[derive(Clone, Copy, PartialEq)]
enum Form {
    /// As it will be.
    Final,
    /// The same, except for its permissions.
    Plain,
    /// As `ImportLayer` reads it.
    Streams,
}

/// A file or directory whose contents are in memory, for any thread to write.
struct Job {
    name: String,
    path: PathBuf,
    form: Form,
    info: FILE_BASIC_INFO,
    parts: Vec<Part>,
    /// Bytes of contents in `parts`.
    size: u64,
}

impl Job {
    /// Creates the file and writes what there is so far.
    fn write(self) -> Result<BackupWriter, Error> {
        let directory = self.info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        let mut writer = match self.form {
            Form::Final => {
                let disposition = if directory { OPEN_EXISTING } else { CREATE_NEW };
                let file = open(&self.path, WRITE_EVERYTHING, disposition)?;
                set_basic_info(&file, &self.info)?;
                BackupWriter::restore(file, true)
            }
            Form::Plain | Form::Streams => {
                let file = open(&self.path, GENERIC_READ | GENERIC_WRITE, CREATE_NEW)?;
                let times = FILE_BASIC_INFO {
                    FileAttributes: 0,
                    ..self.info
                };
                set_basic_info(&file, &times)?;
                if self.form == Form::Plain {
                    BackupWriter::restore(file, false)
                } else {
                    BackupWriter::raw(file, self.info.FileAttributes)
                        .map_err(|e| failed(&self.name, e))?
                }
            }
        };
        for part in self.parts {
            match part {
                Part::Security(descriptor) => writer.security(&descriptor),
                Part::Attributes(list) => writer.extended_attributes(&list),
                Part::Reparse {
                    target,
                    mount_point,
                } => writer.reparse_point(&target, mount_point),
                Part::Data(data) => writer.data(data.len() as u64, &mut &data[..]),
                Part::Alternate { name, data } => {
                    writer.alternate(&name, data.len() as u64, &mut &data[..])
                }
            }
            .map_err(|e| failed(&self.name, e))?;
        }
        Ok(writer)
    }
}

/// The entry being read. Its alternate streams are separate entries that come right after it.
enum Current {
    /// All in memory.
    Waiting(Job),
    /// Too large for that, and being written.
    Open(String, BackupWriter),
}

impl Current {
    fn name(&self) -> &str {
        match self {
            Self::Waiting(job) => &job.name,
            Self::Open(name, _) => name,
        }
    }

    /// Adds contents: those of the file, or of its stream `alternate`.
    fn add(
        self,
        alternate: Option<&str>,
        size: u64,
        source: &mut impl Read,
    ) -> Result<Self, Error> {
        let (name, mut writer) = match self {
            Self::Waiting(mut job) if job.size.saturating_add(size) <= IN_MEMORY => {
                let mut data = Vec::with_capacity(size as usize);
                source.take(size).read_to_end(&mut data)?;
                if data.len() as u64 != size {
                    return Err(Error::Layer(format!("{}: cut short", job.name)));
                }
                job.size += size;
                job.parts.push(match alternate {
                    None => Part::Data(data),
                    Some(name) => Part::Alternate {
                        name: name.into(),
                        data,
                    },
                });
                return Ok(Self::Waiting(job));
            }
            Self::Waiting(job) => (job.name.clone(), job.write()?),
            Self::Open(name, writer) => (name, writer),
        };
        match alternate {
            None => writer.data(size, source),
            Some(stream) => writer.alternate(stream, size, source),
        }
        .map_err(|e| failed(&name, e))?;
        Ok(Self::Open(name, writer))
    }
}

/// Writes the files of a layer under `root`: as they will be for the base layer, or in the
/// format for `ImportLayer`. This thread reads and makes the directories, and others write.
fn unpack(source: impl Read, root: &Path, base: bool) -> Result<Rest, Error> {
    let (sender, receiver) = mpsc::sync_channel::<Job>(QUEUE);
    let receiver = Mutex::new(receiver);
    let broken = AtomicBool::new(false);
    let work = || {
        let mut result = Ok(());
        loop {
            let job = receiver
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .recv();
            let Ok(job) = job else {
                return result;
            };
            // After an error the rest is thrown away, so that the reader never waits.
            if result.is_ok() && !broken.load(Ordering::Relaxed) {
                let name = job.name.clone();
                result = job
                    .write()
                    .and_then(|w| w.finish().map_err(|e| failed(&name, e)));
                if result.is_err() {
                    broken.store(true, Ordering::Relaxed);
                }
            }
        }
    };
    thread::scope(|scope| {
        let threads: Vec<_> = (0..writers()).map(|_| scope.spawn(work)).collect();
        let rest = read(source, root, base, |job| {
            // It cannot fail while the receiver lives.
            let _ = sender.send(job);
            !broken.load(Ordering::Relaxed)
        });
        drop(sender);
        threads.into_iter().try_for_each(join)?;
        rest
    })
}

/// Reads the entries of a layer and hands the files to `write`, which says whether to go on.
fn read(
    source: impl Read,
    root: &Path,
    base: bool,
    write: impl Fn(Job) -> bool,
) -> Result<Rest, Error> {
    let mut archive = tar::Archive::new(source);
    let mut rest = Rest::default();
    let mut links = Links::default();
    let mut linked_directories = Vec::new();
    let mut current: Option<Current> = None;
    let finish = |current: &mut Option<Current>| match current.take() {
        Some(Current::Open(name, writer)) => writer.finish().map_err(|e| failed(&name, e)),
        Some(Current::Waiting(job)) => write(job)
            .then_some(())
            .ok_or_else(|| Error::Layer("another file could not be written".into())),
        None => Ok(()),
    };

    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = text(&entry.path_bytes())?;
        let name = name.trim_end_matches('/').to_owned();
        let kind = entry.header().entry_type();
        if name == "UtilityVM" || name.starts_with("UtilityVM/") {
            finish(&mut current)?;
            continue;
        }
        let size = entry.size();
        if let Some(owner) = &current
            && let Some(stream) = name.strip_prefix(owner.name())
            && stream.starts_with(':')
        {
            current = current
                .take()
                .map(|owner| owner.add(Some(stream), size, &mut entry))
                .transpose()?;
            continue;
        }
        finish(&mut current)?;

        if let Some(removed) = whiteout(&name) {
            if base || !name.starts_with("Files/") {
                return Err(Error::Layer(format!("{name}: nothing to remove")));
            }
            rest.removed.push(links.check(&removed)?);
            continue;
        }
        let relative = links.check(&name)?;
        rest.added.insert(folded(&relative));
        let mut path = root.join(&relative);
        if kind == EntryType::Link {
            // Made at the end, when what they lead to is sure to be there.
            let existing = links.check(&link_target(&entry, &name)?)?;
            if !base && !(relative.starts_with("Files") && existing.starts_with("Files")) {
                return Err(Error::Layer(format!("{name}: a link outside Files")));
            }
            rest.hard_links.push((relative, existing));
            continue;
        }

        let records = records(&mut entry)?;
        let info = basic_info(&records, entry.header().mtime()?, kind)?;
        let directory = info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        if directory {
            if !base && kind == EntryType::Symlink {
                // Created at the end, so that nothing is ever written through it.
                linked_directories.push(path.clone());
            } else {
                fs::create_dir(&path).map_err(|e| failed(&name, e))?;
            }
            rest.directories.push((relative.clone(), info));
        }
        let form = if base {
            Form::Final
        } else {
            if directory {
                let mut metadata = path.into_os_string();
                metadata.push(".$wcidirs$");
                path = metadata.into();
            }
            if relative.starts_with("Hives") && !directory {
                Form::Plain
            } else {
                Form::Streams
            }
        };

        let mut parts = Vec::new();
        if let Some(descriptor) = records.get("MSWINDOWS.rawsd") {
            parts.push(Part::Security(decode(descriptor)?));
        }
        let attributes = records
            .iter()
            .filter_map(|(key, value)| Some((key.strip_prefix("MSWINDOWS.xattr.")?, value)))
            .map(|(key, value)| Ok((key.to_owned(), decode(value)?)))
            .collect::<Result<Vec<_>, Error>>()?;
        if !attributes.is_empty() {
            parts.push(Part::Attributes(attributes));
        }
        let contents = match kind {
            EntryType::Symlink => {
                parts.push(Part::Reparse {
                    target: link_target(&entry, &name)?.replace('/', r"\"),
                    mount_point: records.contains_key("MSWINDOWS.mountpoint"),
                });
                links.add(&relative);
                false
            }
            EntryType::Regular | EntryType::Continuous => true,
            EntryType::Directory => false,
            other => return Err(Error::Layer(format!("{name}: entry of kind {other:?}"))),
        };
        let job = Current::Waiting(Job {
            name,
            path,
            form,
            info,
            parts,
            size: 0,
        });
        current = Some(if contents {
            job.add(None, size, &mut entry)?
        } else {
            job
        });
    }
    finish(&mut current)?;
    for path in linked_directories {
        fs::create_dir(path)?;
    }
    Ok(rest)
}

fn failed(name: &str, source: io::Error) -> Error {
    Error::Windows {
        call: format!("write {name}"),
        source,
    }
}

fn link_target(entry: &tar::Entry<'_, impl Read>, name: &str) -> Result<String, Error> {
    let target = entry
        .link_name_bytes()
        .ok_or_else(|| Error::Layer(format!("{name}: a link to nothing")))?;
    text(&target)
}

/// The name of the file that a whiteout entry removes. It is not checked yet.
fn whiteout(name: &str) -> Option<String> {
    let (directory, file) = name.rsplit_once('/').unwrap_or(("", name));
    let removed = file.strip_prefix(WHITEOUT)?;
    Some(format!("{directory}/{removed}"))
}

/// Fails if a directory between `root` and the file `path` is a link. Lower layers are not
/// known to [`Links`], and what they left behind could lead out of the layer.
fn no_links_on_the_way(root: &Path, path: &Path) -> Result<(), Error> {
    for directory in path.ancestors().skip(1) {
        match fs::symlink_metadata(root.join(directory)) {
            Ok(m) if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                return Err(Error::Layer(format!(
                    "{}: goes through a link",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Removes a file, link or empty directory, if it is there.
fn remove(root: &Path, path: &Path) -> Result<(), Error> {
    no_links_on_the_way(root, path)?;
    let path = root.join(path);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    let file = open(&path, DELETE, OPEN_EXISTING)?;
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    // SAFETY: the handle is open, and the pointer and size describe `info`.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            std::ptr::from_ref(&info).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error(format!("remove {}", path.display())));
    }
    Ok(())
}

fn hard_link(existing: &Path, path: &Path) -> Result<(), Error> {
    // SAFETY: both paths are NUL-terminated.
    let ok = unsafe { CreateHardLinkW(wide(path).as_ptr(), wide(existing).as_ptr(), null()) };
    if ok == 0 {
        return Err(last_error(format!("link {}", path.display())));
    }
    Ok(())
}
/// Remembers the links a layer creates, so that a later entry cannot be written through one
/// to somewhere outside the layer.
#[derive(Default)]
struct Links(HashSet<PathBuf>);

impl Links {
    /// The entry's path, once known to stay inside the layer.
    fn check(&self, name: &str) -> Result<PathBuf, Error> {
        let refuse = || Error::Layer(format!("{name}: not a path inside the layer"));
        // In a Windows path a colon names a stream or a drive, and a backslash separates.
        if name.is_empty() || name.contains(['\\', ':', '\0']) {
            return Err(refuse());
        }
        let mut path = PathBuf::new();
        for component in Path::new(name).components() {
            match component {
                Component::Normal(part) => path.push(part),
                Component::CurDir => {}
                _ => return Err(refuse()),
            }
        }
        let linked = |path: &Path| self.0.contains(&folded(path));
        if path.as_os_str().is_empty()
            || (!self.0.is_empty() && path.ancestors().skip(1).any(linked))
        {
            return Err(refuse());
        }
        Ok(path)
    }

    fn add(&mut self, path: &Path) {
        self.0.insert(folded(path));
    }
}

fn folded(path: &Path) -> PathBuf {
    path.to_string_lossy().to_lowercase().into()
}

fn text(bytes: &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes.into()).map_err(|_| Error::Layer("a name that is not UTF-8".to_owned()))
}

fn decode(value: &str) -> Result<Vec<u8>, Error> {
    BASE64
        .decode(value)
        .map_err(|e| Error::Layer(format!("bad metadata: {e}")))
}

fn records(entry: &mut tar::Entry<'_, impl Read>) -> Result<HashMap<String, String>, Error> {
    let mut out = HashMap::new();
    if let Some(extensions) = entry.pax_extensions()? {
        for extension in extensions {
            let extension = extension?;
            out.insert(text(extension.key_bytes())?, text(extension.value_bytes())?);
        }
    }
    Ok(out)
}

/// 100 ns intervals from 1601 for a PAX time: seconds from 1970 with an optional fraction.
fn file_time(value: &str) -> Option<i64> {
    const EPOCH: i64 = 11_644_473_600;
    let (seconds, fraction) = value.split_once('.').unwrap_or((value, ""));
    let negative = seconds.starts_with('-');
    if !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ticks: i64 = format!("{fraction:0<7.7}").parse().ok()?;
    seconds
        .parse::<i64>()
        .ok()?
        .checked_add(EPOCH)?
        .checked_mul(10_000_000)?
        .checked_add(if negative { -ticks } else { ticks })
}

fn basic_info(
    records: &HashMap<String, String>,
    header_time: u64,
    kind: EntryType,
) -> Result<FILE_BASIC_INFO, Error> {
    let time = |key: &str| match records.get(key) {
        Some(value) => file_time(value)
            .map(Some)
            .ok_or_else(|| Error::Layer(format!("bad time: {value}"))),
        None => Ok(None),
    };
    let modified = match time("mtime")? {
        Some(t) => t,
        None => file_time(&header_time.to_string()).unwrap_or(0),
    };
    let attributes = match records.get("MSWINDOWS.fileattr") {
        Some(value) => value
            .parse()
            .map_err(|_| Error::Layer(format!("bad attributes: {value}")))?,
        None if kind == EntryType::Directory => FILE_ATTRIBUTE_DIRECTORY,
        None => 0,
    };
    Ok(FILE_BASIC_INFO {
        CreationTime: time("LIBARCHIVE.creationtime")?.unwrap_or(modified),
        LastAccessTime: time("atime")?.unwrap_or(modified),
        LastWriteTime: modified,
        ChangeTime: time("ctime")?.unwrap_or(modified),
        FileAttributes: attributes,
    })
}

fn open(path: &Path, access: u32, disposition: u32) -> Result<File, Error> {
    // SAFETY: the path is NUL-terminated; the other pointers may be null.
    let handle = unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            access,
            FILE_SHARE_READ,
            null(),
            disposition,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(last_error(format!("open {}", path.display())));
    }
    // SAFETY: the handle was just opened and has no other owner.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn set_basic_info(file: &File, info: &FILE_BASIC_INFO) -> Result<(), Error> {
    // SAFETY: the handle is open, and the pointer and size describe `info`.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileBasicInfo,
            std::ptr::from_ref(info).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error("set file times and attributes"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_cannot_leave_the_layer() {
        let mut links = Links::default();
        assert_eq!(
            links.check("Files/Windows").unwrap(),
            Path::new("Files").join("Windows")
        );
        for bad in [
            "../x",
            "Files/../../x",
            "/x",
            "C:/x",
            r"a\..\..\x",
            "a:b",
            "",
        ] {
            assert!(links.check(bad).is_err(), "{bad:?}");
        }
        links.add(Path::new("Files/Link"));
        assert!(links.check("Files/Link").is_ok());
        assert!(links.check("files/LINK/x").is_err());
    }

    #[test]
    fn whiteouts_name_what_they_remove() {
        assert_eq!(whiteout("Files/a/.wh.b").unwrap(), "Files/a/b");
        assert_eq!(whiteout("Files/a/b.wh."), None);
        // The dots that follow the prefix must not turn into a way up.
        let up = whiteout("Files/.wh...").unwrap();
        assert!(Links::default().check(&up).is_err());
    }

    /// A layer with a directory, a file in it, a whiteout and a hard link.
    fn sample() -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        let mut add = |name: &str, kind, data: &[u8], to: Option<&str>| {
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(kind);
            header.set_size(data.len() as u64);
            header.set_mtime(1);
            if let Some(to) = to {
                header.set_link_name(to).unwrap();
            }
            tar.append_data(&mut header, name, data).unwrap();
        };
        add("Files", EntryType::Directory, b"", None);
        add("Files/a", EntryType::Regular, b"hello", None);
        add("Files/.wh.gone", EntryType::Regular, b"", None);
        add("Files/b", EntryType::Link, b"", Some("Files/a"));
        add("UtilityVM/x", EntryType::Regular, b"", None);
        tar.into_inner().unwrap()
    }

    #[test]
    fn upper_layers_are_staged_as_backup_streams() {
        let root = std::env::temp_dir().join(format!("silobox-layer-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let rest = unpack(&sample()[..], &verbatim(&root), false).unwrap();
        let files = Path::new("Files");
        assert_eq!(rest.removed, [files.join("gone")]);
        assert_eq!(rest.hard_links, [(files.join("b"), files.join("a"))]);
        // Attributes, stream header, contents.
        let file = fs::read(root.join("Files/a")).unwrap();
        assert_eq!(file.len(), 4 + 20 + 5);
        assert!(file.ends_with(b"hello"));
        let directory = fs::read(root.join("Files.$wcidirs$")).unwrap();
        assert_eq!(directory, FILE_ATTRIBUTE_DIRECTORY.to_le_bytes());
        assert!(!root.join("UtilityVM").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn removing_does_not_follow_links() {
        let root = std::env::temp_dir().join(format!("silobox-remove-{}", std::process::id()));
        fs::create_dir_all(root.join("real")).unwrap();
        File::create(root.join("real/x")).unwrap();
        remove(&root, Path::new("missing/x")).unwrap();
        remove(&root, Path::new("real/x")).unwrap();
        assert!(!root.join("real/x").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn times_keep_their_fraction() {
        assert_eq!(file_time("0"), Some(116_444_736_000_000_000));
        assert_eq!(file_time("1.5"), Some(116_444_736_015_000_000));
        assert_eq!(file_time("1.123456789"), Some(116_444_736_011_234_567));
        assert_eq!(file_time("-1.5"), Some(116_444_735_985_000_000));
        assert_eq!(file_time("1.x"), None);
    }
}
