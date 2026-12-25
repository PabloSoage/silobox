//! Turns what a container changed into a layer of an image: the inverse of [`crate::import`].
//!
//! Windows writes the changes to a directory in the format `ImportLayer` reads, with the
//! deleted files listed in `tombstones.txt`. From there they go to a tar with the Windows
//! metadata in PAX records, as every other tool writes them.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use tar::EntryType;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, GetFileInformationByHandle,
};

use crate::backup::{
    BACKUP_ALTERNATE_DATA, BACKUP_DATA, BACKUP_EA_DATA, BACKUP_REPARSE_DATA, BACKUP_SECURITY_DATA,
    BACKUP_SPARSE_BLOCK, decode_attributes, decode_reparse,
};
use crate::win::{Error, last_error, verbatim};

/// Writes the layer exported to `staging` as a tar. Directories of the root called as in
/// `skip` are left out: the places where folders were shared.
pub(crate) fn write_tar(staging: &Path, skip: &[&str], out: impl Write) -> Result<(), Error> {
    let root = verbatim(staging);
    let mut tar = tar::Builder::new(out);
    let mut seen = HashMap::new();
    let times = FileTimes::of(&File::open(root.join(r"Hives\System_Delta"))?)?;
    for top in ["Files", "Hives"] {
        // These two get the time of the registry because their own is that of the export.
        let header = Metadata {
            attributes: FILE_ATTRIBUTE_DIRECTORY,
            times,
            ..Metadata::default()
        };
        header.append(&mut tar, top, 0, io::empty())?;
        let mut pending = vec![top.to_owned()];
        while let Some(directory) = pending.pop() {
            let mut names = Vec::new();
            for entry in fs::read_dir(root.join(directory.replace('/', r"\")))? {
                let entry = entry?;
                let name = entry.file_name().into_string().map_err(|name| {
                    Error::Layer(format!("{directory}/{}: not Unicode", name.display()))
                })?;
                names.push((name, entry.file_type()?.is_dir()));
            }
            // The same changes must always give the same layer.
            names.sort();
            for (name, is_directory) in names {
                if name.ends_with(".$wcidirs$")
                    || (directory == "Files"
                        && is_directory
                        && (name.eq_ignore_ascii_case("$Recycle.Bin")
                            || skip.iter().any(|s| name.eq_ignore_ascii_case(s))))
                {
                    continue;
                }
                let path = format!("{directory}/{name}");
                append(&mut tar, &root, &path, is_directory, &mut seen)?;
                if is_directory {
                    pending.push(path);
                }
            }
        }
    }
    let deleted = fs::read_to_string(root.join("tombstones.txt"))?;
    let mut lines = deleted.trim_start_matches('\u{feff}').lines();
    if lines.next() != Some("Version 1.0") {
        return Err(Error::Answer(
            "a list of deleted files unlike any known".into(),
        ));
    }
    for line in lines {
        let path = format!("Files{}", line.replace('\\', "/"));
        if let Some((directory, name)) = path.rsplit_once('/') {
            let mut header = tar::Header::new_ustar();
            header.set_mode(0o644);
            header.set_size(0);
            append_named(
                &mut tar,
                header,
                Vec::new(),
                &format!("{directory}/.wh.{name}"),
                None,
                io::empty(),
            )?;
        }
    }
    tar.finish()?;
    Ok(())
}

/// What has happened to a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// It was not there.
    New,
    /// It was there, with something else in it.
    Changed,
    /// It is not there any more.
    Gone,
}

/// Lists the files of the layer exported to `staging`, which goes over `parents`.
pub(crate) fn list_changes(
    staging: &Path,
    parents: &[PathBuf],
) -> Result<Vec<(Change, String)>, Error> {
    let root = verbatim(staging);
    let files = root.join("Files");
    let parents: Vec<_> = parents.iter().map(|p| verbatim(p).join("Files")).collect();
    let mut all = Vec::new();
    let mut pending = vec![String::new()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(files.join(&directory))? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".$wcidirs$") {
                continue;
            }
            let path = match directory.as_str() {
                "" => name,
                above => format!(r"{above}\{name}"),
            };
            let was_there = parents
                .iter()
                .any(|p| p.join(&path).symlink_metadata().is_ok());
            if entry.file_type()?.is_dir() {
                pending.push(path.clone());
            }
            let change = if was_there {
                Change::Changed
            } else {
                Change::New
            };
            all.push((change, path));
        }
    }
    let deleted = fs::read_to_string(root.join("tombstones.txt"))?;
    let gone = deleted.lines().skip(1);
    all.extend(gone.map(|path| (Change::Gone, path.trim_start_matches('\\').to_owned())));
    all.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(all)
}

/// Adds one file or directory. `seen` knows the first name of the files that have several.
fn append(
    tar: &mut tar::Builder<impl Write>,
    root: &Path,
    path: &str,
    is_directory: bool,
    seen: &mut HashMap<(u32, u64), String>,
) -> Result<(), Error> {
    let mut on_disk = root.join(path.replace('/', r"\")).into_os_string();
    let in_files = path.starts_with("Files/");
    if in_files && is_directory {
        on_disk.push(".$wcidirs$");
    }
    if !in_files {
        // Files of the registry, as they are.
        let file = File::open(&on_disk)?;
        let info = file.metadata()?;
        let mut times = FileTimes::of(&file)?;
        // These are of the export too.
        times.creation = times.modified;
        times.access = times.modified;
        let metadata = Metadata {
            attributes: info.file_attributes(),
            times,
            ..Metadata::default()
        };
        return metadata.append(tar, path, info.len(), file);
    }

    let mut file = File::open(&on_disk)?;
    let identity = identity(&file)?;
    if !is_directory && identity.links > 1 {
        if let Some(first) = seen.get(&identity.number) {
            let mut header = tar::Header::new_ustar();
            header.set_mode(0o644);
            header.set_size(0);
            header.set_entry_type(EntryType::Link);
            return append_named(tar, header, Vec::new(), path, Some(first), io::empty());
        }
        seen.insert(identity.number, path.into());
    }
    let mut metadata = Metadata {
        times: FileTimes::of(&file)?,
        attributes: u32::from_le_bytes(read_array(&mut file)?),
        ..Metadata::default()
    };
    let streams = streams(&mut file)?;
    let mut size = 0;
    for stream in &streams {
        let small = |file: &mut File| -> Result<Vec<u8>, Error> {
            file.seek(SeekFrom::Start(stream.start))?;
            let mut data = Vec::new();
            file.take(stream.size).read_to_end(&mut data)?;
            Ok(data)
        };
        match stream.id {
            BACKUP_DATA => size = size.max(stream.size),
            BACKUP_SPARSE_BLOCK => size = size.max(stream.offset + stream.size),
            BACKUP_SECURITY_DATA => metadata.security = small(&mut file)?,
            BACKUP_EA_DATA => metadata.extended = decode_attributes(&small(&mut file)?)?,
            BACKUP_REPARSE_DATA => metadata.link = Some(decode_reparse(&small(&mut file)?)?),
            _ => {}
        }
    }
    let contents = Contents {
        pieces: streams
            .iter()
            .filter(|s| matches!(s.id, BACKUP_DATA | BACKUP_SPARSE_BLOCK) && s.size > 0)
            .map(|s| (s.offset, s.start, s.size))
            .collect(),
        position: 0,
        size,
        file: file.try_clone()?,
    };
    let size = if is_directory || metadata.link.is_some() {
        0
    } else {
        size
    };
    metadata.append(tar, path, size, contents.take(size))?;
    for stream in &streams {
        if stream.id == BACKUP_ALTERNATE_DATA {
            let name = stream.name.strip_suffix(":$DATA").unwrap_or(&stream.name);
            file.seek(SeekFrom::Start(stream.start))?;
            let plain = Metadata {
                times: metadata.times,
                plain: true,
                ..Metadata::default()
            };
            let data = (&mut file).take(stream.size);
            plain.append(tar, &format!("{path}{name}"), stream.size, data)?;
        }
    }
    Ok(())
}

struct Identity {
    links: u32,
    number: (u32, u64),
}

fn identity(file: &File) -> Result<Identity, Error> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open and `info` is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(last_error("GetFileInformationByHandle"));
    }
    let index = u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow);
    Ok(Identity {
        links: info.nNumberOfLinks,
        number: (info.dwVolumeSerialNumber, index),
    })
}

/// 100 ns intervals from 1601.
#[derive(Debug, Clone, Copy, Default)]
struct FileTimes {
    creation: u64,
    access: u64,
    modified: u64,
}

impl FileTimes {
    fn of(file: &File) -> io::Result<Self> {
        let info = file.metadata()?;
        Ok(Self {
            creation: info.creation_time(),
            access: info.last_access_time(),
            modified: info.last_write_time(),
        })
    }
}

/// The value of a PAX time: seconds from 1970.
fn pax_time(time: u64) -> String {
    const EPOCH: i64 = 11_644_473_600 * 10_000_000;
    let ticks = i64::try_from(time).unwrap_or(EPOCH) - EPOCH;
    // Nothing in a layer needs to be older than 1970.
    let ticks = ticks.max(0);
    format!("{}.{:07}", ticks / 10_000_000, ticks % 10_000_000)
}

/// What a tar entry says besides its contents.
#[derive(Default)]
struct Metadata {
    attributes: u32,
    times: FileTimes,
    security: Vec<u8>,
    extended: Vec<(String, Vec<u8>)>,
    /// Where it leads, and whether it is a mount point.
    link: Option<(String, bool)>,
    /// Without attributes: it is a stream of the entry before.
    plain: bool,
}

impl Metadata {
    fn append(
        &self,
        tar: &mut tar::Builder<impl Write>,
        path: &str,
        size: u64,
        contents: impl Read,
    ) -> Result<(), Error> {
        let mut header = tar::Header::new_ustar();
        header.set_size(size);
        let directory = self.attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        header.set_mode(if directory { 0o755 } else { 0o644 });
        header.set_entry_type(match (&self.link, directory) {
            (Some(_), _) => EntryType::Symlink,
            (None, true) => EntryType::Directory,
            (None, false) => EntryType::Regular,
        });
        let modified = pax_time(self.times.modified);
        let seconds = modified.split('.').next().and_then(|s| s.parse().ok());
        header.set_mtime(seconds.unwrap_or(0));
        let mut records = vec![
            ("mtime".to_owned(), modified),
            ("atime".into(), pax_time(self.times.access)),
        ];
        if !self.plain {
            records.push((
                "LIBARCHIVE.creationtime".into(),
                pax_time(self.times.creation),
            ));
            records.push(("MSWINDOWS.fileattr".into(), self.attributes.to_string()));
        }
        if !self.security.is_empty() {
            records.push(("MSWINDOWS.rawsd".into(), BASE64.encode(&self.security)));
        }
        for (name, value) in &self.extended {
            records.push((format!("MSWINDOWS.xattr.{name}"), BASE64.encode(value)));
        }
        let target = self.link.as_ref().map(|(target, mount_point)| {
            if *mount_point {
                records.push(("MSWINDOWS.mountpoint".into(), "1".into()));
            }
            target.replace('\\', "/")
        });
        append_named(tar, header, records, path, target.as_deref(), contents)
    }
}

/// Adds an entry, with its names in PAX records when the header has no room for them.
fn append_named(
    tar: &mut tar::Builder<impl Write>,
    mut header: tar::Header,
    mut records: Vec<(String, String)>,
    path: &str,
    link: Option<&str>,
    contents: impl Read,
) -> Result<(), Error> {
    let mut put = |key: &str, value: &str, field: &mut [u8]| {
        if value.len() > field.len() || !value.is_ascii() {
            records.push((key.into(), value.into()));
        }
        for (to, from) in field.iter_mut().zip(value.bytes()) {
            *to = if from.is_ascii() { from } else { b'_' };
        }
    };
    let fields = header.as_old_mut();
    put("path", path, &mut fields.name);
    if let Some(link) = link {
        put("linkpath", link, &mut fields.linkname);
    }
    if !records.is_empty() {
        tar.append_pax_extensions(records.iter().map(|(k, v)| (k.as_str(), v.as_bytes())))?;
    }
    header.set_cksum();
    tar.append(&header, contents)?;
    Ok(())
}

/// One backup stream of a file.
struct Stream {
    id: u32,
    name: String,
    /// Where its contents go in the file it describes; only in sparse blocks.
    offset: u64,
    /// Where its contents are in the exported file.
    start: u64,
    size: u64,
}

/// Lists the streams, from the current position to the end.
fn streams(file: &mut File) -> Result<Vec<Stream>, Error> {
    let end = file.metadata()?.len();
    let mut out = Vec::new();
    let mut position = file.stream_position()?;
    while position < end {
        let [id, _attributes] = [read_array(file)?, read_array(file)?].map(u32::from_le_bytes);
        let mut size = u64::from_le_bytes(read_array(file)?);
        let mut name = vec![0; u32::from_le_bytes(read_array(file)?) as usize % (1 << 17)];
        file.read_exact(&mut name)?;
        let units: Vec<_> = name
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .collect();
        let mut start = position + 20 + name.len() as u64;
        let mut offset = 0;
        if id == BACKUP_SPARSE_BLOCK {
            offset = u64::from_le_bytes(read_array(file)?);
            start += 8;
            size = size.checked_sub(8).ok_or_else(broken)?;
        }
        position = start
            .checked_add(size)
            .filter(|&p| p <= end)
            .ok_or_else(broken)?;
        file.seek(SeekFrom::Start(position))?;
        out.push(Stream {
            id,
            name: String::from_utf16_lossy(&units),
            offset,
            start,
            size,
        });
    }
    Ok(out)
}

fn broken() -> Error {
    Error::Layer("an exported file that makes no sense".into())
}

fn read_array<const N: usize>(file: &mut File) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// The contents of a file, with zeros where a sparse one has nothing.
struct Contents {
    file: File,
    /// Offset in the contents, offset in `file`, and size, in order.
    pieces: Vec<(u64, u64, u64)>,
    position: u64,
    size: u64,
}

impl Read for Contents {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = self.size - self.position;
        let next = self
            .pieces
            .iter()
            .find(|(offset, _, size)| offset + size > self.position);
        let n = match next {
            Some((offset, start, size)) if *offset <= self.position => {
                let into = self.position - offset;
                self.file.seek(SeekFrom::Start(start + into))?;
                (&self.file).take(size - into).read(buffer)?
            }
            hole => {
                let end = hole.map_or(left, |(offset, _, _)| offset - self.position);
                let n = usize::try_from(end).map_or(buffer.len(), |end| end.min(buffer.len()));
                buffer[..n].fill(0);
                n
            }
        };
        self.position += n as u64;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(id: u32, name: &str, offset: Option<u64>, data: &[u8]) -> Vec<u8> {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut out = id.to_le_bytes().to_vec();
        out.extend([0; 4]);
        let size = data.len() as u64 + offset.map_or(0, |_| 8);
        out.extend(size.to_le_bytes());
        out.extend((name.len() as u32).to_le_bytes());
        out.extend(name);
        out.extend(offset.iter().flat_map(|o| o.to_le_bytes()));
        out.extend(data);
        out
    }

    #[test]
    fn an_exported_layer_becomes_a_tar() {
        let root = std::env::temp_dir().join(format!("silobox-export-{}", std::process::id()));
        fs::create_dir_all(root.join(r"Files\dir")).unwrap();
        fs::create_dir_all(root.join(r"Files\skipped")).unwrap();
        fs::create_dir_all(root.join("Hives")).unwrap();
        fs::write(root.join(r"Hives\System_Delta"), b"hive").unwrap();
        fs::write(root.join(r"Files\dir.$wcidirs$"), 16u32.to_le_bytes()).unwrap();
        fs::write(
            root.join("tombstones.txt"),
            "\u{feff}Version 1.0\r\n\\dir\\gone\r\n",
        )
        .unwrap();
        let long = "n".repeat(120);
        let mut file = 32u32.to_le_bytes().to_vec();
        file.extend(stream(BACKUP_SECURITY_DATA, "", None, b"who"));
        file.extend(stream(BACKUP_DATA, "", None, b""));
        file.extend(stream(BACKUP_SPARSE_BLOCK, "", Some(2), b"ab"));
        file.extend(stream(BACKUP_SPARSE_BLOCK, "", Some(6), b""));
        file.extend(stream(BACKUP_ALTERNATE_DATA, ":more:$DATA", None, b"xyz"));
        let first = root.join(r"Files\dir").join(&long);
        fs::write(&first, file).unwrap();
        fs::hard_link(&first, root.join(r"Files\dir\zlink")).unwrap();

        let mut tar = Vec::new();
        write_tar(&root, &["SKIPPED"], &mut tar).unwrap();
        fs::remove_dir_all(&root).unwrap();

        let mut found = Vec::new();
        for entry in tar::Archive::new(&tar[..]).entries().unwrap() {
            let mut entry = entry.unwrap();
            let name = String::from_utf8(entry.path_bytes().into()).unwrap();
            let link = entry
                .link_name_bytes()
                .map(|l| String::from_utf8(l.into()).unwrap());
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            found.push((name, entry.header().entry_type(), link, data));
        }
        let long = format!("Files/dir/{long}");
        let regular =
            |name: &str, data: &[u8]| (name.into(), EntryType::Regular, None, data.into());
        let directory = |name: &str| (name.into(), EntryType::Directory, None, Vec::new());
        assert_eq!(
            found,
            [
                directory("Files"),
                directory("Files/dir"),
                regular(&long, b"\0\0ab\0\0"),
                regular(&format!("{long}:more"), b"xyz"),
                (
                    "Files/dir/zlink".into(),
                    EntryType::Link,
                    Some(long.clone()),
                    Vec::new()
                ),
                directory("Hives"),
                regular("Hives/System_Delta", b"hive"),
                regular("Files/dir/.wh.gone", b""),
            ]
        );
    }

    #[test]
    fn times_go_back_to_what_they_were() {
        assert_eq!(pax_time(116_444_736_011_234_567), "1.1234567");
        assert_eq!(pax_time(0), "0.0000000");
    }
}
