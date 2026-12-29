//! Files of Windows, with what they need to be used as files of Linux: names that Windows does
//! not allow, links, and who may use them. All of it is kept where WSL has it, so both agree.
//!
//! The half of the supervisor that cannot open files [asks](crate::wire) the other to do it.

use std::fs::File;
use std::io::Error;
use std::os::windows::fs::FileExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use silobox_common::{Notes, is_known};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_DISPOSITION_DELETE,
    FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_POSIX_SEMANTICS,
    FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT,
    FILE_RENAME_IGNORE_READONLY_ATTRIBUTE, FILE_RENAME_POSIX_SEMANTICS,
    FILE_RENAME_REPLACE_IF_EXISTS, FILE_SYNCHRONOUS_IO_NONALERT, FileDispositionInformation,
    FileDispositionInformationEx, FileLinkInformation, FileRenameInformation,
    FileRenameInformationEx, NtCreateFile, NtFlushBuffersFileEx, NtQueryEaFile, NtSetEaFile,
    NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{HANDLE, RtlNtStatusToDosError, UNICODE_STRING};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
    FILE_CASE_SENSITIVE_INFO, FILE_FLAG_OVERLAPPED, FILE_FULL_DIR_INFO, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_ATTRIBUTES,
    FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_INFORMATION, FILE_READ_ATTRIBUTES, FILE_READ_EA,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_EA, FileBasicInfo,
    FileCaseSensitiveInfo, FileFullDirectoryInfo, FileFullDirectoryRestartInfo,
    GetFileInformationByHandle, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
    ReadDirectoryChangesW, SYNCHRONIZE, SetFileInformationByHandle, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};

use crate::errno::Errno;
use crate::wire::{self, Want};

/// `FLUSH_FLAGS_FILE_DATA_SYNC_ONLY`, which windows-sys does not have.
const FLUSH_FLAGS_FILE_DATA_SYNC_ONLY: u32 = 4;
/// All of the file, without telling the disk to write what it has in its own memory.
const FLUSH_FLAGS_NO_SYNC: u32 = 2;
const SET_REPARSE_POINT: u32 = 0x9_00a4;
const GET_REPARSE_POINT: u32 = 0x9_00a8;
/// The tag of the links that WSL makes.
const LINK: u32 = 0xa000_001d;
/// Those of the links of Windows, and of what is mounted in a directory.
const WINDOWS_LINKS: [u32; 2] = [0xa000_000c, 0xa000_0003];
/// The attributes with the owner, the group and the mode.
const NAMES: [&[u8; 6]; 3] = [b"$LXUID", b"$LXGID", b"$LXMOD"];
/// Who may use what Linux has never had: everybody, as nothing says who it belongs to.
const ANYONE: u32 = 0o777;

/// What is between the names of a path.
pub const SEPARATOR: char = '\\';
/// The same, as text.
pub const SEPARATOR_TEXT: &str = "\\";
/// What no name of a path has: here it would lead somewhere else.
pub const NEVER: [char; 3] = ['/', ':', '\0'];

/// Who owns something, and its mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Owner {
    pub user: u32,
    pub group: u32,
    pub mode: u32,
}

/// What something is.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum What {
    /// With its size.
    File(u64),
    Directory,
    /// Where it leads.
    Link(String),
}

/// Something in a directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub what: What,
    pub owner: Owner,
    /// When it was last written, as Windows counts it.
    pub written: i64,
    /// How many names it has, and what tells it from the other files of its disk.
    pub names: u32,
    pub index: u64,
    /// What it says besides.
    pub extra: Notes,
}

/// The time of Linux, in seconds and nanoseconds, of one of Windows.
pub fn time(written: i64) -> (i64, u32) {
    let ticks = written - 116_444_736_000_000_000;
    let nanoseconds = ticks.rem_euclid(10_000_000) * 100;
    (ticks.div_euclid(10_000_000), nanoseconds as u32)
}

/// The other way round.
pub fn ticks((seconds, nanoseconds): (i64, u32)) -> i64 {
    seconds
        .saturating_mul(10_000_000)
        .saturating_add(i64::from(nanoseconds / 100))
        .saturating_add(116_444_736_000_000_000)
        .max(1)
}

/// A name of Linux as Windows can have it: what it does not allow goes to a private part of
/// Unicode.
pub fn name_there(name: &str) -> String {
    let last = name.chars().count().saturating_sub(1);
    name.chars()
        .enumerate()
        .map(|(i, c)| match c {
            '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\x01'..='\x1f' => moved(c),
            // Windows can have them, but few of its programs could open them.
            '.' | ' ' if i == last => moved(c),
            c => c,
        })
        .collect()
}

fn moved(c: char) -> char {
    char::from_u32(0xf000 + c as u32).unwrap_or(c)
}

/// And the other way round.
pub fn name_here(name: &str) -> String {
    let back = |c| match c as u32 {
        code @ 0xf001..=0xf07f => char::from_u32(code - 0xf000).unwrap_or(c),
        _ => c,
    };
    name.chars().map(back).collect()
}

fn failure() -> Errno {
    from_windows(&Error::last_os_error())
}

/// The error of Linux for one of the kernel of Windows.
fn from_status(status: i32) -> Errno {
    match status.cast_unsigned() {
        // STATUS_DELETE_PENDING, which Windows gives as access denied.
        0xc000_0056 => Errno::NOENT,
        // STATUS_REPARSE_POINT_ENCOUNTERED
        0xc000_050b => Errno::ACCES,
        _ => {
            // SAFETY: takes no pointers.
            let code = unsafe { RtlNtStatusToDosError(status) };
            from_windows(&Error::from_raw_os_error(code.cast_signed()))
        }
    }
}

/// The error of Linux for one of Windows.
pub fn from_windows(error: &Error) -> Errno {
    match error.raw_os_error() {
        // Not found, in its many ways, also what is about to go away.
        Some(2 | 3 | 53 | 67 | 303) => Errno::NOENT,
        Some(5) => Errno::ACCES,
        // Somebody has it.
        Some(32 | 33 | 170 | 1224) => Errno::BUSY,
        Some(19) => Errno::ROFS,
        Some(39 | 112) => Errno::NOSPC,
        Some(80 | 183) => Errno::EXIST,
        Some(87 | 123 | 161) => Errno::INVAL,
        Some(145) => Errno::NOTEMPTY,
        Some(206) => Errno::NAMETOOLONG,
        Some(267) => Errno::NOTDIR,
        Some(8 | 14 | 1450 | 1455) => Errno::NOMEM,
        _ => Errno::IO,
    }
}

/// The folders where this process is to keep, as its paths say them, without `\\?\`, and as the
/// kernel of Windows does.
static ROOTS: OnceLock<Vec<(String, String)>> = OnceLock::new();

fn bare(path: &str) -> &str {
    path.strip_prefix(r"\\?\").unwrap_or(path)
}

/// From now on, nothing out of these folders and files is opened here, nor through links that
/// lead out of them.
pub fn keep_to<'a>(paths: impl Iterator<Item = &'a str>) -> Result<(), String> {
    let all = paths.map(folder).collect::<Result<_, _>>()?;
    ROOTS.set(all).map_err(|_| "only once per process".into())
}

/// A folder or a file, for [`ROOTS`].
fn folder(path: &str) -> Result<(String, String), String> {
    let bad = |e: String| format!("{path}: {e}");
    let file = open(path, 0, FILE_OPEN, 0, &[]).map_err(|e| bad(format!("{e:?}")))?;
    let mut buffer = vec![0_u16; 1 << 15];
    let size = buffer.len() as u32;
    // SAFETY: that is the size of the buffer.
    let size = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            buffer.as_mut_ptr(),
            size,
            VOLUME_NAME_NT,
        )
    };
    if size == 0 || size as usize >= buffer.len() {
        return Err(bad(Error::last_os_error().to_string()));
    }
    let there = String::from_utf16_lossy(&buffer[..size as usize]);
    let there = there.trim_end_matches('\\').to_owned();
    Ok((bare(path).to_owned(), there))
}

/// What follows the path of a folder, if it is in it.
fn below<'a>(path: &'a str, folder: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(folder)?;
    (rest.is_empty() || rest.starts_with('\\')).then_some(rest)
}

/// Opens a serial port, as `COM3`.
pub fn open_port(name: &str) -> Result<File, Errno> {
    let is_one = name.get(..3).is_some_and(|s| s.eq_ignore_ascii_case("COM"));
    if !is_one || !name[3..].bytes().all(|b| b.is_ascii_digit()) {
        return Err(Errno::NODEV);
    }
    open_device(&format!(r"\\.\{name}"))
}

/// Opens a device by the name that Windows gives it.
pub fn open_device(path: &str) -> Result<File, Errno> {
    use std::os::windows::fs::OpenOptionsExt;
    let mut how = std::fs::OpenOptions::new();
    how.read(true)
        .write(true)
        .custom_flags(FILE_FLAG_OVERLAPPED);
    how.open(path).map_err(|e| match e.raw_os_error() {
        // Somebody else has it, or it is only for Windows.
        Some(5 | 32) => Errno::BUSY,
        _ => Errno::NODEV,
    })
}

fn open(
    path: &str,
    access: u32,
    disposition: u32,
    options: u32,
    attributes: &[u8],
) -> Result<File, Errno> {
    let roots = ROOTS.get().map(Vec::as_slice);
    open_in(roots, path, access, disposition, options, attributes)
}

/// Opens a file, only if it is in these folders. Paths start with `\\?\`, and nothing in them is changed.
fn open_in(
    roots: Option<&[(String, String)]>,
    path: &str,
    access: u32,
    disposition: u32,
    options: u32,
    attributes: &[u8],
) -> Result<File, Errno> {
    /// Not to go through links, wherever they are. It does not go with the letters of the disks,
    /// which are links too.
    const OBJ_DONT_REPARSE: u32 = 0x1000;
    let own = bare(path);
    // Without it, it would be the whole disk and not its first directory.
    let end = if own.ends_with(':') { r"\" } else { "" };
    let (whole, how) = match roots {
        None => (format!(r"\??\{own}{end}"), 0),
        Some(roots) => {
            let there = roots
                .iter()
                .find_map(|(root, there)| Some(format!("{there}{}{end}", below(own, root)?)));
            (there.ok_or(Errno::ACCES)?, OBJ_DONT_REPARSE)
        }
    };
    let wide: Vec<u16> = whole.encode_utf16().collect();
    let bytes = u16::try_from(wide.len() * 2).map_err(|_| Errno::NAMETOOLONG)?;
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: wide.as_ptr().cast_mut(),
    };
    let object = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        ObjectName: &raw const name,
        // Whatever the letters, as everywhere in Windows, if the directory does not say otherwise.
        Attributes: 0x40 | how,
        ..Default::default()
    };
    let mut handle: HANDLE = null_mut();
    let mut status = IO_STATUS_BLOCK::default();
    let list = if attributes.is_empty() {
        null()
    } else {
        attributes.as_ptr().cast()
    };
    // SAFETY: all of it lives until the call returns, and the lists say their sizes.
    let result = unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
            &object,
            &mut status,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            disposition,
            options | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT,
            list,
            attributes.len() as u32,
        )
    };
    if result < 0 {
        return Err(from_status(result));
    }
    // SAFETY: just opened, and nobody else has it.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// The list of attributes with an owner.
fn attributes(owner: Owner, type_bits: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, (name, value)) in NAMES
        .iter()
        .zip([owner.user, owner.group, owner.mode | type_bits])
        .enumerate()
    {
        let next: u32 = if i == 2 { 0 } else { 20 };
        out.extend(next.to_le_bytes());
        out.extend([0, name.len() as u8, 4, 0]);
        out.extend(*name);
        out.push(0);
        out.extend(value.to_le_bytes());
        out.push(0);
    }
    out
}

/// The attribute with those of the container.
const EXTRA: &[u8; 13] = b"SILOBOX.EXTRA";

/// All of them as one: each name and what it has, with its size before.
fn as_one(extra: &Notes) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in extra.iter().flat_map(|e| e.iter()) {
        for part in [name.as_bytes(), value] {
            out.extend((part.len() as u32).to_le_bytes());
            out.extend(part);
        }
    }
    out
}

fn from_one(mut bytes: &[u8]) -> Notes {
    let mut part = || {
        let (size, rest) = bytes.split_first_chunk::<4>()?;
        let (part, rest) = rest.split_at_checked(u32::from_le_bytes(*size) as usize)?;
        bytes = rest;
        Some(part)
    };
    let mut extra = Notes::None;
    while let (Some(name), Some(value)) = (part(), part()) {
        let name = String::from_utf8_lossy(name).into_owned();
        // Any program of Windows may have written it.
        if is_known(&name) {
            extra.get_or_insert_default().insert(name, value.to_vec());
        }
    }
    extra
}

/// Leaves something with these extended attributes.
pub fn note(path: &str, extra: &Notes) -> Result<(), Errno> {
    if wire::asks() {
        return wire::ask(&Want::Note(path.into(), extra.clone()));
    }
    let value = as_one(extra);
    let size = u16::try_from(value.len()).map_err(|_| Errno::NOSPC)?;
    let mut list = vec![0, 0, 0, 0, 0, EXTRA.len() as u8];
    list.extend(size.to_le_bytes());
    list.extend(EXTRA);
    list.push(0);
    list.extend(value);
    let file = open(path, FILE_WRITE_EA, FILE_OPEN, 0, &[])?;
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: the list says its size.
    let done = unsafe {
        NtSetEaFile(
            file.as_raw_handle(),
            &mut status,
            list.as_ptr().cast(),
            list.len() as u32,
        )
    };
    match done.cast_unsigned() {
        0 => Ok(()),
        // STATUS_EA_TOO_LARGE
        0xc000_0050 => Err(Errno::NOSPC),
        _ => Err(Errno::OPNOTSUPP),
    }
}

/// What its attributes say, if it has them.
fn owner_of(file: &File, read_only: bool) -> (Owner, Notes) {
    let mut owner = Owner {
        user: 0,
        group: 0,
        mode: if read_only { 0o555 } else { ANYONE },
    };
    let mut extra = Notes::None;
    let mut buffer = vec![0_u32; 128];
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: the buffer says its size.
    let mut ask = |buffer: &mut [u32]| unsafe {
        NtQueryEaFile(
            file.as_raw_handle(),
            &mut status,
            buffer.as_mut_ptr().cast(),
            size_of_val(buffer) as u32,
            0,
            null(),
            0,
            null(),
            1,
        )
    };
    let mut result = ask(&mut buffer);
    // STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL
    if matches!(result.cast_unsigned(), 0x8000_0005 | 0xc000_0023) {
        // The most that there can be.
        buffer = vec![0; 17 << 10];
        result = ask(&mut buffer);
    }
    if result < 0 {
        return (owner, extra);
    }
    let bytes: Vec<u8> = buffer.iter().flat_map(|n| n.to_le_bytes()).collect();
    let mut at = 0;
    while let Some(head) = bytes.get(at..at + 8) {
        let next = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let start = at + 8;
        let value = start + usize::from(head[5]) + 1;
        let size = usize::from(u16::from_le_bytes([head[6], head[7]]));
        if bytes.get(start..value - 1) == Some(&EXTRA[..]) {
            extra = from_one(bytes.get(value..value + size).unwrap_or_default());
        } else if let (Some(name), Some(&[a, b, c, d])) = (
            bytes.get(start..start + usize::from(head[5])),
            bytes.get(value..value + 4),
        ) {
            let number = u32::from_le_bytes([a, b, c, d]);
            match NAMES.iter().position(|n| n.eq_ignore_ascii_case(name)) {
                Some(0) => owner.user = number,
                Some(1) => owner.group = number,
                Some(2) => owner.mode = number & 0o7777,
                _ => {}
            }
        }
        if next == 0 {
            break;
        }
        at += next;
    }
    (owner, extra)
}

/// What a link has, as the disk keeps it.
fn reparse_data(file: &File) -> Option<Vec<u8>> {
    let mut buffer = vec![0_u8; 16 << 10];
    let mut size = 0;
    // SAFETY: the buffer says its size.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            GET_REPARSE_POINT,
            null(),
            0,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
            &mut size,
            null_mut(),
        )
    };
    buffer.truncate(size as usize);
    (ok != 0).then_some(buffer)
}

/// Where a link of WSL leads.
fn link_of(file: &File) -> Option<String> {
    let data = reparse_data(file)?;
    let text = data.get(12..)?;
    Some(String::from_utf8_lossy(text).into_owned())
}

/// Where a link of Windows leads, with a path of Linux. `path` is its own.
fn windows_link(path: &str) -> Option<String> {
    let file = open(path, 0, FILE_OPEN, FILE_OPEN_REPARSE_POINT, &[]).ok()?;
    let data = reparse_data(&file)?;
    let half = |at: usize| {
        Some(usize::from(u16::from_le_bytes([
            *data.get(at)?,
            *data.get(at + 1)?,
        ])))
    };
    // Those of directories do not say whether they are relative, as they never are.
    let is_symbolic = data.get(..4)? == 0xa000_000c_u32.to_le_bytes();
    let (names, relative) = if is_symbolic {
        (20, half(16)? & 1 != 0)
    } else {
        (16, false)
    };
    let start = names + half(8)?;
    let name = data.get(start..start + half(10)?)?;
    let name: Vec<u16> = name
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let to = String::from_utf16(&name).ok()?;
    if relative {
        return Some(to.replace('\\', "/"));
    }
    let to = to.strip_prefix(r"\??\").unwrap_or(&to);
    Some(link_to(
        bare(path),
        to,
        ROOTS.get().map_or(&[], Vec::as_slice),
    ))
}

/// What a link that leads to a whole path of Windows is on Linux: relative if that is in the same
/// folder, and otherwise what WSL would say, which is nowhere in a container.
fn link_to(link: &str, to: &str, folders: &[(String, String)]) -> String {
    let small = |text: &str| text.to_lowercase();
    let inside = folders.iter().find_map(|(folder, _)| {
        below(&small(to), &small(folder))?;
        let rest = below(link, folder)?;
        // As the letters may be others, by parts: those of the folder are as many.
        let parts = to.split('\\').skip(folder.split('\\').count());
        let up = rest.split('\\').filter(|p| !p.is_empty()).count() - 1;
        let all = std::iter::repeat_n("..", up).chain(parts.filter(|p| !p.is_empty()));
        Some(all.collect::<Vec<_>>().join("/"))
    });
    match inside {
        Some(path) if path.is_empty() => ".".into(),
        Some(path) => path,
        None => {
            let (disk, rest) = to.split_once(':').unwrap_or(("", to));
            format!("/mnt/{}{}", small(disk), rest.replace('\\', "/"))
        }
    }
}

/// An entry, from what the directory says of it. `None` for what cannot be used.
fn entry(directory: &str, name: &str, info: &FILE_FULL_DIR_INFO) -> Option<Entry> {
    let whole = || format!(r"{directory}\{name}");
    let is = |bit: u32| info.FileAttributes & bit != 0;
    let read_only = is(FILE_ATTRIBUTE_READONLY) && !is(FILE_ATTRIBUTE_DIRECTORY);
    let mut owner = Owner {
        user: 0,
        group: 0,
        mode: if read_only { 0o555 } else { ANYONE },
    };
    let mut written = info.LastWriteTime;
    let (mut names, mut index) = (1, 0);
    let mut extra = Notes::None;
    let mut what = if is(FILE_ATTRIBUTE_DIRECTORY) {
        What::Directory
    } else {
        What::File(info.EndOfFile.cast_unsigned())
    };
    if is(FILE_ATTRIBUTE_REPARSE_POINT) {
        // For these, the size of the attributes is the tag.
        if info.EaSize == LINK {
            let file = open(&whole(), 0, FILE_OPEN, FILE_OPEN_REPARSE_POINT, &[]).ok()?;
            what = What::Link(link_of(&file)?);
            owner.mode = 0o777;
        } else if WINDOWS_LINKS.contains(&info.EaSize) {
            what = What::Link(windows_link(&whole())?);
            owner.mode = 0o777;
        }
    } else if info.EaSize > 0
        && let Ok(file) = open(&whole(), FILE_READ_EA, FILE_OPEN, 0, &[])
    {
        (owner, extra) = owner_of(&file, read_only);
        // If a file has several names, the directory only knows how it was when this one was used.
        if let What::File(size) = &mut what
            && let Ok(facts) = facts(&file)
        {
            *size = size_of_file(&facts);
            written = written_of(&facts);
            (names, index) = (facts.nNumberOfLinks, index_of(&facts));
        }
    }
    Some(Entry {
        name: name_here(name),
        what,
        owner,
        written,
        names,
        index,
        extra,
    })
}

fn facts(file: &File) -> Result<BY_HANDLE_FILE_INFORMATION, Errno> {
    let mut facts = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: writes on the structure.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut facts) };
    if ok == 0 { Err(failure()) } else { Ok(facts) }
}

fn size_of_file(facts: &BY_HANDLE_FILE_INFORMATION) -> u64 {
    u64::from(facts.nFileSizeHigh) << 32 | u64::from(facts.nFileSizeLow)
}

fn index_of(facts: &BY_HANDLE_FILE_INFORMATION) -> u64 {
    u64::from(facts.nFileIndexHigh) << 32 | u64::from(facts.nFileIndexLow)
}

fn written_of(facts: &BY_HANDLE_FILE_INFORMATION) -> i64 {
    let time = facts.ftLastWriteTime;
    (u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime)).cast_signed()
}

/// All that there is in a directory.
pub fn list(path: &str) -> Result<Vec<Entry>, Errno> {
    if wire::asks() {
        return wire::ask(&Want::List(path.into()));
    }
    let access = FILE_LIST_DIRECTORY;
    let directory = open(path, access, FILE_OPEN, FILE_DIRECTORY_FILE, &[])?;
    let mut out = Vec::new();
    let mut buffer = vec![0_u64; 8 << 10];
    let mut class = FileFullDirectoryRestartInfo;
    loop {
        // SAFETY: the buffer says its size.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                directory.as_raw_handle(),
                class,
                buffer.as_mut_ptr().cast(),
                size_of_val(&buffer[..]) as u32,
            )
        };
        class = FileFullDirectoryInfo;
        if ok == 0 {
            return match Error::last_os_error().raw_os_error() {
                // ERROR_NO_MORE_FILES
                Some(18) => Ok(out),
                _ => Err(failure()),
            };
        }
        let mut at = buffer.as_ptr().cast::<u8>();
        loop {
            // SAFETY: Windows has put there whole entries, each with the place of the next one.
            let (info, name) = unsafe {
                let info = at.cast::<FILE_FULL_DIR_INFO>();
                let name = (&raw const (*info).FileName).cast::<u16>();
                let length = (*info).FileNameLength as usize / 2;
                (info.read(), std::slice::from_raw_parts(name, length))
            };
            let name = String::from_utf16_lossy(name);
            if name != "." && name != ".." {
                out.extend(entry(path, &name, &info));
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            at = at.wrapping_add(info.NextEntryOffset as usize);
        }
    }
}

/// How something is now.
pub fn look(path: &str) -> Result<Entry, Errno> {
    if wire::asks() {
        return wire::ask(&Want::Look(path.into()));
    }
    let access = FILE_READ_EA;
    let file = open(path, access, FILE_OPEN, FILE_OPEN_REPARSE_POINT, &[])
        .or_else(|_| open(path, 0, FILE_OPEN, FILE_OPEN_REPARSE_POINT, &[]))?;
    let facts = facts(&file)?;
    let name = path.rsplit('\\').next().unwrap_or_default();
    let is = |bit: u32| facts.dwFileAttributes & bit != 0;
    if is(FILE_ATTRIBUTE_REPARSE_POINT) {
        // Few, so the directory can say what they are.
        let above = path.strip_suffix(name).unwrap_or(path);
        let above = above.trim_end_matches('\\');
        let here = name_here(name);
        let found = list(above)?.into_iter().find(|e| e.name == here);
        return found.ok_or(Errno::NOENT);
    }
    let is_directory = is(FILE_ATTRIBUTE_DIRECTORY);
    let (owner, extra) = owner_of(&file, is(FILE_ATTRIBUTE_READONLY) && !is_directory);
    Ok(Entry {
        name: name_here(name),
        what: if is_directory {
            What::Directory
        } else {
            What::File(size_of_file(&facts))
        },
        owner,
        written: written_of(&facts),
        names: if is_directory {
            1
        } else {
            facts.nNumberOfLinks
        },
        index: index_of(&facts),
        extra,
    })
}

/// Opens a file to read it.
pub fn to_read(path: &str) -> Result<File, Errno> {
    if wire::asks() {
        return wire::ask_file(&Want::Read(path.into()));
    }
    let options = FILE_NON_DIRECTORY_FILE;
    open(path, FILE_GENERIC_READ, FILE_OPEN, options, &[])
}

/// Part of a file, and the size of all of it. What is past its end is not there.
pub fn read(path: &str, start: u64, size: usize) -> Result<(Vec<u8>, u64), Errno> {
    let file = to_read(path)?;
    let whole = file.metadata().map_err(|e| from_windows(&e))?.len();
    let mut buffer = vec![0; size];
    let mut done = 0;
    while done < size {
        match file.seek_read(&mut buffer[done..], start + done as u64) {
            Ok(0) => break,
            Ok(part) => done += part,
            Err(error) => return Err(from_windows(&error)),
        }
    }
    buffer.truncate(done);
    Ok((buffer, whole))
}

/// Opens a file to read and run it.
pub fn to_run(path: &str) -> Result<File, Errno> {
    if wire::asks() {
        return wire::ask_file(&Want::Map(path.into()));
    }
    let access = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    open(path, access, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &[])
}

/// Opens a file to put it in memory, if it has this size.
pub fn to_map(path: &str, size: u64) -> Option<File> {
    let file = to_run(path).ok()?;
    (file.metadata().ok()?.len() == size).then_some(file)
}

fn type_bits(what: &What) -> u32 {
    match what {
        What::File(_) => 0o100_000,
        What::Directory => 0o040_000,
        What::Link(_) => 0o120_000,
    }
}

/// Makes something that is not there yet. Files are empty.
pub fn make(path: &str, what: &What, owner: Owner) -> Result<(), Errno> {
    if wire::asks() {
        return wire::ask(&Want::Make(path.into(), what.clone(), owner));
    }
    let options = match what {
        What::Directory => FILE_DIRECTORY_FILE,
        _ => FILE_NON_DIRECTORY_FILE,
    };
    let list = attributes(owner, type_bits(what));
    let access = match what {
        What::Link(_) => FILE_GENERIC_WRITE | DELETE,
        _ => 0,
    };
    let file = match open(path, access, FILE_CREATE, options, &list) {
        // There are disks that do not have attributes.
        Err(Errno::IO | Errno::INVAL) => open(path, access, FILE_CREATE, options, &[]),
        other => other,
    }?;
    let What::Link(to) = what else {
        return Ok(());
    };
    let mut data = Vec::new();
    data.extend(LINK.to_le_bytes());
    data.extend((4 + to.len() as u16).to_le_bytes());
    data.extend([0; 2]);
    data.extend(2_u32.to_le_bytes());
    data.extend(to.as_bytes());
    let mut size = 0;
    // SAFETY: the data say their size.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            SET_REPARSE_POINT,
            data.as_ptr().cast(),
            data.len() as u32,
            null_mut(),
            0,
            &mut size,
            null_mut(),
        )
    };
    if ok == 0 {
        drop(file);
        let _ = remove(path, false);
        return Err(Errno::PERM);
    }
    Ok(())
}

/// Makes a file that is not there yet, and leaves it open to change it.
pub fn make_file(path: &str, owner: Owner) -> Result<File, Errno> {
    if wire::asks() {
        return wire::ask_file(&Want::New(path.into(), owner));
    }
    let access = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_WRITE_EA;
    let make = |list: &[u8]| open(path, access, FILE_CREATE, FILE_NON_DIRECTORY_FILE, list);
    match make(&attributes(owner, FILE)) {
        // As in `make`.
        Err(Errno::IO | Errno::INVAL) => make(&[]),
        other => other,
    }
}

/// Makes an empty directory tell `a` from `A`, as in Linux, and so what is made in it. Returns
/// whether it does.
pub fn tells_case(path: &str) -> bool {
    let ask = |access| open(path, access, FILE_OPEN, FILE_DIRECTORY_FILE, &[]);
    let size = size_of::<FILE_CASE_SENSITIVE_INFO>() as u32;
    let mut info = FILE_CASE_SENSITIVE_INFO::default();
    if let Ok(directory) = ask(FILE_READ_ATTRIBUTES) {
        let handle = directory.as_raw_handle();
        // SAFETY: the structure is the one of its class.
        let known = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileCaseSensitiveInfo,
                (&raw mut info).cast(),
                size,
            )
        };
        if known != 0 && info.Flags & 1 != 0 {
            return true;
        }
    }
    info.Flags = 1;
    // Fails if there is something in it, or if the disk does not know how.
    ask(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE).is_ok_and(|directory| {
        let handle = directory.as_raw_handle();
        // SAFETY: as before.
        let done = unsafe {
            SetFileInformationByHandle(
                handle,
                FileCaseSensitiveInfo,
                (&raw const info).cast(),
                size,
            )
        };
        done != 0
    })
}

/// What to change in a file.
#[derive(Default)]
pub struct Changes<'a> {
    /// Its size, after the smallest that it has had since the last time: what was above that is
    /// zeros.
    pub size: Option<(u64, u64)>,
    /// What it has, and where.
    pub parts: Vec<(u64, &'a [u8])>,
    /// Whose it is.
    pub owner: Option<Owner>,
    /// When it changed, if that has to be set.
    pub written: Option<i64>,
    /// Whether to wait until the disk has it.
    pub lasts: bool,
    /// With `lasts`: whether it may still be in the memory of the disk, as another file that lasts
    /// comes after it, and then the disk writes all.
    pub not_last: bool,
}

/// The directory where something is, and its name there.
fn place(path: &str) -> Result<(File, &str), Errno> {
    let (above, name) = path.rsplit_once('\\').ok_or(Errno::INVAL)?;
    let access = FILE_LIST_DIRECTORY;
    let directory = open(above, access, FILE_OPEN, FILE_DIRECTORY_FILE, &[])?;
    Ok((directory, name))
}

/// `FILE_RENAME_INFORMATION`, or `FILE_LINK_INFORMATION`, which is the same.
fn new_name(how: u32, directory: &File, name: &str) -> Vec<u8> {
    let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut out = u64::from(how).to_le_bytes().to_vec();
    out.extend((directory.as_raw_handle() as usize).to_le_bytes());
    out.extend((name.len() as u32).to_le_bytes());
    out.extend(name);
    // Less than the whole structure is a mistake, however short the name is.
    out.resize(out.len().max(24), 0);
    out
}

/// Changes something of a file in the first way that its disk knows.
fn set(file: &File, ways: &[(i32, Vec<u8>)]) -> Result<(), Errno> {
    let mut last = Errno::IO;
    for (class, bytes) in ways {
        // Windows wants it at a multiple of eight.
        let words: Vec<u64> = bytes
            .chunks(8)
            .map(|c| {
                let mut word = [0; 8];
                word[..c.len()].copy_from_slice(c);
                u64::from_le_bytes(word)
            })
            .collect();
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: the bytes are what each class has, and say their size.
        let result = unsafe {
            NtSetInformationFile(
                file.as_raw_handle(),
                &mut status,
                words.as_ptr().cast(),
                bytes.len() as u32,
                *class,
            )
        };
        if result >= 0 {
            return Ok(());
        }
        last = from_status(result);
        // Not implemented, a wrong class, a wrong parameter, a wrong request, and not supported.
        let unknown = [
            0xc000_0002,
            0xc000_0003,
            0xc000_000d,
            0xc000_0010,
            0xc000_00bb,
        ];
        if !unknown.contains(&result.cast_unsigned()) {
            break;
        }
    }
    Err(last)
}

/// Takes away a file, or a directory with nothing in it.
pub fn remove(path: &str, is_directory: bool) -> Result<(), Errno> {
    if wire::asks() {
        return wire::ask(&Want::Remove(path.into(), is_directory));
    }
    insist(|| remove_now(path, is_directory))
}

fn remove_now(path: &str, is_directory: bool) -> Result<(), Errno> {
    let kind = if is_directory {
        FILE_DIRECTORY_FILE
    } else {
        FILE_NON_DIRECTORY_FILE
    };
    let file = open(path, DELETE, FILE_OPEN, kind | FILE_OPEN_REPARSE_POINT, &[])?;
    // As on Linux: the name goes away now, whoever has it open, and whatever its mode is.
    let how = FILE_DISPOSITION_DELETE
        | FILE_DISPOSITION_POSIX_SEMANTICS
        | FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE;
    let ways = [
        (FileDispositionInformationEx, how.to_le_bytes().to_vec()),
        (FileDispositionInformation, vec![1]),
    ];
    set(&file, &ways)
}

/// Does something that Windows refuses while another program, as an antivirus, has a file open, or
/// one that is inside. They have them for an instant, and Linux would not mind.
fn insist(f: impl Fn() -> Result<(), Errno>) -> Result<(), Errno> {
    let mut wait = Duration::from_micros(500);
    loop {
        match f() {
            Err(Errno::ACCES | Errno::BUSY) if wait < Duration::from_secs(2) => {
                std::thread::sleep(wait);
                wait *= 2;
            }
            other => return other,
        }
    }
}

/// Gives something another name, in the place of what had it.
pub fn rename(from: &str, to: &str) -> Result<(), Errno> {
    if wire::asks() {
        return wire::ask(&Want::Rename(from.into(), to.into()));
    }
    insist(|| rename_now(from, to))
}

fn rename_now(from: &str, to: &str) -> Result<(), Errno> {
    let file = open(from, DELETE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, &[])?;
    let (directory, name) = place(to)?;
    let how = FILE_RENAME_REPLACE_IF_EXISTS
        | FILE_RENAME_POSIX_SEMANTICS
        | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE;
    let ways = [
        (FileRenameInformationEx, new_name(how, &directory, name)),
        (FileRenameInformation, new_name(1, &directory, name)),
    ];
    set(&file, &ways)
}

/// Gives a file one more name.
pub fn name(from: &str, to: &str) -> Result<(), Errno> {
    if wire::asks() {
        return wire::ask(&Want::Name(from.into(), to.into()));
    }
    // FILE_WRITE_ATTRIBUTES
    let file = open(from, 0x100, FILE_OPEN, FILE_OPEN_REPARSE_POINT, &[])?;
    let (directory, name) = place(to)?;
    set(
        &file,
        &[(FileLinkInformation, new_name(0, &directory, name))],
    )
}

/// Opens a file to change it.
pub fn to_change(path: &str) -> Result<File, Errno> {
    if wire::asks() {
        return wire::ask_file(&Want::Change(path.into()));
    }
    let access = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_WRITE_EA;
    open(path, access, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &[])
}

/// The kinds of things in the disk, as Linux says them in their modes.
pub const DIRECTORY: u32 = 0o040_000;
pub const FILE: u32 = 0o100_000;
pub const SYMBOLIC_LINK: u32 = 0o120_000;

/// Changes a file that is open. In macOS its path is also needed.
pub fn change_file(_: &str, file: &File, changes: &Changes) -> Result<(u64, i64), Errno> {
    change(file, FILE, changes)
}

/// Changes a directory or a link: whose it is, and its time. Returns its size and its time as they
/// are left.
pub fn change_other(
    path: &str,
    kind: u32,
    owner: Option<Owner>,
    written: Option<i64>,
) -> Result<(u64, i64), Errno> {
    if wire::asks() {
        return wire::ask(&Want::ChangeOther(path.into(), kind, owner, written));
    }
    // FILE_WRITE_ATTRIBUTES
    let access = FILE_GENERIC_READ | FILE_WRITE_EA | 0x100;
    let how = match kind {
        SYMBOLIC_LINK => FILE_OPEN_REPARSE_POINT,
        _ => FILE_DIRECTORY_FILE,
    };
    let other = open(path, access, FILE_OPEN, how, &[])?;
    let changes = Changes {
        owner,
        written,
        ..Changes::default()
    };
    change(&other, kind, &changes)
}

/// Changes something of this kind. Returns its size and its time as they are left.
pub fn change(file: &File, kind: u32, changes: &Changes) -> Result<(u64, i64), Errno> {
    let bad = |e: Error| from_windows(&e);
    if let Some((least, size)) = changes.size {
        if least < size {
            file.set_len(least).map_err(bad)?;
        }
        file.set_len(size).map_err(bad)?;
    }
    for &(at, bytes) in &changes.parts {
        let mut done = 0;
        while done < bytes.len() {
            done += file
                .seek_write(&bytes[done..], at + done as u64)
                .map_err(bad)?;
        }
    }
    if let Some(owner) = changes.owner {
        let list = attributes(owner, kind);
        let mut status = IO_STATUS_BLOCK::default();
        // SAFETY: the list says its size. If the disk cannot have it, there is nothing to do.
        unsafe {
            NtSetEaFile(
                file.as_raw_handle(),
                &mut status,
                list.as_ptr().cast(),
                list.len() as u32,
            );
        }
    }
    let times = FILE_BASIC_INFO {
        LastWriteTime: changes.written.unwrap_or(0),
        ..Default::default()
    };
    if changes.written.is_some() {
        // SAFETY: the structure is the one of its class. Zeros leave things as they are.
        unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileBasicInfo,
                (&raw const times).cast(),
                size_of_val(&times) as u32,
            );
        }
    }
    if changes.lasts && kind == FILE {
        let mut status = IO_STATUS_BLOCK::default();
        // Only the contents, and what is needed to find them.
        let how = match changes.not_last {
            true => FLUSH_FLAGS_NO_SYNC,
            false => FLUSH_FLAGS_FILE_DATA_SYNC_ONLY,
        };
        // SAFETY: there are no parameters, and the status is for it.
        let done =
            unsafe { NtFlushBuffersFileEx(file.as_raw_handle(), how, null(), 0, &mut status) };
        // Not all disks know how.
        if done < 0 || changes.owner.is_some() && !changes.not_last {
            file.sync_all().map_err(bad)?;
        }
    }
    let facts = facts(file)?;
    Ok((size_of_file(&facts), written_of(&facts)))
}

/// The path that Windows gives to something that is there, for the rest of this file.
pub fn real(path: &Path) -> Result<String, String> {
    let bad = |what: String| format!("{}: {what}", path.display());
    if wire::asks() {
        // The other half has looked for it already.
        return Ok(path.to_string_lossy().into_owned());
    }
    let real = std::fs::canonicalize(path).map_err(|e| bad(e.to_string()))?;
    let real = real.into_os_string().into_string();
    real.map_err(|_| bad("not valid Unicode".into()))
}

/// Calls `f` each time that something changes under a directory, with the paths from it. With
/// nothing, there have been too many. Only returns if the directory cannot be watched any more.
pub fn watch(path: &str, mut f: impl FnMut(Vec<String>)) {
    if wire::asks() {
        return wire::follow(&Want::Watch(path.into()), f);
    }
    let access = FILE_LIST_DIRECTORY;
    let Ok(directory) = open(path, access, FILE_OPEN, FILE_DIRECTORY_FILE, &[]) else {
        return;
    };
    let mut buffer = vec![0_u32; 16 << 10];
    loop {
        let mut size = 0;
        // SAFETY: the buffer says its size.
        let ok = unsafe {
            ReadDirectoryChangesW(
                directory.as_raw_handle(),
                buffer.as_mut_ptr().cast(),
                size_of_val(&buffer[..]) as u32,
                1,
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_DIR_NAME
                    | FILE_NOTIFY_CHANGE_SIZE
                    | FILE_NOTIFY_CHANGE_ATTRIBUTES
                    | FILE_NOTIFY_CHANGE_LAST_WRITE,
                &mut size,
                null_mut(),
                None,
            )
        };
        if ok == 0 {
            return;
        }
        let mut paths: Vec<String> = Vec::new();
        let mut at = buffer.as_ptr().cast::<u8>();
        while size > 0 && !at.is_null() {
            // SAFETY: Windows has put there whole entries, each with the place of the next one.
            let (next, name) = unsafe {
                let info = at.cast::<FILE_NOTIFY_INFORMATION>();
                let name = (&raw const (*info).FileName).cast::<u16>();
                let length = (*info).FileNameLength as usize / 2;
                (
                    (*info).NextEntryOffset,
                    std::slice::from_raw_parts(name, length),
                )
            };
            paths.push(String::from_utf16_lossy(name));
            if next == 0 {
                break;
            }
            at = at.wrapping_add(next as usize);
        }
        paths.sort_unstable();
        paths.dedup();
        f(paths);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_come_back() {
        for name in ["a", "a:b", "aux", "end.", "what?", r"a\b", "..x", " "] {
            let there = name_there(name);
            assert!(!there.contains([':', '?', '\\']));
            assert!(!there.ends_with(['.', ' ']));
            assert_eq!(name_here(&there), name);
        }
    }

    #[test]
    fn times_come_back() {
        for time_here in [(0, 0), (1_766_600_000, 123_456_700), (-5, 100)] {
            assert_eq!(time(ticks(time_here)), time_here);
        }
    }

    #[test]
    fn links_of_windows_do_not_lead_out() {
        let folders = [(r"D:\some\folder".to_owned(), String::new())];
        for (to, expected) in [
            (r"D:\some\folder\x\y", "../x/y"),
            (r"d:\Some\folder\x\", "../x"),
            (r"D:\some\folder", ".."),
            (r"D:\some\folder2\x", "/mnt/d/some/folder2/x"),
            (r"C:\Users", "/mnt/c/Users"),
        ] {
            assert_eq!(link_to(r"D:\some\folder\a\link", to, &folders), expected);
        }
        assert_eq!(
            link_to(r"D:\some\folder\link", r"D:\some\folder", &folders),
            "."
        );
    }

    #[test]
    fn nothing_is_opened_through_links_of_windows() {
        let directory = tempfile("roots");
        let at = |name: &str| format!(r"{directory}\{name}");
        for name in ["in", r"in\sub", "out"] {
            std::fs::create_dir(at(name)).unwrap();
        }
        for name in [r"in\sub\file", r"out\file"] {
            std::fs::write(at(name), "x").unwrap();
        }
        let (link, to) = (at(r"in\link"), at("out"));
        let done = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J", bare(&link), bare(&to)])
            .output();
        assert!(done.unwrap().status.success());
        let roots = [folder(&at("in")).unwrap()];
        let can = |path: &str, options| {
            open_in(Some(&roots), &at(path), 0, FILE_OPEN, options, &[]).map(|_| ())
        };
        assert_eq!(can("in", 0), Ok(()));
        assert_eq!(can(r"in\sub\file", 0), Ok(()));
        assert_eq!(can(r"in\none", 0), Err(Errno::NOENT));
        assert_eq!(can(r"in\link\file", 0), Err(Errno::ACCES));
        assert_eq!(can(r"in\link", 0), Err(Errno::ACCES));
        assert_eq!(can(r"in\link", FILE_OPEN_REPARSE_POINT), Ok(()));
        assert_eq!(can(r"out\file", 0), Err(Errno::ACCES));
        std::fs::remove_dir(&link).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn names_change() {
        let directory = tempfile("names");
        let at = |name: &str| format!(r"{directory}\{name}");
        for (from, to) in [("a", "b"), ("long", "c"), ("d", "another one"), ("e", "b")] {
            std::fs::write(at(from), from).unwrap();
            rename(&at(from), &at(to)).unwrap();
            assert_eq!(std::fs::read_to_string(at(to)).unwrap(), from);
            assert_eq!(remove(&at(from), false), Err(Errno::NOENT));
        }
        name(&at("b"), &at("f")).unwrap();
        assert_eq!(name(&at("c"), &at("f")), Err(Errno::EXIST));
        std::fs::create_dir(at("g")).unwrap();
        std::fs::write(at(r"g\h"), "").unwrap();
        assert_eq!(remove(&at("g"), true), Err(Errno::NOTEMPTY));
        // As Linux does, also if it is only to be read.
        let mut rights = std::fs::metadata(at(r"g\h")).unwrap().permissions();
        rights.set_readonly(true);
        std::fs::set_permissions(at(r"g\h"), rights).unwrap();
        remove(&at(r"g\h"), false).unwrap();
        remove(&at("g"), true).unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn what_is_made_is_found() {
        let directory = tempfile("disk");
        let owner = Owner {
            user: 7,
            group: 8,
            mode: 0o640,
        };
        let at = |name: &str| format!(r"{directory}\{}", name_there(name));
        make(&at("a:1"), &What::File(0), owner).unwrap();
        make(&at("aux"), &What::Directory, owner).unwrap();
        make(&at("l"), &What::Link("a:1".into()), owner).unwrap();
        assert_eq!(make(&at("aux"), &What::Directory, owner), Err(Errno::EXIST));
        let changes = Changes {
            size: Some((4, 4)),
            parts: vec![(1, b"xy")],
            owner: Some(Owner { user: 9, ..owner }),
            written: Some(ticks((1000, 500))),
            lasts: true,
            not_last: false,
        };
        let file = to_change(&at("a:1")).unwrap();
        let left = change(&file, FILE, &changes).unwrap();
        assert_eq!(left, (4, ticks((1000, 500))));
        assert_eq!(read(&at("a:1"), 0, 10).unwrap(), (b"\0xy\0".to_vec(), 4));
        let mut all = list(&directory).unwrap();
        all.sort_by(|a, b| a.name.cmp(&b.name));
        let names: Vec<_> = all.iter().map(|e| (&*e.name, &e.what)).collect();
        assert_eq!(
            names,
            [
                ("a:1", &What::File(4)),
                ("aux", &What::Directory),
                ("l", &What::Link("a:1".into()))
            ]
        );
        assert_eq!(all[0].owner, Owner { user: 9, ..owner });
        assert_eq!(all[1].owner, owner);
        assert_eq!(look(&at("a:1")).unwrap().owner.user, 9);
        assert_eq!(look(&at("l")).unwrap().what, What::Link("a:1".into()));
        std::fs::remove_dir_all(directory).unwrap();
    }

    fn tempfile(name: &str) -> String {
        let path = std::env::temp_dir().join(format!("silobox-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        real(&path).unwrap()
    }
}
