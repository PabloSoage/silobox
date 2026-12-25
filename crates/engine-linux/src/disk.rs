//! Files of Windows, with what they need to be used as files of Linux: names that Windows does
//! not allow, links, and who may use them. All of it is kept where WSL has it, so both agree.

use std::fs::File;
use std::io::Error;
use std::os::windows::fs::FileExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    NtCreateFile, NtFlushBuffersFileEx, NtQueryEaFile, NtSetEaFile,
};
use windows_sys::Win32::Foundation::{HANDLE, RtlNtStatusToDosError, UNICODE_STRING};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_FULL_DIR_INFO,
    FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY,
    FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_INFORMATION,
    FILE_READ_ATTRIBUTES, FILE_READ_EA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_EA, FileBasicInfo, FileFullDirectoryInfo, FileFullDirectoryRestartInfo,
    GetFileInformationByHandle, GetFileInformationByHandleEx, ReadDirectoryChangesW, SYNCHRONIZE,
    SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};

use crate::errno::Errno;

/// `FLUSH_FLAGS_FILE_DATA_SYNC_ONLY`, which windows-sys does not have.
const FLUSH_FLAGS_FILE_DATA_SYNC_ONLY: u32 = 4;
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

/// Who owns something, and its mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Owner {
    pub user: u32,
    pub group: u32,
    pub mode: u32,
}

/// What something is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum What {
    /// With its size.
    File(u64),
    Directory,
    /// Where it leads.
    Link(String),
}

/// Something in a directory.
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub what: What,
    pub owner: Owner,
    /// When it was last written, as Windows counts it.
    pub written: i64,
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

/// Opens a file. Paths start with `\\?\`, and nothing in them is changed.
fn open(
    path: &str,
    access: u32,
    disposition: u32,
    options: u32,
    attributes: &[u8],
) -> Result<File, Errno> {
    let own = path.strip_prefix(r"\\?\").unwrap_or(path);
    // Without it, it would be the whole disk and not its first directory.
    let end = if own.ends_with(':') { r"\" } else { "" };
    let wide: Vec<u16> = format!(r"\??\{own}{end}").encode_utf16().collect();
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
        Attributes: 0x40,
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
        // STATUS_DELETE_PENDING, which Windows gives as access denied.
        if result.cast_unsigned() == 0xc000_0056 {
            return Err(Errno::NOENT);
        }
        // SAFETY: takes no pointers.
        let code = unsafe { RtlNtStatusToDosError(result) };
        return Err(from_windows(&Error::from_raw_os_error(code.cast_signed())));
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

/// What its attributes say, if it has them.
fn owner_of(file: &File, read_only: bool) -> Owner {
    let mut owner = Owner {
        user: 0,
        group: 0,
        mode: if read_only { 0o555 } else { ANYONE },
    };
    let mut buffer = [0_u32; 1024];
    let mut status = IO_STATUS_BLOCK::default();
    // SAFETY: the buffer says its size.
    let result = unsafe {
        NtQueryEaFile(
            file.as_raw_handle(),
            &mut status,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            0,
            null(),
            0,
            null(),
            1,
        )
    };
    if result < 0 {
        return owner;
    }
    let bytes: Vec<u8> = buffer.iter().flat_map(|n| n.to_le_bytes()).collect();
    let mut at = 0;
    while let Some(head) = bytes.get(at..at + 8) {
        let next = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let start = at + 8;
        let value = start + usize::from(head[5]) + 1;
        if let (Some(name), Some(&[a, b, c, d])) = (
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
    owner
}

/// Where a link of WSL leads.
fn link_of(file: &File) -> Option<String> {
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
    let length = usize::from(u16::from_le_bytes([buffer[4], buffer[5]]));
    let text = buffer.get(12..8 + length.max(4))?;
    (ok != 0).then(|| String::from_utf8_lossy(text).into_owned())
}

/// Where a link of Windows leads, if that can be said with a path of Linux.
fn windows_link(path: &str) -> Option<String> {
    let to = std::fs::read_link(path).ok()?;
    if to.is_absolute() || to.has_root() {
        return None;
    }
    Some(to.to_str()?.replace('\\', "/"))
}

/// An entry, from what the directory says of it. `None` for what cannot be used.
fn entry(directory: &str, name: &str, info: &FILE_FULL_DIR_INFO) -> Option<Entry> {
    let mut path = String::new();
    let mut whole = || {
        path = format!(r"{directory}\{name}");
        path.clone()
    };
    let is = |bit: u32| info.FileAttributes & bit != 0;
    let read_only = is(FILE_ATTRIBUTE_READONLY) && !is(FILE_ATTRIBUTE_DIRECTORY);
    let mut owner = Owner {
        user: 0,
        group: 0,
        mode: if read_only { 0o555 } else { ANYONE },
    };
    let mut what = if is(FILE_ATTRIBUTE_DIRECTORY) {
        What::Directory
    } else {
        What::File(info.EndOfFile.cast_unsigned())
    };
    let mut written = info.LastWriteTime;
    if is(FILE_ATTRIBUTE_REPARSE_POINT) {
        // For these, the size of the attributes is the tag.
        if info.EaSize == LINK {
            let file = open(&whole(), 0, FILE_OPEN, FILE_OPEN_REPARSE_POINT, &[]).ok()?;
            what = What::Link(link_of(&file)?);
            owner.mode = 0o777;
        } else if WINDOWS_LINKS.contains(&info.EaSize) {
            let path = whole();
            if let Some(to) = windows_link(&path) {
                what = What::Link(to);
            } else {
                // What it leads to.
                let file = open(&path, 0, FILE_OPEN, 0, &[]).ok()?;
                let facts = facts(&file).ok()?;
                what = if facts.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                    What::Directory
                } else {
                    What::File(size_of_file(&facts))
                };
                written = written_of(&facts);
            }
        }
    } else if info.EaSize > 0
        && let Ok(file) = open(&whole(), FILE_READ_EA, FILE_OPEN, 0, &[])
    {
        owner = owner_of(&file, read_only);
    }
    Some(Entry {
        name: name_here(name),
        what,
        owner,
        written,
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

fn written_of(facts: &BY_HANDLE_FILE_INFORMATION) -> i64 {
    let time = facts.ftLastWriteTime;
    (u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime)).cast_signed()
}

/// All that there is in a directory.
pub fn list(path: &str) -> Result<Vec<Entry>, Errno> {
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
    Ok(Entry {
        name: name_here(name),
        what: if is_directory {
            What::Directory
        } else {
            What::File(size_of_file(&facts))
        },
        owner: owner_of(&file, is(FILE_ATTRIBUTE_READONLY) && !is_directory),
        written: written_of(&facts),
    })
}

/// Part of a file. What is past its end is not there.
pub fn read(path: &str, start: u64, size: usize) -> Result<Vec<u8>, Errno> {
    let options = FILE_NON_DIRECTORY_FILE;
    let file = open(path, FILE_GENERIC_READ, FILE_OPEN, options, &[])?;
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
    Ok(buffer)
}

/// Opens a file to put it in memory, if it has this size.
pub fn to_map(path: &str, size: u64) -> Option<File> {
    let access = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    let file = open(path, access, FILE_OPEN, FILE_NON_DIRECTORY_FILE, &[]).ok()?;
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
        let _ = std::fs::remove_file(path);
        return Err(Errno::PERM);
    }
    Ok(())
}

/// What to change in a file.
#[derive(Default)]
pub struct Changes<'a> {
    /// Its size.
    pub size: Option<u64>,
    /// What it has, and where.
    pub parts: Vec<(u64, &'a [u8])>,
    /// Whose it is.
    pub owner: Option<Owner>,
    /// When it changed, if that has to be set.
    pub written: Option<i64>,
    /// Whether to wait until the disk has it.
    pub lasts: bool,
}

/// Opens something to change it.
pub fn to_change(path: &str, is_directory: bool) -> Result<File, Errno> {
    let mut access = FILE_GENERIC_READ | FILE_WRITE_EA;
    // FILE_WRITE_ATTRIBUTES
    access |= 0x100;
    if !is_directory {
        access |= FILE_GENERIC_WRITE;
    }
    open(path, access, FILE_OPEN, 0, &[])
}

/// Changes a file or a directory. Returns its size and its time as they are left.
pub fn change(file: &File, is_directory: bool, changes: &Changes) -> Result<(u64, i64), Errno> {
    let bad = |e: Error| from_windows(&e);
    if let Some(size) = changes.size {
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
        let bits = if is_directory { 0o040_000 } else { 0o100_000 };
        let list = attributes(owner, bits);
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
    if changes.lasts && !is_directory {
        let mut status = IO_STATUS_BLOCK::default();
        // Only the contents, and what is needed to find them.
        let how = FLUSH_FLAGS_FILE_DATA_SYNC_ONLY;
        // SAFETY: there are no parameters, and the status is for it.
        let done =
            unsafe { NtFlushBuffersFileEx(file.as_raw_handle(), how, null(), 0, &mut status) };
        // Not all disks know how.
        if done < 0 || changes.owner.is_some() {
            file.sync_all().map_err(bad)?;
        }
    }
    let facts = facts(file)?;
    Ok((size_of_file(&facts), written_of(&facts)))
}

/// The path that Windows gives to something that is there, for the rest of this file.
pub fn real(path: &Path) -> Result<String, String> {
    let bad = |what: String| format!("{}: {what}", path.display());
    let real = std::fs::canonicalize(path).map_err(|e| bad(e.to_string()))?;
    let real = real.into_os_string().into_string();
    real.map_err(|_| bad("not valid Unicode".into()))
}

/// Calls `f` each time that something changes under a directory, with the paths from it. With
/// nothing, there have been too many. Only returns if the directory cannot be watched any more.
pub fn watch(path: &str, mut f: impl FnMut(Vec<String>)) {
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
            size: Some(4),
            parts: vec![(1, b"xy")],
            owner: Some(Owner { user: 9, ..owner }),
            written: Some(ticks((1000, 500))),
            lasts: true,
        };
        let file = to_change(&at("a:1"), false).unwrap();
        let left = change(&file, false, &changes).unwrap();
        assert_eq!(left, (4, ticks((1000, 500))));
        assert_eq!(read(&at("a:1"), 0, 10).unwrap(), b"\0xy\0");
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
