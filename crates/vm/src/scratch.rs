//! The disk where a machine has what its container changes, for as long as it runs: a file that only takes what is written in
//! it, with an empty ext4 in it. Nothing outlives the machine, so it has no journal.

use std::fs::File;
use std::io;
use std::path::Path;

use crate::moves;

const BLOCK: u64 = 4096;
/// Blocks and inodes of each group.
const BLOCKS: u64 = 32768;
const INODES: u64 = 8192;
const INODE: u64 = 256;
const TABLE: u64 = INODES * INODE / BLOCK;
/// Those that ext4 keeps for itself.
const KEPT: u64 = 10;
const NAME: [u8; 16] = *b"silobox, scratch";
const GROUP: u64 = BLOCKS * BLOCK;
/// The least and the most that it can have. The larger, the longer that it takes to begin and to be deleted, even if it is
/// empty: with 900 GB, 30 ms more than with these.
const LEAST: u64 = 8 << 30;
const MOST: u64 = 256 << 30;

/// Makes one in that folder, as large as what is free there. It is gone when it is closed.
pub fn new(folder: &Path) -> io::Result<File> {
    let free = folder
        .to_str()
        .and_then(moves::space)
        .map_or(LEAST, |s| s.1);
    let file = own(folder)?;
    let size = free.clamp(LEAST, MOST) / GROUP * GROUP;
    file.set_len(size)?;
    for (at, data) in empty(size / GROUP) {
        write(&file, at, &data)?;
    }
    Ok(file)
}

fn name(folder: &Path) -> std::path::PathBuf {
    folder.join(format!("scratch-{}", std::process::id()))
}

#[cfg(windows)]
fn own(folder: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_DELETE_ON_CLOSE,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .share_mode(0)
        // So Windows only writes it when it lacks memory.
        .attributes(FILE_ATTRIBUTE_TEMPORARY)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(name(folder))?;
    let (none, mut size) = (std::ptr::null_mut(), 0);
    // SAFETY: it reads nothing and has nothing to say, but how much it has said.
    let done = unsafe {
        let own = file.as_raw_handle();
        DeviceIoControl(
            own,
            FSCTL_SET_SPARSE,
            none,
            0,
            none,
            0,
            &mut size,
            std::ptr::null_mut(),
        )
    };
    match done {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(file),
    }
}

#[cfg(unix)]
fn own(folder: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let name = name(folder);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&name)?;
    std::fs::remove_file(name)?;
    Ok(file)
}

fn write(file: &File, at: u64, data: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    return std::os::unix::fs::FileExt::write_all_at(file, data, at);
    #[cfg(windows)]
    {
        let mut done = 0;
        while done < data.len() {
            use std::os::windows::fs::FileExt;
            done += file.seek_write(&data[done..], at + done as u64)?;
        }
        Ok(())
    }
}

/// Whether a group has a copy of what tells of them all.
fn has_copy(group: u64) -> bool {
    let is_power = |of: u64| {
        let mut one = of;
        while one < group {
            one *= of;
        }
        one == group
    };
    group < 2 || [3, 5, 7].into_iter().any(is_power)
}

/// What has to be written, and where, for an empty ext4 of so many groups. The rest is zero.
fn empty(groups: u64) -> Vec<(u64, Vec<u8>)> {
    let tellers = (groups * 32).div_ceil(BLOCK);
    let mut all = Vec::new();
    let mut about = Vec::with_capacity((groups * 32) as usize);
    let mut free = 0;
    for group in 0..groups {
        let first = group * BLOCKS + if has_copy(group) { 1 + tellers } else { 0 };
        let used = first - group * BLOCKS + 2 + TABLE;
        // The first has what its root lists too.
        let is_first = group == 0;
        let left = BLOCKS - used - u64::from(is_first);
        free += left;
        let unused = INODES - if is_first { KEPT } else { 0 };
        let mut one = [0; 32];
        one[0..4].copy_from_slice(&(first as u32).to_le_bytes());
        one[4..8].copy_from_slice(&(first as u32 + 1).to_le_bytes());
        one[8..12].copy_from_slice(&(first as u32 + 2).to_le_bytes());
        one[12..14].copy_from_slice(&(left as u16).to_le_bytes());
        one[14..16].copy_from_slice(&(unused as u16).to_le_bytes());
        one[16] = u8::from(is_first);
        // That its inodes are zero already, and that Linux has to make its maps.
        // The last one, never: it could be shorter than the others.
        let is_last = group == groups - 1;
        one[18] = match (is_first, is_last) {
            (true, _) => 4,
            (_, true) => 5,
            _ => 7,
        };
        one[28..30].copy_from_slice(&(unused as u16).to_le_bytes());
        let mut sum = sum(!0, &NAME);
        sum = self::sum(sum, &(group as u32).to_le_bytes());
        sum = self::sum(sum, &one[..30]);
        one[30..].copy_from_slice(&sum.to_le_bytes());
        about.extend(one);
        if is_last && !is_first {
            let mut blocks = vec![0; BLOCK as usize];
            fill(&mut blocks, used);
            all.push((first * BLOCK, blocks));
        }
        if is_first {
            let mut blocks = vec![0; BLOCK as usize];
            fill(&mut blocks, used + 1);
            all.push((first * BLOCK, blocks));
            let mut inodes = vec![0; BLOCK as usize];
            fill(&mut inodes, KEPT);
            // There are no more than those.
            inodes[INODES as usize / 8..].fill(0xff);
            all.push(((first + 1) * BLOCK, inodes));
            all.push(((first + 2) * BLOCK + INODE, root(used as u32)));
            let mut list = vec![0; BLOCK as usize];
            list[..9].copy_from_slice(&[2, 0, 0, 0, 12, 0, 1, 2, b'.']);
            let rest = (BLOCK as u16 - 12).to_le_bytes();
            list[12..22].copy_from_slice(&[2, 0, 0, 0, rest[0], rest[1], 2, 2, b'.', b'.']);
            all.push((used * BLOCK, list));
        }
    }
    all.push((BLOCK, about));

    let mut head = vec![0; 1024];
    let mut put = |at: usize, value: u32| head[at..at + 4].copy_from_slice(&value.to_le_bytes());
    put(0, (groups * INODES) as u32);
    put(4, (groups * BLOCKS) as u32);
    put(12, free as u32);
    put(16, (groups * INODES - KEPT) as u32);
    put(24, 2);
    put(28, 2);
    put(32, BLOCKS as u32);
    put(36, BLOCKS as u32);
    put(40, INODES as u32);
    // Never to be checked; what it is, and that it is whole; and to go on if something is wrong.
    put(52, 0xffff_0000);
    put(56, 0x0001_ef53);
    put(60, 1);
    put(76, 1);
    put(84, 11);
    put(88, INODE as u32);
    // Attributes, and folders with an index. Kinds in folders, and extents. Few copies, large files, sums of the groups,
    // many folders in one, and larger inodes.
    put(92, 0x28);
    put(96, 0x42);
    put(100, 0x7b);
    for (i, part) in NAME.chunks(4).enumerate() {
        put(
            0x68 + i * 4,
            u32::from_le_bytes([part[0], part[1], part[2], part[3]]),
        );
        put(0xec + i * 4, 0x5109_b0c5 ^ i as u32);
    }
    put(0xfc, 1);
    put(0x15c, 32 | 32 << 16);
    put(0x160, 1);
    all.push((1024, head));
    all
}

/// Its first folder, whose list is there.
fn root(list: u32) -> Vec<u8> {
    let mut one = vec![0; INODE as usize];
    one[0..2].copy_from_slice(&0o40755_u16.to_le_bytes());
    one[4..8].copy_from_slice(&(BLOCK as u32).to_le_bytes());
    one[26] = 2;
    one[28] = (BLOCK / 512) as u8;
    one[32..36].copy_from_slice(&0x8_0000_u32.to_le_bytes());
    // Only one extent, of one block.
    one[40..48].copy_from_slice(&[0x0a, 0xf3, 1, 0, 4, 0, 0, 0]);
    one[56] = 1;
    one[60..64].copy_from_slice(&list.to_le_bytes());
    one[128] = 32;
    one
}

/// Sets the first bits.
fn fill(map: &mut [u8], count: u64) {
    let count = count as usize;
    map[..count / 8].fill(0xff);
    map[count / 8] = ((1_u16 << (count % 8)) - 1) as u8;
}

/// CRC-16, as ext4 wants it.
fn sum(start: u16, data: &[u8]) -> u16 {
    data.iter().fold(start, |sum, byte| {
        (0..8).fold(sum ^ u16::from(*byte), |sum, _| {
            sum >> 1 ^ if sum & 1 != 0 { 0xa001 } else { 0 }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_are_where_ext4_looks_for_them() {
        let all: Vec<_> = (0..130).filter(|g| has_copy(*g)).collect();
        assert_eq!(all, [0, 1, 3, 5, 7, 9, 25, 27, 49, 81, 125]);
    }

    #[test]
    fn sums_are_right() {
        assert_eq!(sum(0, b"123456789"), 0xbb3d);
    }

    /// Whoever has the tools of ext4 can look at it: `SILOBOX_SCRATCH=FILE`, and then `e2fsck -fn FILE`.
    #[test]
    fn nothing_is_written_twice() {
        let mut all = empty(100);
        all.sort_by_key(|one| one.0);
        for pair in all.windows(2) {
            assert!(pair[0].0 + pair[0].1.len() as u64 <= pair[1].0);
        }
        if let Some(path) = std::env::var_os("SILOBOX_SCRATCH") {
            let file = File::create(path).unwrap();
            file.set_len(100 * GROUP).unwrap();
            for (at, data) in all {
                write(&file, at, &data).unwrap();
            }
        }
    }

    /// How much of the disk of the computer it has.
    #[cfg(windows)]
    fn taken(file: &File) -> u64 {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_STANDARD_INFO, FileStandardInfo, GetFileInformationByHandleEx,
        };
        let mut about = FILE_STANDARD_INFO::default();
        let size = size_of_val(&about) as u32;
        // SAFETY: that is the structure of this class, and its size.
        let done = unsafe {
            let to = (&raw mut about).cast();
            GetFileInformationByHandleEx(file.as_raw_handle(), FileStandardInfo, to, size)
        };
        assert_ne!(done, 0);
        about.AllocationSize as u64
    }

    #[cfg(unix)]
    fn taken(file: &File) -> u64 {
        use std::os::unix::fs::MetadataExt;
        file.metadata().unwrap().blocks() * 512
    }

    #[test]
    fn what_is_forgotten_takes_no_place() {
        const SIZE: u64 = 64 << 20;
        let file = new(&std::env::temp_dir()).unwrap();
        let empty = taken(&file);
        write(&file, GROUP, &vec![7; SIZE as usize]).unwrap();
        file.sync_all().unwrap();
        let full = taken(&file);
        assert!(full >= empty + SIZE, "{empty} {full}");
        moves::forget(&file, GROUP, SIZE).unwrap();
        file.sync_all().unwrap();
        let after = taken(&file);
        assert!(after <= empty + (1 << 20), "{empty} {full} {after}");
    }
}
