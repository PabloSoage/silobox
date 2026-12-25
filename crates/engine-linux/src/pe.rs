//! What has to be known of the libraries of Windows, for the programs of Linux that have them inside,
//! such as SQL Server.

use std::ops::Range;

/// The headers are in the first bytes.
pub const HEADER: usize = 4096;

/// How much an image takes in memory, and where in it there is code. `None` if it is not one.
/// `read` gives a number of the image, by its place in memory.
pub fn code(header: &[u8], read: impl Fn(u64) -> Option<u32>) -> Option<(u64, Vec<Range<u64>>)> {
    const RUNS: u32 = 0x2000_0000;
    /// The mark of the images of 64 bits.
    const WIDE: u16 = 0x20b;
    /// Where they tell where the header of .NET is, from the options, and how many of those
    /// places they have.
    const NET: usize = 112 + 14 * 8;
    const COUNT: usize = 108;
    /// Whether there is only code of .NET, which is not for the processor.
    const ONLY_NET: u32 = 1;
    let short = |at: usize| Some(u16::from_le_bytes(*header.get(at..)?.first_chunk()?));
    let long = |at: usize| Some(u32::from_le_bytes(*header.get(at..)?.first_chunk()?));
    if !header.starts_with(b"MZ") {
        return None;
    }
    let start = long(0x3c)? as usize;
    if !header.get(start..)?.starts_with(b"PE\0\0") {
        return None;
    }
    let options = start + 24;
    let sections = options + usize::from(short(start + 20)?);
    let mut parts = Vec::new();
    let size = u64::from(long(options + 56)?);
    if short(options)? != WIDE {
        return Some((size, parts));
    }
    let net = if long(options + COUNT)? > 14 {
        long(options + NET)?
    } else {
        0
    };
    if net != 0 && read(u64::from(net) + 16).is_none_or(|flags| flags & ONLY_NET != 0) {
        return Some((size, parts));
    }
    for i in 0..usize::from(short(start + 6)?) {
        let section = sections + i * 40;
        if long(section + 36)? & RUNS != 0 {
            let at = u64::from(long(section + 12)?);
            parts.push(at..at + u64::from(long(section + 8)?));
        }
    }
    Some((size, parts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_code_of_a_library_is_code() {
        let system = std::env::var("SystemRoot").unwrap();
        let file = std::fs::read(format!(r"{system}\System32\kernel32.dll")).unwrap();
        let (size, parts) = code(&file[..HEADER], |_| None).unwrap();
        assert!(!parts.is_empty());
        assert!(parts.iter().all(|p| p.start >= 4096 && p.end <= size));
        assert!(code(b"MZ", |_| None).is_none());
        assert!(code(&[0; HEADER], |_| None).is_none());
        // The same, as if all of it was of .NET.
        let options = u32::from_le_bytes(*file[0x3c..].first_chunk().unwrap()) as usize + 24;
        let mut file = file[..HEADER].to_vec();
        file[options + 112 + 14 * 8] = 8;
        assert!(code(&file, |_| Some(1)).unwrap().1.is_empty());
        assert!(!code(&file, |_| Some(0)).unwrap().1.is_empty());
    }
}
