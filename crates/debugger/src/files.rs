//! The files of the container, for debuggers to find the names and the lines of its programs.

use std::collections::BTreeMap;
use std::fs::{File, Metadata};
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::PathBuf;

use crate::packets::{LARGEST, number, pair, unhex};

/// The files that are open.
#[derive(Default)]
pub struct Files(BTreeMap<u64, File>);

fn path(text: &str) -> Option<PathBuf> {
    let bytes = unhex(text.as_bytes())?;
    Some(std::ffi::OsStr::from_bytes(&bytes).into())
}

/// `struct stat`, as the protocol wants it.
fn facts(of: &Metadata) -> Vec<u8> {
    let mut out = Vec::new();
    let short = [of.dev(), of.ino(), of.mode().into(), of.nlink()];
    let owner = [of.uid().into(), of.gid().into(), of.rdev()];
    for word in short.into_iter().chain(owner) {
        out.extend((word as u32).to_be_bytes());
    }
    for word in [of.size(), of.blksize(), of.blocks()] {
        out.extend(word.to_be_bytes());
    }
    for time in [of.atime(), of.mtime(), of.ctime()] {
        out.extend((time as u32).to_be_bytes());
    }
    out
}

fn wrong(error: &std::io::Error) -> Vec<u8> {
    // The numbers are the ones of the protocol, that has few.
    let number = match error.kind() {
        ErrorKind::NotFound => 2,
        ErrorKind::PermissionDenied => 0xd,
        ErrorKind::NotADirectory => 0x14,
        ErrorKind::IsADirectory => 0x15,
        _ => 0x270f,
    };
    format!("F-1,{number:x}").into_bytes()
}

fn with(bytes: &[u8]) -> Vec<u8> {
    let mut out = format!("F{:x};", bytes.len()).into_bytes();
    out.extend(bytes);
    out
}

impl Files {
    /// Does what follows `vFile:`. `None` if it is not known.
    pub fn serve(&mut self, text: &str) -> Option<Vec<u8>> {
        let (what, rest) = text.split_once(':')?;
        Some(match what {
            // They are always the ones that this program sees.
            "setfs" => b"F0".to_vec(),
            "open" => {
                let mut parts = rest.split(',');
                let file = path(parts.next()?)?;
                let flags = number(parts.next()?)?;
                if flags & 3 != 0 {
                    // Only to read.
                    return Some(b"F-1,1e".to_vec());
                }
                match File::open(file) {
                    Err(error) => wrong(&error),
                    Ok(file) => {
                        let next = self.0.keys().next_back().map_or(1, |last| last + 1);
                        self.0.insert(next, file);
                        format!("F{next:x}").into_bytes()
                    }
                }
            }
            "close" => match self.0.remove(&number(rest)?) {
                Some(_) => b"F0".to_vec(),
                None => b"F-1,9".to_vec(),
            },
            "pread" => {
                let (which, rest) = rest.split_once(',')?;
                let (size, at) = pair(rest)?;
                let Some(file) = self.0.get(&number(which)?) else {
                    return Some(b"F-1,9".to_vec());
                };
                // In the worst case, each byte takes two.
                let mut piece = vec![0; (size as usize).min(LARGEST / 2 - 32)];
                match file.read_at(&mut piece, at) {
                    Err(error) => wrong(&error),
                    Ok(size) => with(&piece[..size]),
                }
            }
            "fstat" => match self.0.get(&number(rest)?).map(File::metadata) {
                None => b"F-1,9".to_vec(),
                Some(Err(error)) => wrong(&error),
                Some(Ok(of)) => with(&facts(&of)),
            },
            "stat" | "lstat" => {
                let file = path(rest)?;
                let of = match what {
                    "stat" => file.metadata(),
                    _ => file.symlink_metadata(),
                };
                match of {
                    Err(error) => wrong(&error),
                    Ok(of) => with(&facts(&of)),
                }
            }
            "readlink" => match std::fs::read_link(path(rest)?) {
                Err(error) => wrong(&error),
                Ok(to) => with(to.as_os_str().as_bytes()),
            },
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packets::hex;

    #[test]
    fn a_file_is_read_and_nothing_is_written() {
        let mut files = Files::default();
        let name = hex(b"/proc/self/exe");
        assert_eq!(files.serve(&format!("open:{name},0,0")).unwrap(), b"F1");
        assert_eq!(files.serve("pread:1,4,0").unwrap(), b"F4;\x7fELF");
        assert_eq!(files.serve("fstat:1").unwrap().len(), 4 + 64);
        assert_eq!(files.serve("close:1").unwrap(), b"F0");
        assert_eq!(files.serve("close:1").unwrap(), b"F-1,9");
        assert_eq!(files.serve(&format!("open:{name},1,0")).unwrap(), b"F-1,1e");
        let missing = hex(b"/nothing/here");
        assert_eq!(
            files.serve(&format!("open:{missing},0,0")).unwrap(),
            b"F-1,2"
        );
    }
}
