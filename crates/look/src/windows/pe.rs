//! Which function of which file an address is in.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use silobox_profile::Frame;

/// The most functions that are told of each place.
const DEEP: usize = 24;
/// The biggest file that is read to know its functions.
const BIGGEST: u64 = 300 << 20;

/// A program or a library.
#[derive(Default)]
struct File {
    /// The functions that it gives to others, by where they start.
    functions: BTreeMap<u32, String>,
    /// Its parts: where they go, how big, and where they are in the file.
    parts: Vec<[u32; 3]>,
    bytes: Vec<u8>,
    is_narrow: bool,
}

fn two(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn four(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

impl File {
    fn read(bytes: Vec<u8>) -> Self {
        let mut file = Self {
            bytes,
            ..Self::default()
        };
        // One that is broken has what could be read.
        let _ = file.understand();
        file
    }

    fn understand(&mut self) -> Option<()> {
        let head = four(&self.bytes, 0x3c)? as usize;
        if self.bytes.get(head..head + 4)? != b"PE\0\0" {
            return None;
        }
        let count = two(&self.bytes, head + 6)?;
        let size = usize::from(two(&self.bytes, head + 20)?);
        let more = head + 24;
        self.is_narrow = two(&self.bytes, more)? == 0x10b;
        for i in 0..usize::from(count) {
            let at = more + size + i * 40;
            let size = four(&self.bytes, at + 8)?.max(four(&self.bytes, at + 16)?);
            let part = [
                four(&self.bytes, at + 12)?,
                size,
                four(&self.bytes, at + 20)?,
            ];
            self.parts.push(part);
        }
        let table = four(&self.bytes, more + if self.is_narrow { 96 } else { 112 })?;
        let table = self.place(table)?;
        let count = four(&self.bytes, table + 24)?.min(100_000) as usize;
        let list = |at| self.place(four(&self.bytes, table + at)?);
        let (places, names, numbers) = (list(28)?, list(32)?, list(36)?);
        let mut functions = BTreeMap::new();
        for i in 0..count {
            let one = || {
                let name = self.place(four(&self.bytes, names + i * 4)?)?;
                let name = self.bytes.get(name..)?.split(|b| *b == 0).next()?;
                let number = usize::from(two(&self.bytes, numbers + i * 2)?);
                let name = String::from_utf8_lossy(&name[..name.len().min(200)]);
                Some((four(&self.bytes, places + number * 4)?, name.into_owned()))
            };
            functions.extend(one());
        }
        self.functions = functions;
        Some(())
    }

    /// Where in the file something is that goes there.
    fn place(&self, at: u32) -> Option<usize> {
        let part = self
            .parts
            .iter()
            .find(|[start, size, _]| at.checked_sub(*start).is_some_and(|more| more < *size))?;
        Some((at - part[0]) as usize + part[2] as usize)
    }

    fn name(&self, at: u32) -> String {
        // The others that are between two of them have no name here.
        let last = self.functions.range(..=at).next_back();
        last.map_or_else(String::new, |(start, name)| match at - start {
            0 => name.clone(),
            more => format!("{name}+0x{more:x}"),
        })
    }

    /// The instructions around a place, whose address in the program is `address`.
    fn code(&self, at: u32, address: u64) -> Vec<String> {
        const AROUND: usize = 256;
        let Some(place) = self.place(at) else {
            return Vec::new();
        };
        let start = place.saturating_sub(AROUND);
        let end = (place + AROUND).min(self.bytes.len());
        let Some(bytes) = self.bytes.get(start..end) else {
            return Vec::new();
        };
        let before = place - start;
        silobox_profile::around(
            bytes,
            address.wrapping_sub(before as u64),
            before,
            self.is_narrow,
        )
    }
}

/// What each process has loaded, by where it ends.
#[derive(Default)]
pub struct Modules {
    all: HashMap<u32, BTreeMap<u64, (u64, String)>>,
    files: HashMap<String, Arc<File>>,
}

impl Modules {
    pub fn add(&mut self, process: u32, at: u64, size: u64, path: String) {
        let all = self.all.entry(process).or_default();
        all.insert(at.wrapping_add(size), (at, path));
    }

    fn file(&mut self, path: &str) -> Arc<File> {
        if let Some(file) = self.files.get(path) {
            return Arc::clone(file);
        }
        let size = std::fs::metadata(path).map_or(0, |m| m.len());
        let bytes = (size <= BIGGEST)
            .then(|| std::fs::read(path).ok())
            .flatten();
        let file = Arc::new(File::read(bytes.unwrap_or_default()));
        self.files.insert(path.to_owned(), Arc::clone(&file));
        file
    }

    /// Names the calls of a process, the last one first.
    pub fn frames(&mut self, process: u32, calls: &[u64]) -> Vec<Frame> {
        let mut out = Vec::new();
        let mut has_code = false;
        for &address in calls.iter().filter(|call| *call >> 63 == 0).take(DEEP) {
            let found = self.all.get(&process).and_then(|all| {
                let (_, (start, path)) = all.range(address + 1..).next()?;
                (*start <= address).then(|| (*start, path.clone()))
            });
            let Some((start, path)) = found else {
                out.push(Frame {
                    // Nothing was loaded there: it was written by somebody.
                    file: "(code in no file)".into(),
                    function: String::new(),
                    address,
                    is_guess: false,
                    code: Vec::new(),
                });
                continue;
            };
            let file = self.file(&path);
            let at = (address - start) as u32;
            let is_own = !path.to_lowercase().contains(r":\windows\");
            let code = if is_own && !has_code {
                has_code = true;
                file.code(at, u64::from(at))
            } else {
                Vec::new()
            };
            out.push(Frame {
                function: file.name(at),
                file: path,
                address: at.into(),
                is_guess: false,
                code,
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn functions_of_windows_have_names() {
        let path = r"C:\Windows\System32\kernel32.dll";
        let file = File::read(std::fs::read(path).unwrap());
        let (&at, name) = file
            .functions
            .iter()
            .find(|(_, n)| *n == "CreateFileW")
            .unwrap();
        assert_eq!(name, &file.name(at));
        let mut modules = Modules::default();
        modules.add(7, 0x1000_0000, 0x100_0000, path.into());
        let frames = modules.frames(7, &[u64::MAX, 0x1000_0000 + u64::from(at) + 2, 5]);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].function, "CreateFileW+0x2");
        assert_eq!(frames[1].file, "(code in no file)");
    }

    #[test]
    fn what_is_broken_has_nothing() {
        let whole = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        for size in (0..4096).step_by(7) {
            File::read(whole[..size].to_vec());
        }
        let mut odd = whole[..4096].to_vec();
        for at in (0..odd.len()).step_by(3) {
            odd[at] ^= 0xff;
            File::read(odd.clone());
        }
    }
}
