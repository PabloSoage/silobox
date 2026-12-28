//! What is needed of the files of the programs: where they go in memory, how to find who called, and
//! the names of their functions.

use std::ops::Range;
use std::sync::Arc;

use framehop::{ExplicitModuleSectionInfo, Module};
use object::{Object, ObjectSection, ObjectSegment, ObjectSymbol, SymbolKind};

/// The most of a name.
const LONGEST: usize = 4096;

/// A file with code.
#[derive(Default)]
pub struct File {
    /// Where each part goes: place in the file, size there, and address.
    parts: Vec<(u64, u64, u64)>,
    info: ExplicitModuleSectionInfo<Arc<[u8]>>,
    is_wide: bool,
}

impl File {
    /// Reads how to find who called. If the file is not right, it knows nothing.
    pub fn read(bytes: &[u8]) -> Self {
        let Ok(file) = object::File::parse(bytes) else {
            return Self::default();
        };
        let parts = file.segments().map(|s| {
            let (at, size) = s.file_range();
            (at, size, s.address())
        });
        let parts: Vec<_> = parts.collect();
        let place = |name: &str| {
            let section = file.section_by_name(name)?;
            let end = section.address().checked_add(section.size())?;
            Some(section.address()..end)
        };
        let data = |name: &str| {
            let data = file.section_by_name(name)?.data().ok()?;
            (!data.is_empty()).then(|| Arc::from(data))
        };
        let info = ExplicitModuleSectionInfo {
            base_svma: parts.iter().map(|p| p.2).min().unwrap_or(0),
            text_svma: place(".text"),
            text: data(".text"),
            got_svma: place(".got"),
            eh_frame_svma: place(".eh_frame"),
            eh_frame: data(".eh_frame"),
            eh_frame_hdr_svma: place(".eh_frame_hdr"),
            eh_frame_hdr: data(".eh_frame_hdr"),
            debug_frame: data(".debug_frame"),
            ..Default::default()
        };
        Self {
            parts,
            info,
            is_wide: file.is_64(),
        }
    }

    /// The address that the file gives to what is at `offset` in it.
    pub fn address(&self, offset: u64) -> Option<u64> {
        let part = self.parts.iter().find(|p| {
            // What goes with the last page also counts.
            let start = p.0 & !0xfff;
            (start..p.0.saturating_add(p.1).next_multiple_of(4096).max(p.0)).contains(&offset)
        })?;
        Some(part.2.wrapping_add(offset).wrapping_sub(part.0))
    }

    /// How to find who called for the code that is in `range`, whose first byte is the one at
    /// `offset` in the file.
    pub fn module(&self, range: Range<u64>, offset: u64) -> Option<Module<Arc<[u8]>>> {
        if !self.is_wide {
            return None;
        }
        let base = range
            .start
            .wrapping_sub(self.address(offset)?)
            .wrapping_add(self.info.base_svma);
        // It has to be before.
        (base <= range.start)
            .then(|| Module::new(String::new(), range.clone(), base, self.info.clone()))
    }
}

/// The names of the functions of a file.
#[derive(Default)]
pub struct Names {
    /// Where each starts and ends, by its start.
    all: Vec<(u64, u64, String)>,
    /// Where there are functions without a name.
    starts: Vec<u64>,
    /// The code that only leads to other files.
    links: Vec<Range<u64>>,
}

impl Names {
    /// Reads them.
    pub fn read(bytes: &[u8]) -> Self {
        let Ok(file) = object::File::parse(bytes) else {
            return Self::default();
        };
        let mut all = Vec::new();
        for symbol in file.symbols().chain(file.dynamic_symbols()) {
            if symbol.kind() != SymbolKind::Text || symbol.is_undefined() {
                continue;
            }
            let Ok(name) = symbol.name() else { continue };
            if name.is_empty() || name.len() > LONGEST || name.starts_with('$') {
                continue;
            }
            // In ARM, the lowest bit tells the kind of code.
            let start = match file.architecture() {
                object::Architecture::Arm => symbol.address() & !1,
                _ => symbol.address(),
            };
            all.push((start, start.saturating_add(symbol.size()), name.to_owned()));
        }
        // Of several names for the same place, the one that says how large it is, and the shortest.
        all.sort_by(|a, b| {
            (a.0, a.1 == a.0, a.2.len(), &a.2).cmp(&(b.0, b.1 == b.0, b.2.len(), &b.2))
        });
        all.dedup_by_key(|a| a.0);
        let links = file
            .sections()
            .filter(|s| s.name().is_ok_and(|n| n.starts_with(".plt")));
        let links = links.map(|s| s.address()..s.address().saturating_add(s.size()));
        Self {
            all,
            starts: starts(&file).unwrap_or_default(),
            links: links.collect(),
        }
    }

    /// The function at an address of the file, as a person would write it.
    pub fn find(&self, address: u64) -> Option<String> {
        if self.links.iter().any(|l| l.contains(&address)) {
            return Some("[link to another file]".into());
        }
        let after = self.all.partition_point(|a| a.0 <= address);
        let known = after.checked_sub(1).map(|i| &self.all[i]);
        // One of assembler may not say where it ends.
        let known = known.filter(|a| address < a.1 || a.0 == a.1);
        let after = self.starts.partition_point(|&s| s <= address);
        let start = after.checked_sub(1).map(|i| self.starts[i]);
        match known {
            Some(a) if address < a.1 || start.is_none_or(|s| s <= a.0) => Some(plain(&a.2)),
            _ => start.map(|s| format!("[0x{s:x}]")),
        }
    }
}

/// Where the functions that `.eh_frame_hdr` tells about start.
fn starts(file: &object::File<'_>) -> Option<Vec<u64>> {
    let section = file.section_by_name(".eh_frame_hdr")?;
    let data = section.data().ok()?;
    let number = |at: usize| Some(i32::from_le_bytes(*data.get(at..)?.first_chunk()?));
    // Version, and what all the linkers write: numbers of four bytes, from the start of the section.
    if data.get(..4)? != [1, 0x1b, 0x03, 0x3b] {
        return None;
    }
    let count = (number(8)? as u32 as usize).min(data.len() / 8);
    let one = |i: usize| {
        Some(
            section
                .address()
                .wrapping_add_signed(number(12 + i * 8)?.into()),
        )
    };
    let mut all: Vec<u64> = (0..count).map_while(one).collect();
    all.sort_unstable();
    Some(all)
}

/// The name that the function has in its language.
pub fn plain(name: &str) -> String {
    if let Ok(name) = rustc_demangle::try_demangle(name) {
        return format!("{name:#}");
    }
    // Which version of a function it is, in libraries.
    let name = name.split_once("@").map_or(name, |n| n.0);
    if name.starts_with("_Z") {
        let how = cpp_demangle::DemangleOptions::new()
            .no_params()
            .no_return_type();
        let plain = cpp_demangle::Symbol::new(name)
            .ok()
            .and_then(|s| s.demangle_with_options(&how).ok());
        if let Some(plain) = plain.filter(|p| p.len() <= LONGEST) {
            return plain;
        }
    }
    name.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_each_language() {
        assert_eq!(
            plain("_ZN4core3fmt5write17h0123456789abcdefE"),
            "core::fmt::write"
        );
        assert_eq!(plain("_ZN3foo3barEi"), "foo::bar");
        assert_eq!(plain("malloc@@GLIBC_2.2.5"), "malloc");
        assert_eq!(plain("main"), "main");
    }

    #[test]
    fn the_function_of_an_address() {
        let names = Names {
            all: vec![(100, 120, "a".into()), (200, 200, "b".into())],
            starts: vec![100, 150, 300],
            links: std::iter::once(10..20).collect(),
        };
        let find = |at| names.find(at).unwrap_or_default();
        assert_eq!(find(15), "[link to another file]");
        assert_eq!(find(50), "");
        assert_eq!(find(119), "a");
        assert_eq!(find(130), "[0x64]");
        assert_eq!(find(160), "[0x96]");
        assert_eq!(find(210), "b");
        assert_eq!(find(310), "[0x12c]");
    }

    #[test]
    fn a_wrong_file_says_nothing() {
        let file = File::read(b"\x7fELF nothing more");
        assert!(file.address(0).is_none());
        assert!(Names::read(b"").find(0).is_none());
    }
}
