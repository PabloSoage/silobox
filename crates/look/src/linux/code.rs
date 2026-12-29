//! The code that each process has in its memory, to know which of its functions asked for something.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::ops::Range;
use std::os::unix::fs::FileExt;

use silobox_profile::{Collector, Frame, Map, Place as From, Registers};

use super::perf::Place;

/// The largest file whose functions are looked at.
const LARGEST: u64 = 512 << 20;
/// The most of one piece of code that is kept.
const PIECE: u64 = 1 << 20;

#[derive(Clone)]
struct Piece {
    range: Range<u64>,
    offset: u64,
    path: String,
}

/// Of all of them.
#[derive(Default)]
pub struct Code {
    pieces: HashMap<u32, Vec<Piece>>,
    files: HashMap<String, u64>,
    collector: Collector,
}

impl Code {
    /// A process has a file, or something else, in its memory.
    pub fn add(&mut self, process: u32, (at, size, offset): (u64, u64, u64), path: String) {
        let all = self.pieces.entry(process).or_default();
        let range = at..at.saturating_add(size);
        all.retain(|p| p.range.end <= range.start || p.range.start >= range.end);
        all.push(Piece {
            range,
            offset,
            path,
        });
    }

    /// It starts with what the one that made it has.
    pub fn born(&mut self, process: u32, from: u32) {
        let all = self.pieces.get(&from).cloned().unwrap_or_default();
        self.pieces.insert(process, all);
    }

    /// It is another program, or none any more.
    pub fn forget(&mut self, process: u32) {
        self.pieces.remove(&process);
    }

    /// The functions that were running in a process, from the innermost.
    pub fn frames(&mut self, process: u32, place: &Place) -> Vec<Frame> {
        let all = self.pieces.get(&process).cloned().unwrap_or_default();
        let maps = all.into_iter().map(|piece| Map {
            place: self.origin(&piece),
            range: piece.range,
        });
        let maps = maps.collect();
        let [at, stack, frame, link] = place.registers;
        let registers = Registers {
            at,
            stack,
            frame,
            link,
        };
        self.collector.who(maps, false, registers, &place.stack)
    }

    fn origin(&mut self, piece: &Piece) -> From {
        match piece.path.as_str() {
            "[vdso]" => return From::Other("[vdso]"),
            path if !path.starts_with('/') || path.starts_with("//") => return From::Written,
            _ => {}
        }
        if let Some(&number) = self.files.get(&piece.path) {
            return From::File(number, piece.offset);
        }
        let number = self.files.len() as u64 + 1;
        let size = fs::metadata(&piece.path).map_or(0, |about| about.len());
        // One that is not there any more has no functions to look for.
        let bytes = (size <= LARGEST)
            .then(|| fs::read(&piece.path).ok())
            .flatten();
        let bytes = Box::new(bytes.unwrap_or_default());
        self.collector.add_file(number, piece.path.clone(), bytes);
        self.files.insert(piece.path.clone(), number);
        From::File(number, piece.offset)
    }
}

/// A part of the memory of a process, up to where it can be read. Nothing if there is only zeros.
pub fn read(process: u32, range: Range<u64>) -> Option<Vec<u8>> {
    let size = range.end.checked_sub(range.start)?.min(PIECE);
    let memory = File::open(format!("/proc/{process}/mem")).ok()?;
    let mut bytes = vec![0; size as usize];
    let count = memory.read_at(&mut bytes, range.start).ok()?;
    bytes.truncate(count);
    // Most of what is asked for is not used.
    let used = bytes.iter().rposition(|b| *b != 0)? + 1;
    bytes.truncate(used);
    Some(bytes)
}

/// Where a process has memory that it can write and run, and is of no file that is there.
pub fn writable(process: u32) -> Vec<Range<u64>> {
    let Ok(file) = File::open(format!("/proc/{process}/maps")) else {
        return Vec::new();
    };
    let one = |line: String| {
        let mut words = line.split_ascii_whitespace();
        let (start, end) = words.next()?.split_once('-')?;
        let is_so = words.next()?.starts_with("rwx");
        // What is shared with others is of a file without a name.
        let is_so = is_so && (words.nth(2)? == "0" || line.ends_with("(deleted)"));
        let number = |text| u64::from_str_radix(text, 16).ok();
        is_so.then_some(number(start)?..number(end)?)
    };
    let lines = BufReader::new(file).lines().map_while(Result::ok);
    lines.filter_map(one).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_piece_takes_the_place_of_what_was_there() {
        let mut code = Code::default();
        code.add(1, (0x1000, 0x1000, 0), "/a".into());
        code.add(1, (0x3000, 0x1000, 0), "/b".into());
        code.add(1, (0x1800, 0x1000, 0), "/c".into());
        code.born(2, 1);
        let paths: Vec<_> = code.pieces[&2].iter().map(|p| p.path.as_str()).collect();
        assert_eq!(paths, ["/b", "/c"]);
        code.forget(1);
        assert!(!code.pieces.contains_key(&1));
    }

    #[test]
    fn the_memory_of_a_process_is_read() {
        let text = b"what is here\0\0\0";
        let at = text.as_ptr() as u64;
        let me = std::process::id();
        assert_eq!(read(me, at..at + 15).as_deref(), Some(&b"what is here"[..]));
        assert_eq!(read(me, 0..10), None);
    }
}
