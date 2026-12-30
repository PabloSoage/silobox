//! Puts a program in memory, with the stack that Linux would give it.

use std::ops::Range;

use crate::calls::MAP_FROM;
use crate::data::Data;
use crate::errno::Errno;
use crate::facts;
use crate::files::random;
#[cfg(windows)]
use crate::memory::{Kept, Snapshot};
use crate::memory::{Mapped, Memory, PAGE, Rights, UNDER_STACK};
#[cfg(windows)]
use crate::rewrite;
use crate::rewrite::{Codes, Origin};
use crate::tree::{Kind, ROOT, Tree};
use crate::users::User;
use crate::vdso;

/// The stack of a program that says nothing of it.
pub const STACK: u64 = 8 << 20;
const FILE_HEADER: usize = 64;
const PART_HEADER: usize = 56;

/// Where a program starts.
#[derive(Debug, Clone, Copy)]
pub struct Start {
    /// Its first instruction.
    pub entry: u64,
    /// Its stack.
    pub stack: u64,
    /// Whether it is of 32 bits.
    pub is_narrow: bool,
    /// Where what it is told of itself is, and its size.
    pub facts: (u64, u64),
}

/// A piece of the file that goes to memory.
struct Part {
    rights: Rights,
    address: u64,
    contents: Range<usize>,
    size: u64,
}

struct Elf {
    /// Whether it is of 32 bits.
    is_narrow: bool,
    movable: bool,
    entry: u64,
    parts: Vec<Part>,
    /// Address and count of the headers of its parts.
    headers: (u64, u64),
    /// Path of the program that loads this one.
    interpreter: Option<String>,
    /// Made by the compiler of Go, whose threads have stacks of a few kilobytes.
    is_go: bool,
}

fn number(bytes: &[u8], at: usize, size: usize) -> Result<u64, Errno> {
    let bytes = bytes.get(at..at + size).ok_or(Errno::NOEXEC)?;
    Ok(bytes
        .iter()
        .rev()
        .fold(0, |all, &byte| all << 8 | u64::from(byte)))
}

/// Where things are in a file of 64 bits, or in one of 32.
struct Layout {
    is_narrow: bool,
    /// Size of an address.
    word: usize,
    /// In the header: where the parts and the sections are, their sizes and counts.
    parts: usize,
    sections: usize,
    counts: usize,
    /// Sizes of what tells about each one.
    part: usize,
    section: usize,
}

const WIDE: Layout = Layout {
    is_narrow: false,
    word: 8,
    parts: 32,
    sections: 40,
    counts: 54,
    part: PART_HEADER,
    section: 64,
};

const NARROW: Layout = Layout {
    is_narrow: true,
    word: 4,
    parts: 28,
    sections: 32,
    counts: 42,
    part: 32,
    section: 40,
};

/// The layout of a file, by its first bytes: the size, and the least significant byte first.
fn layout(file: &[u8]) -> Option<&'static Layout> {
    match file.get(..6)? {
        b"\x7fELF\x02\x01" => Some(&WIDE),
        b"\x7fELF\x01\x01" if facts::NARROW_PROGRAMS.is_some() => Some(&NARROW),
        _ => None,
    }
}

/// Whether a file is of a program of 32 bits that can run here.
pub fn is_narrow(file: &[u8]) -> bool {
    layout(file).is_some_and(|l| l.is_narrow)
}

fn read(file: &[u8]) -> Result<Elf, Errno> {
    let layout = layout(file).ok_or(Errno::NOEXEC)?;
    let word = layout.word;
    let wanted = match layout.is_narrow {
        true => facts::NARROW_PROGRAMS,
        false => Some(facts::PROGRAMS),
    };
    if file.len() < FILE_HEADER || Some(number(file, 18, 2)?) != wanted {
        return Err(Errno::NOEXEC);
    }
    let movable = match number(file, 16, 2)? {
        2 => false,
        3 => true,
        _ => return Err(Errno::NOEXEC),
    };
    let table = number(file, layout.parts, word)? as usize;
    let count = number(file, layout.counts + 2, 2)?;
    if number(file, layout.counts, 2)? != layout.part as u64 || table > file.len() {
        return Err(Errno::NOEXEC);
    }
    let mut elf = Elf {
        is_narrow: layout.is_narrow,
        movable,
        entry: number(file, 24, word)?,
        parts: Vec::new(),
        headers: (0, count),
        interpreter: None,
        is_go: false,
    };
    for i in 0..count as usize {
        let at = table + i * layout.part;
        // Where it is in the file, where it goes, twice, and its sizes. In one of them the rights are
        // before, and in the other after.
        let field = |index| number(file, at + word + index * word, word);
        let (offset, address) = (field(0)?, field(1)?);
        let (in_file, size) = (field(3)?, field(4)?);
        let rights = if layout.is_narrow { 24 } else { 4 };
        let end = offset.checked_add(in_file).ok_or(Errno::NOEXEC)?;
        let contents = offset as usize..end as usize;
        if end > file.len() as u64 {
            return Err(Errno::NOEXEC);
        }
        match number(file, at, 4)? {
            1 if size > 0 => {
                let flags = number(file, at + rights, 4)? as u32;
                let bits = if layout.is_narrow { 32 } else { 47 };
                if in_file > size || address.checked_add(size).is_none_or(|end| end >> bits != 0) {
                    return Err(Errno::NOEXEC);
                }
                if contents.contains(&table) {
                    elf.headers.0 = address + (table as u64 - offset);
                }
                elf.parts.push(Part {
                    // The bits are the same, in the opposite order.
                    rights: Rights(flags >> 2 & 1 | flags & 2 | (flags & 1) << 2),
                    address,
                    contents,
                    size,
                });
            }
            3 => {
                let path = file[contents].split(|&b| b == 0).next();
                elf.interpreter = path.map(|p| String::from_utf8_lossy(p).into_owned());
            }
            // A note: sizes of its author and of the rest, its kind, and its author.
            4 => elf.is_go |= file[contents].get(12..16) == Some(b"Go\0\0"),
            _ => {}
        }
    }
    if elf.parts.is_empty() {
        return Err(Errno::NOEXEC);
    }
    Ok(elf)
}

/// Size of the start of a file, that says where everything is.
pub const HEADER: u64 = 64;

/// Where the table of its sections is in a file.
pub fn sections(file: &[u8]) -> Option<Range<u64>> {
    let layout = layout(file)?;
    let get = |at, size| number(file, at, size).ok();
    let table = get(layout.sections, layout.word)?;
    let (size, count) = (get(layout.counts + 4, 2)?, get(layout.counts + 6, 2)?);
    Some(table..table.checked_add(size * count)?)
}

/// Where there is code in a file, by what its sections say. Nothing if it does not say.
pub fn code(file: &[u8]) -> Option<Vec<Range<u64>>> {
    const RUNS: u64 = 4;
    // The libraries of .NET have the format of Windows, and all of the file is in memory as code,
    // with many tables. What there is for the processor never calls the system.
    if file.starts_with(b"MZ") {
        return Some(Vec::new());
    }
    let layout = layout(file)?;
    let word = layout.word;
    let get = |at, size| number(file, at, size).ok();
    let table = get(layout.sections, word)? as usize;
    let (size, count) = (get(layout.counts + 4, 2)?, get(layout.counts + 6, 2)?);
    if table == 0 || size != layout.section as u64 {
        return None;
    }
    let mut parts = Vec::new();
    for i in 0..count as usize {
        let at = table.checked_add(i * layout.section)?;
        // The name and the kind have the same size in both.
        let field = |index: usize| get(at + 8 + index * word, word);
        if get(at + 4, 4)? == 1 && field(0)? & RUNS != 0 {
            let start = field(2)?;
            parts.push(start..start.checked_add(field(3)?)?);
        }
    }
    parts.sort_by_key(|p| p.start);
    (!parts.is_empty()).then_some(parts)
}

/// A section of a file: where its name is, its address, its place and its size.
type Section = (usize, u64, u64, u64);

/// The sections, those that run apart, and where the names are.
fn all_sections(file: &[u8]) -> Option<(Vec<Section>, Vec<Section>, Range<u64>)> {
    let table = sections(file)?;
    let layout = layout(file)?;
    let get = |at: u64, size| number(file, at as usize, size).ok();
    let (mut all, mut run) = (Vec::new(), Vec::new());
    for at in table.clone().step_by(layout.section) {
        let field = |index: u64| get(at + 8 + index * layout.word as u64, layout.word);
        let section = (get(at, 4)? as usize, field(1)?, field(2)?, field(3)?);
        if get(at + 4, 4)? == 1 && field(0)? & 4 != 0 {
            run.push(section);
        }
        all.push(section);
    }
    let names = all.get(get(layout.counts as u64 + 8, 2)? as usize)?;
    Some((all.clone(), run, names.2..names.2.checked_add(names.3)?))
}

/// Where the names of its sections are in a file.
pub fn names(file: &[u8]) -> Option<Range<u64>> {
    Some(all_sections(file)?.2)
}

/// Where a file tells how to leave each function: its address, and its place.
pub fn frames(file: &[u8]) -> Option<(u64, Range<u64>)> {
    let (all, _, names) = all_sections(file)?;
    let is_it = |s: &&Section| {
        let name = names.start as usize + s.0;
        file.get(name..name + 10) == Some(b".eh_frame\0")
    };
    let &(_, address, start, size) = all.iter().find(is_it)?;
    Some((address, start..start.checked_add(size)?))
}

/// The same as [`functions`], by their names. The machine for Java of Android makes files with these
/// alone, and with tables between them.
fn named_functions(file: &[u8]) -> Option<Vec<Range<u64>>> {
    let layout = layout(file)?;
    // The size of what tells about each name, and where in it the kind and the address are.
    let (symbol, kind, place) = if layout.is_narrow {
        (16, 12, 4)
    } else {
        (24, 4, 8)
    };
    let word = layout.word;
    let (_, run, _) = all_sections(file)?;
    let get = |at: u64, size| number(file, at as usize, size).ok();
    let mut table = sections(file)?.step_by(layout.section);
    let table = table.find(|&at| get(at + 4, 4) == Some(2))?;
    let field = |index: u64| get(table + 8 + index * word as u64, word);
    let (start, size) = (field(2)?, field(3)?);
    let names = file.get(start as usize..start.checked_add(size)? as usize)?;
    let mut found = Vec::new();
    for name in names.chunks_exact(symbol) {
        let first = number(name, place, word).ok()?;
        let end = first.saturating_add(number(name, place + word, word).ok()?);
        let section = run.iter().find(|s| (s.1..s.1 + s.3).contains(&first));
        if let Some(&(_, address, place, size)) = section
            && name[kind] & 0xf == 2
            && end > first
        {
            found.push(first - address + place..end.min(address + size) - address + place);
        }
    }
    found.sort_unstable_by_key(|f| (f.start, f.end));
    // Some have several names.
    found.dedup_by_key(|f| f.start);
    Some(found)
}

/// Where the functions of a file are in it, in order, by what it says of how to leave them. What
/// is out of them may be tables, also among the code. Nothing if it does not say.
pub fn functions(file: &[u8]) -> Vec<Range<u64>> {
    let mut found = Vec::new();
    let Some((address, place)) = frames(file) else {
        return named_functions(file).unwrap_or_default();
    };
    let Some((_, run, _)) = all_sections(file) else {
        return found;
    };
    let Some(all) = file.get(place.start as usize..place.end as usize) else {
        return found;
    };
    let is_narrow = is_narrow(file);
    let get = |at: usize, size| number(all, at, size).ok();
    // The last one of the shared parts, as many functions in a row have the same.
    let mut known = (usize::MAX, None);
    let mut at = 0;
    while let Some(size @ 1..) = get(at, 4) {
        let start = at + 4;
        // The larger form is for sections that no program has.
        if size == 0xffff_ffff {
            break;
        }
        at = start + size as usize;
        let Some(back) = get(start, 4).filter(|&b| b != 0) else {
            continue;
        };
        let Some(shared) = start.checked_sub(back as usize) else {
            continue;
        };
        if known.0 != shared {
            known = (shared, way(all, shared, is_narrow));
        }
        let Some((kind, is_signal)) = known.1 else {
            continue;
        };
        let field = start + 4;
        let wide = match kind & 7 {
            0 if is_narrow => 4,
            0 | 4 => 8,
            _ => 4,
        };
        let (Some(first), Some(length)) = (get(field, wide), get(field + wide, wide)) else {
            break;
        };
        let first = if kind & 0xf == 0xb {
            i64::from(first as u32 as i32).cast_unsigned()
        } else {
            first
        };
        let mut first = match kind & 0x70 {
            0 => first,
            0x10 if is_narrow => {
                u64::from((first as u32).wrapping_add((address + field as u64) as u32))
            }
            0x10 => first.wrapping_add(address + field as u64),
            _ => continue,
        };
        let end = first.wrapping_add(length);
        // The one for handlers of signals starts a byte before, for those that look for it.
        first += u64::from(is_signal);
        let section = run.iter().find(|s| (s.1..s.1 + s.3).contains(&first));
        if let Some(&(_, address, place, size)) = section
            && end > first
        {
            let end = end.min(address + size);
            found.push(first - address + place..end - address + place);
        }
    }
    found.sort_unstable_by_key(|f| f.start);
    found
}

/// How the addresses of functions are written, by the part of the frames at `at`, and whether
/// they are of handlers of signals.
fn way(all: &[u8], at: usize, is_narrow: bool) -> Option<(u8, bool)> {
    // Its size, a mark and its version.
    let text = all.get(at + 9..)?;
    let end = text.iter().position(|&b| b == 0)?;
    let letters = &text[..end];
    let mut rest = text[end + 1..].iter().copied();
    if letters.first() != Some(&b'z') {
        return letters.is_empty().then_some((0, false));
    }
    let mut skip = || rest.by_ref().find(|b| b & 0x80 == 0).map(|_| ());
    // Three numbers of any size, and the size of what follows.
    for _ in 0..4 {
        skip()?;
    }
    let (mut kind, mut is_signal) = (0, false);
    for letter in &letters[1..] {
        match letter {
            b'R' => kind = rest.next()?,
            b'L' => _ = rest.next()?,
            b'P' => {
                let size = match rest.next()? & 7 {
                    0 if is_narrow => 4,
                    0 | 4 => 8,
                    2 => 2,
                    _ => 4,
                };
                rest.nth(size - 1)?;
            }
            b'S' => is_signal = true,
            _ => return None,
        }
    }
    Some((kind, is_signal))
}

/// Puts the parts in memory. Returns how much they have moved from the addresses they say.
fn place(
    memory: &mut Memory,
    codes: &mut Codes,
    (file, mapped): (&Data, Mapped),
    elf: &Elf,
    is_first: bool,
) -> Result<u64, Errno> {
    let down = |address: u64| address & !(PAGE - 1);
    let up = |address: u64| down(address + PAGE - 1);
    let low = elf.parts.iter().map(|p| down(p.address)).min().unwrap_or(0);
    let ends = elf.parts.iter().map(|p| up(p.address + p.size));
    let high = ends.max().unwrap_or(0);
    if !elf.movable {
        memory.be_low(&(low..high));
    }
    let at = if elf.movable {
        memory.map_for_files(high - low, is_first)?
    } else if memory.is_free(&(low..high)) {
        memory.map(Some(low), high - low, Rights::WRITE)?
    } else {
        return Err(Errno::NOMEM);
    };
    let base = at.wrapping_sub(low);
    for part in &elf.parts {
        let to = base.wrapping_add(part.address);
        // The large ones that do not change are not copied.
        if let Some(pages) = file.pages()
            && part.rights.0 & 2 == 0
            && part.contents.len() as u64 >= MAP_FROM
            && part.contents.start as u64 % PAGE == part.address % PAGE
            && pages
                .prepare(
                    down(part.contents.start as u64) + up(part.address + part.size)
                        - down(part.address),
                )
                .is_ok()
        {
            let size = up(part.address + part.size) - down(part.address);
            let offset = down(part.contents.start as u64);
            codes.look_in(file, offset);
            let done = memory.map_file(Some(down(to)), size, part.rights, (pages, offset), codes);
            codes.look_anywhere();
            done?;
            continue;
        }
        memory.put(to, &file[part.contents.clone()])?;
    }
    for part in &elf.parts {
        let start = base.wrapping_add(down(part.address));
        let end = base.wrapping_add(up(part.address + part.size));
        let from = down(part.address);
        if part.rights.executes() && (part.contents.start as u64 + from) >= part.address {
            codes.look_in(file, part.contents.start as u64 + from - part.address);
        }
        let done = memory.protect(start..end, part.rights, codes);
        codes.look_anywhere();
        done?;
        if is_first && elf.is_narrow {
            memory.start_heap(end);
        }
        if !part.contents.is_empty() {
            let end = base.wrapping_add(up(part.address + part.contents.len() as u64));
            let offset = down(part.contents.start as u64);
            memory.note_file(start..end, Mapped { offset, ..mapped });
        }
    }
    Ok(base)
}

fn contents<'a>(tree: &'a Tree, path: &str) -> Result<(&'a Data, Mapped), Errno> {
    let id = tree.find(ROOT, path, true)?;
    tree.ready_all(id)?;
    let node = tree.node(id);
    match &node.kind {
        Kind::File(contents) if node.mode & 0o111 != 0 => {
            let number = node.number;
            let offset = 0;
            Ok((contents, Mapped { id, number, offset }))
        }
        _ => Err(Errno::ACCES),
    }
}

/// Looks for mistakes in a program without loading it.
pub fn check(tree: &Tree, path: &str) -> Result<(), Errno> {
    let elf = read(contents(tree, path)?.0)?;
    if let Some(interpreter) = elf.interpreter
        && read(contents(tree, &interpreter)?.0)?.is_narrow != elf.is_narrow
    {
        return Err(Errno::NOEXEC);
    }
    Ok(())
}

/// Whether a program runs others by itself, from what it reads of them: the tools of valgrind, which
/// are called as `/usr/libexec/valgrind/memcheck-amd64-linux`.
pub fn reads_code(path: &str) -> bool {
    path.rsplit_once('/').is_some_and(|(folder, name)| {
        folder.ends_with("/valgrind") && name.ends_with("-linux") && name.contains('-')
    })
}

/// Where a program that has been put in memory is.
#[derive(Clone, Copy)]
pub struct Placed {
    /// How far it is from the addresses that it says.
    base: u64,
    interpreter: u64,
    /// Where it starts to run.
    entry: u64,
    /// Its stack.
    stack: (u64, u64),
    door: Option<[u64; 2]>,
}

/// What tells a program and its interpreter from any others.
pub type Known = [Option<Origin>; 2];

/// A program that has just been put in memory. Doing it again is as making a child of it.
#[cfg(windows)]
pub struct Loaded {
    known: Known,
    placed: Placed,
    memory: Memory,
    snapshot: Snapshot,
    traps: Vec<(u64, u64)>,
}

#[cfg(windows)]
impl Loaded {
    /// How many of them are kept.
    const MOST: usize = 16;

    /// What tells a program from others. `None` if it is one that has to be loaded each time.
    pub fn known(tree: &Tree, path: &str) -> Option<Known> {
        let origin = |path: &str| {
            let file = contents(tree, path).ok()?.0;
            let elf = read(file).ok().filter(|elf| !elf.is_narrow)?;
            let pages = file.pages()?;
            Some((
                elf.interpreter,
                (pages.offset(), pages.size() as usize, pages.stamp()?),
            ))
        };
        let (interpreter, own) = origin(path)?;
        let other = match interpreter {
            Some(path) => Some(origin(&path)?.1),
            None => None,
        };
        Some([Some(own), other])
    }

    /// What [`Memory::shape`] says of one of them.
    pub fn shape(all: &[Self], known: &Known) -> Option<u64> {
        all.iter().find(|l| l.known == *known)?.memory.born
    }

    /// Puts one of them in memory, instead of what there is.
    pub fn again(
        all: &mut [Self],
        known: &Known,
        memory: &mut Memory,
        kept: &mut Option<Kept>,
    ) -> Result<Option<Placed>, Errno> {
        let Some(at) = all.iter().position(|l| l.known == *known) else {
            return Ok(None);
        };
        // The last ones are those that have been used last.
        all[at..].rotate_left(1);
        let Some(loaded) = all.last() else {
            return Ok(None);
        };
        memory.become_as(&loaded.memory, &loaded.snapshot, kept.take())?;
        rewrite::set_traps(&loaded.traps);
        Ok(Some(loaded.placed))
    }

    /// Takes note of one that has just been put there.
    fn keep(all: &mut Vec<Self>, known: Known, memory: &mut Memory, placed: Placed) {
        memory.born = memory.shape();
        if memory.born.is_none() {
            return;
        }
        let parts = memory.parts(placed.stack.1);
        let Ok(snapshot) = Snapshot::new(parts, memory.born) else {
            return;
        };
        if all.len() == Self::MOST {
            all.remove(0);
        }
        all.push(Self {
            known,
            placed,
            memory: memory.clone(),
            snapshot,
            traps: rewrite::traps(),
        });
    }
}

/// Puts a program in memory, with its interpreter and room for its stack.
fn put(
    memory: &mut Memory,
    codes: &mut Codes,
    tree: &Tree,
    file: (&Data, Mapped),
    elf: &Elf,
    stack: u64,
) -> Result<Placed, Errno> {
    let door = match elf.is_narrow {
        true => Some(memory.be_narrow(elf.is_go)?),
        false => None,
    };
    let base = place(memory, codes, file, elf, true)?;
    let mut entry = base.wrapping_add(elf.entry);
    let mut interpreter = 0;
    if let Some(path) = &elf.interpreter {
        let file = contents(tree, path)?;
        let its = read(file.0)?;
        interpreter = place(memory, codes, file, &its, false)?;
        entry = interpreter.wrapping_add(its.entry);
    }
    let stack = if elf.is_narrow {
        stack.min(64 << 20)
    } else {
        stack
    };
    // What is below, as in Linux, is of nobody.
    let below = memory.map(None, UNDER_STACK + stack, Rights::WRITE)?;
    let bottom = below + UNDER_STACK;
    memory.protect(below..bottom, Rights::NONE, codes)?;
    let stack = (bottom, bottom + stack);
    memory.set_stack(stack.0..stack.1);
    Ok(Placed {
        base,
        interpreter,
        entry,
        stack,
        door,
    })
}

/// Loads a program and what it needs to start. `known` is for the next time, and `placed` if it has
/// already been put in memory. `stack` is the size of its stack.
#[allow(clippy::too_many_arguments, reason = "all of them are of the program")]
pub fn load(
    memory: &mut Memory,
    codes: &mut Codes,
    tree: &Tree,
    path: &str,
    arguments: &[String],
    environment: &[String],
    user: &User,
    known: Option<Known>,
    placed: Option<Placed>,
    stack: u64,
) -> Result<Start, Errno> {
    let file = contents(tree, path)?;
    let elf = read(file.0)?;
    let placed = match placed {
        Some(placed) => placed,
        None => {
            let placed = put(memory, codes, tree, file, &elf, stack)?;
            #[cfg(windows)]
            if let Some(known) = known {
                Loaded::keep(&mut codes.loaded, known, memory, placed);
            }
            #[cfg(not(windows))]
            let _ = known;
            placed
        }
    };
    let Placed {
        base,
        interpreter: interpreter_base,
        entry,
        stack: (_, end),
        door,
    } = placed;
    let own_entry = base.wrapping_add(elf.entry);
    // The end is left free: Windows reads a bit past the stack when there is an exception.
    let mut top = end - 256 - memory.stack_gap();
    let mut push = |bytes: &[u8]| -> Result<u64, Errno> {
        top -= bytes.len() as u64;
        // As much as Linux gives them, whatever the stack is.
        if top < end - STACK / 4 * 3 {
            return Err(Errno::TOOBIG);
        }
        memory.put(top, bytes)?;
        Ok(top)
    };
    let mut text = |text: &str| push(&[&silobox_common::encode(text)[..], &[0]].concat());
    let path = text(path)?;
    let platform = text(if elf.is_narrow {
        "i686"
    } else {
        facts::MACHINE
    })?;
    // One after another in memory: some programs write a title for themselves over all of them.
    let mut all = |list: &[String]| -> Result<Vec<u64>, Errno> {
        let mut places: Vec<_> = list
            .iter()
            .rev()
            .map(|t| text(t))
            .collect::<Result<_, _>>()?;
        places.reverse();
        Ok(places)
    };
    let environment = all(environment)?;
    let arguments = all(arguments)?;
    let mut seed = [0; 16];
    random(&mut seed)?;
    let seed = push(&seed)?;

    let [abilities, more_abilities] = facts::abilities();
    let mut words = vec![arguments.len() as u64];
    words.extend(arguments);
    words.push(0);
    words.extend(environment);
    words.push(0);
    let before = words.len();
    match door {
        // How to make a call, and the functions for the time.
        Some([door, quick]) => words.extend([32, door, 33, quick]),
        None => words.extend(vdso::start().into_iter().flat_map(|quick| [33, quick])),
    }
    for (key, value) in [
        (3, base.wrapping_add(elf.headers.0)),
        (4, if elf.is_narrow { &NARROW } else { &WIDE }.part as u64),
        (5, elf.headers.1),
        (6, PAGE),
        (7, interpreter_base),
        (8, 0),
        (9, own_entry),
        // User and group, real and effective.
        (11, user.real.0.into()),
        (12, user.effective.0.into()),
        (13, user.real.1.into()),
        (14, user.effective.1.into()),
        (15, platform),
        // What the processor can do, and ticks per second.
        (16, abilities),
        (26, more_abilities),
        (17, 100),
        (23, u64::from(user.real != user.effective)),
        (25, seed),
        (31, path),
        (0, 0),
    ] {
        words.extend([key, value]);
    }
    let word = if elf.is_narrow { 4 } else { 8 };
    let bytes = words
        .iter()
        .flat_map(|w| w.to_le_bytes().into_iter().take(word));
    let bytes: Vec<u8> = bytes.collect();
    let stack = (top - bytes.len() as u64) & !15;
    memory.put(stack, &bytes)?;
    Ok(Start {
        entry,
        stack,
        is_narrow: elf.is_narrow,
        facts: (
            stack + (before * word) as u64,
            bytes.len() as u64 - (before * word) as u64,
        ),
    })
}

/// Makes a library with functions that need nothing: their names and their code.
#[cfg_attr(unix, expect(dead_code, reason = "only for Windows"))]
pub fn library(name: &str, functions: &[(String, Vec<u8>)]) -> Vec<u8> {
    const NAMES: usize = 24;
    let page = PAGE as usize;
    // The names, one after another. The first one is empty.
    let mut texts = vec![0];
    let mut text = |name: &str| {
        let at = texts.len();
        texts.extend(name.bytes().chain([0]));
        at as u64
    };
    let own = text(name);
    let mut table = vec![0; NAMES];
    let mut code = Vec::new();
    // A single list of all the functions, which is short: number of lists and of names, the first
    // of the list, and which one follows each.
    let count = functions.len() as u32;
    let mut lists = vec![1, count + 1, 1, 0];
    let head = FILE_HEADER + 5 * PART_HEADER;
    let lists_size = (lists.len() + functions.len()) * 4;
    let table_at = (head + lists_size).next_multiple_of(8);
    let texts_at = table_at + (functions.len() + 1) * NAMES;
    let size = functions.iter().map(|(n, _)| n.len() + 1).sum::<usize>() + name.len() + 2;
    let code_at = (texts_at + size).next_multiple_of(page);
    for (i, (name, body)) in functions.iter().enumerate() {
        table.extend((text(name) as u32).to_le_bytes());
        // A function that anyone may use, in some section.
        table.extend([0x12, 0, 1, 0]);
        table.extend(((code_at + code.len()) as u64).to_le_bytes());
        table.extend((body.len() as u64).to_le_bytes());
        code.extend(body);
        let next = i as u32 + 2;
        lists.push(if next > count { 0 } else { next });
    }
    let facts_at = (code_at + code.len()).next_multiple_of(page);
    let facts = [
        (14, own),
        (4, head as u64),
        (5, texts_at as u64),
        (6, table_at as u64),
        (10, texts.len() as u64),
        (11, NAMES as u64),
        (0, 0),
    ];
    let facts: Vec<u8> = facts
        .iter()
        .flat_map(|&(kind, value): &(u64, u64)| [kind.to_le_bytes(), value.to_le_bytes()])
        .flatten()
        .collect();

    // For x86-64, a library, without sections.
    let mut out = b"\x7fELF\x02\x01\x01".to_vec();
    out.resize(16, 0);
    out.extend([3, 0, 62, 0, 1, 0, 0, 0]);
    for value in [0, FILE_HEADER as u64, 0] {
        out.extend(value.to_le_bytes());
    }
    out.extend([0; 4]);
    for value in [FILE_HEADER as u16, PART_HEADER as u16, 5, 64, 0, 0] {
        out.extend(value.to_le_bytes());
    }
    let (read, write, run) = (4, 2, 1);
    for (kind, rights, at, size, align) in [
        (1_u32, read, 0, texts_at + texts.len(), page),
        (1, read | run, code_at, code.len(), page),
        (1, read | write, facts_at, facts.len(), page),
        (2, read | write, facts_at, facts.len(), 8),
        // Its stack needs no code.
        (0x6474_e551, read | write, 0, 0, 16),
    ] {
        out.extend(kind.to_le_bytes());
        out.extend(u32::to_le_bytes(rights));
        for value in [at, at, at, size, size, align] {
            out.extend((value as u64).to_le_bytes());
        }
    }
    out.extend(lists.iter().flat_map(|n: &u32| n.to_le_bytes()));
    for (at, part) in [
        (table_at, table),
        (texts_at, texts),
        (code_at, code),
        (facts_at, facts),
    ] {
        out.resize(at, 0);
        out.extend(part);
    }
    out
}
