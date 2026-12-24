//! Puts a program in memory, with the stack that Linux would give it.

use std::arch::x86_64::__cpuid;

use std::ops::Range;

use crate::calls::MAP_FROM;
use crate::data::Data;
use crate::errno::Errno;
use crate::files::random;
use crate::memory::{Memory, PAGE, Rights};
use crate::rewrite::Codes;
use crate::tree::{Kind, ROOT, Tree};
use crate::users::User;

const STACK: u64 = 8 << 20;
const FILE_HEADER: usize = 64;
const PART_HEADER: usize = 56;

/// Where a program starts.
#[derive(Debug, Clone, Copy)]
pub struct Start {
    /// Its first instruction.
    pub entry: u64,
    /// Its stack.
    pub stack: u64,
}

/// A piece of the file that goes to memory.
struct Part {
    rights: Rights,
    address: u64,
    contents: Range<usize>,
    size: u64,
}

struct Elf {
    movable: bool,
    entry: u64,
    parts: Vec<Part>,
    /// Address and count of the headers of its parts.
    headers: (u64, u64),
    /// Path of the program that loads this one.
    interpreter: Option<String>,
}

fn number(bytes: &[u8], at: usize, size: usize) -> Result<u64, Errno> {
    let bytes = bytes.get(at..at + size).ok_or(Errno::NOEXEC)?;
    Ok(bytes
        .iter()
        .rev()
        .fold(0, |all, &byte| all << 8 | u64::from(byte)))
}

fn read(file: &[u8]) -> Result<Elf, Errno> {
    // 64 bits, least significant byte first, for x86-64.
    if file.len() < FILE_HEADER || file[..6] != *b"\x7fELF\x02\x01" || number(file, 18, 2)? != 62 {
        return Err(Errno::NOEXEC);
    }
    let movable = match number(file, 16, 2)? {
        2 => false,
        3 => true,
        _ => return Err(Errno::NOEXEC),
    };
    let table = number(file, 32, 8)? as usize;
    let count = number(file, 56, 2)?;
    if number(file, 54, 2)? != PART_HEADER as u64 || table > file.len() {
        return Err(Errno::NOEXEC);
    }
    let mut elf = Elf {
        movable,
        entry: number(file, 24, 8)?,
        parts: Vec::new(),
        headers: (0, count),
        interpreter: None,
    };
    for i in 0..count as usize {
        let at = table + i * PART_HEADER;
        let field = |offset| number(file, at + offset, 8);
        let (offset, address) = (field(8)?, field(16)?);
        let (in_file, size) = (field(32)?, field(40)?);
        let end = offset.checked_add(in_file).ok_or(Errno::NOEXEC)?;
        let contents = offset as usize..end as usize;
        if end > file.len() as u64 {
            return Err(Errno::NOEXEC);
        }
        match number(file, at, 4)? {
            1 if size > 0 => {
                let flags = number(file, at + 4, 4)? as u32;
                if in_file > size || address.checked_add(size).is_none_or(|end| end >> 47 != 0) {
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
            _ => {}
        }
    }
    if elf.parts.is_empty() {
        return Err(Errno::NOEXEC);
    }
    Ok(elf)
}

/// Where there is code in a file, by what its sections say. Nothing if it does not say.
pub fn code(file: &[u8]) -> Option<Vec<Range<u64>>> {
    const SECTION: usize = 64;
    const RUNS: u64 = 4;
    if file.get(..6)? != b"\x7fELF\x02\x01" {
        return None;
    }
    let get = |at, size| number(file, at, size).ok();
    let (table, size, count) = (get(40, 8)? as usize, get(58, 2)?, get(60, 2)?);
    if table == 0 || size != SECTION as u64 {
        return None;
    }
    let mut parts = Vec::new();
    for i in 0..count as usize {
        let at = table.checked_add(i * SECTION)?;
        if get(at + 4, 4)? == 1 && get(at + 8, 8)? & RUNS != 0 {
            let start = get(at + 24, 8)?;
            parts.push(start..start.checked_add(get(at + 32, 8)?)?);
        }
    }
    parts.sort_by_key(|p| p.start);
    (!parts.is_empty()).then_some(parts)
}

/// Puts the parts in memory. Returns how much they have moved from the addresses they say.
fn place(memory: &mut Memory, codes: &mut Codes, file: &Data, elf: &Elf) -> Result<u64, Errno> {
    let down = |address: u64| address & !(PAGE - 1);
    let up = |address: u64| down(address + PAGE - 1);
    let low = elf.parts.iter().map(|p| down(p.address)).min().unwrap_or(0);
    let ends = elf.parts.iter().map(|p| up(p.address + p.size));
    let high = ends.max().unwrap_or(0);
    let at = if elf.movable {
        memory.map_for_files(high - low)?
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
    }
    Ok(base)
}

fn contents<'a>(tree: &'a Tree, path: &str) -> Result<&'a Data, Errno> {
    let id = tree.find(ROOT, path, true)?;
    tree.ready_all(id)?;
    let node = tree.node(id);
    match &node.kind {
        Kind::File(contents) if node.mode & 0o111 != 0 => Ok(contents),
        _ => Err(Errno::ACCES),
    }
}

/// Looks for mistakes in a program without loading it.
pub fn check(tree: &Tree, path: &str) -> Result<(), Errno> {
    if let Some(interpreter) = read(contents(tree, path)?)?.interpreter {
        read(contents(tree, &interpreter)?)?;
    }
    Ok(())
}

/// Loads a program and what it needs to start.
pub fn load(
    memory: &mut Memory,
    codes: &mut Codes,
    tree: &Tree,
    path: &str,
    arguments: &[String],
    environment: &[String],
    user: &User,
) -> Result<Start, Errno> {
    let file = contents(tree, path)?;
    let elf = read(file)?;
    let base = place(memory, codes, file, &elf)?;
    let own_entry = base.wrapping_add(elf.entry);
    let mut entry = own_entry;
    let mut interpreter_base = 0;
    if let Some(path) = &elf.interpreter {
        let file = contents(tree, path)?;
        let interpreter = read(file)?;
        interpreter_base = place(memory, codes, file, &interpreter)?;
        entry = interpreter_base.wrapping_add(interpreter.entry);
    }

    let bottom = memory.map(None, STACK, Rights::WRITE)?;
    memory.set_stack(bottom..bottom + STACK);
    // The end is left free: Windows reads a bit past the stack when there is an exception.
    let mut top = bottom + STACK - 256;
    let mut push = |bytes: &[u8]| -> Result<u64, Errno> {
        top -= bytes.len() as u64;
        if top < bottom + STACK / 4 {
            return Err(Errno::TOOBIG);
        }
        memory.put(top, bytes)?;
        Ok(top)
    };
    let mut text = |text: &str| push(&[text.as_bytes(), &[0]].concat());
    let path = text(path)?;
    let platform = text("x86_64")?;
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

    let mut words = vec![arguments.len() as u64];
    words.extend(arguments);
    words.push(0);
    words.extend(environment);
    words.push(0);
    for (key, value) in [
        (3, base.wrapping_add(elf.headers.0)),
        (4, PART_HEADER as u64),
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
        (16, u64::from(__cpuid(1).edx)),
        (17, 100),
        (23, u64::from(user.real != user.effective)),
        (25, seed),
        (31, path),
        (0, 0),
    ] {
        words.extend([key, value]);
    }
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let stack = (top - bytes.len() as u64) & !15;
    memory.put(stack, &bytes)?;
    Ok(Start { entry, stack })
}
