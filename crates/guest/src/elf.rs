//! Puts a program in memory, as the kernel does when it starts one.

use linux_raw_sys::errno::{ENOEXEC, ENOMEM};
use linux_raw_sys::general::*;

use crate::path::Path;
use crate::raw::{Result, own};
use crate::tree::{File, resolve};

/// What goes in the auxiliary vector, and where to go.
pub struct Loaded {
    /// Where its headers are.
    pub headers: u64,
    /// How many there are.
    pub count: u64,
    /// Its first instruction.
    pub entry: u64,
    /// How far it is from where it says.
    pub base: u64,
    /// Who has to get it ready, for the container.
    pub loader: Option<Path>,
}

const LOAD: u32 = 1;
const LOADER: u32 = 3;
const HEADERS: usize = 64;

#[cfg(target_arch = "x86_64")]
const MACHINE: u16 = 62;
#[cfg(target_arch = "aarch64")]
const MACHINE: u16 = 183;

fn word<const N: usize>(from: &[u8], at: usize) -> [u8; N] {
    core::array::from_fn(|i| from[at + i])
}

/// Whether the first bytes of a file are of a program for this processor.
pub fn is_program(first: &[u8]) -> bool {
    first.len() >= 64
        && first.starts_with(b"\x7fELF\x02\x01")
        && matches!(u16::from_le_bytes(word(first, 16)), 2 | 3)
        && u16::from_le_bytes(word(first, 18)) == MACHINE
}

/// Whether they are of one for ARM of 32 bits, that something can run here.
pub fn is_translated(first: &[u8]) -> bool {
    const ARM: u16 = 40;
    !crate::state::state().translator.is_empty()
        && first.len() >= 52
        && first.starts_with(b"\x7fELF\x01\x01")
        && matches!(u16::from_le_bytes(word(first, 16)), 2 | 3)
        && u16::from_le_bytes(word(first, 18)) == ARM
}

fn map(at: u64, size: u64, how: u32, flags: u32, file: i32, place: u64) -> Result<u64> {
    // SAFETY: only what has no owner yet, or what this same code has asked for.
    let done = unsafe {
        crate::raw::ask(
            __NR_mmap,
            [
                at,
                size,
                how.into(),
                flags.into(),
                file as i64 as u64,
                place,
            ],
        )
    };
    crate::raw::result(done).map(|at| at as u64)
}

/// Loads the one that is at a path of the container, or the one that runs it, and says whether it is
/// that one.
pub fn load(path: &Path, page: u64) -> Result<(Loaded, bool)> {
    let found = resolve(AT_FDCWD, path, true)?;
    let file = File::open(&found.real, O_RDONLY, 0)?;
    let mut head = [0_u8; 64];
    // SAFETY: there is room.
    let size = unsafe {
        let [to, size] = [head.as_mut_ptr() as u64, head.len() as u64];
        own(__NR_pread64, [file.0 as u64, to, size, 0, 0])?
    };
    if !is_translated(&head[..size]) {
        return Ok((load_file(&file, page)?, false));
    }
    let real = Path::of(crate::state::state().translator)?;
    let file = File::open(&real, O_RDONLY, 0)?;
    Ok((load_file(&file, page)?, true))
}

fn load_file(file: &File, page: u64) -> Result<Loaded> {
    let mut head = [0_u8; 64];
    let read = |to: &mut [u8], at: u64| {
        let [to, size] = [to.as_mut_ptr() as u64, to.len() as u64];
        // SAFETY: there is room.
        unsafe { own(__NR_pread64, [file.0 as u64, to, size, at, 0]) }
    };
    if read(&mut head, 0)? < 64 || !is_program(&head) {
        return Err(ENOEXEC as i32);
    }
    let count = u16::from_le_bytes(word(&head, 56)) as usize;
    let headers_at = u64::from_le_bytes(word(&head, 32));
    let mut headers = [[0_u8; 56]; HEADERS];
    if count > HEADERS || u16::from_le_bytes(word(&head, 54)) != 56 {
        return Err(ENOEXEC as i32);
    }
    read(headers[..count].as_flattened_mut(), headers_at)?;
    let number = |h: &[u8; 56], at: usize| u64::from_le_bytes(word(h, at));
    let kind = |h: &[u8; 56]| u32::from_le_bytes(word(h, 0));
    let parts = || headers[..count].iter().filter(|h| kind(h) == LOAD);
    let down = |at: u64| at & !(page - 1);
    let up = |at: u64| down(at + page - 1);
    let start = parts()
        .map(|h| down(number(h, 16)))
        .min()
        .ok_or(ENOEXEC as i32)?;
    let end = parts()
        .map(|h| up(number(h, 16) + number(h, 40)))
        .max()
        .ok_or(ENOEXEC as i32)?;
    // First all the room, so that nobody else gets in the middle.
    let is_fixed = u16::from_le_bytes(word(&head, 16)) == 2;
    let empty = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    let align = parts()
        .map(|h| number(h, 48))
        .max()
        .unwrap_or(page)
        .max(page);
    let base = if is_fixed {
        let at = map(start, end - start, 0, empty | MAP_FIXED_NOREPLACE, -1, 0)?;
        if at != start {
            return Err(ENOMEM as i32);
        }
        0
    } else {
        let at = map(0, end - start + align, 0, empty, -1, 0)?;
        ((at + align - 1) & !(align - 1)) - start
    };
    let mut loader = None;
    let mut in_memory = 0;
    for h in &headers[..count] {
        let (place, at, in_file, size) =
            (number(h, 8), number(h, 16), number(h, 32), number(h, 40));
        if kind(h) == LOADER {
            let mut path = Path::new();
            path.fill(|to, most| {
                // SAFETY: there is room.
                unsafe {
                    own(
                        __NR_pread64,
                        [file.0 as u64, to, in_file.min(most), place, 0],
                    )
                }
            })?;
            let size = path.text().iter().position(|b| *b == 0);
            path.cut(size.unwrap_or(LONG));
            loader = Some(path);
        }
        if kind(h) != LOAD {
            continue;
        }
        if place <= headers_at && headers_at < place + in_file {
            in_memory = base + at + (headers_at - place);
        }
        let how = u32::from_le_bytes(word(h, 4));
        let how = [(4, PROT_READ), (2, PROT_WRITE), (1, PROT_EXEC)]
            .into_iter()
            .filter(|(bit, _)| how & bit != 0)
            .fold(0, |all, (_, p)| all | p);
        let (from, last) = (base + at, base + at + in_file);
        if in_file > 0 {
            let extra = from - down(from);
            let fixed = MAP_PRIVATE | MAP_FIXED;
            map(
                down(from),
                in_file + extra,
                how,
                fixed,
                file.0,
                place - extra,
            )?;
        }
        let whole = if in_file > 0 { up(last) } else { down(from) };
        if size > in_file && how & PROT_WRITE != 0 && in_file > 0 {
            // The rest of the page of the file, up to its end, as Linux does: the first memory that the
            // loader of glibc 2.28 gives itself is what is left in there, and it counts on it.
            for byte in last..whole {
                // SAFETY: it has just been mapped to be written.
                unsafe { (byte as *mut u8).write_volatile(0) };
            }
        }
        if base + at + size > whole {
            let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
            map(whole, up(base + at + size) - whole, how, flags, -1, 0)?;
        }
    }
    Ok(Loaded {
        headers: in_memory,
        count: count as u64,
        entry: base + u64::from_le_bytes(word(&head, 24)),
        base,
        loader,
    })
}

const LONG: usize = crate::path::LONGEST;
