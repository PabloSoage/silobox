//! Puts a program in memory, as the kernel would.

use core::sync::atomic::{AtomicBool, Ordering};

use linux_raw_sys::auxvec::*;
use linux_raw_sys::errno::{EINVAL, ENOENT, ENOEXEC, ENOMEM};
use linux_raw_sys::general::*;

use crate::clock;
use crate::raw::{ask, put};
use crate::space::{self, PAGE};
use crate::state::State;
use crate::told;

type Result<T> = core::result::Result<T, i32>;

/// The longest path.
const LONGEST: usize = 4096;
/// The size of the stack.
const STACK: u32 = 8 << 20;
/// Where it ends.
const STACK_END: u32 = 0xff80_0000;
/// Where programs that can go anywhere go.
const BASE: u32 = 0xaaaa_a000;

/// What the processor can do, for programs: Thumb, multiplications, floating point numbers and
/// vectors with all their operations, divisions, and pairs of words at once.
const CAN: u32 = 1 << 1
    | 1 << 2
    | 1 << 4
    | 1 << 6
    | 1 << 7
    | 1 << 12
    | 1 << 13
    | 1 << 15
    | 1 << 16
    | 1 << 17
    | 1 << 18
    | 1 << 19
    | 1 << 20;

/// What the first bytes of a file say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A program of 32 bits.
    Own,
    /// It is run by another one, that is told in these bytes of its first line: the program, and an
    /// argument.
    Script {
        /// Where its name starts and ends.
        program: (usize, usize),
        /// The same of the argument. Nothing if there is none.
        argument: (usize, usize),
    },
    /// Of the kernel.
    Other,
}

/// Looks at the start of a file.
pub fn kind(head: &[u8]) -> Kind {
    if head.starts_with(b"\x7fELF\x01\x01") && head.get(18..20) == Some(&[40, 0]) {
        return Kind::Own;
    }
    let Some(line) = head.strip_prefix(b"#!") else {
        return Kind::Other;
    };
    let end = line.iter().position(|&b| b == b'\n').unwrap_or(line.len());
    let is_blank = |b: &u8| matches!(b, b' ' | b'\t' | b'\r' | 0);
    let from = |at: usize| {
        line[at..end]
            .iter()
            .position(|b| !is_blank(b))
            .map(|p| p + at)
    };
    let Some(first) = from(0) else {
        return Kind::Other;
    };
    let after = line[first..end].iter().position(is_blank);
    let after = after.map_or(end, |p| p + first);
    let argument = from(after).map_or((0, 0), |start| {
        let last = line[start..end].iter().rposition(|b| !is_blank(b));
        (start + 2, start + last.unwrap_or(0) + 3)
    });
    Kind::Script {
        program: (first + 2, after + 2),
        argument,
    }
}

/// Whether other code of this process starts the programs, and knows which one this is, as
/// `silobox-guest` does.
static IS_HOSTED: AtomicBool = AtomicBool::new(false);

/// Leaves to the other code of this process what has to do with starting programs.
pub fn be_hosted() {
    IS_HOSTED.store(true, Ordering::Relaxed);
}

/// Whether that has been said.
pub fn is_hosted() -> bool {
    IS_HOSTED.load(Ordering::Relaxed)
}

/// Where the program is: a path that ends in zero.
struct Name(core::cell::UnsafeCell<[u8; LONGEST]>);

// SAFETY: it is only written before the program starts.
unsafe impl Sync for Name {}

static PROGRAM: Name = Name(core::cell::UnsafeCell::new([0; LONGEST]));

/// The path of the program, that ends in zero. The kernel thinks that it is this engine.
pub fn program() -> &'static [u8] {
    // SAFETY: as above.
    let all = unsafe { &*PROGRAM.0.get() };
    let end = all.iter().position(|&b| b == 0).unwrap_or(LONGEST - 1);
    &all[..=end]
}

/// Whether a path is the one by which any program finds itself.
pub fn is_own(path: &[u8]) -> bool {
    path == b"/proc/self/exe\0" || path == b"/proc/thread-self/exe\0"
}

/// Learns where the program is, from its open file.
fn learn(file: &File) {
    let mut path = *b"/proc/self/fd/0000000000\0";
    let mut left = file.0;
    let first = path.len() - 11;
    for i in (first..first + 10).rev() {
        path[i] = b'0' + (left % 10) as u8;
        left /= 10;
    }
    // Without the zeros before it.
    let skip = path[first..first + 9]
        .iter()
        .take_while(|&&b| b == b'0')
        .count();
    path.copy_within(first + skip.., first);
    let here = i64::from(AT_FDCWD).cast_unsigned();
    let to = PROGRAM.0.get() as u64;
    // SAFETY: there is room, and one more for the zero.
    unsafe {
        ask(
            __NR_readlinkat,
            [here, path.as_ptr() as u64, to, LONGEST as u64 - 1, 0, 0],
        )
    };
}

/// A file that is open.
struct File(u64);

impl File {
    /// `path` ends in zero.
    fn open(path: &[u8]) -> Result<Self> {
        let here = i64::from(AT_FDCWD).cast_unsigned();
        let how = u64::from(O_RDONLY | O_CLOEXEC);
        // SAFETY: it is a good path.
        let file = unsafe { ask(__NR_openat, [here, path.as_ptr() as u64, how, 0, 0, 0]) };
        if file < 0 {
            return Err(-file as i32);
        }
        Ok(Self(file.cast_unsigned()))
    }

    fn read(&self, to: &mut [u8], from: u64) -> Result<usize> {
        let a = [self.0, to.as_mut_ptr() as u64, to.len() as u64, from, 0, 0];
        // SAFETY: there is room.
        let size = unsafe { ask(__NR_pread64, a) };
        if size < 0 {
            return Err(-size as i32);
        }
        Ok(size as usize)
    }
}

impl Drop for File {
    fn drop(&mut self) {
        // SAFETY: it is of this one.
        unsafe { ask(__NR_close, [self.0, 0, 0, 0, 0, 0]) };
    }
}

/// The start of a file, whose path ends in zero.
pub fn head(path: &[u8], to: &mut [u8]) -> Result<usize> {
    File::open(path)?.read(to, 0)
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn half(bytes: &[u8], at: usize) -> u32 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]]).into()
}

/// A program in memory.
struct Image {
    /// How far it is from where it says.
    base: u32,
    entry: u32,
    /// Where its table of pieces is, and how many it has.
    table: u32,
    count: u32,
    end: u32,
}

const EACH: usize = 32;
const MOST: usize = 64;

/// Puts one in memory. The path of who has to load it, if there is one, goes to `loader`.
fn image(path: &[u8], wanted: u32, loader: Option<&mut [u8; LONGEST]>) -> Result<(Image, usize)> {
    let file = File::open(path)?;
    if loader.is_some() {
        learn(&file);
    }
    let mut head = [0; 52];
    if file.read(&mut head, 0)? < head.len() || kind(&head) != Kind::Own {
        return Err(ENOEXEC as i32);
    }
    let is_free = match half(&head, 16) {
        2 => false,
        3 => true,
        _ => return Err(ENOEXEC as i32),
    };
    let count = half(&head, 44) as usize;
    if half(&head, 42) as usize != EACH || count == 0 || count > MOST {
        return Err(ENOEXEC as i32);
    }
    let mut table = [0; EACH * MOST];
    let table = &mut table[..count * EACH];
    let table_at = word(&head, 28);
    if file.read(table, table_at.into())? < table.len() {
        return Err(ENOEXEC as i32);
    }
    let pieces = || {
        table.as_chunks::<EACH>().0.iter().map(|p| {
            let all = [0, 4, 8, 16, 20, 24].map(|at| word(p, at));
            // What it is, where it is in the file, where it goes, its bytes there and in memory, and
            // what can be done with it.
            (all[0], all[1], all[2], all[3], all[4], all[5])
        })
    };
    const LOAD: u32 = 1;
    let loads = || pieces().filter(|p| p.0 == LOAD && p.4 > 0);
    let low = loads()
        .map(|p| p.2 & !(PAGE - 1))
        .min()
        .ok_or(ENOEXEC as i32)?;
    let ends = |p: (u32, u32, u32, u32, u32, u32)| p.2.checked_add(p.4);
    let mut high = 0;
    for piece in loads() {
        high = high.max(ends(piece).ok_or(ENOEXEC as i32)?);
    }
    let all = (high - low).next_multiple_of(PAGE);
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    let start = match is_free {
        true => space::map(wanted, all, PROT_NONE, flags, u32::MAX, 0)?,
        false => space::map(
            low,
            all,
            PROT_NONE,
            flags | MAP_FIXED_NOREPLACE,
            u32::MAX,
            0,
        )?,
    };
    let base = start.wrapping_sub(low);
    let mut table_there = 0;
    for (_, from, to, size, whole, how) in loads() {
        let to = to.wrapping_add(base);
        let skew = to % PAGE;
        if from % PAGE != skew || size > whole {
            return Err(ENOEXEC as i32);
        }
        if (from..from + size).contains(&table_at) {
            table_there = to + (table_at - from);
        }
        let can = |bit: u32, what: u32| if how & bit != 0 { what } else { 0 };
        let protection = can(4, PROT_READ) | can(2, PROT_WRITE) | can(1, PROT_READ);
        let first = to - skew;
        let file_end = (to + size).next_multiple_of(PAGE);
        let end = (to + whole).next_multiple_of(PAGE);
        if size > 0 {
            let flags = MAP_PRIVATE | MAP_FIXED;
            let file = file.0 as u32;
            let from = u64::from(from - skew);
            // Rounded, for the whole of the last page to be there.
            space::map(first, file_end - first, protection, flags, file, from)?;
        }
        if whole > size {
            let first = if size > 0 { file_end } else { first };
            // The rest of the last page has what comes next in the file.
            let zeros = [0_u8; PAGE as usize];
            let rest = (first.saturating_sub(to + size)) as usize;
            if size > 0 && rest > 0 && how & 2 != 0 {
                let at = u64::from(to + size);
                // SAFETY: it is memory that was just made. The kernel only writes if it can.
                unsafe {
                    core::ptr::copy_nonoverlapping(zeros.as_ptr(), at as *mut u8, rest);
                }
            }
            if end > first {
                let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
                space::map(first, end - first, protection, flags, u32::MAX, 0)?;
            }
        }
    }
    let mut loader_size = 0;
    if let Some(to) = loader {
        const INTERPRETER: u32 = 3;
        if let Some(piece) = pieces().find(|p| p.0 == INTERPRETER) {
            let size = piece.3 as usize;
            if size < 2 || size > to.len() {
                return Err(ENOEXEC as i32);
            }
            file.read(&mut to[..size], piece.1.into())?;
            if to[size - 1] != 0 {
                return Err(ENOEXEC as i32);
            }
            loader_size = size;
        }
    }
    let image = Image {
        base,
        entry: word(&head, 24).wrapping_add(base),
        table: table_there,
        count: count as u32,
        end: high.wrapping_add(base),
    };
    Ok((image, loader_size))
}

/// Where the way back from signals is, in the last page.
const BACK: u32 = 0xe00;

/// What the kernel gives to all programs, at the end of their memory: some functions, and how to
/// come back from signals.
fn helpers() -> Result<()> {
    const AT: u32 = space::END;
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE;
    let how = PROT_READ | PROT_WRITE;
    let a = [AT, PAGE, how, flags, u32::MAX, 0].map(u64::from);
    // SAFETY: it is new memory, that the program cannot ask for.
    if unsafe { ask(__NR_mmap, a) } != i64::from(AT) {
        return Err(ENOMEM as i32);
    }
    let words: [(u32, &[u32]); 7] = [
        // Back from a signal, in both ways: mov r7, 119; svc 0, and with 173.
        (BACK, &[0xe3a0_7077, 0xef00_0000]),
        (BACK + 8, &[0xe3a0_70ad, 0xef00_0000]),
        // Changes 64 bits: r0 what there was, r1 what goes, r2 where.
        (
            0xf60,
            &[
                0xe92d_40f0, // push {r4-r7, lr}
                0xe1c0_40d0, // ldrd r4, r5, [r0]
                0xe1c1_60d0, // ldrd r6, r7, [r1]
                0xf57f_f05b, // dmb ish
                0xe1b2_0f9f, // ldrexd r0, r1, [r2]
                0xe030_3004, // eors r3, r0, r4
                0x0031_3005, // eorseq r3, r1, r5
                0x01a2_3f96, // strexdeq r3, r6, r7, [r2]
                0x0333_0001, // teqeq r3, 1
                0x0aff_fff9, // beq to the read
                0xf57f_f05b, // dmb ish
                0xe273_0000, // rsbs r0, r3, 0
                0xe8bd_80f0, // pop {r4-r7, pc}
            ],
        ),
        // dmb ish; bx lr
        (0xfa0, &[0xf57f_f05b, 0xe12f_ff1e]),
        // Changes 32: r0 what there was, r1 what goes, r2 where.
        (
            0xfc0,
            &[
                0xf57f_f05b, // dmb ish
                0xe192_3f9f, // ldrex r3, [r2]
                0xe053_3000, // subs r3, r3, r0
                0x0182_3f91, // strexeq r3, r1, [r2]
                0x0333_0001, // teqeq r3, 1
                0x0aff_fffa, // beq to the read
                0xe273_0000, // rsbs r0, r3, 0
                0xeaff_ffef, // b to the barrier
            ],
        ),
        // mrc p15, 0, r0, c13, c0, 3; bx lr
        (0xfe0, &[0xee1d_0f70, 0xe12f_ff1e]),
        // How many of them there are.
        (0xffc, &[5]),
    ];
    for (i, byte) in clock::library().iter().enumerate() {
        put(AT + i as u32, byte);
    }
    for (at, code) in words {
        for (i, word) in code.iter().enumerate() {
            put(AT + at + i as u32 * 4, word);
        }
    }
    // SAFETY: the same memory.
    unsafe {
        let a = [AT, PAGE, PROT_READ, 0, 0, 0].map(u64::from);
        ask(__NR_mprotect, a);
    }
    Ok(())
}

/// How a program goes back from a signal, if it does not say: whether it is of the new ones.
pub fn back_from_signal(is_new: bool) -> u32 {
    space::END + if is_new { BACK + 8 } else { BACK }
}

/// Goes down in the stack to put things there.
struct Stack(u32);

impl Stack {
    fn bytes(&mut self, bytes: &[u8]) -> Result<u32> {
        self.0 -= bytes.len() as u32;
        for (i, byte) in bytes.iter().enumerate() {
            if !put(self.0 + i as u32, byte) {
                return Err(ENOMEM as i32);
            }
        }
        Ok(self.0)
    }

    /// One that ends in zero.
    fn text(&mut self, at: *const u8) -> Result<u32> {
        // SAFETY: who calls this has good ones.
        let text = unsafe { core::ffi::CStr::from_ptr(at.cast()) };
        let bytes = text.to_bytes_with_nul();
        // There has to be room for the rest.
        if bytes.len() as u32 + PAGE * 16 > self.0 - (STACK_END - STACK) {
            return Err(linux_raw_sys::errno::E2BIG as i32);
        }
        self.bytes(bytes)
    }
}

/// Loads a program, whose path ends in zero, and leaves in `state` where it starts. `arguments` and
/// `environment` have the addresses of texts.
pub fn load(
    state: &mut State,
    path: &[u8],
    arguments: [&[*const u8]; 2],
    environment: &[*const u8],
) -> Result<()> {
    let mut random = [0_u8; 24];
    // SAFETY: there is room.
    unsafe { ask(__NR_getrandom, [random.as_mut_ptr() as u64, 24, 0, 0, 0, 0]) };
    let far = |at: usize| (word(&random, at) & 0xfff) * PAGE;
    helpers()?;
    let mut loader = [0; LONGEST];
    let (program, loader_size) = image(path, BASE + far(16), Some(&mut loader))?;
    space::start_heap(program.end + far(20));
    let (entry, loader_base) = match loader_size {
        0 => (program.entry, 0),
        size => {
            let (image, _) = image(&loader[..size], 0, None).map_err(|error| {
                if error == ENOENT as i32 {
                    ENOENT as i32
                } else {
                    error
                }
            })?;
            (image.entry, image.base)
        }
    };
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE;
    let how = PROT_READ | PROT_WRITE;
    space::map(STACK_END - STACK, STACK, how, flags, u32::MAX, 0)?;
    let mut stack = Stack(STACK_END - (word(&random, 20) >> 12 & 0xff) * 16 - 4);
    let name = stack.text(path.as_ptr())?;
    let platform = stack.bytes(b"v7l\0")?;
    let seed = stack.bytes(&random[..16])?;
    // The texts go first, one after another, and their addresses when all is known.
    let mut texts = stack.0;
    for &text in environment.iter().rev() {
        texts = stack.text(text)?;
    }
    let arguments_end = texts;
    let of_program = arguments[1].iter().rev().chain(arguments[0].iter().rev());
    for &text in of_program {
        texts = stack.text(text)?;
    }
    // SAFETY: none of them needs anything.
    let own = |number: u32| unsafe { ask(number, [0; 6]) } as u32;
    let auxiliary = [
        (AT_SYSINFO_EHDR, space::END),
        (AT_HWCAP, CAN),
        (AT_PAGESZ, PAGE),
        (AT_CLKTCK, 100),
        (AT_PHDR, program.table),
        (AT_PHENT, EACH as u32),
        (AT_PHNUM, program.count),
        (AT_BASE, loader_base),
        (AT_FLAGS, 0),
        (AT_ENTRY, program.entry),
        (AT_UID, own(__NR_getuid)),
        (AT_EUID, own(__NR_geteuid)),
        (AT_GID, own(__NR_getgid)),
        (AT_EGID, own(__NR_getegid)),
        (AT_SECURE, 0),
        (AT_RANDOM, seed),
        (AT_HWCAP2, 0),
        (AT_EXECFN, name),
        (AT_PLATFORM, platform),
        (AT_NULL, 0),
    ];
    let arguments_size = arguments[0].len() + arguments[1].len();
    let count = 1 + arguments_size + 1 + environment.len() + 1 + auxiliary.len() * 2;
    let first = (texts - count as u32 * 4) & !15;
    if first < STACK_END - STACK + PAGE {
        return Err(EINVAL as i32);
    }
    let mut at = first;
    let mut push = |value: u32| {
        put(at, &value);
        at += 4;
    };
    push(arguments_size as u32);
    let mut place = texts;
    let mut put_all = |all: &[*const u8], push: &mut dyn FnMut(u32)| {
        for &text in all {
            push(place);
            // SAFETY: as above.
            place += unsafe { core::ffi::CStr::from_ptr(text.cast()) }
                .to_bytes_with_nul()
                .len() as u32;
        }
    };
    put_all(arguments[0], &mut push);
    put_all(arguments[1], &mut push);
    push(0);
    put_all(environment, &mut push);
    push(0);
    for (what, value) in auxiliary {
        push(what);
        push(value);
    }
    let size = auxiliary.len() as u32 * 8;
    told::note([texts, arguments_end - texts], [at - size, size]);
    state.regs = [0; 16];
    state.regs[13] = first;
    state.regs[15] = entry;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts_say_who_runs_them() {
        let line = b"#! /bin/sh -e x \necho";
        let Kind::Script { program, argument } = kind(line) else {
            panic!("it is a script");
        };
        assert_eq!(&line[program.0..program.1], b"/bin/sh");
        assert_eq!(&line[argument.0..argument.1], b"-e x");
        assert_eq!(kind(b"\x7fELF\x02\x01"), Kind::Other);
    }
}
