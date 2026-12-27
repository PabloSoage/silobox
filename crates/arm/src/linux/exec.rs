//! Starts other programs in the place of this one.

use linux_raw_sys::errno::{E2BIG, EFAULT, ELOOP, ENAMETOOLONG, ENOEXEC, ENOMEM};
use linux_raw_sys::general::*;

use crate::load::{self, Kind};
use crate::raw::{ask, get};

/// Says to this same engine which program it has to start, and how it is called.
pub const NAMED: &[u8] = b"--named\0";
/// Where the engine is.
const OWN: &[u8] = b"/proc/self/exe\0";
const NAME: &[u8] = b"silobox-arm\0";
/// How many arguments and variables there may be.
const MOST: usize = 1 << 16;
/// The longest path.
pub const LONGEST: usize = 4096;

/// A list of addresses, in memory that goes with the program that is replaced.
struct List {
    at: *mut u64,
    size: usize,
}

impl List {
    fn new() -> Result<Self, i32> {
        let size = (MOST * 8) as u64;
        let how = u64::from(PROT_READ | PROT_WRITE);
        let kind = u64::from(MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE);
        // SAFETY: it is new memory.
        let at = unsafe { ask(__NR_mmap, [0, size, how, kind, u64::MAX, 0]) };
        if at < 1 << 32 {
            return Err(ENOMEM as i32);
        }
        Ok(Self {
            at: at as *mut u64,
            size: 0,
        })
    }

    fn push(&mut self, value: u64) -> Result<(), i32> {
        if self.size + 1 >= MOST {
            return Err(E2BIG as i32);
        }
        // SAFETY: there is room, and the one that follows is always zero.
        unsafe { self.at.add(self.size).write(value) };
        self.size += 1;
        Ok(())
    }

    /// Those of a list of the program, but for the first ones.
    fn add(&mut self, from: u32, skip: u32) -> Result<(), i32> {
        for i in skip.. {
            if from == 0 {
                break;
            }
            match get::<u32>(from + i * 4).ok_or(EFAULT as i32)? {
                0 => break,
                text => self.push(text.into())?,
            }
        }
        Ok(())
    }
}

impl Drop for List {
    fn drop(&mut self) {
        // SAFETY: it is of this one.
        unsafe { ask(__NR_munmap, [self.at as u64, (MOST * 8) as u64, 0, 0, 0, 0]) };
    }
}

/// Reads a path of the program. Says how long it is, with the zero at its end.
pub fn path(at: u32, to: &mut [u8; LONGEST]) -> Result<usize, i32> {
    for (i, to) in to.iter_mut().enumerate() {
        *to = get(at + i as u32).ok_or(EFAULT as i32)?;
        if *to == 0 {
            return Ok(i + 1);
        }
    }
    Err(ENAMETOOLONG as i32)
}

/// Starts a program: its path, its arguments and its environment. Only comes back with an error.
pub fn replace(program: u32, arguments: u32, environment: u32) -> i32 {
    match try_replace(program, arguments, environment) {
        Ok(never) => never,
        Err(error) => error,
    }
}

fn try_replace(program: u32, arguments: u32, environment: u32) -> Result<i32, i32> {
    const HEAD: usize = 256;
    let mut first = [0; LONGEST];
    let size = path(program, &mut first)?;
    if load::is_own(&first[..size]) {
        let own = load::program();
        first[..own.len()].copy_from_slice(own);
    }
    let (mut list, mut variables) = (List::new()?, List::new()?);
    variables.add(environment, 0)?;
    if load::is_hosted() {
        // Who loads them knows of all kinds.
        list.add(arguments, 0)?;
        return Err(start(first.as_ptr() as u64, &list, &variables));
    }
    let mut head = [0; HEAD];
    let mut line = [0; HEAD];
    // Whether it can be started at all is for the kernel to say, as it knows who may.
    let can = [
        i64::from(AT_FDCWD).cast_unsigned(),
        first.as_ptr() as u64,
        X_OK.into(),
        0,
        0,
        0,
    ];
    // SAFETY: the path is good.
    let answer = unsafe { ask(__NR_faccessat, can) };
    if answer != 0 {
        return Err(-answer as i32);
    }
    let size = load::head(&first, &mut head)?;
    let (target, named) = match load::kind(&head[..size]) {
        Kind::Own => (first.as_ptr() as u64, 0),
        Kind::Other => {
            list.add(arguments, 0)?;
            return Err(start(first.as_ptr() as u64, &list, &variables));
        }
        Kind::Script { program, argument } => {
            // The line is cut where each thing ends.
            let (name, rest) = (program.1 - program.0, argument.1 - argument.0);
            line[..name].copy_from_slice(&head[program.0..program.1]);
            let second = name + 1;
            line[second..second + rest].copy_from_slice(&head[argument.0..argument.1]);
            let mut inner = [0; HEAD];
            let size = load::head(&line, &mut inner)?;
            let at = line.as_ptr() as u64;
            let kind = load::kind(&inner[..size]);
            if matches!(kind, Kind::Script { .. }) {
                return Err(ELOOP as i32);
            }
            let others = if rest == 0 { 0 } else { at + second as u64 };
            if kind == Kind::Other {
                list.push(at)?;
                if others != 0 {
                    list.push(others)?;
                }
                list.push(first.as_ptr() as u64)?;
                list.add(arguments, 1)?;
                return Err(start(at, &list, &variables));
            }
            (at, others)
        }
    };
    let is_script = target != first.as_ptr() as u64;
    list.push(NAME.as_ptr() as u64)?;
    list.push(NAMED.as_ptr() as u64)?;
    let own_name = get::<u32>(arguments).filter(|&at| arguments != 0 && at != 0);
    match own_name {
        Some(at) if !is_script => list.push(at.into())?,
        _ => list.push(target)?,
    }
    list.push(target)?;
    if is_script {
        if named != 0 {
            list.push(named)?;
        }
        list.push(first.as_ptr() as u64)?;
    }
    if own_name.is_some() {
        list.add(arguments, 1)?;
    }
    let error = start(OWN.as_ptr() as u64, &list, &variables);
    Err(if error == 0 { ENOEXEC as i32 } else { error })
}

fn start(program: u64, arguments: &List, variables: &List) -> i32 {
    let a = [program, arguments.at as u64, variables.at as u64, 0, 0, 0];
    // SAFETY: the three are good, and both lists end in zero.
    -(unsafe { ask(__NR_execve, a) } as i32)
}
