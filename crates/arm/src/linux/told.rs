//! The files where the kernel tells a program about itself and the processor. What they say of this
//! engine would not do for a program of 32 bits, so it gets others.

use core::sync::atomic::{AtomicU32, Ordering};

use linux_raw_sys::general::*;

use crate::raw::{self, ask};

/// Where the program has its arguments, and what the kernel tells it when it starts, and how much of
/// each.
static ARGUMENTS: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
static AUXILIARY: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];

/// What a processor of 32 bits like this one would say that it can do.
const CAN: &[u8] =
    b"Features\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt vfpd32 lpae\n";

/// Notes where both are.
pub fn note(arguments: [u32; 2], auxiliary: [u32; 2]) {
    for (to, from) in [(&ARGUMENTS, arguments), (&AUXILIARY, auxiliary)] {
        for (to, from) in to.iter().zip(from) {
            to.store(from, Ordering::Relaxed);
        }
    }
}

#[derive(Clone, Copy)]
enum File {
    Memory(&'static [AtomicU32; 2]),
    Maps,
    Processor,
}

/// Which one a path is, if it is one of them. It ends in zero.
fn which(path: &[u8]) -> Option<File> {
    let path = path.strip_suffix(b"\0")?.strip_prefix(b"/proc/")?;
    if path == b"cpuinfo" {
        return Some(File::Processor);
    }
    let slash = path.iter().position(|&b| b == b'/')?;
    let (who, name) = (&path[..slash], &path[slash + 1..]);
    if who != b"self" && who != b"thread-self" {
        let number = who.iter().try_fold(0_i64, |all, &b| {
            b.is_ascii_digit()
                .then(|| all.wrapping_mul(10) + i64::from(b - b'0'))
        })?;
        // SAFETY: it does not change memory.
        if number != unsafe { ask(__NR_getpid, [0; 6]) } {
            return None;
        }
    }
    match name {
        b"auxv" => Some(File::Memory(&AUXILIARY)),
        b"cmdline" => Some(File::Memory(&ARGUMENTS)),
        b"maps" => Some(File::Maps),
        _ => None,
    }
}

/// Opens one of them, if a path is. An error if it cannot.
pub fn open(path: &[u8], how: u32) -> Option<i64> {
    let file = which(path)?;
    if how & O_ACCMODE != O_RDONLY || how & O_DIRECTORY != 0 {
        return None;
    }
    // Those of the engine.
    let name = c"silobox".as_ptr() as u64;
    let flags = if how & O_CLOEXEC != 0 { MFD_CLOEXEC } else { 0 };
    // SAFETY: the name is there.
    let out = unsafe { ask(__NR_memfd_create, [name, flags.into(), 0, 0, 0, 0]) };
    if out < 0 {
        return Some(out);
    }
    let done = match file {
        File::Memory(place) => {
            let [at, size] = [0, 1].map(|i| u64::from(place[i].load(Ordering::Relaxed)));
            // SAFETY: it only reads, and the kernel says if it is not there.
            unsafe { ask(__NR_write, [out.cast_unsigned(), at, size, 0, 0, 0]) }
        }
        File::Maps => lines(path, out, &|line| below(line).then_some(line)),
        File::Processor => lines(path, out, &|line| {
            Some(if line.starts_with(b"Features") {
                CAN
            } else {
                line
            })
        }),
    };
    // SAFETY: it is the file of here.
    unsafe {
        if done < 0 {
            ask(__NR_close, [out.cast_unsigned(), 0, 0, 0, 0, 0]);
            return Some(done);
        }
        ask(__NR_lseek, [out.cast_unsigned(), 0, 0, 0, 0, 0]);
    }
    Some(out)
}

/// Whether some memory is where the program sees it: "start-end ...".
fn below(line: &[u8]) -> bool {
    let first = line.iter().position(|&b| b == b'-').unwrap_or(line.len());
    first <= 8
}

/// Copies the lines of a file, each one as `change` leaves it.
fn lines<'a>(path: &[u8], to: i64, change: &dyn Fn(&'a [u8]) -> Option<&'a [u8]>) -> i64 {
    let here = i64::from(AT_FDCWD).cast_unsigned();
    let how = u64::from(O_RDONLY | O_CLOEXEC);
    // SAFETY: the path ends in zero.
    let from = unsafe { ask(__NR_openat, [here, path.as_ptr() as u64, how, 0, 0, 0]) };
    if from < 0 {
        return from;
    }
    let mut text = [0_u8; 8192];
    let mut size = 0;
    let mut out = 0;
    loop {
        let at = text[size..].as_mut_ptr() as u64;
        let room = (text.len() - size) as u64;
        // SAFETY: there is room for so many.
        let got = unsafe { ask(__NR_read, [from.cast_unsigned(), at, room, 0, 0, 0]) };
        if got < 0 {
            out = got;
            break;
        }
        size += got as usize;
        let mut first = 0;
        while first < size {
            let end = match text[first..size].iter().position(|&b| b == b'\n') {
                Some(end) => first + end + 1,
                // The rest of it comes later, if there is room.
                None if got > 0 && first > 0 => break,
                None => size,
            };
            // SAFETY: it is not used after the next read, that changes it.
            let line = unsafe { core::slice::from_raw_parts(text[first..].as_ptr(), end - first) };
            if let Some(line) = change(line) {
                let [at, size] = [line.as_ptr() as u64, line.len() as u64];
                // SAFETY: it only reads.
                unsafe { ask(__NR_write, [to.cast_unsigned(), at, size, 0, 0, 0]) };
            }
            first = end;
        }
        text.copy_within(first..size, 0);
        size -= first;
        if got == 0 {
            break;
        }
    }
    // SAFETY: it is the file of here.
    unsafe { ask(__NR_close, [from.cast_unsigned(), 0, 0, 0, 0, 0]) };
    out
}

/// Leaves only the arguments of the program where others see those of a process, and gives it its
/// name.
///
/// # Safety
///
/// `all` has the arguments of the process, one after another, and `own` those of the program, that
/// are some of them in the same order. Nobody may use them later.
pub unsafe fn hide(all: &[*const u8], own: [&[*const u8]; 2]) {
    let size = |at: *const u8| {
        // SAFETY: they are texts.
        let text = unsafe { core::ffi::CStr::from_ptr(at.cast()) };
        text.to_bytes_with_nul().len()
    };
    let (Some(&start), Some(&last)) = (all.first(), all.last()) else {
        return;
    };
    // SAFETY: as it says above. Each one goes to where it was, or before.
    unsafe {
        let end = last.add(size(last));
        let mut to = start.cast_mut();
        for &from in own[0].iter().chain(own[1]) {
            let size = size(from);
            core::ptr::copy(from, to, size);
            to = to.add(size);
        }
        to.write_bytes(0, end.offset_from(to).max(0) as usize);
    }
    let path = crate::load::program();
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    let how = u64::from(linux_raw_sys::prctl::PR_SET_NAME);
    // SAFETY: it ends in zero.
    unsafe { raw::ask(__NR_prctl, [how, name.as_ptr() as u64, 0, 0, 0, 0]) };
}
