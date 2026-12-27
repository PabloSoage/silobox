//! What programs share of the cards: memory, and things to wait for. In Linux it is a descriptor,
//! which may go to other processes. Here it is a handle of Windows, which is only good in the
//! process that has it. So the supervisor keeps one, and gives another to each process that uses
//! the descriptor.

use std::ptr::null_mut;
use std::rc::Rc;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Wdk::Foundation::{NtQueryObject, ObjectTypeInformation};
use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, UNICODE_STRING,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, PROCESS_DUP_HANDLE};

use crate::errno::Errno;
use crate::files::{CLOSE_ON_EXEC, READ_WRITE, What};
use crate::folders::{Ask, settle};
use crate::processes::me;
use crate::shared::{self, kernel};

/// What the supervisor keeps, by the number that the others know it by, and since when. It is not
/// in the memory of the container: programs must not be able to say which handle they want.
static KEPT: Mutex<Kept> = Mutex::new((0, Vec::new()));
/// The last number, and the number, the handle and the time of each one.
type Kept = (u64, Vec<(u64, usize, Instant)>);
/// How long the one that has shared something may take to have its descriptor.
const PATIENCE: Duration = Duration::from_secs(10);
/// How many there may be at once.
const MOST: usize = 1 << 14;

fn kept<T>(f: impl FnOnce(&mut Kept) -> T) -> T {
    f(&mut KEPT.lock().unwrap_or_else(PoisonError::into_inner))
}

/// What Windows calls the kind of thing that a handle is of.
fn kind(handle: HANDLE) -> String {
    let mut buffer = [0_u64; 64];
    // SAFETY: the size is the one of the buffer, and the answer begins with a text that is in it.
    unsafe {
        let size = size_of_val(&buffer) as u32;
        let to = buffer.as_mut_ptr().cast();
        if NtQueryObject(handle, ObjectTypeInformation, to, size, null_mut()) < 0 {
            return String::new();
        }
        let name = buffer.as_ptr().cast::<UNICODE_STRING>().read();
        if name.Buffer.is_null() {
            return String::new();
        }
        let letters = std::slice::from_raw_parts(name.Buffer, name.Length as usize / 2);
        String::from_utf16_lossy(letters)
    }
}

/// Copies a handle from a process of the container to the supervisor, or the other way round.
fn copy(handle: u64, process: Option<u32>, to_there: bool) -> Result<u64, Errno> {
    let mut out = null_mut();
    // SAFETY: the handles are closed once. The process may end at any time, and then this fails.
    unsafe {
        let there = shared::open_process(process.unwrap_or(0), PROCESS_DUP_HANDLE);
        if there.is_null() {
            return Err(Errno::IO);
        }
        let here = GetCurrentProcess();
        let (from, to) = if to_there {
            (here, there)
        } else {
            (there, here)
        };
        let rights = DUPLICATE_SAME_ACCESS;
        let done = DuplicateHandle(from, handle as HANDLE, to, &mut out, 0, 0, rights);
        CloseHandle(there);
        if done == 0 {
            return Err(Errno::BADF);
        }
    }
    Ok(out as u64)
}

/// In the supervisor: keeps what a process shares. Returns its number.
pub fn keep(handle: u64, process: Option<u32>) -> Result<u64, Errno> {
    // Some numbers stand for things of the supervisor itself.
    if handle == 0 || handle > u32::MAX.into() || !handle.is_multiple_of(4) {
        return Err(Errno::BADF);
    }
    let own = copy(handle, process, false)?;
    let good = kind(own as HANDLE).starts_with("DxgkShared");
    let number = kept(|(last, all)| {
        if !good || all.len() >= MOST {
            return None;
        }
        *last += 1;
        all.push((*last, own as usize, Instant::now()));
        Some(*last)
    });
    if number.is_none() {
        // SAFETY: just made, and nobody else has it.
        unsafe { CloseHandle(own as HANDLE) };
    }
    number.ok_or(if good { Errno::MFILE } else { Errno::BADF })
}

/// In the supervisor: gives a process a handle for what has that number.
pub fn lend(number: u64, process: Option<u32>) -> Result<u64, Errno> {
    // With the list in the hand, for nobody to close it meanwhile.
    kept(|(_, all)| {
        let one = all.iter().find(|one| one.0 == number);
        copy(one.ok_or(Errno::BADF)?.1 as u64, process, true)
    })
}

/// In the supervisor: closes what no descriptor leads to any more.
pub fn let_go() {
    if kept(|(_, all)| all.is_empty()) {
        return;
    }
    let (left, gone) = kernel(|k| {
        let all = &mut k.tree.lent;
        let numbers = shared::privately(|| {
            let (left, gone): (Vec<_>, Vec<_>) = all.iter().partition(|o| Rc::strong_count(o) > 1);
            let numbers = |all: Vec<&Rc<u64>>| all.into_iter().map(|o| **o).collect::<Vec<_>>();
            (numbers(left), numbers(gone))
        });
        all.retain(|one| Rc::strong_count(one) > 1);
        numbers
    });
    kept(|(_, all)| {
        all.retain(|&(number, handle, since)| {
            let is_new = since.elapsed() < PATIENCE && !gone.contains(&number);
            let stays = is_new || left.contains(&number);
            if !stays {
                // SAFETY: it is taken away from the list, which is the only one that has it.
                unsafe { CloseHandle(handle as HANDLE) };
            }
            stays
        });
    });
}

/// Makes a descriptor for a handle of this process, which is closed.
pub fn descriptor(handle: u64) -> Result<u64, Errno> {
    let number = settle(|k| k.tree.ask(Ask::Keep(handle)));
    // SAFETY: Windows has just given it to this process, and nobody else knows of it.
    unsafe { CloseHandle(handle as HANDLE) };
    let number = number?;
    kernel(|k| {
        let one = Rc::new(number);
        k.tree.lent.push(one.clone());
        me(k, |p| {
            p.files.add(What::Lent(one), READ_WRITE, CLOSE_ON_EXEC)
        })
    })
}

/// Does something with a handle for a descriptor.
pub fn with_handle<T>(descriptor: u64, f: impl FnOnce(u64) -> T) -> Result<T, Errno> {
    let one = kernel(|k| match me(k, |p| p.files.what(descriptor))? {
        What::Lent(one) => Ok(one),
        _ => Err(Errno::BADF),
    })?;
    let handle = settle(|k| k.tree.ask(Ask::Lend(*one)));
    // It is of the memory of all.
    kernel(|_| drop(one));
    let handle = handle?;
    let result = f(handle);
    // SAFETY: the supervisor has given it for this.
    unsafe { CloseHandle(handle as HANDLE) };
    Ok(result)
}
