//! The extended attributes of the files of this computer, for those of the container.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Error;
use std::os::fd::AsRawFd;

use silobox_common::{Notes, RIGHTS, is_known};

use crate::errno::Errno;

/// Where the rights that a program gives are noted if they cannot be where Linux looks for them. This
/// computer does not give them then to who runs it, as it should not.
const NOTED: &CStr = c"user.silobox.rights";
/// The most that Linux lets there be in one, and in all their names.
const MOST: usize = 64 << 10;

/// Asks for something that says how much it has, first with the room that is nearly always enough.
fn read(mut ask: impl FnMut(*mut libc::c_void, usize) -> isize) -> Option<Vec<u8>> {
    for room in [256, MOST] {
        let mut bytes = vec![0_u8; room];
        if let Ok(size) = usize::try_from(ask(bytes.as_mut_ptr().cast(), room)) {
            bytes.truncate(size);
            return Some(bytes);
        }
        if Error::last_os_error().raw_os_error() != Some(libc::ERANGE) {
            break;
        }
    }
    None
}

fn names(file: &File) -> Vec<CString> {
    // SAFETY: it says how much room there is.
    let all = read(|to, room| unsafe {
        #[cfg(target_os = "macos")]
        return libc::flistxattr(file.as_raw_fd(), to.cast(), room, 0);
        #[cfg(not(target_os = "macos"))]
        libc::flistxattr(file.as_raw_fd(), to.cast(), room)
    });
    let all = all.unwrap_or_default();
    let names = all.split(|b| *b == 0).filter(|n| !n.is_empty());
    names.filter_map(|n| CString::new(n).ok()).collect()
}

fn get(file: &File, name: &CStr) -> Option<Vec<u8>> {
    // SAFETY: it says how much room there is, and the name is a text.
    read(|to, room| unsafe {
        #[cfg(target_os = "macos")]
        return libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), to, room, 0, 0);
        #[cfg(not(target_os = "macos"))]
        libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), to, room)
    })
}

fn put(file: &File, name: &CStr, value: &[u8]) -> Result<(), Errno> {
    let (at, from) = (file.as_raw_fd(), value.as_ptr().cast());
    // SAFETY: the value says its size, and the name is a text.
    let result = unsafe {
        #[cfg(target_os = "macos")]
        let result = libc::fsetxattr(at, name.as_ptr(), from, value.len(), 0, 0);
        #[cfg(not(target_os = "macos"))]
        let result = libc::fsetxattr(at, name.as_ptr(), from, value.len(), 0);
        result
    };
    if result == 0 {
        return Ok(());
    }
    Err(match Error::last_os_error().raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => Errno::PERM,
        Some(libc::ENOSPC | libc::EDQUOT | libc::E2BIG) => Errno::NOSPC,
        Some(libc::EROFS) => Errno::ROFS,
        _ => Errno::OPNOTSUPP,
    })
}

fn remove(file: &File, name: &CStr) {
    // SAFETY: the name is a text.
    unsafe {
        #[cfg(target_os = "macos")]
        libc::fremovexattr(file.as_raw_fd(), name.as_ptr(), 0);
        #[cfg(not(target_os = "macos"))]
        libc::fremovexattr(file.as_raw_fd(), name.as_ptr());
    }
}

/// Those that a file has, of those that the container may see.
pub fn of(file: &File) -> Notes {
    let mut extra = Notes::None;
    for name in names(file) {
        let text = match &*name {
            name if *name == *NOTED => RIGHTS.to_owned(),
            name => silobox_common::decode(name.to_bytes()),
        };
        if is_known(&text)
            && let Some(value) = get(file, &name)
        {
            extra.get_or_insert_default().insert(text, value);
        }
    }
    extra
}

/// Leaves a file with these, and no others that the container may see.
pub fn set(file: &File, extra: &Notes) -> Result<(), Errno> {
    let new = extra.iter().flat_map(|e| e.iter());
    for (name, value) in new {
        let there = CString::new(&*silobox_common::encode(name)).map_err(|_| Errno::INVAL)?;
        match put(file, &there, value) {
            Err(Errno::PERM) if name == RIGHTS => put(file, NOTED, value)?,
            done => done?,
        }
    }
    let is_there = |name: &str| extra.as_ref().is_some_and(|e| e.contains_key(name));
    for name in names(file) {
        let text = silobox_common::decode(name.to_bytes());
        let is_old = is_known(&text) || *name == *NOTED && !is_there(RIGHTS);
        if is_old && !is_there(&text) {
            remove(file, &name);
        }
    }
    Ok(())
}
