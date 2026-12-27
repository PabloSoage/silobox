//! Files that Windows puts in the memory of the processes, instead of being read.

use std::ffi::c_void;
use std::ptr::null_mut;
use std::rc::Rc;

use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_CLOSE_SOURCE, DuplicateHandle, HANDLE,
};
use windows_sys::Win32::System::Memory::{
    MEMORY_MAPPED_VIEW_ADDRESS, PrefetchVirtualMemory, SECTION_MAP_EXECUTE, SECTION_MAP_READ,
    SECTION_QUERY, UnmapViewOfFile2, WIN32_MEMORY_RANGE_ENTRY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, PROCESS_DUP_HANDLE, PROCESS_VM_OPERATION,
};

use super::{LARGE, Ranges};
use crate::data::{Data, Pages, STORE};
use crate::disk;
use crate::errno::Errno;
use crate::shared::{self, kernel};
use crate::tree::{Id, Kind, Node};

/// Puts in this process a file that the supervisor has [given](give).
pub fn take(place: u64, size: u64, given: u64) -> Result<(), Errno> {
    shared::take_file(place, size, given as HANDLE).map_err(|_| Errno::NOMEM)
}

/// Whether Windows may put a file in memory instead of having a copy.
pub fn can_be_there(node: &Node) -> bool {
    let (Some(host), Kind::File(data)) = (&node.host, &node.kind) else {
        return false;
    };
    let is_free = match data {
        Data::Away(_) => true,
        Data::Pages(pages) => {
            !pages.is_fixed() && !pages.mapped.get() && Rc::strong_count(pages) == 1
        }
        _ => false,
    };
    let changes = host.missing
        || host.kept
        || host.queued
        || host.writing
        || host.mapped
        || host.resized.is_some();
    is_free && !changes && data.size() >= LARGE
}

/// Makes Windows put a file in memory, for whoever wants it.
pub fn put_there(id: Id, path: &str, size: u64) -> Result<u64, Errno> {
    let section = disk::to_map(path, size).and_then(|f| shared::section_of(&f));
    let left = kernel(|k| {
        let node = k.tree.node_mut(id);
        let good = can_be_there(node);
        let number = node.number;
        let (Some(host), Kind::File(data)) = (&mut node.host, &mut node.kind) else {
            return section;
        };
        if !good || data.size() != size {
            return section;
        }
        let done = section.and_then(|section| {
            let place = shared::store().place(size)?;
            shared::take_file(place, size, section).ok()?;
            Some(place)
        });
        let Some(place) = done else {
            host.kept = true;
            return section;
        };
        *data = Data::Pages(Pages::there(place, size));
        host.loaded = Ranges::default();
        host.wanted.set(true);
        k.tree.folders.there.push((id, number));
        None
    });
    if let Some(section) = left {
        // SAFETY: just made, and nobody else has it.
        unsafe { CloseHandle(section) };
    }
    Ok(0)
}

/// Gives a process the section of the file that is in a place.
pub fn give(place: u64, process: Option<u32>) -> Result<u64, Errno> {
    let section = kernel(|_| shared::section(place)).ok_or(Errno::IO)?.0;
    let mut out = null_mut();
    // SAFETY: the handles are right. The process may end at any time, and then this fails.
    unsafe {
        let rights = PROCESS_DUP_HANDLE | PROCESS_VM_OPERATION;
        let process = shared::open_process(process.unwrap_or(0), rights);
        if process.is_null() {
            return Err(Errno::IO);
        }
        let rights = SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_EXECUTE;
        let me = GetCurrentProcess();
        if DuplicateHandle(me, section, process, &mut out, rights, 0, 0) == 0 {
            CloseHandle(process);
            return Err(Errno::IO);
        }
        let item = (place, process as usize, out as u64);
        kernel(|k| k.tree.folders.given.push(item));
    }
    Ok(out as u64)
}

/// Lets the files go that nobody uses, for Windows to do what it wants with them. With `idle`,
/// also those that nobody has wanted for a while.
pub fn let_files_go(idle: bool) {
    let given = kernel(|k| {
        let tree = &mut k.tree;
        let mut there = std::mem::take(&mut tree.folders.there);
        there.retain(|&(id, number)| {
            let node = tree.node_mut(id);
            let same = node.number == number;
            let (Some(host), Kind::File(data)) = (&mut node.host, &mut node.kind) else {
                return false;
            };
            let Some(pages) = data.there().filter(|_| same) else {
                return false;
            };
            let wanted = !idle || host.wanted.take() || Rc::strong_count(pages) > 1;
            if !wanted {
                *data = Data::away(data.size());
                host.loaded = Ranges::default();
            }
            wanted
        });
        tree.folders.there = there;
        let gone = shared::store().gone();
        if gone.is_empty() {
            return Vec::new();
        }
        for &place in &gone {
            if let Some(section) = shared::leave_file(place) {
                // SAFETY: nobody uses it any more.
                unsafe { CloseHandle(section) };
            }
        }
        let given = &mut tree.folders.given;
        let out = shared::privately(|| {
            let of_those = given.iter().filter(|g| gone.contains(&g.0));
            of_those.copied().collect::<Vec<_>>()
        });
        given.retain(|g| !gone.contains(&g.0));
        out
    });
    for (place, process, section) in given {
        let process = process as HANDLE;
        // SAFETY: the process has them for this place, which nobody uses any more nor will be used
        // again. If it has ended, this does nothing. Only the list had the handle.
        unsafe {
            let view = MEMORY_MAPPED_VIEW_ADDRESS {
                Value: (STORE as u64 + place) as *mut c_void,
            };
            UnmapViewOfFile2(process, view, 0);
            let none = null_mut();
            let section = section as HANDLE;
            DuplicateHandle(
                process,
                section,
                none,
                none.cast(),
                0,
                0,
                DUPLICATE_CLOSE_SOURCE,
            );
            CloseHandle(process);
        }
    }
}

/// Brings a piece of a file that Windows has put in memory, without the lock.
pub fn bring(place: u64, start: u64, end: u64) {
    const PAGE: u64 = crate::memory::PAGE;
    let range = WIN32_MEMORY_RANGE_ENTRY {
        VirtualAddress: (STORE as u64 + place + start) as *mut c_void,
        NumberOfBytes: (end - start) as usize,
    };
    // SAFETY: whoever calls this has the pages, so they stay there. If the disk fails, so does
    // the read, and there is nothing to do.
    unsafe {
        PrefetchVirtualMemory(GetCurrentProcess(), 1, &range, 0);
        for at in (start..end).step_by(PAGE as usize) {
            ((STORE as u64 + place + at) as *const u8).read_volatile();
        }
    }
}
