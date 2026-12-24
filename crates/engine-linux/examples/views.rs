//! What Windows allows with views of shared memory in the middle of a reserved range, and what
//! it costs.

use std::ptr::{null, null_mut};
use std::time::Instant;

use windows_sys::Win32::Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// `MEM_COALESCE_PLACEHOLDERS`, that the crate does not have.
const JOIN: u32 = 1;
const BASE: usize = 0x1000_0000_0000;
const SIZE: usize = 0x800_0000_0000;

fn check(what: &str, ok: bool) {
    // SAFETY: takes no arguments.
    let error = unsafe { GetLastError() };
    if ok {
        println!("ok    {what}");
    } else {
        println!("FAIL  {what}: {error}");
    }
}

fn main() {
    // SAFETY: only this program uses these addresses.
    unsafe {
        let me: HANDLE = GetCurrentProcess();
        let start = Instant::now();
        let whole = VirtualAlloc2(
            me,
            BASE as _,
            SIZE,
            MEM_RESERVE | MEM_RESERVE_PLACEHOLDER,
            PAGE_NOACCESS,
            null_mut(),
            0,
        );
        check("reserve a placeholder", !whole.is_null());
        let whole = VirtualAlloc2(
            me,
            BASE as _,
            SIZE,
            MEM_RESERVE | MEM_REPLACE_PLACEHOLDER,
            PAGE_NOACCESS,
            null_mut(),
            0,
        );
        check("make all of it private", !whole.is_null());
        println!("      {:?}", start.elapsed());
        for gigabytes in [16_u64, 256, 1024] {
            let start = Instant::now();
            let size = gigabytes << 30;
            let section = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                null(),
                PAGE_READWRITE | SEC_RESERVE,
                (size >> 32) as u32,
                size as u32,
                null(),
            );
            let made = start.elapsed();
            let view = MapViewOfFile(section, FILE_MAP_ALL_ACCESS, 0, 0, size as usize);
            check(
                &format!("a section of {gigabytes} GB"),
                !view.Value.is_null(),
            );
            println!("      made {made:?}, and mapped {:?}", start.elapsed());
            UnmapViewOfFile(view);
        }
        let size = 16_usize << 30;
        let section = CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            null(),
            PAGE_EXECUTE_READWRITE | SEC_RESERVE,
            (size >> 32) as u32,
            size as u32,
            null(),
        );
        let all = MapViewOfFile(section, FILE_MAP_ALL_ACCESS, 0, 0, size).Value;
        check(
            "commit a part of the section",
            !VirtualAlloc(all, 1 << 20, MEM_COMMIT, PAGE_READWRITE).is_null(),
        );
        // In the middle, at an odd page.
        let at = BASE + 0x12_3000;
        VirtualAlloc((at - 0x1000) as _, 0x4000, MEM_COMMIT, PAGE_READWRITE);
        ((at - 0x1000) as *mut u64).write(7);
        let start = Instant::now();
        check(
            "take a page out of the private range",
            VirtualFree(at as _, 0x1000, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) != 0,
        );
        let view = MapViewOfFile3(
            section,
            me,
            at as _,
            0x5000,
            0x1000,
            MEM_REPLACE_PLACEHOLDER,
            PAGE_EXECUTE_READWRITE,
            null_mut(),
            0,
        );
        check("put there a page of the section", !view.Value.is_null());
        println!("      {:?}", start.elapsed());
        if !view.Value.is_null() {
            (at as *mut u64).write(42);
            check(
                "both see it",
                all.byte_add(0x5000).cast::<u64>().read() == 42,
            );
        }
        check(
            "the page before is as it was",
            ((at - 0x1000) as *const u64).read() == 7,
        );
        let mut old = 0;
        check(
            "protect a view",
            VirtualProtect(at as _, 0x1000, PAGE_READONLY, &mut old) != 0,
        );
        check(
            "commit across the cut (expected to fail)",
            VirtualAlloc((at - 0x1000) as _, 0x3000, MEM_COMMIT, PAGE_READWRITE).is_null(),
        );
        let start = Instant::now();
        check(
            "take the view away",
            UnmapViewOfFile2(me, view, MEM_PRESERVE_PLACEHOLDER) != 0,
        );
        for (from, to) in [(BASE, at), (at + 0x1000, BASE + SIZE)] {
            check(
                "take a private part away",
                VirtualFree(from as _, to - from, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) != 0,
            );
        }
        check(
            "join them",
            VirtualFree(BASE as _, SIZE, MEM_RELEASE | JOIN) != 0,
        );
        let whole = VirtualAlloc2(
            me,
            BASE as _,
            SIZE,
            MEM_RESERVE | MEM_REPLACE_PLACEHOLDER,
            PAGE_NOACCESS,
            null_mut(),
            0,
        );
        check("private again", !whole.is_null());
        println!("      {:?}", start.elapsed());
        // Copy on write.
        VirtualFree(at as _, 0x10_0000, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
        let view = MapViewOfFile3(
            section,
            me,
            at as _,
            0,
            0x10_0000,
            MEM_REPLACE_PLACEHOLDER,
            PAGE_EXECUTE_WRITECOPY,
            null_mut(),
            0,
        );
        check("a view of its own", !view.Value.is_null());
        if !view.Value.is_null() {
            (at as *mut u64).write(9);
            check("whose changes stay in it", all.cast::<u64>().read() == 0);
            let mut info = MEMORY_BASIC_INFORMATION::default();
            VirtualQuery(at as _, &mut info, size_of_val(&info));
            println!(
                "      changed: {} bytes, {:#x}",
                info.RegionSize, info.Protect
            );
        }
    }
}
