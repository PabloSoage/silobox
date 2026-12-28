//! Tells whether a program can open each of these devices, and the names of devices that it sees.

use std::fs::OpenOptions;
use std::os::windows::ffi::OsStrExt;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn QueryDosDeviceW(name: *const u16, to: *mut u16, size: u32) -> u32;
}

fn main() {
    for path in std::env::args().skip(1) {
        match OpenOptions::new().read(true).write(true).open(&path) {
            Ok(_) => println!("good {path}"),
            Err(error) => println!("bad {path}: {error}"),
        }
    }
    let mut all = vec![0_u16; 1 << 16];
    // SAFETY: the place has that size.
    let size = unsafe { QueryDosDeviceW(std::ptr::null(), all.as_mut_ptr(), 1 << 16) };
    for name in all[..size as usize].split(|c| *c == 0) {
        let name = String::from_utf16_lossy(name);
        if name.contains('#') || name.starts_with("COM") {
            let wide: Vec<u16> = std::ffi::OsStr::new(&name).encode_wide().chain([0]).collect();
            let mut to = [0_u16; 512];
            // SAFETY: a text that ends in zero, and a place of that size.
            let size = unsafe { QueryDosDeviceW(wide.as_ptr(), to.as_mut_ptr(), 512) };
            let to = String::from_utf16_lossy(&to[..size as usize]);
            println!("  {name} -> {}", to.trim_matches('\0'));
        }
    }
}
