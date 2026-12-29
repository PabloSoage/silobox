//! The library that Linux gives to each program to know the time without a system call: the one that
//! this process has already. The calls that it makes itself come as any other.

/// Where it starts, for the programs.
pub fn start() -> Option<u64> {
    // SAFETY: takes no pointers.
    let place = unsafe { libc::getauxval(libc::AT_SYSINFO_EHDR) };
    (place != 0).then_some(place)
}

/// The same one, for whoever looks at a program: it is not in its memory. Only the first page, which
/// tells what it has.
pub fn wide() -> &'static [u8] {
    // SAFETY: Linux gives all of it to each process, and it does not change.
    start().map_or(&[], |s| unsafe {
        std::slice::from_raw_parts(s as *const u8, 4096)
    })
}
