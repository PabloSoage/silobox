//! Lets a program and the ones it starts use the graphics cards in a container, and hides some.
//!
//! Windows gives a container all the cards or none: its kernel lists them without looking at who
//! asks. All the libraries of graphics reach the kernel through a few functions of `win32u.dll`,
//! so this library, once loaded in a program, takes their place and leaves out the cards that
//! were not chosen. It does the same with the one that creates processes, to follow the program.
//!
//! The kernel does not find a card by the name of its device from a container, which is how the
//! drivers of Vulkan look for theirs. It does by its number, so this library knows the names.
//!
//! It is not a barrier: a program that wants to can do the system calls by itself. It is for
//! programs that use whatever cards they find.
#![cfg(windows)]
#![allow(non_snake_case)]

use std::ffi::c_void;
use std::sync::OnceLock;

type Handle = *mut c_void;
type Status = i32;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetModuleFileNameW(module: Handle, name: *mut u16, size: u32) -> u32;
    fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn VirtualAlloc(at: *const c_void, size: usize, kind: u32, protection: u32) -> *mut c_void;
    fn VirtualProtect(at: *const c_void, size: usize, new: u32, old: *mut u32) -> i32;
    fn VirtualAllocEx(
        process: Handle,
        at: *const c_void,
        size: usize,
        kind: u32,
        protection: u32,
    ) -> *mut c_void;
    fn WriteProcessMemory(
        process: Handle,
        at: *const c_void,
        from: *const c_void,
        size: usize,
        written: *mut usize,
    ) -> i32;
    fn QueueUserAPC(function: *const c_void, thread: Handle, argument: usize) -> u32;
    fn IsWow64Process(process: Handle, answer: *mut i32) -> i32;
    fn TerminateProcess(process: Handle, code: u32) -> i32;
    fn GetCurrentProcess() -> Handle;
    fn FlushInstructionCache(process: Handle, at: *const c_void, size: usize) -> i32;
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtResumeThread(thread: Handle, count: *mut u32) -> Status;
}

const COMMIT: u32 = 0x3000;
const READ_WRITE: u32 = 4;
const READ_EXECUTE: u32 = 0x20;
const READ_WRITE_EXECUTE: u32 = 0x40;
const NOT_FOUND: Status = 0xC000_0225_u32 as i32;

/// The most cards there can be.
const MOST: usize = 16;
/// The longest name of a device, with its NUL.
const NAME: usize = 200;

/// What can be seen. silobox writes it in the file, after the mark.
#[repr(C)]
struct Visible {
    mark: [u8; 16],
    /// How many there are of each.
    counts: [u32; 2],
    /// The numbers that Windows gives to the cards.
    cards: [[u32; 2]; MOST],
    /// The PCI buses of the ones of NVIDIA.
    buses: [u32; MOST],
    /// Not zero if nothing is hidden.
    all: u32,
    /// How many names there are, of which cards, and the names.
    named: u32,
    names_of: [[u32; 2]; MOST],
    names: [[u16; NAME]; MOST],
}

#[used]
static VISIBLE: Visible = Visible {
    mark: *b"silobox: visible",
    counts: [0; 2],
    cards: [[0; 2]; MOST],
    buses: [0; MOST],
    all: 0,
    named: 0,
    names_of: [[0; 2]; MOST],
    names: [[0; NAME]; MOST],
};

/// The table, as it is in the file and not as the compiler sees it.
fn visible() -> &'static Visible {
    static TABLE: OnceLock<Visible> = OnceLock::new();
    // SAFETY: it is a live static, of plain numbers.
    TABLE.get_or_init(|| unsafe { (&raw const VISIBLE).read_volatile() })
}

fn is_hidden(card: [u32; 2]) -> bool {
    let table = visible();
    table.all == 0 && !table.cards[..(table.counts[0] as usize).min(MOST)].contains(&card)
}

/// Declares the functions that this library takes the place of, with the originals.
macro_rules! places {
    ($($name:ident = $text:literal => $own:ident: $type:ty;)*) => {
        #[derive(Clone, Copy)]
        struct Originals { $($name: Option<$type>,)* }
        /// Puts the ones of this library in the place of the others.
        ///
        /// # Safety
        /// No other thread is running code of those libraries.
        unsafe fn replace(user: Handle, kernel: Handle) -> Option<Originals> {
            Some(Originals {
                $($name: {
                    let name = concat!($text, "\0");
                    let library = if name.starts_with("NtCreate") { kernel } else { user };
                    // SAFETY: the name ends in NUL.
                    let at = unsafe { GetProcAddress(library, name.as_ptr()) };
                    if at.is_null() {
                        None
                    } else {
                        let own: $type = $own;
                        // SAFETY: `at` is a function of a system library, and the caller says
                        // that nobody is in it. Both have the same type.
                        unsafe {
                            let old = take(at.cast_mut().cast(), own as *const c_void)?;
                            Some(std::mem::transmute::<*const c_void, $type>(old))
                        }
                    }
                },)*
            })
        }
    };
}

type One = unsafe extern "system" fn(*mut u32) -> Status;
type Create = unsafe extern "system" fn(
    *mut Handle,
    *mut Handle,
    u32,
    u32,
    *const c_void,
    *const c_void,
    u32,
    u32,
    *const c_void,
    *mut c_void,
    *mut c_void,
) -> Status;

places! {
    list = "NtGdiDdDDIEnumAdapters" => own_list: One;
    list2 = "NtGdiDdDDIEnumAdapters2" => own_list2: One;
    list3 = "NtDxgkEnumAdapters3" => own_list3: One;
    open_number = "NtGdiDdDDIOpenAdapterFromLuid" => own_open_number: One;
    open_name = "NtGdiDdDDIOpenAdapterFromDeviceName" => own_open_name: One;
    open_screen = "NtGdiDdDDIOpenAdapterFromHdc" => own_open_screen: One;
    escape = "NtGdiDdDDIEscape" => own_escape: One;
    create = "NtCreateUserProcess" => own_create: Create;
}

static ORIGINALS: OnceLock<Originals> = OnceLock::new();
static CLOSE: OnceLock<One> = OnceLock::new();

/// Calls the original of one of them.
macro_rules! original {
    ($name:ident($($argument:expr),*)) => {
        match ORIGINALS.get().and_then(|o| o.$name) {
            Some(function) => function($($argument),*),
            None => NOT_FOUND,
        }
    };
}

/// Makes a system call that starts at `at` go to `own`, and gives a copy of it that still works.
/// Nothing if it does not look like a system call.
///
/// # Safety
/// `at` is a function of a system library, and nobody is running it.
unsafe fn take(at: *mut u8, own: *const c_void) -> Option<*const c_void> {
    /// All of them take the same room, and use nothing outside of it but a fixed address.
    const SIZE: usize = 32;
    /// `mov r10, rcx; mov eax, ..`
    const START: [u8; 4] = [0x4c, 0x8b, 0xd1, 0xb8];
    // SAFETY: a function of the system has these bytes; the copy goes to memory just made, and
    // the jump fits in the room of the function.
    unsafe {
        let code = at.cast::<[u8; SIZE]>().read_unaligned();
        if code[..4] != START {
            return None;
        }
        let copy = VirtualAlloc(std::ptr::null(), SIZE, COMMIT, READ_WRITE).cast::<u8>();
        if copy.is_null() {
            return None;
        }
        copy.cast::<[u8; SIZE]>().write_unaligned(code);
        let mut old = 0;
        if VirtualProtect(copy.cast(), SIZE, READ_EXECUTE, &mut old) == 0
            || VirtualProtect(at.cast(), SIZE, READ_WRITE_EXECUTE, &mut old) == 0
        {
            return None;
        }
        // `mov rax, OWN; jmp rax`
        let mut jump = [0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xe0];
        jump[2..10].copy_from_slice(&(own as u64).to_le_bytes());
        at.cast::<[u8; 12]>().write_unaligned(jump);
        VirtualProtect(at.cast(), SIZE, old, &mut old);
        FlushInstructionCache(GetCurrentProcess(), at.cast(), SIZE);
        Some(copy.cast())
    }
}

/// Leaves out the hidden cards of a list of `count`, and gives how many are left.
///
/// # Safety
/// The list is one that Windows has just filled in.
unsafe fn filter(list: *mut [u32; 5], count: u32) -> u32 {
    let mut kept = 0;
    for i in 0..count as usize {
        // SAFETY: both are below the size of the list.
        unsafe {
            // Its handle, its number in two halves, and two things more.
            let mut card = list.add(i).read_unaligned();
            if is_hidden([card[1], card[2]]) {
                if let Some(close) = CLOSE.get() {
                    close(&mut card[0]);
                }
            } else {
                list.add(kept as usize).write_unaligned(card);
                kept += 1;
            }
        }
    }
    kept
}

/// A count, and the list after it.
unsafe extern "system" fn own_list(structure: *mut u32) -> Status {
    // SAFETY: Windows checks the structure, and has filled it in if it went well.
    unsafe {
        let status = original!(list(structure));
        if status >= 0 {
            *structure = filter(structure.add(1).cast(), *structure);
        }
        status
    }
}

/// A count, and where the list is. With no list, how many there may be at most.
unsafe extern "system" fn own_list2(structure: *mut u32) -> Status {
    // SAFETY: as above.
    unsafe {
        let status = original!(list2(structure));
        filter_far(status, structure)
    }
}

/// As the second one, with what to look for before.
unsafe extern "system" fn own_list3(structure: *mut u32) -> Status {
    // SAFETY: as above.
    unsafe {
        let status = original!(list3(structure));
        filter_far(status, structure.add(2))
    }
}

/// # Safety
/// With a good status, Windows has filled in `structure`.
unsafe fn filter_far(status: Status, structure: *mut u32) -> Status {
    // SAFETY: the caller says so.
    unsafe {
        if status >= 0 {
            let list = structure.add(2).cast::<*mut [u32; 5]>().read_unaligned();
            if !list.is_null() {
                *structure = filter(list, *structure);
            }
        }
    }
    status
}

/// A number, and the handle after it.
unsafe extern "system" fn own_open_number(structure: *mut u32) -> Status {
    // SAFETY: the caller gives a structure with its number.
    unsafe {
        if is_hidden([*structure, *structure.add(1)]) {
            return NOT_FOUND;
        }
        original!(open_number(structure))
    }
}

/// Where the name is, the handle, and the number.
unsafe extern "system" fn own_open_name(structure: *mut u32) -> Status {
    // SAFETY: as above.
    unsafe {
        let mut status = original!(open_name(structure));
        if status < 0
            && let Some([low, high]) = named(structure.cast::<*const u16>().read_unaligned())
        {
            let mut by_number = [low, high, 0];
            status = original!(open_number(by_number.as_mut_ptr()));
            if status >= 0 {
                *structure.add(2) = by_number[2];
                *structure.add(3) = low;
                *structure.add(4) = high;
            }
        }
        close_hidden(status, structure.add(2))
    }
}

/// The number of the card whose device has this name.
///
/// # Safety
/// The name ends in NUL, or is nothing.
unsafe fn named(name: *const u16) -> Option<[u32; 2]> {
    if name.is_null() {
        return None;
    }
    let small = |c: u16| u8::try_from(c).map_or(c, |c| c.to_ascii_lowercase().into());
    let table = visible();
    let count = (table.named as usize).min(MOST);
    let is = |known: &[u16; NAME]| {
        for (i, &letter) in known.iter().enumerate() {
            // SAFETY: the ones before were the same and not NUL, so the name goes on.
            if small(unsafe { name.add(i).read_unaligned() }) != small(letter) {
                return false;
            }
            if letter == 0 {
                return true;
            }
        }
        false
    };
    let at = table.names[..count].iter().position(is)?;
    Some(table.names_of[at])
}

/// A context to draw on a screen, the handle, and the number.
unsafe extern "system" fn own_open_screen(structure: *mut u32) -> Status {
    // SAFETY: as above.
    unsafe {
        let status = original!(open_screen(structure));
        close_hidden(status, structure.add(2))
    }
}

/// # Safety
/// With a good status, there is a handle at `at` and then the number of its card.
unsafe fn close_hidden(status: Status, at: *mut u32) -> Status {
    // SAFETY: the caller says so.
    unsafe {
        if status >= 0 && is_hidden([*at.add(1), *at.add(2)]) {
            if let Some(close) = CLOSE.get() {
                close(at);
            }
            *at = 0;
            return NOT_FOUND;
        }
    }
    status
}

/// Something for the driver, in a format of its own. The one of NVIDIA can list its cards too.
unsafe extern "system" fn own_escape(structure: *mut u32) -> Status {
    /// The start of what is for the driver of NVIDIA.
    const NVIDIA: u32 = 0x4e56_4441;
    /// The question for the cards, as two numbers in the message.
    const CARDS: [(usize, u32); 2] = [(16, 0x0500_002b), (56, 0x214)];
    /// Where they start, how many, and what there is in the place of none.
    const NUMBERS: (usize, usize, u32) = (68, 96, u32::MAX);
    // SAFETY: Windows checks the structure. If it goes well, it has read and written the message,
    // which is at 16 and has its size at 24.
    unsafe {
        let status = original!(escape(structure));
        let message = structure.add(4).cast::<*mut u8>().read_unaligned();
        let size = structure.add(6).read_unaligned() as usize;
        let (first, most, none) = NUMBERS;
        let is =
            |&(at, value): &(usize, u32)| message.add(at).cast::<u32>().read_unaligned() == value;
        if status < 0 || size < first + most * 4 || !is(&(0, NVIDIA)) || !CARDS.iter().all(is) {
            return status;
        }
        let table = visible();
        if table.all != 0 {
            return status;
        }
        let buses = &table.buses[..(table.counts[1] as usize).min(MOST)];
        let numbers = message.add(first).cast::<u32>();
        let mut kept = 0;
        for i in 0..most {
            let number = numbers.add(i).read_unaligned();
            // The bus is in the second byte.
            if number != none && buses.contains(&(number >> 8 & 0xff)) {
                numbers.add(kept).write_unaligned(number);
                kept += 1;
            }
        }
        for i in kept..most {
            numbers.add(i).write_unaligned(none);
        }
        status
    }
}

/// Starts a program with this library in it.
unsafe extern "system" fn own_create(
    process: *mut Handle,
    thread: *mut Handle,
    process_access: u32,
    thread_access: u32,
    process_attributes: *const c_void,
    thread_attributes: *const c_void,
    process_flags: u32,
    thread_flags: u32,
    parameters: *const c_void,
    information: *mut c_void,
    attributes: *mut c_void,
) -> Status {
    /// Its thread waits to be told to go on.
    const SUSPENDED: u32 = 1;
    // SAFETY: the arguments are the ones of the caller, and the handles are good if it goes well.
    unsafe {
        let status = original!(create(
            process,
            thread,
            process_access,
            thread_access,
            process_attributes,
            thread_attributes,
            process_flags,
            thread_flags | SUSPENDED,
            parameters,
            information,
            attributes
        ));
        if status >= 0 {
            follow(*process, *thread);
            if thread_flags & SUSPENDED == 0 {
                NtResumeThread(*thread, std::ptr::null_mut());
            }
        }
        status
    }
}

/// Has a process that has not started yet load this library first. The ones of 32 bits cannot.
///
/// # Safety
/// The handles are of a process and its only thread.
unsafe fn follow(process: Handle, thread: Handle) {
    let Some(path) = PATH.get() else { return };
    let size = size_of_val(path.as_slice());
    // SAFETY: the memory is made there with that size. The system libraries are at the same place
    // in every process.
    unsafe {
        let mut old = 0;
        if IsWow64Process(process, &mut old) == 0 || old != 0 {
            return;
        }
        let place = VirtualAllocEx(process, std::ptr::null(), size, COMMIT, READ_WRITE);
        let from = path.as_ptr().cast();
        if !place.is_null()
            && WriteProcessMemory(process, place, from, size, std::ptr::null_mut()) != 0
        {
            QueueUserAPC(LoadLibraryW as *const c_void, thread, place as usize);
        }
    }
}

/// The file of this library, with its NUL.
static PATH: OnceLock<Vec<u16>> = OnceLock::new();

/// Puts everything in its place.
fn start(module: Handle) -> Option<()> {
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let mut path = vec![0; 1024];
    // SAFETY: the names end in NUL, the buffer has the size that it says, and at this moment the
    // program has not started: its only thread is this one.
    unsafe {
        let length = GetModuleFileNameW(module, path.as_mut_ptr(), path.len() as u32);
        path.truncate(length as usize + 1);
        PATH.set(path).ok()?;
        let user = LoadLibraryW(wide("win32u.dll").as_ptr());
        let kernel = GetModuleHandleW(wide("ntdll.dll").as_ptr());
        let close = GetProcAddress(user, c"NtGdiDdDDICloseAdapter".as_ptr().cast());
        if close.is_null() || kernel.is_null() {
            return None;
        }
        CLOSE
            .set(std::mem::transmute::<*const c_void, One>(close))
            .ok()?;
        ORIGINALS.set(replace(user, kernel)?).ok()
    }
}

/// What Windows calls when it loads the library.
///
/// # Safety
/// Only Windows calls it.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(module: Handle, reason: u32, _: *mut c_void) -> i32 {
    const LOADED: u32 = 1;
    if reason == LOADED && start(module).is_none() {
        // Better nothing than a program that sees what it should not.
        eprintln!("silobox: this Windows does not let the graphics cards be chosen");
        // SAFETY: it is this process.
        unsafe { TerminateProcess(GetCurrentProcess(), 126) };
    }
    1
}
