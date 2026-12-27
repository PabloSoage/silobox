//! Graphics cards. The driver of NVIDIA for Windows brings its libraries for Linux too, made to
//! talk to the graphics kernel of Windows through `libdxcore.so`. That one is not in the driver:
//! this file makes it. Each function in it is a system call that Linux does not have, and that
//! here is the function of Windows with the same name: both have the same structures.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};

use crate::calls::TRACE;
use crate::errno::Errno;
use crate::shared::kernel;
use crate::tree::{Device, Kind, Node, ROOT, Tree};
use crate::{Answer, elf, lent, processes};
use silobox_common::Folder;

/// The first system call of the ones for graphics cards.
const FIRST: u64 = 0x5342_0000;
/// Where the libraries look for the rest of them.
const LIBRARIES: &str = "/usr/lib/wsl/lib";
const DRIVERS: &str = "/usr/lib/wsl/drivers";
/// `STATUS_NOT_SUPPORTED`.
const NOT_SUPPORTED: i32 = 0xc000_00bb_u32.cast_signed();

/// `STATUS_INVALID_HANDLE`.
const BAD_HANDLE: i32 = 0xc000_0008_u32.cast_signed();
/// `STATUS_INVALID_PARAMETER`.
const INVALID: i32 = 0xc000_000d_u32.cast_signed();

/// What is in the library, after `D3DKMT`, and what it is in Windows after `NtGdiDdDDI` if that
/// has another name. Then, its number for `ioctl` in `d3dkmthk.h` of Linux, or 0.
const FUNCTIONS: &[(&str, &str, u8)] = &[
    ("AcquireKeyedMutex2", "", 0x00),
    ("ChangeVideoMemoryReservation", "", 0x16),
    ("CloseAdapter", "", 0x15),
    ("CreateAllocation2", "CreateAllocation", 0x06),
    ("CreateContextVirtual", "", 0x04),
    ("CreateDevice", "", 0x02),
    ("CreateHwContext", "", 0x00),
    ("CreateHwQueue", "", 0x18),
    ("CreateKeyedMutex2", "", 0x00),
    ("CreatePagingQueue", "", 0x07),
    (MAKE_OLD, "", 0x00),
    (
        "CreateSynchronizationObject2",
        "CreateSynchronizationObject",
        0x10,
    ),
    ("DestroyAllocation", "", 0x00),
    ("DestroyAllocation2", "", 0x13),
    ("DestroyContext", "", 0x05),
    ("DestroyDevice", "", 0x19),
    ("DestroyHwContext", "", 0x00),
    ("DestroyHwQueue", "", 0x1b),
    ("DestroyKeyedMutex", "", 0x00),
    ("DestroyPagingQueue", "", 0x1c),
    ("DestroySynchronizationObject", "", 0x1d),
    (ENUM, "", 0x14),
    (ENUM_BY_KIND, "EnumAdapters2", 0x3e),
    (TELL, "", 0x0d),
    ("Evict", "", 0x1e),
    ("FlushHeapTransitions", "", 0x1f),
    ("FreeGpuVirtualAddress", "", 0x20),
    ("GetAllocationPriority", "", 0x3c),
    ("GetContextInProcessSchedulingPriority", "", 0x21),
    ("GetContextSchedulingPriority", "", 0x22),
    ("GetDeviceState", "", 0x0e),
    ("InvalidateCache", "", 0x24),
    ("Lock2", "", 0x25),
    ("MakeResident", "", 0x0b),
    ("MapGpuVirtualAddress", "", 0x0c),
    ("MarkDeviceAsError", "", 0x26),
    ("OfferAllocations", "", 0x27),
    ("OpenAdapterFromLuid", "", 0x01),
    ("OpenKeyedMutex2", "", 0x00),
    (OPEN, "", 0x42),
    (OPEN_WAIT, "", 0x40),
    (QUERY, "", 0x09),
    ("QueryAllocationResidency", "", 0x2a),
    ("QueryClockCalibration", "", 0x3d),
    (ABOUT, "", 0x41),
    ("QueryStatistics", "", 0x00),
    ("QueryVideoMemoryInfo", "", 0x0a),
    ("ReclaimAllocations2", "", 0x2c),
    ("ReleaseKeyedMutex2", "", 0x00),
    ("ReserveGpuVirtualAddress", "", 0x08),
    ("SetAllocationPriority", "", 0x2e),
    ("SetContextInProcessSchedulingPriority", "", 0x2f),
    ("SetContextSchedulingPriority", "", 0x30),
    ("SetQueuedLimit", "", 0x00),
    (SHARE, "", 0x3f),
    (
        "SignalSynchronizationObject2",
        "SignalSynchronizationObject",
        0x11,
    ),
    ("SignalSynchronizationObjectFromCpu", "", 0x31),
    ("SignalSynchronizationObjectFromGpu", "", 0x32),
    ("SignalSynchronizationObjectFromGpu2", "", 0x33),
    ("SubmitCommand", "", 0x0f),
    ("SubmitCommandToHwQueue", "", 0x34),
    ("SubmitSignalSyncObjectsToHwQueue", "", 0x35),
    ("SubmitWaitForSyncObjectsToHwQueue", "", 0x36),
    ("Unlock2", "", 0x37),
    ("UpdateAllocationProperty", "", 0x38),
    ("UpdateGpuVirtualAddress", "", 0x39),
    (
        "WaitForSynchronizationObject2",
        "WaitForSynchronizationObject",
        0x12,
    ),
    (WAIT, "", 0x3a),
    ("WaitForSynchronizationObjectFromGpu", "", 0x3b),
];

/// The first version, which only has less to say.
const MAKE_OLD: &str = "CreateSynchronizationObject";
const ENUM: &str = "EnumAdapters2";
/// The same, after a number that tells which ones.
const ENUM_BY_KIND: &str = "EnumAdapters3";
const TELL: &str = "Escape";
const QUERY: &str = "QueryAdapterInfo";
const WAIT: &str = "WaitForSynchronizationObjectFromCpu";
/// The ones for what several processes share, which Linux has as descriptors.
const SHARE: &str = "ShareObjects";
const OPEN: &str = "OpenResourceFromNtHandle";
const OPEN_WAIT: &str = "OpenSyncObjectFromNtHandle2";
const ABOUT: &str = "QueryResourceInfoFromNtHandle";

type Function = unsafe extern "system" fn(u64) -> i32;

/// The functions of Windows. To be called for the first time before the process is locked up.
pub fn functions() -> &'static [Option<Function>] {
    static ALL: OnceLock<Vec<Option<Function>>> = OnceLock::new();
    ALL.get_or_init(|| {
        let name: Vec<u16> = "win32u.dll\0".encode_utf16().collect();
        // SAFETY: the name ends in zero, and is only looked for among the ones of Windows.
        let library = unsafe {
            LoadLibraryExW(
                name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        let find = |&(name, other, _): &(&str, &str, u8)| {
            let name = if other.is_empty() { name } else { other };
            let name = format!("NtGdiDdDDI{name}\0");
            // SAFETY: the library stays, and all of these take the address of a structure.
            unsafe {
                let found = GetProcAddress(library, name.as_ptr());
                std::mem::transmute::<Option<unsafe extern "system" fn() -> isize>, _>(found)
            }
        };
        FUNCTIONS.iter().map(find).collect()
    })
}

/// Lets this process use the graphics kernel. The first time that a thread does, Windows calls
/// functions that `user32.dll` would have, for the thread to have windows. Here there is no such
/// library, and none has them.
pub fn prepare() {
    extern "system" fn nothing(_: u64, _: u32) -> i32 {
        0
    }
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        /// More than there are.
        const COUNT: usize = 512;
        /// `KernelCallbackTable` in the `PEB`.
        const TABLE: usize = 0x58;
        static NOTHING: [extern "system" fn(u64, u32) -> i32; COUNT] = [nothing; COUNT];
        // SAFETY: the block of the thread has there the address of the one of the process, which
        // always lasts, and nobody else changes this field.
        unsafe {
            let process: usize;
            std::arch::asm!("mov {}, gs:[0x60]", out(reg) process, options(nostack, readonly));
            let table = (process + TABLE) as *mut usize;
            if *table == 0 {
                *table = NOTHING.as_ptr() as usize;
            }
        }
        // What Windows keeps for the cards goes away with the process.
        processes::use_up();
    });
}

/// `D3DKMT_QUERYADAPTERINFO`.
#[derive(Clone, Copy)]
#[repr(C)]
struct Query {
    adapter: u32,
    kind: u32,
    data: u64,
    size: u32,
}

/// Letters are 16 bits in Windows and 32 in Linux: how many there are in an answer, after how many
/// bytes, and how many follow them.
fn letters(kind: u32) -> Option<(usize, usize, usize)> {
    Some(match kind {
        // The library for programs, and the one for OpenGL.
        1 => (4, 260, 0),
        2 => (0, 260, 8),
        // Four names.
        8 | 54 => (0, 4 * 260, 0),
        // An identifier.
        60 => (0, 40, 0),
        // A description.
        65 | 66 => (0, 4096, 0),
        _ => return None,
    })
}

/// A value of the settings of the driver, or where it is: `D3DDDI_QUERYREGISTRY_INFO`.
const SETTING: u32 = 48;
/// Its letters start here, and are these.
const SETTING_NAME: (usize, usize) = (8, 260);
/// What follows the name, before the value.
const SETTING_FACTS: usize = 16;

/// Text of Windows for Linux. Folders of drivers are where the container has them.
fn to_linux(text: &[u8]) -> Vec<u8> {
    let units: Vec<u16> = text
        .as_chunks()
        .0
        .iter()
        .map(|&b| u16::from_le_bytes(b))
        .collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    let first = String::from_utf16_lossy(&units[..end]);
    let store = r"\driverstore\filerepository\";
    let place = first.to_ascii_lowercase().find(store);
    let mut out: Vec<u32> = match place {
        Some(at) => format!("{DRIVERS}/{}", &first[at + store.len()..])
            .chars()
            .map(|c| if c == '\\' { u32::from(b'/') } else { c.into() })
            .collect(),
        // There may be several texts.
        None => units.iter().copied().map(u32::from).collect(),
    };
    out.resize(units.len(), 0);
    out.iter().flat_map(|c| c.to_le_bytes()).collect()
}

fn to_windows(text: &[u8]) -> Vec<u8> {
    let letters = text.as_chunks::<4>().0.iter();
    letters.flat_map(|&[low, high, ..]| [low, high]).collect()
}

/// Asks about a card, with the texts in the answer as Linux has them.
unsafe fn query(function: Function, structure: u64) -> i32 {
    // SAFETY: the caller says that these are in the memory of the program.
    let mut query = unsafe { (structure as *const Query).read_unaligned() };
    let size = query.size as usize;
    let before = if query.kind == SETTING {
        SETTING_NAME.0 + SETTING_NAME.1 * 4 + SETTING_FACTS
    } else {
        match letters(query.kind) {
            Some((head, count, tail)) if size >= head + count * 4 + tail => head + count * 4 + tail,
            _ => {
                // SAFETY: as above, and Windows has written in the answer if it says so.
                return unsafe {
                    let status = function(structure);
                    if status >= 0 && KINDS.contains(&query.kind) {
                        let kind = query.data as *mut u32;
                        kind.write_unaligned(kind.read_unaligned() & !OF_SCREENS | REMOTE);
                    }
                    status
                };
            }
        }
    };
    if size < before || query.data == 0 {
        return INVALID;
    }
    // SAFETY: as above.
    let there = unsafe { std::slice::from_raw_parts_mut(query.data as *mut u8, size) };
    let ask = |query: &mut Query, buffer: &mut Vec<u8>| {
        query.data = buffer.as_mut_ptr() as u64;
        query.size = buffer.len() as u32;
        // SAFETY: the structure and the buffer are ours, and it has that size.
        unsafe { function((&raw const *query) as u64) }
    };
    if query.kind != SETTING {
        let (head, count, tail) = letters(query.kind).unwrap_or_default();
        let mut buffer = there[..head].to_vec();
        buffer.resize(head + count * 2 + tail, 0);
        let status = ask(&mut query, &mut buffer);
        if status >= 0 {
            there[..head].copy_from_slice(&buffer[..head]);
            let text = to_linux(&buffer[head..head + count * 2]);
            there[head..head + count * 4].copy_from_slice(&text);
            there[head + count * 4..before].copy_from_slice(&buffer[head + count * 2..]);
        }
        return status;
    }
    let (start, count) = SETTING_NAME;
    let mut buffer = there[..start].to_vec();
    buffer.extend(to_windows(&there[start..start + count * 4]));
    buffer.extend(&there[start + count * 4..]);
    let status = ask(&mut query, &mut buffer);
    if status >= 0 {
        let value = start + count * 2 + SETTING_FACTS;
        let number = |at: usize| u32::from_le_bytes(std::array::from_fn(|i| buffer[at + i]));
        let kind = number(0);
        let mut facts = buffer[value - SETTING_FACTS..value].to_vec();
        // Where the driver is, or a value that is text.
        let is_text = matches!(kind, 2 | 3) || matches!(number(value - SETTING_FACTS), 1 | 2);
        let contents = if is_text {
            facts[8..12].copy_from_slice(&(number(value - 8) * 2).to_le_bytes());
            to_linux(&buffer[value..value + (size - before) / 4 * 2])
        } else {
            buffer[value..].to_vec()
        };
        there[before - SETTING_FACTS..before].copy_from_slice(&facts);
        there[before..before + contents.len()].copy_from_slice(&contents);
    }
    status
}

/// A card in a list: `D3DKMT_ADAPTERINFO`.
#[derive(Clone, Copy)]
#[repr(C)]
struct Card {
    adapter: u32,
    number: [u32; 2],
    outputs: u32,
    precise: u32,
}

/// What a card is, in the answer to `KMTQAITYPE_ADAPTERTYPE` and to the same for what is inside.
const KINDS: [u32; 2] = [15, 57];
const RENDERS: u32 = 1;
const SOFTWARE: u32 = 1 << 2;
/// What only the computer uses: screens, being the first card, and its settings.
const OF_SCREENS: u32 = 1 << 1 | 1 << 3 | 1 << 8 | 1 << 9;
/// That it is reached through another system, as this one is for the libraries.
const REMOTE: u32 = 1 << 7;

/// Where the cards that the container has are, if it does not have all of them.
static BUSES: OnceLock<Vec<u32>> = OnceLock::new();

/// Sends something to the driver, in a format of its own.
unsafe fn tell(function: Function, structure: u64) -> i32 {
    /// The start of what is for the driver of NVIDIA.
    const NVIDIA: u32 = 0x4e56_4441;
    /// The one that lists the programs that use the card, by its place in the message. They are
    /// programs of Windows, which are no business of the container.
    const PROGRAMS: (usize, u32) = (16, 0x0700_0208);
    /// Where the list starts.
    const LIST: usize = 56;
    /// The one that lists the cards, whatever Windows has said, as two numbers in the message.
    const CARDS: [(usize, u32); 2] = [(16, 0x0500_002b), (56, 0x214)];
    /// The most cards, where they start, and what there is in the place of none.
    const NUMBERS: (usize, usize, u32) = (96, 68, u32::MAX);
    // SAFETY: the caller says that Windows can check it. If it goes well, it has read and written
    // the message, which is at 16 and has its size at 24.
    unsafe {
        let status = function(structure);
        let message = *((structure + 16) as *const *mut u8);
        let size = *((structure + 24) as *const u32) as usize;
        let is = |(at, value): (usize, u32)| {
            size >= at + 4 && message.add(at).cast::<u32>().read_unaligned() == value
        };
        if status < 0 || !is((0, NVIDIA)) {
            return status;
        }
        let (most, first, none) = NUMBERS;
        if is(PROGRAMS) && size > LIST {
            message.add(LIST).write_bytes(0, size - LIST);
        } else if let Some(buses) = BUSES.get()
            && CARDS.into_iter().all(is)
            && size >= first + most * 4
        {
            let numbers = message.add(first).cast::<[u32; 96]>();
            let mut all = numbers.read_unaligned().to_vec();
            // The bus is in the second byte.
            all.retain(|&n| n != none && buses.contains(&(n >> 8 & 0xff)));
            all.resize(most, none);
            for (i, n) in all.into_iter().enumerate() {
                numbers.cast::<u32>().add(i).write_unaligned(n);
            }
        }
        status
    }
}

/// The function with that name in the library.
fn function(name: &str) -> Option<Function> {
    let i = FUNCTIONS.iter().position(|f| f.0 == name)?;
    functions()[i]
}

/// Makes something to wait for, as the first version of the function did. Windows itself only has
/// the second, and its library goes from one to the other.
unsafe fn make_old(function: Function, structure: u64) -> i32 {
    /// `D3DKMT_CREATESYNCHRONIZATIONOBJECT`: the device, what kind of object, how it starts, and
    /// the answer.
    #[repr(C)]
    struct Old {
        device: u32,
        kind: u32,
        start: [u32; 16],
        object: u32,
    }
    /// The second one, that has flags and somebody to share it with.
    #[repr(C)]
    struct New {
        device: u32,
        unused: u32,
        kind: u32,
        flags: u32,
        start: [u32; 16],
        shared: [u32; 2],
        object: u32,
        end: u32,
    }
    let place = structure as *mut Old;
    // SAFETY: the caller says that it is in the memory of the program.
    let old = unsafe { place.read_unaligned() };
    let mut new = New {
        device: old.device,
        unused: 0,
        kind: old.kind,
        flags: 0,
        start: old.start,
        shared: [0; 2],
        object: 0,
        end: 0,
    };
    // SAFETY: the structure is ours, and as Windows wants it.
    let status = unsafe { function((&raw mut new) as u64) };
    if status >= 0 {
        // SAFETY: as above.
        unsafe { (&raw mut (*place).object).write_unaligned(new.object) };
    }
    status
}

/// Makes a descriptor for things of a card. The structure is the one of `ioctl`, which has the
/// same as the arguments of the function.
unsafe fn share(function: Function, structure: u64) -> i32 {
    /// `D3DKMTShareObjects`.
    type Share =
        unsafe extern "system" fn(u32, u64, *const OBJECT_ATTRIBUTES, u32, *mut u64) -> i32;
    // SAFETY: the caller says that it is there, and all of it are numbers.
    let [count, objects, _, access, to] =
        unsafe { (structure as *const [u64; 5]).read_unaligned() };
    let nothing = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        ..Default::default()
    };
    let mut handle = 0;
    // SAFETY: this is the function of that name. What is not of the program is ours.
    let status = unsafe {
        let function: Share = std::mem::transmute::<Function, Share>(function);
        function(count as u32, objects, &nothing, access as u32, &mut handle)
    };
    if status < 0 {
        return status;
    }
    match lent::descriptor(handle) {
        Ok(number) => {
            // SAFETY: as above.
            unsafe { (to as *mut u64).write_unaligned(number) };
            status
        }
        Err(_) => INVALID,
    }
}

/// Calls a function whose structure has a descriptor of those in that place, with the handle.
unsafe fn with_shared(function: Function, structure: u64, at: u64) -> i32 {
    let place = (structure + at) as *mut u64;
    // SAFETY: the caller says that the structure is in the memory of the program.
    let descriptor = unsafe { place.read_unaligned() };
    let status = lent::with_handle(descriptor, |handle| {
        // SAFETY: as above.
        unsafe {
            place.write_unaligned(handle);
            let status = function(structure);
            place.write_unaligned(descriptor);
            status
        }
    });
    status.unwrap_or(BAD_HANDLE)
}

/// Asks something about a card.
fn ask<const N: usize>(query: Function, adapter: u32, kind: u32) -> [u32; N] {
    let mut out = [0; N];
    let question = Query {
        adapter,
        kind,
        data: out.as_mut_ptr() as u64,
        size: size_of_val(&out) as u32,
    };
    // SAFETY: the structures last, and have the sizes that they say.
    unsafe { query((&raw const question) as u64) };
    out
}

/// Whether it is a real card, and not only a screen or a program.
fn is_real(query: Function, adapter: u32) -> bool {
    let kind = ask::<1>(query, adapter, KINDS[0])[0];
    kind & RENDERS != 0 && kind & SOFTWARE == 0
}

/// What Windows calls the cards that the container has. Nothing if it has all of them.
pub fn chosen() -> Option<&'static [[u32; 2]]> {
    static CHOSEN: OnceLock<Option<Vec<[u32; 2]>>> = OnceLock::new();
    CHOSEN
        .get_or_init(|| {
            /// Its place in the computer: bus, device and function.
            const PLACE: u32 = 6;
            /// Its number, and its maker, model and the like.
            const MAKER: u32 = 31;
            const NVIDIA: u32 = 0x10de;
            const KNOWN: [u32; 3] = [NVIDIA, 0x1002, 0x8086];
            const MOST: usize = 64;
            let only = kernel(|k| k.cards.to_vec());
            if only.is_empty() {
                return None;
            }
            prepare();
            let mut found = Vec::new();
            if let (Some(list), Some(query), Some(close)) =
                (function(ENUM), function(QUERY), function("CloseAdapter"))
            {
                let none = Card {
                    adapter: 0,
                    number: [0; 2],
                    outputs: 0,
                    precise: 0,
                };
                let mut cards = [none; MOST];
                let mut listed = (MOST as u64, cards.as_mut_ptr() as u64);
                // SAFETY: a count, that is read as 32 bits, and room for as many.
                let status = unsafe { list((&raw mut listed) as u64) };
                let count = if status < 0 {
                    0
                } else {
                    listed.0 as u32 as usize
                };
                for card in &cards[..count] {
                    let maker = ask::<7>(query, card.adapter, MAKER)[1];
                    if is_real(query, card.adapter) && KNOWN.contains(&maker) {
                        let place = ask::<3>(query, card.adapter, PLACE);
                        found.push((maker != NVIDIA, place, card.number));
                    }
                    // SAFETY: the list has opened it.
                    unsafe { close((&raw const card.adapter) as u64) };
                }
            }
            // `nvidia-smi` numbers its own by their place. The others come after them.
            found.sort_unstable();
            let mut kept = found.iter().enumerate();
            let kept = kept.by_ref().filter(|(i, _)| only.contains(&(*i as u32)));
            let kept: Vec<_> = kept.map(|(_, f)| *f).collect();
            let _ = BUSES.set(kept.iter().filter(|f| !f.0).map(|f| f.1[0]).collect());
            Some(kept.into_iter().map(|f| f.2).collect())
        })
        .as_deref()
}

/// Lists the cards. Those that only are a screen, or a program, are of no use here, and the
/// libraries do not expect them.
unsafe fn list(list: Function, structure: u64) -> i32 {
    // SAFETY: the caller says that Windows can check this one.
    let status = unsafe { list(structure) };
    // SAFETY: it has done so: a count, and where they are.
    let (count, cards) = unsafe {
        let count = &mut *(structure as *mut u32);
        (count, *((structure + 8) as *const *mut Card))
    };
    let (Some(query), Some(close)) = (function(QUERY), function("CloseAdapter")) else {
        return status;
    };
    if status < 0 || cards.is_null() {
        return status;
    }
    // SAFETY: Windows has just written that many.
    let cards = unsafe { std::slice::from_raw_parts_mut(cards, *count as usize) };
    let mut kept = 0;
    for i in 0..cards.len() {
        let is_ours = chosen().is_none_or(|c| c.contains(&cards[i].number));
        if is_ours && is_real(query, cards[i].adapter) {
            cards[kept] = cards[i];
            kept += 1;
        } else {
            // SAFETY: as above. Nobody else knows of it.
            unsafe { close((&raw const cards[i].adapter) as u64) };
        }
    }
    *count = kept as u32;
    status
}

/// Serves a system call, if it is one of these.
pub fn serve(number: u64, a: &[u64; 6]) -> Option<u64> {
    let i = number.checked_sub(FIRST)? as usize;
    let status = match FUNCTIONS.get(i)?.0 {
        // The only one without a structure.
        SHARE => call(i, a.as_ptr() as u64),
        _ => call(i, a[0]),
    };
    Some(u64::from(status.cast_unsigned()))
}

/// The same with `ioctl` on `/dev/dxg`, for the libraries that do it themselves.
pub fn control(request: u64, structure: u64) -> Answer {
    // `_IOWR('G', NUMBER, ..)`
    let number = request as u8;
    if request >> 8 & 0xff != 0x47 || number == 0 {
        return Err(Errno::NOTTY);
    }
    let i = FUNCTIONS.iter().position(|f| f.2 == number);
    match call(i.ok_or(Errno::NOTTY)?, structure).cast_unsigned() {
        good if good.cast_signed() >= 0 => Ok(good.into()),
        0xc000_0035 => Err(Errno::EXIST),
        0xc000_0017 => Err(Errno::NOMEM),
        0xc000_0033 | 0xc000_0034 => Err(Errno::NOENT),
        0xc000_0022 => Err(Errno::ACCES),
        0xc000_00bb | 0xc000_0002 => Err(Errno::PERM),
        0xc000_0008 => Err(Errno::BADF),
        _ => Err(Errno::INVAL),
    }
}

/// Calls the function in that place of the list.
fn call(i: usize, structure: u64) -> i32 {
    let name = FUNCTIONS[i].0;
    prepare();
    let at = if name == ENUM_BY_KIND {
        structure + 8
    } else {
        structure
    };
    // SAFETY: Windows checks the structure, which is in the memory of the program.
    let status = functions()[i].map_or(NOT_SUPPORTED, |f| unsafe {
        match name {
            QUERY => query(f, at),
            ENUM | ENUM_BY_KIND => list(f, at),
            TELL => tell(f, at),
            MAKE_OLD => make_old(f, at),
            SHARE => share(f, at),
            OPEN | ABOUT => with_shared(f, at, 8),
            OPEN_WAIT => with_shared(f, at, 0),
            _ => f(at),
        }
    });
    if *TRACE {
        eprintln!(
            "{} {name}({structure:#x}) = {status:#x}",
            processes::current()
        );
    }
    status
}

/// Where Windows keeps the libraries for Linux, and the packages of the drivers that have the
/// rest.
fn found() -> Option<(PathBuf, Vec<PathBuf>)> {
    let root = std::env::var_os("SystemRoot").map_or_else(|| r"C:\Windows".into(), PathBuf::from);
    let system = root.join("System32");
    let libraries = system.join(r"lxss\lib");
    let packages = std::fs::read_dir(system.join(r"DriverStore\FileRepository"));
    let packages: Vec<_> = packages
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("libcuda.so.1.1").is_file())
        .collect();
    let is_there = !packages.is_empty() && libraries.join("libcuda.so.1").is_file();
    is_there.then_some((libraries, packages))
}

/// What a container needs of the driver.
pub fn folders() -> Vec<Folder> {
    let Some((libraries, packages)) = found() else {
        return Vec::new();
    };
    let folder = |path: &Path, target: String| Folder {
        path: path.into(),
        target,
        read_only: true,
        fill: false,
        alone: false,
    };
    let mut all = vec![folder(&libraries, LIBRARIES.into())];
    for path in &packages {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        all.push(folder(path, format!("{DRIVERS}/{name}")));
    }
    all
}

/// Puts the libraries of NVIDIA where programs look for them. They are for the C library of GNU.
/// Returns whether they are there.
pub fn install(tree: &mut Tree) -> Result<bool, String> {
    let bad = |e: Errno| format!("the driver cannot be put: {e:?}");
    // The first is the one of Debian, and the second the one of Red Hat.
    let folder = ["/usr/lib/x86_64-linux-gnu", "/usr/lib64"]
        .iter()
        .find_map(|p| tree.find(ROOT, p, true).ok());
    let (Some(folder), Some((libraries, _))) = (folder, found()) else {
        return Ok(false);
    };
    let own = Node::new(Kind::File(library().into()), 0o755);
    tree.add(folder, "libdxcore.so", own).map_err(bad)?;
    for file in std::fs::read_dir(&libraries)
        .into_iter()
        .flatten()
        .flatten()
    {
        let Ok(name) = file.file_name().into_string() else {
            continue;
        };
        let to = match name.as_str() {
            "libdxcore.so" => continue,
            "nvidia-smi" => tree.make_path("/usr/bin").map_err(bad)?,
            name if name.contains(".so") => folder,
            _ => continue,
        };
        let link = Kind::Link(format!("{LIBRARIES}/{name}"));
        tree.add(to, &name, Node::new(link, 0o777)).map_err(bad)?;
    }
    // Programs see whether it is there.
    let devices = tree.make_path("/dev").map_err(bad)?;
    let device = Node::new(Kind::Device(Device::Graphics), 0o666);
    tree.add(devices, "dxg", device).map_err(bad)?;
    Ok(true)
}

/// Makes `libdxcore.so`.
fn library() -> Vec<u8> {
    let functions: Vec<_> = (FIRST..)
        .zip(FUNCTIONS)
        .map(|(number, (name, ..))| {
            // mov eax, NUMBER; syscall; ret; and room for what is put in the place of the call.
            let mut code = Vec::new();
            if *name == SHARE {
                // mov r10, rcx: calls lose the fourth argument there.
                code.extend([0x49, 0x89, 0xca]);
            }
            code.push(0xb8);
            code.extend((number as u32).to_le_bytes());
            code.extend([0x0f, 0x05, 0xc3]);
            code.resize(32, 0xcc);
            (format!("D3DKMT{name}"), code)
        })
        .collect();
    elf::library("libdxcore.so", &functions)
}
