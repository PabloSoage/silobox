//! Vulkan. The driver of each graphics card for Windows does the work, in the same process as the
//! program. Programs find it through a library for Linux that this file makes: each function in it
//! is a system call that Linux does not have, and that here is the function of Windows with the
//! same name. The structures are the same in both systems, and only how arguments are passed
//! changes.

use std::cell::Cell;
use std::ffi::{CStr, c_char};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, OnceLock};

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LOAD_WITH_ALTERED_SEARCH_PATH, LoadLibraryExW,
};
use windows_sys::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ, RegGetValueW,
};

use crate::calls::TRACE;
use crate::errno::Errno;
use crate::shared::kernel;
use crate::thread::Block;
use crate::tree::{Kind, Node, Tree};
use crate::{elf, gpu, processes, screen};

/// The first system call of the ones for Vulkan. Each driver has [`ROOM`] of them.
const FIRST: u64 = 0x5343_0000;
const ROOM: u64 = 0x1000;
/// The size of each function of the library.
const STUB: usize = 32;
/// Where the libraries are, and where programs look for what says so.
const LIBRARIES: &str = "/usr/lib/silobox";
const DRIVERS: &str = "/etc/vulkan/icd.d";

/// What goes wrong when the driver is not there: `VK_ERROR_INITIALIZATION_FAILED`.
const FAILED: u64 = -3_i64 as u64;
/// `VK_INCOMPLETE`
const INCOMPLETE: u64 = 5;

/// The functions of Vulkan and what they take, a letter each: `f` for a number with decimals, `a`
/// for the functions of the program that give memory, and `i` for the rest. Made from the `vk.xml`
/// of Khronos (Apache-2.0 or MIT).
static COMMANDS: LazyLock<Vec<(&str, &str)>> = LazyLock::new(|| {
    let lines = include_str!("../vulkan.txt").lines();
    lines.filter_map(|l| l.split_once(' ')).collect()
});

fn command(name: &str) -> Option<usize> {
    COMMANDS.binary_search_by(|c| c.0.cmp(name)).ok()
}

/// The ones that need something else.
struct Special {
    create: usize,
    instance_extensions: usize,
    device_extensions: usize,
    cards: usize,
    groups: [usize; 2],
    find: usize,
    find_of_device: usize,
}

/// What else has to be done for a function.
#[derive(Clone, Copy, PartialEq)]
enum Care {
    Nothing,
    /// It is all done in [`screen`].
    Screen,
    /// It uses a queue, which [`screen`] may be using.
    Queue,
    MakesDevice,
    EndsDevice,
    GivesQueue,
    GivesQueueToo,
}

static KINDS: LazyLock<Vec<Care>> = LazyLock::new(|| {
    let kind = |c: &(&str, &str)| match c.0 {
        name if screen::has(name) => Care::Screen,
        name if name.starts_with("vkQueue") => Care::Queue,
        "vkCreateDevice" => Care::MakesDevice,
        "vkDestroyDevice" => Care::EndsDevice,
        "vkGetDeviceQueue" => Care::GivesQueue,
        "vkGetDeviceQueue2" => Care::GivesQueueToo,
        _ => Care::Nothing,
    };
    COMMANDS.iter().map(kind).collect()
});

static SPECIAL: LazyLock<Special> = LazyLock::new(|| {
    let find = |name| command(name).unwrap_or(usize::MAX);
    Special {
        create: find("vkCreateInstance"),
        instance_extensions: find("vkEnumerateInstanceExtensionProperties"),
        device_extensions: find("vkEnumerateDeviceExtensionProperties"),
        cards: find("vkEnumeratePhysicalDevices"),
        groups: [
            "vkEnumeratePhysicalDeviceGroups",
            "vkEnumeratePhysicalDeviceGroupsKHR",
        ]
        .map(find),
        find: find("vkGetInstanceProcAddr"),
        find_of_device: find("vkGetDeviceProcAddr"),
    }
});

/// What the loader of Vulkan calls, after the functions. The first and the last look for one.
const FOR_LOADER: [&str; 3] = [
    "vk_icdGetInstanceProcAddr",
    "vk_icdNegotiateLoaderICDInterfaceVersion",
    "vk_icdGetPhysicalDeviceProcAddr",
];

type Function = unsafe extern "system" fn() -> isize;
type Find = unsafe extern "system" fn(u64, *const c_char) -> Option<Function>;

/// The driver of a card, once loaded.
struct Driver {
    find: Find,
    negotiate: Option<Function>,
    /// Where each function is, or 0 if nobody has asked for it.
    functions: Vec<AtomicU64>,
}

/// The drivers for Windows of the cards of this computer.
pub fn drivers() -> Vec<PathBuf> {
    const CARDS: &str =
        r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
    /// More than the cards that a computer has ever had.
    const MOST: u32 = 64;
    let mut all: Vec<PathBuf> = Vec::new();
    for number in 0..MOST {
        let Some(facts) = text(&format!(r"{CARDS}\{number:04}"), "VulkanDriverName") else {
            continue;
        };
        let facts = PathBuf::from(facts);
        let library = std::fs::read(&facts).ok().and_then(|json| {
            let json: serde_json::Value = serde_json::from_slice(&json).ok()?;
            let name = json["ICD"]["library_path"].as_str()?;
            // It may be next to that file, with `.\` before.
            Some(facts.parent()?.join(name.trim_start_matches(r".\")))
        });
        if let Some(library) = library
            && library.is_file()
            && !all.contains(&library)
        {
            all.push(library);
        }
    }
    all
}

/// The first text of a value of the registry of the computer.
fn text(key: &str, name: &str) -> Option<String> {
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (key, name) = (wide(key), wide(name));
    let mut text = [0_u16; 1024];
    let mut size = size_of_val(&text) as u32;
    // SAFETY: the names end in zero, and the buffer has the size that it says.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_MULTI_SZ,
            std::ptr::null_mut(),
            text.as_mut_ptr().cast(),
            &mut size,
        )
    };
    let end = text.iter().position(|&c| c == 0)?;
    (status == ERROR_SUCCESS).then(|| String::from_utf16_lossy(&text[..end]))
}

/// Loads what the drivers need and cannot be loaded once the process is locked up: libraries that
/// talk to the desktop when they start.
pub fn prepare() {
    for name in ["user32.dll", "shell32.dll", "setupapi.dll", "dxcore.dll"] {
        load(Path::new(name), LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

fn load(path: &Path, how: u32) -> usize {
    let path: Vec<u16> = path.to_string_lossy().encode_utf16().chain([0]).collect();
    // SAFETY: the path ends in zero, and is one of Windows or of its drivers.
    unsafe { LoadLibraryExW(path.as_ptr(), std::ptr::null_mut(), how) as usize }
}

/// The driver with that number, which is loaded the first time.
fn driver(number: usize) -> Option<&'static Driver> {
    /// The most kinds of cards.
    const MOST: usize = 8;
    static ALL: [OnceLock<Option<Driver>>; MOST] = [const { OnceLock::new() }; MOST];
    let driver = ALL.get(number)?.get_or_init(|| {
        gpu::prepare();
        let path = kernel(|k| k.vulkan.get(number).cloned())?;
        let library = load(Path::new(&path), LOAD_WITH_ALTERED_SEARCH_PATH);
        if *TRACE {
            let error = std::io::Error::last_os_error();
            eprintln!("{} {path}: {library:#x} {error}", processes::current());
        }
        if library == 0 {
            return None;
        }
        // SAFETY: the library stays for ever, and these have those types in every driver.
        unsafe {
            let find = |name: &CStr| GetProcAddress(library as _, name.as_ptr().cast());
            Some(Driver {
                find: std::mem::transmute::<Function, Find>(find(c"vk_icdGetInstanceProcAddr")?),
                negotiate: find(c"vk_icdNegotiateLoaderICDInterfaceVersion"),
                functions: COMMANDS.iter().map(|_| AtomicU64::new(0)).collect(),
            })
        }
    });
    driver.as_ref()
}

impl Driver {
    /// The function of that name for an instance, or without one.
    fn look(&self, instance: u64, i: usize) -> u64 {
        let name = format!("{}\0", COMMANDS[i].0);
        // SAFETY: the name ends in zero, and the driver knows its instances.
        let found = unsafe { (self.find)(instance, name.as_ptr().cast()) };
        let found = found.map_or(0, |f| f as usize as u64);
        if found != 0 {
            self.functions[i].store(found, Ordering::Relaxed);
        }
        found
    }

    /// Where a function that somebody has already asked for is.
    fn at(&self, i: usize) -> u64 {
        match self.functions[i].load(Ordering::Relaxed) {
            0 => self.look(0, i),
            found => found,
        }
    }
}

/// Calls a function of Windows with the first arguments of those, at least as many as `count`. More
/// than it takes do no harm.
unsafe fn call_with(function: u64, count: usize, a: &[u64; 16]) -> u64 {
    type Few = unsafe extern "system" fn(u64, u64, u64, u64) -> u64;
    type Some8 = unsafe extern "system" fn(u64, u64, u64, u64, u64, u64, u64, u64) -> u64;
    type Many = unsafe extern "system" fn(
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
        u64,
    ) -> u64;
    if function == 0 {
        return FAILED;
    }
    // SAFETY: the caller says that they are the ones it takes. In Windows the one who calls makes
    // the room for them and takes it back.
    unsafe {
        if count <= 4 {
            std::mem::transmute::<u64, Few>(function)(a[0], a[1], a[2], a[3])
        } else if count <= 8 {
            std::mem::transmute::<u64, Some8>(function)(
                a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7],
            )
        } else {
            std::mem::transmute::<u64, Many>(function)(
                a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12],
                a[13], a[14], a[15],
            )
        }
    }
}

/// The same for a function that takes up to four.
unsafe fn call(function: u64, a: &[u64; 16]) -> u64 {
    // SAFETY: as above.
    unsafe { call_with(function, 4, a) }
}

/// The same for the few that take numbers with decimals, which Windows wants in other registers.
unsafe fn call_with_decimals(function: u64, takes: &str, a: &[u64; 16]) {
    type Last = unsafe extern "system" fn(u64, u64, f32);
    type Three = unsafe extern "system" fn(u64, f32, f32, f32);
    let decimal = |i: usize| f32::from_bits(a[i] as u32);
    if function == 0 {
        return;
    }
    // SAFETY: as above.
    unsafe {
        if takes == "iif" {
            std::mem::transmute::<u64, Last>(function)(a[0], a[1], decimal(2));
        } else {
            let function = std::mem::transmute::<u64, Three>(function);
            function(a[0], decimal(1), decimal(2), decimal(3));
        }
    }
}

/// Whether to look for signals after a function. The supervisor cannot give them to a thread that
/// is in one, and a program may do nothing else. It takes as long as a short function, so it is
/// only done after those that wait, and once in a while after the others.
fn is_time(i: usize) -> bool {
    const EACH: u32 = 64;
    thread_local! {
        static CALLS: Cell<u32> = const { Cell::new(0) };
    }
    static WAIT: LazyLock<Vec<bool>> = LazyLock::new(|| {
        let names = COMMANDS.iter().map(|c| c.0);
        names.map(|n| n.contains("Wait")).collect()
    });
    let calls = CALLS.get() + 1;
    let now = calls == EACH || WAIT.get(i).is_some_and(|w| *w);
    CALLS.set(if now { 0 } else { calls });
    now
}

/// Serves a system call, if it is one of these. Also returns whether there may be signals.
pub fn serve(block: &mut Block) -> Option<(u64, bool)> {
    let r = &block.registers;
    let number = r.rax.checked_sub(FIRST)?;
    let (number, i) = ((number / ROOM) as usize, (number % ROOM) as usize);
    let mut a = [0; 16];
    a[..6].copy_from_slice(&[r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9]);
    let commands = &*COMMANDS;
    let all = commands.len() + FOR_LOADER.len();
    if i >= all {
        return None;
    }
    // SAFETY: a program that gives wrong arguments breaks itself, as with a library of its own.
    let answer = unsafe { serve_one(block, number, i, &mut a) };
    if *TRACE {
        let name = commands
            .get(i)
            .map_or_else(|| FOR_LOADER[i - commands.len()], |c| c.0);
        eprintln!("{} {name}{a:x?} = {answer:#x}", processes::current());
    }
    Some((answer, is_time(i)))
}

unsafe fn serve_one(block: &mut Block, number: usize, i: usize, a: &mut [u64; 16]) -> u64 {
    let stack = block.registers.rsp;
    let Some(driver) = driver(number) else {
        return if i == COMMANDS.len() { 0 } else { FAILED };
    };
    let special = &*SPECIAL;
    // SAFETY: the caller says that the arguments are right.
    unsafe {
        let Some(&(_, takes)) = COMMANDS.get(i) else {
            // The ones for the loader.
            return if i == COMMANDS.len() + 1 {
                driver.negotiate.map_or(0, |f| {
                    /// The last that has nothing only for Windows.
                    const VERSION: u32 = 5;
                    let version = a[0] as *mut u32;
                    version.write((*version).min(VERSION));
                    call(f as usize as u64, a) & 0xffff_ffff
                })
            } else {
                find(driver, a[0], a[1], a[2], false)
            };
        };
        if i == special.find || i == special.find_of_device {
            return find(driver, a[0], a[1], a[2], i == special.find_of_device);
        }
        let count = takes.len();
        for (k, place) in a.iter_mut().enumerate().skip(6) {
            // After the address to go back to.
            *place = if k < count {
                *((stack + 8 * (k as u64 - 5)) as *const u64)
            } else {
                0
            };
        }
        // Nor what the registers had in the places that the function does not take.
        for place in a.iter_mut().take(6).skip(count) {
            *place = 0;
        }
        for (k, kind) in takes.bytes().enumerate() {
            // The driver cannot call functions of the program.
            if kind == b'a' {
                a[k] = 0;
            }
        }
        let function = driver.at(i);
        if takes.contains('f') {
            call_with_decimals(function, takes, a);
            0
        } else if i == special.create {
            create(function, a)
        } else if i == special.instance_extensions {
            let own: &[_] = if a[0] == 0 { &screen::OF_INSTANCE } else { &[] };
            extensions(a[1], a[2], own, |count, list| {
                call(function, &with([a[0], count, list, 0]))
            })
        } else if i == special.device_extensions {
            let own: &[_] = if a[1] == 0 { &screen::OF_DEVICE } else { &[] };
            extensions(a[2], a[3], own, |count, list| {
                call(function, &with([a[0], a[1], count, list]))
            })
        } else if i == special.cards {
            cards(driver, function, a)
        } else if special.groups.contains(&i) {
            groups(driver, function, a)
        } else {
            let done = || call_with(function, count, a);
            match KINDS[i] {
                Care::Nothing => done(),
                Care::Screen => screen::serve(block, COMMANDS[i].0, a),
                Care::Queue => screen::with_queue(a[0], done),
                Care::MakesDevice => {
                    let answer = done();
                    if answer & 0xffff_ffff == 0 {
                        know_device(driver, a[0], *(a[3] as *const u64));
                    }
                    answer
                }
                Care::EndsDevice => {
                    screen::remove_device(a[0]);
                    done()
                }
                Care::GivesQueue => {
                    done();
                    screen::add_queue(a[0], a[1] as u32, *(a[3] as *const u64));
                    0
                }
                Care::GivesQueueToo => {
                    /// `queueFamilyIndex` in `VkDeviceQueueInfo2`.
                    const FAMILY: u64 = 20;
                    done();
                    let family = *((a[1] + FAMILY) as *const u32);
                    screen::add_queue(a[0], family, *(a[2] as *const u64));
                    0
                }
            }
        }
    }
}

/// Tells [`screen`] of a new device.
unsafe fn know_device(driver: &Driver, card: u64, device: u64) {
    let mut memory = ash::vk::PhysicalDeviceMemoryProperties::default();
    let place = (&raw mut memory) as u64;
    let at = |name| command(name).map_or(0, |i| driver.at(i));
    let ask = at("vkGetPhysicalDeviceMemoryProperties");
    let find = at("vkGetDeviceProcAddr");
    // SAFETY: the card and the device are of this driver, and the rest is what they take.
    unsafe {
        if ask == 0 || find == 0 {
            return;
        }
        call(ask, &with([card, place, 0, 0]));
        screen::add_device(device, memory, &|name| {
            call(find, &with([device, name.as_ptr() as u64, 0, 0])) as *const _
        });
    }
}

fn with(first: [u64; 4]) -> [u64; 16] {
    let mut all = [0; 16];
    all[..4].copy_from_slice(&first);
    all
}

/// Where a program can find a function: in the library, if the driver has it.
unsafe fn find(driver: &Driver, of: u64, name: u64, library: u64, of_device: bool) -> u64 {
    // SAFETY: the caller says that there is a name there.
    let name = unsafe { CStr::from_ptr(name as *const c_char) };
    let text = name.to_str().unwrap_or_default();
    let special = &*SPECIAL;
    let i = if let Some(i) = command(text) {
        i
    } else if let Some(i) = FOR_LOADER.iter().position(|n| *n == text) {
        return library + ((COMMANDS.len() + i) * STUB) as u64;
    } else {
        return 0;
    };
    let there = if of_device {
        let ask = driver.at(special.find_of_device);
        // SAFETY: the device is of this driver, and the name is right.
        let found = unsafe { call(ask, &with([of, name.as_ptr() as u64, 0, 0])) };
        found != 0 && found != FAILED && {
            // The one of the instance is good for all the devices.
            if driver.at(i) == 0 {
                driver.functions[i].store(found, Ordering::Relaxed);
            }
            true
        }
    } else {
        i == special.find || driver.look(of, i) != 0
    };
    let there = there || KINDS[i] == Care::Screen;
    if there {
        library + (i * STUB) as u64
    } else {
        0
    }
}

/// The start of any structure that follows another.
#[repr(C)]
struct Link {
    kind: u32,
    next: *mut Link,
}

/// Makes an instance, without the functions of the program that are to be told of mistakes: the
/// loader already calls them, and the driver could not.
unsafe fn create(function: u64, a: &[u64; 16]) -> u64 {
    /// `VkDebugReportCallbackCreateInfoEXT`, `VkDebugUtilsMessengerCreateInfoEXT` and
    /// `VkDirectDriverLoadingListLUNARG`.
    const OF_PROGRAM: [u32; 3] = [1_000_011_000, 1_000_128_004, 1_000_459_001];
    let mut taken = Vec::new();
    // SAFETY: the structures are the ones that Vulkan says, and are left as they were.
    unsafe {
        let mut link = a[0] as *mut Link;
        while !link.is_null() {
            let next = (*link).next;
            if !next.is_null() && OF_PROGRAM.contains(&(*next).kind) {
                taken.push((link, next));
                (*link).next = (*next).next;
            } else {
                link = next;
            }
        }
        // To know which card is which the driver has to be asked for something of 1.1. Programs
        // for an older one do not see any other difference.
        let program = *((a[0] + 24) as *const *mut u32);
        let version = (!program.is_null()).then(|| program.add(11));
        let old = version.map(|v| v.read());
        if gpu::chosen().is_some()
            && let Some(version) = version
        {
            version.write(version.read().max(1 << 22 | 1 << 12));
        }
        let mut a = *a;
        let mut own = [0_u64; 6];
        let mut copy = [0_u64; 8];
        if gpu::chosen().is_some() && program.is_null() {
            // `VkInstanceCreateInfo` and `VkApplicationInfo`.
            copy = (a[0] as *const [u64; 8]).read();
            own[5] = (1 << 22 | 1 << 12) << 32;
            copy[3] = own.as_ptr() as u64;
            a[0] = copy.as_ptr() as u64;
        }
        // The driver does not know the ones for windows of X. `enabledExtensionCount` and
        // `ppEnabledExtensionNames`.
        let info = a[0] as *mut u8;
        let (count, list) = (
            info.add(48).cast::<u32>(),
            info.add(56).cast::<*const *const c_char>(),
        );
        let old_list = (count.read(), list.read());
        let is_known = |name: &*const c_char| {
            let name = CStr::from_ptr(*name);
            let mut own = screen::OF_INSTANCE.iter().map(|e| e.0);
            let is_own = own.any(|e| e == name);
            !is_own
                || matches!(name.to_bytes(), b"VK_KHR_surface")
                || name.to_bytes().ends_with(b"capabilities2")
        };
        let names: Vec<_> = match old_list.0 {
            0 => Vec::new(),
            size => std::slice::from_raw_parts(old_list.1, size as usize)
                .iter()
                .copied()
                .filter(is_known)
                .collect(),
        };
        count.write(names.len() as u32);
        list.write(names.as_ptr());
        let answer = call(function, &a);
        count.write(old_list.0);
        list.write(old_list.1);
        if let (Some(version), Some(old)) = (version, old) {
            version.write(old);
        }
        let _ = (own, copy);
        for (link, next) in taken.into_iter().rev() {
            (*link).next = next;
        }
        answer
    }
}

/// `VkExtensionProperties`
#[derive(Clone, Copy)]
#[repr(C)]
struct Extension {
    name: [u8; 256],
    version: u32,
}

impl Extension {
    fn new((name, version): (&CStr, u32)) -> Self {
        let mut new = Self {
            name: [0; 256],
            version,
        };
        new.name[..name.count_bytes()].copy_from_slice(name.to_bytes());
        new
    }

    /// Whether it is of use here. Not so the ones for windows and screens of Windows, the ones
    /// that take its handles, and the ones that call the program. The ones that [`screen`] does are
    /// added after.
    fn is_good(&self) -> bool {
        const BAD: [&str; 15] = [
            "win32",
            "winrt",
            "surface",
            "swapchain",
            "present",
            "display",
            "full_screen",
            "hdr_metadata",
            "low_latency",
            "anti_lag",
            "debug_utils",
            "debug_report",
            "device_memory_report",
            "direct_driver",
            // It would take addresses that this engine gives to others.
            "map_memory_placed",
        ];
        let end = self.name.iter().position(|&c| c == 0).unwrap_or(0);
        let name = str::from_utf8(&self.name[..end]).unwrap_or_default();
        !BAD.iter().any(|b| name.contains(b))
    }
}

/// Lists extensions, as Vulkan lists everything: without a place, it says how many there are. After
/// the ones of the driver go the ones of silobox.
unsafe fn extensions(
    count: u64,
    list: u64,
    own: &[(&CStr, u32)],
    ask: impl Fn(u64, u64) -> u64,
) -> u64 {
    let mut size = 0_u32;
    let answer = ask((&raw mut size) as u64, 0) & 0xffff_ffff;
    if answer != 0 {
        return answer;
    }
    let none = Extension {
        name: [0; 256],
        version: 0,
    };
    let mut all = vec![none; size as usize];
    let answer = ask((&raw mut size) as u64, all.as_mut_ptr() as u64) & 0xffff_ffff;
    if answer != 0 {
        return answer;
    }
    all.truncate(size as usize);
    all.retain(Extension::is_good);
    all.extend(own.iter().copied().map(Extension::new));
    // SAFETY: the caller says that they are right.
    unsafe { give(&all, count, list) }
}

/// Writes a list where the program wants it.
unsafe fn give<T: Copy>(all: &[T], count: u64, list: u64) -> u64 {
    let (count, list) = (count as *mut u32, list as *mut T);
    // SAFETY: the caller says that there is a number, and room for as many as it says.
    unsafe {
        if list.is_null() {
            count.write(all.len() as u32);
            return 0;
        }
        let some = all.len().min(count.read() as usize);
        std::ptr::copy_nonoverlapping(all.as_ptr(), list, some);
        count.write(some as u32);
        if some < all.len() { INCOMPLETE } else { 0 }
    }
}

/// Whether the container has a card.
unsafe fn is_ours(driver: &Driver, instance: u64, card: u64) -> bool {
    /// `VkPhysicalDeviceIDProperties`
    #[repr(C)]
    struct Names {
        kind: u32,
        next: u64,
        unique: [u8; 32],
        number: [u32; 2],
        nodes: u32,
        is_number: u32,
    }
    /// `VkPhysicalDeviceProperties2`, with more room than it takes.
    #[repr(C)]
    struct Facts {
        kind: u32,
        next: *mut Names,
        rest: [u64; 256],
    }
    let Some(chosen) = gpu::chosen() else {
        return true;
    };
    let mut names = Names {
        kind: 1_000_071_004,
        next: 0,
        unique: [0; 32],
        number: [0; 2],
        nodes: 0,
        is_number: 0,
    };
    let mut facts = Facts {
        kind: 1_000_059_001,
        next: &raw mut names,
        rest: [0; 256],
    };
    let ask = command("vkGetPhysicalDeviceProperties2").map_or(0, |i| driver.look(instance, i));
    if ask == 0 {
        return false;
    }
    // SAFETY: the card is of this driver, and the structures are the ones that Vulkan says.
    unsafe { call(ask, &with([card, (&raw mut facts) as u64, 0, 0])) };
    names.is_number != 0 && chosen.contains(&names.number)
}

/// Lists the cards that the container can use.
unsafe fn cards(driver: &Driver, function: u64, a: &[u64; 16]) -> u64 {
    let mut size = 0_u32;
    // SAFETY: the caller says that the arguments are right, and the list has the size that the
    // driver says.
    unsafe {
        if gpu::chosen().is_none() {
            return call(function, a);
        }
        let answer = call(function, &with([a[0], (&raw mut size) as u64, 0, 0])) & 0xffff_ffff;
        if answer != 0 {
            return answer;
        }
        let mut all = vec![0_u64; size as usize];
        let list = all.as_mut_ptr() as u64;
        let answer = call(function, &with([a[0], (&raw mut size) as u64, list, 0])) & 0xffff_ffff;
        if answer != 0 {
            return answer;
        }
        all.truncate(size as usize);
        all.retain(|&card| is_ours(driver, a[0], card));
        give(&all, a[1], a[2])
    }
}

/// The same with the groups of cards that work as one: the ones of which it has them all.
unsafe fn groups(driver: &Driver, function: u64, a: &[u64; 16]) -> u64 {
    /// `VkPhysicalDeviceGroupProperties`
    #[derive(Clone, Copy)]
    #[repr(C)]
    struct Group {
        kind: u32,
        next: u64,
        count: u32,
        cards: [u64; 32],
        shares: u32,
    }
    let none = Group {
        kind: 1_000_070_000,
        next: 0,
        count: 0,
        cards: [0; 32],
        shares: 0,
    };
    let mut size = 0_u32;
    // SAFETY: as above.
    unsafe {
        if gpu::chosen().is_none() {
            return call(function, a);
        }
        let answer = call(function, &with([a[0], (&raw mut size) as u64, 0, 0])) & 0xffff_ffff;
        if answer != 0 {
            return answer;
        }
        let mut all = vec![none; size as usize];
        let list = all.as_mut_ptr() as u64;
        let answer = call(function, &with([a[0], (&raw mut size) as u64, list, 0])) & 0xffff_ffff;
        if answer != 0 {
            return answer;
        }
        all.truncate(size as usize);
        all.retain(|g| {
            let cards = &g.cards[..(g.count as usize).min(32)];
            cards.iter().all(|&card| is_ours(driver, a[0], card))
        });
        // What follows each one is of the program.
        let place = a[2] as *const Group;
        if !place.is_null() {
            let room = (a[1] as *const u32).read() as usize;
            for (i, group) in all.iter_mut().enumerate().take(room) {
                group.next = (*place.add(i)).next;
            }
        }
        give(&all, a[1], a[2])
    }
}

/// Puts the libraries, one for each driver, and what tells programs about them.
pub fn install(tree: &mut Tree, drivers: &[PathBuf]) -> Result<(), Errno> {
    let own = tree.make_path(LIBRARIES)?;
    let facts = tree.make_path(DRIVERS)?;
    for (number, _) in drivers.iter().enumerate() {
        let name = format!("libvulkan_silobox_{number}.so");
        let file = Kind::File(library(number as u64, &name).into());
        tree.add(own, &name, Node::new(file, 0o755))?;
        let text = serde_json::json!({
            "file_format_version": "1.0.0",
            "ICD": {
                "library_path": format!("{LIBRARIES}/{name}"),
                "api_version": "1.4.300",
            },
        });
        let file = Kind::File(text.to_string().into_bytes().into());
        let name = format!("silobox_{number}.json");
        tree.add(facts, &name, Node::new(file, 0o644))?;
    }
    Ok(())
}

/// Makes the library for one of the drivers.
fn library(driver: u64, name: &str) -> Vec<u8> {
    let first = (FIRST + driver * ROOM) as u32;
    let special = &*SPECIAL;
    let mut stubs = Vec::new();
    for i in 0..COMMANDS.len() + FOR_LOADER.len() {
        let mut code = Vec::new();
        let takes = COMMANDS.get(i).map_or("", |c| c.1);
        // The numbers with decimals go to the registers that they would be in if they were not.
        for (which, place) in takes.match_indices('f').enumerate().map(|(k, f)| (k, f.0)) {
            // movd esi, xmmK; movd edx, xmmK; movd r10d, xmmK
            match place {
                1 => code.extend([0x66, 0x0f, 0x7e, 0xc6 | (which as u8) << 3]),
                2 => code.extend([0x66, 0x0f, 0x7e, 0xc2 | (which as u8) << 3]),
                _ => code.extend([0x66, 0x41, 0x0f, 0x7e, 0xc2 | (which as u8) << 3]),
            }
        }
        let looks = [
            special.find,
            special.find_of_device,
            COMMANDS.len(),
            COMMANDS.len() + 2,
        ];
        if looks.contains(&i) {
            // lea rdx, [rip + ..]: where the first is.
            code.extend([0x48, 0x8d, 0x15]);
            code.extend((-((i * STUB) as i32 + 7)).to_le_bytes());
        }
        if !takes.contains('f') {
            // mov r10, rcx
            code.extend([0x49, 0x89, 0xca]);
        }
        // mov eax, NUMBER; syscall; ret; and room for what is put in the place of the call.
        code.push(0xb8);
        code.extend((first + i as u32).to_le_bytes());
        code.extend([0x0f, 0x05, 0xc3]);
        code.resize(STUB, 0xcc);
        stubs.push(code);
    }
    let last = stubs.split_off(COMMANDS.len());
    let mut functions = vec![("silobox_vulkan".to_owned(), stubs.concat())];
    functions.extend(FOR_LOADER.map(str::to_owned).into_iter().zip(last));
    elf::library(name, &functions)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn functions_are_known() {
        assert!(COMMANDS.is_sorted_by_key(|c| c.0));
        assert!((COMMANDS.len() + FOR_LOADER.len()) < ROOM as usize);
        let special = &*SPECIAL;
        for i in [
            special.create,
            special.cards,
            special.groups[0],
            special.groups[1],
            special.find,
        ] {
            assert!(i < COMMANDS.len());
        }
        let decimals: HashMap<_, _> = COMMANDS
            .iter()
            .filter(|c| c.1.contains('f'))
            .copied()
            .collect();
        // The only shapes that `call_with_decimals` knows.
        assert!(
            decimals
                .values()
                .all(|t| ["if", "iff", "ifff", "iif"].contains(t))
        );
        assert!(COMMANDS.iter().all(|c| c.1.len() <= 16));
    }

    #[test]
    fn libraries_fit() {
        let bytes = library(1, "x.so");
        assert_eq!(&bytes[..4], b"\x7fELF");
    }
}
