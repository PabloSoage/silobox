//! The graphics cards of the computer: which ones they are, and how people number them.

use std::sync::OnceLock;

use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

use crate::compute::RegistryValue;
use crate::win::Error;

/// Declares functions of Windows that are looked for when they are called. Nano Server, where
/// silobox also runs when it builds images, does not have them, and would not start it.
macro_rules! late {
    ($($library:literal $name:ident($($argument:ident: $type:ty),*) -> $result:ty, $none:expr;)*) => {$(
        #[allow(non_snake_case)]
        unsafe fn $name($($argument: $type),*) -> $result {
            type Function = unsafe extern "system" fn($($type),*) -> $result;
            static FOUND: OnceLock<Option<Function>> = OnceLock::new();
            let found = FOUND.get_or_init(|| {
                let library: Vec<u16> = $library.encode_utf16().chain([0]).collect();
                let name = concat!(stringify!($name), "\0");
                // SAFETY: both names end in NUL, and the function has that type.
                unsafe {
                    let library = LoadLibraryW(library.as_ptr());
                    GetProcAddress(library, name.as_ptr())
                        .map(|f| std::mem::transmute::<unsafe extern "system" fn() -> isize, Function>(f))
                }
            });
            match found {
                // SAFETY: the caller follows the rules of that function.
                Some(function) => unsafe { function($($argument),*) },
                None => $none,
            }
        }
    )*};
}

/// `STATUS_NOT_FOUND`
const NOT_FOUND: i32 = 0xC000_0225_u32 as i32;

late! {
    "gdi32.dll" D3DKMTEnumAdapters2(list: *mut List) -> i32, NOT_FOUND;
    "gdi32.dll" D3DKMTQueryAdapterInfo(query: *const Query) -> i32, NOT_FOUND;
    "gdi32.dll" D3DKMTCloseAdapter(adapter: *const u32) -> i32, NOT_FOUND;
    "gdi32.dll" D3DKMTOpenAdapterFromDeviceName(open: *mut Named) -> i32, NOT_FOUND;
    "cfgmgr32.dll" CM_Get_Device_Interface_List_SizeW(size: *mut u32, class: *const Class, device: *const u16, flags: u32) -> u32, 1;
    "cfgmgr32.dll" CM_Get_Device_Interface_ListW(class: *const Class, device: *const u16, list: *mut u16, size: u32, flags: u32) -> u32, 1;
    "advapi32.dll" RegGetValueW(root: isize, key: *const u16, name: *const u16, flags: u32, kind: *mut u32, data: *mut u16, size: *mut u32) -> u32, 1;
}

/// `GUID`
#[repr(C)]
struct Class(u32, u16, u16, [u8; 8]);

/// `D3DKMT_OPENADAPTERFROMDEVICENAME`
#[repr(C)]
struct Named {
    name: *const u16,
    adapter: u32,
    number: [u32; 2],
}

/// `D3DKMT_ENUMADAPTERS2`
#[repr(C)]
struct List {
    count: u32,
    cards: *mut Listed,
}

/// `D3DKMT_ADAPTERINFO`
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Listed {
    adapter: u32,
    number: [u32; 2],
    outputs: u32,
    precise: u32,
}

/// `D3DKMT_QUERYADAPTERINFO`
#[repr(C)]
struct Query {
    adapter: u32,
    kind: u32,
    data: *mut u32,
    size: u32,
}

/// The cards that a container is to see.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cards {
    /// The numbers that Windows gives them, with the one of the card that is only a program.
    pub numbers: Vec<[u32; 2]>,
    /// The PCI buses of the ones of NVIDIA.
    pub buses: Vec<u32>,
    /// Whether it is to see all the cards, whatever the ones above are.
    pub all: bool,
    /// The names of the devices of all the cards, without the NUL, and their numbers.
    pub names: Vec<(Vec<u16>, [u32; 2])>,
}

impl Cards {
    /// What the registry of the computer says of the ones that are to be seen, and that the one
    /// of a container lacks. The driver of NVIDIA for Vulkan and OpenGL finds them there.
    pub fn registry(&self) -> Vec<RegistryValue> {
        const DEVICES: &str = r"Control\DeviceClasses\{1ca05180-a699-450a-9a0c-de4fbe3ddd89}";
        let mut values = Vec::new();
        let mut copy = |key: &str, name: &str| {
            let value = registry_text(&format!(r"SYSTEM\CurrentControlSet\{key}"), name)?;
            values.push(RegistryValue {
                key: format!(r"ControlSet001\{key}"),
                name: name.to_owned(),
                value: value.clone(),
            });
            Some(value)
        };
        for (name, number) in &self.names {
            if !self.all && !self.numbers.contains(number) {
                continue;
            }
            let name = String::from_utf16_lossy(name).replace('\\', "#");
            let Some(device) = copy(&format!(r"{DEVICES}\{name}"), "DeviceInstance") else {
                continue;
            };
            let device = format!(r"Enum\{device}");
            copy(&device, "LocationInformation");
            copy(&device, "DeviceDesc");
            copy(&format!(r"{device}\Device Parameters"), "VideoID");
        }
        values
    }
}

/// A text of the registry of the computer.
fn registry_text(key: &str, name: &str) -> Option<String> {
    /// `HKEY_LOCAL_MACHINE`, and only texts.
    const MACHINE: isize = 0x8000_0002_u32 as i32 as isize;
    const TEXT: u32 = 2;
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (key, name) = (wide(key), wide(name));
    let mut text = [0_u16; 512];
    let mut size = size_of_val(&text) as u32;
    let none = std::ptr::null_mut();
    // SAFETY: the names end in NUL, and the buffer has the size that it says.
    let status = unsafe {
        RegGetValueW(
            MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            TEXT,
            none,
            text.as_mut_ptr(),
            &mut size,
        )
    };
    let end = text.iter().position(|&c| c == 0)?;
    (status == 0).then(|| String::from_utf16_lossy(&text[..end]))
}

/// A card, in the order of the numbers that people use: first the ones of NVIDIA, as
/// `nvidia-smi` numbers them, by their place, and then the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Card {
    other: bool,
    /// Bus, device and function.
    place: [u32; 3],
    number: [u32; 2],
}

/// Finds the cards that people call `numbers`, or all if there are none.
pub fn find_cards(numbers: &[u32]) -> Result<Cards, Error> {
    let (cards, programs) = list()?;
    let mut found = pick(cards, programs, numbers)?;
    found.all = numbers.is_empty();
    found.names = names();
    Ok(found)
}

/// The names of the devices of the cards, with their numbers.
fn names() -> Vec<(Vec<u16>, [u32; 2])> {
    /// `GUID_DISPLAY_DEVICE_ARRIVAL`
    const CARDS: Class = Class(
        0x1ca0_5180,
        0xa699,
        0x450a,
        [0x9a, 0x0c, 0xde, 0x4f, 0xbe, 0x3d, 0xdd, 0x89],
    );
    let mut size = 0;
    let device = std::ptr::null();
    // SAFETY: the pointers are good.
    if unsafe { CM_Get_Device_Interface_List_SizeW(&mut size, &CARDS, device, 0) } != 0 {
        return Vec::new();
    }
    let mut list = vec![0_u16; size as usize];
    // SAFETY: the list has the size that it says.
    if unsafe { CM_Get_Device_Interface_ListW(&CARDS, device, list.as_mut_ptr(), size, 0) } != 0 {
        return Vec::new();
    }
    let names = list.split_inclusive(|&c| c == 0).filter(|n| n.len() > 1);
    let number = |name: &[u16]| {
        let mut open = Named {
            name: name.as_ptr(),
            adapter: 0,
            number: [0; 2],
        };
        // SAFETY: the name ends in NUL.
        if unsafe { D3DKMTOpenAdapterFromDeviceName(&mut open) } < 0 {
            return None;
        }
        // SAFETY: it has just been opened, and is closed once.
        unsafe { D3DKMTCloseAdapter(&open.adapter) };
        Some((name[..name.len() - 1].to_vec(), open.number))
    };
    names.filter_map(number).collect()
}

fn pick(mut cards: Vec<Card>, programs: Vec<[u32; 2]>, wanted: &[u32]) -> Result<Cards, Error> {
    cards.sort_unstable();
    let mut found = Cards {
        numbers: programs,
        ..Cards::default()
    };
    for &number in wanted {
        let card = cards
            .get(number as usize)
            .ok_or(Error::NoCard(number, cards.len()))?;
        if !found.numbers.contains(&card.number) {
            found.numbers.push(card.number);
            if !card.other {
                found.buses.push(card.place[0]);
            }
        }
    }
    Ok(found)
}

/// The real cards, and the numbers of the ones that are only a program. The rest are screens of
/// other computers and the like, that draw with one of the real ones.
fn list() -> Result<(Vec<Card>, Vec<[u32; 2]>), Error> {
    /// What it is, its place, and its maker, model and the like.
    const KIND: u32 = 15;
    const PLACE: u32 = 6;
    const MAKER: u32 = 31;
    const RENDERS: u32 = 1;
    const SOFTWARE: u32 = 1 << 2;
    const NVIDIA: u32 = 0x10de;
    const AMD: u32 = 0x1002;
    const INTEL: u32 = 0x8086;
    let mut listed = [Listed::default(); 64];
    let mut list = List {
        count: listed.len() as u32,
        cards: listed.as_mut_ptr(),
    };
    // SAFETY: the list has room for as many as it says.
    let status = unsafe { D3DKMTEnumAdapters2(&mut list) };
    if status < 0 {
        return Err(Error::Answer(format!(
            "listing the graphics cards: {status:#x}"
        )));
    }
    let (mut cards, mut programs) = (Vec::new(), Vec::new());
    for card in &listed[..list.count as usize] {
        let kind = ask::<1>(card.adapter, KIND).map_or(0, |k| k[0]);
        let maker = ask::<7>(card.adapter, MAKER).map_or(0, |m| m[1]);
        if kind & RENDERS != 0 && kind & SOFTWARE != 0 {
            programs.push(card.number);
        } else if kind & RENDERS != 0
            && [NVIDIA, AMD, INTEL].contains(&maker)
            && let Some(place) = ask(card.adapter, PLACE)
        {
            cards.push(Card {
                other: maker != NVIDIA,
                place,
                number: card.number,
            });
        }
        // SAFETY: it was opened by the list, and is closed once.
        unsafe { D3DKMTCloseAdapter(&card.adapter) };
    }
    Ok((cards, programs))
}

fn ask<const N: usize>(adapter: u32, kind: u32) -> Option<[u32; N]> {
    let mut answer = [0; N];
    let query = Query {
        adapter,
        kind,
        data: answer.as_mut_ptr(),
        size: size_of_val(&answer) as u32,
    };
    // SAFETY: the answer has the size that it says.
    (unsafe { D3DKMTQueryAdapterInfo(&query) } >= 0).then_some(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cards_are_numbered_by_their_place_and_nvidia_first() {
        let card = |other, bus, number| Card {
            other,
            place: [bus, 0, 0],
            number: [number, 0],
        };
        let cards = vec![card(true, 0, 7), card(false, 3, 8), card(false, 1, 9)];
        let find = |wanted: &[u32]| pick(cards.clone(), vec![[5, 0]], wanted);
        let found = find(&[1, 0, 1]).unwrap();
        assert_eq!(found.numbers, [[5, 0], [8, 0], [9, 0]]);
        assert_eq!(found.buses, [3, 1]);
        let found = find(&[2]).unwrap();
        assert_eq!(found.numbers, [[5, 0], [7, 0]]);
        assert!(found.buses.is_empty());
        assert!(find(&[3]).is_err());
    }

    #[test]
    fn the_cards_of_this_computer_can_be_listed() {
        let (cards, _) = list().unwrap();
        let names = names();
        for card in cards {
            assert!(names.iter().any(|n| n.1 == card.number));
            let one = Cards {
                numbers: vec![card.number],
                names: names.clone(),
                ..Cards::default()
            };
            let registry = one.registry();
            assert_eq!(registry[0].name, "DeviceInstance");
            assert!(registry[1].key.ends_with(&registry[0].value));
        }
    }
}
