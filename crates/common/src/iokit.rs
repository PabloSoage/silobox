//! What macOS knows of the devices of the computer, and how it lets programs use those of USB:
//! `IOKit`. The numbers of the functions are their places in `IOUSBLib.h`.

use std::ffi::{CStr, c_char, c_void};
use std::ptr::{NonNull, null, null_mut};

type Object = u32;
type Thing = *const c_void;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(what: Thing);
    fn CFGetTypeID(what: Thing) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFNumberGetTypeID() -> usize;
    fn CFDataGetTypeID() -> usize;
    fn CFStringCreateWithCString(how: Thing, text: *const c_char, form: u32) -> Thing;
    fn CFStringGetCString(text: Thing, to: *mut c_char, size: isize, form: u32) -> u8;
    fn CFNumberGetValue(number: Thing, kind: isize, to: *mut c_void) -> u8;
    fn CFDataGetLength(data: Thing) -> isize;
    fn CFDataGetBytePtr(data: Thing) -> *const u8;
    fn CFUUIDCreateFromUUIDBytes(how: Thing, bytes: Id) -> Thing;
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOObjectRelease(what: Object) -> i32;
    fn IOObjectConformsTo(what: Object, class: *const c_char) -> i32;
    fn IOObjectGetClass(what: Object, name: *mut c_char) -> i32;
    fn IOServiceMatching(class: *const c_char) -> Thing;
    fn IOServiceGetMatchingServices(port: u32, which: Thing, all: *mut Object) -> i32;
    fn IOServiceGetMatchingService(port: u32, which: Thing) -> Object;
    fn IORegistryEntryIDMatching(id: u64) -> Thing;
    fn IORegistryEntryGetRegistryEntryID(what: Object, id: *mut u64) -> i32;
    fn IORegistryEntryGetChildIterator(what: Object, plane: *const c_char, all: *mut Object)
    -> i32;
    fn IORegistryEntryCreateCFProperty(what: Object, name: Thing, how: Thing, flags: u32) -> Thing;
    fn IOIteratorNext(all: Object) -> Object;
    fn IOCreatePlugInInterfaceForService(
        what: Object,
        kind: Thing,
        class: Thing,
        to: *mut *mut Functions,
        score: *mut i32,
    ) -> i32;
}

const UTF8: u32 = 0x0800_0100;

/// Something of CoreFoundation that is of this process.
struct Own(Thing);

impl Own {
    fn text(text: &CStr) -> Self {
        // SAFETY: the text ends in zero.
        Self(unsafe { CFStringCreateWithCString(null(), text.as_ptr(), UTF8) })
    }

    fn id(bytes: Id) -> Self {
        // SAFETY: takes the bytes.
        Self(unsafe { CFUUIDCreateFromUUIDBytes(null(), bytes) })
    }
}

impl Drop for Own {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: it was given to this, and only once.
            unsafe { CFRelease(self.0) };
        }
    }
}

/// Something that macOS knows of: a device, a part of one, or who takes care of it.
#[derive(Debug)]
pub struct Entry(Object);

impl Drop for Entry {
    fn drop(&mut self) {
        // SAFETY: nobody else has this reference.
        unsafe { IOObjectRelease(self.0) };
    }
}

/// All that there is in an iterator, which is given to this.
fn all_in(iterator: Object) -> Vec<Entry> {
    let iterator = Entry(iterator);
    let mut all = Vec::new();
    loop {
        // SAFETY: the iterator is good.
        match unsafe { IOIteratorNext(iterator.0) } {
            0 => return all,
            next => all.push(Entry(next)),
        }
    }
}

impl Entry {
    /// All those of a class.
    pub fn all(class: &CStr) -> Vec<Self> {
        let mut all = 0;
        // SAFETY: the class is a text, and what it gives is taken by the other one.
        let done =
            unsafe { IOServiceGetMatchingServices(0, IOServiceMatching(class.as_ptr()), &mut all) };
        if done == 0 { all_in(all) } else { Vec::new() }
    }

    /// The one with this number.
    pub fn of(id: u64) -> Option<Self> {
        // SAFETY: as above.
        let found = unsafe { IOServiceGetMatchingService(0, IORegistryEntryIDMatching(id)) };
        (found != 0).then_some(Self(found))
    }

    /// Its number, which no other has had since the computer started.
    pub fn id(&self) -> u64 {
        let mut id = 0;
        // SAFETY: where to leave a number.
        unsafe { IORegistryEntryGetRegistryEntryID(self.0, &mut id) };
        id
    }

    /// What it names itself, for macOS to look for it.
    pub fn raw(&self) -> u32 {
        self.0
    }

    /// Those that hang from it.
    pub fn below(&self) -> Vec<Self> {
        let mut all = 0;
        let plane = c"IOService".as_ptr();
        // SAFETY: where to leave the answer.
        let done = unsafe { IORegistryEntryGetChildIterator(self.0, plane, &mut all) };
        if done == 0 { all_in(all) } else { Vec::new() }
    }

    /// Whether it is of a class, or of one made from it.
    pub fn is_a(&self, class: &CStr) -> bool {
        // SAFETY: the class is a text.
        unsafe { IOObjectConformsTo(self.0, class.as_ptr()) != 0 }
    }

    /// The name of its class.
    pub fn class(&self) -> String {
        let mut name = [0 as c_char; 128];
        // SAFETY: a place of the size that it needs, which stays with a zero at the end.
        unsafe {
            IOObjectGetClass(self.0, name.as_mut_ptr());
            CStr::from_ptr(name.as_ptr()).to_string_lossy().into_owned()
        }
    }

    fn property(&self, name: &CStr) -> Option<Own> {
        let name = Own::text(name);
        // SAFETY: the name is a text of CoreFoundation, and what comes back is of this.
        let found = unsafe { IORegistryEntryCreateCFProperty(self.0, name.0, null(), 0) };
        (!found.is_null()).then_some(Own(found))
    }

    /// Something of it that is a number.
    pub fn number(&self, name: &CStr) -> Option<u64> {
        /// `kCFNumberSInt64Type`
        const LONG: isize = 4;
        let found = self.property(name)?;
        let mut number = 0_i64;
        // SAFETY: its kind is looked at first, and there is room for the number.
        let good = unsafe {
            CFGetTypeID(found.0) == CFNumberGetTypeID()
                && CFNumberGetValue(found.0, LONG, (&raw mut number).cast()) != 0
        };
        good.then_some(number as u64)
    }

    /// Something of it that is a text.
    pub fn text(&self, name: &CStr) -> Option<String> {
        let found = self.property(name)?;
        let mut text = [0 as c_char; 1024];
        // SAFETY: its kind is looked at first, and the text ends in zero if it is good.
        unsafe {
            let good = CFGetTypeID(found.0) == CFStringGetTypeID()
                && CFStringGetCString(found.0, text.as_mut_ptr(), text.len() as isize, UTF8) != 0;
            good.then(|| CStr::from_ptr(text.as_ptr()).to_string_lossy().into_owned())
        }
    }

    /// Something of it that is bytes.
    pub fn bytes(&self, name: &CStr) -> Option<Vec<u8>> {
        let found = self.property(name)?;
        // SAFETY: its kind is looked at first, and the bytes are there while it is.
        unsafe {
            if CFGetTypeID(found.0) != CFDataGetTypeID() {
                return None;
            }
            let size = CFDataGetLength(found.0) as usize;
            let from = CFDataGetBytePtr(found.0);
            Some(match size {
                0 => Vec::new(),
                _ => std::slice::from_raw_parts(from, size).to_vec(),
            })
        }
    }
}

/// How macOS tells kinds of things from others.
#[repr(C)]
#[derive(Clone, Copy)]
struct Id([u8; 16]);

const PLUGIN: Id = Id(0xc244e858_109c_11d4_91d4_0050e4c6426f_u128.to_be_bytes());
const DEVICE: Id = Id(0x9dc7b780_9ec0_11d4_a54f_000a27052861_u128.to_be_bytes());
const DEVICE_320: Id = Id(0x01a2d0e9_42f6_4a87_8b8b_77057c8ce0ce_u128.to_be_bytes());
const INTERFACE: Id = Id(0x2d9786c6_9ef3_11d4_ad51_000a27052861_u128.to_be_bytes());
const INTERFACE_300: Id = Id(0xbceaaddc_884d_4f27_8340_36d69fab90f6_u128.to_be_bytes());

/// The functions of something, which start with one place that is not used, the one that asks for
/// others, and the two that count who has it.
type Functions = *const [usize; 4];

/// A device or an interface of USB that this process has.
#[derive(Debug)]
pub struct Unit(*mut Functions);

// SAFETY: macOS lets any thread use them.
unsafe impl Send for Unit {}
// SAFETY: as above.
unsafe impl Sync for Unit {}

impl Drop for Unit {
    fn drop(&mut self) {
        release(self.0);
    }
}

fn release(what: *mut Functions) {
    // SAFETY: the fourth one lets it go, and it is not used again.
    unsafe {
        let own = (**what)[3];
        let own: extern "C" fn(*mut Functions) -> u32 = std::mem::transmute(own);
        own(what);
    }
}

/// Calls one of the functions of a [`Unit`] by its place.
///
/// The arguments have to be the ones of that function: it has to be called in an `unsafe` block.
#[macro_export]
macro_rules! unit_call {
    ($unit:expr, $place:expr $(, $value:expr => $kind:ty)*) => {{
        let (own, function) = $unit.function($place);
        let function: extern "C" fn(*mut std::ffi::c_void $(, $kind)*) -> i32 =
            std::mem::transmute(function);
        function(own $(, $value)*)
    }};
}

impl Unit {
    fn new(entry: &Entry, kind: Id, class: Id) -> Result<Self, i32> {
        let (kind, plugin) = (Own::id(kind), Own::id(PLUGIN));
        let (mut first, mut score) = (None::<NonNull<Functions>>, 0);
        // SAFETY: all are of the kinds that it takes, with where to leave the answers. Nothing is
        // the same as a null pointer.
        let done = unsafe {
            let first = (&raw mut first).cast();
            IOCreatePlugInInterfaceForService(entry.0, kind.0, plugin.0, first, &mut score)
        };
        let (0, Some(first)) = (done, first) else {
            return Err(done);
        };
        let first = first.as_ptr();
        let mut found: *mut Functions = null_mut();
        // SAFETY: the second one asks for others.
        unsafe {
            type Ask = extern "C" fn(*mut Functions, Id, *mut *mut Functions) -> i32;
            let ask: Ask = std::mem::transmute((**first)[1]);
            ask(first, class, &mut found);
        }
        release(first);
        if found.is_null() {
            return Err(-1);
        }
        Ok(Self(found))
    }

    /// A device, which is not opened.
    pub fn device(entry: &Entry) -> Result<Self, i32> {
        Self::new(entry, DEVICE, DEVICE_320)
    }

    /// An interface, which is not opened.
    pub fn interface(entry: &Entry) -> Result<Self, i32> {
        Self::new(entry, INTERFACE, INTERFACE_300)
    }

    /// What to give first to one of its functions, and where it is.
    pub fn function(&self, place: usize) -> (*mut c_void, usize) {
        // SAFETY: the callers only ask for those of the version that was asked for.
        let function = unsafe { (*self.0).cast::<usize>().add(4 + place).read() };
        (self.0.cast(), function)
    }

    /// The descriptors of one of the configurations of a device, without opening it.
    pub fn configuration(&self, index: u8) -> Option<Vec<u8>> {
        let mut from: *const u8 = null();
        // SAFETY: `GetConfigurationDescriptorPtr`. They are there while this is, and tell their
        // size.
        unsafe {
            let done = unit_call!(self, 17, index => u8, &mut from => *mut *const u8);
            if done != 0 || from.is_null() {
                return None;
            }
            let size = u16::from_le_bytes([from.add(2).read(), from.add(3).read()]);
            Some(std::slice::from_raw_parts(from, size.into()).to_vec())
        }
    }
}

/// The word of the user, which macOS asks for before letting a program see what is written with a
/// keyboard. Tells whether it has been given.
pub fn may_listen() -> bool {
    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IOHIDCheckAccess(what: u32) -> u32;
    }
    /// `kIOHIDRequestTypeListenEvent`
    const LISTEN: u32 = 1;
    // SAFETY: takes a number.
    unsafe { IOHIDCheckAccess(LISTEN) == 0 }
}
