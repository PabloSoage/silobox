//! The devices of USB that Windows has. All of it can be read without being an administrator.

#[path = "driver.rs"]
mod driver;
#[path = "hid.rs"]
mod hid;
#[path = "reports.rs"]
mod reports;

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::ptr::{from_mut, from_ref, null, null_mut};
use std::sync::mpsc::Sender;

use silobox_common::{UsbDevice, UsbPart, UsbWay};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_Get_Child, CM_Get_DevNode_PropertyW,
    CM_Get_Device_Interface_List_SizeW, CM_Get_Device_Interface_ListW,
    CM_Get_Device_Interface_PropertyW, CM_Get_Parent, CM_Get_Sibling, CM_LOCATE_DEVNODE_NORMAL,
    CM_Locate_DevNodeW, CM_NOTIFY_ACTION, CM_NOTIFY_EVENT_DATA, CM_NOTIFY_FILTER,
    CM_NOTIFY_FILTER_FLAG_ALL_INTERFACE_CLASSES, CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
    CM_Open_DevNode_Key, CM_REGISTRY_HARDWARE, CM_Register_Notification, CR_BUFFER_SMALL,
    CR_SUCCESS, HCMNOTIFICATION, RegDisposition_OpenExisting,
};
use windows_sys::Win32::Devices::HumanInterfaceDevice::GUID_DEVINTERFACE_HID;
use windows_sys::Win32::Devices::Properties::{
    DEVPKEY_Device_Address, DEVPKEY_Device_BusReportedDeviceDesc, DEVPKEY_Device_Class,
    DEVPKEY_Device_InstanceId, DEVPKEY_Device_Service,
};
use windows_sys::Win32::Devices::Usb::{
    GUID_DEVINTERFACE_USB_HUB, IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION,
    IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX_V2,
    USB_NODE_CONNECTION_INFORMATION_EX, USB_NODE_CONNECTION_INFORMATION_EX_V2,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, DEVPROPKEY, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Registry::{HKEY, KEY_READ, RegCloseKey, RegQueryValueExW};
use windows_sys::core::GUID;

/// The English of the United States, that nearly all devices have.
const ENGLISH: u16 = 0x409;
const TEXT: u8 = 3;
const CONFIGURATION: u8 = 2;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Texts of Windows that come one after another.
fn texts(wide: &[u16]) -> Vec<String> {
    let all = wide.split(|c| *c == 0).filter(|t| !t.is_empty());
    all.map(String::from_utf16_lossy).collect()
}

fn as_wide(bytes: &[u8]) -> Vec<u16> {
    let (pairs, _) = bytes.as_chunks::<2>();
    pairs.iter().map(|p| u16::from_le_bytes(*p)).collect()
}

/// A place in the tree of devices of Windows.
#[derive(Clone, Copy)]
struct Node(u32);

impl Node {
    fn find(name: &str) -> Option<Self> {
        let mut node = 0;
        let name = wide(name);
        // SAFETY: a text that ends in zero, and where to leave a number.
        let done =
            unsafe { CM_Locate_DevNodeW(&mut node, name.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) };
        (done == CR_SUCCESS).then_some(Self(node))
    }

    fn step(self, step: unsafe extern "system" fn(*mut u32, u32, u32) -> u32) -> Option<Self> {
        let mut node = 0;
        // SAFETY: where to leave a number.
        (unsafe { step(&mut node, self.0, 0) } == CR_SUCCESS).then_some(Self(node))
    }

    fn above(self) -> Option<Self> {
        self.step(CM_Get_Parent)
    }

    fn below(self) -> impl Iterator<Item = Self> {
        std::iter::successors(self.step(CM_Get_Child), |n| n.step(CM_Get_Sibling))
    }

    fn property(self, key: &DEVPROPKEY) -> Option<Vec<u8>> {
        read(|kind, to, size| {
            // SAFETY: `read` gives a place of that size.
            unsafe { CM_Get_DevNode_PropertyW(self.0, key, kind, to, size, 0) }
        })
    }

    fn text(self, key: &DEVPROPKEY) -> Option<String> {
        texts(&as_wide(&self.property(key)?)).into_iter().next()
    }

    fn number(self, key: &DEVPROPKEY) -> Option<u32> {
        let bytes = self.property(key)?;
        Some(u32::from_le_bytes(*bytes.first_chunk()?))
    }

    fn name(self) -> Option<String> {
        self.text(&DEVPKEY_Device_InstanceId)
    }

    /// Where its settings are. Who gets it has to close it.
    fn key(self, rights: u32, how: u32) -> Option<HKEY> {
        let mut key: HKEY = null_mut();
        let flags = CM_REGISTRY_HARDWARE;
        // SAFETY: where to leave the key.
        let done = unsafe { CM_Open_DevNode_Key(self.0, rights, 0, how, &mut key, flags) };
        (done == CR_SUCCESS).then_some(key)
    }

    /// A setting of the device, that its driver has left.
    fn setting(self, name: &str) -> Option<Vec<String>> {
        let key = self.key(KEY_READ, RegDisposition_OpenExisting)?;
        let name = wide(name);
        let mut buffer = [0_u16; 1024];
        let mut size = size_of_val(&buffer) as u32;
        // SAFETY: the place has that size, and the key is closed once.
        unsafe {
            let to = buffer.as_mut_ptr().cast();
            let done = RegQueryValueExW(key, name.as_ptr(), null(), null_mut(), to, &mut size);
            RegCloseKey(key);
            if done != ERROR_SUCCESS {
                return None;
            }
        }
        Some(texts(&buffer[..size as usize / 2]))
    }

    /// What to open to use it as something of a class.
    fn paths(self, class: &GUID) -> Vec<String> {
        self.name()
            .map_or_else(Vec::new, |n| paths(class, Some(&n)))
    }
}

/// Reads something of a size that is not known before.
fn read(get: impl Fn(*mut u32, *mut u8, *mut u32) -> u32) -> Option<Vec<u8>> {
    let mut kind = 0;
    let mut buffer = vec![0; 512];
    loop {
        let mut size = buffer.len() as u32;
        match get(&mut kind, buffer.as_mut_ptr(), &mut size) {
            CR_SUCCESS => {
                buffer.truncate(size as usize);
                return Some(buffer);
            }
            CR_BUFFER_SMALL if size as usize > buffer.len() => buffer.resize(size as usize, 0),
            _ => return None,
        }
    }
}

/// What there is of a class, or only what a device has of it.
fn paths(class: &GUID, of: Option<&str>) -> Vec<String> {
    let of = of.map(wide);
    let of = of.as_ref().map_or(null(), Vec::as_ptr);
    // Something may be plugged in between.
    for _ in 0..8 {
        let mut size = 0;
        let flags = CM_GET_DEVICE_INTERFACE_LIST_PRESENT;
        // SAFETY: the place has the size that is said.
        unsafe {
            if CM_Get_Device_Interface_List_SizeW(&mut size, class, of, flags) != CR_SUCCESS {
                return Vec::new();
            }
            let mut buffer = vec![0; size as usize];
            let done = CM_Get_Device_Interface_ListW(class, of, buffer.as_mut_ptr(), size, flags);
            match done {
                CR_SUCCESS => return texts(&buffer),
                CR_BUFFER_SMALL => {}
                _ => return Vec::new(),
            }
        }
    }
    Vec::new()
}

/// The device that something to open belongs to.
fn owner(path: &str) -> Option<Node> {
    let path = wide(path);
    let name = read(|kind, to, size| {
        let key = &DEVPKEY_Device_InstanceId;
        // SAFETY: `read` gives a place of that size, and the text ends in zero.
        unsafe { CM_Get_Device_Interface_PropertyW(path.as_ptr(), key, kind, to, size, 0) }
    })?;
    Node::find(texts(&as_wide(&name)).first()?)
}

/// Opens a device only to ask about it, which does not need any right.
fn open(path: &str) -> Option<HANDLE> {
    let path = wide(path);
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
    // SAFETY: the path ends in zero.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            0,
            share,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    (handle != INVALID_HANDLE_VALUE).then_some(handle)
}

/// A hub, which knows what is plugged in it.
struct Hub(HANDLE);

impl Drop for Hub {
    fn drop(&mut self) {
        // SAFETY: opened by this, and nobody else has it.
        unsafe { CloseHandle(self.0) };
    }
}

impl Hub {
    fn open(node: Node) -> Option<Self> {
        open(node.paths(&GUID_DEVINTERFACE_USB_HUB).first()?).map(Self)
    }

    fn ask(&self, what: u32, about: *mut c_void, size: usize) -> Option<usize> {
        let (mut done, size) = (0, size as u32);
        // SAFETY: the callers give something of that size, to read and to write.
        let good = unsafe {
            DeviceIoControl(
                self.0,
                what,
                about,
                size,
                about,
                size,
                &mut done,
                null_mut(),
            )
        };
        (good != 0).then_some(done as usize)
    }

    /// What is plugged in a port. `None` if there is nothing.
    fn look(&self, port: u32) -> Option<(USB_NODE_CONNECTION_INFORMATION_EX, u8)> {
        // With room for its pipes, which nobody asks for.
        #[repr(C)]
        struct Asked(USB_NODE_CONNECTION_INFORMATION_EX, [u8; 1024]);
        let mut asked = Asked(USB_NODE_CONNECTION_INFORMATION_EX::default(), [0; 1024]);
        asked.0.ConnectionIndex = port;
        let what = IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX;
        self.ask(what, from_mut(&mut asked).cast(), size_of::<Asked>())?;
        let mut more = USB_NODE_CONNECTION_INFORMATION_EX_V2 {
            ConnectionIndex: port,
            Length: size_of::<USB_NODE_CONNECTION_INFORMATION_EX_V2>() as u32,
            ..USB_NODE_CONNECTION_INFORMATION_EX_V2::default()
        };
        // USB 1.1, 2 and 3.
        more.SupportedUsbProtocols.ul = 7;
        let what = IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX_V2;
        let size = size_of_val(&more);
        let known = self.ask(what, from_mut(&mut more).cast(), size).is_some();
        // SAFETY: all of it are bits of the same number.
        let flags = if known { unsafe { more.Flags.ul } } else { 0 };
        let speed = match (flags, asked.0.Speed) {
            (flags, _) if flags & 4 != 0 => 6,
            (flags, _) if flags & 1 != 0 => 5,
            (_, 0) => 1,
            (_, 1) => 2,
            (_, 2) => 3,
            _ => 5,
        };
        Some((asked.0, speed))
    }

    /// Asks the device in a port what it is.
    fn descriptor(&self, port: u32, kind: u8, index: u8, language: u16, size: u16) -> Vec<u8> {
        /// What goes before: the port, and the question as it goes in the wire.
        const HEAD: usize = 12;
        let mut buffer = vec![0; HEAD + usize::from(size)];
        buffer[..4].copy_from_slice(&port.to_le_bytes());
        buffer[4..6].copy_from_slice(&[0x80, 6]);
        buffer[6..8].copy_from_slice(&[index, kind]);
        buffer[8..10].copy_from_slice(&language.to_le_bytes());
        buffer[10..12].copy_from_slice(&size.to_le_bytes());
        let what = IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION;
        let done = self.ask(what, buffer.as_mut_ptr().cast(), buffer.len());
        buffer.truncate(done.unwrap_or(0).max(HEAD));
        buffer.split_off(HEAD)
    }

    fn text(&self, port: u32, index: u8) -> Option<String> {
        if index == 0 {
            return None;
        }
        let languages = self.descriptor(port, TEXT, 0, 0, 255);
        let languages = as_wide(languages.get(2..).unwrap_or_default());
        let language = match languages.first() {
            Some(first) if !languages.contains(&ENGLISH) => *first,
            _ => ENGLISH,
        };
        let found = self.descriptor(port, TEXT, index, language, 255);
        let size = usize::from(*found.first()?).min(found.len());
        if size < 2 || found[1] != TEXT {
            return None;
        }
        let text = String::from_utf16_lossy(&as_wide(&found[2..size]));
        let text = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());
        (!text.is_empty()).then(|| text.to_owned())
    }
}

/// How a program can use a device of Windows, or the part of one.
fn way(node: Node, driver: &str) -> UsbWay {
    if driver.eq_ignore_ascii_case("winusb") {
        let guids = ["DeviceInterfaceGUIDs", "DeviceInterfaceGUID"];
        let guids = guids.iter().filter_map(|n| node.setting(n)).flatten();
        let mut found = guids
            .filter_map(|g| parse_guid(&g))
            .flat_map(|g| node.paths(&g));
        return found.next().map_or(UsbWay::Taken, UsbWay::Whole);
    }
    if driver.eq_ignore_ascii_case("hidusb") {
        let all: Vec<_> = node
            .below()
            .flat_map(|n| n.paths(&GUID_DEVINTERFACE_HID))
            .filter_map(hid::look)
            .collect();
        return if all.is_empty() {
            UsbWay::Taken
        } else {
            UsbWay::Reports(all)
        };
    }
    // Those with their own bus have the port under them.
    let mut near = std::iter::once(node).chain(node.below());
    let port = near.find_map(|n| {
        let is_port = n.text(&DEVPKEY_Device_Class)? == "Ports";
        is_port
            .then(|| n.setting("PortName"))
            .flatten()?
            .into_iter()
            .next()
    });
    port.map_or(UsbWay::Taken, UsbWay::Serial)
}

fn parse_guid(text: &str) -> Option<GUID> {
    let digits: String = text.chars().filter(char::is_ascii_hexdigit).collect();
    let good = digits.len() == 32;
    good.then(|| u128::from_str_radix(&digits, 16).ok().map(GUID::from_u128))?
}

/// Which interface a part of a device starts with: `...&MI_02\...`.
fn first_interface(name: &str) -> Option<u8> {
    let digits = name.to_ascii_uppercase();
    let digits = digits.split_once("&MI_")?.1.get(..2)?.to_owned();
    u8::from_str_radix(&digits, 16).ok()
}

fn parts(node: Node, device: &UsbDevice) -> Vec<UsbPart> {
    let count = device.interfaces().len() as u8;
    let driver = |n: Node| n.text(&DEVPKEY_Device_Service).unwrap_or_default();
    let own = driver(node);
    if !own.eq_ignore_ascii_case("usbccgp") {
        return vec![UsbPart {
            first: 0,
            count,
            way: way(node, &own),
            driver: own,
        }];
    }
    let below = node
        .below()
        .filter_map(|n| Some((first_interface(&n.name()?)?, n)));
    let below: BTreeMap<u8, Node> = below.collect();
    let ends = below.keys().copied().skip(1).chain([u8::MAX]);
    let mut all = Vec::new();
    for ((&first, &node), end) in below.iter().zip(ends) {
        let driver = driver(node);
        all.push(UsbPart {
            first,
            count: end.min(count.max(first + 1)) - first,
            way: way(node, &driver),
            driver,
        });
    }
    all
}

/// All that is plugged in, but for the hubs.
pub fn list() -> Vec<UsbDevice> {
    let mut all: Vec<_> = nodes().into_iter().map(|(_, device)| device).collect();
    all.sort_by_key(|d| (d.bus, d.ports.clone()));
    all
}

fn nodes() -> Vec<(Node, UsbDevice)> {
    let hubs = paths(&GUID_DEVINTERFACE_USB_HUB, None);
    let hubs: Vec<_> = hubs.iter().filter_map(|p| owner(p)).collect();
    let names: Vec<_> = hubs.iter().filter_map(|h| h.name()).collect();
    let mut roots: Vec<_> = names.iter().filter(|n| is_root(n)).cloned().collect();
    roots.sort();
    // From where they are plugged, as those without a driver are not in any other list.
    let devices = hubs.iter().flat_map(|h| h.below());
    let mut all: Vec<_> = devices
        .filter(|d| d.name().is_some_and(|n| !names.contains(&n)))
        .filter_map(|d| Some((d, device(d, &roots)?)))
        .collect();
    for i in 0..all.len() {
        let one = &all[i].1;
        if one.address == NONE {
            // Of where it is plugged, for it to be always the same while it is there.
            let of_ports = one.ports.iter();
            let of_ports = of_ports.fold(0_u8, |all, p| all.wrapping_mul(7).wrapping_add(*p));
            let is_used = |n: &u8| all.iter().any(|(_, d)| (d.bus, d.address) == (one.bus, *n));
            let mut free = (2..=127 - of_ports % 64).rev().filter(|n| !is_used(n));
            all[i].1.address = free.next().unwrap_or(127);
        }
    }
    all
}

/// The number of those that Windows does not number, as the simulated ones: that of the computer
/// itself in Linux, which no other can have.
const NONE: u8 = 1;

/// Has WinUSB in a device, for programs to have all of it, or has Windows choose its driver again.
/// Tells whether the computer has to start again for that. Only an administrator can do it.
pub fn change(which: &UsbDevice, take: bool) -> std::io::Result<bool> {
    let found = nodes()
        .into_iter()
        .find(|(_, d)| d.place() == which.place());
    let found = found.and_then(|(node, _)| Some((node, node.name()?)));
    let (node, name) = found.ok_or(std::io::ErrorKind::NotFound)?;
    match take {
        true => driver::take(node, &name),
        false => driver::give(node, &name),
    }
}

fn is_root(name: &str) -> bool {
    name.to_ascii_uppercase().starts_with(r"USB\ROOT_HUB")
}

fn device(node: Node, roots: &[String]) -> Option<UsbDevice> {
    let hub = node.above()?;
    let port = node.number(&DEVPKEY_Device_Address)?;
    let (mut ports, mut at) = (vec![port as u8], hub);
    let bus = loop {
        let name = at.name()?;
        if is_root(&name) {
            break roots.iter().position(|r| *r == name)? as u8 + 1;
        }
        ports.insert(0, at.number(&DEVPKEY_Device_Address)? as u8);
        at = at.above()?;
    };
    let hub = Hub::open(hub)?;
    let (found, speed) = hub.look(port)?;
    let about = found.DeviceDescriptor;
    // SAFETY: plain numbers without holes.
    let head = unsafe { std::slice::from_raw_parts(from_ref(&about).cast::<u8>(), 18) };
    if head[0] != 18 {
        // It has just gone.
        return None;
    }
    let mut descriptors = head.to_vec();
    for index in 0..head[17] {
        let start = hub.descriptor(port, CONFIGURATION, index, 0, 9);
        let Some(&[low, high]) = start.get(2..4) else {
            break;
        };
        let whole = u16::from_le_bytes([low, high]);
        descriptors.extend(hub.descriptor(port, CONFIGURATION, index, 0, whole));
    }
    let mut texts = [14, 15, 16].map(|at| hub.text(port, head[at]));
    texts[1] = texts[1]
        .take()
        .or_else(|| node.text(&DEVPKEY_Device_BusReportedDeviceDesc));
    let mut device = UsbDevice {
        bus,
        // The first one of each bus is the computer itself in Linux.
        address: (found.DeviceAddress as u8).saturating_add(1),
        ports,
        speed,
        descriptors,
        configuration: found.CurrentConfigurationValue,
        texts,
        parts: Vec::new(),
        nodes: Vec::new(),
    };
    device.parts = parts(node, &device);
    Some(device)
}

/// Says when something changes, for as long as this process lives and somebody listens.
pub fn watch(tell: Sender<()>) {
    unsafe extern "system" fn changed(
        _: HCMNOTIFICATION,
        to: *const c_void,
        _: CM_NOTIFY_ACTION,
        _: *const CM_NOTIFY_EVENT_DATA,
        _: u32,
    ) -> u32 {
        // SAFETY: what `watch` has left, which is never taken away.
        let _ = unsafe { &*to.cast::<Sender<()>>() }.send(());
        ERROR_SUCCESS
    }
    let filter = CM_NOTIFY_FILTER {
        cbSize: size_of::<CM_NOTIFY_FILTER>() as u32,
        // The drivers of the parts come after the device, each with its class.
        Flags: CM_NOTIFY_FILTER_FLAG_ALL_INTERFACE_CLASSES,
        FilterType: CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
        ..CM_NOTIFY_FILTER::default()
    };
    let context: &'static Sender<()> = Box::leak(Box::new(tell));
    let mut handle = null_mut();
    // SAFETY: the context and the function are there for as long as the process.
    unsafe {
        CM_Register_Notification(
            &filter,
            from_ref(context).cast(),
            Some(changed),
            &mut handle,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_tell_their_first_interface() {
        for (name, first) in [
            (r"USB\VID_0B05&PID_19AF&MI_0a\6&1", Some(10)),
            (r"USB\VID_0B05&PID_19AF\6&1", None),
            (r"USB\VID_0B05&PID_19AF&MI_", None),
        ] {
            assert_eq!(first_interface(name), first, "{name}");
        }
        assert!(parse_guid("{a5dcbf10-6530-11d2-901f-00c04fb951ed}").is_some());
        assert!(parse_guid("{a5dcbf10}").is_none());
    }

    #[test]
    fn what_is_plugged_can_be_read() {
        // There may be nothing.
        for device in list() {
            assert!(device.bus > 0 && !device.ports.is_empty(), "{device:?}");
            assert!(device.descriptors.len() >= 18, "{device:?}");
        }
    }
}
