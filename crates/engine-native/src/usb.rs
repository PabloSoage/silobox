//! The devices of USB of a container in Android, which only lets the application see them: the files
//! that programs look for, for `silobox-guest` to put in their places. It asks the application for
//! what they open.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use silobox_common::UsbDevice;

/// Where they are, beside what the container changes, and what they are inside.
const PLACES: [(char, &str, &str); 2] = [
    ('u', "dev/bus/usb", "usb/dev"),
    ('w', "sys/bus/usb/devices", "usb/sys"),
];

/// The places of a container that has them, and nothing for the others.
pub fn places(own: &Path) -> impl Iterator<Item = (char, &'static str, PathBuf)> {
    let all = PLACES.map(|(how, inside, name)| (how, inside, own.join(name)));
    all.into_iter().filter(|(.., folder)| folder.is_dir())
}

/// Has these, and no others.
pub fn put(own: &Path, all: &[UsbDevice]) -> io::Result<()> {
    let [devices, about] = PLACES.map(|(.., name)| own.join(name));
    let mut names = Vec::new();
    for device in all {
        let place = device.place();
        let file = format!("{:03}/{:03}", device.bus, device.address);
        // As Linux numbers them.
        let numbers = (
            189,
            (u32::from(device.bus) - 1) * 128 + u32::from(device.address) - 1,
        );
        let folder = about.join(&place);
        names.push(place.clone());
        write(&folder, &device.facts(numbers))?;
        fs::write(folder.join("descriptors"), &device.descriptors)?;
        for interface in device.interfaces() {
            let name = format!("{place}:{}.{}", device.configuration, interface[2]);
            write(&about.join(&name), &device.interface_facts(interface))?;
            names.push(name);
        }
        // Whoever finds it can go for it.
        let file = devices.join(file);
        fs::create_dir_all(file.parent().unwrap_or(&devices))?;
        fs::write(&file, "")?;
        // For `silobox-guest`: its owner, its kind and its numbers.
        let number = (numbers.0 << 8) | (numbers.1 & 0xff) | ((numbers.1 & !0xff) << 12);
        let tag = [0, 0, libc::S_IFCHR | 0o666, number].map(u32::to_ne_bytes);
        let flags = rustix::fs::XattrFlags::empty();
        rustix::fs::setxattr(&file, silobox_common::TAG, tag.as_flattened(), flags)?;
    }
    let is_known = |file: &str| {
        let mut known = all.iter();
        known.any(|d| file == format!("{:03}/{:03}", d.bus, d.address))
    };
    for bus in fs::read_dir(&devices)?.flatten() {
        for one in fs::read_dir(bus.path())?.flatten() {
            let path = one.path();
            let file = path.strip_prefix(&devices).unwrap_or(&path);
            if !is_known(&file.to_string_lossy()) {
                fs::remove_file(path)?;
            }
        }
    }
    for old in fs::read_dir(&about)?.flatten() {
        if !names.iter().any(|n| old.file_name() == n.as_str()) {
            fs::remove_dir_all(old.path())?;
        }
    }
    Ok(())
}

/// The same for a container that starts, which may have been here before.
pub fn start(own: &Path, all: &[UsbDevice]) -> io::Result<()> {
    clear(own)?;
    for (.., name) in PLACES {
        fs::create_dir_all(own.join(name))?;
    }
    put(own, all)
}

/// Leaves a container without them.
pub fn clear(own: &Path) -> io::Result<()> {
    match fs::remove_dir_all(own.join("usb")) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn write(folder: &Path, facts: &[(&str, String)]) -> io::Result<()> {
    fs::create_dir_all(folder)?;
    for (name, text) in facts {
        fs::write(folder.join(name), format!("{text}\n"))?;
    }
    let link = folder.join("subsystem");
    match std::os::unix::fs::symlink("/sys/bus/usb", link) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_are_only_those_that_there_are() {
        let own = std::env::temp_dir().join(format!("silobox-usb-{}", std::process::id()));
        assert_eq!(places(&own).count(), 0);
        let mut descriptors = vec![18, 1, 0, 2, 0, 0, 0, 64, 9, 0x12, 1, 0, 0, 1, 1, 2, 3, 1];
        descriptors.extend([9, 2, 18, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 0, 255, 0, 0, 0]);
        let device = |address| UsbDevice {
            bus: 1,
            address,
            ports: vec![address],
            descriptors: descriptors.clone(),
            configuration: 1,
            ..UsbDevice::default()
        };
        start(&own, &[device(2), device(3)]).unwrap();
        assert_eq!(places(&own).count(), 2);
        put(&own, &[device(3)]).unwrap();
        let has = |name: &str| own.join("usb").join(name).exists();
        assert!(has("dev/001/003") && has("sys/1-3/descriptors") && has("sys/1-3:1.0/uevent"));
        assert!(!has("dev/001/002") && !has("sys/1-2") && !has("sys/1-2:1.0"));
        let kind = fs::read_to_string(own.join("usb/sys/1-3/idVendor")).unwrap();
        assert_eq!(kind, "1209\n");
        clear(&own).unwrap();
        assert_eq!(places(&own).count(), 0);
        let _ = fs::remove_dir_all(own);
    }
}
