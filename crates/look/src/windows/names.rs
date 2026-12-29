//! The names that people know, for those of the kernel.

use std::collections::HashMap;

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_ALLCLASSES, DIGCF_PRESENT, SP_DEVINFO_DATA, SPDRP_DEVICEDESC, SPDRP_FRIENDLYNAME,
    SPDRP_PHYSICAL_DEVICE_OBJECT_NAME, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo,
    SetupDiGetClassDevsW, SetupDiGetDeviceRegistryPropertyW,
};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Texts that come one after another.
fn texts(all: &[u16]) -> Vec<String> {
    let all = all.split(|unit| *unit == 0).take_while(|t| !t.is_empty());
    all.map(String::from_utf16_lossy).collect()
}

fn dos_device(name: Option<&str>) -> Vec<String> {
    let name = name.map(wide);
    let name = name.as_ref().map_or(std::ptr::null(), |n| n.as_ptr());
    let mut room = vec![0_u16; 1 << 16];
    // SAFETY: the name ends in zero or is null, and there is so much room.
    let size = unsafe { QueryDosDeviceW(name, room.as_mut_ptr(), room.len() as u32) };
    texts(&room[..size as usize])
}

/// What things of this computer are called.
pub struct Names {
    /// The device of each drive, in small letters and without the last `\`, and its letter.
    drives: Vec<(String, String)>,
    /// The other devices, in small letters, and what they are.
    devices: HashMap<String, String>,
    /// Who the user of silobox is, as the registry knows it.
    user: String,
}

impl Names {
    pub fn read() -> Self {
        let mut drives = Vec::new();
        let mut devices = present();
        for name in dos_device(None) {
            let is_drive =
                matches!(name.as_bytes(), [letter, b':'] if letter.is_ascii_alphabetic());
            let is_port = name.starts_with("COM") || name.starts_with("LPT");
            if !is_drive && !is_port && !name.starts_with("PhysicalDrive") {
                continue;
            }
            let Some(device) = dos_device(Some(&name)).into_iter().next() else {
                continue;
            };
            if is_drive {
                drives.push((device.to_lowercase(), name));
            } else {
                let known = devices.remove(&device.to_lowercase());
                let text = match known {
                    Some(known) if !known.contains(&name) => format!("{name} ({known})"),
                    Some(known) => known,
                    None => name,
                };
                devices.insert(device.to_lowercase(), text);
            }
        }
        Self {
            drives,
            devices,
            user: super::registry::user(),
        }
    }

    /// The path that people write, for one of the kernel.
    pub fn file(&self, path: &str) -> String {
        let small = path.to_lowercase();
        for (device, letter) in &self.drives {
            if small.starts_with(device.as_str())
                && let Some(rest) = path.get(device.len()..)
                && rest.starts_with('\\')
            {
                return format!("{letter}{rest}");
            }
        }
        match small.strip_prefix(r"\device\mup\") {
            Some(_) => format!(r"\\{}", &path[r"\Device\Mup\".len()..]),
            None => path.strip_prefix(r"\??\").unwrap_or(path).to_owned(),
        }
    }

    /// The drive that is a whole device, if it is one.
    pub fn drive(&self, device: &str) -> Option<&str> {
        let device = device.trim_end_matches('\\').to_lowercase();
        let found = self.drives.iter().find(|(one, _)| *one == device);
        found.map(|(_, letter)| letter.as_str())
    }

    /// What a device is.
    pub fn device(&self, path: &str) -> Option<&str> {
        let small = path.to_lowercase();
        // After its own name there may be which part of it.
        let end = small
            .get(8..)
            .and_then(|rest| rest.find('\\'))
            .map(|at| at + 8);
        let whole = self.devices.get(&small);
        let known = whole.or_else(|| self.devices.get(&small[..end?]));
        known.map(String::as_str)
    }

    /// A key of the registry as its editor writes it.
    pub fn key(&self, path: &str) -> String {
        let small = path.to_lowercase();
        let after = |start: &str| {
            let rest = small.strip_prefix(start)?;
            (rest.is_empty() || rest.starts_with(['\\', '_'])).then(|| &path[start.len()..])
        };
        if !self.user.is_empty()
            && let Some(rest) = after(&format!(r"\registry\user\{}", self.user.to_lowercase()))
        {
            return match rest.strip_prefix("_Classes") {
                Some(rest) => format!(r"HKEY_CURRENT_USER\Software\Classes{rest}"),
                None => format!("HKEY_CURRENT_USER{rest}"),
            };
        }
        if let Some(rest) = after(r"\registry\user") {
            return format!("HKEY_USERS{rest}");
        }
        match after(r"\registry\machine") {
            Some(rest) => format!("HKEY_LOCAL_MACHINE{rest}"),
            None => path.to_owned(),
        }
    }
}

/// The devices that are plugged, by their name in the kernel.
fn present() -> HashMap<String, String> {
    let mut out = HashMap::new();
    // SAFETY: with these flags the pointers may be null.
    let all = unsafe {
        SetupDiGetClassDevsW(
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            DIGCF_ALLCLASSES | DIGCF_PRESENT,
        )
    };
    if all == -1 {
        return out;
    }
    let text = |one: &SP_DEVINFO_DATA, what| {
        let mut room = [0_u16; 512];
        let (mut kind, mut size) = (0, 0);
        // SAFETY: the list and the device are good, and there is so much room.
        let done = unsafe {
            SetupDiGetDeviceRegistryPropertyW(
                all,
                one,
                what,
                &mut kind,
                room.as_mut_ptr().cast(),
                size_of_val(&room) as u32,
                &mut size,
            )
        };
        (done != 0)
            .then(|| texts(&room).into_iter().next())
            .flatten()
    };
    for at in 0.. {
        let mut one = SP_DEVINFO_DATA {
            cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: the list is open, and there is where to write.
        if unsafe { SetupDiEnumDeviceInfo(all, at, &mut one) } == 0 {
            break;
        }
        if let Some(name) = text(&one, SPDRP_PHYSICAL_DEVICE_OBJECT_NAME)
            && let Some(what) =
                text(&one, SPDRP_FRIENDLYNAME).or_else(|| text(&one, SPDRP_DEVICEDESC))
        {
            out.insert(name.to_lowercase(), what);
        }
    }
    // SAFETY: opened above.
    unsafe { SetupDiDestroyDeviceInfoList(all) };
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_those_that_people_know() {
        let names = Names {
            drives: vec![(r"\device\harddiskvolume3".into(), "C:".into())],
            devices: [(r"\device\0000004b".to_owned(), "Some key".to_owned())].into(),
            user: "S-1-5-21-7-1001".into(),
        };
        assert_eq!(names.file(r"\Device\HarddiskVolume3\a\b"), r"C:\a\b");
        // Another one that starts in the same way.
        assert_eq!(
            names.file(r"\Device\HarddiskVolume31\a"),
            r"\Device\HarddiskVolume31\a"
        );
        assert_eq!(names.file(r"\Device\Mup\nas\data"), r"\\nas\data");
        assert_eq!(names.drive(r"\Device\HarddiskVolume3\"), Some("C:"));
        assert_eq!(names.device(r"\Device\0000004B\{4d1e}"), Some("Some key"));
        assert_eq!(names.device(r"\Device\0000004c"), None);
        assert_eq!(
            names.key(r"\REGISTRY\USER\S-1-5-21-7-1001\Software"),
            r"HKEY_CURRENT_USER\Software"
        );
        let classes = r"\REGISTRY\USER\S-1-5-21-7-1001_Classes\.txt";
        assert_eq!(
            names.key(classes),
            r"HKEY_CURRENT_USER\Software\Classes\.txt"
        );
        assert_eq!(
            names.key(r"\REGISTRY\MACHINE\SYSTEM"),
            r"HKEY_LOCAL_MACHINE\SYSTEM"
        );
    }

    #[test]
    fn this_computer_has_a_drive() {
        let names = Names::read();
        assert!(names.drives.iter().any(|(_, letter)| letter == "C:"));
        assert!(!names.devices.is_empty() && names.user.starts_with("S-1-"));
    }
}
