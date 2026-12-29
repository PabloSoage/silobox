//! Reads the registry of Windows. Nothing is ever written.

use std::ptr::{null, null_mut};

use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, REG_DWORD, REG_EXPAND_SZ,
    REG_MULTI_SZ, REG_QWORD, REG_SZ, RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// A key that is open.
pub struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: opened below, and nobody else has it.
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// Opens one, as the editor of the registry writes its path.
    pub fn open(path: &str) -> Option<Self> {
        let (root, rest) = path.split_once('\\').unwrap_or((path, ""));
        let root = match root {
            "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
            "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
            "HKEY_USERS" => HKEY_USERS,
            _ => return None,
        };
        let mut key = null_mut();
        // SAFETY: the path ends in zero, and there is where to write.
        let code = unsafe { RegOpenKeyExW(root, wide(rest).as_ptr(), 0, KEY_READ, &mut key) };
        (code == 0).then_some(Self(key))
    }

    /// The names of the keys in it.
    pub fn keys(&self) -> Vec<String> {
        let mut all = Vec::new();
        for at in 0.. {
            let mut name = [0_u16; 256];
            let mut size = name.len() as u32;
            // SAFETY: the key is open, and there is so much room.
            let code = unsafe {
                RegEnumKeyExW(
                    self.0,
                    at,
                    name.as_mut_ptr(),
                    &mut size,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if code != 0 {
                break;
            }
            all.push(String::from_utf16_lossy(&name[..size as usize]));
        }
        all
    }

    /// Its values, as text.
    pub fn values(&self) -> Vec<(String, String)> {
        const MOST: usize = 1 << 16;
        let mut all = Vec::new();
        let (mut name, mut data) = (vec![0_u16; 16_384], vec![0_u8; MOST]);
        for at in 0.. {
            let (mut long, mut size, mut kind) = (name.len() as u32, data.len() as u32, 0);
            // SAFETY: the key is open, and there is so much room in both.
            let code = unsafe {
                RegEnumValueW(
                    self.0,
                    at,
                    name.as_mut_ptr(),
                    &mut long,
                    null(),
                    &mut kind,
                    data.as_mut_ptr(),
                    &mut size,
                )
            };
            // One that is too big, which has nothing that a person reads.
            const MORE: u32 = 234;
            let bytes = match code {
                0 => &data[..size as usize],
                MORE => &[],
                _ => break,
            };
            let name = String::from_utf16_lossy(&name[..long as usize]);
            all.push((name, text(kind, bytes)));
        }
        all
    }

    /// One of them.
    pub fn value(&self, name: &str) -> Option<String> {
        let all = self.values();
        let found = all.into_iter().find(|(n, _)| n.eq_ignore_ascii_case(name));
        found.map(|(_, value)| value)
    }
}

/// What a value has, for a person.
fn text(kind: u32, bytes: &[u8]) -> String {
    match kind {
        REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ => {
            let units: Vec<_> = bytes
                .as_chunks()
                .0
                .iter()
                .map(|p| u16::from_le_bytes(*p))
                .collect();
            let all = units.split(|unit| *unit == 0).filter(|t| !t.is_empty());
            all.map(String::from_utf16_lossy)
                .collect::<Vec<_>>()
                .join(", ")
        }
        REG_DWORD | REG_QWORD => {
            let number = bytes
                .iter()
                .rev()
                .fold(0_u64, |all, b| all << 8 | u64::from(*b));
            number.to_string()
        }
        _ if bytes.is_empty() => String::new(),
        _ => {
            let start: Vec<_> = bytes.iter().take(16).map(|b| format!("{b:02x}")).collect();
            let more = if bytes.len() > 16 { " …" } else { "" };
            format!("{} bytes: {}{more}", bytes.len(), start.join(" "))
        }
    }
}

/// Who the user is, as the registry names those that are in.
pub fn user() -> String {
    // Its own processes know it best: the folder of the user is written with each of them.
    let own = std::env::var("USERPROFILE").unwrap_or_default();
    let list = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let all = Key::open(list).map(|key| key.keys()).unwrap_or_default();
    let is_own = |id: &String| {
        let folder = Key::open(&format!(r"{list}\{id}")).and_then(|k| k.value("ProfileImagePath"));
        folder.is_some_and(|folder| folder.eq_ignore_ascii_case(&own))
    };
    all.into_iter().find(is_own).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_read() {
        let key = Key::open(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        let key = key.unwrap();
        assert!(key.value("ProductName").unwrap().contains("Windows"));
        assert!(key.keys().iter().any(|name| name == "ProfileList"));
        assert_eq!(text(REG_DWORD, &[5, 1, 0, 0]), "261");
        assert!(Key::open(r"HKEY_LOCAL_MACHINE\nothing here").is_none());
    }
}
