//! The keychain of the user: macOS ciphers it, and asks before another program gets one of them.

use std::ffi::{c_char, c_void};
use std::io;
use std::ptr::{null, null_mut};

use super::Credentials;

/// How the keychain calls all of them. The account of each is its registry.
const SERVICE: &str = "silobox";
/// `errSecItemNotFound`
const MISSING: i32 = -25300;
/// `errSecInteractionNotAllowed`
const LOCKED: i32 = -25308;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecKeychainFindGenericPassword(
        chains: *const c_void,
        service_size: u32,
        service: *const c_char,
        account_size: u32,
        account: *const c_char,
        size: *mut u32,
        data: *mut *mut c_void,
        item: *mut *const c_void,
    ) -> i32;
    fn SecKeychainAddGenericPassword(
        chain: *const c_void,
        service_size: u32,
        service: *const c_char,
        account_size: u32,
        account: *const c_char,
        size: u32,
        data: *const c_void,
        item: *mut *const c_void,
    ) -> i32;
    fn SecKeychainItemFreeContent(attributes: *const c_void, data: *mut c_void) -> i32;
    fn SecKeychainItemDelete(item: *const c_void) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(thing: *const c_void);
}

fn check(result: i32) -> io::Result<bool> {
    match result {
        0 => Ok(true),
        MISSING => Ok(false),
        LOCKED => Err(io::Error::other(
            "the keychain is locked, and here it cannot ask: `security unlock-keychain` opens it",
        )),
        other => Err(io::Error::other(format!("the keychain says {other}"))),
    }
}

/// The text kept for a registry, if there is one.
fn text(registry: &str) -> io::Result<Option<Vec<u8>>> {
    let (mut size, mut data) = (0, null_mut());
    // SAFETY: the texts have the sizes told, and there is room for the answers.
    let result = unsafe {
        SecKeychainFindGenericPassword(
            null(),
            SERVICE.len() as u32,
            SERVICE.as_ptr().cast(),
            registry.len() as u32,
            registry.as_ptr().cast(),
            &mut size,
            &mut data,
            null_mut(),
        )
    };
    if !check(result)? {
        return Ok(None);
    }
    if data.is_null() {
        return Ok(Some(Vec::new()));
    }
    // SAFETY: macOS has just given that many bytes, which are copied before it takes them back.
    unsafe {
        let text = std::slice::from_raw_parts(data.cast::<u8>(), size as usize).to_vec();
        SecKeychainItemFreeContent(null(), data);
        Ok(Some(text))
    }
}

impl Credentials {
    /// Keeps them for `registry`, in the place of others.
    pub fn save(&self, registry: &str) -> io::Result<()> {
        Self::forget(registry)?;
        let text = serde_json::to_vec(self)?;
        // SAFETY: as in `text`. It copies what it is given.
        check(unsafe {
            SecKeychainAddGenericPassword(
                null(),
                SERVICE.len() as u32,
                SERVICE.as_ptr().cast(),
                registry.len() as u32,
                registry.as_ptr().cast(),
                text.len() as u32,
                text.as_ptr().cast(),
                null_mut(),
            )
        })?;
        Ok(())
    }

    /// Those kept for `registry`.
    pub fn load(registry: &str) -> io::Result<Option<Self>> {
        let text = text(registry)?;
        Ok(text.map(|t| serde_json::from_slice(&t)).transpose()?)
    }

    /// Forgets those of `registry`. Tells whether there were any.
    pub fn forget(registry: &str) -> io::Result<bool> {
        let mut item = null();
        // SAFETY: as in `text`. The item is given back once.
        unsafe {
            let found = SecKeychainFindGenericPassword(
                null(),
                SERVICE.len() as u32,
                SERVICE.as_ptr().cast(),
                registry.len() as u32,
                registry.as_ptr().cast(),
                null_mut(),
                null_mut(),
                &mut item,
            );
            if !check(found)? {
                return Ok(false);
            }
            let gone = SecKeychainItemDelete(item);
            CFRelease(item);
            check(gone)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_come_back() {
        let registry = format!("test-{}.invalid", std::process::id());
        assert!(Credentials::load(&registry).unwrap().is_none());
        for password in ["one", "contrase\u{f1}a"] {
            let kept = Credentials {
                user: "ana".into(),
                password: password.into(),
            };
            kept.save(&registry).unwrap();
            assert!(Credentials::load(&registry).unwrap() == Some(kept));
        }
        assert!(Credentials::forget(&registry).unwrap());
        assert!(!Credentials::forget(&registry).unwrap());
    }
}
