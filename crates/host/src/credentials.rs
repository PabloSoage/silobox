//! Names and passwords for registries, kept by the Credential Manager of Windows for the user
//! who runs silobox.

use std::io::{self, BufRead, IsTerminal, Write};
use std::ptr::{NonNull, null_mut};

use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};
use windows_sys::Win32::System::Console::{
    ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
};

/// A name and its password.
#[derive(Clone, PartialEq)]
pub struct Credentials {
    /// The name.
    pub user: String,
    /// The password, or a token used as one.
    pub password: String,
}

fn target(registry: &str) -> Vec<u16> {
    wide(&format!("silobox:{registry}"))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

impl Credentials {
    /// Keeps them for `registry`, in the place of others.
    pub fn save(&self, registry: &str) -> io::Result<()> {
        let mut target = target(registry);
        let mut user = wide(&self.user);
        let mut password = self.password.clone().into_bytes();
        let credential = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_mut_ptr(),
            Comment: null_mut(),
            LastWritten: Default::default(),
            CredentialBlobSize: password.len() as u32,
            CredentialBlob: password.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: null_mut(),
            TargetAlias: null_mut(),
            UserName: user.as_mut_ptr(),
        };
        // SAFETY: the texts are NUL-terminated and, with the password, outlive the call.
        if unsafe { CredWriteW(&credential, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Those kept for `registry`.
    pub fn load(registry: &str) -> io::Result<Option<Self>> {
        // For Windows it is as any pointer, and here it cannot be used without looking at it.
        let mut found: Option<NonNull<CREDENTIALW>> = None;
        let to = (&raw mut found).cast();
        // SAFETY: the name is NUL-terminated and `found` writable.
        if unsafe { CredReadW(target(registry).as_ptr(), CRED_TYPE_GENERIC, 0, to) } == 0 {
            let error = io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(code) if code == ERROR_NOT_FOUND as i32 => Ok(None),
                _ => Err(error),
            };
        }
        let Some(found) = found else {
            return Ok(None);
        };
        // SAFETY: Windows returned a valid credential, whose name may be null and whose password
        // has the size it says. Both are copied before it is freed, once.
        let (user, password) = unsafe {
            let credential = found.as_ref();
            let (at, size) = (credential.CredentialBlob, credential.CredentialBlobSize);
            let password = match at.is_null() {
                true => Vec::new(),
                false => std::slice::from_raw_parts(at, size as usize).to_vec(),
            };
            let mut user = Vec::new();
            let mut next = credential.UserName.cast_const();
            while !next.is_null() && *next != 0 {
                user.push(*next);
                next = next.add(1);
            }
            CredFree(found.as_ptr().cast());
            (user, password)
        };
        Ok(Some(Self {
            user: String::from_utf16_lossy(&user),
            password: String::from_utf8(password)
                .map_err(|_| io::Error::other("the password kept is not text"))?,
        }))
    }

    /// Forgets those of `registry`. Tells whether there were any.
    pub fn forget(registry: &str) -> io::Result<bool> {
        // SAFETY: the name is NUL-terminated.
        if unsafe { CredDeleteW(target(registry).as_ptr(), CRED_TYPE_GENERIC, 0) } != 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(code) if code == ERROR_NOT_FOUND as i32 => Ok(false),
            _ => Err(error),
        }
    }
}

/// Reads a line from the input. On a terminal, asks for it with `question`, and does not show
/// what is typed if it is `secret`.
pub fn ask(question: &str, secret: bool) -> io::Result<String> {
    let input = io::stdin();
    let terminal = input.is_terminal();
    if terminal {
        eprint!("{question}: ");
        io::stderr().flush()?;
    }
    let mut mode = 0;
    // SAFETY: looks up a handle and reads a number from it; it fails if it is not a console.
    let hidden = terminal
        && secret
        && unsafe {
            let console = GetStdHandle(STD_INPUT_HANDLE);
            GetConsoleMode(console, &mut mode) != 0
                && SetConsoleMode(console, mode & !ENABLE_ECHO_INPUT) != 0
        };
    if terminal && secret && !hidden {
        return Err(io::Error::other("the terminal would show the password"));
    }
    let mut line = String::new();
    let read = input.lock().read_line(&mut line);
    if hidden {
        // SAFETY: puts back the mode read above.
        unsafe { SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), mode) };
        eprintln!();
    }
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_come_back() {
        let registry = format!("test-{}.invalid", std::process::id());
        assert!(Credentials::load(&registry).unwrap().is_none());
        let kept = Credentials {
            user: "ana".into(),
            password: "contraseña".into(),
        };
        kept.save(&registry).unwrap();
        let back = Credentials::load(&registry).unwrap();
        assert!(Credentials::forget(&registry).unwrap());
        assert!(back.is_some_and(|b| b == kept));
        assert!(!Credentials::forget(&registry).unwrap());
    }
}
