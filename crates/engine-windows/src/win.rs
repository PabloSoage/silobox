//! Small wrappers over Win32 shared by the other modules.

use std::ffi::{OsStr, c_void};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NOT_ALL_ASSIGNED, GetLastError, HANDLE, HANDLE_FLAG_INHERIT, LUID,
    LocalFree, SetHandleInformation,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    SECURITY_ATTRIBUTES, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::PWSTR;

/// What can go wrong running a container.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A Windows call failed.
    #[error("{call}: {source}")]
    Windows {
        /// The call, with what it was about.
        call: String,
        /// The error Windows gave.
        source: io::Error,
    },
    /// The Host Compute Service refused, and said why.
    #[error("{call}: {source}\n{details}")]
    Compute {
        /// The call.
        call: &'static str,
        /// Its error code.
        source: io::Error,
        /// The JSON document that came with it.
        details: String,
    },
    /// A layer is damaged, or tries something it must not.
    #[error("invalid layer: {0}")]
    Layer(String),
    /// The service answered something silobox does not understand.
    #[error("unexpected answer from the Host Compute Service: {0}")]
    Answer(String),
    /// There is no graphics card with this number, of so many.
    #[error("there is no graphics card {0}: this computer has {1}, numbered from 0")]
    NoCard(u32, usize),
    /// Reading or writing files failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

pub(crate) fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

/// The path in the form that has no length limit. `path` must be absolute.
pub(crate) fn verbatim(path: &Path) -> PathBuf {
    let text = path.as_os_str();
    if text.as_encoded_bytes().starts_with(br"\\?\") {
        path.into()
    } else {
        let mut long = std::ffi::OsString::from(r"\\?\");
        long.push(text);
        long.into()
    }
}

/// The last Win32 error, attached to the call that caused it.
pub(crate) fn last_error(call: impl Into<String>) -> Error {
    Error::Windows {
        call: call.into(),
        source: io::Error::last_os_error(),
    }
}

/// Turns an HRESULT into a result.
pub(crate) fn check(call: impl Into<String>, code: i32) -> Result<(), Error> {
    if code < 0 {
        Err(Error::Windows {
            call: call.into(),
            source: io::Error::from_raw_os_error(code),
        })
    } else {
        Ok(())
    }
}

/// Copies a string allocated with `LocalAlloc` and frees it.
///
/// # Safety
/// `text` is null, or a NUL-terminated string from `LocalAlloc` that nobody else frees.
pub(crate) unsafe fn take_local_string(text: PWSTR) -> String {
    if text.is_null() {
        return String::new();
    }
    let mut length = 0;
    // SAFETY: the caller guarantees a terminator, so every read up to it is in bounds.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: `length` units were just read from it.
    let copy = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
    // SAFETY: the caller hands over ownership.
    unsafe { LocalFree(text.cast::<c_void>()) };
    copy
}

/// Turns on the privileges needed to write files with their original owner and permissions.
/// An administrator has them, switched off.
pub fn enable_layer_privileges() -> Result<(), Error> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the pseudo-handle of this process needs no closing, and `token` is writable.
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };
    if opened == 0 {
        return Err(last_error("OpenProcessToken"));
    }
    let mut result = Ok(());
    for name in [
        "SeBackupPrivilege",
        "SeRestorePrivilege",
        "SeSecurityPrivilege",
    ] {
        let mut luid = LUID::default();
        // SAFETY: the name is NUL-terminated and `luid` is writable.
        if unsafe { LookupPrivilegeValueW(null(), wide(name).as_ptr(), &mut luid) } == 0 {
            result = Err(last_error(name));
            break;
        }
        let wanted = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: `token` is open with the right to adjust, and `wanted` outlives the call.
        let ok = unsafe { AdjustTokenPrivileges(token, 0, &wanted, 0, null_mut(), null_mut()) };
        // The call succeeds even when it grants nothing; the last error tells.
        // SAFETY: takes no arguments.
        if ok == 0 || unsafe { GetLastError() } == ERROR_NOT_ALL_ASSIGNED {
            result = Err(last_error(format!("{name} (run as administrator)")));
            break;
        }
    }
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(token) };
    result
}

/// Creates a directory only administrators and the system can enter. What it will hold is
/// trusted by an administrator later, so other users must not be able to plant files in it.
/// An existing directory is left as it is.
pub fn create_private_dir(path: &Path) -> Result<(), Error> {
    create_dir_with(path, "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
}

/// Creates a directory for the data of containers, which their two standard users can also
/// change. An existing directory is left as it is.
pub fn create_volume_dir(path: &Path) -> Result<(), Error> {
    // The two last ones are ContainerAdministrator and ContainerUser. 0x1301bf is "modify".
    create_dir_with(
        path,
        "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)\
         (A;OICI;FA;;;S-1-5-93-2-1)(A;OICI;0x1301bf;;;S-1-5-93-2-2)",
    )
}

fn create_dir_with(path: &Path, permissions: &str) -> Result<(), Error> {
    if path.is_dir() {
        return Ok(());
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 0,
    };
    // SAFETY: the text is NUL-terminated and the descriptor pointer is writable.
    let parsed = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(permissions).as_ptr(),
            SDDL_REVISION_1,
            &mut attributes.lpSecurityDescriptor,
            null_mut(),
        )
    };
    if parsed == 0 {
        return Err(last_error("security descriptor"));
    }
    // SAFETY: the path is NUL-terminated and the descriptor is the one just parsed.
    let made = unsafe { CreateDirectoryW(wide(path).as_ptr(), &attributes) };
    let error = last_error(format!("create {}", path.display()));
    // SAFETY: allocated by the conversion above, freed once.
    unsafe { LocalFree(attributes.lpSecurityDescriptor) };
    if made == 0 { Err(error) } else { Ok(()) }
}

/// Keeps the input and output of this process from the ones it starts. Otherwise whoever reads
/// our output would wait for them to end too.
pub fn keep_console_private() {
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: an invalid or missing handle only makes the second call fail, and then there
        // is nothing to pass on.
        unsafe { SetHandleInformation(GetStdHandle(which), HANDLE_FLAG_INHERIT, 0) };
    }
}
