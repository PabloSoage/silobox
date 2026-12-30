//! Small wrappers over Win32 shared by the other modules.

use crate::types::Error;
use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NOT_ALL_ASSIGNED, GetLastError, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, LUID, LocalFree, SetHandleInformation,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, IsWellKnownSid, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
    OWNER_SECURITY_INFORMATION, SE_PRIVILEGE_ENABLED, SECURITY_ATTRIBUTES, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES, TOKEN_QUERY, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::PWSTR;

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
/// An existing directory is left as it is, but it has to be theirs: anybody can make one in
/// `%ProgramData%` before silobox does, and would go on being its owner.
pub fn create_private_dir(path: &Path) -> Result<(), Error> {
    if std::fs::symlink_metadata(path).is_err() {
        create_dir_with(path, "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")?;
    }
    if is_of_administrators(path)? {
        return Ok(());
    }
    Err(Error::Windows {
        call: format!("open {}", path.display()),
        source: io::Error::other(
            "somebody who is not an administrator made it, and could change what is in it; \
             delete it if it is not yours",
        ),
    })
}

/// Whether a directory, and not a link to one, belongs to the administrators or to the system.
fn is_of_administrators(path: &Path) -> Result<bool, Error> {
    let failed = || last_error(format!("open {}", path.display()));
    // SAFETY: the path is NUL-terminated, and the other pointers may be null.
    let handle = unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(failed());
    }
    // SAFETY: just opened, and nobody else has it.
    let file = unsafe { File::from_raw_handle(handle) };
    let about = file.metadata()?;
    if !about.is_dir() || about.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Ok(false);
    }
    let (mut owner, mut descriptor) = (null_mut(), null_mut());
    // SAFETY: the handle is open, and the pointers for what is not asked for may be null.
    let code = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32).into());
    }
    let known = [WinBuiltinAdministratorsSid, WinLocalSystemSid];
    // SAFETY: the owner is in the descriptor, which is freed once, after it is looked at.
    unsafe {
        let is_theirs = known.iter().any(|k| IsWellKnownSid(owner, *k) != 0);
        LocalFree(descriptor);
        Ok(is_theirs)
    }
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

/// Creates a directory that who carries the connections of a container can read there.
pub fn create_carrier_dir(path: &Path) -> Result<(), Error> {
    let who = crate::lead::CARRIER_ID;
    create_dir_with(
        path,
        &format!("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{who})"),
    )
}

pub(crate) fn create_dir_with(path: &Path, permissions: &str) -> Result<(), Error> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_is_of_administrators_is_trusted() {
        let data = std::env::var_os("ProgramData").unwrap();
        assert!(is_of_administrators(Path::new(&data)).unwrap());
        // It is a link to that one, and it is of the system too.
        let link = Path::new(&std::env::var_os("ALLUSERSPROFILE").unwrap())
            .ancestors()
            .nth(1)
            .unwrap()
            .join(r"Users\All Users");
        assert!(!is_of_administrators(&link).unwrap());
        assert!(!is_of_administrators(&std::env::current_exe().unwrap()).unwrap());
    }
}
