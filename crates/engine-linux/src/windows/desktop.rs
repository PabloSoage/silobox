//! The desktop, that the drivers of graphics cards want even if they draw nothing in it.
//!
//! Windows lets application containers use the one of the screen. A session without it, as one of
//! SSH or of a service, has another that they cannot open, and then `user32.dll` does not load.

use std::io::Error;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_WINDOW_OBJECT,
    SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PSID};
use windows_sys::Win32::System::StationsAndDesktops::{
    GetProcessWindowStation, GetThreadDesktop, GetUserObjectInformationW, UOI_FLAGS,
    USEROBJECTFLAGS,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;

/// What Windows gives to application containers in those of the screen, but changing the rights.
const STATION: u32 = 0x2_0327;
const DESKTOP: u32 = 0x2_01ff;
/// `WSF_VISIBLE`: it has a screen.
const VISIBLE: u32 = 1;

/// Lets `who`, all the application containers, use the desktop of this session if it has no screen.
/// It lasts as long as the session.
pub fn share(who: PSID) -> Result<(), String> {
    let mut about = USEROBJECTFLAGS::default();
    // SAFETY: neither of them has to be closed, and the structure is the one of what is asked.
    let (station, desktop, known) = unsafe {
        let station = GetProcessWindowStation();
        let size = size_of_val(&about) as u32;
        let out = (&raw mut about).cast();
        let known = GetUserObjectInformationW(station, UOI_FLAGS, out, size, null_mut());
        (station, GetThreadDesktop(GetCurrentThreadId()), known)
    };
    if known == 0 || about.dwFlags & VISIBLE != 0 {
        return Ok(());
    }
    grant(station, who, STATION)?;
    grant(desktop, who, DESKTOP)
}

fn grant(what: HANDLE, who: PSID, access: u32) -> Result<(), String> {
    let failed = |error: u32| {
        let error = Error::from_raw_os_error(error as i32);
        Err(format!(
            "the desktop of this session cannot be shared: {error}"
        ))
    };
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: access,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: 0,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: who.cast(),
        },
    };
    let (mut old, mut new, mut descriptor) = (null_mut(), null_mut(), null_mut());
    let kind = (SE_WINDOW_OBJECT, DACL_SECURITY_INFORMATION);
    // SAFETY: the pointers can be written, the identifier is valid, the old list is a part of the
    // descriptor, and both are freed once, after they are used.
    unsafe {
        let read = GetSecurityInfo(
            what,
            kind.0,
            kind.1,
            null_mut(),
            null_mut(),
            &mut old,
            null_mut(),
            &mut descriptor,
        );
        if read != 0 {
            return failed(read);
        }
        let mut error = SetEntriesInAclW(1, &entry, old, &mut new);
        if error == 0 {
            error = SetSecurityInfo(what, kind.0, kind.1, null_mut(), null_mut(), new, null());
            LocalFree(new.cast());
        }
        LocalFree(descriptor);
        if error == 0 { Ok(()) } else { failed(error) }
    }
}
