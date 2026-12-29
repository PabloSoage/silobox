//! Starts a program that can change nothing of its container but what is made for it to write in.
//!
//! It runs in the container, before the program, which gets a token of low integrity: Windows does not
//! let it write in files, registry keys or processes that are not of that kind too, whoever its user
//! is. The token has no privileges left, nor what being an administrator gives. Its processes are in
//! a job that says how many they can be, and that they cannot leave.

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, GetSecurityDescriptorDacl, GetTokenInformation,
    LABEL_SECURITY_INFORMATION, LUA_TOKEN, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES,
    SetKernelObjectSecurity, SetTokenInformation, TOKEN_ALL_ACCESS, TOKEN_DEFAULT_DACL,
    TOKEN_MANDATORY_LABEL, TOKEN_OWNER, TOKEN_USER, TokenDefaultDacl, TokenIntegrityLevel,
    TokenOwner, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, WRITE_OWNER,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, GetCurrentProcess, OpenProcessToken, TerminateProcess,
};

use crate::start::{line_after, run};
use crate::types::Error;
use crate::win::{create_dir_with, last_error, wide};

/// Low integrity, and that of the programs of a user that is not an administrator.
const LOW: &str = "S-1-16-4096";
const MEDIUM: &str = "S-1-16-8192";
/// What says that a file is of low integrity, and what is made in it if it is a folder.
const LABEL: &str = "S:(ML;OICI;NW;;;LW)";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const IS_INTEGRITY: u32 = 0x20;
/// The job of all the programs of the container. One of low integrity can look at it, and no more.
const JOB: &str = r"Global\silobox-closed";

/// Something that Windows allocated with `LocalAlloc`.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: Windows gave it to whoever made this value.
        unsafe { LocalFree(self.0) };
    }
}

fn sid(text: &str) -> Result<Local, Error> {
    let mut sid = null_mut();
    // SAFETY: the text ends in NUL and the pointer is writable.
    if unsafe { ConvertStringSidToSidW(wide(text).as_ptr(), &mut sid) } == 0 {
        return Err(last_error(text));
    }
    Ok(Local(sid))
}

fn descriptor(text: &str) -> Result<Local, Error> {
    let mut descriptor = null_mut();
    // SAFETY: the text ends in NUL and the pointer is writable.
    let made = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(text).as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    };
    if made == 0 {
        return Err(last_error("security descriptor"));
    }
    Ok(Local(descriptor))
}

/// Makes the folder `temporary`, and lets programs of low integrity write in it and in `folders`, with
/// all that they have. It is for an administrator of the container, before its program starts. It is
/// done from inside for the links of a volume not to lead to the files of the computer.
pub fn open_to_closed(temporary: &Path, folders: &[&Path]) -> Result<(), Error> {
    let everybody = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)(A;OICI;0x1301bf;;;WD)";
    create_dir_with(temporary, everybody)?;
    let label = descriptor(LABEL)?;
    [temporary]
        .iter()
        .chain(folders)
        .try_for_each(|path| lower(path, &label))
}

fn lower(path: &Path, label: &Local) -> Result<(), Error> {
    let failed = || last_error(format!("open {}", path.display()));
    // SAFETY: the path ends in NUL, and the other pointers may be null.
    let handle = unsafe {
        CreateFileW(
            wide(path).as_ptr(),
            WRITE_OWNER | FILE_READ_ATTRIBUTES,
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
    if about.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        // Where it leads is not of the volume.
        return Ok(());
    }
    // SAFETY: the handle is open and the descriptor is valid.
    if unsafe { SetKernelObjectSecurity(handle, LABEL_SECURITY_INFORMATION, label.0) } == 0 {
        return Err(failed());
    }
    if about.is_dir() {
        for entry in std::fs::read_dir(path)? {
            lower(&entry?.path(), label)?;
        }
    }
    Ok(())
}

/// Runs what follows the word `after`, and a number that is how many processes there can be, in the
/// command line. Gives how it ended.
pub fn start_closed(after: &str) -> Result<u32, Error> {
    let line = line_after(after)?;
    let space = line.iter().position(|c| *c == u16::from(b' '));
    let space = space.ok_or_else(|| Error::Answer("nothing to start".into()))?;
    let most = String::from_utf16_lossy(&line[..space]).parse();
    let most = most.map_err(|_| Error::Answer("how many processes?".into()))?;
    let token = low_token()?;
    let all = job(Some(JOB), JOB_OBJECT_LIMIT_ACTIVE_PROCESS, most)?;
    // This one goes away with this process, and its programs with it.
    let own = job(None, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0)?;
    let command = line[space + 1..].to_vec();
    run(
        command,
        Some(token.as_raw_handle()),
        CREATE_SUSPENDED,
        |process| {
            for job in [&all, &own] {
                // SAFETY: the handles are open.
                if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process) } == 0 {
                    let error = last_error("AssignProcessToJobObject");
                    // SAFETY: as above. It has not run yet.
                    unsafe { TerminateProcess(process, 1) };
                    return Err(error);
                }
            }
            Ok(())
        },
    )
}

/// A copy of the token of this process with nothing that lets it change the container.
pub(crate) fn low_token() -> Result<OwnedHandle, Error> {
    token(DISABLE_MAX_PRIVILEGE, LOW)
}

/// The one that a user has who is not an administrator, or has not said yes to being so.
pub(crate) fn user_token() -> Result<OwnedHandle, Error> {
    token(LUA_TOKEN, MEDIUM)
}

/// A copy of the token of this process without the rights of an administrator.
fn token(flags: u32, integrity: &str) -> Result<OwnedHandle, Error> {
    let (mut own, mut token) = (null_mut(), null_mut());
    // SAFETY: the pseudo-handle of this process needs no closing, and the pointer is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut own) } == 0 {
        return Err(last_error("OpenProcessToken"));
    }
    // SAFETY: just opened, and nobody else has it.
    let own = unsafe { OwnedHandle::from_raw_handle(own) };
    let administrators = sid(ADMINISTRATORS)?;
    let deny = SID_AND_ATTRIBUTES {
        Sid: administrators.0,
        Attributes: 0,
    };
    // SAFETY: the token is open, the list has one entry, and the pointer is writable.
    let made = unsafe {
        CreateRestrictedToken(
            own.as_raw_handle(),
            flags,
            1,
            &deny,
            0,
            null(),
            0,
            null(),
            &mut token,
        )
    };
    if made == 0 {
        return Err(last_error("CreateRestrictedToken"));
    }
    // SAFETY: as above.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let set = |what, value: *const c_void, size: usize| {
        // SAFETY: each caller below gives the structure of its class.
        let set = unsafe { SetTokenInformation(token.as_raw_handle(), what, value, size as u32) };
        if set == 0 {
            return Err(last_error("SetTokenInformation"));
        }
        Ok(())
    };
    // What it makes is of its user, and not of the administrators that it is not among any more.
    let mut user = [0_u64; 16];
    let mut size = 0;
    // SAFETY: the buffer has that size, and more than any identifier needs.
    let told = unsafe {
        let size_of = size_of_val(&user) as u32;
        let buffer = user.as_mut_ptr().cast();
        GetTokenInformation(own.as_raw_handle(), TokenUser, buffer, size_of, &mut size)
    };
    if told == 0 {
        return Err(last_error("GetTokenInformation"));
    }
    // SAFETY: Windows has just written it there.
    let user = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let owner = TOKEN_OWNER { Owner: user };
    set(TokenOwner, (&raw const owner).cast(), size_of_val(&owner))?;
    let access = descriptor("D:(A;;GA;;;SY)(A;;GA;;;OW)(A;;GA;;;BA)")?;
    let (mut present, mut list, mut default) = (0, null_mut(), 0);
    // SAFETY: the descriptor is valid and outlives the list, which Windows copies.
    unsafe { GetSecurityDescriptorDacl(access.0, &mut present, &mut list, &mut default) };
    let list = TOKEN_DEFAULT_DACL { DefaultDacl: list };
    set(
        TokenDefaultDacl,
        (&raw const list).cast(),
        size_of_val(&list),
    )?;
    let low = sid(integrity)?;
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: low.0,
            Attributes: IS_INTEGRITY,
        },
    };
    set(
        TokenIntegrityLevel,
        (&raw const label).cast(),
        size_of_val(&label),
    )?;
    Ok(token)
}

/// A job with a limit. One with a name is shared by those who say it.
pub(crate) fn job(name: Option<&str>, limit: u32, most: u32) -> Result<OwnedHandle, Error> {
    // Any user that `exec` runs something as can put it there, but nobody of low integrity.
    let access = descriptor("D:(A;;GA;;;WD)S:(ML;;NW;;;ME)")?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: access.0,
        bInheritHandle: 0,
    };
    let name = name.map(wide);
    let name = name.as_ref().map_or(null(), |name| name.as_ptr());
    // SAFETY: the name ends in NUL or is null, and the attributes are live.
    let job: HANDLE = unsafe { CreateJobObjectW(&attributes, name) };
    if job.is_null() {
        return Err(last_error("CreateJobObject"));
    }
    // SAFETY: just made, and nobody else has it.
    let job = unsafe { OwnedHandle::from_raw_handle(job) };
    // SAFETY: plain numbers, for which zero is good.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = limit;
    limits.BasicLimitInformation.ActiveProcessLimit = most;
    // SAFETY: it is the structure of this class.
    let set = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        )
    };
    if set == 0 {
        return Err(last_error("SetInformationJobObject"));
    }
    Ok(job)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    /// What runs in the process that the test below starts.
    #[test]
    #[ignore = "started by the other test"]
    fn closed_one() {
        assert_eq!(start_closed("--").unwrap(), 0);
    }

    /// Without a container it has to hold the same.
    #[test]
    fn a_closed_program_only_writes_where_it_can() {
        let folder = std::env::temp_dir().join(format!("silobox-closed-{}", std::process::id()));
        let temporary = folder.join("open");
        std::fs::create_dir(&folder).unwrap();
        open_to_closed(&temporary, &[]).unwrap();
        std::fs::write(temporary.join("before"), "").unwrap();
        open_to_closed(&temporary, &[]).unwrap();
        let script = folder.join("t.cmd");
        std::fs::write(
            &script,
            "@cd /d \"%~dp0\"\r\n\
             @(echo x> open\\yes) 2>nul && echo made\r\n\
             @(echo x> open\\before) 2>nul && echo changed\r\n\
             @(echo x> no) 2>nul && echo WRITTEN\r\n\
             @(del t.cmd) 2>nul & if not exist t.cmd echo DELETED\r\n\
             @exit /b 0\r\n",
        )
        .unwrap();
        let mut test = Command::new(std::env::current_exe().unwrap());
        test.args([
            "--ignored",
            "--nocapture",
            "--exact",
            "closed::tests::closed_one",
        ]);
        // The rest is what is looked for in the command line, and nothing for the tests.
        test.args(["--", "8", "cmd", "/c"]).arg(&script);
        let output = test.output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(output.status.success(), "{text}{output:?}");
        assert!(text.contains("made") && text.contains("changed"), "{text}");
        assert!(
            !text.contains("WRITTEN") && !text.contains("DELETED"),
            "{text}"
        );
    }
}
