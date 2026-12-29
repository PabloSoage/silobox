//! Starts a program in this computer, and not in a container, as if silobox had nothing to do with it.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
    InitializeProcThreadAttributeList, OpenProcess, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
    PROCESS_CREATE_PROCESS, PROCESS_INFORMATION, PROCESS_TERMINATE, ResumeThread, STARTUPINFOEXW,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};

use crate::closed::{job, low_token, user_token};
use crate::types::Error;
use crate::win::{last_error, wide};

/// What a program can do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rights {
    /// The same as silobox.
    Same,
    /// What any program that the user opens can, though silobox can do more.
    User,
    /// To change nothing but what is made for it.
    Closed,
}

/// A program that was started, and what it starts if it is closed.
pub struct Program {
    process: OwnedHandle,
    job: Option<OwnedHandle>,
    /// Its number.
    pub id: u32,
}

impl Program {
    /// Waits for it some time, and gives how it ended if it did.
    pub fn wait(&self, most: Duration) -> Option<u32> {
        let handle = self.process.as_raw_handle();
        let mut code = 0;
        // SAFETY: the handle is open, and there is where to write.
        unsafe {
            if WaitForSingleObject(handle, most.as_millis() as u32) != WAIT_OBJECT_0 {
                return None;
            }
            GetExitCodeProcess(handle, &mut code);
        }
        Some(code)
    }

    /// Ends all that it has started, if it is closed.
    pub fn kill(&self) {
        // SAFETY: the handles are open.
        unsafe {
            if let Some(job) = &self.job {
                TerminateJobObject(job.as_raw_handle(), 1);
            }
            TerminateProcess(self.process.as_raw_handle(), 1)
        };
    }
}

/// Another process, for something, if it lets.
fn open_process(id: u32, what: u32) -> Option<OwnedHandle> {
    // SAFETY: takes numbers.
    let handle = unsafe { OpenProcess(what, 0, id) };
    // SAFETY: just opened, and nobody else has it.
    (!handle.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Ends a process by its number, if it lets.
pub fn end_process(id: u32) {
    if let Some(process) = open_process(id, PROCESS_TERMINATE) {
        // SAFETY: the handle is open.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
    }
}

/// The desktop, which is who starts what the user opens.
fn desktop() -> Option<OwnedHandle> {
    let mut id = 0;
    // SAFETY: takes nothing, and a place for a number.
    unsafe { GetWindowThreadProcessId(GetShellWindow(), &mut id) };
    open_process(id, PROCESS_CREATE_PROCESS).filter(|_| id != 0)
}

/// The variables of this process, with some of them changed, as Windows wants them.
fn variables(changes: &[(&str, String)]) -> Vec<u16> {
    let is_changed = |name: &str| changes.iter().any(|(n, _)| n.eq_ignore_ascii_case(name));
    let mut all: Vec<(String, std::ffi::OsString)> = std::env::vars_os()
        .map(|(name, value)| (name.to_string_lossy().into_owned(), value))
        .filter(|(name, _)| !is_changed(name))
        .collect();
    all.extend(changes.iter().map(|(n, v)| ((*n).to_owned(), v.into())));
    all.sort_by_key(|(name, _)| name.to_uppercase());
    let mut out = Vec::new();
    for (name, value) in all {
        let mut line = wide(format!("{name}="));
        line.pop();
        out.extend(line);
        out.extend(wide(value));
    }
    out.push(0);
    out
}

/// Starts a command line. `ready` gets the number of the process before it runs. With `by_desktop`, it
/// is a child of the desktop, with its rights, as what the user opens: that is for programs with windows,
/// as it does not have the terminal of silobox.
pub fn start_here(
    command: &str,
    rights: Rights,
    by_desktop: bool,
    changes: &[(&str, String)],
    ready: impl FnOnce(u32),
) -> Result<Program, Error> {
    let parent = desktop().filter(|_| by_desktop && rights == Rights::User);
    let token = match rights {
        // It gets that of the desktop.
        _ if parent.is_some() => None,
        Rights::Same => None,
        Rights::User => Some(user_token()?),
        Rights::Closed => Some(low_token()?),
    };
    let limits = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    let job = (rights == Rights::Closed)
        .then(|| job(None, limits, 512))
        .transpose()?;
    let mut start = STARTUPINFOEXW::default();
    start.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    // Aligned as Windows needs, and more than what one attribute takes.
    let mut room = [0_u64; 16];
    let handle: HANDLE = parent
        .as_ref()
        .map_or(null_mut(), AsRawHandle::as_raw_handle);
    if parent.is_some() {
        let mut size = size_of_val(&room);
        start.lpAttributeList = room.as_mut_ptr().cast();
        // SAFETY: there is room, and the handle lives until the process is made.
        let set = unsafe {
            InitializeProcThreadAttributeList(start.lpAttributeList, 1, 0, &mut size) != 0
                && UpdateProcThreadAttribute(
                    start.lpAttributeList,
                    0,
                    PROC_THREAD_ATTRIBUTE_PARENT_PROCESS as usize,
                    (&raw const handle).cast(),
                    size_of::<HANDLE>(),
                    null_mut(),
                    null(),
                ) != 0
        };
        if !set {
            return Err(last_error("UpdateProcThreadAttribute"));
        }
    }
    let mut line = wide(command);
    let variables = variables(changes);
    let mut made = PROCESS_INFORMATION::default();
    // SAFETY: the texts end in zero, the structures are live, and Windows copies all of them.
    let done = unsafe {
        let done = CreateProcessAsUserW(
            token
                .as_ref()
                .map_or(null_mut(), AsRawHandle::as_raw_handle),
            null(),
            line.as_mut_ptr(),
            null(),
            null(),
            i32::from(parent.is_none()),
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            variables.as_ptr().cast(),
            null(),
            (&raw const start).cast(),
            &mut made,
        );
        let error = last_error(command);
        if parent.is_some() {
            DeleteProcThreadAttributeList(start.lpAttributeList);
        }
        if done == 0 { Err(error) } else { Ok(()) }
    };
    done?;
    // SAFETY: just given, and nobody else has them.
    let (process, thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(made.hProcess),
            OwnedHandle::from_raw_handle(made.hThread),
        )
    };
    let running = Program {
        process,
        job,
        id: made.dwProcessId,
    };
    if let Some(job) = &running.job
        // SAFETY: the handles are open.
        && unsafe { AssignProcessToJobObject(job.as_raw_handle(), made.hProcess) } == 0
    {
        let error = last_error("AssignProcessToJobObject");
        running.kill();
        return Err(error);
    }
    ready(running.id);
    // SAFETY: the handle is open.
    unsafe { ResumeThread(thread.as_raw_handle()) };
    Ok(running)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_runs_and_tells_how_it_ended() {
        for rights in [Rights::Same, Rights::User, Rights::Closed] {
            let mut id = 0;
            let change = [("SILOBOX_CODE", "7".to_owned())];
            let command = "cmd /c exit %SILOBOX_CODE%";
            let running = start_here(command, rights, false, &change, |n| id = n).unwrap();
            assert_eq!(running.wait(Duration::from_secs(30)), Some(7), "{rights:?}");
            assert_eq!(running.id, id);
        }
    }
}
