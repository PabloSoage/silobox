//! Starts a program with what it needs to use graphics cards.

use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::Environment::GetCommandLineW;
use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetExitCodeProcess, INFINITE, PROCESS_INFORMATION, ResumeThread,
    STARTUPINFOW, WaitForSingleObject,
};
use windows_sys::core::BOOL;

use crate::types::Error;
use crate::win::{last_error, wide};

/// Runs what follows the word `after` in the command line, and gives how it ended. If there is a
/// `library`, it is loaded in this process, which makes the ones that it starts load it too.
pub fn start_with(library: Option<&Path>, after: &str) -> Result<u32, Error> {
    if let Some(library) = library
        // SAFETY: the path ends in NUL. The library is one of silobox.
        && unsafe { LoadLibraryW(wide(library).as_ptr()) }.is_null()
    {
        return Err(last_error(format!("LoadLibrary {}", library.display())));
    }
    run(line_after(after)?, None, 0, |_| Ok(()))
}

/// What follows the word `after` in the command line of this process.
pub(crate) fn line_after(after: &str) -> Result<Vec<u16>, Error> {
    // SAFETY: Windows gives a text with its NUL that lasts as long as the process.
    let line = unsafe {
        let line = GetCommandLineW();
        let length = (0..).take_while(|&i| *line.add(i) != 0).count();
        std::slice::from_raw_parts(line, length)
    };
    let word: Vec<u16> = format!(" {after} ").encode_utf16().collect();
    let at = line
        .windows(word.len())
        .position(|part| part == word)
        .ok_or_else(|| Error::Answer("nothing to start".into()))?;
    Ok(line[at + word.len()..].to_vec())
}

/// Runs a command line, as somebody else if there is a `token`, and gives how it ended. `ready` gets
/// the process, before it runs if the `flags` say that it is made suspended.
pub(crate) fn run(
    mut command: Vec<u16>,
    token: Option<HANDLE>,
    flags: u32,
    ready: impl FnOnce(HANDLE) -> Result<(), Error>,
) -> Result<u32, Error> {
    command.push(0);
    // SAFETY: plain numbers, for which zero is good.
    let mut start: STARTUPINFOW = unsafe { std::mem::zeroed() };
    start.cb = size_of::<STARTUPINFOW>() as u32;
    // SAFETY: as above.
    let mut process: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the texts end in NUL, and the structures are live. The handles are closed once.
    unsafe {
        SetConsoleCtrlHandler(Some(wait), 1);
        // Without a token, it is as `CreateProcessW`.
        if CreateProcessAsUserW(
            token.unwrap_or(null_mut()),
            null(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            flags,
            null(),
            null(),
            &start,
            &mut process,
        ) == 0
        {
            let command = String::from_utf16_lossy(&command[..command.len() - 1]);
            return Err(last_error(command));
        }
        let is_ready = ready(process.hProcess);
        if is_ready.is_ok() {
            ResumeThread(process.hThread);
            WaitForSingleObject(process.hProcess, INFINITE);
        }
        let mut code = 0;
        GetExitCodeProcess(process.hProcess, &mut code);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        SetConsoleCtrlHandler(Some(wait), 0);
        is_ready.map(|()| code)
    }
}
/// Ctrl+C is for the program, which gets it too: this process ends when that one does. When the
/// container stops, Windows tells its processes one by one and ends each when it has answered, so
/// this one answers at once, for the program to have its turn.
unsafe extern "system" fn wait(_: u32) -> BOOL {
    1
}
