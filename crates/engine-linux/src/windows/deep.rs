//! Exceptions of threads that have no stack where Windows could write them.
//!
//! Some programs make their stacks grow with the signal of a wrong address, which they get in
//! another stack. Windows writes every exception where the stack of the thread is, and ends the
//! process if it cannot. Only a debugger comes before that. So the [guard](crate::guard) is one
//! for the processes of those programs, which are the ones that have libraries of Windows inside.
//! It lets all exceptions go on, and the ones without a stack are taken to
//! [another](crate::thread::rescue).
//!
//! The same goes for programs of Go of 32 bits. Theirs have a stack, but of a few kilobytes, and
//! what Windows writes would go over what is under it.

use std::collections::HashMap;
use std::sync::mpsc;

use windows_sys::Win32::Foundation::{
    CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, HANDLE, NTSTATUS,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CREATE_PROCESS_DEBUG_EVENT, CREATE_THREAD_DEBUG_EVENT, ContinueDebugEvent, DEBUG_EVENT,
    DebugActiveProcess, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT,
    LOAD_DLL_DEBUG_EVENT, WaitForDebugEvent,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Threading::{GetProcessId, INFINITE};

use crate::errno::Errno;
use crate::thread;

/// Takes care of a process for as long as it is there. `process` is its handle, with all rights.
pub fn watch(process: HANDLE) -> Result<(), Errno> {
    // SAFETY: the handle is right.
    let number = unsafe { GetProcessId(process) };
    let (tell, told) = mpsc::channel();
    // What a debugger is told goes to the thread that started it.
    std::thread::spawn(move || {
        // SAFETY: only takes a number.
        let started = unsafe { DebugActiveProcess(number) } != 0;
        let _ = tell.send(match started {
            true => Ok(()),
            false => Err(Errno::from(std::io::Error::last_os_error())),
        });
        if started {
            follow(number);
        }
    });
    told.recv().unwrap_or(Err(Errno::IO))
}

/// A thread: its handle and where Windows keeps what it knows of it. And the process.
struct Known {
    thread: usize,
    place: u64,
}

fn follow(number: u32) {
    let mut process = std::ptr::null_mut();
    let mut threads: HashMap<u32, Known> = HashMap::new();
    // How Windows stops a process that gets a debugger.
    // SAFETY: the library is always there, and the names end in zero.
    let first_stop = unsafe {
        let library = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
        GetProcAddress(library, c"DbgBreakPoint".as_ptr().cast()).map_or(0, |f| f as usize)
    };
    loop {
        let mut event = DEBUG_EVENT::default();
        // SAFETY: the structure can be written.
        if unsafe { WaitForDebugEvent(&mut event, INFINITE) } == 0 {
            return;
        }
        let id = event.dwThreadId;
        let mut answer: NTSTATUS = DBG_CONTINUE;
        // SAFETY: the code tells which part of the union there is. The handles of files are for
        // us to close, and those of threads and of the process are not.
        unsafe {
            match event.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    let info = event.u.CreateProcessInfo;
                    process = info.hProcess;
                    CloseHandle(info.hFile);
                    let (thread, place) = (info.hThread as usize, info.lpThreadLocalBase as u64);
                    threads.insert(id, Known { thread, place });
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    let info = event.u.CreateThread;
                    let (thread, place) = (info.hThread as usize, info.lpThreadLocalBase as u64);
                    threads.insert(id, Known { thread, place });
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    threads.remove(&id);
                }
                LOAD_DLL_DEBUG_EVENT => {
                    CloseHandle(event.u.LoadDll.hFile);
                }
                EXCEPTION_DEBUG_EVENT => {
                    let info = event.u.Exception;
                    let record = &info.ExceptionRecord;
                    let is_done = record.ExceptionAddress as usize == first_stop
                        || info.dwFirstChance != 0
                            && threads.get(&id).is_some_and(|known| {
                                thread::rescue(process, known.thread as HANDLE, known.place, record)
                            });
                    if !is_done {
                        answer = DBG_EXCEPTION_NOT_HANDLED;
                    }
                }
                _ => {}
            }
            ContinueDebugEvent(number, id, answer);
        }
        if event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT {
            return;
        }
    }
}
