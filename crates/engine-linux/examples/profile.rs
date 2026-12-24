//! Where the time goes: `profile PROGRAM ARGS...` starts a program that uses the engine and, many
//! times per second, looks at what all its processes are doing.
//!
//! It tells apart the engine, by function, the calls to Windows, and the programs of Linux. No
//! administrator, driver or registry is needed.

#[cfg(windows)]
fn main() -> Result<(), String> {
    sampler::main()
}

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
mod sampler {
    use std::collections::{HashMap, HashSet};
    use std::ffi::CStr;
    use std::path::Path;
    use std::process::Command;
    use std::ptr::null_mut;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        AddrModeFlat, CONTEXT, CONTEXT_FULL_AMD64, GetThreadContext, STACKFRAME64, SYMBOL_INFO,
        SYMOPT_UNDNAME, StackWalk64, SymFromAddr, SymFunctionTableAccess64, SymGetModuleBase64,
        SymInitialize, SymSetOptions,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenThread, PROCESS_ALL_ACCESS, ResumeThread, SuspendThread, THREAD_ALL_ACCESS,
    };

    const X64: u32 = 0x8664;
    /// Most frames of a stack.
    const DEEP: usize = 40;

    #[repr(C, align(16))]
    struct Context(CONTEXT);

    fn descendants(root: u32) -> HashSet<u32> {
        let mut all = Vec::new();
        // SAFETY: the structure says its size, and the handle is closed.
        unsafe {
            let list = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut more = list != INVALID_HANDLE_VALUE && Process32FirstW(list, &mut entry) != 0;
            while more {
                all.push((entry.th32ProcessID, entry.th32ParentProcessID));
                more = Process32NextW(list, &mut entry) != 0;
            }
            CloseHandle(list);
        }
        let mut found = HashSet::from([root]);
        loop {
            let new: Vec<_> = all
                .iter()
                .filter(|(p, parent)| found.contains(parent) && !found.contains(p))
                .map(|(p, _)| *p)
                .collect();
            if new.is_empty() {
                return found;
            }
            found.extend(new);
        }
    }

    fn threads(of: &HashSet<u32>) -> Vec<(u32, u32)> {
        let mut out = Vec::new();
        // SAFETY: as above.
        unsafe {
            let list = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            let mut entry: THREADENTRY32 = std::mem::zeroed();
            entry.dwSize = size_of::<THREADENTRY32>() as u32;
            let mut more = list != INVALID_HANDLE_VALUE && Thread32First(list, &mut entry) != 0;
            while more {
                if of.contains(&entry.th32OwnerProcessID) {
                    out.push((entry.th32OwnerProcessID, entry.th32ThreadID));
                }
                more = Thread32Next(list, &mut entry) != 0;
            }
            CloseHandle(list);
        }
        out
    }

    fn name(process: HANDLE, address: u64) -> Option<String> {
        // Room for the name after the structure.
        let mut room = [0_u64; 160];
        let info = room.as_mut_ptr().cast::<SYMBOL_INFO>();
        // SAFETY: the structure says its size and how long the name may be.
        unsafe {
            (*info).SizeOfStruct = size_of::<SYMBOL_INFO>() as u32;
            (*info).MaxNameLen = 1000;
            if SymFromAddr(process, address, null_mut(), info) == 0 {
                return None;
            }
            let text = CStr::from_ptr((&raw const (*info).Name).cast());
            Some(text.to_string_lossy().into_owned())
        }
    }

    /// The functions of a thread, from the innermost one.
    fn stack(process: HANDLE, thread: HANDLE) -> Vec<u64> {
        let mut out = Vec::new();
        // SAFETY: the thread is stopped meanwhile, and the structures are right.
        unsafe {
            if SuspendThread(thread) == u32::MAX {
                return out;
            }
            let mut context: Context = std::mem::zeroed();
            context.0.ContextFlags = CONTEXT_FULL_AMD64;
            if GetThreadContext(thread, &mut context.0) != 0 {
                let mut frame: STACKFRAME64 = std::mem::zeroed();
                frame.AddrPC.Offset = context.0.Rip;
                frame.AddrPC.Mode = AddrModeFlat;
                frame.AddrFrame.Offset = context.0.Rbp;
                frame.AddrFrame.Mode = AddrModeFlat;
                frame.AddrStack.Offset = context.0.Rsp;
                frame.AddrStack.Mode = AddrModeFlat;
                out.push(context.0.Rip);
                while out.len() < DEEP
                    && StackWalk64(
                        X64,
                        process,
                        thread,
                        &mut frame,
                        (&raw mut context.0).cast(),
                        None,
                        Some(SymFunctionTableAccess64),
                        Some(SymGetModuleBase64),
                        None,
                    ) != 0
                    && frame.AddrPC.Offset != 0
                {
                    if frame.AddrPC.Offset != out[out.len() - 1] {
                        out.push(frame.AddrPC.Offset);
                    }
                }
            }
            ResumeThread(thread);
        }
        out
    }

    pub fn main() -> Result<(), String> {
        let mut arguments = std::env::args_os().skip(1);
        let program = arguments.next().ok_or("profile PROGRAM ARGS...")?;
        // Next to the program are the names of its functions.
        let folder = Path::new(&program).parent().unwrap_or(Path::new("."));
        let folder = format!("{}\0", folder.display());
        let mut child = Command::new(&program)
            .args(arguments)
            .spawn()
            .map_err(|e| e.to_string())?;
        // SAFETY: only sets options.
        unsafe { SymSetOptions(SYMOPT_UNDNAME) };
        let mut processes: HashMap<u32, HANDLE> = HashMap::new();
        let mut handles: HashMap<u32, HANDLE> = HashMap::new();
        let mut names: HashMap<u64, Option<String>> = HashMap::new();
        let (mut leaves, mut whole) = (HashMap::new(), HashMap::new());
        let (mut samples, mut rounds, mut idle) = (0_u32, 0_u32, 0_u32);
        let mut list = Vec::new();
        let mut looked: Option<Instant> = None;
        while child.try_wait().map_err(|e| e.to_string())?.is_none() {
            if looked.is_none_or(|t| t.elapsed() > Duration::from_millis(100)) {
                list = threads(&descendants(child.id()));
                looked = Some(Instant::now());
            }
            rounds += 1;
            for &(process, thread) in &list {
                // SAFETY: they fail for what has already ended.
                let (process, thread) = unsafe {
                    let process = *processes.entry(process).or_insert_with(|| {
                        let handle = OpenProcess(PROCESS_ALL_ACCESS, 0, process);
                        if !handle.is_null() {
                            SymInitialize(handle, folder.as_ptr(), 1);
                        }
                        handle
                    });
                    let thread = *handles
                        .entry(thread)
                        .or_insert_with(|| OpenThread(THREAD_ALL_ACCESS, 0, thread));
                    (process, thread)
                };
                if process.is_null() || thread.is_null() {
                    continue;
                }
                let stack = stack(process, thread);
                let Some(&leaf) = stack.first() else {
                    continue;
                };
                // The engine and Windows are at the same place in all of them.
                let mut find = |address: u64| {
                    names
                        .entry(address)
                        .or_insert_with(|| name(process, address))
                        .clone()
                        .unwrap_or_else(|| "(program)".into())
                };
                let leaf = find(leaf);
                if [
                    "NtWait",
                    "ZwWait",
                    "NtRemoveIo",
                    "ZwRemoveIo",
                    "NtDelay",
                    "ZwDelay",
                ]
                .iter()
                .any(|w| leaf.starts_with(w))
                {
                    idle += 1;
                    continue;
                }
                samples += 1;
                *leaves.entry(leaf.clone()).or_insert(0_u32) += 1;
                let mut seen = HashSet::new();
                for &address in &stack {
                    let name = find(address);
                    if seen.insert(name.clone()) {
                        *whole.entry(name).or_insert(0_u32) += 1;
                    }
                }
            }
            std::thread::sleep(Duration::from_micros(100));
        }
        println!("{samples} samples of something running, {idle} of waiting, {rounds} rounds");
        for (title, all) in [("itself", leaves), ("with what it calls", whole)] {
            println!("\n{title}");
            let mut all: Vec<_> = all.into_iter().collect();
            all.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
            for (name, count) in all.into_iter().take(30) {
                let part = f64::from(count) * 100.0 / f64::from(samples.max(1));
                println!("{part:6.1} %  {name}");
            }
        }
        Ok(())
    }
}
