//! Looks at the threads of the container from outside.

use std::ops::Range;
use std::ptr::null_mut;
use std::sync::OnceLock;
use std::time::Instant;

use iced_x86::{Decoder, DecoderOptions, FlowControl};
use windows_sys::Win32::Foundation::{CloseHandle, DuplicateHandle, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, GetThreadContext, ReadProcessMemory,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQuery};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, PROCESS_DUP_HANDLE, PROCESS_VM_READ, ResumeThread, SuspendThread,
    THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION, THREAD_SUSPEND_RESUME,
};
use windows_sys::Win32::System::WindowsProgramming::QueryThreadCycleTime;

use silobox_profile::{Registers, call_name};

use super::View;
use crate::kernel::{Process, Slot, Thread};
use crate::{memory, shared, thread};

/// Where a thread is.
#[derive(Clone, PartialEq, Eq)]
pub struct Known {
    /// The process of Windows, and the handle that the thread has there.
    process: u32,
    handle: usize,
    block: u64,
}

impl Known {
    pub fn of(slot: &Slot, _process: &Process, thread: &Thread) -> Self {
        Self {
            process: slot.process,
            handle: thread.handle,
            block: thread.block,
        }
    }
}

/// How fast what [`Probe::used`] counts goes.
pub struct Clock(u64, Instant);

fn count() -> u64 {
    // SAFETY: only reads a counter, that all these processors have.
    unsafe { std::arch::x86_64::_rdtsc() }
}

impl Clock {
    pub fn start() -> Self {
        Self(count(), Instant::now())
    }

    /// So much, in microseconds.
    pub fn micros(&self, used: u64) -> u64 {
        let all = count().wrapping_sub(self.0).max(1);
        (used as f64 / all as f64 * self.1.elapsed().as_micros() as f64) as u64
    }
}

/// A thread that is looked at.
pub struct Probe {
    process: HANDLE,
    thread: HANDLE,
    block: u64,
}

/// Where the code that tells the time to programs is: in this program, at the same place in all its
/// processes.
pub fn clock_code() -> Option<Range<u64>> {
    let (start, mut about) = (crate::vdso::start()?, MEMORY_BASIC_INFORMATION::default());
    // SAFETY: the structure has the size that is told, and that code is always there.
    unsafe { VirtualQuery(start as *const _, &mut about, size_of_val(&about)) };
    let start = about.BaseAddress as u64;
    Some(start..start + about.RegionSize as u64)
}

/// The registers. Windows wants them at a multiple of 16.
#[repr(C, align(16))]
struct Context(CONTEXT);

/// Where the functions of Windows that wait are: they are at the same place in all the processes.
fn waits() -> &'static [u64] {
    static ALL: OnceLock<Vec<u64>> = OnceLock::new();
    const NAMES: [&std::ffi::CStr; 8] = [
        c"NtWaitForSingleObject",
        c"NtWaitForMultipleObjects",
        c"NtWaitForAlertByThreadId",
        c"NtDelayExecution",
        c"NtRemoveIoCompletion",
        c"NtRemoveIoCompletionEx",
        c"NtWaitForWorkViaWorkerFactory",
        c"NtSignalAndWaitForSingleObject",
    ];
    ALL.get_or_init(|| {
        // SAFETY: the names end with a zero, and that library is always there.
        let find = |name: &std::ffi::CStr| unsafe {
            GetProcAddress(
                GetModuleHandleA(c"ntdll.dll".as_ptr().cast()),
                name.as_ptr().cast(),
            )
        };
        NAMES
            .iter()
            .filter_map(|n| find(n))
            .map(|f| f as usize as u64)
            .collect()
    })
}

fn read_of(process: HANDLE, at: u64, to: &mut [u8]) -> usize {
    let mut size = 0;
    // SAFETY: only writes there, no more than that.
    unsafe {
        ReadProcessMemory(
            process,
            at as _,
            to.as_mut_ptr().cast(),
            to.len(),
            &mut size,
        );
    }
    size
}

impl Probe {
    pub fn open(known: &Known) -> Option<Self> {
        let process = shared::open_process(known.process, PROCESS_DUP_HANDLE | PROCESS_VM_READ);
        if process.is_null() {
            return None;
        }
        let rights = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION;
        let mut thread = null_mut();
        // SAFETY: the pointer can be written. If the thread has ended, it fails, or gives another
        // thread of the same process, which can be looked at too.
        unsafe {
            let from = known.handle as HANDLE;
            DuplicateHandle(
                process,
                from,
                GetCurrentProcess(),
                &mut thread,
                rights,
                0,
                0,
            );
        }
        let it = Self {
            process,
            thread,
            block: known.block,
        };
        (!thread.is_null()).then_some(it)
    }

    /// What the processor has counted while it ran the thread.
    pub fn used(&self) -> u64 {
        let mut out = 0;
        // SAFETY: the handle is ours, and the pointer can be written.
        unsafe { QueryThreadCycleTime(self.thread, &mut out) };
        out
    }

    fn read(&self, at: u64, to: &mut [u8]) -> usize {
        read_of(self.process, at, to)
    }

    /// Stops the thread for as long as it takes to see where it is and to copy its stack. `room` tells
    /// how much there is from an address of the program on. Nothing if it waits for something.
    pub fn look(&self, stack: &mut [u8], room: impl Fn(u64) -> u64) -> Option<View> {
        const FUNCTION: u64 = 0x20;
        // Before it is stopped.
        let waits = waits();
        // SAFETY: the structure is right, and the thread always goes on after that.
        unsafe {
            if SuspendThread(self.thread) == u32::MAX {
                return None;
            }
            let mut context: Context = std::mem::zeroed();
            context.0.ContextFlags = CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64;
            let seen = if GetThreadContext(self.thread, &mut context.0) == 0
                || waits
                    .iter()
                    .any(|&w| (w..w + FUNCTION).contains(&context.0.Rip))
            {
                None
            } else {
                self.see(&context.0, stack, room)
            };
            ResumeThread(self.thread);
            seen
        }
    }

    fn see(&self, context: &CONTEXT, stack: &mut [u8], room: impl Fn(u64) -> u64) -> Option<View> {
        let mut registers = Registers {
            at: context.Rip,
            stack: context.Rsp,
            frame: context.Rbp,
            link: 0,
        };
        let mut inside = None;
        let mut left = room(registers.stack);
        if left == 0 {
            // It is in the stack of Windows: serving a call, whose registers are kept.
            let [at, end, frame, number] = thread::places(memory::is_for_narrow()).map(|place| {
                let mut word = [0; 8];
                self.read(self.block + place as u64, &mut word);
                u64::from_le_bytes(word)
            });
            registers = Registers {
                at,
                stack: end,
                frame,
                link: 0,
            };
            // The numbers of 32 bits are others.
            let number = if memory::is_for_narrow() {
                u64::MAX
            } else {
                number
            };
            inside = Some(call_name(number));
            left = room(end);
        }
        let most = stack.len().min(left as usize);
        let mut size = self.read(registers.stack, &mut stack[..most]);
        if size == 0 {
            // A part of it may not be there yet, and then Windows gives nothing.
            const PIECE: usize = 4096;
            while size < most {
                let to = (size + PIECE).min(most);
                let to = to - (registers.stack as usize + to) % PIECE;
                if to <= size || self.read(registers.stack + size as u64, &mut stack[size..to]) == 0
                {
                    break;
                }
                size = to;
            }
        }
        Some(View {
            registers,
            size,
            inside,
        })
    }

    /// Where the program would be if this engine had not moved some of its instructions to `at`:
    /// where it goes back from there. `is_ours` tells whether an address is of what it has put.
    pub fn real(&self, at: u64, is_ours: impl Fn(u64) -> bool) -> u64 {
        real(at, is_ours, |to| self.read(at, to))
    }
}

/// The same for the process that asks.
pub fn real_here(at: u64, is_ours: impl Fn(u64) -> bool) -> u64 {
    // SAFETY: it stands for this process, and always works.
    let process = unsafe { GetCurrentProcess() };
    real(at, is_ours, |to| read_of(process, at, to))
}

fn real(at: u64, is_ours: impl Fn(u64) -> bool, read: impl Fn(&mut [u8]) -> usize) -> u64 {
    let mut code = [0; 256];
    let mut size = read(&mut code);
    if size == 0 {
        let end = (4096 - at as usize % 4096).min(code.len());
        size = read(&mut code[..end]);
    }
    let mut decoder = Decoder::with_ip(64, &code[..size], at, DecoderOptions::NONE);
    while decoder.can_decode() {
        let one = decoder.decode();
        if one.flow_control() == FlowControl::UnconditionalBranch
            && !is_ours(one.near_branch_target())
        {
            return one.near_branch_target();
        }
        if one.is_invalid() {
            break;
        }
    }
    at
}

impl Drop for Probe {
    fn drop(&mut self) {
        // SAFETY: only this one had them.
        unsafe {
            CloseHandle(self.process);
            if !self.thread.is_null() {
                CloseHandle(self.thread);
            }
        }
    }
}
