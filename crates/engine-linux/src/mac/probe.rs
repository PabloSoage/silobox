//! Looks at the threads of the container from outside, with the rights that its processes
//! [give](ports).

use std::ops::Range;

use silobox_profile::{Registers, call_name};

use super::View;
use crate::kernel::{Process, Slot, Thread};
use crate::ports::{self, PROCESSES, Right};
use crate::{low, rewrite, thread};

/// Where a thread is.
#[derive(Clone, PartialEq, Eq)]
pub struct Known {
    slot: usize,
    process: u32,
    handle: usize,
    block: u64,
}

impl Known {
    pub fn of(slot: &Slot, process: &Process, thread: &Thread) -> Self {
        Self {
            slot: process.slot,
            process: slot.process,
            handle: thread.handle,
            block: thread.block,
        }
    }
}

/// How fast what [`Probe::used`] counts goes: it is time.
pub struct Clock;

impl Clock {
    pub fn start() -> Self {
        Self
    }

    /// So much, in microseconds.
    #[expect(clippy::unused_self, reason = "as in Windows")]
    pub fn micros(&self, used: u64) -> u64 {
        used
    }
}

/// Where the code that tells the time to programs is: there is none.
pub fn clock_code() -> Option<Range<u64>> {
    None
}

unsafe extern "C" {
    fn task_threads(task: Right, all: *mut *mut Right, count: *mut u32) -> i32;
    fn mach_vm_deallocate(task: Right, at: u64, size: u64) -> i32;
    fn mach_vm_read_overwrite(task: Right, at: u64, size: u64, to: u64, out: *mut u64) -> i32;
    fn thread_suspend(thread: Right) -> i32;
    fn thread_resume(thread: Right) -> i32;
    fn thread_get_state(thread: Right, which: i32, out: *mut u32, count: *mut u32) -> i32;
}

/// A thread that is looked at.
pub struct Probe {
    process: Right,
    thread: Right,
    block: u64,
}

/// All the threads of a process. They are of whoever takes them.
fn threads(process: Right) -> Vec<Right> {
    let (mut all, mut count) = (std::ptr::null_mut(), 0);
    // SAFETY: there is room for both. If it goes well there is a list, that is ours, with as many as
    // it says.
    unsafe {
        if task_threads(process, &mut all, &mut count) != 0 || all.is_null() {
            return Vec::new();
        }
        let out = std::slice::from_raw_parts(all, count as usize).to_vec();
        mach_vm_deallocate(ports::own(), all as u64, u64::from(count) * 4);
        out
    }
}

/// Where a thread has what is only of it.
fn own_place(thread: Right) -> u64 {
    // SAFETY: the structure is the one of its number, and has the size that it says.
    unsafe {
        let mut info: libc::thread_identifier_info = std::mem::zeroed();
        let mut count = (size_of_val(&info) / 4) as u32;
        let what = libc::THREAD_IDENTIFIER_INFO as u32;
        libc::thread_info(thread, what, (&raw mut info).cast(), &mut count);
        info.thread_handle
    }
}

impl Probe {
    pub fn open(known: &Known) -> Option<Self> {
        let (process, [number, _]) = ports::ask(PROCESSES + known.slot as u64)?;
        let mut it = Self {
            process,
            thread: 0,
            block: known.block,
        };
        if number != u64::from(known.process) {
            return None;
        }
        // Its handle is only a name in its process. What it has of its own is known here too.
        for right in threads(process) {
            let mut block = [0; 8];
            let place = own_place(right);
            let is_there = it.thread == 0
                && place != 0
                && it.read(place + thread::BLOCK_PLACE, &mut block) == 8
                && u64::from_le_bytes(block) == known.block;
            if is_there {
                it.thread = right;
            } else {
                ports::drop_right(right);
            }
        }
        (it.thread != 0).then_some(it)
    }

    fn info(&self) -> Option<libc::thread_basic_info> {
        // SAFETY: the structure is the one of its number, and has the size that it says.
        unsafe {
            let mut info: libc::thread_basic_info = std::mem::zeroed();
            let mut count = (size_of_val(&info) / 4) as u32;
            let what = libc::THREAD_BASIC_INFO as u32;
            let done = libc::thread_info(self.thread, what, (&raw mut info).cast(), &mut count);
            (done == 0).then_some(info)
        }
    }

    /// The time that the thread has run, in microseconds.
    pub fn used(&self) -> u64 {
        self.info().map_or(0, |info| {
            let all = [info.user_time, info.system_time];
            let micros = all.map(|t| t.seconds as u64 * 1_000_000 + t.microseconds as u64);
            micros[0] + micros[1]
        })
    }

    fn read(&self, at: u64, to: &mut [u8]) -> usize {
        let mut done = 0;
        // SAFETY: only writes there, no more than that.
        unsafe {
            let (size, to) = (to.len() as u64, to.as_mut_ptr() as u64);
            mach_vm_read_overwrite(self.process, at, size, to, &mut done);
        }
        done as usize
    }

    /// Stops the thread for as long as it takes to see where it is and to copy its stack. `room` tells
    /// how much there is from an address of the program on. Nothing if it waits for something.
    pub fn look(&self, stack: &mut [u8], room: impl Fn(u64) -> u64) -> Option<View> {
        const RUNS: i32 = 1;
        /// `ARM_THREAD_STATE64`
        const GENERAL: i32 = 6;
        if self.info()?.run_state != RUNS {
            return None;
        }
        // x0 to x30, the stack, the place and the flags.
        let mut words = [0_u64; 34];
        let mut count = (size_of_val(&words) / 4) as u32;
        // SAFETY: there is that room, and the thread always goes on after that.
        unsafe {
            if thread_suspend(self.thread) != 0 {
                return None;
            }
            let done =
                thread_get_state(self.thread, GENERAL, words.as_mut_ptr().cast(), &mut count);
            let seen = if done == 0 {
                self.see(&words, stack, room)
            } else {
                None
            };
            thread_resume(self.thread);
            seen
        }
    }

    fn see(&self, words: &[u64; 34], stack: &mut [u8], room: impl Fn(u64) -> u64) -> Option<View> {
        let mut registers = Registers {
            at: low::to_other(words[32]),
            stack: words[31],
            frame: words[29],
            link: low::to_other(words[30]),
        };
        let mut inside = None;
        let mut left = room(registers.stack);
        if left == 0 {
            // It is in the stack of macOS: serving a call, whose registers are kept.
            let [tail, place, end, frame, link, number] = thread::places().map(|place| {
                let mut word = [0; 8];
                self.read(self.block + place as u64, &mut word);
                u64::from_le_bytes(word)
            });
            registers = Registers {
                // What the detour does after the call is to jump back.
                at: if tail == 0 { place } else { tail + 4 },
                stack: end,
                frame,
                link: low::to_other(link),
            };
            inside = Some(call_name(number));
            left = room(end);
        }
        let most = stack.len().min(left as usize);
        let size = self.read(registers.stack, &mut stack[..most]);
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
    // A detour never goes on in the next page without saying so with a jump.
    real(at, is_ours, |to| {
        let size = to.len().min(4096 - at as usize % 4096);
        // SAFETY: whoever asks knows that there is code of this process there.
        to[..size].copy_from_slice(unsafe { std::slice::from_raw_parts(at as *const u8, size) });
        size
    })
}

fn real(at: u64, is_ours: impl Fn(u64) -> bool, read: impl Fn(&mut [u8]) -> usize) -> u64 {
    let mut code = [0; 256];
    let mut size = read(&mut code);
    if size == 0 {
        let end = (4096 - at as usize % 4096).min(code.len());
        size = read(&mut code[..end]);
    }
    for (i, word) in code[..size].as_chunks::<4>().0.iter().enumerate() {
        let word = u32::from_le_bytes(*word);
        if low::is_jump(word) {
            let to = rewrite::target(at + i as u64 * 4, word);
            if !is_ours(to) {
                return low::to_other(to);
            }
        }
    }
    at
}

impl Drop for Probe {
    fn drop(&mut self) {
        ports::drop_right(self.process);
        if self.thread != 0 {
            ports::drop_right(self.thread);
        }
    }
}
