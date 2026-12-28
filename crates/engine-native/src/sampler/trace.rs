//! As a debugger: each thread that is running is stopped, its registers and its stack are read, and it
//! goes on. Those that wait are left alone, as some calls would end before their time.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::mem::MaybeUninit;
use std::time::{Duration, Instant};

use silobox_profile::{Registers, call_name};

use super::{Looker, STACK, Sample, list_time, told};

/// What tells that a thread has stopped because it was asked to.
const ASKED: i32 = 128;

// The library of Android does not have all of them.
const PTRACE_CONT: u32 = 7;
const PTRACE_GETREGSET: u32 = 0x4204;
const PTRACE_SEIZE: u32 = 0x4206;
const PTRACE_INTERRUPT: u32 = 0x4207;
const PTRACE_LISTEN: u32 = 0x4208;

fn ask(what: u32, thread: i32, address: usize, data: usize) -> io::Result<()> {
    // SAFETY: the callers only use the ones that take numbers, or give memory that is right.
    let done = unsafe { libc::ptrace(what as _, thread, address, data) };
    if done == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Whether Linux lets a process be looked at so.
pub fn may(process: i32) -> bool {
    std::thread::spawn(move || {
        // It is left alone when this thread ends.
        ask(PTRACE_SEIZE, process, 0, 0).is_ok()
    })
    .join()
    .unwrap_or(false)
}

/// What a thread that has stopped needs to go on.
enum Stopped {
    /// It was asked to.
    Asked,
    /// A signal has come, that it has to get.
    Signal(i32),
    /// One has stopped the whole process, that stays so.
    Whole,
}

/// Asks for what has happened to a thread, or to any if it is 0, without waiting.
fn news(thread: i32, what: i32) -> Option<libc::siginfo_t> {
    // The children of other threads of this process are not for this one.
    let how = what | libc::WNOHANG | libc::__WALL | libc::__WNOTHREAD;
    let which = if thread == 0 {
        libc::P_ALL
    } else {
        libc::P_PID
    };
    // SAFETY: the structure can be written, and with zeros it is right. If there is nothing, its
    // number stays at 0.
    unsafe {
        let mut about = std::mem::zeroed::<libc::siginfo_t>();
        let done = libc::waitid(which, thread as libc::id_t, &mut about, how);
        (done == 0 && about.si_pid() != 0).then_some(about)
    }
}

/// Why a thread has stopped, if that is what has happened to it.
fn read(about: &libc::siginfo_t) -> Option<Stopped> {
    if !matches!(about.si_code, libc::CLD_STOPPED | libc::CLD_TRAPPED) {
        return None;
    }
    // SAFETY: what comes from there has it.
    let status = unsafe { about.si_status() };
    let signal = status & 0xff;
    Some(match status >> 8 {
        ASKED if signal == libc::SIGTRAP => Stopped::Asked,
        ASKED => Stopped::Whole,
        _ => Stopped::Signal(signal),
    })
}

/// Why a thread has stopped, if it has, and which one.
fn stopped(thread: i32) -> Option<(i32, Stopped)> {
    // Not the ones that end: how the container does is for who looks after it.
    let about = news(thread, libc::WSTOPPED)?;
    // SAFETY: what comes from there has it.
    Some((unsafe { about.si_pid() }, read(&about)?))
}
fn go_on(thread: i32, how: &Stopped) {
    let _ = match how {
        Stopped::Asked => ask(PTRACE_CONT, thread, 0, 0),
        Stopped::Signal(signal) => ask(PTRACE_CONT, thread, 0, *signal as usize),
        Stopped::Whole => ask(PTRACE_LISTEN, thread, 0, 0),
    };
}

/// Those that are looked at, and whether they are for another part of this process when they end.
type Held = HashMap<i32, bool>;

/// Starts to look at a thread.
fn hold(held: &mut Held, thread: i32) -> bool {
    if ask(PTRACE_SEIZE, thread, 0, 0).is_err() {
        return false;
    }
    let status = told(&format!("/proc/{thread}/status")).unwrap_or_default();
    let number = |name: &str| -> Option<u32> {
        let line = status.lines().find_map(|l| l.strip_prefix(name))?;
        line.trim().parse().ok()
    };
    let is_child =
        number("Tgid:") == Some(thread as u32) && number("PPid:") == Some(std::process::id());
    held.insert(thread, is_child);
    true
}

/// Lets go on those that have stopped by themselves, and lets go those that have ended, which without
/// this would stay for ever.
fn look_after(held: &mut Held) {
    while let Some((thread, how)) = stopped(0) {
        go_on(thread, &how);
    }
    held.retain(|&thread, is_child| {
        if *is_child {
            return true;
        }
        let Some(about) = news(thread, libc::WEXITED) else {
            return true;
        };
        // Linux also tells here that it has stopped, and only once.
        let how = read(&about);
        how.inspect(|how| go_on(thread, how)).is_some()
    });
}

/// Waits for a thread to stop, as it has been asked to.
fn wait(thread: i32) -> Option<Stopped> {
    // One that waits for a processor may take long, and then it was not running.
    let limit = Instant::now() + Duration::from_millis(5);
    loop {
        if let Some((_, how)) = stopped(thread) {
            return Some(how);
        }
        if Instant::now() > limit {
            return None;
        }
        std::thread::yield_now();
    }
}
/// Where a thread that has stopped is, and what it asked for if it was in a call.
fn registers(thread: i32) -> Option<(Registers, Option<&'static str>)> {
    const GENERAL: usize = 1;
    let mut words = MaybeUninit::<[u64; 40]>::zeroed();
    let mut room = libc::iovec {
        iov_base: words.as_mut_ptr().cast(),
        iov_len: size_of_val(&words),
    };
    ask(PTRACE_GETREGSET, thread, GENERAL, (&raw mut room) as usize).ok()?;
    // SAFETY: any bits are right for numbers.
    let words = unsafe { words.assume_init() };
    let half = |i: usize| (words[i / 2] >> (i % 2 * 32)) & 0xffff_ffff;
    #[cfg(target_arch = "x86_64")]
    {
        const NARROW: usize = 17 * 4;
        if room.iov_len == NARROW {
            let call = (half(11) as u32 as i32 >= 0).then_some("[system call]");
            let registers = Registers {
                at: half(12),
                stack: half(15),
                frame: half(5),
                link: 0,
            };
            return Some((registers, call));
        }
        let call = (words[15] as i64 >= 0).then(|| call_name(words[15]));
        let registers = Registers {
            at: words[16],
            stack: words[19],
            frame: words[4],
            link: 0,
        };
        Some((registers, call))
    }
    #[cfg(target_arch = "aarch64")]
    {
        const NARROW: usize = 18 * 4;
        const CALL: usize = 0x404;
        if room.iov_len == NARROW {
            let registers = Registers {
                at: half(15),
                stack: half(13),
                frame: half(11),
                link: half(14),
            };
            return Some((registers, None));
        }
        let mut call = -1_i32;
        room = libc::iovec {
            iov_base: (&raw mut call).cast(),
            iov_len: 4,
        };
        let _ = ask(PTRACE_GETREGSET, thread, CALL, (&raw mut room) as usize);
        let call = u64::try_from(call).ok().map(call_name);
        let registers = Registers {
            at: words[32],
            stack: words[31],
            frame: words[29],
            link: words[30],
        };
        Some((registers, call))
    }
}

/// Copies what there is from an address of another process on.
fn copy(process: i32, from: u64, to: &mut [u8]) -> usize {
    const PAGE: usize = 4096;
    // By pages, as one that is not there ends it.
    let mut parts = Vec::new();
    let mut at = from as usize;
    let end = at.saturating_add(to.len());
    while at < end {
        let next = (at / PAGE + 1).saturating_mul(PAGE).min(end);
        parts.push(libc::iovec {
            iov_base: at as *mut _,
            iov_len: next - at,
        });
        at = next;
    }
    let here = libc::iovec {
        iov_base: to.as_mut_ptr().cast(),
        iov_len: to.len(),
    };
    // SAFETY: only writes in what is ours, and Linux checks what is of the other.
    let size =
        unsafe { libc::process_vm_readv(process, &here, 1, parts.as_ptr(), parts.len() as _, 0) };
    usize::try_from(size).unwrap_or(0)
}

/// Whether a thread is running, or waits for a processor.
fn runs(process: i32, thread: i32) -> bool {
    let text = told(&format!("/proc/{process}/task/{thread}/stat")).unwrap_or_default();
    // Its name goes in brackets, and can have anything.
    text.rsplit_once(')').is_some_and(|t| t.1.starts_with(" R"))
}

/// Looks for as long as `goes_on` says so.
pub fn look(it: &mut Looker, rate: u32, goes_on: impl Fn() -> bool) {
    let mut stack = vec![0; STACK];
    let (step, every) = (Duration::from_secs(1) / rate, list_time());
    let mut next = Instant::now() + step;
    let mut listed = None::<Instant>;
    let (mut lost, mut held) = (0, Held::new());
    while goes_on() {
        let now = Instant::now();
        if now < next {
            // Signals do not wait for the next sample if it is far.
            std::thread::sleep((next - now).min(Duration::from_millis(1)));
            look_after(&mut held);
            continue;
        }
        if now > next + step * 4 {
            lost += ((now - next).as_nanos() / step.as_nanos().max(1)) as u64;
            next = now;
        }
        next += step;
        if listed.is_none_or(|t| t.elapsed() >= every) {
            listed = Some(Instant::now());
            it.list(|thread| hold(&mut held, thread), |_| {});
        }
        let all: BTreeMap<i32, i32> = it.threads.iter().map(|(&t, k)| (t, k.process)).collect();
        for (thread, process) in all {
            if !runs(process, thread) || ask(PTRACE_INTERRUPT, thread, 0, 0).is_err() {
                continue;
            }
            while let Some(how) = wait(thread) {
                let seen = matches!(how, Stopped::Asked).then(|| {
                    let (registers, inside) = registers(thread)?;
                    let size = copy(process, registers.stack, &mut stack);
                    Some((registers, inside, size))
                });
                go_on(thread, &how);
                if let Some(Some((registers, inside, size))) = seen {
                    let sample = Sample {
                        registers,
                        stack: &stack[..size],
                        inside,
                        moment: it.began.elapsed().as_micros() as u64,
                    };
                    it.take(thread, &sample);
                }
                // A signal came before.
                if !matches!(how, Stopped::Signal(_)) {
                    break;
                }
            }
        }
        look_after(&mut held);
    }
    // They are left alone when this thread ends.
    if it.is_many(lost, rate) {
        it.collector.note(
            "many samples could not be taken: there are too many threads, or a lower -r is needed",
        );
    }
}
