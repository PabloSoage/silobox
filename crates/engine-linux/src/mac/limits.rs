//! What a container uses, and the limits that it has. All its processes are in one group of macOS,
//! which has no limits for groups: the supervisor looks after them.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use crate::shared::{self, kernel};
use crate::wire::HANDLE;
use crate::{Program, Usage, host, proc, usage};

/// The group of the processes of the container.
pub static GROUP: AtomicU32 = AtomicU32::new(0);

/// Whether somebody has stopped the container, which is not to go on until they say so.
pub static PAUSED: AtomicBool = AtomicBool::new(false);

/// For the programs of a container, whose limits are looked after [apart](look_after).
pub fn job(_program: &Program) -> Result<HANDLE, String> {
    Ok(0)
}

/// For the inner half of the supervisor.
pub fn own_job() -> Result<HANDLE, String> {
    Ok(0)
}

/// The processes of a group.
pub fn all(group: u32) -> Vec<u32> {
    let mut out = vec![0_i32; 4096];
    let size = size_of_val(&out[..]) as i32;
    // SAFETY: it says how much room there is.
    let count =
        unsafe { libc::proc_listpgrppids(group.cast_signed(), out.as_mut_ptr().cast(), size) };
    out.truncate(count.max(0) as usize);
    out.into_iter().map(i32::cast_unsigned).collect()
}

/// What the processes of the container use.
pub fn used(_job: HANDLE) -> Usage {
    let mut out = Usage::default();
    let group = GROUP.load(Ordering::Relaxed);
    if group == 0 {
        return out;
    }
    for process in all(group) {
        // That one is the supervisor.
        if process == group {
            continue;
        }
        let info = usage::ask(process);
        let spent = info.ri_user_time + info.ri_system_time;
        // Those that have ended count for who started them.
        let children = info.ri_child_user_time + info.ri_child_system_time;
        out.processor += usage::ticks(spent + children);
        out.memory += info.ri_phys_footprint;
    }
    out.uptime = Duration::ZERO;
    out
}

/// The processes of macOS that run programs: the slot of each and its number.
fn running() -> Vec<(usize, u32)> {
    kernel(|k| {
        let all = k.processes.values().filter(|p| p.ended.is_none());
        let slots = all.map(|p| (p.slot, k.slots[p.slot].process));
        let mut all: Vec<_> = shared::privately(|| slots.filter(|s| s.1 != 0).collect());
        all.sort_unstable();
        all.dedup();
        all
    })
}

/// Looks after the limits of a container for as long as it runs. Only for the supervisor.
pub fn look_after(program: &Program) {
    if let Some(most) = program.memory {
        std::thread::spawn(move || limit_memory(most));
    }
    // In hundredths of a percent of the whole computer.
    if let Some(part) = program.processor.filter(|&p| p < 10_000) {
        let most = proc::processors() as f64 * f64::from(part) / 10_000.0;
        std::thread::spawn(move || limit_processor(PERIOD.mul_f64(most)));
    }
}

/// Ends the largest program when all of them have too much, as Linux does.
fn limit_memory(most: u64) {
    const OFTEN: Duration = Duration::from_millis(5);
    loop {
        std::thread::sleep(OFTEN);
        let sizes = running()
            .into_iter()
            .map(|(slot, process)| (usage::ask(process).ri_phys_footprint, slot));
        let sizes: Vec<_> = sizes.collect();
        if sizes.iter().map(|s| s.0).sum::<u64>() <= most {
            continue;
        }
        let Some(&(_, largest)) = sizes.iter().max() else {
            continue;
        };
        let number = kernel(|k| {
            let mut all = k.processes.iter();
            let found = all.find(|(_, p)| p.slot == largest && p.ended.is_none());
            found.map(|(&number, _)| number)
        });
        if let Some(number) = number {
            host::signal(number, 9);
        }
    }
}

/// The time in which the programs may use the processors up to their limit, as in Linux.
const PERIOD: Duration = Duration::from_millis(100);

/// Stops the programs until the end of each period in which they have used `most`.
fn limit_processor(most: Duration) {
    const OFTEN: Duration = Duration::from_millis(5);
    let spent = |all: &[(usize, u32)]| -> Vec<(u32, u64)> {
        all.iter()
            .map(|&(_, process)| {
                let info = usage::ask(process);
                (process, info.ri_user_time + info.ri_system_time)
            })
            .collect()
    };
    // What was used over the limit is taken from the next periods.
    let mut debt = Duration::ZERO;
    let mut before = spent(&running());
    let mut start = Instant::now();
    loop {
        std::thread::sleep(OFTEN);
        let now = spent(&running());
        for &(process, all) in &now {
            let old = before.iter().find(|b| b.0 == process);
            debt += usage::ticks(all.saturating_sub(old.map_or(0, |b| b.1)));
        }
        before = now;
        if debt >= most {
            let stopped = stop();
            // As many periods as it takes to pay for it.
            let count = (debt.as_secs_f64() / most.as_secs_f64()).floor().min(50.0) as u32;
            std::thread::sleep((start + PERIOD * count).saturating_duration_since(Instant::now()));
            debt = debt.saturating_sub(most * count);
            start = Instant::now();
            if !PAUSED.load(Ordering::SeqCst) {
                stopped
                    .iter()
                    .for_each(|&process| send(process, libc::SIGCONT));
            }
        } else if start.elapsed() >= PERIOD {
            debt = Duration::ZERO;
            start = Instant::now();
        }
    }
}

fn send(process: u32, signal: i32) {
    // SAFETY: takes no pointers.
    unsafe { libc::kill(process.cast_signed(), signal) };
}

/// Stops all the programs, none of them with the lock of the container.
fn stop() -> Vec<u32> {
    let all = running();
    kernel(|_| {
        let all: Vec<_> = shared::privately(|| all.iter().map(|p| p.1).collect());
        for &process in &all {
            send(process, libc::SIGSTOP);
        }
        for &process in &all {
            // It takes effect a bit later.
            let since = Instant::now();
            while !shared::is_stopped(process) && since.elapsed() < Duration::from_millis(2) {
                std::hint::spin_loop();
            }
        }
        all
    })
}
