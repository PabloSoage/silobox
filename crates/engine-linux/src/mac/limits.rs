//! What a container uses. All its processes are in one group of macOS.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use crate::wire::HANDLE;
use crate::{Program, Usage, usage};

/// The group of the processes of the container.
pub static GROUP: AtomicU32 = AtomicU32::new(0);

/// For the programs of a container. The [supervisor](crate::inner) looks after its limits.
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
