//! Jobs: what Windows calls a group of processes that have limits and end together.

use std::ptr::null;
use std::time::Duration;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicAccountingInformation, JobObjectCpuRateControlInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
};

use crate::{Program, Usage};

/// For the programs of a container, with its limits.
pub fn job(program: &Program) -> Result<HANDLE, String> {
    new(program.memory, program.processor, false)
}

/// For the inner half of the supervisor, which is not part of what the container uses and cannot
/// start other processes.
pub fn own_job() -> Result<HANDLE, String> {
    new(None, None, true)
}

/// A job whose processes end when nobody has it open, which is only this process.
fn new(memory: Option<u64>, processor: Option<u32>, only_one: bool) -> Result<HANDLE, String> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if let Some(memory) = memory {
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        limits.JobMemoryLimit = memory as usize;
    }
    if only_one {
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
    }
    let mut rate = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
        ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
        ..Default::default()
    };
    rate.Anonymous.CpuRate = processor.unwrap_or(10_000);
    // SAFETY: the structure is the one of this class, and says its size.
    unsafe {
        let job = CreateJobObjectW(null(), null());
        let size = size_of_val(&limits) as u32;
        let class = JobObjectExtendedLimitInformation;
        if job.is_null()
            || SetInformationJobObject(job, class, (&raw const limits).cast(), size) == 0
            || processor.is_some()
                && SetInformationJobObject(
                    job,
                    JobObjectCpuRateControlInformation,
                    (&raw const rate).cast(),
                    size_of_val(&rate) as u32,
                ) == 0
        {
            return Err(format!(
                "a job cannot be made: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(job)
    }
}

/// The class of [`JobMemory`], which windows-sys does not name.
const JOB_MEMORY: i32 = 28;

/// `JOBOBJECT_MEMORY_USAGE_INFORMATION`: the memory of a job, now and at most.
#[derive(Default)]
#[repr(C)]
struct JobMemory {
    now: u64,
    most: u64,
}

/// What the processes of a job have used.
pub fn used(job: HANDLE) -> Usage {
    let mut times = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
    let mut memory = JobMemory::default();
    // SAFETY: each structure is the one of its class.
    unsafe {
        QueryInformationJobObject(
            job,
            JobObjectBasicAccountingInformation,
            (&raw mut times).cast(),
            size_of_val(&times) as u32,
            std::ptr::null_mut(),
        );
        QueryInformationJobObject(
            job,
            JOB_MEMORY,
            (&raw mut memory).cast(),
            size_of_val(&memory) as u32,
            std::ptr::null_mut(),
        );
    }
    let time = times.TotalUserTime + times.TotalKernelTime;
    Usage {
        uptime: Duration::ZERO,
        processor: Duration::from_nanos(time.cast_unsigned() * 100),
        memory: memory.now,
    }
}
