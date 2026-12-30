//! The machines of the hypervisor of Windows, by its Hypervisor Platform. It asks for no administrator, but the
//! feature has to be on.

#![allow(non_upper_case_globals, reason = "the names are of Windows")]

use std::ffi::c_void;
use std::io::Write;

use windows_sys::Win32::System::Hypervisor::*;

use crate::boot::{CODE, DATA, Start};
use crate::memory::Memory;
use crate::{Error, Ports};

struct Partition(WHV_PARTITION_HANDLE);

// SAFETY: the calls of Windows for it can be made from any thread.
unsafe impl Send for Partition {}
// SAFETY: the same.
unsafe impl Sync for Partition {}

impl Drop for Partition {
    fn drop(&mut self) {
        // SAFETY: it is only given back here.
        unsafe { WHvDeletePartition(self.0) };
    }
}

pub struct Machine(std::sync::Arc<Partition>);

pub struct Processor {
    partition: std::sync::Arc<Partition>,
    at: u32,
}

/// The values of registers have to be aligned like this, and those of the crate are not.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Value(WHV_REGISTER_VALUE);

fn sure(what: &str, result: i32) -> Result<(), Error> {
    match result {
        0.. => Ok(()),
        bad => Err(format!("{what}: 0x{bad:08x}").into()),
    }
}

impl Machine {
    pub fn new(memory: &Memory, processors: u32) -> Result<Self, Error> {
        let (mut there, mut size) = (0_u32, 0);
        // SAFETY: there is place for what it writes.
        let result = unsafe {
            WHvGetCapability(
                WHvCapabilityCodeHypervisorPresent,
                (&raw mut there).cast(),
                4,
                &mut size,
            )
        };
        sure("the hypervisor of Windows", result)?;
        if there == 0 {
            return Err("the hypervisor of Windows is not running".into());
        }
        let mut handle = 0;
        // SAFETY: it writes the handle there.
        sure("a machine", unsafe { WHvCreatePartition(&mut handle) })?;
        let partition = Partition(handle);
        partition.set(WHvPartitionPropertyCodeProcessorCount, processors)?;
        partition.set(
            WHvPartitionPropertyCodeLocalApicEmulationMode,
            WHvX64LocalApicEmulationModeX2Apic,
        )?;
        // What Linux knows of machines of this hypervisor, above all how fast its clocks go. Not calls to it, but those
        // that it attends by itself.
        partition.set(
            WHvPartitionPropertyCodeSyntheticProcessorFeaturesBanks,
            WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS {
                BanksCount: 1,
                Reserved0: 0,
                Anonymous: WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS_0 {
                    AsUINT64: [KNOWN & supported()?],
                },
            },
        )?;
        // SAFETY: it is the one of before.
        sure("setting it up", unsafe { WHvSetupPartition(handle) })?;
        let how = WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute;
        // SAFETY: the memory lives more than the machine: `run` makes it before.
        sure("its memory", unsafe {
            let base = memory.base().cast::<c_void>();
            WHvMapGpaRange(handle, base, 0, memory.size() as u64, how)
        })?;
        Ok(Self(std::sync::Arc::new(partition)))
    }

    pub fn processor(&self, at: u32) -> Result<Processor, Error> {
        // SAFETY: the partition is there.
        sure("a processor", unsafe {
            WHvCreateVirtualProcessor(self.0.0, at, 0)
        })?;
        Ok(Processor {
            partition: self.0.clone(),
            at,
        })
    }
}

/// By their bits in `WHV_SYNTHETIC_PROCESSOR_FEATURES`: that it is there and is the first version, the time that a
/// processor has run, the counter of time, the interrupts and the timers of it, the calls, the number of a processor, the
/// page with the time, how fast the clocks go, timers without messages, more processors, and asking others to forget
/// memory and to wake up.
const KNOWN: u64 = 0x3ff | 1 << 11 | 1 << 25 | 1 << 27 | 1 << 28 | 1 << 29;

fn supported() -> Result<u64, Error> {
    let mut all = WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS {
        BanksCount: 1,
        ..Default::default()
    };
    let (size, mut written) = (size_of_val(&all) as u32, 0);
    let what = WHvCapabilityCodeSyntheticProcessorFeaturesBanks;
    // SAFETY: there is place for what it writes.
    let result = unsafe { WHvGetCapability(what, (&raw mut all).cast(), size, &mut written) };
    sure("what the hypervisor has", result)?;
    // SAFETY: any bits are right for a number.
    Ok(unsafe { all.Anonymous.AsUINT64[0] })
}

impl Partition {
    fn set<T: Copy>(&self, what: WHV_PARTITION_PROPERTY_CODE, value: T) -> Result<(), Error> {
        let size = size_of::<T>() as u32;
        // SAFETY: it reads a value of that size.
        let result =
            unsafe { WHvSetPartitionProperty(self.0, what, (&raw const value).cast(), size) };
        sure("a property of the machine", result)
    }
}

impl Processor {
    fn set(&self, all: &[(WHV_REGISTER_NAME, WHV_REGISTER_VALUE)]) -> Result<(), Error> {
        let names: Vec<_> = all.iter().map(|(name, _)| *name).collect();
        let values: Vec<_> = all.iter().map(|(_, value)| Value(*value)).collect();
        // SAFETY: there are as many of both.
        sure("its registers", unsafe {
            WHvSetVirtualProcessorRegisters(
                self.partition.0,
                self.at,
                names.as_ptr(),
                names.len() as u32,
                values.as_ptr().cast(),
            )
        })
    }

    pub fn start(&self, start: &Start) -> Result<(), Error> {
        let number = |value| WHV_REGISTER_VALUE { Reg64: value };
        let part = |selector, attributes| WHV_REGISTER_VALUE {
            Segment: WHV_X64_SEGMENT_REGISTER {
                Base: 0,
                Limit: 0xffff_ffff,
                Selector: selector,
                Anonymous: WHV_X64_SEGMENT_REGISTER_0 {
                    Attributes: attributes,
                },
            },
        };
        let global = WHV_REGISTER_VALUE {
            Table: WHV_X64_TABLE_REGISTER {
                Pad: [0; 3],
                Limit: start.global_size,
                Base: start.global,
            },
        };
        let data = part(DATA, 0xc093);
        self.set(&[
            (WHvX64RegisterCs, part(CODE, 0xa09b)),
            (WHvX64RegisterDs, data),
            (WHvX64RegisterEs, data),
            (WHvX64RegisterSs, data),
            (WHvX64RegisterGdtr, global),
            (WHvX64RegisterCr0, number(0x8000_0011)),
            (WHvX64RegisterCr3, number(start.tables)),
            (WHvX64RegisterCr4, number(0x20)),
            (WHvX64RegisterEfer, number(0x500)),
            (WHvX64RegisterRip, number(start.entry)),
            (WHvX64RegisterRsi, number(start.parameters)),
            (WHvX64RegisterRflags, number(2)),
        ])
    }

    pub fn run<W: Write>(&self, ports: &Ports<W>) -> Result<(), Error> {
        let mut exit = WHV_RUN_VP_EXIT_CONTEXT::default();
        let size = size_of_val(&exit) as u32;
        while !ports.ended() {
            // SAFETY: there is place for what it tells.
            sure("running it", unsafe {
                WHvRunVirtualProcessor(self.partition.0, self.at, (&raw mut exit).cast(), size)
            })?;
            let context = &exit.VpContext;
            // The low half of it is how long the instruction is.
            let next = context.Rip + u64::from(context._bitfield & 0xf);
            match exit.ExitReason {
                WHvRunVpExitReasonX64IoPortAccess => {
                    // SAFETY: it is what it tells in this case.
                    let access = unsafe { exit.Anonymous.IoPortAccess };
                    self.port(&access, next, ports)?;
                }
                WHvRunVpExitReasonCanceled | WHvRunVpExitReasonX64Halt => {}
                WHvRunVpExitReasonMemoryAccess => {
                    // SAFETY: the same.
                    let at = unsafe { exit.Anonymous.MemoryAccess.Gpa };
                    return Err(format!("the machine used what is not there, at {at:x}").into());
                }
                WHvRunVpExitReasonUnrecoverableException => return Err("the machine broke".into()),
                other => return Err(format!("the machine stopped: {other}").into()),
            }
        }
        Ok(())
    }

    fn port<W: Write>(
        &self,
        access: &WHV_X64_IO_PORT_ACCESS_CONTEXT,
        next: u64,
        ports: &Ports<W>,
    ) -> Result<(), Error> {
        // SAFETY: both see the same bits.
        let how = unsafe { access.AccessInfo.AsUINT32 };
        let (writes, size, many) = (how & 1 != 0, (how >> 1 & 7) as usize, how >> 4 & 3 != 0);
        if many || !matches!(size, 1 | 2 | 4) {
            return Err("the machine used a port in a way that is not known".into());
        }
        let mut value = access.Rax.to_le_bytes();
        if writes {
            ports.write(access.PortNumber, &value[..size]);
        } else {
            ports.read(access.PortNumber, &mut value[..size]);
            // Those of 32 bits leave the rest empty.
            if size == 4 {
                value[4..].fill(0);
            }
        }
        let number = |value| WHV_REGISTER_VALUE { Reg64: value };
        self.set(&[
            (WHvX64RegisterRip, number(next)),
            (WHvX64RegisterRax, number(u64::from_le_bytes(value))),
        ])
    }

    /// Makes it leave, or not enter if it is about to.
    pub fn stop(&self) {
        // SAFETY: the partition is there.
        unsafe { WHvCancelRunVirtualProcessor(self.partition.0, self.at, 0) };
    }
}
