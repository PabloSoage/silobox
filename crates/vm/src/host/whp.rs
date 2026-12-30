//! The machines of the hypervisor of Windows, by its Hypervisor Platform. It asks for no administrator, but the
//! feature has to be on.

#![allow(non_upper_case_globals, reason = "the names are of Windows")]

use std::ffi::c_void;
use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

use windows_sys::Win32::System::Hypervisor::*;

use crate::boot::{CODE, DATA, Start};
use crate::memory::{self, Memory};
use crate::pci::Interrupts;
use crate::{Board, Error};

struct Partition(WHV_PARTITION_HANDLE);

/// How much memory a machine gets at once, when it uses something of it for the first time. If all is there from the start,
/// Windows gives it page by page, and each one takes 8 us; so, less than a quarter of one, and only what is used is taken.
const PIECE: u64 = memory::PIECE as u64;

/// The memory that a machine is to have.
struct Given {
    base: *mut u8,
    size: u64,
    /// Which pieces it has already.
    given: Mutex<Vec<bool>>,
}

// SAFETY: it only says where the memory is.
unsafe impl Send for Given {}
// SAFETY: the same.
unsafe impl Sync for Given {}

impl Given {
    /// Gives the piece where something is. More than one processor can ask for the same.
    fn give(&self, to: &Partition, at: u64) -> Result<(), Error> {
        let Some(from) = memory::place(self.size, at) else {
            return Err("it is out of the memory of the machine".into());
        };
        let which = from / PIECE;
        let mut given = self.given.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(one) = given.get_mut(which as usize).filter(|one| !**one) else {
            return Ok(());
        };
        let range = WHV_MEMORY_RANGE_ENTRY {
            GuestAddress: at / PIECE * PIECE,
            SizeInBytes: PIECE.min(self.size - which * PIECE),
        };
        let how = WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute;
        let all = WHV_ADVISE_GPA_RANGE_POPULATE {
            AccessType: WHvMemoryAccessWrite,
            ..Default::default()
        };
        memory::take(self.base, self.size as usize, which as usize)?;
        // SAFETY: the piece is inside, and the memory lives more than the machine: `run` makes it before. The second only
        // makes it faster, so if it does not know how there is nothing to do.
        sure("its memory", unsafe {
            let base = self.base.add((which * PIECE) as usize).cast::<c_void>();
            let done = WHvMapGpaRange(to.0, base, range.GuestAddress, range.SizeInBytes, how);
            if done >= 0 {
                let size = size_of_val(&all) as u32;
                let what = WHvAdviseGpaRangeCodePopulate;
                WHvAdviseGpaRange(to.0, &range, 1, what, (&raw const all).cast(), size);
            }
            done
        })?;
        *one = true;
        Ok(())
    }
}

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

pub struct Machine(Arc<Partition>, Arc<Given>);

pub struct Processor {
    partition: Arc<Partition>,
    memory: Arc<Given>,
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

/// Whether that feature of Windows is on. If it is not, there is nobody to call.
pub fn check() -> Result<(), Error> {
    use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
    let name: Vec<u16> = "winhvplatform.dll\0".encode_utf16().collect();
    // SAFETY: the name ends with a zero. It is not taken away again.
    let there = unsafe {
        LoadLibraryExW(
            name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if there.is_null() {
        return Err(
            "Windows Hypervisor Platform is off: it is one of the features of Windows".into(),
        );
    }
    Ok(())
}

/// What Linux has to be told of these machines. It does not trust the clock of the processors on this hypervisor, so it
/// would measure each one, that takes 80 ms.
pub fn arguments() -> String {
    /// As the kernel is built.
    const TICKS: u64 = 250;
    let (mut speed, mut written) = (0_u64, 0);
    let what = WHvCapabilityCodeProcessorClockFrequency;
    // SAFETY: there is place for what it writes.
    let result = unsafe { WHvGetCapability(what, (&raw mut speed).cast(), 8, &mut written) };
    match result {
        0.. if speed > 0 => format!("lpj={}", speed / TICKS),
        _ => String::new(),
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
        let size = memory.size() as u64;
        let memory = Given {
            base: memory.base(),
            size,
            given: Mutex::new(vec![false; size.div_ceil(PIECE) as usize]),
        };
        Ok(Self(Arc::new(partition), Arc::new(memory)))
    }

    pub fn processor(&self, at: u32) -> Result<Processor, Error> {
        // SAFETY: the partition is there.
        sure("a processor", unsafe {
            WHvCreateVirtualProcessor(self.0.0, at, 0)
        })?;
        Ok(Processor {
            partition: self.0.clone(),
            memory: self.1.clone(),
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

    pub fn run<W: Write>(&self, board: &Board<W>) -> Result<(), Error> {
        let mut exit = WHV_RUN_VP_EXIT_CONTEXT::default();
        let size = size_of_val(&exit) as u32;
        while !board.ended() {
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
                    self.port(&access, next, board)?;
                }
                WHvRunVpExitReasonCanceled | WHvRunVpExitReasonX64Halt => {}
                WHvRunVpExitReasonMemoryAccess => {
                    // SAFETY: the same.
                    let access = unsafe { exit.Anonymous.MemoryAccess };
                    if memory::place(self.memory.size, access.Gpa).is_some() {
                        self.memory.give(&self.partition, access.Gpa)?;
                    } else {
                        self.memory(&access, context.Rip, board)?;
                    }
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
        board: &Board<W>,
    ) -> Result<(), Error> {
        // SAFETY: both see the same bits.
        let how = unsafe { access.AccessInfo.AsUINT32 };
        let (writes, size, many) = (how & 1 != 0, (how >> 1 & 7) as usize, how >> 4 & 3 != 0);
        if many || !matches!(size, 1 | 2 | 4) {
            return Err("the machine used a port in a way that is not known".into());
        }
        let mut value = access.Rax.to_le_bytes();
        if writes {
            board.write_port(access.PortNumber, &value[..size]);
        } else {
            board.read_port(access.PortNumber, &mut value[..size]);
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

    /// Does what an instruction wanted with the memory of a device. The hypervisor only says which instruction it is, and
    /// Linux only uses for this the simplest ones.
    fn memory<W: Write>(
        &self,
        access: &WHV_MEMORY_ACCESS_CONTEXT,
        rip: u64,
        board: &Board<W>,
    ) -> Result<(), Error> {
        use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};
        let bytes = &access.InstructionBytes[..usize::from(access.InstructionByteCount.min(16))];
        let one = Decoder::with_ip(64, bytes, rip, DecoderOptions::NONE).decode();
        let unknown = || {
            let at = access.Gpa;
            Error::from(format!(
                "the machine used what is at {at:x} in a way that is not known: {bytes:x?}"
            ))
        };
        let size = one.memory_size().size();
        if one.is_invalid() || !matches!(size, 1 | 2 | 4 | 8) {
            return Err(unknown());
        }
        let moves = one.mnemonic() == Mnemonic::Mov;
        let mut value = [0; 8];
        let mut after = vec![(
            WHvX64RegisterRip,
            WHV_REGISTER_VALUE {
                Reg64: one.next_ip(),
            },
        )];
        if moves && one.op0_kind() == OpKind::Memory {
            value = match one.op1_kind() {
                OpKind::Register => {
                    let (name, shift) = general(one.op1_register()).ok_or_else(unknown)?;
                    (self.get(name)? >> shift).to_le_bytes()
                }
                _ => one.try_immediate(1).map_err(|_| unknown())?.to_le_bytes(),
            };
            board.bus.write(access.Gpa, &value[..size]);
        } else if (moves || one.mnemonic() == Mnemonic::Movzx) && one.op1_kind() == OpKind::Memory {
            board.bus.read(access.Gpa, &mut value[..size]);
            let to = one.op0_register();
            let (name, shift) = general(to).ok_or_else(unknown)?;
            let value = u64::from_le_bytes(value);
            // Those of 32 bits leave the other half empty, and the smaller ones, the rest as it was.
            let all = match to.size() {
                4 | 8 => value,
                small => {
                    let part = ((1 << (small * 8)) - 1) << shift;
                    self.get(name)? & !part | value << shift & part
                }
            };
            after.push((name, WHV_REGISTER_VALUE { Reg64: all }));
        } else {
            return Err(unknown());
        }
        self.set(&after)
    }

    fn get(&self, name: WHV_REGISTER_NAME) -> Result<u64, Error> {
        let mut value = Value(WHV_REGISTER_VALUE::default());
        // SAFETY: there is place for one.
        sure("its registers", unsafe {
            WHvGetVirtualProcessorRegisters(
                self.partition.0,
                self.at,
                &name,
                1,
                (&raw mut value).cast(),
            )
        })?;
        // SAFETY: it is a number.
        Ok(unsafe { value.0.Reg64 })
    }

    /// Makes it leave, or not enter if it is about to.
    pub fn stop(&self) {
        // SAFETY: the partition is there.
        unsafe { WHvCancelRunVirtualProcessor(self.partition.0, self.at, 0) };
    }
}

/// The whole register that one is part of, and where in it.
fn general(register: iced_x86::Register) -> Option<(WHV_REGISTER_NAME, u32)> {
    use iced_x86::Register;
    let whole = register.full_register();
    let at = whole
        .is_gpr64()
        .then(|| whole.number() as WHV_REGISTER_NAME)?;
    let high = matches!(
        register,
        Register::AH | Register::BH | Register::CH | Register::DH
    );
    Some((WHvX64RegisterRax + at, if high { 8 } else { 0 }))
}

impl Interrupts for Machine {
    /// As "Message Signalled Interrupts" of the manuals of the processors say.
    fn send(&self, to: u64, data: u32) {
        let logical = to >> 2 & 1;
        let (kind, level) = (u64::from(data >> 8 & 7), u64::from(data >> 15 & 1));
        let interrupt = WHV_INTERRUPT_CONTROL {
            _bitfield: kind | logical << 8 | level << 12,
            // The high half has the rest of the number, where there are more than 255.
            Destination: (to >> 12 & 0xff) as u32 | (to >> 32) as u32 & 0xffff_ff00,
            Vector: data & 0xff,
        };
        let size = size_of_val(&interrupt) as u32;
        // SAFETY: it only reads it. It fails if there is not such a processor, and then a card would not know it either.
        unsafe { WHvRequestInterrupt(self.0.0, &interrupt, size) };
    }
}
