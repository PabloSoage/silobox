//! The machines of KVM.

use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use kvm_bindings::{KVM_MAX_CPUID_ENTRIES, kvm_msi, kvm_segment, kvm_userspace_memory_region};
use kvm_ioctls::{Kvm, VcpuExit, VcpuFd, VmFd};

use crate::boot::{CODE, DATA, Start};
use crate::memory::{FIRST, Memory, REST};
use crate::pci::Interrupts;
use crate::{Board, Error};

pub struct Machine {
    kvm: Kvm,
    vm: VmFd,
}

pub struct Processor {
    fd: Mutex<VcpuFd>,
    /// Where it is told not to enter again, that is in memory shared with the kernel.
    leave: *const AtomicU8,
    /// The thread that runs it, or 0.
    thread: AtomicU64,
}

// SAFETY: what makes them not so is `leave`, which lives as long as `fd` and is only used as an atomic.
unsafe impl Send for Processor {}
// SAFETY: the same.
unsafe impl Sync for Processor {}

/// Whether it can be used.
pub fn check() -> Result<(), Error> {
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
    {
        Ok(_) => Ok(()),
        Err(e) => Err(format!("KVM cannot be used: /dev/kvm: {e}").into()),
    }
}

/// What Linux has to be told of these machines.
pub fn arguments() -> String {
    String::new()
}

impl Machine {
    pub fn new(memory: &Memory, _processors: u32) -> Result<Self, Error> {
        let kvm = Kvm::new().map_err(|e| format!("/dev/kvm: {e}"))?;
        let vm = kvm.create_vm()?;
        // Out of the memory of the machine, for what old processors of Intel need.
        vm.set_tss_address(0xfffb_d000)?;
        vm.create_irq_chip()?;
        let (all, here) = (memory.size() as u64, memory.base() as u64);
        for (slot, to, from, end) in [(0, 0, 0, all.min(FIRST)), (1, REST, FIRST, all)] {
            if from >= end {
                continue;
            }
            let region = kvm_userspace_memory_region {
                slot,
                flags: 0,
                guest_phys_addr: to,
                memory_size: end - from,
                userspace_addr: here + from,
            };
            // SAFETY: the memory lives more than the machine: `run` makes it before.
            unsafe { vm.set_user_memory_region(region)? };
        }
        // SAFETY: a handler that does nothing, only so that the signal cuts what waits.
        unsafe {
            let mut how: libc::sigaction = std::mem::zeroed();
            how.sa_sigaction = nothing as *const () as usize;
            if libc::sigaction(libc::SIGRTMIN(), &how, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        Ok(Self { kvm, vm })
    }

    pub fn processor(&self, i: u32) -> Result<Processor, Error> {
        let mut fd = self.vm.create_vcpu(u64::from(i))?;
        let mut about = self.kvm.get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)?;
        for leaf in about.as_mut_slice() {
            match leaf.function {
                1 => leaf.ebx = leaf.ebx & 0x00ff_ffff | i << 24,
                0xb | 0x1f => leaf.edx = i,
                _ => {}
            }
        }
        fd.set_cpuid2(&about)?;
        let leave = &raw const fd.get_kvm_run().immediate_exit;
        Ok(Processor {
            fd: Mutex::new(fd),
            leave: leave.cast(),
            thread: AtomicU64::new(0),
        })
    }
}

impl Interrupts for Machine {
    fn send(&self, to: u64, data: u32) {
        let message = kvm_msi {
            address_lo: to as u32,
            address_hi: (to >> 32) as u32,
            data,
            ..Default::default()
        };
        // It fails if there is not such a processor, and then a card would not know it either.
        let _ = self.vm.signal_msi(message);
    }
}

extern "C" fn nothing(_: i32) {}

impl Processor {
    pub fn start(&self, start: &Start) -> Result<(), Error> {
        let fd = self.fd.lock().unwrap_or_else(|e| e.into_inner());
        let mut special = fd.get_sregs()?;
        let part = |selector, kind, l, db| kvm_segment {
            limit: 0xffff_ffff,
            selector,
            type_: kind,
            present: 1,
            db,
            s: 1,
            l,
            g: 1,
            ..Default::default()
        };
        special.cs = part(CODE, 11, 1, 0);
        let data = part(DATA, 3, 0, 1);
        (special.ds, special.es, special.ss) = (data, data, data);
        special.gdt.base = start.global;
        special.gdt.limit = start.global_size;
        special.cr0 = 0x8000_0011;
        special.cr3 = start.tables;
        special.cr4 = 0x20;
        special.efer = 0x500;
        fd.set_sregs(&special)?;
        let mut registers = fd.get_regs()?;
        registers.rip = start.entry;
        registers.rsi = start.parameters;
        registers.rflags = 2;
        fd.set_regs(&registers)?;
        Ok(())
    }

    pub fn run<W: Write>(&self, board: &Board<W>) -> Result<(), Error> {
        let mut fd = self.fd.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: it only asks who this is.
        let own = unsafe { libc::pthread_self() };
        self.thread.store(own as u64, Ordering::SeqCst);
        let end = loop {
            if board.ended() {
                break Ok(());
            }
            match fd.run() {
                Ok(VcpuExit::IoOut(port, data)) => board.write_port(port, data),
                Ok(VcpuExit::IoIn(port, data)) => board.read_port(port, data),
                Ok(VcpuExit::MmioRead(at, data)) => board.bus.read(at, data),
                Ok(VcpuExit::MmioWrite(at, data)) => board.bus.write(at, data),
                Ok(VcpuExit::Hlt) => {}
                Ok(VcpuExit::Shutdown) => break Err("the machine broke".into()),
                Ok(other) => break Err(format!("the machine stopped: {other:?}").into()),
                Err(e) if matches!(e.errno(), libc::EINTR | libc::EAGAIN) => {}
                Err(e) => break Err(e.into()),
            }
        };
        self.thread.store(0, Ordering::SeqCst);
        end
    }

    /// Makes it leave, or not enter if it is about to.
    pub fn stop(&self) {
        // SAFETY: it lives as long as `fd`, and the kernel reads it as it enters.
        unsafe { (*self.leave).store(1, Ordering::SeqCst) };
        let thread = self.thread.load(Ordering::SeqCst);
        if thread != 0 {
            // SAFETY: the threads of all are waited for after they have called this, so it is there.
            unsafe { libc::pthread_kill(thread as libc::pthread_t, libc::SIGRTMIN()) };
        }
    }
}
