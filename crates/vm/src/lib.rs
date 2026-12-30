//! Small machines with a Linux of their own, on the hypervisor that the system has: KVM on Linux, and the one of
//! Hyper-V on Windows. They are only for what asks for them.

#![cfg(all(target_arch = "x86_64", any(target_os = "linux", windows)))]

mod boot;
mod clock;
#[cfg_attr(target_os = "linux", path = "host/kvm.rs")]
#[cfg_attr(windows, path = "host/whp.rs")]
mod host;
mod memory;
mod serial;

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

/// Why a machine could not be, or did not end well.
pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// What a machine is made of.
pub struct Plan {
    /// A Linux as ELF, not compressed.
    pub kernel: Vec<u8>,
    /// Its first files, as cpio.
    pub files: Vec<u8>,
    /// What it is told as it starts.
    pub arguments: String,
    /// In bytes.
    pub memory: usize,
    /// How many.
    pub processors: u32,
}

/// What its programs talk with through ports. All its processors share it.
struct Ports<W> {
    serial: Mutex<serial::Serial<W>>,
    /// What was asked for of the clock.
    chosen: AtomicU8,
    ended: AtomicBool,
}

impl<W: std::io::Write> Ports<W> {
    fn write(&self, port: u16, data: &[u8]) {
        match port {
            clock::CHOOSE => self.chosen.store(data[0] & 0x7f, Ordering::Relaxed),
            boot::END => self.ended.store(true, Ordering::Release),
            serial::FIRST..=serial::LAST => {
                let mut serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
                serial.write(port - serial::FIRST, data[0]);
            }
            _ => {}
        }
    }

    fn read(&self, port: u16, data: &mut [u8]) {
        data.fill(0xff);
        match port {
            clock::DATA => data[0] = clock::now(self.chosen.load(Ordering::Relaxed)),
            serial::FIRST..=serial::LAST => {
                let serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
                data[0] = serial.read(port - serial::FIRST);
            }
            _ => {}
        }
    }

    fn ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }
}

/// Runs one until it ends, with what it says in its console going there.
pub fn run<W: std::io::Write + Send>(plan: &Plan, console: W) -> Result<(), Error> {
    let memory = memory::Memory::new(plan.memory)?;
    let start = boot::load(&memory, plan)?;
    let machine = host::Machine::new(&memory, plan.processors)?;
    let ports = Ports {
        serial: Mutex::new(serial::Serial::new(console)),
        chosen: AtomicU8::new(0),
        ended: AtomicBool::new(false),
    };
    let processors: Vec<_> = (0..plan.processors)
        .map(|i| machine.processor(i))
        .collect::<Result<_, _>>()?;
    processors[0].start(&start)?;
    std::thread::scope(|threads| {
        let all: Vec<_> = processors
            .iter()
            .map(|one| {
                let (ports, processors) = (&ports, &processors);
                threads.spawn(move || {
                    let end = one.run(ports);
                    // The first that ends takes the others with it.
                    ports.ended.store(true, Ordering::Release);
                    processors.iter().for_each(host::Processor::stop);
                    end
                })
            })
            .collect();
        let ends: Vec<_> = all.into_iter().map(|t| t.join()).collect();
        ends.into_iter()
            .try_for_each(|end| end.map_err(|_| "a processor of the machine was lost")?)
    })
}
