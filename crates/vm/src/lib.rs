//! Small machines with a Linux of their own, on the hypervisor that the system has: KVM on Linux, and the one of
//! Hyper-V on Windows. They are only for what asks for them.

#![cfg(all(target_arch = "x86_64", any(target_os = "linux", windows)))]

mod boot;
mod clock;
pub mod container;
mod disk;
mod folders;
mod fuse;
#[cfg_attr(target_os = "linux", path = "host/kvm.rs")]
#[cfg_attr(windows, path = "host/whp.rs")]
mod host;
mod layers;
mod memory;
mod moves;
mod net;
mod pci;
mod queue;
mod scratch;
mod serial;
mod sockets;

pub use net::Network;
pub use sockets::{Socket, Sockets};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

/// Why a machine could not be, or did not end well.
pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// What a machine is made of.
pub struct Plan {
    /// A Linux as ELF, not compressed.
    pub kernel: Vec<u8>,
    /// Its first files, as cpio.
    pub first_files: Vec<u8>,
    /// What it is told as it starts.
    pub arguments: String,
    /// In bytes.
    pub memory: usize,
    /// How many.
    pub processors: u32,
    /// The folder of the computer where its first disk is, which is empty and is gone with it.
    pub scratch: Option<std::path::PathBuf>,
    /// Its disks, that are files, and whether each one is only to be read.
    pub disks: Vec<(std::fs::File, bool)>,
    /// The layers of an image, each one in a file as those of Windows and macOS. It can mount them by the name `layers`.
    pub layers: Vec<std::path::PathBuf>,
    /// Folders and files of this computer that it can use. They are in what it can mount by the name `folders`, by their
    /// place here.
    pub folders: Vec<silobox_common::Folder>,
    /// Its network, if it has one.
    pub network: Option<Network>,
    /// What it can talk by with who runs it.
    pub sockets: Sockets,
}

/// All that there is beside its processors and its memory.
struct Board<W> {
    bus: pci::Bus,
    serial: Mutex<serial::Serial<W>>,
    /// What was asked for of the clock.
    chosen: AtomicU8,
    ended: AtomicBool,
}

impl<W: std::io::Write> Board<W> {
    fn write_port(&self, port: u16, data: &[u8]) {
        match port {
            clock::CHOOSE => self.chosen.store(data[0] & 0x7f, Ordering::Relaxed),
            pci::ADDRESS..=0xcff => self.bus.write_port(port, data),
            boot::END => self.ended.store(true, Ordering::Release),
            serial::FIRST..=serial::LAST => {
                let mut serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
                serial.write(port - serial::FIRST, data[0]);
            }
            _ => {}
        }
    }

    fn read_port(&self, port: u16, data: &mut [u8]) {
        data.fill(0xff);
        match port {
            pci::ADDRESS..=0xcff => self.bus.read_port(port, data),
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
pub fn run<W: std::io::Write + Send>(plan: Plan, console: W) -> Result<(), Error> {
    // Whatever happens, nobody goes on waiting for it.
    struct End(Sockets);
    impl Drop for End {
        fn drop(&mut self) {
            self.0.end();
        }
    }
    let end = End(plan.sockets.clone());
    host::check()?;
    let memory = memory::Memory::new(plan.memory)?;
    let start = boot::load(&memory, &plan)?;
    let machine = host::Machine::new(&memory, plan.processors)?;
    let mut devices: Vec<Box<dyn pci::Device>> = Vec::new();
    if let Some(folder) = plan.scratch {
        let file = scratch::new(&folder).map_err(|e| format!("its disk: {e}"))?;
        devices.push(Box::new(disk::Disk::new(file, disk::Use::Scratch)?));
    }
    for (file, read_only) in plan.disks {
        let how = if read_only {
            disk::Use::Read
        } else {
            disk::Use::Keep
        };
        devices.push(Box::new(disk::Disk::new(file, how)?));
    }
    if !plan.layers.is_empty() {
        let layers = layers::Layers::open(&plan.layers)?;
        devices.push(Box::new(fuse::Share::new(
            "layers",
            layers,
            plan.processors,
        )));
    }
    if !plan.folders.is_empty() {
        let folders = folders::Folders::new(&plan.folders)?;
        devices.push(Box::new(fuse::Share::new(
            "folders",
            folders,
            plan.processors,
        )));
    }
    if let Some(network) = plan.network {
        devices.push(Box::new(net::Card::new(network)?));
    }
    devices.push(Box::new(sockets::Card::new(end.0.clone())));
    let board = Board {
        bus: pci::Bus::new(devices),
        serial: Mutex::new(serial::Serial::new(console)),
        chosen: AtomicU8::new(0),
        ended: AtomicBool::new(false),
    };
    let processors: Vec<_> = (0..plan.processors)
        .map(|i| machine.processor(i))
        .collect::<Result<_, _>>()?;
    processors[0].start(&start)?;
    std::thread::scope(|threads| {
        for i in 0..board.bus.len() {
            let (bus, memory, machine) = (&board.bus, &memory, &machine);
            threads.spawn(move || bus.serve(i, memory, machine));
        }
        let all: Vec<_> = processors
            .iter()
            .map(|one| {
                let (board, processors) = (&board, &processors);
                threads.spawn(move || {
                    let end = one.run(board);
                    // The first that ends takes the others with it.
                    board.ended.store(true, Ordering::Release);
                    processors.iter().for_each(host::Processor::stop);
                    end
                })
            })
            .collect();
        let ends: Vec<_> = all.into_iter().map(|t| t.join()).collect();
        board.bus.end();
        ends.into_iter()
            .try_for_each(|end| end.map_err(|_| "a processor of the machine was lost")?)
    })
}
