//! The devices that Linux finds in PCI, all of them of virtio (version 1.3 of its specification, "Virtio Over PCI Bus").
//! They only have interrupts by messages, as there is not a chip for others.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use crate::memory::Memory;
use crate::queue::{Chain, Queue, SIZE};

pub const ADDRESS: u16 = 0xcf8;
pub const DATA: u16 = 0xcfc;
/// Where what they have in memory is. Each one has as much as `ROOM`.
pub const FIRST: u64 = 0xd000_0000;
const ROOM: u64 = 0x4000;

const COMMON: u64 = 0;
const REASON: u64 = 0x800;
const OWN: u64 = 0x1000;
const NOTIFY: u64 = 0x2000;
const MESSAGES: u64 = 0x3000;
const PENDING: u64 = 0x3800;

/// The number that says that something has no message.
const NONE: u16 = 0xffff;
/// It is of version 1, without which there is nothing to talk about.
const VERSION_1: u64 = 1 << 32;
/// The pieces of something can be written in another place, so that more fit.
const INDIRECT: u64 = 1 << 28;
const NEEDS_RESET: u8 = 0x40;
const DRIVER_OK: u8 = 4;

/// What a device does.
pub trait Device: Send {
    /// Its number in virtio.
    fn kind(&self) -> u16;
    /// What kind of device it is for PCI.
    fn class(&self) -> u32;
    fn features(&self) -> u64;
    fn queues(&self) -> usize;
    /// What it tells of itself.
    fn about(&self) -> &[u8];
    /// Does what has come by a queue, and says how much it has written. Without that there is nothing to say for now, and
    /// it is asked again when the bell rings.
    fn serve(&mut self, queue: usize, chain: &Chain) -> Option<u32>;
    /// Gives it the bell, before anything else.
    fn take_bell(&mut self, _: Bell) {}
}

/// What makes a device be asked again for a queue.
#[derive(Clone)]
pub struct Bell(Arc<Shared>);

impl Bell {
    pub fn ring(&self, queue: usize) {
        self.0.lock().called |= 1 << queue;
        self.0.wake.notify_one();
    }
}

/// What is known of a device, and who waits for something new.
struct Shared {
    state: Mutex<State>,
    wake: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Who gives interrupts to the processors.
pub trait Interrupts: Send + Sync {
    /// The message is what a card would write in memory, and where.
    fn send(&self, to: u64, data: u32);
}

#[derive(Default)]
struct State {
    status: u8,
    offered: u32,
    taken: u32,
    features: u64,
    selected: u16,
    /// The message for when it changes itself.
    changed: u16,
    queues: Vec<Queue>,
    messages: Vec<[u32; 4]>,
    messages_on: bool,
    /// Those of messages that could not go out.
    pending: u64,
    /// The queues that have something new.
    called: u64,
    command: u16,
    bar: u32,
    /// How many times it has been started again.
    age: u32,
    ended: bool,
}

/// One device in its place.
struct Slot {
    kind: u16,
    class: u32,
    features: u64,
    about: Vec<u8>,
    shared: Arc<Shared>,
    device: Mutex<Box<dyn Device>>,
}

/// All of them.
pub struct Bus {
    slots: Vec<Slot>,
    address: AtomicU32,
}

impl Bus {
    pub fn new(devices: Vec<Box<dyn Device>>) -> Self {
        let slot = |(i, mut device): (usize, Box<dyn Device>)| {
            let state = State {
                bar: (FIRST + i as u64 * ROOM) as u32,
                queues: (0..device.queues()).map(|_| Queue::new()).collect(),
                messages: vec![[0, 0, 0, 1]; device.queues() + 1],
                changed: NONE,
                ..State::default()
            };
            let shared = Arc::new(Shared {
                state: Mutex::new(state),
                wake: Condvar::new(),
            });
            device.take_bell(Bell(shared.clone()));
            Slot {
                kind: device.kind(),
                class: device.class(),
                features: device.features() | VERSION_1 | INDIRECT,
                about: device.about().to_vec(),
                shared,
                device: Mutex::new(device),
            }
        };
        Self {
            slots: devices.into_iter().enumerate().map(slot).collect(),
            address: AtomicU32::new(0),
        }
    }

    /// How many threads they need, each one with `serve`.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Does what is asked for of one until the end of the machine.
    pub fn serve(&self, at: usize, memory: &Memory, interrupts: &dyn Interrupts) {
        self.slots[at].serve(memory, interrupts);
    }

    pub fn end(&self) {
        for slot in &self.slots {
            slot.lock().ended = true;
            slot.shared.wake.notify_all();
        }
    }

    /// The device and the register that the address says. The first place is of the bridge.
    fn chosen(&self) -> Option<(Option<&Slot>, usize)> {
        let address = self.address.load(Ordering::Relaxed);
        let (on, bus) = (address >> 31, address >> 16 & 0xff);
        let (device, function) = ((address >> 11 & 0x1f) as usize, address >> 8 & 7);
        if on == 0 || bus != 0 || function != 0 {
            return None;
        }
        let register = (address & 0xfc) as usize;
        match device {
            0 => Some((None, register)),
            _ => Some((Some(self.slots.get(device - 1)?), register)),
        }
    }

    pub fn read_port(&self, port: u16, data: &mut [u8]) {
        data.fill(0xff);
        if port == ADDRESS && data.len() == 4 {
            data.copy_from_slice(&self.address.load(Ordering::Relaxed).to_le_bytes());
        } else if port >= DATA
            && let Some((slot, register)) = self.chosen()
        {
            let all = match slot {
                Some(slot) => slot.configuration(),
                None => bridge(),
            };
            let at = register + usize::from(port - DATA);
            if let Some(from) = all.get(at..at + data.len()) {
                data.copy_from_slice(from);
            }
        }
    }

    pub fn write_port(&self, port: u16, data: &[u8]) {
        if port == ADDRESS {
            if let Ok(all) = data.try_into() {
                self.address
                    .store(u32::from_le_bytes(all), Ordering::Relaxed);
            }
        } else if port >= DATA
            && let Some((Some(slot), register)) = self.chosen()
        {
            slot.configure(register + usize::from(port - DATA), data);
        }
    }

    fn at(&self, address: u64) -> Option<(&Slot, u64)> {
        self.slots.iter().find_map(|slot| {
            let state = slot.lock();
            let from = u64::from(state.bar);
            let on = state.command & 2 != 0 && (from..from + ROOM).contains(&address);
            on.then_some((slot, address - from))
        })
    }

    pub fn read(&self, address: u64, data: &mut [u8]) {
        data.fill(0xff);
        if let Some((slot, at)) = self.at(address) {
            slot.read(at, data);
        }
    }

    pub fn write(&self, address: u64, data: &[u8]) {
        if let Some((slot, at)) = self.at(address) {
            slot.write(at, data);
        }
    }
}

/// What is said of what joins PCI with the processors, that does nothing.
fn bridge() -> [u8; 256] {
    let mut all = [0; 256];
    all[..4].copy_from_slice(&[0x86, 0x80, 0x37, 0x12]);
    all[11] = 6;
    all
}

impl Slot {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.shared.lock()
    }

    /// What PCI says of it.
    fn configuration(&self) -> [u8; 256] {
        let state = self.lock();
        let mut all = [0; 256];
        let mut put = |at: usize, data: &[u8]| all[at..at + data.len()].copy_from_slice(data);
        put(0, &0x1af4_u16.to_le_bytes());
        put(2, &(0x1040 + self.kind).to_le_bytes());
        put(4, &state.command.to_le_bytes());
        // It has a list of what it can do.
        put(6, &[0x10]);
        put(8, &(self.class << 8 | 1).to_le_bytes());
        put(0x10, &state.bar.to_le_bytes());
        put(0x2c, &0x1af4_u16.to_le_bytes());
        put(0x2e, &0x1100_u16.to_le_bytes());
        put(0x34, &[0x40]);
        let mut at = 0x40;
        let parts = [
            (1, COMMON, 0x38),
            (3, REASON, 1),
            (4, OWN, self.about.len() as u32),
            (2, NOTIFY, state.queues.len() as u32 * 4),
        ];
        for (kind, offset, size) in parts {
            let next = at + if kind == 2 { 20 } else { 16 };
            put(at, &[9, next as u8, (next - at) as u8, kind]);
            put(at + 8, &(offset as u32).to_le_bytes());
            put(at + 12, &size.to_le_bytes());
            if kind == 2 {
                // How far the place of each queue is from the one before.
                put(at + 16, &4_u32.to_le_bytes());
            }
            at = next;
        }
        let control = (state.messages.len() as u16 - 1) | (u16::from(state.messages_on) << 15);
        put(at, &[0x11, 0]);
        put(at + 2, &control.to_le_bytes());
        put(at + 4, &(MESSAGES as u32).to_le_bytes());
        put(at + 8, &(PENDING as u32).to_le_bytes());
        all
    }

    fn configure(&self, at: usize, data: &[u8]) {
        let mut state = self.lock();
        match (at, data) {
            (4, [low, high, ..]) => state.command = u16::from_le_bytes([*low, *high]) & 0x406,
            (0x10, data) if data.len() == 4 => {
                let value = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                state.bar = value & !(ROOM as u32 - 1);
            }
            // The high half of the first word of its messages: whether they are on.
            (MESSAGES_CONTROL, [_, high]) => state.messages_on = high & 0x80 != 0,
            (at, data) if at == MESSAGES_CONTROL - 2 && data.len() == 4 => {
                state.messages_on = data[3] & 0x80 != 0;
            }
            _ => {}
        }
    }

    fn read(&self, at: u64, data: &mut [u8]) {
        let state = self.lock();
        let from = |all: &[u8], at: u64, data: &mut [u8]| {
            data.fill(0);
            let at = at as usize;
            if let Some(from) = all.get(at..at + data.len()) {
                data.copy_from_slice(from);
            }
        };
        match at {
            COMMON..REASON => from(&self.common(&state), at, data),
            OWN..NOTIFY => from(&self.about, at - OWN, data),
            MESSAGES..PENDING => {
                let all: Vec<u8> = state
                    .messages
                    .iter()
                    .flatten()
                    .flat_map(|w| w.to_le_bytes())
                    .collect();
                from(&all, at - MESSAGES, data);
            }
            PENDING.. => from(&state.pending.to_le_bytes(), at - PENDING, data),
            _ => data.fill(0),
        }
    }

    fn common(&self, state: &State) -> [u8; 0x38] {
        let mut all = [0; 0x38];
        let mut put = |at: usize, data: &[u8]| all[at..at + data.len()].copy_from_slice(data);
        let half = |all: u64, which: u32| match which {
            0 => all as u32,
            1 => (all >> 32) as u32,
            _ => 0,
        };
        put(0, &state.offered.to_le_bytes());
        put(4, &half(self.features, state.offered).to_le_bytes());
        put(8, &state.taken.to_le_bytes());
        put(12, &half(state.features, state.taken).to_le_bytes());
        put(0x10, &state.changed.to_le_bytes());
        put(0x12, &(state.queues.len() as u16).to_le_bytes());
        put(0x14, &[state.status]);
        put(0x16, &state.selected.to_le_bytes());
        if let Some(queue) = state.queues.get(usize::from(state.selected)) {
            put(0x18, &queue.size.to_le_bytes());
            put(0x1a, &queue.message.to_le_bytes());
            put(0x1c, &u16::from(queue.on).to_le_bytes());
            put(0x1e, &state.selected.to_le_bytes());
            put(0x20, &queue.table.to_le_bytes());
            put(0x28, &queue.given.to_le_bytes());
            put(0x30, &queue.used.to_le_bytes());
        }
        all
    }

    fn write(&self, at: u64, data: &[u8]) {
        let mut state = self.lock();
        match at {
            COMMON..REASON => self.set(&mut state, at, data),
            NOTIFY..MESSAGES => {
                let queue = (at - NOTIFY) / 4;
                if queue < state.queues.len() as u64 {
                    state.called |= 1 << queue;
                    drop(state);
                    self.shared.wake.notify_one();
                }
            }
            MESSAGES..PENDING if data.len() == 4 && at.is_multiple_of(4) => {
                let (which, word) = ((at - MESSAGES) as usize / 16, (at as usize / 4) % 4);
                if let Some(message) = state.messages.get_mut(which) {
                    message[word] = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                    if state.pending & 1 << which != 0 {
                        // It could not go out until now. Whoever serves sends it.
                        drop(state);
                        self.shared.wake.notify_one();
                    }
                }
            }
            _ => {}
        }
    }

    fn set(&self, state: &mut State, at: u64, data: &[u8]) {
        let mut all = [0; 8];
        let size = data.len().min(8);
        all[..size].copy_from_slice(&data[..size]);
        let value = u64::from_le_bytes(all);
        let messages = state.messages.len();
        let message = if (value as usize) < messages {
            value as u16
        } else {
            NONE
        };
        match (at, size) {
            (0, 4) => state.offered = value as u32,
            (8, 4) => state.taken = value as u32,
            (12, 4) => {
                let (keep, new) = match state.taken {
                    0 => (0xffff_ffff_0000_0000, value),
                    1 => (0xffff_ffff, value << 32),
                    _ => return,
                };
                state.features = state.features & keep | new & self.features;
            }
            (0x10, 2) => state.changed = message,
            (0x14, 1) => {
                if value == 0 {
                    state.age += 1;
                    state.features = 0;
                    state.called = 0;
                    state.pending = 0;
                    state.changed = NONE;
                    state.queues.iter_mut().for_each(|q| *q = Queue::new());
                }
                state.status = value as u8;
            }
            (0x16, 2) => state.selected = value as u16,
            _ => {
                let selected = usize::from(state.selected);
                let Some(queue) = state.queues.get_mut(selected) else {
                    return;
                };
                // The addresses of 64 bits are often written by halves.
                let half = |old: &mut u64, at: u64| match (at, size) {
                    (0, 8) => *old = value,
                    (0, 4) => *old = *old & !0xffff_ffff | value,
                    (4, 4) => *old = *old & 0xffff_ffff | value << 32,
                    _ => {}
                };
                match at {
                    0x18 if (1..=SIZE).contains(&(value as u16)) && value.is_power_of_two() => {
                        queue.size = value as u16;
                    }
                    0x1a => queue.message = message,
                    0x1c => queue.on = value == 1,
                    0x20..0x28 => half(&mut queue.table, at - 0x20),
                    0x28..0x30 => half(&mut queue.given, at - 0x28),
                    0x30..0x38 => half(&mut queue.used, at - 0x30),
                    _ => {}
                }
            }
        }
    }

    fn serve(&self, memory: &Memory, interrupts: &dyn Interrupts) {
        let mut device = self.device.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.lock();
        loop {
            if state.ended {
                return;
            }
            let late = state.pending;
            for which in (0..state.messages.len()).filter(|w| late & 1 << w != 0) {
                state.pending &= !(1 << which);
                state.send(which as u16, interrupts);
            }
            let called = std::mem::take(&mut state.called);
            if called == 0 || state.status & DRIVER_OK == 0 {
                state = self
                    .shared
                    .wake
                    .wait(state)
                    .unwrap_or_else(|e| e.into_inner());
                continue;
            }
            for at in (0..state.queues.len()).filter(|q| called & 1 << q != 0) {
                // It is worked on without the rest waiting: only this thread uses it, but if the device is started
                // again, that then wins.
                let mut queue = state.queues[at].clone();
                if !queue.on {
                    continue;
                }
                let age = state.age;
                drop(state);
                let done = queue.serve(memory, |chain| device.serve(at, chain));
                state = self.lock();
                if state.age != age {
                    continue;
                }
                state.queues[at].next(&queue);
                match done {
                    Ok(true) => state.send(queue.message, interrupts),
                    Ok(false) => {}
                    Err(_) => {
                        // What it says is not right, and it has to start again.
                        state.status |= NEEDS_RESET;
                        let changed = state.changed;
                        state.send(changed, interrupts);
                    }
                }
            }
        }
    }
}

/// Where the control of its messages is, after the four parts of virtio.
const MESSAGES_CONTROL: usize = 0x40 + 16 * 3 + 20 + 2;

impl State {
    fn send(&mut self, which: u16, interrupts: &dyn Interrupts) {
        let Some([low, high, data, control]) = self.messages.get(usize::from(which)).copied()
        else {
            return;
        };
        if self.messages_on && control & 1 == 0 {
            interrupts.send(u64::from(low) | u64::from(high) << 32, data);
        } else {
            self.pending |= 1 << which;
        }
    }
}
