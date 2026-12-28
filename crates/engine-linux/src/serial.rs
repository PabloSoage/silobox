//! Serial ports: `/dev/ttyUSB0`, `/dev/ttyACM0` and those that somebody gives by their name.
//!
//! For programs each one is a [terminal](crate::terminal). At its other end there is no keyboard
//! nor screen, but a port of this computer, that the [supervisor](crate::plug) looks after.

use std::collections::{BTreeMap, VecDeque};

use silobox_common::Program;

use crate::Answer;
use crate::calls::Call;
use crate::errno::Errno;
use crate::files::{Files, NO_WAIT, What};
use crate::kernel::Key;
use crate::pipe::{Common, common, key};
use crate::terminal::Terminal;
use crate::tree::{Device, Id, Tree};

/// The wires that programs hold: `TIOCM_DTR` and `TIOCM_RTS`.
pub const READY: u32 = 2;
pub const SENDS: u32 = 4;
/// Those that the other end does: `TIOCM_CTS`, `TIOCM_CAR`, `TIOCM_RNG` and `TIOCM_DSR`.
pub const MAY_SEND: u32 = 0x20;
pub const CARRIER: u32 = 0x40;
pub const RING: u32 = 0x80;
pub const THERE: u32 = 0x100;

/// The serial ports that were asked for by their name, and where each one goes.
pub fn ports_of(program: &Program) -> impl Iterator<Item = (String, String)> {
    let all = program.extra.devices.iter();
    all.map(|(from, to)| (from.to_string_lossy().into_owned(), to.clone()))
}

/// How the bytes go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Way {
    /// Bits in a second. None is to hang up.
    pub speed: u32,
    /// In each byte, from 5.
    pub bits: u8,
    /// None, odd, even, mark or space, as both Windows and USB number them.
    pub parity: u8,
    pub two_stops: bool,
    /// Whether the wires say when to send.
    pub by_wires: bool,
}

/// Something to do with a port.
#[derive(Debug)]
pub enum Work {
    /// To open it, which is this one of the computer.
    Open(String, Way),
    Set(Way),
    /// Holds these wires.
    Hold(u32),
    /// Sends nothing for a while, or from now on, or not any more.
    Break(Option<bool>),
    /// Nobody has it open.
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Closed,
    Opening,
    Open,
    Failed(Errno),
}

/// A port that the container has.
#[derive(Debug)]
pub struct Port {
    name: String,
    pub terminal: Common<Terminal>,
    state: State,
    /// The wires, of both ends.
    pub wires: u32,
    /// Something is on its way.
    pub sends: bool,
    /// How many changes have not been made yet. What comes after them has to wait.
    pub changing: u32,
}

/// All of them.
#[derive(Debug, Default)]
pub struct Ports {
    pub all: BTreeMap<Device, Port>,
    /// What the supervisor has to do, and with which one.
    pub work: VecDeque<(Device, Work)>,
}

impl Ports {
    /// Adds a port of the computer.
    pub fn add(&mut self, device: Device, name: &str, node: Id) {
        let port = Port {
            name: name.into(),
            terminal: common(Terminal::of_port(device, node)),
            state: State::Closed,
            wires: 0,
            sends: false,
            changing: 0,
        };
        self.all.insert(device, port);
    }

    /// It is not there any more. Returns whom to wake.
    pub fn remove(&mut self, device: Device) -> Option<Key> {
        let port = self.all.remove(&device)?;
        port.terminal.borrow_mut().hang_up();
        if port.state != State::Closed {
            self.work.push_back((device, Work::Close));
        }
        Some(key(&port.terminal))
    }

    /// Notes whether it could be opened. Returns whom to wake.
    pub fn opened(&mut self, device: Device, done: Result<(), Errno>) -> Option<Key> {
        let port = self.all.get_mut(&device)?;
        port.state = match done {
            Ok(()) => State::Open,
            Err(why) => State::Failed(why),
        };
        Some(key(&port.terminal))
    }

    /// A program has closed it. Returns whom to wake.
    pub fn closed(&mut self, device: Device, terminal: &Common<Terminal>) -> Option<Key> {
        let port = self.all.get_mut(&device)?;
        let is_same = std::rc::Rc::ptr_eq(&port.terminal, terminal);
        if !is_same || terminal.borrow().users > 0 || port.state == State::Closed {
            return None;
        }
        port.state = State::Closed;
        port.wires = 0;
        self.work.push_back((device, Work::Close));
        Some(Key::Ports)
    }
}

impl Files {
    pub fn open_port(&mut self, tree: &mut Tree, device: Device, flags: u32) -> Answer {
        let port = tree.ports.all.get_mut(&device).ok_or(Errno::NODEV)?;
        let terminal = port.terminal.clone();
        match port.state {
            State::Open => {}
            State::Failed(why) => {
                port.state = State::Closed;
                return Err(why);
            }
            State::Opening => {
                self.waits.keys.push(key(&terminal));
                return Err(Errno::WAIT);
            }
            State::Closed => {
                port.state = State::Opening;
                port.wires = READY | SENDS;
                let work = Work::Open(port.name.clone(), terminal.borrow().way());
                tree.ports.work.push_back((device, work));
                self.wakes.push(Key::Ports);
                self.waits.keys.push(key(&terminal));
                return Err(Errno::WAIT);
            }
        }
        // As terminals, but it does not become the one of the session: nobody writes there.
        self.use_terminal(&terminal, tree, false);
        self.add(What::Terminal(terminal), flags & (3 | NO_WAIT), flags)
    }
}

impl Call<'_> {
    /// What is asked to a terminal that is a port and that others do not have. `None` if it is
    /// as in the others.
    pub fn control_port(
        &mut self,
        terminal: &Common<Terminal>,
        device: Device,
        request: u32,
        to: u64,
    ) -> Option<Answer> {
        // TCSETSW, TCSETSF, TCSETSW2, TCSETSF2, TCSBRK for waiting
        let waits = matches!(request, 0x5403 | 0x5404 | 0x402c_542c | 0x402c_542d)
            || request == 0x5409 && to != 0;
        let Some(port) = self.tree.ports.all.get_mut(&device) else {
            return Some(Err(Errno::IO));
        };
        let is_sending = waits && (port.sends || !terminal.borrow().has_sent());
        if port.changing > 0 || is_sending {
            self.files.waits.keys.push(key(terminal));
            return Some(Err(Errno::WAIT));
        }
        let work = match request {
            // TIOCMGET
            0x5415 => {
                let wires = port.wires;
                return Some(self.put(to, &wires.to_le_bytes()));
            }
            // TIOCMBIS, TIOCMBIC, TIOCMSET
            0x5416..=0x5418 => {
                let given = match self.memory.read(to, 4) {
                    Ok(bytes) => bytes.first_chunk().map_or(0, |b| u32::from_le_bytes(*b)),
                    Err(why) => return Some(Err(why)),
                } & (READY | SENDS);
                port.wires = match request {
                    0x5416 => port.wires | given,
                    0x5417 => port.wires & !given,
                    _ => port.wires & !(READY | SENDS) | given,
                };
                Work::Hold(port.wires)
            }
            // TIOCSBRK, TIOCCBRK, TCSBRK, TCSBRKP
            0x5427 => Work::Break(Some(true)),
            0x5428 => Work::Break(Some(false)),
            0x5409 if to == 0 => Work::Break(None),
            0x5425 => Work::Break(None),
            // TIOCSCTTY: it is not of any session.
            0x540e => return Some(Err(Errno::PERM)),
            _ => return None,
        };
        self.change_port(device, work);
        Some(Ok(0))
    }

    /// A port has another way from now on.
    pub fn set_way(&mut self, device: Device, way: Way) {
        self.change_port(device, Work::Set(way));
    }

    fn change_port(&mut self, device: Device, work: Work) {
        if let Some(port) = self.tree.ports.all.get_mut(&device) {
            port.changing += 1;
            self.tree.ports.work.push_back((device, work));
            self.files.wakes.push(Key::Ports);
        }
    }

    /// Waits until a port is as the program wants before writing in it.
    pub fn before_sending(&mut self, terminal: &Common<Terminal>) -> Result<(), Errno> {
        let device = terminal.borrow().port;
        let port = device.and_then(|d| self.tree.ports.all.get(&d));
        if port.is_some_and(|p| p.changing > 0) {
            self.files.waits.keys.push(key(terminal));
            return Err(Errno::WAIT);
        }
        Ok(())
    }
}
