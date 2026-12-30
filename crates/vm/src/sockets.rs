//! The sockets between a machine and who runs it ("Socket Device" in the specification of virtio, `AF_VSOCK` in Linux).
//! Each one is a flow in both directions with an end of its own, and who writes waits if who reads is late.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read, Write};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use crate::pci::{Bell, Device};
use crate::queue::Chain;

/// The number of who runs the machine, and the one that it is given.
const HOST: u64 = 2;
const GUEST: u64 = 3;
const HEAD: usize = 44;
/// What is kept of each one in each direction until who has to read it does.
const ROOM: usize = 1 << 20;
/// How many can be open at once: each one can take memory.
const MOST: usize = 1024;

const TO_MACHINE: usize = 0;
const FROM_MACHINE: usize = 1;

const REQUEST: u16 = 1;
const RESPONSE: u16 = 2;
const RESET: u16 = 3;
const SHUTDOWN: u16 = 4;
const DATA: u16 = 5;
const CREDIT: u16 = 6;
const ASK_CREDIT: u16 = 7;

/// Of `SHUTDOWN`: who says it does not read more, or does not write more.
const NO_READ: u32 = 1;
const NO_WRITE: u32 = 2;

/// The ports of the two sides: that of the machine, and the other one.
type Ports = (u32, u32);

#[derive(Default, Clone, Copy, PartialEq, Debug)]
struct Head {
    ports: Ports,
    size: u32,
    what: u16,
    flags: u32,
    /// How much who says it has room for in all, and how much has gone out of there.
    room: u32,
    gone: u32,
}

impl Head {
    /// What the machine says. Nothing if it is not for here or of another kind.
    fn read(all: &[u8; HEAD]) -> Option<Self> {
        let word = |at: usize| u32::from_le_bytes([all[at], all[at + 1], all[at + 2], all[at + 3]]);
        let is_right = word(0) == GUEST as u32 && word(8) == HOST as u32 && all[28..30] == [1, 0];
        is_right.then(|| Self {
            ports: (word(16), word(20)),
            size: word(24),
            what: word(28).wrapping_shr(16) as u16,
            flags: word(32),
            room: word(36),
            gone: word(40),
        })
    }

    fn written(&self) -> [u8; HEAD] {
        let mut all = [0; HEAD];
        let mut put = |at: usize, data: &[u8]| all[at..at + data.len()].copy_from_slice(data);
        put(0, &HOST.to_le_bytes());
        put(8, &GUEST.to_le_bytes());
        put(16, &self.ports.1.to_le_bytes());
        put(20, &self.ports.0.to_le_bytes());
        put(24, &self.size.to_le_bytes());
        put(28, &[1, 0]);
        put(30, &self.what.to_le_bytes());
        put(32, &self.flags.to_le_bytes());
        put(36, &self.room.to_le_bytes());
        put(40, &self.gone.to_le_bytes());
        all
    }
}

/// One of them.
#[derive(Default)]
struct One {
    /// Nothing once the machine does not know of it.
    ports: Option<Ports>,
    /// It has been asked for from here, and the machine has not said yes.
    waits: bool,
    /// What has come from the machine, whether more can come, and how much has been read.
    input: VecDeque<u8>,
    input_ended: bool,
    taken: u32,
    /// How much of that the machine has been told of.
    told: u32,
    /// What goes to it, whether there is no more, and whether it does not read.
    output: VecDeque<u8>,
    output_ended: bool,
    refused: bool,
    end_told: bool,
    /// What the machine has room for and has read, and how much it has been sent.
    room: u32,
    gone: u32,
    sent: u32,
    /// It is among those that have something to send.
    is_ready: bool,
    /// Nobody has it here any more: it goes away with the last that it had to say.
    left: bool,
    /// For who waits to read, or for the machine to say yes, and for who waits to write.
    came: Arc<Condvar>,
    went: Arc<Condvar>,
}

impl One {
    /// Something has changed for all that wait for it.
    fn tell(&self) {
        self.came.notify_all();
        self.went.notify_all();
    }

    /// How much can be sent now.
    fn credit(&self) -> usize {
        self.room
            .saturating_sub(self.sent.wrapping_sub(self.gone))
            .min(self.output.len() as u32) as usize
    }

    fn head(&mut self, what: u16) -> Head {
        self.told = self.taken;
        Head {
            ports: self.ports.unwrap_or_default(),
            what,
            room: ROOM as u32,
            gone: self.taken,
            ..Head::default()
        }
    }
}

#[derive(Default)]
struct All {
    ones: HashMap<u64, One>,
    by_ports: HashMap<Ports, u64>,
    last: u64,
    next_port: u32,
    /// The ports where somebody waits here, and who has come and is not taken yet.
    open: HashSet<u32>,
    came: HashMap<u32, VecDeque<u64>>,
    /// What there is to say, before the data.
    heads: VecDeque<Head>,
    /// Those with data, in turns.
    ready: VecDeque<u64>,
    ended: bool,
}

#[derive(Default)]
struct Shared {
    all: Mutex<All>,
    changed: Condvar,
    bell: Mutex<Option<Bell>>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, All> {
        self.all.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Tells the machine that there is something for it. Never with `all` taken.
    fn ring(&self) {
        let bell = self.bell.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(bell) = &*bell {
            bell.ring(TO_MACHINE);
        }
    }
}

fn wait<'a>(on: &Condvar, all: MutexGuard<'a, All>) -> MutexGuard<'a, All> {
    on.wait(all).unwrap_or_else(|e| e.into_inner())
}

/// The sockets of a machine, for who runs it.
#[derive(Clone, Default)]
pub struct Sockets(Arc<Shared>);

/// One of them, open. It is closed when nobody has it.
pub struct Socket {
    shared: Arc<Shared>,
    id: u64,
}

fn over() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the machine has ended")
}

impl Sockets {
    /// From here on the machine can come to a port, even before somebody takes it.
    pub fn open(&self, port: u32) {
        self.0.lock().open.insert(port);
    }

    /// Waits for the machine to come to a port.
    pub fn accept(&self, port: u32) -> io::Result<Socket> {
        let mut all = self.0.lock();
        all.open.insert(port);
        loop {
            if let Some(id) = all.came.get_mut(&port).and_then(VecDeque::pop_front) {
                let shared = self.0.clone();
                return Ok(Socket { shared, id });
            }
            if all.ended {
                return Err(over());
            }
            all = wait(&self.0.changed, all);
        }
    }

    /// Goes to a port of the machine, where somebody has to be waiting.
    pub fn connect(&self, port: u32) -> io::Result<Socket> {
        let mut all = self.0.lock();
        // Never one of those that are fixed.
        let own = loop {
            all.next_port = all.next_port.wrapping_add(1) | 1 << 31;
            if !all.by_ports.contains_key(&(port, all.next_port)) {
                break all.next_port;
            }
        };
        let id = all.add((port, own));
        let Some(one) = all.ones.get_mut(&id) else {
            return Err(over());
        };
        one.waits = true;
        let head = one.head(REQUEST);
        all.heads.push_back(head);
        drop(all);
        self.0.ring();
        let socket = Socket {
            shared: self.0.clone(),
            id,
        };
        let mut all = self.0.lock();
        loop {
            let one = all.ones.get(&id).ok_or_else(over)?;
            if one.ports.is_none() {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            if !one.waits {
                break;
            }
            if all.ended {
                return Err(over());
            }
            let came = one.came.clone();
            all = wait(&came, all);
        }
        drop(all);
        Ok(socket)
    }

    /// The machine has ended, and nobody has to wait for it.
    pub fn end(&self) {
        let mut all = self.0.lock();
        all.ended = true;
        all.ones.values().for_each(One::tell);
        self.0.changed.notify_all();
    }
}

impl Socket {
    fn read_at_once(&self, to: &mut [u8]) -> io::Result<usize> {
        let mut all = self.shared.lock();
        loop {
            let ended = all.ended;
            let one = all.ones.get_mut(&self.id).ok_or_else(over)?;
            if !one.input.is_empty() || to.is_empty() {
                let done = one.input.read(to)?;
                one.taken = one.taken.wrapping_add(done as u32);
                // It is told when it matters: who writes goes on before all its room is taken.
                let late = one.taken.wrapping_sub(one.told) as usize >= ROOM / 4;
                if late && one.ports.is_some() && !one.input_ended {
                    let head = one.head(CREDIT);
                    all.heads.push_back(head);
                    drop(all);
                    self.shared.ring();
                }
                return Ok(done);
            }
            if one.input_ended || one.ports.is_none() || ended {
                return Ok(0);
            }
            let came = one.came.clone();
            all = wait(&came, all);
        }
    }

    fn write_at_once(&self, from: &[u8]) -> io::Result<usize> {
        let mut all = self.shared.lock();
        loop {
            let ended = all.ended;
            let one = all.ones.get_mut(&self.id).ok_or_else(over)?;
            if one.refused || one.output_ended || one.ports.is_none() || ended {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let now = from.len().min(ROOM - one.output.len().min(ROOM));
            if now > 0 || from.is_empty() {
                one.output.extend(&from[..now]);
                if all.make_ready(self.id) {
                    drop(all);
                    self.shared.ring();
                }
                return Ok(now);
            }
            let went = one.went.clone();
            all = wait(&went, all);
        }
    }

    /// There is no more to write, and who reads in the machine has to know once it has it all.
    pub fn end_writing(&self) {
        let mut all = self.shared.lock();
        if let Some(one) = all.ones.get_mut(&self.id) {
            one.output_ended = true;
        }
        if all.make_ready(self.id) {
            drop(all);
            self.shared.ring();
        }
    }
}

impl Read for &Socket {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        self.read_at_once(to)
    }
}

impl Write for &Socket {
    fn write(&mut self, from: &[u8]) -> io::Result<usize> {
        self.write_at_once(from)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Socket {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        self.read_at_once(to)
    }
}

impl Write for Socket {
    fn write(&mut self, from: &[u8]) -> io::Result<usize> {
        self.write_at_once(from)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        let mut all = self.shared.lock();
        let Some(one) = all.ones.get_mut(&self.id) else {
            return;
        };
        // What was written still goes out, and then it is forgotten.
        (one.output_ended, one.input_ended, one.left) = (true, true, true);
        one.input = VecDeque::new();
        // The other side has to know that nobody reads either.
        one.end_told = false;
        if one.ports.is_none() {
            all.ones.remove(&self.id);
            return;
        }
        if all.make_ready(self.id) {
            drop(all);
            self.shared.ring();
        }
    }
}

impl All {
    fn add(&mut self, ports: Ports) -> u64 {
        self.last += 1;
        let one = One {
            ports: Some(ports),
            ..One::default()
        };
        self.ones.insert(self.last, one);
        self.by_ports.insert(ports, self.last);
        self.last
    }

    /// Puts it among those that have something to send, if it does. It says whether the machine has to know.
    fn make_ready(&mut self, id: u64) -> bool {
        let Some(one) = self.ones.get_mut(&id) else {
            return false;
        };
        let ends = one.output.is_empty() && one.output_ended && !one.end_told;
        if one.is_ready || one.waits || one.ports.is_none() || one.credit() == 0 && !ends {
            return false;
        }
        one.is_ready = true;
        self.ready.push_back(id);
        true
    }

    /// The machine does not know of it any more.
    fn forget(&mut self, ports: Ports) {
        let Some(id) = self.by_ports.remove(&ports) else {
            return;
        };
        if let Some(one) = self.ones.get_mut(&id) {
            one.ports = None;
            one.output = VecDeque::new();
            one.tell();
            if one.left {
                self.ones.remove(&id);
            }
        }
    }

    fn refuse(&mut self, ports: Ports) {
        self.forget(ports);
        self.heads.push_back(Head {
            ports,
            what: RESET,
            ..Head::default()
        });
    }

    /// Something that the machine says.
    fn hear(&mut self, head: &Head, chain: &Chain) {
        let known = self.by_ports.get(&head.ports).copied();
        let Some(id) = known else {
            match head.what {
                RESET => {}
                REQUEST if self.open.contains(&head.ports.1) && self.ones.len() < MOST => {
                    let id = self.add(head.ports);
                    self.came.entry(head.ports.1).or_default().push_back(id);
                    if let Some(one) = self.ones.get_mut(&id) {
                        (one.room, one.gone) = (head.room, head.gone);
                        let head = one.head(RESPONSE);
                        self.heads.push_back(head);
                    }
                }
                _ => self.refuse(head.ports),
            }
            return;
        };
        let Some(one) = self.ones.get_mut(&id) else {
            return;
        };
        (one.room, one.gone) = (head.room, head.gone);
        match head.what {
            RESPONSE if one.waits => {
                one.waits = false;
                one.came.notify_all();
            }
            // It says that it has room, and that has just been seen.
            CREDIT => {}
            ASK_CREDIT => {
                let head = one.head(CREDIT);
                self.heads.push_back(head);
            }
            DATA if !one.waits => {
                let (before, size) = (one.input.len(), head.size as usize);
                if one.left || one.input_ended {
                    // Nobody is going to read it.
                    one.taken = one.taken.wrapping_add(head.size);
                } else if before + size > ROOM {
                    return self.refuse(head.ports);
                } else {
                    one.input.resize(before + size, 0);
                    // The new part can be in two pieces.
                    let (first, second) = one.input.as_mut_slices();
                    let (from, middle) = (before.min(first.len()), first.len());
                    let first = &mut first[from..];
                    let second = &mut second[before.saturating_sub(middle)..];
                    let done = chain.take(HEAD, first) + {
                        let after = HEAD + first.len();
                        chain.take(after, second)
                    };
                    one.input.truncate(before + done);
                    one.came.notify_one();
                }
            }
            SHUTDOWN => {
                one.input_ended |= head.flags & NO_WRITE != 0;
                one.refused |= head.flags & NO_READ != 0;
                one.tell();
                if one.input_ended && one.refused {
                    // It is waiting for a yes.
                    return self.refuse(head.ports);
                }
            }
            RESET => return self.forget(head.ports),
            _ => return self.refuse(head.ports),
        }
        self.make_ready(id);
    }

    /// What there is to say now, in the place that the machine has given.
    fn say(&mut self, chain: &Chain) -> Option<u32> {
        if let Some(head) = self.heads.pop_front() {
            return Some(chain.put(0, &head.written()) as u32);
        }
        loop {
            let id = self.ready.pop_front()?;
            let Some(one) = self.ones.get_mut(&id) else {
                continue;
            };
            one.is_ready = false;
            let Some(ports) = one.ports else { continue };
            let room = chain.wanted.iter().map(|p| p.size).sum::<usize>();
            let size = one.credit().min(room.saturating_sub(HEAD));
            if size > 0 {
                let (first, second) = one.output.as_slices();
                let first = &first[..size.min(first.len())];
                chain.put(HEAD, first);
                chain.put(HEAD + first.len(), &second[..size - first.len()]);
                one.output.drain(..size);
                one.sent = one.sent.wrapping_add(size as u32);
                // Not for each bit that goes, so that who writes does it in large pieces.
                if one.output.len() <= ROOM / 2 {
                    one.went.notify_one();
                }
                let head = Head {
                    size: size as u32,
                    ..one.head(DATA)
                };
                chain.put(0, &head.written());
                self.make_ready(id);
                return Some((HEAD + size) as u32);
            }
            if one.output.is_empty() && one.output_ended && !one.end_told {
                one.end_told = true;
                // If nobody reads here either, it is all over.
                let flags = NO_WRITE | if one.left { NO_READ } else { 0 };
                let head = Head {
                    flags,
                    ..one.head(SHUTDOWN)
                };
                debug_assert_eq!(head.ports, ports);
                return Some(chain.put(0, &head.written()) as u32);
            }
        }
    }
}

/// What the machine sees.
pub struct Card(Sockets, [u8; 8]);

impl Card {
    pub fn new(sockets: Sockets) -> Self {
        Self(sockets, GUEST.to_le_bytes())
    }
}

impl Device for Card {
    fn kind(&self) -> u16 {
        19
    }

    fn class(&self) -> u32 {
        0x07_8000
    }

    fn features(&self) -> u64 {
        0
    }

    /// The third one is for telling that the machine is in another place, which it never is.
    fn queues(&self) -> usize {
        3
    }

    fn about(&self) -> &[u8] {
        &self.1
    }

    fn take_bell(&mut self, bell: Bell) {
        *self.0.0.bell.lock().unwrap_or_else(|e| e.into_inner()) = Some(bell);
    }

    fn serve(&mut self, queue: usize, chain: &Chain) -> Option<u32> {
        let shared = &self.0.0;
        let mut all = shared.lock();
        match queue {
            TO_MACHINE => all.say(chain),
            FROM_MACHINE => {
                let mut head = [0; HEAD];
                if chain.take(0, &mut head) == HEAD
                    && let Some(head) = Head::read(&head)
                {
                    all.hear(&head, chain);
                    let has_answer = !all.heads.is_empty() || !all.ready.is_empty();
                    drop(all);
                    if head.what == REQUEST {
                        shared.changed.notify_all();
                    }
                    if has_answer {
                        shared.ring();
                    }
                }
                Some(0)
            }
            _ => None,
        }
    }
}
