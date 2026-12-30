//! The connections. The machine speaks TCP with this, that has a usual connection with who it is for. Nothing is lost on the
//! way between the two, but the machine can throw something away if it has no room, and then it is sent again.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddrV4, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use super::frame::{self, ACK, FIN, PSH, RST, SYN, Segment};
use super::{All, Ends, FIRST_PORT, MOST, MTU, Out, Shared};

/// What is kept of what the machine sends, until it goes out.
const ROOM: usize = 2 << 20;
/// As a power of two, how much the windows that are said are multiplied by.
const SCALE: u8 = 6;
/// The most data of a segment.
const LARGEST: usize = MTU as usize - 40;
/// The most that is taken from outside at once.
const AT_ONCE: usize = 1 << 20;
/// The time that somebody of outside has to answer.
const PATIENCE: Duration = Duration::from_secs(60);
/// After how much without an answer something is sent again, the first time.
const LATE: Duration = Duration::from_millis(300);
const TRIES: u32 = 8;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    /// The machine wants it, and who it is for has not answered.
    Asked,
    /// It has, and the machine does not know that it knows.
    Answered,
    /// It is from outside, and the machine has not answered.
    Coming,
    Open,
}

/// What goes after the heads of a segment, if there is something.
type Data = Option<Arc<Vec<u8>>>;

/// Something for the machine, that has not said yet that it has it.
struct Piece {
    number: u32,
    data: Arc<Vec<u8>>,
    is_end: bool,
}

/// One of them.
pub struct Flow {
    phase: Phase,
    socket: Option<Arc<TcpStream>>,
    /// The number of the next byte for the machine, and up to where it has said that it has.
    next: u32,
    heard: u32,
    /// How much it has room for, and how it says it.
    window: usize,
    scale: u8,
    /// What it does not have, and how many of those have been sent.
    pieces: VecDeque<Piece>,
    sent: usize,
    has_end: bool,
    /// The number of the next byte of the machine.
    expected: u32,
    input: VecDeque<u8>,
    input_ended: bool,
    /// All of that has gone out.
    is_out: bool,
    /// The machine has to know what has come, or that it starts.
    must_say: bool,
    is_queued: bool,
    /// When there was something new, and how many times it has been sent again since.
    last: Instant,
    tries: u32,
    changed: Arc<Condvar>,
}

fn is_before(one: u32, other: u32) -> bool {
    (one.wrapping_sub(other) as i32) < 0
}

impl Flow {
    fn new(phase: Phase, expected: u32) -> Self {
        // Not known before, as it would let others put things in it.
        let next =
            std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), expected) as u32;
        Self {
            phase,
            socket: None,
            next,
            heard: next,
            window: 0,
            scale: 0,
            pieces: VecDeque::new(),
            sent: 0,
            has_end: false,
            expected,
            input: VecDeque::new(),
            input_ended: false,
            is_out: false,
            must_say: false,
            is_queued: false,
            last: Instant::now(),
            tries: 0,
            changed: Arc::default(),
        }
    }

    /// Both have ended, and know it.
    fn is_over(&self) -> bool {
        self.is_out && self.has_end && self.pieces.is_empty() && !self.must_say
    }

    fn room(&self) -> usize {
        ROOM.saturating_sub(self.input.len())
    }

    /// How much more can be sent now.
    fn left(&self) -> usize {
        let going = self.next.wrapping_sub(self.heard) as usize;
        self.window.saturating_sub(going)
    }
}

fn wait<'a>(on: &Condvar, all: MutexGuard<'a, All>) -> MutexGuard<'a, All> {
    on.wait(all).unwrap_or_else(PoisonError::into_inner)
}

/// Has it speak when it is its turn. It says whether the bell has to ring.
fn queue(all: &mut All, ends: Ends) -> bool {
    let Some(flow) = all.flows.get_mut(&ends).filter(|f| !f.is_queued) else {
        return false;
    };
    flow.is_queued = true;
    all.out.push_back(Out::Flow(ends));
    true
}

/// Takes a connection away, and the machine is told if it does not know.
fn cut(shared: &Shared, ends: Ends, tells: bool) {
    let mut all = shared.lock();
    let Some(flow) = all.flows.remove(&ends) else {
        return;
    };
    forget(&flow);
    drop(all);
    if tells {
        refuse(shared, ends, flow.next, flow.expected);
    }
}

fn forget(flow: &Flow) {
    if let Some(socket) = &flow.socket {
        let _ = socket.shutdown(Shutdown::Both);
    }
    flow.changed.notify_all();
}

pub fn end_all(all: &mut All) {
    all.flows.drain().for_each(|(_, flow)| forget(&flow));
}

fn refuse(shared: &Shared, (own, other): Ends, number: u32, heard: u32) {
    let one = Segment {
        from: other.port(),
        to: own.port(),
        number,
        heard,
        flags: RST | ACK,
        ..Segment::default()
    };
    shared.send(frame::segment(*other.ip(), *own.ip(), &one, 0));
}

/// Something that the machine says.
pub fn hear(shared: &Arc<Shared>, ends: Ends, segment: &Segment, data: &[u8]) {
    let has = |flag: u8| segment.flags & flag != 0;
    let mut all = shared.lock();
    let size = data.len() as u32 + u32::from(has(SYN)) + u32::from(has(FIN));
    let after = segment.number.wrapping_add(size);
    let count = all.flows.len();
    let Some(flow) = all.flows.get_mut(&ends) else {
        if has(RST) {
            return;
        }
        let place = shared.place(ends.1).filter(|_| count < MOST);
        if !has(SYN) || has(ACK) || place.is_none() {
            drop(all);
            return refuse(shared, ends, segment.heard, after);
        }
        let mut flow = Flow::new(Phase::Asked, after);
        flow.window = segment.window.into();
        flow.scale = segment.scale.unwrap_or(0);
        all.flows.insert(ends, flow);
        drop(all);
        shared.changed.notify_all();
        let shared = shared.clone();
        thread::spawn(move || call(&shared, ends));
        return;
    };
    if has(RST) {
        drop(all);
        return cut(shared, ends, false);
    }
    match flow.phase {
        Phase::Asked => return,
        Phase::Coming if has(SYN) && has(ACK) => {
            flow.expected = after;
            flow.scale = segment.scale.unwrap_or(0);
            flow.window = segment.window.into();
            flow.next = flow.next.wrapping_add(1);
            flow.heard = flow.next;
            flow.phase = Phase::Open;
            flow.must_say = true;
        }
        Phase::Coming => return,
        // It has not heard the answer.
        _ if has(SYN) => flow.must_say = true,
        Phase::Answered | Phase::Open => {
            if flow.phase == Phase::Answered && segment.heard == flow.next.wrapping_add(1) {
                flow.next = segment.heard;
                flow.heard = flow.next;
                flow.phase = Phase::Open;
            }
            flow.window = usize::from(segment.window) << flow.scale;
            let is_new = is_before(flow.heard, segment.heard);
            if is_new && !is_before(flow.next, segment.heard) {
                flow.heard = segment.heard;
                (flow.last, flow.tries) = (Instant::now(), 0);
                while let Some(first) = flow.pieces.front() {
                    let size = first.data.len() as u32 + u32::from(first.is_end);
                    if is_before(flow.heard, first.number.wrapping_add(size)) {
                        break;
                    }
                    flow.pieces.pop_front();
                    flow.sent = flow.sent.saturating_sub(1);
                }
            }
            if size > 0 {
                flow.must_say = true;
                let skipped = flow.expected.wrapping_sub(segment.number) as usize;
                let room = flow.room();
                if !flow.input_ended && skipped <= data.len() {
                    let new = &data[skipped..];
                    let taken = new.len().min(room);
                    flow.input.extend(&new[..taken]);
                    flow.expected = flow.expected.wrapping_add(taken as u32);
                    if has(FIN) && taken == new.len() {
                        flow.expected = flow.expected.wrapping_add(1);
                        flow.input_ended = true;
                    }
                }
            } else if is_before(segment.number, flow.expected) {
                // It only asks whether somebody is still there.
                flow.must_say = true;
            }
        }
    }
    flow.changed.notify_all();
    if flow.is_over() {
        all.flows.remove(&ends);
    } else if flow.must_say && queue(&mut all, ends) {
        drop(all);
        shared.ring();
    }
}

/// What a connection has to say to the machine now: what goes before the data, and the data.
pub fn say(all: &mut All, ends: Ends) -> Option<(Vec<u8>, Data)> {
    let (own, other) = ends;
    let flow = all.flows.get_mut(&ends)?;
    flow.is_queued = false;
    let mut one = Segment {
        from: other.port(),
        to: own.port(),
        number: flow.next,
        heard: flow.expected,
        flags: ACK,
        window: (flow.room() >> SCALE).min(0xffff) as u16,
        ..Segment::default()
    };
    let mut data = None;
    match flow.phase {
        Phase::Asked => return None,
        Phase::Answered | Phase::Coming => {
            if !flow.must_say {
                return None;
            }
            let answers = flow.phase == Phase::Answered;
            one.flags = if answers { SYN | ACK } else { SYN };
            one.heard = if answers { flow.expected } else { 0 };
            one.scale = Some(SCALE);
            // The one of who starts has no scale.
            one.window = 0xffff;
        }
        Phase::Open => match flow.pieces.get(flow.sent) {
            Some(piece) => {
                one.number = piece.number;
                one.flags |= PSH | if piece.is_end { FIN } else { 0 };
                data = Some(piece.data.clone());
                if flow.sent == 0 && flow.tries == 0 {
                    flow.last = Instant::now();
                }
                flow.sent += 1;
            }
            None if !flow.must_say => return None,
            None => {}
        },
    }
    flow.must_say = false;
    let has_more = flow.sent < flow.pieces.len();
    if flow.is_over() {
        all.flows.remove(&ends);
    } else if has_more {
        queue(all, ends);
    }
    let size = data.as_ref().map_or(0, |d| d.len());
    Some((frame::segment(*other.ip(), *own.ip(), &one, size), data))
}

/// Calls who the machine wants to talk with.
fn call(shared: &Arc<Shared>, ends: Ends) {
    let Some(place) = shared.place(ends.1) else {
        return cut(shared, ends, true);
    };
    // Those that ask for names by a connection are for who knows them.
    let is_names = *ends.1.ip() == shared.network.gate && ends.1.port() == 53;
    let place = match shared.network.names.first().filter(|_| is_names) {
        Some(server) => *server,
        None => place,
    };
    match TcpStream::connect_timeout(&place, PATIENCE) {
        Ok(socket) => {
            let mut all = shared.lock();
            let Some(flow) = all.flows.get_mut(&ends) else {
                return;
            };
            flow.phase = Phase::Answered;
            flow.must_say = true;
            flow.last = Instant::now();
            join(shared, all, ends, socket);
        }
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => cut(shared, ends, true),
        Err(_) => {
            let known = shared.lock().flows.get(&ends).map(|f| f.expected);
            cut(shared, ends, false);
            let Some(expected) = known else { return };
            let first = Segment {
                from: ends.0.port(),
                to: ends.1.port(),
                number: expected.wrapping_sub(1),
                flags: SYN,
                ..Segment::default()
            };
            let its = frame::segment(*ends.0.ip(), *ends.1.ip(), &first, 0);
            let why = [3, 1, 0, 0, 0, 0, 0, 0];
            let gate = shared.network.gate;
            shared.send(frame::message(gate, *ends.0.ip(), why, &its[14..42]));
        }
    }
}

/// Has a connection go between the two until it ends.
fn join(shared: &Arc<Shared>, mut all: MutexGuard<'_, All>, ends: Ends, socket: TcpStream) {
    let _ = socket.set_nodelay(true);
    let socket = Arc::new(socket);
    let Some(flow) = all.flows.get_mut(&ends) else {
        return;
    };
    flow.socket = Some(socket.clone());
    let rings = queue(&mut all, ends);
    drop(all);
    if rings {
        shared.ring();
    }
    let (other, reader) = (shared.clone(), socket.clone());
    thread::spawn(move || read(&other, ends, &reader));
    write(shared, ends, &socket);
}

/// Takes what comes from outside to the machine.
fn read(shared: &Shared, ends: Ends, mut socket: &TcpStream) {
    let mut room = vec![0; AT_ONCE];
    let mut all = shared.lock();
    loop {
        let Some(flow) = all.flows.get_mut(&ends) else {
            return;
        };
        let left = flow.left();
        // Not in small pieces, if it is only that it has not read yet.
        let is_enough = left >= LARGEST.min(flow.window / 2).max(1);
        if flow.phase != Phase::Open || !is_enough {
            let changed = flow.changed.clone();
            all = wait(&changed, all);
            continue;
        }
        drop(all);
        let done = loop {
            match socket.read(&mut room[..left.min(AT_ONCE)]) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                done => break done,
            }
        };
        let Ok(size) = done else {
            return cut(shared, ends, true);
        };
        let parts: Vec<_> = room[..size]
            .chunks(LARGEST)
            .map(|part| Arc::new(part.to_vec()))
            .collect();
        all = shared.lock();
        let Some(flow) = all.flows.get_mut(&ends) else {
            return;
        };
        if flow.pieces.is_empty() {
            flow.last = Instant::now();
        }
        let is_end = size == 0;
        let end = is_end.then(Arc::default);
        for data in parts.into_iter().chain(end) {
            let size = data.len() as u32 + u32::from(is_end);
            flow.pieces.push_back(Piece {
                number: flow.next,
                data,
                is_end,
            });
            flow.next = flow.next.wrapping_add(size);
        }
        flow.has_end = is_end;
        let rings = queue(&mut all, ends);
        if rings {
            drop(all);
            shared.ring();
            all = shared.lock();
        }
        if is_end {
            return;
        }
    }
}

/// The opposite.
fn write(shared: &Shared, ends: Ends, mut socket: &TcpStream) {
    let mut taken = VecDeque::new();
    let mut all = shared.lock();
    loop {
        let Some(flow) = all.flows.get_mut(&ends) else {
            return;
        };
        if flow.input.is_empty() {
            if flow.input_ended {
                let _ = socket.shutdown(Shutdown::Write);
                flow.is_out = true;
                if flow.is_over() {
                    all.flows.remove(&ends);
                }
                return;
            }
            let changed = flow.changed.clone();
            all = wait(&changed, all);
            continue;
        }
        let was_short = flow.room() < ROOM / 2;
        std::mem::swap(&mut taken, &mut flow.input);
        // It was told that there was little room, and now there is.
        flow.must_say |= was_short;
        let rings = was_short && queue(&mut all, ends);
        drop(all);
        if rings {
            shared.ring();
        }
        let (first, second) = taken.as_slices();
        if socket
            .write_all(first)
            .and_then(|()| socket.write_all(second))
            .is_err()
        {
            return cut(shared, ends, true);
        }
        taken.clear();
        all = shared.lock();
    }
}

/// Takes those that come to a port of this computer to one of the machine.
pub fn listen(shared: &Arc<Shared>, listener: &TcpListener, port: u16) {
    let mut last = FIRST_PORT;
    for socket in listener.incoming() {
        let Ok(socket) = socket else {
            // There are too many open, and it has to wait for some to end.
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        let network = &shared.network;
        let own = SocketAddrV4::new(network.own, port);
        let mut all = shared.lock();
        if all.ended {
            return;
        }
        if all.flows.len() >= MOST {
            continue;
        }
        let ends = loop {
            last = last.checked_add(1).unwrap_or(FIRST_PORT);
            let ends = (own, SocketAddrV4::new(network.gate, last));
            if !all.flows.contains_key(&ends) {
                break ends;
            }
        };
        let mut flow = Flow::new(Phase::Coming, 0);
        flow.must_say = true;
        all.flows.insert(ends, flow);
        drop(all);
        shared.changed.notify_all();
        let shared = shared.clone();
        thread::spawn(move || {
            let all = shared.lock();
            join(&shared, all, ends, socket);
        });
    }
}

/// Sends again what is late, and gives up on those that never answer.
pub fn watch(shared: &Shared) {
    let mut all = shared.lock();
    while !all.ended {
        if all.flows.is_empty() {
            all = wait(&shared.changed, all);
            continue;
        }
        let (mut again, mut over) = (Vec::new(), Vec::new());
        for (ends, flow) in &mut all.flows {
            let waits = match flow.phase {
                Phase::Asked => false,
                Phase::Answered | Phase::Coming => true,
                Phase::Open => flow.sent > 0 && !flow.pieces.is_empty(),
            };
            if !waits || flow.last.elapsed() < LATE * (1 << flow.tries) {
                continue;
            }
            if flow.tries == TRIES {
                over.push(*ends);
                continue;
            }
            flow.tries += 1;
            flow.sent = 0;
            flow.must_say = true;
            again.push(*ends);
        }
        let mut rings = false;
        for ends in again {
            rings |= queue(&mut all, ends);
        }
        drop(all);
        if rings {
            shared.ring();
        }
        for ends in over {
            cut(shared, ends, true);
        }
        thread::sleep(LATE / 2);
        all = shared.lock();
    }
}
