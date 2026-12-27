//! What the processes of a container give each other: rights of Mach, to memory and to processes.
//!
//! macOS only lets a process have such a right if somebody who has it gives it. All of them get
//! from their parent, the [guard](crate::guard), a port where to leave rights, each with a number,
//! and to ask for the ones of others.

use std::collections::HashMap;
use std::mem::MaybeUninit;
use std::ptr::NonNull;
use std::sync::{Mutex, OnceLock, PoisonError};

use crate::shared::SLOTS;

/// A right, as this process calls it.
pub type Right = u32;

/// The number of the port of the supervisor, where to ask for the memory of the container.
const SUPERVISOR: u64 = 0;
/// The number of the process of the first slot.
pub const PROCESSES: u64 = 1 << 16;

const RECEIVE: u32 = 1;
/// `MACH_MSG_TYPE_MOVE_SEND`, `MACH_MSG_TYPE_MOVE_SEND_ONCE`, `MACH_MSG_TYPE_COPY_SEND`,
/// `MACH_MSG_TYPE_MAKE_SEND` and `MACH_MSG_TYPE_MAKE_SEND_ONCE`.
const SEND: u32 = 17;
const ONCE: u32 = 18;
const COPY: u32 = 19;
const MAKE: u32 = 20;
const MAKE_ONCE: u32 = 21;
/// `MACH_MSGH_BITS_COMPLEX`: there is a right in the message.
const WITH_RIGHT: u32 = 1 << 31;

const TO_SEND: i32 = 1;
const TO_RECEIVE: i32 = 2;
/// `MACH_SEND_TIMEOUT`
const AT_ONCE: i32 = 0x10;

/// What a message is for.
const KEEP: i32 = 0x51b0;
const ASK: i32 = 0x51b1;
const ANSWER: i32 = 0x51b2;
const FILL: i32 = 0x51b3;

/// `mach_msg_header_t` and what comes after it. With no right, the rest is only bytes.
#[repr(C)]
#[derive(Default)]
struct Message {
    bits: u32,
    size: u32,
    to: Right,
    from: Right,
    voucher: Right,
    what: i32,
    count: u32,
    right: Right,
    pad: u32,
    /// What is done with the right, and that it is one.
    kind: u32,
    number: u64,
    value: [u64; 2],
    /// Where macOS writes who sent it.
    trailer: [u64; 9],
}

const SIZE: u32 = std::mem::offset_of!(Message, trailer) as u32;

unsafe extern "C" {
    static mach_task_self_: Right;
    fn mach_port_allocate(task: Right, kind: u32, port: *mut Right) -> i32;
    fn mach_port_insert_right(task: Right, name: Right, port: Right, kind: u32) -> i32;
    fn mach_port_deallocate(task: Right, name: Right) -> i32;
    fn mach_ports_register(task: Right, ports: *const Right, count: u32) -> i32;
    fn mach_ports_lookup(task: Right, ports: *mut *mut Right, count: *mut u32) -> i32;
    fn mach_msg(
        message: *mut Message,
        options: i32,
        sent: u32,
        room: u32,
        from: Right,
        time: u32,
        notify: Right,
    ) -> i32;
    fn mach_msg_destroy(message: *mut Message);
}

/// The right to this process.
pub fn own() -> Right {
    // SAFETY: macOS sets it before the program starts.
    unsafe { mach_task_self_ }
}

/// Gives a right back.
pub fn drop_right(right: Right) {
    // SAFETY: takes no pointers.
    unsafe { mach_port_deallocate(own(), right) };
}

fn new_port() -> Option<Right> {
    let mut port = 0;
    // SAFETY: there is room for it, and it is new.
    let good = unsafe {
        mach_port_allocate(own(), RECEIVE, &mut port) == 0
            && mach_port_insert_right(own(), port, port, MAKE) == 0
    };
    good.then_some(port)
}

/// Gives every message that comes to a port, and takes back what it still has afterwards.
fn listen(port: Right, mut deal: impl FnMut(&mut Message) + Send + 'static) {
    std::thread::spawn(move || {
        loop {
            let mut message = Message::default();
            let room = size_of::<Message>() as u32;
            // SAFETY: there is that room, and what it has is given back only once.
            unsafe {
                if mach_msg(&mut message, TO_RECEIVE, 0, room, port, 0, 0) == 0 {
                    if message.size == SIZE {
                        deal(&mut message);
                    }
                    mach_msg_destroy(&mut message);
                }
            }
        }
    });
}

impl Message {
    /// The right that came in it. It is of whoever takes it.
    fn take_right(&mut self) -> Option<Right> {
        let is_right = self.count == 1 && self.kind >> 16 == SEND && self.right != 0;
        if self.bits & WITH_RIGHT == 0 || !is_right {
            return None;
        }
        self.bits &= !WITH_RIGHT;
        Some(self.right)
    }

    /// Answers it, maybe with a right that this process keeps.
    fn answer(&mut self, right: Option<(Right, [u64; 2])>) {
        if self.bits & 31 != ONCE {
            return;
        }
        let mut reply = Self {
            bits: ONCE,
            size: SIZE,
            to: self.to,
            what: ANSWER,
            number: self.number,
            ..Self::default()
        };
        self.to = 0;
        self.bits &= !31;
        if let Some((right, value)) = right {
            reply.bits |= WITH_RIGHT;
            (reply.count, reply.right, reply.kind) = (1, right, COPY << 16);
            reply.value = value;
        }
        // SAFETY: the message is right. If it is not sent, what it has is given back.
        unsafe {
            if mach_msg(&mut reply, TO_SEND | AT_ONCE, SIZE, 0, 0, 0, 0) != 0 {
                mach_msg_destroy(&mut reply);
            }
        }
    }
}

/// Makes the processes that this one starts from now on able to give things to each other.
pub fn serve() -> Result<(), String> {
    let failed = || "macOS does not let the processes of the container know each other".to_owned();
    let port = new_port().ok_or_else(failed)?;
    // SAFETY: there is one.
    if unsafe { mach_ports_register(own(), &port, 1) } != 0 {
        return Err(failed());
    }
    let mut all = HashMap::new();
    listen(port, move |message| deal(message, &mut all));
    Ok(())
}

/// Does what a message from a process of the container wants. Those may have been changed by what
/// they run, so nothing in it is taken as right.
fn deal(message: &mut Message, all: &mut HashMap<u64, (Right, [u64; 2])>) {
    let is_process = (PROCESSES..PROCESSES + SLOTS as u64).contains(&message.number);
    match message.what {
        // The supervisor says which its port is before there are programs, and nobody changes it.
        KEEP if is_process
            || message.number == SUPERVISOR && !all.contains_key(&message.number) =>
        {
            if let Some(right) = message.take_right()
                && let Some((old, _)) = all.insert(message.number, (right, message.value))
            {
                drop_right(old);
            }
        }
        ASK => message.answer(all.get(&message.number).copied()),
        _ => {}
    }
}

/// Makes this process put things in the memory of the others, before those run programs: `fill`
/// does it, and tells whether it could.
pub fn fill_others(mut fill: impl FnMut(Right) -> bool + Send + 'static) {
    let Some(port) = new_port() else { return };
    // In the tests there is nobody to tell.
    keep(SUPERVISOR, port, [0; 2]);
    listen(port, move |message| {
        if message.what == FILL
            && let Some(process) = message.take_right()
        {
            let done = fill(process);
            drop_right(process);
            message.answer(done.then_some((port, [0; 2])));
        }
    });
}

/// Asks for that, for this process.
pub fn be_filled() -> bool {
    let Some((supervisor, _)) = ask(SUPERVISOR) else {
        return false;
    };
    let mut message = Message {
        bits: COPY | WITH_RIGHT,
        to: supervisor,
        what: FILL,
        count: 1,
        right: own(),
        kind: COPY << 16,
        ..Message::default()
    };
    let answer = message.send_and_wait();
    drop_right(supervisor);
    answer.is_some_and(|(right, _)| {
        drop_right(right);
        true
    })
}

/// Where to leave and ask for rights. Nothing if nobody [serves](serve).
fn top() -> Option<Right> {
    static TOP: OnceLock<Option<Right>> = OnceLock::new();
    *TOP.get_or_init(|| {
        let (mut ports, mut count) = (MaybeUninit::<*mut Right>::uninit(), 0);
        // SAFETY: there is room for both. If it goes well there is a list, with as many as it says.
        unsafe {
            if mach_ports_lookup(own(), ports.as_mut_ptr(), &mut count) != 0 || count == 0 {
                return None;
            }
            let ports = NonNull::new(ports.assume_init())?;
            Some(ports.read()).filter(|&p| p != 0 && p != u32::MAX)
        }
    })
}

/// Lets the others have a right of this process, with some numbers.
pub fn keep(number: u64, right: Right, value: [u64; 2]) -> bool {
    let Some(top) = top() else { return false };
    let mut message = Message {
        bits: COPY | WITH_RIGHT,
        size: SIZE,
        to: top,
        what: KEEP,
        count: 1,
        right,
        kind: COPY << 16,
        number,
        value,
        ..Message::default()
    };
    // SAFETY: the message is right.
    unsafe { mach_msg(&mut message, TO_SEND, SIZE, 0, 0, 0, 0) == 0 }
}

/// A right that somebody has left, with its numbers. It is of whoever asks.
pub fn ask(number: u64) -> Option<(Right, [u64; 2])> {
    let mut message = Message {
        bits: COPY,
        to: top()?,
        what: ASK,
        number,
        ..Message::default()
    };
    message.send_and_wait()
}

impl Message {
    /// Sends it, and waits for the right of its answer.
    fn send_and_wait(&mut self) -> Option<(Right, [u64; 2])> {
        /// Where the answers come.
        static REPLIES: Mutex<Option<Right>> = Mutex::new(None);
        let mut replies = REPLIES.lock().unwrap_or_else(PoisonError::into_inner);
        let from = match *replies {
            Some(port) => port,
            None => *replies.insert(new_port()?),
        };
        self.bits |= MAKE_ONCE << 8;
        (self.from, self.size) = (from, SIZE);
        let number = self.number;
        let (options, room) = (TO_SEND | TO_RECEIVE, size_of::<Self>() as u32);
        // SAFETY: the message is right, and there is room for the answer. If the other end goes
        // away, macOS sends another one instead.
        if unsafe { mach_msg(self, options, SIZE, room, from, 0, 0) } != 0 {
            return None;
        }
        if self.what != ANSWER || self.number != number {
            return None;
        }
        Some((self.take_right()?, self.value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_go_and_come() {
        serve().unwrap();
        assert!(ask(PROCESSES).is_none());
        assert!(keep(PROCESSES, own(), [1, 2]));
        let (right, value) = ask(PROCESSES).unwrap();
        // It is the same one, so it has the same name.
        assert_eq!((right, value), (own(), [1, 2]));
        assert!(keep(PROCESSES, own(), [3, 4]));
        assert_eq!(ask(PROCESSES).unwrap().1, [3, 4]);
        assert!(ask(2).is_none());
        // Nobody else can take the place of the supervisor.
        assert!(!be_filled());
        fill_others(|process| process == own());
        assert!(be_filled());
        assert!(keep(SUPERVISOR, own(), [0; 2]) && be_filled());
    }
}
