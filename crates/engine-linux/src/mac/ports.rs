//! What the processes of a container give each other: rights of Mach, to memory and to processes.
//!
//! macOS only lets a process have such a right if somebody who has it gives it. All of them get
//! from their parent, the [guard](crate::guard), a port where to leave rights, each with a number,
//! and to ask for the ones of others.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use crate::shared::SLOTS;

/// A right, as this process calls it.
pub type Right = u32;

/// The number of the process of the first slot. The ones before are for memory.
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
    // SAFETY: there is room for it.
    (unsafe { mach_port_allocate(own(), RECEIVE, &mut port) } == 0).then_some(port)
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
}

/// Makes the processes that this one starts from now on able to give things to each other.
pub fn serve() -> Result<(), String> {
    let failed = || "macOS does not let the processes of the container know each other".to_owned();
    let port = new_port().ok_or_else(failed)?;
    // SAFETY: the port is new, and there is one.
    let good = unsafe {
        mach_port_insert_right(own(), port, port, MAKE) == 0
            && mach_ports_register(own(), &port, 1) == 0
    };
    if !good {
        return Err(failed());
    }
    std::thread::spawn(move || {
        let mut all = HashMap::new();
        loop {
            let mut message = Message::default();
            let room = size_of::<Message>() as u32;
            // SAFETY: there is that room.
            let got = unsafe { mach_msg(&mut message, TO_RECEIVE, 0, room, port, 0, 0) };
            if got == 0 {
                answer(&mut message, &mut all);
            }
        }
    });
    Ok(())
}

/// Does what a message from a process of the container wants. Those may have been changed by what
/// they run, so nothing in it is taken as right.
fn answer(message: &mut Message, all: &mut HashMap<u64, (Right, [u64; 2])>) {
    let is_process = (PROCESSES..PROCESSES + SLOTS as u64).contains(&message.number);
    match message.what {
        KEEP if message.size == SIZE && (is_process || message.number < PROCESSES) => {
            // Memory is given before there are programs, and nobody changes it later.
            if (is_process || !all.contains_key(&message.number))
                && let Some(right) = message.take_right()
                && let Some((old, _)) = all.insert(message.number, (right, message.value))
            {
                drop_right(old);
            }
        }
        ASK if message.size == SIZE && message.bits & 31 == ONCE => {
            let mut reply = Message {
                bits: ONCE,
                size: SIZE,
                to: message.to,
                what: ANSWER,
                number: message.number,
                ..Message::default()
            };
            message.to = 0;
            message.bits &= !31;
            if let Some(&(right, value)) = all.get(&message.number) {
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
        _ => {}
    }
    // SAFETY: it has just been received, and gives back what is still in it.
    unsafe { mach_msg_destroy(message) };
}

/// Where to leave and ask for rights. Nothing if nobody [serves](serve).
fn top() -> Option<Right> {
    static TOP: OnceLock<Option<Right>> = OnceLock::new();
    *TOP.get_or_init(|| {
        let (mut ports, mut count) = (std::ptr::null_mut(), 0);
        // SAFETY: there is room for both, and the list has as many as it says.
        unsafe {
            if mach_ports_lookup(own(), &mut ports, &mut count) != 0 || count == 0 {
                return None;
            }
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
    /// Where the answers come.
    static REPLIES: Mutex<Option<Right>> = Mutex::new(None);
    let mut replies = REPLIES.lock().unwrap_or_else(PoisonError::into_inner);
    let from = match *replies {
        Some(port) => port,
        None => *replies.insert(new_port()?),
    };
    let mut message = Message {
        bits: COPY | MAKE_ONCE << 8,
        size: SIZE,
        to: top()?,
        from,
        what: ASK,
        number,
        ..Message::default()
    };
    let (options, room) = (TO_SEND | TO_RECEIVE, size_of::<Message>() as u32);
    // SAFETY: the message is right, and there is room for the answer. If the other end goes away,
    // macOS sends another one instead.
    if unsafe { mach_msg(&mut message, options, SIZE, room, from, 0, 0) } != 0 {
        return None;
    }
    if message.what != ANSWER || message.number != number {
        return None;
    }
    Some((message.take_right()?, message.value))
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
        // Memory stays as it was given first.
        assert!(keep(1, own(), [1, 1]) && keep(1, own(), [2, 2]));
        assert_eq!(ask(1).unwrap().1, [1, 1]);
        assert!(ask(2).is_none());
    }
}
