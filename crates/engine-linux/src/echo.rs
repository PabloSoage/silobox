//! `ping`: sockets for the packets of ICMP that ask whether somebody is there. Windows sends them
//! for anybody, and tells what comes back.

use std::cell::RefCell;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::{Rc, Weak};
use std::sync::atomic::{AtomicUsize, Ordering};

use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
};

use crate::errno::Errno;
use crate::kernel::Key;
use crate::net::{Net, Socket, Work, from_windows, to_windows};
use crate::packets::{self, Flow};
use crate::pipe::{Address, Common, key};
use crate::shared::kernel;

/// How many can wait for an answer at once. Others get lost, as in any network.
const MOST: usize = 256;
/// How long, in milliseconds.
const PATIENCE: u32 = 5000;

/// What a socket for this has.
#[derive(Debug, Clone, Copy)]
pub struct Echo {
    /// It gets the header of the network too.
    pub raw: bool,
    /// The most computers that its packets go through.
    pub hops: u8,
    /// Whether it wants to know that of the ones that come, and the one of the last.
    pub tells: bool,
    pub last: u8,
}

/// A question to somebody outside.
#[derive(Debug)]
pub struct Question {
    socket: Weak<RefCell<Socket>>,
    to: Ipv4Addr,
    hops: u8,
    bytes: Vec<u8>,
}

/// What came back.
struct Answer {
    from: Ipv4Addr,
    hops: u8,
    /// The packet, without the header of the network.
    bytes: Vec<u8>,
}

/// Sends what a program has written. Returns whom to wake.
pub fn ask(
    net: &mut Net,
    socket: &Common<Socket>,
    to: IpAddr,
    bytes: &[u8],
) -> Result<Vec<Key>, Errno> {
    let (IpAddr::V4(to), Some(echo)) = (to.to_canonical(), socket.borrow().echo) else {
        return Err(Errno::INVAL);
    };
    // Only questions can be sent.
    if bytes.len() < 8 || bytes[0] != 8 {
        return Err(if bytes.len() < 8 {
            Errno::INVAL
        } else {
            Errno::PERM
        });
    }
    let mut wakes = Vec::new();
    let flow = Flow {
        local: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        remote: SocketAddr::from((to, 0)),
    };
    let inside = net.is_inside(to.into());
    if !inside && net.alone {
        return Err(Errno::NETUNREACH);
    }
    flow.echo(true, bytes, &mut wakes);
    if inside {
        let answer = Answer {
            from: if to.is_unspecified() {
                Ipv4Addr::LOCALHOST
            } else {
                to
            },
            hops: 64,
            bytes: packets::message([0, 0], bytes),
        };
        arrived(net, socket, &answer, &mut wakes);
    } else {
        let question = Question {
            socket: Rc::downgrade(socket),
            to,
            hops: echo.hops,
            bytes: bytes.to_vec(),
        };
        net.work.push((0, Work::Echo(question)));
        wakes.push(Key::Bridge(0));
    }
    Ok(wakes)
}

/// Leaves an answer in the socket that asked, and in all the raw ones.
fn arrived(net: &Net, socket: &Common<Socket>, answer: &Answer, wakes: &mut Vec<Key>) {
    let own = crate::shared::taps().own.unwrap_or(Ipv4Addr::LOCALHOST);
    let flow = Flow {
        local: SocketAddr::from((own, 0)),
        remote: SocketAddr::from((answer.from, 0)),
    };
    flow.echo(false, &answer.bytes, wakes);
    let whole = packets::whole(answer.from, own, answer.hops, &answer.bytes);
    for raw in net.raw.iter().filter_map(Weak::upgrade) {
        leave(&raw, answer, &whole, wakes);
    }
    // The others only find out about bad news if they ask for them.
    if answer.bytes[0] == 0 && socket.borrow().echo.is_some_and(|e| !e.raw) {
        leave(socket, answer, &answer.bytes, wakes);
    }
}

fn leave(socket: &Common<Socket>, answer: &Answer, bytes: &[u8], wakes: &mut Vec<Key>) {
    let mut s = socket.borrow_mut();
    if let Some(echo) = &mut s.echo {
        echo.last = answer.hops;
    }
    if let Some(input) = s.input() {
        let from = Address::Net((answer.from, 0).into());
        let _ = input.borrow_mut().give(bytes, from, Vec::new());
        wakes.push(key(&input));
    }
}

/// Asks, in the supervisor and without making it wait.
pub fn send(question: Question) {
    static GOING: AtomicUsize = AtomicUsize::new(0);
    let done = |question: Question, answer: Option<Answer>| {
        kernel(|k| {
            if let (Some(answer), Some(socket)) = (&answer, question.socket.upgrade()) {
                let mut wakes = Vec::new();
                arrived(&k.net, &socket, answer, &mut wakes);
                k.wake(&wakes);
            }
            // Here, and not outside of the lock: what it has is shared.
            drop(question);
        });
    };
    if GOING.fetch_add(1, Ordering::Relaxed) >= MOST {
        GOING.fetch_sub(1, Ordering::Relaxed);
        return done(question, None);
    }
    let question = Shared(question);
    std::thread::spawn(move || {
        let Shared(question) = { question };
        let answer = wait(&question);
        GOING.fetch_sub(1, Ordering::Relaxed);
        done(question, answer);
    });
}

/// Something of the memory of the container, for another thread.
struct Shared(Question);

// SAFETY: its counts only change with the lock.
unsafe impl Send for Shared {}

fn wait(question: &Question) -> Option<Answer> {
    let sent = &question.bytes;
    let data = &sent[8..];
    // With room for the message of a mistake, as they ask for.
    let mut buffer = vec![0_u64; (size_of::<ICMP_ECHO_REPLY>() + data.len() + 64).div_ceil(8)];
    let options = IP_OPTION_INFORMATION {
        Ttl: question.hops,
        ..Default::default()
    };
    // SAFETY: the sizes are the ones of the buffers, and the handle is closed once.
    let reply = unsafe {
        let handle = IcmpCreateFile();
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return None;
        }
        let count = IcmpSendEcho(
            handle,
            u32::from_ne_bytes(to_windows(question.to).octets()),
            data.as_ptr().cast(),
            data.len() as u16,
            &options,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            PATIENCE,
        );
        IcmpCloseHandle(handle);
        if count == 0 {
            return None;
        }
        buffer.as_ptr().cast::<ICMP_ECHO_REPLY>().read()
    };
    let kind = match reply.Status {
        0 => [0, 0],
        // The network, the computer, the protocol or the port cannot be reached.
        status @ 11002..=11005 => [3, (status - 11002) as u8],
        11013 => [11, 0],
        _ => return None,
    };
    let from = from_windows(Ipv4Addr::from(reply.Address.to_ne_bytes()));
    let bytes = if kind[0] == 0 {
        // What comes back is what was sent.
        packets::message(kind, sent)
    } else {
        // With the start of the packet that did not arrive.
        let own = kernel(|k| k.net.own());
        let mut lost = vec![0; 8];
        let start = &sent[..sent.len().min(8)];
        lost.extend(packets::whole(own, question.to, 1, start));
        packets::message(kind, &lost)
    };
    Some(Answer {
        from,
        hops: reply.Options.Ttl,
        bytes,
    })
}
