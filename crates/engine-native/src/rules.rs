//! The rules of the network of a container that bring to silobox what it says to the outside.
//!
//! They are the ones of `nftables`, said to Linux itself: the program that people use for them does
//! not have to be there.

use std::io;
use std::net::Ipv4Addr;

use crate::net::{Message, netlink};

/// The part of Linux that takes them, and what it is asked for.
const PART: u16 = 10;
const NEW_TABLE: u16 = PART << 8;
const NEW_CHAIN: u16 = PART << 8 | 3;
const NEW_RULE: u16 = PART << 8 | 6;
const BEGIN: u16 = 16;
const END: u16 = 17;
const CREATE: u16 = 0x400;
/// At the end, and not at the start.
const APPEND: u16 = 0x800;

const NESTED: u16 = 0x8000;
const TABLE: &[u8] = b"silobox\0";
/// The version of the internet that they are for.
const FOURTH: u8 = 2;
/// When a program sends something.
const OUTPUT: u32 = 3;

/// What a rule looks at.
#[derive(Clone, Copy)]
enum Of {
    /// If it goes to the interface that leads to itself.
    Itself,
    Kind(u8),
    /// If it goes to this address.
    To(Ipv4Addr),
    /// If it does not go to an address, or to those that start as it.
    Not(Ipv4Addr, u32),
    Port(u16),
}

/// Something that a rule does, with its name.
fn step(rule: Message, name: &str, about: impl FnOnce(Message) -> Message) -> Message {
    rule.nest(1 | NESTED, |m| {
        m.put(1, format!("{name}\0").as_bytes())
            .nest(2 | NESTED, about)
    })
}

fn number(value: u32) -> [u8; 4] {
    value.to_be_bytes()
}

/// Goes on only if what is in the register is, or is not, this.
fn compare(rule: Message, is_same: bool, value: &[u8]) -> Message {
    step(rule, "cmp", |m| {
        m.put(1, &number(1))
            .put(2, &number(u32::from(!is_same)))
            .nest(3 | NESTED, |m| m.put(1, value))
    })
}

/// Takes to the register something about the packet.
fn meta(rule: Message, what: u32) -> Message {
    step(rule, "meta", |m| m.put(2, &number(what)).put(1, &number(1)))
}

/// Takes to the register some bytes of the packet: of its header (1), or of what goes in it (2).
fn load(rule: Message, base: u32, at: u32, size: u32) -> Message {
    step(rule, "payload", |m| {
        m.put(1, &number(1))
            .put(2, &number(base))
            .put(3, &number(at))
            .put(4, &number(size))
    })
}

impl Of {
    fn put(self, rule: Message) -> Message {
        match self {
            Self::Itself => compare(meta(rule, 5), true, &1_u32.to_ne_bytes()),
            Self::Kind(kind) => compare(meta(rule, 16), true, &[kind]),
            Self::To(ip) => compare(load(rule, 1, 16, 4), true, &ip.octets()),
            Self::Port(port) => compare(load(rule, 2, 2, 2), true, &port.to_be_bytes()),
            Self::Not(ip, bits) => {
                let mask = u32::MAX << (32 - bits);
                let rule = step(load(rule, 1, 16, 4), "bitwise", |m| {
                    m.put(1, &number(1))
                        .put(2, &number(1))
                        .put(3, &number(4))
                        .nest(4 | NESTED, |m| m.put(1, &number(mask)))
                        .nest(5 | NESTED, |m| m.put(1, &[0; 4]))
                });
                compare(rule, false, &ip.octets())
            }
        }
    }
}

fn about(kind: u16, flags: u16) -> Message {
    Message::new(kind, flags, &[FOURTH, 0, 0, 0])
}

fn edge(kind: u16) -> Message {
    let [a, b] = PART.to_be_bytes();
    // No answer is wanted for them.
    Message::quiet(kind, &[0, 0, a, b])
}

fn chain(name: &[u8], kind: &[u8], when: i32) -> Message {
    about(NEW_CHAIN, CREATE)
        .put(1, TABLE)
        .put(3, name)
        .nest(4 | NESTED, |m| {
            m.put(1, &number(OUTPUT)).put(2, &when.to_be_bytes())
        })
        .put(7, kind)
}

fn rule(chain: &[u8], of: &[Of], last: impl FnOnce(Message) -> Message) -> Message {
    about(NEW_RULE, CREATE | APPEND)
        .put(1, TABLE)
        .put(2, chain)
        .nest(4 | NESTED, |m| last(of.iter().fold(m, |m, of| of.put(m))))
}

/// Brings something to a port of the container itself.
fn bring(rule: Message, port: u16) -> Message {
    let rule = step(rule, "immediate", |m| {
        m.put(1, &number(1))
            .nest(2 | NESTED, |m| m.put(1, &port.to_be_bytes()))
    });
    // With the port that is in the register.
    step(rule, "redir", |m| m.put(1, &number(1)).put(3, &number(2)))
}

/// Has the questions about names that come by a connection to `server` go to the port `whole`, in the
/// network where this thread is.
pub fn set_whole(server: Ipv4Addr, whole: u16) -> io::Result<()> {
    let of = [
        Of::Kind(libc::IPPROTO_TCP as u8),
        Of::To(server),
        Of::Port(53),
    ];
    send(vec![
        edge(BEGIN),
        about(NEW_TABLE, CREATE).put(1, TABLE),
        chain(b"ways\0", b"nat\0", -100),
        rule(b"ways\0", &of, |m| bring(m, whole)),
        edge(END),
    ])
}

/// Puts the rules in the network where this thread is: the questions about names go to the port
/// `names`, or to `whole` those that come by a connection, and with a proxy, all the connections to
/// `connections`, and nothing else goes out.
pub fn set(own: Ipv4Addr, names: u16, whole: u16, connections: Option<u16>) -> io::Result<()> {
    const TCP: u8 = libc::IPPROTO_TCP as u8;
    const UDP: u8 = libc::IPPROTO_UDP as u8;
    let outside = [Of::Not(Ipv4Addr::new(127, 0, 0, 0), 8), Of::Not(own, 32)];
    let mut all = vec![
        edge(BEGIN),
        about(NEW_TABLE, CREATE).put(1, TABLE),
        chain(b"ways\0", b"nat\0", -100),
        rule(
            b"ways\0",
            &[Of::Kind(UDP), outside[0], outside[1], Of::Port(53)],
            |m| bring(m, names),
        ),
        // Before the one for all the connections.
        rule(
            b"ways\0",
            &[Of::Kind(TCP), outside[0], outside[1], Of::Port(53)],
            |m| bring(m, whole),
        ),
    ];
    if let Some(port) = connections {
        // Those of its networks go by other interfaces.
        let of = [Of::Itself, Of::Kind(TCP), outside[0], outside[1]];
        all.push(rule(b"ways\0", &of, |m| bring(m, port)));
    }
    all.push(edge(END));
    send(all)?;
    if connections.is_some() {
        // What is left has no way out. This is for programs to know it at once, as if nobody
        // listened there, and it is not there in every Linux.
        let of = [Of::Itself, outside[0], outside[1]];
        let _ = send(vec![
            edge(BEGIN),
            chain(b"rest\0", b"filter\0", 0),
            rule(b"rest\0", &of, |m| {
                step(m, "reject", |m| m.put(1, &number(0)).put(2, &[3]))
            }),
            edge(END),
        ]);
    }
    Ok(())
}

fn send(all: Vec<Message>) -> io::Result<()> {
    let count = all.iter().filter(|m| m.is_answered()).count();
    netlink(libc::NETLINK_NETFILTER, all, count).map_err(|e| {
        let why = format!(
            "this Linux does not take the rules of nftables that --proxy and --dns-rule need: {e}"
        );
        io::Error::new(e.kind(), why)
    })
}
