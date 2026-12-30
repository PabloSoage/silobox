//! What a program does with the network, the devices and the files of the computer, for
//! `silobox run --audit`.
//!
//! An engine tells what goes through it, as [`Record`]s. A [`Log`] understands them, and writes
//! two files: one with a line of JSON for each thing that has happened, and another with all the
//! bytes of the network and of USB, as Wireshark reads them. The [`report`] is made from the first.
//!
//! All that comes here may have been chosen by a program that wants to deceive whoever reads it.

mod flows;
pub mod linux;
mod log;
mod names;
mod orders;
mod pcap;
mod plain;
mod radio;
mod report;
mod usb;
pub mod windows;

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use silobox_common::UsbDevice;
use silobox_profile::Frame;

pub use log::{Log, Start, code_of, packets_of};
pub use names::{answered, name_asked};
pub use report::{page, report};
pub use usb::{Asks, Device};

/// How much somebody should care.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Most programs do it.
    Note,
    /// It is worth knowing.
    Care,
    /// It may do harm, or what cannot be undone.
    Danger,
}

/// What an event is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// What was looked at. The first of all.
    Start,
    /// A program that starts.
    Program,
    /// The network.
    Network,
    /// A device of USB.
    Usb,
    /// Bluetooth: the adapter, and the devices behind it.
    Radio,
    /// A serial port.
    Serial,
    /// Something of the computer, out of the container.
    File,
    /// The registry of Windows.
    Registry,
    /// A disk, or another device, without going through its files.
    Device,
    /// Another program of the computer, that it did not start.
    Process,
    /// What the computer has when it ends and did not have before.
    Left,
    /// It wants to know whether somebody looks at it.
    Watched,
    /// What it was not let do.
    Refused,
    /// Which of its functions asked for some of that.
    Caller,
    /// What could not be seen, or is not known.
    Blind,
    /// How it ended. The last of all.
    End,
}

/// Something that has happened.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// When, in seconds since the start.
    pub at: f64,
    /// How much it matters.
    pub level: Level,
    /// What kind of thing it is.
    pub kind: Kind,
    /// Which program did it, if that is known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub who: String,
    /// To what: an address, a path or a device.
    pub about: String,
    /// What it did.
    pub what: String,
    /// How many times.
    pub times: u64,
    /// The functions that were running, from the innermost, and the instructions around the first one
    /// that is not of the system.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<Frame>,
    /// How many bytes were moved.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bytes: u64,
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde wants it so")]
fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// How a file of the computer is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Use {
    /// To know what is in it.
    Read,
    /// To know what a folder has.
    List,
    /// To write in it.
    Change,
    /// It was not there.
    Make,
    /// It is not there any more.
    Remove,
    /// It has another name, or one more.
    Rename,
}

/// What an engine tells. The bytes that go with some of them are apart.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Record {
    /// A connection, or a socket for packets.
    Opens {
        /// What tells it from the others.
        id: u32,
        /// Who is at the other end. Nobody yet for packets.
        with: Option<SocketAddr>,
        /// Whether it is of packets.
        packets: bool,
        /// Whether the other one began it.
        comes: bool,
    },
    /// Somebody has answered at the other end.
    Meets(u32),
    /// Bytes that go through it.
    Moves {
        /// Which one.
        id: u32,
        /// Whether the program sends them.
        out: bool,
        /// Who is at the other end, for packets.
        with: Option<SocketAddr>,
    },
    /// It is over, and whether it could never be.
    Closes {
        /// Which one.
        id: u32,
        /// Whether nobody was there.
        failed: bool,
    },
    /// Whether somebody is there.
    Ping(std::net::IpAddr),
    /// A device that the program can use.
    Device(u32, Box<UsbDevice>),
    /// Something that is asked to a device. The bytes are those that go to it.
    Asks(u32, u64, Asks),
    /// The last thing asked to a device was not sent, as it is only to be read.
    Stopped(u32),
    /// How it has ended: which one, zero or an error, and how many bytes were moved. The bytes are
    /// those that came.
    Answers(u64, i32, usize),
    /// A report that a device has sent by itself: which device, and which interface.
    Report(u32, u8),
    /// A serial port, and whether the program sends the bytes.
    Serial(String, bool),
    /// A packet of a Bluetooth adapter, that starts with its kind, and whether this computer sends it.
    Radio(bool),
    /// Something of the computer, and whether it was not let.
    File(Use, String, bool),
    /// The name that something had, and the one that it has.
    Renamed(String, String),
    /// How many bytes were written to a file, and whether they look random.
    Wrote(String, u64, bool),
    /// A process is another program: its number, its path and its arguments.
    Runs(u32, String, Vec<String>),
    /// The program that a process has, as those that are born from others have not run any.
    Is(u32, String),
    /// A call that was not let: the number of the process, the call and the error.
    Refused(u32, String, i32),
    /// The number of a process that wants to know whether somebody looks at it, and how.
    Watches(u32, String),
    /// Which functions of a process were running when it asked for something.
    Calls(u32, String, Vec<Frame>),
    /// Code that a process has written in its memory, and where. The bytes are the code.
    Code(u32, u64),
    /// What a process says or is told through a connection, before it is encrypted or once it is not: its number,
    /// which connection of it, and whether it is the one who says it. The bytes are what is said, and
    /// none if it is over.
    Plain(u32, u64, bool),
    /// A file has something that people can read, or at least that is not random.
    Readable(String),
    /// A packet of the network from its IP header on, and whether the program sends it.
    Packet(bool),
    /// A name that it has asked for, of which kind, and what the answer was, if there is one.
    Asked(String, u16, Vec<std::net::IpAddr>),
    /// Something that was already understood, and the process that did it.
    Told(Level, Kind, u32, String, String),
    /// Something to be told as it is.
    Blind(String),
}

/// A record with its bytes, to send it to another process.
pub fn pack(time: u64, record: &Record, bytes: &[u8]) -> Vec<u8> {
    let head = serde_json::to_vec(record).unwrap_or_default();
    let mut out = Vec::with_capacity(12 + head.len() + bytes.len());
    out.extend(time.to_le_bytes());
    out.extend((head.len() as u32).to_le_bytes());
    out.extend(head);
    out.extend(bytes);
    out
}

/// The contrary of [`pack`].
pub fn unpack(all: &[u8]) -> Option<(u64, Record, &[u8])> {
    let (time, rest) = all.split_first_chunk::<8>()?;
    let (size, rest) = rest.split_first_chunk::<4>()?;
    let (head, bytes) = rest.split_at_checked(u32::from_le_bytes(*size) as usize)?;
    let record = serde_json::from_slice(head).ok()?;
    Some((u64::from_le_bytes(*time), record, bytes))
}

/// Whether bytes look random, as what is encrypted does. What is compressed too: it has to be
/// compared with what was there before.
pub fn is_scrambled(bytes: &[u8]) -> bool {
    /// With fewer nothing can be said.
    const LEAST: usize = 512;
    if bytes.len() < LEAST {
        return false;
    }
    let bytes = &bytes[..bytes.len().min(1 << 16)];
    let mut counts = [0_u32; 256];
    for &byte in bytes {
        counts[usize::from(byte)] += 1;
    }
    let each = bytes.len() as f64 / 256.0;
    let far = counts.iter().map(|&n| (f64::from(n) - each).powi(2) / each);
    // Of 255 on average, and a deviation of 23, if they are random.
    far.sum::<f64>() < 400.0
}

/// Text that a program has chosen, without what would do something in a terminal, and not too long.
pub fn plain(text: &str) -> String {
    const MOST: usize = 300;
    let is_bad = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    let mut all = text.chars();
    let mut out: String = all
        .by_ref()
        .take(MOST)
        .map(|c| match c {
            '\n' | '\t' => ' ',
            c if is_bad(c) => '\u{fffd}',
            c => c,
        })
        .collect();
    if all.next().is_some() {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Numbers that look random, and are always the same.
    pub fn noise(size: usize) -> Vec<u8> {
        let mut state = 88_172_645_463_325_252_u64;
        let next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        };
        std::iter::repeat_with(next).take(size).collect()
    }

    #[test]
    fn what_is_encrypted_looks_so() {
        assert!(is_scrambled(&noise(512)) && is_scrambled(&noise(100_000)));
        let text = include_bytes!("lib.rs");
        assert!(!is_scrambled(text) && !is_scrambled(&[0; 4096]));
        assert!(!is_scrambled(&noise(100)));
    }

    #[test]
    fn records_go_and_come_back() {
        let record = Record::Moves {
            id: 7,
            out: true,
            with: None,
        };
        let all = pack(5, &record, b"abc");
        let (time, back, bytes) = unpack(&all).unwrap();
        assert!(matches!(
            back,
            Record::Moves {
                id: 7,
                out: true,
                ..
            }
        ));
        assert_eq!((time, bytes), (5, &b"abc"[..]));
        for size in 0..all.len() - 3 {
            assert!(unpack(&all[..size]).is_none(), "{size}");
        }
    }

    #[test]
    fn nothing_reaches_the_terminal() {
        assert_eq!(plain("a\x1b[2Jb\u{202e}"), "a\u{fffd}[2Jb\u{fffd}");
        assert_eq!(plain(&"x".repeat(1000)).chars().count(), 301);
    }
}
