//! How debuggers and this talk: the remote protocol of GDB, over the input and the output.

use std::fmt::Write as _;
use std::io::{self, Read, Write};

/// The most that a packet has.
pub const LARGEST: usize = 0x4000;

/// Something that has come.
#[derive(Debug, PartialEq)]
pub enum Coming {
    Packet(Vec<u8>),
    /// Ctrl+C.
    Interrupt,
}

/// The two ends of the conversation.
pub struct Link {
    bytes: Vec<u8>,
    /// Whether each packet is to be answered with a `+`.
    pub acknowledges: bool,
}

impl Link {
    pub fn new() -> Self {
        Self {
            bytes: Vec::new(),
            acknowledges: true,
        }
    }

    /// Takes what there is in the input. `false` if there will be no more.
    pub fn fill(&mut self) -> io::Result<bool> {
        let mut piece = [0; LARGEST];
        let size = io::stdin().lock().read(&mut piece)?;
        self.bytes.extend(&piece[..size]);
        Ok(size > 0)
    }

    /// The next whole thing that has come.
    pub fn next(&mut self) -> io::Result<Option<Coming>> {
        loop {
            match self.bytes.first() {
                None => return Ok(None),
                Some(3) => {
                    self.bytes.remove(0);
                    return Ok(Some(Coming::Interrupt));
                }
                Some(b'$') => {}
                Some(_) => {
                    self.bytes.remove(0);
                    continue;
                }
            }
            let Some(end) = self.bytes.iter().position(|&b| b == b'#') else {
                return Ok(None);
            };
            if self.bytes.len() < end + 3 {
                return Ok(None);
            }
            let whole: Vec<u8> = self.bytes.drain(..end + 3).collect();
            let told = unhex(&whole[end + 1..]);
            let is_good = told == Some(vec![sum(&whole[1..end])]);
            if self.acknowledges {
                raw(if is_good { b"+" } else { b"-" })?;
            }
            if is_good {
                return Ok(Some(Coming::Packet(unescape(&whole[1..end]))));
            }
        }
    }

    pub fn send(&self, packet: &[u8]) -> io::Result<()> {
        let mut out = vec![b'$'];
        for &byte in packet {
            if matches!(byte, b'$' | b'#' | b'}' | b'*') {
                out.extend([b'}', byte ^ 0x20]);
            } else {
                out.push(byte);
            }
        }
        let sum = sum(&out[1..]);
        out.push(b'#');
        out.extend(hex(&[sum]).bytes());
        raw(&out)
    }
}

fn raw(bytes: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(bytes)?;
    out.flush()
}

fn sum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0, |all, &b| all.wrapping_add(b))
}

fn unescape(bytes: &[u8]) -> Vec<u8> {
    let mut all = bytes.iter();
    let mut out = Vec::new();
    while let Some(&byte) = all.next() {
        match byte {
            b'}' => out.extend(all.next().map(|b| b ^ 0x20)),
            _ => out.push(byte),
        }
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut all, byte| {
        // Writing in a string cannot go wrong.
        let _ = write!(all, "{byte:02x}");
        all
    })
}

pub fn unhex(text: &[u8]) -> Option<Vec<u8>> {
    let (pairs, []) = text.as_chunks::<2>() else {
        return None;
    };
    let digit = |b: u8| char::from(b).to_digit(16);
    pairs
        .iter()
        .map(|&[a, b]| Some((digit(a)? << 4 | digit(b)?) as u8))
        .collect()
}

/// A number as they are in packets.
pub fn number(text: &str) -> Option<u64> {
    u64::from_str_radix(text, 16).ok()
}

/// Two numbers, with something between them.
pub fn pair(text: &str) -> Option<(u64, u64)> {
    let (first, second) = text.split_once(',')?;
    Some((number(first)?, number(second)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_come_in_pieces() {
        let mut link = Link::new();
        link.acknowledges = false;
        link.bytes.extend(b"+$m10,4#");
        assert_eq!(link.next().unwrap(), None);
        link.bytes.extend(b"2e\x03$X0,1:}\x03#");
        assert_eq!(
            link.next().unwrap(),
            Some(Coming::Packet(b"m10,4".to_vec()))
        );
        assert_eq!(link.next().unwrap(), Some(Coming::Interrupt));
        link.bytes.extend(hex(&[sum(b"X0,1:}\x03")]).bytes());
        let last = Coming::Packet(b"X0,1:#".to_vec());
        assert_eq!(link.next().unwrap(), Some(last));
        assert_eq!(link.next().unwrap(), None);
    }

    #[test]
    fn a_wrong_packet_is_not_taken() {
        let mut link = Link::new();
        link.acknowledges = false;
        link.bytes.extend(b"$g#00$g#67");
        assert_eq!(link.next().unwrap(), Some(Coming::Packet(b"g".to_vec())));
    }

    #[test]
    fn hexadecimal_goes_and_comes_back() {
        assert_eq!(unhex(hex(&[0, 0xab, 9]).as_bytes()), Some(vec![0, 0xab, 9]));
        assert_eq!(unhex(b"abc"), None);
        assert_eq!(unhex(b"zz"), None);
        assert_eq!(pair("10,ff"), Some((16, 255)));
    }
}
