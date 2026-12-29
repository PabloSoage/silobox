//! The file with all the bytes, as Wireshark reads it: `pcapng`.

use std::fs::File;
use std::io::{BufWriter, Result, Write};
use std::path::Path;

/// Packets that begin at their IP header.
pub const NETWORK: u32 = 0;
/// What goes through USB, as Linux tells it.
pub const USB: u32 = 1;
/// What goes through a Bluetooth adapter, after four bytes that tell which way.
pub const RADIO: u32 = 2;

/// The numbers of those kinds in the format.
const KINDS: [(u16, &str); 3] = [(101, "network"), (220, "usb"), (201, "bluetooth")];

pub struct Pcap {
    to: BufWriter<File>,
}

impl Pcap {
    pub fn create(path: &Path) -> Result<Self> {
        let mut to = BufWriter::new(File::create(path)?);
        let mut head = 0x1a2b_3c4d_u32.to_le_bytes().to_vec();
        head.extend([1, 0, 0, 0]);
        // Of a size that is not said.
        head.extend([0xff; 8]);
        block(&mut to, 0x0a0d_0d0a, &head)?;
        for (kind, name) in KINDS {
            let mut body = kind.to_le_bytes().to_vec();
            body.extend([0; 6]);
            // Its name.
            body.extend([2, 0, name.len() as u8, 0]);
            body.extend(name.bytes());
            body.resize(body.len().next_multiple_of(4), 0);
            body.extend([0; 4]);
            block(&mut to, 1, &body)?;
        }
        Ok(Self { to })
    }

    /// Adds a packet of a kind, with its time in microseconds since 1970.
    pub fn add(&mut self, kind: u32, time: u64, packet: &[&[u8]]) -> Result<()> {
        let size: usize = packet.iter().map(|p| p.len()).sum();
        let mut body = Vec::with_capacity(24 + size);
        for number in [
            kind,
            (time >> 32) as u32,
            time as u32,
            size as u32,
            size as u32,
        ] {
            body.extend(number.to_le_bytes());
        }
        packet.iter().for_each(|p| body.extend(*p));
        body.resize(body.len().next_multiple_of(4), 0);
        block(&mut self.to, 6, &body)
    }

    pub fn flush(&mut self) -> Result<()> {
        self.to.flush()
    }
}

fn block(to: &mut impl Write, kind: u32, body: &[u8]) -> Result<()> {
    let size = (body.len() as u32 + 12).to_le_bytes();
    to.write_all(&kind.to_le_bytes())?;
    to.write_all(&size)?;
    to.write_all(body)?;
    to.write_all(&size)
}
