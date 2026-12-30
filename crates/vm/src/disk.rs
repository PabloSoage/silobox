//! A disk ("Block Device" in the specification of virtio), that is a file.

use std::fs::File;
use std::io;

use crate::moves::{self, Way};
use crate::pci::Device;
use crate::queue::{Chain, Piece};

const SECTOR: u64 = 512;
/// It says how many pieces fit in what is asked for at once.
const PIECES: u64 = 1 << 2;
const READ_ONLY: u64 = 1 << 5;
const FLUSH: u64 = 1 << 9;

/// What a disk of a machine is.
pub struct Disk {
    file: File,
    size: u64,
    read_only: bool,
    about: [u8; 64],
    /// Where to have what is in small pieces.
    room: Vec<u8>,
}

impl Disk {
    /// Its size is that of the file, without what is left of a sector.
    pub fn new(file: File, read_only: bool) -> io::Result<Self> {
        let size = file.metadata()?.len() / SECTOR * SECTOR;
        let mut about = [0; 64];
        about[..8].copy_from_slice(&(size / SECTOR).to_le_bytes());
        // Beside them go the head and how it went.
        about[12..16].copy_from_slice(&u32::from(crate::queue::SIZE - 2).to_le_bytes());
        Ok(Self {
            file,
            size,
            read_only,
            about,
            room: Vec::new(),
        })
    }

    /// Reads or writes all the pieces from there on.
    fn all(&mut self, sector: u64, pieces: &[Piece], way: Way) -> io::Result<u32> {
        let at = sector.checked_mul(SECTOR);
        let size: usize = pieces.iter().map(|p| p.size).sum();
        let end = at.and_then(|at| at.checked_add(size as u64));
        let (Some(at), Some(..)) = (at, end.filter(|end| *end <= self.size)) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let pieces = pieces.iter().map(|p| (p.at, p.size));
        match moves::carry(&self.file, pieces, at, way, &mut self.room)? {
            done if done == size => Ok(size as u32),
            _ => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }
}

impl Device for Disk {
    fn kind(&self) -> u16 {
        2
    }

    fn class(&self) -> u32 {
        0x01_8000
    }

    fn features(&self) -> u64 {
        FLUSH | PIECES | if self.read_only { READ_ONLY } else { 0 }
    }

    fn queues(&self) -> usize {
        1
    }

    fn about(&self) -> &[u8] {
        &self.about
    }

    fn serve(&mut self, _: usize, chain: &Chain) -> Option<u32> {
        const BAD: u8 = 1;
        const UNKNOWN: u8 = 2;
        let Some(head) = chain.read::<16>() else {
            chain.last(BAD);
            return Some(1);
        };
        let what = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        let mut sector = [0; 8];
        sector.copy_from_slice(&head[8..]);
        let sector = u64::from_le_bytes(sector);
        // The last byte of what it wants is how it went, and the rest is for the data.
        let mut wanted = chain.wanted.clone();
        if let Some(last) = wanted.last_mut() {
            last.size = last.size.saturating_sub(1);
        }
        let done = match what {
            0 => self.all(sector, &wanted, Way::FromFile),
            1 if !self.read_only => {
                // The first piece is only the head for all that is known, but it does not have to be.
                let mut given = chain.given.clone();
                // SAFETY: it is at least of that size, as it has been read.
                given[0].at = unsafe { given[0].at.add(16) };
                given[0].size -= 16;
                self.all(sector, &given, Way::ToFile).map(|_| 0)
            }
            4 => self.file.sync_data().map(|()| 0),
            _ => {
                chain.last(UNKNOWN);
                return Some(1);
            }
        };
        chain.last(if done.is_ok() { 0 } else { BAD });
        Some(done.unwrap_or(0) + 1)
    }
}
