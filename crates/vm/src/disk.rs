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
const FORGET: u64 = 1 << 13;
/// The most sectors that are forgotten at once.
const AT_ONCE: u32 = 1 << 21;

/// What a disk is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// Only to be read.
    Read,
    /// To be there afterwards.
    Keep,
    /// To be gone with the machine.
    Scratch,
}

/// What a disk of a machine is.
pub struct Disk {
    file: File,
    size: u64,
    how: Use,
    about: [u8; 64],
    /// Where to have what is in small pieces.
    room: Vec<u8>,
}

impl Disk {
    /// Its size is that of the file, without what is left of a sector.
    pub fn new(file: File, how: Use) -> io::Result<Self> {
        let size = file.metadata()?.len() / SECTOR * SECTOR;
        let mut about = [0; 64];
        about[..8].copy_from_slice(&(size / SECTOR).to_le_bytes());
        // Beside them go the head and how it went.
        about[12..16].copy_from_slice(&u32::from(crate::queue::SIZE - 2).to_le_bytes());
        about[36..40].copy_from_slice(&AT_ONCE.to_le_bytes());
        about[40..44].copy_from_slice(&1_u32.to_le_bytes());
        about[44..48].copy_from_slice(&8_u32.to_le_bytes());
        Ok(Self {
            file,
            size,
            how,
            about,
            room: Vec::new(),
        })
    }

    /// Gives back the place that something has in the computer.
    fn forget(&self, chain: &Chain) -> io::Result<()> {
        let Some(all) = chain.read::<32>() else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let number = |at: usize| {
            all[at..]
                .iter()
                .take(4)
                .rev()
                .fold(0, |n, b| n << 8 | u64::from(*b))
        };
        let at = (number(16) | number(20) << 32).checked_mul(SECTOR);
        let size = number(24) * SECTOR;
        let end = at.and_then(|at| at.checked_add(size));
        match (at, end) {
            (Some(at), Some(end)) if end <= self.size => moves::forget(&self.file, at, size),
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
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
        PIECES
            | match self.how {
                Use::Read => READ_ONLY,
                Use::Keep => FLUSH,
                // Nobody waits for it to be written, as it is not read again if the computer stops.
                Use::Scratch => FORGET,
            }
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
            1 if self.how != Use::Read => {
                // The first piece is only the head for all that is known, but it does not have to be.
                let mut given = chain.given.clone();
                // SAFETY: it is at least of that size, as it has been read.
                given[0].at = unsafe { given[0].at.add(16) };
                given[0].size -= 16;
                self.all(sector, &given, Way::ToFile).map(|_| 0)
            }
            11 if self.how == Use::Scratch => self.forget(chain).map(|()| 0),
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
