//! Compresses with all the processors.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::thread::{self, JoinHandle};

use flate2::Compression;
use flate2::write::GzEncoder;

/// How much each thread takes.
const PIECE: usize = 1 << 20;

/// Writes gzip: each piece on its own, one after another, which the format allows.
pub struct Gzip<W> {
    to: W,
    piece: Vec<u8>,
    going: VecDeque<JoinHandle<io::Result<Vec<u8>>>>,
    most: usize,
    empty: bool,
}

impl<W: Write> Gzip<W> {
    /// Compresses into `to`.
    pub fn new(to: W) -> Self {
        Self {
            to,
            piece: Vec::with_capacity(PIECE),
            going: VecDeque::new(),
            most: thread::available_parallelism().map_or(1, |n| n.get()),
            empty: true,
        }
    }

    fn send(&mut self) -> io::Result<()> {
        if self.going.len() >= self.most {
            self.receive()?;
        }
        let piece = std::mem::replace(&mut self.piece, Vec::with_capacity(PIECE));
        self.empty = false;
        self.going.push_back(thread::spawn(move || {
            let mut out = GzEncoder::new(Vec::with_capacity(PIECE / 2), Compression::fast());
            out.write_all(&piece)?;
            out.finish()
        }));
        Ok(())
    }

    fn receive(&mut self) -> io::Result<()> {
        if let Some(first) = self.going.pop_front() {
            let bytes = first
                .join()
                .map_err(|_| io::Error::other("compressing failed"))??;
            self.to.write_all(&bytes)?;
        }
        Ok(())
    }

    /// Writes what is left and gives `to` back.
    pub fn finish(mut self) -> io::Result<W> {
        // Nothing at all is one empty piece.
        if self.empty || !self.piece.is_empty() {
            self.send()?;
        }
        while !self.going.is_empty() {
            self.receive()?;
        }
        Ok(self.to)
    }
}

impl<W: Write> Write for Gzip<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let size = bytes.len().min(PIECE - self.piece.len());
        self.piece.extend_from_slice(&bytes[..size]);
        if self.piece.len() == PIECE {
            self.send()?;
        }
        Ok(size)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::MultiGzDecoder;
    use std::io::Read;

    #[test]
    fn it_comes_back_the_same() {
        for size in [0, 5, PIECE, 3 * PIECE + 7] {
            let bytes: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
            let mut gzip = Gzip::new(Vec::new());
            gzip.write_all(&bytes).unwrap();
            let mut back = Vec::new();
            MultiGzDecoder::new(&gzip.finish().unwrap()[..])
                .read_to_end(&mut back)
                .unwrap();
            assert!(back == bytes, "{size}");
        }
    }
}
