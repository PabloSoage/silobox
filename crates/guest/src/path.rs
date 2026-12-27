//! Paths, in memory that is of the stack.

use crate::raw::Result;
use linux_raw_sys::errno::{EFAULT, ENAMETOOLONG};

/// The longest one, with the zero at its end.
pub const LONGEST: usize = 4096;

/// A path, or part of one, that always ends in a zero.
pub struct Path {
    bytes: [u8; LONGEST],
    size: usize,
}

impl Path {
    /// One with nothing.
    pub const fn new() -> Self {
        Self {
            bytes: [0; LONGEST],
            size: 0,
        }
    }

    /// One with some text.
    pub fn of(text: &[u8]) -> Result<Self> {
        let mut out = Self::new();
        out.add(text)?;
        Ok(out)
    }

    /// The one that the program has at an address.
    pub fn read(at: u64) -> Result<Self> {
        if at < 4096 {
            return Err(EFAULT as i32);
        }
        let mut out = Self::new();
        // SAFETY: the program says that it is there. If it is not, it gets the same signal as if
        // it had looked itself.
        unsafe {
            let at = at as *const u8;
            loop {
                let byte = at.add(out.size).read();
                if byte == 0 {
                    return Ok(out);
                }
                if out.size + 1 == LONGEST {
                    return Err(ENAMETOOLONG as i32);
                }
                out.bytes[out.size] = byte;
                out.size += 1;
            }
        }
    }

    /// Its bytes, without the zero.
    pub fn text(&self) -> &[u8] {
        &self.bytes[..self.size]
    }

    /// Where it is, for the kernel.
    pub fn at(&self) -> u64 {
        self.bytes.as_ptr() as u64
    }

    /// Whether it has nothing.
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Makes it longer.
    pub fn add(&mut self, text: &[u8]) -> Result<()> {
        let end = self.size + text.len();
        if end >= LONGEST {
            return Err(ENAMETOOLONG as i32);
        }
        self.bytes[self.size..end].copy_from_slice(text);
        self.bytes[end] = 0;
        self.size = end;
        Ok(())
    }

    /// Makes it shorter.
    pub fn cut(&mut self, size: usize) {
        if size < self.size {
            self.size = size;
            self.bytes[size] = 0;
        }
    }

    /// Goes to the one above. The root stays as it is.
    pub fn up(&mut self) {
        let end = self.text().iter().rposition(|b| *b == b'/').unwrap_or(0);
        self.cut(end);
    }

    /// The size of the one above it.
    pub fn above(&self) -> usize {
        self.text().iter().rposition(|b| *b == b'/').unwrap_or(0)
    }

    /// Puts something before what it has.
    pub fn put_first(&mut self, text: &[u8]) -> Result<()> {
        let end = self.size + text.len();
        if end >= LONGEST {
            return Err(ENAMETOOLONG as i32);
        }
        self.bytes.copy_within(..=self.size, text.len());
        self.bytes[..text.len()].copy_from_slice(text);
        self.size = end;
        Ok(())
    }

    /// Lets the kernel write in it, and takes what it says that it is long.
    pub fn fill(&mut self, by: impl FnOnce(u64, u64) -> Result) -> Result<()> {
        let size = by(self.bytes.as_mut_ptr() as u64, LONGEST as u64 - 1)?;
        self.size = size.min(LONGEST - 1);
        self.bytes[self.size] = 0;
        Ok(())
    }
}

/// What is left of a path after another one that it is in.
pub fn under<'a>(path: &'a [u8], above: &[u8]) -> Option<&'a [u8]> {
    let rest = path.strip_prefix(above)?;
    (rest.is_empty() || rest[0] == b'/').then_some(rest)
}
