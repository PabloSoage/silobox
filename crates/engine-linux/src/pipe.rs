//! What goes from one process to another: pipes, and each way of a connection.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;

use crate::errno::Errno;
use crate::files::Descriptor;
use crate::kernel::Key;

/// With this much in it, whoever writes waits.
pub const SIZE: usize = 64 << 10;
/// The most that a program can ask for.
const LARGEST: usize = 1 << 20;
/// The same for connections, which on Linux have more room.
pub const LARGE: usize = 256 << 10;

/// Something that several open files have.
pub type Common<T> = Rc<RefCell<T>>;

/// Puts something where several open files can have it.
pub fn common<T>(value: T) -> Common<T> {
    Rc::new(RefCell::new(value))
}

/// What tells something from the others, to wait for it.
pub fn key<T>(of: &Common<T>) -> Key {
    Key::Pipe(Rc::as_ptr(of).cast::<()>() as usize)
}

/// The same, for who only writes there.
pub fn room<T>(of: &Common<T>) -> Key {
    Key::Room(Rc::as_ptr(of).cast::<()>() as usize)
}

/// The same, to tell that there is more to read.
pub fn data<T>(of: &Common<T>) -> Key {
    Key::Data(Rc::as_ptr(of).cast::<()>() as usize)
}

/// Address of a socket.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Address {
    /// It has none.
    #[default]
    None,
    /// In a network.
    Net(SocketAddr),
    /// A path, or a name that starts with 0.
    Unix(Vec<u8>),
    /// An interface, as Linux writes it.
    Link([u8; 20]),
    /// The system itself, for one of the groups of those that listen to it.
    System(u32),
}

/// What goes with a packet, for those who ask.
#[derive(Debug, Clone, Default)]
pub struct Extra {
    /// Where it was sent to.
    pub to: Option<IpAddr>,
    /// How many computers it could go through, if known.
    pub hops: Option<u8>,
    /// How urgent it is.
    pub class: u8,
    /// The process that sent it, its user and its group.
    pub sender: [u32; 3],
}

/// Bytes that go in one way. Or packets, that are not to be joined.
#[derive(Debug)]
pub struct Pipe {
    data: VecDeque<u8>,
    limit: usize,
    /// Size and sender of each packet, if it is of packets.
    packets: Option<VecDeque<(usize, Address, Extra)>>,
    /// Descriptors that go with the data, and before which byte.
    rights: VecDeque<(u64, Vec<Descriptor>)>,
    /// All that has come out.
    taken: u64,
    /// Who can read.
    pub readers: usize,
    /// Who can write.
    pub writers: usize,
    /// Goes up each time that something comes, or nobody else is going to write.
    pub changes: u64,
    /// Goes up each time that there is room again, or nobody else is going to read.
    pub freed: u64,
    /// How many times it has been opened to read and to write, if it has a name.
    pub opened: [u64; 2],
    /// The connections to the outside whose data this has: one, or two for packets.
    pub bridges: [Option<u32>; 2],
    /// The supervisor writes in it.
    pub host_writes: bool,
    /// Who wrote in it has gone without reading what the other had sent.
    pub reset: bool,
    /// Its name in the tree, when it was opened with it.
    pub node: Option<usize>,
}

/// What has come out of a pipe.
#[derive(Debug, Default)]
pub struct Taken {
    /// How much.
    pub size: usize,
    /// How much there was, if it was a packet.
    pub whole: usize,
    /// Who sent the packet.
    pub from: Address,
    /// What came with the packet.
    pub extra: Extra,
    /// Descriptors that came with it.
    pub rights: Vec<Descriptor>,
    /// Whether somebody may be waiting for room.
    pub was_full: bool,
}

impl Pipe {
    /// One with a name, that nobody has opened yet.
    pub fn unopened() -> Self {
        Self {
            readers: 0,
            writers: 0,
            ..Self::new(SIZE, false)
        }
    }

    /// One with a reader and a writer.
    pub fn new(limit: usize, of_packets: bool) -> Self {
        Self {
            data: VecDeque::new(),
            limit,
            packets: of_packets.then(VecDeque::new),
            rights: VecDeque::new(),
            taken: 0,
            readers: 1,
            writers: 1,
            changes: 0,
            freed: 0,
            opened: [0; 2],
            bridges: [None; 2],
            host_writes: false,
            reset: false,
            node: None,
        }
    }

    /// What to wake when this changes, for the supervisor to go on.
    pub fn bridge_keys(&self) -> impl Iterator<Item = Key> + use<> {
        self.bridges.into_iter().flatten().map(Key::Bridge)
    }

    /// Whether there is something to read, even if it is only the end.
    pub fn can_read(&self) -> bool {
        self.size() > 0 || self.writers == 0
    }

    /// Whether writing would not wait, even if it only fails.
    pub fn can_write(&self) -> bool {
        self.data.len() < self.limit || self.readers == 0
    }

    /// How much there is to read: bytes or packets.
    pub fn size(&self) -> usize {
        match &self.packets {
            Some(packets) => packets.len(),
            None => self.data.len(),
        }
    }

    /// All that has gone in.
    pub fn total(&self) -> u64 {
        self.taken + self.data.len() as u64
    }

    /// Bytes to read at once.
    pub fn next_size(&self) -> usize {
        match &self.packets {
            Some(packets) => packets.front().map_or(0, |p| p.0),
            None => self.data.len(),
        }
    }

    /// Takes data. At the end, nothing. `peek` leaves it there too.
    pub fn take(&mut self, buffer: &mut [u8], peek: bool) -> Result<Taken, Errno> {
        if self.size() == 0 {
            return if self.writers == 0 {
                Ok(Taken::default())
            } else {
                Err(Errno::WAIT)
            };
        }
        let mut out = Taken {
            was_full: self.data.len() >= self.limit,
            ..Taken::default()
        };
        let mut available = self.data.len();
        if let Some(packets) = &mut self.packets
            && let Some((size, from, extra)) = packets.front_mut()
        {
            available = *size;
            out.whole = available;
            out.extra = extra.clone();
            out.from = if peek {
                from.clone()
            } else {
                std::mem::take(from)
            };
        } else if let Some((next, _)) = self.rights.get(1) {
            // Not past the next descriptors.
            available = available.min((next - self.taken) as usize);
        }
        out.size = available.min(buffer.len());
        let (first, second) = self.data.as_slices();
        let cut = out.size.min(first.len());
        buffer[..cut].copy_from_slice(&first[..cut]);
        buffer[cut..out.size].copy_from_slice(&second[..out.size - cut]);
        if peek {
            return Ok(out);
        }
        if self.rights.front().is_some_and(|(at, _)| *at <= self.taken) {
            out.rights = self.rights.pop_front().map(|r| r.1).unwrap_or_default();
        }
        let gone = if self.packets.is_some() {
            available
        } else {
            out.size
        };
        self.data.drain(..gone);
        self.taken += gone as u64;
        if let Some(packets) = &mut self.packets {
            packets.pop_front();
        }
        if out.was_full {
            self.freed += 1;
        }
        Ok(out)
    }

    /// How much of what a program wants to write goes in now. As on Linux, few bytes go together.
    pub fn room(&self, size: usize) -> usize {
        const TOGETHER: usize = 4096;
        if self.packets.is_some() || size <= TOGETHER {
            return size;
        }
        let left = self.limit.saturating_sub(self.data.len());
        size.min(left.max(TOGETHER))
    }

    /// Whether all of these bytes go in without waiting, and nobody but who reads has to know.
    pub fn has_room(&self, size: u64) -> bool {
        let left = self.limit.saturating_sub(self.data.len()) as u64;
        self.readers > 0 && size <= left && self.bridges == [None; 2]
    }

    /// Whether there are bytes, and nothing else, and nobody but who writes has to know that some
    /// come out.
    pub fn is_quick(&self) -> bool {
        !self.data.is_empty()
            && self.packets.is_none()
            && self.rights.is_empty()
            && self.bridges == [None; 2]
    }

    /// The size of a pipe.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Changes it. Pages, and as many as a power of two.
    pub fn set_limit(&mut self, size: u64) -> Result<usize, Errno> {
        if size > 1 << 31 {
            return Err(Errno::INVAL);
        }
        let new = (size as usize).max(4096).next_power_of_two();
        if new > LARGEST {
            return Err(Errno::PERM);
        }
        if self.data.len() > new {
            return Err(Errno::BUSY);
        }
        self.limit = new;
        self.freed += 1;
        Ok(new)
    }

    /// Puts data, even if it is more than the limit.
    pub fn give(
        &mut self,
        bytes: &[u8],
        from: Address,
        rights: Vec<Descriptor>,
    ) -> Result<(), Errno> {
        self.give_with(bytes, from, rights, Extra::default())
    }

    /// The same, with more about the packet.
    pub fn give_with(
        &mut self,
        bytes: &[u8],
        from: Address,
        rights: Vec<Descriptor>,
        extra: Extra,
    ) -> Result<(), Errno> {
        if self.readers == 0 {
            return Err(Errno::PIPE);
        }
        if !self.can_write() {
            return Err(Errno::WAIT);
        }
        if !rights.is_empty() {
            let at = self.taken + self.data.len() as u64;
            self.rights.push_back((at, rights));
        }
        self.data.extend(bytes);
        if let Some(packets) = &mut self.packets {
            packets.push_back((bytes.len(), from, extra));
        }
        self.changes += 1;
        Ok(())
    }

    /// Takes the descriptors that nobody is going to read.
    pub fn abandoned(&mut self) -> Vec<Descriptor> {
        if self.readers > 0 {
            return Vec::new();
        }
        self.rights.drain(..).flat_map(|r| r.1).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_are_not_joined() {
        let mut pipe = Pipe::new(100, true);
        for text in ["one", "three"] {
            pipe.give(text.as_bytes(), Address::None, Vec::new())
                .unwrap();
        }
        let mut buffer = [0; 4];
        assert_eq!(pipe.take(&mut buffer, false).unwrap().size, 3);
        let second = pipe.take(&mut buffer, false).unwrap();
        assert_eq!((second.size, second.whole), (4, 5));
        assert_eq!(pipe.take(&mut buffer, false).unwrap_err(), Errno::WAIT);
        pipe.writers = 0;
        assert_eq!(pipe.take(&mut buffer, false).unwrap().size, 0);
    }
}
