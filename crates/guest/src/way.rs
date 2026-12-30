//! What goes out of a container that has a proxy, or rules for the names, where it has the network of
//! the computer: it goes to silobox, that is told before where it was going.

use core::sync::atomic::{AtomicU64, Ordering};

use linux_raw_sys::errno::*;
use linux_raw_sys::general::*;

use crate::raw::{Result, own};
use crate::state::{Led, state};
use crate::tree::File;

const INTERNET: u16 = 2;
const STREAM: u32 = 1;
const PACKETS: u32 = 2;
const HERE: [u8; 4] = [127, 0, 0, 1];
const NAMES: u16 = 53;

/// Whom each socket has asked for names, by its number: the address, the port and the number again.
/// Who asks looks at whether it is the same one that answers.
static ASKED: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];

/// An address of the old kind, as the kernel has it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address {
    pub ip: [u8; 4],
    pub port: u16,
}

impl Address {
    fn bytes(self) -> [u8; 6] {
        let ([a, b, c, d], [e, f]) = (self.ip, self.port.to_be_bytes());
        [a, b, c, d, e, f]
    }

    fn of([a, b, c, d, e, f]: [u8; 6]) -> Self {
        Self {
            ip: [a, b, c, d],
            port: u16::from_be_bytes([e, f]),
        }
    }

    fn here(port: u16) -> Self {
        Self { ip: HERE, port }
    }

    /// As the kernel wants it.
    fn whole(self) -> [u8; 16] {
        let mut out = [0; 16];
        out[..2].copy_from_slice(&INTERNET.to_ne_bytes());
        out[2..4].copy_from_slice(&self.port.to_be_bytes());
        out[4..8].copy_from_slice(&self.ip);
        out
    }

    /// Reads one of any kind, that may be an old one as a new one.
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let port = u16::from_be_bytes([*bytes.get(2)?, *bytes.get(3)?]);
        let ip = if u16::from_ne_bytes([bytes[0], bytes[1]]) == INTERNET {
            bytes.get(4..8)?
        } else {
            let whole = bytes.get(8..24)?;
            let (head, ip) = whole.split_at(12);
            if whole[..12] != [0; 12] && head != [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
                return None;
            }
            ip
        };
        Some(Self {
            ip: ip.try_into().ok()?,
            port,
        })
    }
}

/// Where something has to go instead of to an address of outside, if not there. Without one, it is
/// of the new kind.
pub fn lead(socket: u64, to: Option<Address>, is_connect: bool) -> Result<Option<Address>> {
    let Some(led) = &state().led else {
        return Ok(None);
    };
    match kind(socket)? {
        PACKETS if to.is_some_and(|to| to.port == NAMES) => {
            let to = to.ok_or(EINVAL as i32)?;
            remember(socket, to);
            Ok(Some(Address::here(led.names)))
        }
        STREAM if led.has_proxy || is_connect && to.is_some_and(|to| to.port == NAMES) => {
            let to = to.ok_or(ENETUNREACH as i32)?;
            if is_connect {
                tell(led, socket, to)?;
            }
            Ok(Some(Address::here(led.connections)))
        }
        _ if !led.has_proxy => Ok(None),
        _ if to.is_none() => Err(ENETUNREACH as i32),
        // Many do it only to know which of the addresses of a name can be reached. What they send
        // later goes where nobody listens.
        PACKETS if is_connect => Ok(Some(Address::here(1))),
        // As if nobody listened there: programs go on with a connection.
        _ => Err(ECONNREFUSED as i32),
    }
}

fn remember(socket: u64, to: Address) {
    let mut all = [0; 8];
    all[..6].copy_from_slice(&to.bytes());
    all[6..].copy_from_slice(&(socket as u16).to_ne_bytes());
    ASKED[socket as usize % ASKED.len()].store(u64::from_ne_bytes(all), Ordering::Relaxed);
}

fn kind(socket: u64) -> Result<u32> {
    let (mut kind, mut size) = (0_u32, 4_u32);
    let to = [&raw mut kind as u64, &raw mut size as u64];
    let level = SOL_SOCKET as u64;
    // SAFETY: there is room for what it writes.
    unsafe { own(__NR_getsockopt, [socket, level, SO_TYPE, to[0], to[1]])? };
    Ok(kind)
}

const SOL_SOCKET: i32 = 1;
const SO_TYPE: u64 = 3;
const SO_RCVTIMEO: u64 = 20;
/// `IP_BIND_ADDRESS_NO_PORT`
const NO_PORT: u64 = 24;
static NO: u32 = 0;

/// Says to silobox where the connection that a socket is going to begin goes.
fn tell(led: &Led, socket: u64, to: Address) -> Result<()> {
    let mut from = name(socket)?.ok_or(EINVAL as i32)?;
    if from.port == 0 {
        // It needs its port before.
        let any = Address::here(0);
        let mut bytes = [0; 28];
        // SAFETY: the address is there, with its size.
        unsafe {
            let size = if is_new(socket)? {
                bytes[..2].copy_from_slice(&NEWER.to_ne_bytes());
                bytes[18..20].fill(0xff);
                bytes[20..24].copy_from_slice(&any.ip);
                28
            } else {
                bytes[..16].copy_from_slice(&any.whole());
                16
            };
            // Some, as what is made with libuv, ask not to have the port until later.
            let no = &raw const NO as u64;
            let _ = own(__NR_setsockopt, [socket, 0, NO_PORT, no, 4]);
            own(__NR_bind, [socket, bytes.as_ptr() as u64, size, 0, 0])?;
        }
        from = name(socket)?.ok_or(EINVAL as i32)?;
    }
    if from.ip == [0; 4] {
        // It is what the kernel takes for this.
        from.ip = HERE;
    }
    let mut note = [0; 28];
    note[..16].copy_from_slice(led.key);
    note[16..22].copy_from_slice(&from.bytes());
    note[22..].copy_from_slice(&to.bytes());
    // When this comes back it is there: nothing goes out of the kernel.
    line(led)?.write(&note)
}

const NEWER: u16 = 10;

struct Line(File);

impl Line {
    fn write(&self, note: &[u8]) -> Result<()> {
        // SAFETY: it is that long.
        unsafe {
            let [at, size] = [note.as_ptr() as u64, note.len() as u64];
            own(__NR_write, [self.0.0 as u64, at, size, 0, 0]).map(drop)
        }
    }
}

/// To say something to silobox.
fn line(led: &Led) -> Result<Line> {
    let to = Address::here(led.notes).whole();
    // SAFETY: the address is there, with its size.
    unsafe {
        let how = (PACKETS | O_CLOEXEC).into();
        let line = own(__NR_socket, [INTERNET.into(), how, 0, 0, 0])?;
        let line = File(line as i32);
        own(__NR_connect, [line.0 as u64, to.as_ptr() as u64, 16, 0, 0])?;
        Ok(Line(line))
    }
}

fn ask(number: u32, socket: u64) -> Result<([u8; 28], usize)> {
    let (mut bytes, mut size) = ([0_u8; 28], 28_u32);
    let to = [bytes.as_mut_ptr() as u64, &raw mut size as u64];
    // SAFETY: there is room for what it writes.
    unsafe { own(number, [socket, to[0], to[1], 0, 0])? };
    Ok((bytes, (size as usize).min(28)))
}

/// The address that a socket has.
fn name(socket: u64) -> Result<Option<Address>> {
    let (bytes, size) = ask(__NR_getsockname, socket)?;
    Ok(Address::read(&bytes[..size]))
}

fn is_new(socket: u64) -> Result<bool> {
    let (bytes, _) = ask(__NR_getsockname, socket)?;
    Ok(u16::from_ne_bytes([bytes[0], bytes[1]]) == NEWER)
}

/// Who is at the other end for the program, if it is silobox.
pub fn other(socket: u64, seen: Address) -> Option<Address> {
    let led = state().led.as_ref()?;
    if seen == Address::here(led.names) {
        let known = ASKED[socket as usize % ASKED.len()].load(Ordering::Relaxed);
        let known = known.to_ne_bytes();
        let is_its = known[6..] == (socket as u16).to_ne_bytes();
        return is_its.then(|| known.first_chunk().copied().map(Address::of))?;
    }
    if seen != Address::here(led.connections) {
        return None;
    }
    let mut note = [0; 22];
    note[..16].copy_from_slice(led.key);
    note[16..].copy_from_slice(&name(socket).ok()??.bytes());
    let line = line(led).ok()?;
    line.write(&note).ok()?;
    let number = line.0.0 as u64;
    let wait = [1_u64, 0];
    let mut answer = [0; 6];
    // SAFETY: all of it is there, with its size.
    let size = unsafe {
        let level = SOL_SOCKET as u64;
        let wait = wait.as_ptr() as u64;
        let _ = own(__NR_setsockopt, [number, level, SO_RCVTIMEO, wait, 16]);
        own(__NR_read, [number, answer.as_mut_ptr() as u64, 6, 0, 0])
    };
    (size == Ok(6)).then(|| Address::of(answer))
}
