//! What a process has to know of its container. It goes from one program to the next in the first
//! variable of its environment, which programs do not get to see.
//!
//! `SILOBOX_GUEST=` and, each one ending in the byte 1: the folder of what the container changes,
//! the one of its image, its users as `uid:euid:suid:gid:egid:sgid`, its name, its places as
//! `path=real path` in the bytes 2, how it is in the network, the real path of what runs programs for
//! ARM of 32 bits, if there is one, and at the end the path of the program.
//! The first time, the program as it was asked for, and then the folder where it starts.

use crate::path::Path;
use crate::raw::Result;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};
use linux_raw_sys::errno::EINVAL;

/// How the variable starts.
pub const NAME: &[u8] = b"SILOBOX_GUEST=";
/// Those of the driver of a graphics card are many. The engine says it if there are more.
const PLACES: usize = 128;

/// A folder or a file of outside that the container sees.
#[derive(Clone, Copy)]
pub struct Place {
    /// Where the container sees it, without the last `/`.
    pub inside: &'static [u8],
    /// Where it is.
    pub outside: &'static [u8],
    /// Whether it cannot be changed.
    pub is_fixed: bool,
    /// Whether it is of the kernel, that knows itself how to go through its links.
    pub is_system: bool,
    /// Whether it has the devices of USB, that the application opens.
    pub is_usb: bool,
}

/// How it is in the network, which is always the one of the computer.
#[derive(Clone, Copy)]
#[allow(clippy::large_enum_variant, reason = "there is only one")]
pub enum Network {
    /// As any other program.
    Same,
    /// It has none.
    None,
    /// It has an address that is only of this computer, and these ports for others.
    Own([u8; 4], [Option<Port>; PORTS]),
}

/// Where silobox waits for what goes out, if it does not go out as it is.
pub struct Led {
    /// The port for connections.
    pub connections: u16,
    /// The one for questions about names.
    pub names: u16,
    /// The one to say where a connection goes.
    pub notes: u16,
    /// Whether all has to go by a proxy, and not only the names.
    pub has_proxy: bool,
    /// What only this container knows.
    pub key: &'static [u8; 16],
}

/// `1:2:3:1:key`.
fn led(text: &'static [u8]) -> Option<Led> {
    let mut parts = text.split(|b| *b == b':');
    let mut next = || number(parts.next()?).map(|n| n as u16);
    Some(Led {
        connections: next()?,
        names: next()?,
        notes: next()?,
        has_proxy: next()? != 0,
        key: parts.next()?.try_into().ok()?,
    })
}

/// A port of the container, and where others find it.
#[derive(Clone, Copy)]
pub struct Port {
    /// The one that it believes to have.
    pub inside: u16,
    /// The address.
    pub address: [u8; 4],
    /// The one that it has.
    pub outside: u16,
}

const PORTS: usize = 32;

/// `h`, `n`, or `o` and then the address and the ports, as `o0=127.30.0.2:0,80=0.0.0.0:8080,`.
fn network(text: &[u8]) -> Option<Network> {
    let ports = match text.split_first()? {
        (b'h', _) => return Some(Network::Same),
        (b'n', _) => return Some(Network::None),
        (_, ports) => ports,
    };
    let mut all = [None; PORTS];
    let mut slots = all.iter_mut();
    for text in ports.split(|b| *b == b',').filter(|t| !t.is_empty()) {
        let mut numbers = text.split(|b| matches!(b, b'=' | b'.' | b':')).map(number);
        let mut next = || numbers.next()?;
        let inside = next()? as u16;
        let address = [next()?, next()?, next()?, next()?].map(|n| n as u8);
        let outside = next()? as u16;
        *slots.next()? = Some(Port {
            inside,
            address,
            outside,
        });
    }
    let own = all[0].take()?;
    Some(Network::Own(own.address, all))
}

/// All of it. It only changes before there is a program.
pub struct State {
    /// Where what the container changes is.
    pub upper: &'static [u8],
    /// Where its image is.
    pub lower: &'static [u8],
    /// Its name.
    pub name: &'static [u8],
    /// What is of outside.
    places: [Option<Place>; PLACES],
    /// Its network.
    pub network: Network,
    /// Who takes what goes out.
    pub led: Option<Led>,
    /// What runs programs for ARM of 32 bits, outside, or nothing.
    pub translator: &'static [u8],
    /// The path of the program that runs, inside.
    pub program: &'static [u8],
    /// The folder where it starts, the first time.
    pub folder: &'static [u8],
    /// The text of all but the users and the program, as it came.
    pub common: [&'static [u8]; 6],
}

struct Cell(UnsafeCell<State>);

// SAFETY: it is only written before there are threads.
unsafe impl Sync for Cell {}

static STATE: Cell = Cell(UnsafeCell::new(State {
    upper: b"",
    lower: b"",
    name: b"",
    places: [None; PLACES],
    network: Network::Same,
    led: None,
    translator: b"",
    program: b"",
    folder: b"",
    common: [b""; 6],
}));

/// The user and the group that the files of this process are of, for the program: root, or who it is.
pub static SEEN: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];

/// The user that they are of.
pub fn seen() -> [u32; 2] {
    [0, 1].map(|i| SEEN[i].load(Ordering::Relaxed))
}

/// `uid`, `euid`, `suid`, `gid`, `egid` and `sgid`, as the program believes, and after them how many
/// more groups it is in, and which ones.
pub static USERS: [AtomicU32; 7 + GROUPS] = [const { AtomicU32::new(0) }; 7 + GROUPS];
/// The most groups that are kept. Nearly nobody has so many.
pub const GROUPS: usize = 64;

/// The other groups.
pub fn groups() -> impl Iterator<Item = u32> {
    (7..7 + user(6) as usize).map(user)
}

/// One of them.
pub fn user(which: usize) -> u32 {
    USERS[which].load(Ordering::Relaxed)
}

/// What of outside the container sees.
pub fn places() -> impl Iterator<Item = &'static Place> {
    state().places.iter().map_while(Option::as_ref)
}

/// What there is.
pub fn state() -> &'static State {
    // SAFETY: nobody writes in it any more.
    unsafe { &*STATE.0.get() }
}

/// Reads it from the variable.
///
/// # Safety
///
/// Only before there are threads, and the text has to stay.
pub unsafe fn read(text: &'static [u8]) -> Result<()> {
    let mut parts = text.split(|b| *b == 1);
    let mut next = || parts.next().ok_or(EINVAL as i32);
    let (upper, lower, users, name, places, net, translator, program) = (
        next()?,
        next()?,
        next()?,
        next()?,
        next()?,
        next()?,
        next()?,
        next()?,
    );
    let folder = next().unwrap_or(b"");
    for (place, text) in USERS.iter().zip(users.split(|b| *b == b':')) {
        place.store(number(text).ok_or(EINVAL as i32)?, Ordering::Relaxed);
    }
    if user(6) as usize > GROUPS {
        return Err(EINVAL as i32);
    }
    // SAFETY: there are no threads yet.
    let state = unsafe { &mut *STATE.0.get() };
    let mut slots = state.places.iter_mut();
    for place in places.split(|b| *b == 2).filter(|p| !p.is_empty()) {
        // How it is, where it is seen, and where it is.
        let end = place.iter().position(|b| *b == b'=').ok_or(EINVAL as i32)?;
        let (how, inside) = place[..end].split_at(1);
        *slots.next().ok_or(EINVAL as i32)? = Some(Place {
            inside,
            outside: &place[end + 1..],
            is_fixed: matches!(how[0], b'r' | b'k'),
            is_system: matches!(how[0], b's' | b'k'),
            is_usb: how[0] == b'u',
        });
    }
    (state.upper, state.lower, state.name) = (upper, lower, name);
    (state.program, state.folder) = (program, folder);
    state.translator = translator;
    let mut how = net;
    if let Some(seen) = net.strip_prefix(b"m") {
        let end = seen.iter().position(|b| *b == b';').ok_or(EINVAL as i32)?;
        for (place, text) in SEEN.iter().zip(seen[..end].split(|b| *b == b':')) {
            place.store(number(text).ok_or(EINVAL as i32)?, Ordering::Relaxed);
        }
        how = &seen[end + 1..];
    }
    if let Some(end) = how.iter().position(|b| *b == b';') {
        state.led = Some(led(&how[end + 1..]).ok_or(EINVAL as i32)?);
        how = &how[..end];
    }
    state.network = network(how).ok_or(EINVAL as i32)?;
    state.common = [upper, lower, name, places, net, translator];
    Ok(())
}

/// Writes it for the next program.
pub fn write(program: &Path, users: &[u32], out: &mut [u8]) -> Result {
    let state = state();
    let mut size = 0;
    let mut add = |text: &[u8]| {
        let end = size + text.len();
        let place = out.get_mut(size..end).ok_or(EINVAL as i32)?;
        place.copy_from_slice(text);
        size = end;
        Ok::<_, i32>(())
    };
    let [upper, lower, name, places, net, translator] = state.common;
    for part in [NAME, upper, b"\x01", lower, b"\x01"] {
        add(part)?;
    }
    for (i, who) in users.iter().enumerate() {
        let mut digits = [0; 10];
        add(decimal(*who, &mut digits))?;
        add(if i + 1 < users.len() { b":" } else { b"\x01" })?;
    }
    for part in [
        name,
        b"\x01",
        places,
        b"\x01",
        net,
        b"\x01",
        translator,
        b"\x01",
        program.text(),
        b"\0",
    ] {
        add(part)?;
    }
    Ok(size)
}

/// A number in text.
pub fn decimal(mut number: u32, out: &mut [u8; 10]) -> &[u8] {
    let mut at = out.len();
    loop {
        at -= 1;
        out[at] = b'0' + (number % 10) as u8;
        number /= 10;
        if number == 0 {
            return &out[at..];
        }
    }
}

/// The number that a text is.
pub fn number(text: &[u8]) -> Option<u32> {
    if text.is_empty() {
        return None;
    }
    text.iter().try_fold(0_u32, |all, byte| {
        let digit = byte.wrapping_sub(b'0');
        (digit < 10).then_some(())?;
        all.checked_mul(10)?.checked_add(digit.into())
    })
}
