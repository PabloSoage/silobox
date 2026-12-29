//! What layers are made of, and the list of it that goes with each.

use std::collections::BTreeMap;
use std::io::Read;

/// Devices that every container has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Device {
    /// Nothing to read, and takes everything.
    Null,
    /// Endless zeros.
    Zero,
    /// The same, but it takes nothing.
    Full,
    /// Endless random bytes.
    Random,
    /// One of `/dev/pts`.
    Terminal(u32),
    /// The terminal of whoever opens it.
    Control,
    /// Makes a terminal each time that it is opened.
    Multiplexer,
    /// Tells that there are graphics cards: they are used in another way.
    Graphics,
    /// A device of USB, by its bus and its number there.
    Usb(u8, u8),
    /// The reports of one: `/dev/hidraw`.
    Reports(u32),
    /// A serial port of USB: whether it is as the ones of the modems, and its number.
    Serial(bool, u32),
    /// Another serial port.
    Port(u32),
}

impl Device {
    /// The one with these numbers, if it is one of ours.
    pub fn of(major: u32, minor: u32) -> Option<Self> {
        match (major, minor) {
            (1, 3) => Some(Self::Null),
            (1, 5) => Some(Self::Zero),
            (1, 7) => Some(Self::Full),
            (1, 8 | 9) => Some(Self::Random),
            _ => None,
        }
    }

    /// Its numbers.
    pub fn numbers(self) -> (u32, u32) {
        match self {
            Self::Null => (1, 3),
            Self::Zero => (1, 5),
            Self::Full => (1, 7),
            Self::Random => (1, 9),
            Self::Terminal(number) => (136, number),
            Self::Control => (5, 0),
            Self::Multiplexer => (5, 2),
            Self::Graphics => (10, 125),
            Self::Usb(bus, address) => {
                let before = u32::from(bus.saturating_sub(1)) * 128;
                (189, before + u32::from(address.saturating_sub(1)))
            }
            Self::Reports(number) => (241, number),
            Self::Serial(true, number) => (166, number),
            Self::Serial(false, number) => (188, number),
            Self::Port(number) => (4, 64 + number),
        }
    }

    /// Whether opening it leads to a terminal.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Terminal(_) | Self::Control | Self::Multiplexer)
    }
}

/// Extended attributes: what a file says besides what all of them do, by name.
pub type Notes = Option<Box<BTreeMap<String, Vec<u8>>>>;

/// The one that gives rights to who runs a program.
pub const RIGHTS: &str = "security.capability";

/// Whether a layer may say it. Others are about the computer, or change how Linux puts layers together.
pub fn is_known(name: &str) -> bool {
    let is_ours = |start| name.starts_with(start);
    name == RIGHTS
        || name.starts_with("user.") && !["user.overlay.", "user.silobox"].into_iter().any(is_ours)
}

/// Something that a layer does to the files under it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Where, from the root and without a `/` before.
    pub path: String,
    /// Its permissions.
    pub mode: u32,
    /// Its owner.
    pub user: u32,
    /// Its group.
    pub group: u32,
    /// Seconds since 1970, and nanoseconds.
    pub changed: (i64, u32),
    /// What it is.
    pub what: Piece,
    /// What it says besides.
    pub extra: Notes,
}

/// What an [`Item`] is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    /// A directory.
    Directory,
    /// Where its contents are, and their size.
    File(u64, u64),
    /// Where it leads.
    Link(String),
    /// Another name of this file.
    Name(String),
    /// A pipe with a name.
    Fifo,
    /// A device.
    Device(Device),
    /// What there was is not there any more.
    Gone,
    /// The same, for all that was in the directory.
    Empty,
}

/// How the name of an extended attribute starts in a tar.
pub(crate) const IN_TAR: &str = "SCHILY.xattr.";
/// In a list, with the kind of something: that it has extended attributes, after all the rest.
const MORE: u8 = 0x80;

impl Item {
    /// What an entry of a tar says. Nothing for what is of no use here.
    pub fn of(entry: &mut tar::Entry<'_, impl Read>) -> std::io::Result<Option<Self>> {
        let path = crate::text::decode(&entry.path_bytes());
        let target = entry
            .link_name_bytes()
            .map(|l| crate::text::decode(&l))
            .unwrap_or_default();
        let mut extra = Notes::None;
        for more in entry.pax_extensions()?.into_iter().flatten() {
            // One that is not well written says nothing.
            let Ok(more) = more else { continue };
            if let Some(name) = more.key_bytes().strip_prefix(IN_TAR.as_bytes()) {
                let name = crate::text::decode(name);
                if is_known(&name) {
                    let all = extra.get_or_insert_default();
                    all.insert(name, more.value_bytes().to_vec());
                }
            }
        }
        let header = entry.header();
        let kind = header.entry_type();
        let trimmed = path.trim_end_matches('/');
        let (above, name) = trimmed.rsplit_once('/').unwrap_or(("", trimmed));
        let (path, what) = if name == ".wh..wh..opq" {
            (above.to_owned(), Piece::Empty)
        } else if let Some(name) = name.strip_prefix(".wh.") {
            (format!("{above}/{name}"), Piece::Gone)
        } else {
            let what = if kind.is_hard_link() {
                Piece::Name(target)
            } else if kind.is_dir() {
                Piece::Directory
            } else if kind.is_symlink() {
                Piece::Link(target)
            } else if kind.is_fifo() {
                Piece::Fifo
            } else if kind.is_character_special() {
                let pair = (header.device_major()?, header.device_minor()?);
                match Device::of(pair.0.unwrap_or(0), pair.1.unwrap_or(0)) {
                    Some(device) => Piece::Device(device),
                    None => return Ok(None),
                }
            } else if kind.is_file() {
                Piece::File(0, entry.size())
            } else {
                return Ok(None);
            };
            (path, what)
        };
        Ok(Some(Self {
            path,
            mode: header.mode()? & 0o7777,
            user: header.uid()? as u32,
            group: header.gid()? as u32,
            changed: (header.mtime()?.cast_signed(), 0),
            what,
            extra,
        }))
    }

    /// Takes from what is under it, and not from its own layer.
    pub(crate) fn removes(&self) -> bool {
        matches!(self.what, Piece::Gone | Piece::Empty)
    }

    pub(crate) fn write(&self, to: &mut Vec<u8>) {
        let none = String::new();
        let (kind, text, a, b) = match &self.what {
            Piece::Directory => (0_u8, &none, 0, 0),
            Piece::File(at, size) => (1, &none, *at, *size),
            Piece::Link(to) => (2, to, 0, 0),
            Piece::Name(of) => (3, of, 0, 0),
            Piece::Fifo => (4, &none, 0, 0),
            Piece::Device(device) => (5, &none, u64::from(device.numbers().1), 0),
            Piece::Gone => (6, &none, 0, 0),
            Piece::Empty => (7, &none, 0, 0),
        };
        to.push(kind | (u8::from(self.extra.is_some()) * MORE));
        for number in [self.mode, self.user, self.group, self.changed.1] {
            to.extend(number.to_le_bytes());
        }
        to.extend(self.changed.0.to_le_bytes());
        to.extend(a.to_le_bytes());
        to.extend(b.to_le_bytes());
        for text in [&self.path, text] {
            to.extend((text.len() as u32).to_le_bytes());
            to.extend(text.as_bytes());
        }
        if let Some(extra) = &self.extra {
            to.extend((extra.len() as u32).to_le_bytes());
            for (name, value) in extra.iter() {
                for bytes in [name.as_bytes(), value] {
                    to.extend((bytes.len() as u32).to_le_bytes());
                    to.extend(bytes);
                }
            }
        }
    }

    pub(crate) fn read(from: &mut &[u8]) -> Option<Self> {
        let kind = take::<1>(from)?[0];
        let mut small = [0; 4];
        for number in &mut small {
            *number = u32::from_le_bytes(take(from)?);
        }
        let [mode, user, group, rest] = small;
        let seconds = i64::from_le_bytes(take(from)?);
        let a = u64::from_le_bytes(take(from)?);
        let b = u64::from_le_bytes(take(from)?);
        let (path, text) = (text_of(from)?, text_of(from)?);
        let mut extra = Notes::None;
        if kind & MORE != 0 {
            for _ in 0..u32::from_le_bytes(take(from)?) {
                let name = text_of(from)?;
                let value = some(from)?.to_vec();
                extra.get_or_insert_default().insert(name, value);
            }
        }
        Some(Self {
            path,
            mode,
            user,
            group,
            changed: (seconds, rest),
            extra,
            what: match kind & !MORE {
                0 => Piece::Directory,
                1 => Piece::File(a, b),
                2 => Piece::Link(text),
                3 => Piece::Name(text),
                4 => Piece::Fifo,
                5 => Piece::Device(Device::of(1, a as u32)?),
                6 => Piece::Gone,
                7 => Piece::Empty,
                _ => return None,
            },
        })
    }
}

fn some<'a>(from: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = u32::from_le_bytes(take(from)?) as usize;
    let (some, left) = from.split_at_checked(size)?;
    *from = left;
    Some(some)
}

fn text_of(from: &mut &[u8]) -> Option<String> {
    Some(String::from_utf8_lossy(some(from)?).into_owned())
}

pub(crate) fn take<const N: usize>(from: &mut &[u8]) -> Option<[u8; N]> {
    let (first, rest) = from.split_first_chunk::<N>()?;
    *from = rest;
    Some(*first)
}

/// All that a list has. Nothing if it is damaged.
pub(crate) fn items(mut list: &[u8]) -> Option<Vec<Item>> {
    let mut items = Vec::new();
    while !list.is_empty() {
        items.push(Item::read(&mut list)?);
    }
    Some(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_is_read() {
        let item = |path: &str, what| Item {
            path: path.into(),
            mode: 0o755,
            user: 3,
            group: 4,
            changed: (-5, 6),
            extra: None,
            what,
        };
        let all = [
            item("a", Piece::Directory),
            item("a/ñ", Piece::File(4096, 70_000)),
            item("l", Piece::Link("a/b".into())),
            item("n", Piece::Name("a/ñ".into())),
            item("d", Piece::Device(Device::Zero)),
            item("g", Piece::Gone),
        ];
        let mut bytes = Vec::new();
        for item in &all {
            item.write(&mut bytes);
        }
        let mut left = &bytes[..];
        for item in &all {
            assert_eq!(Item::read(&mut left).as_ref(), Some(item));
        }
        assert!(left.is_empty());
        assert_eq!(Item::read(&mut &bytes[..20]), None);
    }
}
