//! What goes to a Bluetooth adapter and to the devices behind it, and what they answer: the packets of
//! HCI, in the form that starts with a byte of their kind.

use std::collections::HashMap;
use std::io::Result;

use crate::log::{Out, Said};
use crate::{Kind, Level, orders, pcap};

/// The kinds of packets.
const COMMAND: u8 = 1;
/// See [`COMMAND`]. For both ways.
const DATA: u8 = 2;
/// See [`COMMAND`]. Voice.
const VOICE: u8 = 3;
/// See [`COMMAND`]. What the adapter tells.
const EVENT: u8 = 4;

/// The most connections and channels that are remembered.
const MOST: usize = 4096;

/// A connection with a device.
#[derive(Default)]
struct Link {
    name: String,
    /// The service that each channel of this computer, and of the device, leads to.
    ours: HashMap<u16, u16>,
    theirs: HashMap<u16, u16>,
    /// The channel of what is in parts, for each way.
    last: [u16; 2],
}

/// The devices that are near.
#[derive(Default)]
pub struct Radio {
    links: HashMap<u16, Link>,
}

fn two(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

/// An address, which comes the other way round.
fn address(bytes: &[u8]) -> Option<String> {
    let six: &[u8; 6] = bytes.first_chunk()?;
    let all: Vec<_> = six.iter().rev().map(|b| format!("{b:02x}")).collect();
    Some(all.join(":"))
}

impl Radio {
    /// Takes a packet, and whether this computer sends it.
    pub fn take(&mut self, out: &mut Out, goes: bool, packet: &[u8]) -> Result<()> {
        let way = u32::from(!goes).to_be_bytes();
        let now = out.now;
        out.packets.add(pcap::RADIO, now, &[&way, packet])?;
        let Some((kind, body)) = packet.split_first() else {
            return Ok(());
        };
        let said = match *kind {
            COMMAND => orders::bluetooth(body).map(|(level, what)| {
                Said::new(level, Kind::Radio, "the adapter of this computer", what)
            }),
            EVENT => self.event(body),
            DATA => self.data(goes, body),
            VOICE => Some(Said::new(
                Level::Care,
                Kind::Radio,
                &self.name(two(body, 0).unwrap_or(0)),
                "moves sound",
            )),
            _ => None,
        };
        match said {
            Some(said) => out.say(said, body.len() as u64),
            None => Ok(()),
        }
    }

    fn name(&self, link: u16) -> String {
        match self.links.get(&(link & 0xfff)) {
            Some(link) if !link.name.is_empty() => link.name.clone(),
            _ => "a device that was connected before".into(),
        }
    }

    fn event(&mut self, body: &[u8]) -> Option<Said> {
        let (code, all) = (*body.first()?, body.get(2..)?);
        // Whether it went well, the number of the connection, and the address.
        let (good, link, name) = match (code, all.first()) {
            (3, _) => (*all.first()? == 0, two(all, 1)?, address(all.get(3..)?)?),
            // Of low energy, in its two forms.
            (0x3e, Some(1 | 0x0a | 0x29)) => {
                (*all.get(1)? == 0, two(all, 2)?, address(all.get(6..)?)?)
            }
            (5, _) => {
                self.links.remove(&(two(all, 1)? & 0xfff));
                return None;
            }
            (0x18, _) => {
                let name = address(all)?;
                return Some(Said::new(
                    Level::Care,
                    Kind::Radio,
                    &name,
                    "gives a key to be paired",
                ));
            }
            _ => return None,
        };
        if !good {
            return Some(Said::new(
                Level::Note,
                Kind::Radio,
                &name,
                "does not answer",
            ));
        }
        if self.links.len() < MOST {
            let link = self.links.entry(link & 0xfff).or_default();
            *link = Link {
                name: name.clone(),
                ..Link::default()
            };
        }
        Some(Said::new(Level::Care, Kind::Radio, &name, "is connected"))
    }

    fn data(&mut self, goes: bool, body: &[u8]) -> Option<Said> {
        let head = two(body, 0)?;
        let name = self.name(head);
        if self.links.len() >= MOST && !self.links.contains_key(&(head & 0xfff)) {
            return None;
        }
        let link = self.links.entry(head & 0xfff).or_default();
        let way = usize::from(goes);
        let moves = |service: u16| {
            let (level, how) = match goes {
                true => (Level::Care, "sends to"),
                false => (Level::Note, "receives from"),
            };
            Said::new(
                level,
                Kind::Radio,
                &name,
                format!("{how} it: {}", service_of(service)),
            )
        };
        // The rest of one that has begun.
        if head >> 12 & 3 == 1 {
            return Some(moves(link.last[way]));
        }
        let (channel, bytes) = (two(body, 6)?, body.get(8..)?);
        link.last[way] = 0;
        match channel {
            1 | 5 => link.signal(goes, bytes).map(|service| {
                let what = format!("a channel is opened: {}", service_of(service));
                Said::new(Level::Care, Kind::Radio, &name, what)
            }),
            4 => {
                link.last[way] = ATTRIBUTES;
                let (level, what) = attribute(goes, bytes)?;
                Some(Said::new(level, Kind::Radio, &name, what))
            }
            6 | 7 => Some(Said::new(
                Level::Care,
                Kind::Radio,
                &name,
                "is being paired, to agree on a key",
            )),
            _ => {
                // It goes by the number of who gets it.
                let all = if goes { &link.theirs } else { &link.ours };
                let service = all.get(&channel).copied().unwrap_or(0);
                link.last[way] = service;
                Some(moves(service))
            }
        }
    }
}

impl Link {
    /// What is said to open a channel. Gives its service, if it is a new one.
    fn signal(&mut self, goes: bool, bytes: &[u8]) -> Option<u16> {
        let (code, what) = (*bytes.first()?, bytes.get(4..)?);
        let (asker, other) = match goes {
            true => (&mut self.ours, &mut self.theirs),
            false => (&mut self.theirs, &mut self.ours),
        };
        match code {
            // The service, and the number that it has for who asks.
            2 | 0x14 if asker.len() < MOST => {
                let service = two(what, 0)?;
                asker.insert(two(what, 2)?, service);
                Some(service)
            }
            // The number of who answers, and the one that asked.
            3 if two(what, 4)? == 0 && asker.len() < MOST => {
                let service = *other.get(&two(what, 2)?)?;
                asker.insert(two(what, 0)?, service);
                None
            }
            _ => None,
        }
    }
}

/// The service of the attributes of low energy, for channels that have none.
const ATTRIBUTES: u16 = 0x1f;

fn service_of(service: u16) -> String {
    match service {
        0 => "something that began before".into(),
        1 => "what services it has".into(),
        3 => "a serial port, or what goes as one (files, calls)".into(),
        0x0f => "a network".into(),
        0x11 | 0x13 => "a keyboard, a mouse or controls".into(),
        0x17 | 0x1b => "orders for what is playing".into(),
        0x19 => "music".into(),
        ATTRIBUTES => "its values".into(),
        other => format!("service 0x{other:x}"),
    }
}

/// What is done with the values of a device of low energy.
fn attribute(goes: bool, bytes: &[u8]) -> Option<(Level, String)> {
    let value = |at| two(bytes, at).map(|n| format!("value 0x{n:04x}"));
    let (level, what) = match (*bytes.first()?, goes) {
        (0x0a | 0x0c, true) => (Level::Note, format!("its {} is read", value(1)?)),
        (0x12 | 0x52 | 0xd2 | 0x16, true) => (Level::Care, format!("its {} is changed", value(1)?)),
        (0x04 | 0x06 | 0x08 | 0x10, true) => (Level::Note, "it is asked what values it has".into()),
        (0x1b | 0x1d, false) => (Level::Note, format!("it tells its {} by itself", value(1)?)),
        (0x0a | 0x0c, false) => (
            Level::Care,
            format!("it reads {} of this computer", value(1)?),
        ),
        (0x12 | 0x52 | 0xd2 | 0x16, false) => (
            Level::Care,
            format!("it changes {} of this computer", value(1)?),
        ),
        _ => return None,
    };
    Some((level, what))
}
