//! What the orders for devices mean.
//!
//! What is not known is never told as harmless.

use crate::Level;
use crate::Level::{Care, Danger, Note};

/// An order: how much it matters, and what it does.
pub type Order = (Level, String);

fn order(level: Level, what: &str) -> Order {
    (level, what.to_owned())
}

/// Where the tables of partitions are, at the start of a disk.
const TABLES: u64 = 34;

/// An order for a disk, of SCSI.
pub fn scsi(order_bytes: &[u8]) -> Order {
    let at = |i: usize| order_bytes.get(i).copied().unwrap_or(0);
    let number = |from: usize, size: usize| {
        (from..from + size).fold(0_u64, |n, i| n << 8 | u64::from(at(i)))
    };
    let (level, what) = match at(0) {
        0x00 => (Note, "asks if it is ready"),
        0x03 => (Note, "asks what went wrong"),
        0x04 => (Danger, "formats it (FORMAT UNIT)"),
        0x08 | 0x28 | 0x88 | 0xa8 => (Note, "reads blocks"),
        0x0a | 0x2a | 0x8a | 0xaa | 0x2e | 0x8e | 0xae => {
            let block = match at(0) {
                0x0a => number(1, 3) & 0x1f_ffff,
                0x8a | 0x8e => number(2, 8),
                _ => number(2, 4),
            };
            if block < TABLES {
                (
                    Danger,
                    "writes over the start of the disk, where its partitions are",
                )
            } else {
                (Care, "writes blocks of the disk itself")
            }
        }
        0x12 => (Note, "asks what it is"),
        0x15 | 0x55 => (Care, "changes how it works (MODE SELECT)"),
        0x1a | 0x5a => (Note, "asks how it works"),
        0x1b => (Note, "starts or stops it"),
        0x1c => (Note, "asks for the result of a test"),
        0x1d => (Care, "sends it a diagnostic"),
        0x1e => (Note, "locks or unlocks its door"),
        0x23 | 0x25 | 0x9e => (Note, "asks how large it is"),
        0x2c => (Danger, "erases blocks (ERASE)"),
        0x2f | 0x8f | 0xaf => (Note, "checks blocks"),
        0x35 | 0x91 => (Note, "asks it to finish writing"),
        0x3b => match at(1) & 0x1f {
            4..=7 | 0xd..=0xf => (Danger, "changes its firmware (WRITE BUFFER)"),
            _ => (Care, "writes in its memory (WRITE BUFFER)"),
        },
        0x3c => (Care, "reads its memory (READ BUFFER)"),
        0x41 | 0x93 if number(2, 4) == 0 && at(0) == 0x41 => {
            (Danger, "writes the same over the start of the disk")
        }
        0x41 | 0x93 => (Danger, "writes the same over many blocks (WRITE SAME)"),
        0x42 => (Danger, "tells it to forget blocks (UNMAP)"),
        0x43 | 0x46 | 0x4a | 0x51 | 0x52 | 0xbe | 0xad => (Note, "asks about a disc"),
        0x48 => (Danger, "erases all of it (SANITIZE)"),
        0x4c => (Care, "clears its records (LOG SELECT)"),
        0x4d => (Note, "reads its records"),
        0x5e | 0xa0 | 0xa3 => (Note, "asks who uses it"),
        0x5f | 0xa4 => (Care, "takes it only for itself"),
        0x85 => return ata(at(14), if at(1) & 1 != 0 { at(4) } else { 0 }),
        0xa1 => return ata(at(9), at(3)),
        0xa2 | 0xb5 => (Danger, "uses its lock or its keys (SECURITY PROTOCOL)"),
        // What the bridges from USB to NVMe use to let orders through.
        0xe6 => return nvme(at(1), 0),
        other => {
            return (
                Care,
                format!("sends an order that silobox does not know ({other:#04x})"),
            );
        }
    };
    order(level, what)
}

/// An order for a disk, of ATA, that goes inside another.
pub fn ata(command: u8, features: u8) -> Order {
    let (level, what) = match (command, features) {
        (0xec | 0xa1, _) => (Note, "asks what it is (ATA)"),
        (0xb0, 0xd0 | 0xd1 | 0xd5 | 0xda) => (Note, "reads its health (SMART)"),
        (0xb0, _) => (Care, "changes its records of health (SMART)"),
        (0x2f | 0x47, _) => (Note, "reads its records (ATA)"),
        (0xe5 | 0x40 | 0x42, _) => (Note, "checks it (ATA)"),
        (0xe0..=0xe3 | 0xe6, _) => (Note, "lets it sleep (ATA)"),
        (0x20..=0x25 | 0x29 | 0x60 | 0xc4 | 0xc8, _) => (Note, "reads blocks (ATA)"),
        (0xe7 | 0xea, _) => (Note, "asks it to finish writing (ATA)"),
        (0x30..=0x35 | 0x39 | 0x3d | 0x61 | 0xc5 | 0xca | 0xce, _) => {
            (Danger, "writes blocks of the disk itself (ATA)")
        }
        (0x06 | 0x07, _) => (Danger, "tells it to forget blocks (TRIM)"),
        (0x92 | 0x93, _) => (Danger, "changes its firmware (DOWNLOAD MICROCODE)"),
        (0xb4, _) => (Danger, "erases all of it (SANITIZE)"),
        (0xf1, _) => (Danger, "puts a password in it (SECURITY SET PASSWORD)"),
        (0xf3 | 0xf4, _) => (Danger, "erases all of it (SECURITY ERASE)"),
        (0xf2 | 0xf5 | 0xf6, _) => (Danger, "uses its password (SECURITY)"),
        (0xf8 | 0xf9 | 0x37 | 0xb1 | 0x78, _) => (Danger, "changes how large it says that it is"),
        (0xef, _) => (Care, "changes how it works (SET FEATURES)"),
        (0x5c..=0x5f, _) => (Danger, "uses its lock or its keys (TRUSTED)"),
        (other, _) => {
            return (
                Care,
                format!("sends an order that silobox does not know (ATA {other:#04x})"),
            );
        }
    };
    order(level, what)
}

/// An order for the controller of a disk, of NVMe, and the first number that goes with it.
pub fn nvme(command: u8, _first: u32) -> Order {
    let (level, what) = match command {
        0x02 => (Note, "reads its records (NVMe)"),
        0x06 => (Note, "asks what it is (NVMe)"),
        0x0a => (Note, "asks how it works (NVMe)"),
        0x08 | 0x0c | 0x18 => (Note, "asks to be told something (NVMe)"),
        0x09 => (Care, "changes how it works (SET FEATURES)"),
        0x0d | 0x15 => (Danger, "makes, takes away or changes its spaces (NVMe)"),
        0x10 => (Danger, "changes its firmware (FIRMWARE COMMIT)"),
        0x11 => (Danger, "sends it another firmware (FIRMWARE DOWNLOAD)"),
        0x14 => (Note, "tests it (NVMe)"),
        0x80 => (Danger, "erases it (FORMAT NVM)"),
        0x84 => (Danger, "erases all of it (SANITIZE)"),
        0x81 | 0x82 => (Danger, "uses its lock or its keys (NVMe)"),
        other => {
            return (
                Care,
                format!("sends an order that silobox does not know (NVMe {other:#04x})"),
            );
        }
    };
    order(level, what)
}

/// What a program tells a security key, in the first part of a message. Nothing for the others.
pub fn key(packet: &[u8]) -> Option<Order> {
    let command = *packet.get(4)?;
    if command & 0x80 == 0 {
        return None;
    }
    let first = packet.get(7).copied().unwrap_or(0);
    let (level, what) = match command & 0x7f {
        0x01 => (Note, "asks if it is there"),
        0x03 => match packet.get(8).copied().unwrap_or(0) {
            1 => (Care, "makes a new credential in the key (U2F)"),
            2 => (Care, "signs with the key, to enter somewhere (U2F)"),
            3 => (Note, "asks what the key can do"),
            _ => (Care, "sends an order of its maker to the key"),
        },
        0x06 => (Note, "begins to talk with the key"),
        0x08 => (Note, "makes it blink"),
        0x10 => match first {
            0x01 => (Care, "makes a new credential in the key"),
            0x02 => (Care, "signs with the key, to enter somewhere"),
            0x04 => (Note, "asks what the key can do"),
            0x06 => (Care, "uses the PIN of the key"),
            0x07 => (Danger, "erases the key (RESET)"),
            0x08 => (Note, "goes on with the last order"),
            0x09 | 0x40 => (Danger, "changes the fingerprints of the key"),
            0x0a | 0x41 => (
                Danger,
                "looks at the credentials of the key, or changes them",
            ),
            0x0b => (Note, "asks to touch the key"),
            0x0c => (Care, "keeps something in the key"),
            0x0d => (Danger, "changes how the key works"),
            _ => (Care, "sends an order that silobox does not know to the key"),
        },
        0x11 => (Note, "cancels the last order"),
        0x40.. => (Care, "sends an order of its maker to the key"),
        _ => (Care, "sends an order that silobox does not know to the key"),
    };
    Some(order(level, what))
}

/// What a program tells a reader of cards, or a key that is like one.
pub fn card(message: &[u8]) -> Option<Order> {
    let (level, what) = match *message.first()? {
        0x62 | 0x63 => (Note, "turns the card on or off"),
        0x65 | 0x6c => (Note, "asks how the card is"),
        0x6f => match message.get(11).copied()? {
            0xa4 => (Note, "chooses something in the card"),
            0xb0 | 0xb2 | 0xc0 | 0xca | 0xcb => (Care, "reads from the card"),
            0x20 => (Care, "gives the PIN to the card"),
            0x24 | 0x2c => (Danger, "changes the PIN of the card"),
            0x2a => (Care, "signs or decrypts with the card"),
            0x84 | 0x87 | 0x88 => (Care, "proves who it is with the card"),
            0x47 => (Danger, "makes or reads a pair of keys of the card"),
            0xd0 | 0xd6 | 0xda | 0xdb | 0xdc | 0xe0 | 0xe2 => (Danger, "writes in the card"),
            0x0e | 0xe4 | 0xe6 | 0xf1 => (Danger, "erases something of the card, or closes it"),
            _ => (
                Care,
                "sends an order that silobox does not know to the card",
            ),
        },
        0x6b => (Care, "sends an order of its maker to the reader"),
        _ => (
            Care,
            "sends something that silobox does not know to the reader",
        ),
    };
    Some(order(level, what))
}

/// An order for a Bluetooth adapter.
pub fn bluetooth(command: &[u8]) -> Option<Order> {
    let number = u16::from_le_bytes(*command.first_chunk()?);
    let (group, one) = (number >> 10, number & 0x3ff);
    let (level, what) = match (group, one) {
        (1, 1) | (8, 0x0b | 0x0c | 0x41 | 0x42) => (Care, "looks for devices around"),
        (1, 5) | (8, 0x0d | 0x43) => (Care, "connects to a device"),
        (1, 0x0b..=0x0e | 0x11) => (Care, "pairs with a device"),
        (1, 6) => (Note, "leaves a device"),
        (3, 0x1a) | (8, 0x06..=0x0a | 0x35..=0x39) => (Care, "lets others find this computer"),
        (4 | 5, _) => (Note, "asks how the adapter is"),
        (0x3f, _) => (
            Danger,
            "sends an order of its maker to the adapter, as those that change its firmware",
        ),
        _ => (Note, "sets up the adapter"),
    };
    Some(order(level, what))
}

/// What a device is, by the class, the kind and the protocol of an interface.
pub fn class((class, kind, protocol): (u8, u8, u8)) -> &'static str {
    match (class, kind, protocol) {
        (1, ..) => "sound",
        (2 | 10, ..) => "serial port or network",
        (3, 1, 1) => "keyboard",
        (3, 1, 2) => "mouse",
        (3, ..) => "controls or reports",
        (6, ..) => "camera or phone",
        (7, ..) => "printer",
        (8, ..) => "disk",
        (9, ..) => "hub",
        (11, ..) => "reader of cards or key",
        (14, ..) => "camera",
        (0xe0, 1, 1) => "Bluetooth",
        (0xe0, ..) => "radio",
        (0xfe, 1, _) => "update of firmware",
        (0xff, ..) => "part of a kind of its own",
        _ => "something else",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_does_harm_is_told() {
        for (bytes, level) in [
            (&[0x12, 0, 0, 0, 36, 0][..], Note),
            (&[0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0], Note),
            (&[0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0], Danger),
            (&[0x2a, 0, 0, 1, 0, 0, 0, 0, 1, 0], Care),
            (&[0x3b, 5], Danger),
            (&[0x04], Danger),
            (&[0xd7], Care),
            // The firmware, inside another order.
            (
                &[0x85, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x92, 0],
                Danger,
            ),
            (&[0xa1, 0, 0, 0, 0, 0, 0, 0, 0, 0xec, 0, 0], Note),
            (&[], Note),
        ] {
            assert_eq!(scsi(bytes).0, level, "{bytes:x?}");
        }
        assert_eq!(nvme(0x11, 0).0, Danger);
        let erase = [&[1, 2, 3, 4, 0x90, 0, 1, 7][..], &[0; 56]].concat();
        assert_eq!(key(&erase).unwrap().0, Danger);
        assert_eq!(key(&[1, 2, 3, 4, 0, 7]), None);
        assert_eq!(bluetooth(&[0x01, 0xfc, 0]).unwrap().0, Danger);
    }
}
