//! What a control, a keyboard or any other thing with reports says that it has in them, as it
//! would say it itself. Windows only tells it in its own way.

/// Something in a report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Field {
    /// 0 for what the device says, 1 for what it is told, 2 for what is kept.
    pub kind: usize,
    /// The number of the report, or 0.
    pub report: u8,
    /// Where it starts, in bits, after that number.
    pub at: u32,
    /// The bits of each one, and how many there are.
    pub size: u16,
    /// See above.
    pub count: u16,
    /// How it is: the bits of the main item.
    pub how: u16,
    /// The group that it is in.
    pub group: usize,
    /// What it is about: the page, the first use and the last one.
    pub page: u16,
    /// See above.
    pub uses: (u16, u16),
    /// The least and the most that it says.
    pub logical: (i32, i32),
    /// The same, in its units.
    pub physical: (i32, i32),
    /// Which ones, and a power of ten.
    pub units: (u32, u32),
}

/// A group of fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Group {
    /// The one that it is in. The first is in itself.
    pub above: usize,
    /// Physical, application, logical...
    pub kind: u8,
    /// What it is about.
    pub page: u16,
    /// See above.
    pub usage: u16,
}

const PAGE: u8 = 0x04;
const LOGICAL: [u8; 2] = [0x14, 0x24];
const PHYSICAL: [u8; 2] = [0x34, 0x44];
const EXPONENT: u8 = 0x54;
const UNIT: u8 = 0x64;
const SIZE: u8 = 0x74;
const REPORT: u8 = 0x84;
const COUNT: u8 = 0x94;
const USAGE: u8 = 0x08;
const USAGES: [u8; 2] = [0x18, 0x28];
const MAIN: [u8; 3] = [0x80, 0x90, 0xb0];
const OPEN: u8 = 0xa0;
const CLOSE: u8 = 0xc0;
/// Nothing is said there.
const CONSTANT: i32 = 3;

/// Adds an item with a number of as few bytes as it can.
fn signed(out: &mut Vec<u8>, item: u8, value: i32) {
    let bytes = value.to_le_bytes();
    let size = match value {
        -0x80..=0x7f => 1,
        -0x8000..=0x7fff => 2,
        _ => 4,
    };
    out.push(item | if size == 4 { 3 } else { size as u8 });
    out.extend(&bytes[..size]);
}

fn unsigned(out: &mut Vec<u8>, item: u8, value: u32) {
    let bytes = value.to_le_bytes();
    let size = match value {
        0..=0xff => 1,
        0x100..=0xffff => 2,
        _ => 4,
    };
    out.push(item | if size == 4 { 3 } else { size as u8 });
    out.extend(&bytes[..size]);
}

/// The groups that lead to one, from the first.
fn way(groups: &[Group], mut to: usize) -> Vec<usize> {
    let mut way = vec![to];
    while to != 0
        && way.len() <= groups.len()
        && let Some(group) = groups.get(to)
    {
        to = group.above;
        way.push(to);
    }
    way.reverse();
    way
}

/// Writes it. `sizes` are the bytes of the longest report of each kind, without its number.
pub fn write(groups: &[Group], mut fields: Vec<Field>, sizes: [u16; 3]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut inside: Vec<usize> = Vec::new();
    fields.sort_by_key(|f| (f.kind, f.report, f.at));
    let go = |out: &mut Vec<u8>, inside: &mut Vec<usize>, to: &[usize]| {
        let same = inside.iter().zip(to).take_while(|(a, b)| a == b).count();
        while inside.len() > same {
            inside.pop();
            out.push(CLOSE);
        }
        for &next in &to[same..] {
            let group = groups.get(next).cloned().unwrap_or_default();
            unsigned(out, PAGE, group.page.into());
            unsigned(out, USAGE, group.usage.into());
            out.extend([OPEN | 1, group.kind]);
            inside.push(next);
        }
    };
    go(&mut out, &mut inside, &[0]);
    let pad = |out: &mut Vec<u8>, kind: usize, bits: u32| {
        if bits > 0 {
            unsigned(out, SIZE, 1);
            unsigned(out, COUNT, bits);
            signed(out, MAIN[kind], CONSTANT);
        }
    };
    let mut rest = fields.iter().peekable();
    let (mut report, mut end) = (0, 0);
    while let Some(field) = rest.next() {
        if field.report != report {
            report = field.report;
            unsigned(&mut out, REPORT, report.into());
        }
        // The same place with another name: only the first one counts.
        if field.at >= end {
            pad(&mut out, field.kind, field.at - end);
            go(&mut out, &mut inside, &way(groups, field.group));
            unsigned(&mut out, PAGE, field.page.into());
            if field.uses.0 == field.uses.1 {
                unsigned(&mut out, USAGE, field.uses.0.into());
            } else {
                unsigned(&mut out, USAGES[0], field.uses.0.into());
                unsigned(&mut out, USAGES[1], field.uses.1.into());
            }
            for (items, both) in [(LOGICAL, field.logical), (PHYSICAL, field.physical)] {
                signed(&mut out, items[0], both.0);
                signed(&mut out, items[1], both.1);
            }
            unsigned(&mut out, EXPONENT, field.units.1);
            unsigned(&mut out, UNIT, field.units.0);
            unsigned(&mut out, SIZE, field.size.into());
            unsigned(&mut out, COUNT, field.count.into());
            unsigned(&mut out, MAIN[field.kind], field.how.into());
            end = field.at + u32::from(field.size) * u32::from(field.count);
        }
        let is_last = rest
            .peek()
            .is_none_or(|next| (next.kind, next.report) != (field.kind, field.report));
        if is_last {
            // Only of those with no number is it known how long they are.
            let whole = match report {
                0 => u32::from(sizes[field.kind]) * 8,
                _ => end.next_multiple_of(8),
            };
            pad(&mut out, field.kind, whole.saturating_sub(end));
            end = 0;
        }
    }
    go(&mut out, &mut inside, &[]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mouse_says_the_same_as_always() {
        let groups = [
            Group {
                above: 0,
                kind: 1,
                page: 1,
                usage: 2,
            },
            Group {
                above: 0,
                kind: 0,
                page: 1,
                usage: 1,
            },
        ];
        let buttons = Field {
            size: 1,
            count: 3,
            how: 2,
            group: 1,
            page: 9,
            uses: (1, 3),
            logical: (0, 1),
            ..Field::default()
        };
        let place = Field {
            at: 8,
            size: 8,
            count: 2,
            how: 6,
            group: 1,
            page: 1,
            uses: (0x30, 0x31),
            logical: (-127, 127),
            ..Field::default()
        };
        let units = [0x35, 0, 0x45, 0, 0x55, 0, 0x65, 0];
        let mut wanted = vec![5, 1, 9, 2, 0xa1, 1, 5, 1, 9, 1, 0xa1, 0];
        wanted.extend([5, 9, 0x19, 1, 0x29, 3, 0x15, 0, 0x25, 1]);
        wanted.extend(units);
        wanted.extend([0x75, 1, 0x95, 3, 0x81, 2]);
        wanted.extend([0x75, 1, 0x95, 5, 0x81, 3]);
        wanted.extend([5, 1, 0x19, 0x30, 0x29, 0x31, 0x15, 0x81, 0x25, 0x7f]);
        wanted.extend(units);
        wanted.extend([0x75, 8, 0x95, 2, 0x81, 6, 0xc0, 0xc0]);
        assert_eq!(write(&groups, vec![place, buttons], [3, 0, 0]), wanted);
    }

    #[test]
    fn groups_that_go_round_do_not_last_for_ever() {
        let groups = [1, 2, 1].map(|above| Group {
            above,
            ..Group::default()
        });
        assert!(way(&groups, 2).len() <= 5);
    }
}
