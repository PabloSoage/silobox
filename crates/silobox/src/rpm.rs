//! Reads which packages RPM has put in an image: the headers in its database, which is one of `SQLite`
//! since RHEL 9 and Fedora 33. All of it comes from the image, so nothing in it is trusted.

/// A package.
#[derive(Debug, PartialEq, Eq)]
pub struct Installed {
    pub name: String,
    /// With its epoch, if it has it, and its release.
    pub version: String,
}

/// The longest chain of pages, or depth of the tree, that is followed.
const PAGES: usize = 1 << 20;

/// Those of a database. `None` if it is not one.
pub fn installed(file: &[u8]) -> Option<Vec<Installed>> {
    let base = Database::new(file)?;
    let root = base.table("Packages")?;
    let mut out = Vec::new();
    base.rows(root, &mut |row| {
        // The number of the row, and the header.
        if let Some(Value::Bytes(header)) = columns(row).nth(1) {
            out.extend(package(header));
        }
    });
    Some(out)
}

struct Database<'a> {
    file: &'a [u8],
    page: usize,
    /// What can be used of each page.
    room: usize,
}

enum Value<'a> {
    Number(i64),
    Bytes(&'a [u8]),
}

fn big(bytes: &[u8], at: usize, size: usize) -> Option<usize> {
    let bytes = bytes.get(at..at.checked_add(size)?)?;
    Some(bytes.iter().fold(0, |all, b| all << 8 | usize::from(*b)))
}

/// A number of up to nine bytes, and how many it takes.
fn varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut out = 0_u64;
    for (i, byte) in bytes.iter().take(9).enumerate() {
        if i == 8 {
            return Some((out << 8 | u64::from(*byte), 9));
        }
        out = out << 7 | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Some((out, i + 1));
        }
    }
    None
}

impl<'a> Database<'a> {
    fn new(file: &'a [u8]) -> Option<Self> {
        if !file.starts_with(b"SQLite format 3\0") {
            return None;
        }
        let page = match big(file, 16, 2)? {
            1 => 65536,
            size => size,
        };
        let room = page.checked_sub(big(file, 20, 1)?)?;
        (room >= 480).then_some(Self { file, page, room })
    }

    fn page(&self, number: usize) -> Option<&'a [u8]> {
        let start = number.checked_sub(1)?.checked_mul(self.page)?;
        self.file.get(start..start.checked_add(self.room)?)
    }

    /// The first page of a table.
    fn table(&self, wanted: &str) -> Option<usize> {
        let mut out = None;
        self.rows(1, &mut |row| {
            let all: Vec<_> = columns(row).take(4).collect();
            if let [
                Value::Bytes(b"table"),
                Value::Bytes(name),
                _,
                Value::Number(root),
            ] = all[..]
                && name == wanted.as_bytes()
            {
                out = usize::try_from(root).ok();
            }
        });
        out
    }

    /// Gives each row to `to`.
    fn rows(&self, root: usize, to: &mut dyn FnMut(&[u8])) {
        let (mut left, mut seen) = (vec![root], 0);
        while let Some(number) = left.pop() {
            seen += 1;
            if seen > PAGES {
                return;
            }
            let Some(page) = self.page(number) else {
                continue;
            };
            // The first one also has the header of the file.
            let start = if number == 1 { 100 } else { 0 };
            let (Some(kind), Some(count)) = (big(page, start, 1), big(page, start + 3, 2)) else {
                continue;
            };
            let is_leaf = kind == 13;
            let cells = start + if is_leaf { 8 } else { 12 };
            let cells = (0..count).filter_map(|i| page.get(big(page, cells + i * 2, 2)?..));
            match kind {
                13 => cells.filter_map(|c| self.row(c)).for_each(|r| to(&r)),
                5 => {
                    left.extend(big(page, start + 8, 4));
                    left.extend(cells.filter_map(|c| big(c, 0, 4)));
                }
                _ => {}
            }
        }
    }

    /// All of a row, also what did not fit in its page.
    fn row(&self, cell: &[u8]) -> Option<Vec<u8>> {
        let (size, first) = varint(cell)?;
        let (_, second) = varint(cell.get(first..)?)?;
        let cell = &cell[first + second..];
        let size = usize::try_from(size)
            .ok()
            .filter(|s| *s <= self.file.len())?;
        let most = self.room - 35;
        if size <= most {
            return Some(cell.get(..size)?.to_vec());
        }
        let least = (self.room - 12) * 32 / 255 - 23;
        let here = least + (size - least) % (self.room - 4);
        let here = if here <= most { here } else { least };
        let mut out = cell.get(..here)?.to_vec();
        let mut next = big(cell, here, 4)?;
        while out.len() < size {
            let page = self.page(next)?;
            let part = (size - out.len()).min(self.room - 4);
            out.extend_from_slice(page.get(4..4 + part)?);
            next = big(page, 0, 4)?;
        }
        Some(out)
    }
}

/// The values of a row.
fn columns(row: &[u8]) -> impl Iterator<Item = Value<'_>> {
    let (size, mut at) = varint(row).unwrap_or((0, 0));
    let mut data = usize::try_from(size).unwrap_or(usize::MAX);
    let end = data;
    std::iter::from_fn(move || {
        if at >= end {
            return None;
        }
        let (kind, taken) = varint(row.get(at..)?)?;
        at += taken;
        let kind = usize::try_from(kind).ok()?;
        let size = match kind {
            0 | 8 | 9 => 0,
            1..=4 => kind,
            5 => 6,
            6 | 7 => 8,
            _ => kind.checked_sub(12)? / 2,
        };
        let bytes = row.get(data..data.checked_add(size)?)?;
        data += size;
        Some(match kind {
            0..=11 => {
                let number = bytes.iter().fold(0_i64, |all, b| all << 8 | i64::from(*b));
                Value::Number(number)
            }
            _ => Value::Bytes(bytes),
        })
    })
}

/// What a header of RPM says: how many entries and bytes, the entries, and the bytes.
fn package(header: &[u8]) -> Option<Installed> {
    let (count, size) = (big(header, 0, 4)?, big(header, 4, 4)?);
    let start = count.checked_mul(16)?.checked_add(8)?;
    let data = header.get(start..start.checked_add(size)?)?;
    let find = |wanted: usize| {
        let mut entries = header[8..start].as_chunks::<16>().0.iter();
        let entry = entries.find(|e| big(&e[..], 0, 4) == Some(wanted))?;
        data.get(big(entry, 8, 4)?..)
    };
    let text = |tag| {
        let bytes = find(tag)?;
        let bytes = &bytes[..bytes.iter().position(|b| *b == 0)?];
        std::str::from_utf8(bytes).ok().map(String::from)
    };
    let (name, version, release) = (text(1000)?, text(1001)?, text(1002)?);
    let epoch = find(1003).and_then(|b| big(b, 0, 4)).filter(|e| *e != 0);
    let epoch = epoch.map(|e| format!("{e}:")).unwrap_or_default();
    Some(Installed {
        name,
        version: format!("{epoch}{version}-{release}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_are_read() {
        let mut data = b"bash\x005.1.8\x009.el9\0".to_vec();
        data.resize(20, 0);
        data.extend([0, 0, 0, 2]);
        let entry = |tag: u32, kind: u32, at: u32| [tag, kind, at, 1].map(u32::to_be_bytes);
        let entries = [
            entry(1000, 6, 0),
            entry(1001, 6, 5),
            entry(1002, 6, 11),
            entry(1003, 4, 20),
        ];
        let mut header = [4_u32, data.len() as u32].map(u32::to_be_bytes).concat();
        header.extend(entries.as_flattened().as_flattened());
        header.extend(data);
        let wanted = Installed {
            name: "bash".into(),
            version: "2:5.1.8-9.el9".into(),
        };
        assert_eq!(package(&header), Some(wanted));
        // Whatever is missing, it only says that it is not one.
        for size in 0..header.len() {
            assert_eq!(package(&header[..size]), None);
        }
    }

    #[test]
    fn what_is_not_a_database_does_no_harm() {
        assert!(installed(b"").is_none());
        let mut file = b"SQLite format 3\0".to_vec();
        file.extend([2, 0, 1, 1, 0]);
        file.resize(512, 0xff);
        assert!(installed(&file).is_none());
        // A page that is its own child.
        file[20] = 0;
        file[100] = 5;
        file[103..105].copy_from_slice(&[0, 0]);
        file[108..112].copy_from_slice(&[0, 0, 0, 1]);
        assert!(installed(&file).is_none());
    }
}
