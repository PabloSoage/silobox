//! Reads which packages RPM has put in an image: the headers in its database, which is one of `SQLite`
//! since RHEL 9 and Fedora 33, of Berkeley DB before, and one of its own in SUSE. All of it comes from
//! the image, so nothing in it is trusted.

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
    of_sqlite(file)
        .or_else(|| of_berkeley(file))
        .or_else(|| of_suse(file))
}

fn of_sqlite(file: &[u8]) -> Option<Vec<Installed>> {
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

/// Those of a table of Berkeley DB, which has its numbers in the order of the computer that made it.
fn of_berkeley(file: &[u8]) -> Option<Vec<Installed>> {
    const HASH: usize = 0x0006_1561;
    /// Where the contents of a page begin.
    const HEAD: usize = 26;
    let is_little = little(file, 12, 4)? == HASH;
    if !is_little && big(file, 12, 4)? != HASH {
        return None;
    }
    let number = if is_little { little } else { big };
    let size = number(file, 20, 4)?;
    if !(512..=65536).contains(&size) || !size.is_power_of_two() {
        return None;
    }
    let page = |i: usize| file.get(i.checked_mul(size)?..)?.get(..size);
    // What is long is in pages of its own, one after another.
    let mut read = 0_usize;
    let mut long = |item: &[u8]| {
        let (mut next, whole) = (number(item, 4, 4)?, number(item, 8, 4)?);
        // Many could say that they are the same long one.
        read = read.checked_add(whole).filter(|r| *r <= file.len())?;
        let mut out = Vec::new();
        while out.len() < whole {
            let page = page(next).filter(|p| next != 0 && p[25] == 7)?;
            let part = page.get(HEAD..HEAD + number(page, 22, 2)?)?;
            if part.is_empty() {
                return None;
            }
            out.extend_from_slice(part);
            next = number(page, 16, 4)?;
        }
        (out.len() == whole).then_some(out)
    };
    let mut out = Vec::new();
    for page in (1..file.len() / size).filter_map(page) {
        // The two kinds that have keys and values: one after another, from the end of the page.
        if !matches!(page[25], 2 | 13) {
            continue;
        }
        let place = |i: usize| number(page, HEAD + i * 2, 2);
        for i in (1..number(page, 20, 2)?).step_by(2) {
            let (Some(from), Some(to)) = (place(i), place(i - 1)) else {
                break;
            };
            let item = page.get(from..to).unwrap_or_default();
            let found = match item.first() {
                Some(1) => package(&item[1..]),
                Some(3) => long(item).and_then(|header| package(&header)),
                _ => None,
            };
            out.extend(found);
        }
    }
    Some(out)
}

/// Those of the one of SUSE: where each header is, and later the headers.
fn of_suse(file: &[u8]) -> Option<Vec<Installed>> {
    const PLACE: usize = 16;
    if !file.starts_with(b"RpmP") {
        return None;
    }
    let places = little(file, 12, 4)?.checked_mul(4096)?.min(file.len());
    let header = |place: &[u8]| {
        let own = little(place, 4, 4).filter(|own| place.starts_with(b"Slot") && *own != 0)?;
        let all = file.get(little(place, 8, 4)?.checked_mul(PLACE)?..)?;
        if !all.starts_with(b"BlbS") || little(all, 4, 4)? != own {
            return None;
        }
        package(all.get(PLACE..)?.get(..little(all, 12, 4)?)?)
    };
    // The first two places are of what the file says of itself.
    let places = file.get(PLACE * 2..places)?.as_chunks::<PLACE>().0;
    Some(places.iter().filter_map(|p| header(p)).collect())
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

fn little(bytes: &[u8], at: usize, size: usize) -> Option<usize> {
    let bytes = bytes.get(at..at.checked_add(size)?)?;
    Some(
        bytes
            .iter()
            .rev()
            .fold(0, |all, b| all << 8 | usize::from(*b)),
    )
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

    fn header() -> (Vec<u8>, Installed) {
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
        (header, wanted)
    }

    #[test]
    fn headers_are_read() {
        let (header, wanted) = header();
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

    /// Puts numbers in their places.
    fn put(file: &mut [u8], all: &[(usize, u32)]) {
        for (at, number) in all {
            file[*at..at + 4].copy_from_slice(&number.to_le_bytes());
        }
    }

    #[test]
    fn those_of_berkeley_are_read() {
        let (header, wanted) = header();
        let mut file = vec![0; 512 * 5];
        put(&mut file, &[(12, 0x0006_1561), (20, 512)]);
        // A page with a short one, and a long one that goes on in two pages.
        let short = 508 - 1 - header.len();
        let page = &mut file[512..1024];
        (page[20], page[25]) = (4, 13);
        let places = [508, short, short - 4, short - 16];
        for (i, place) in places.into_iter().enumerate() {
            page[26 + i * 2..][..2].copy_from_slice(&(place as u16).to_le_bytes());
        }
        page[short] = 1;
        page[short + 1..508].copy_from_slice(&header);
        page[short - 16] = 3;
        put(page, &[(short - 12, 3), (short - 8, header.len() as u32)]);
        for (at, next, part) in [(3, 2, &header[..50]), (2, 0, &header[50..])] {
            let page = &mut file[at * 512..][..512];
            (page[22], page[25]) = (part.len() as u8, 7);
            put(page, &[(16, next)]);
            page[26..26 + part.len()].copy_from_slice(part);
        }
        let found = installed(&file).unwrap();
        assert_eq!(
            found,
            [&wanted, &wanted].map(|w| Installed {
                name: w.name.clone(),
                version: w.version.clone()
            })
        );
        // One that goes round for ever, and one that is cut.
        put(&mut file, &[(2 * 512 + 16, 3), (512 + short - 8, u32::MAX)]);
        assert_eq!(installed(&file).unwrap().len(), 1);
        for size in 0..file.len() {
            installed(&file[..size]);
        }
    }

    #[test]
    fn those_of_suse_are_read() {
        let (header, wanted) = header();
        let mut file = vec![0; 4096 + 16];
        file[..4].copy_from_slice(b"RpmP");
        file[32..36].copy_from_slice(b"Slot");
        file[4096..4100].copy_from_slice(b"BlbS");
        put(
            &mut file,
            &[
                (12, 1),
                (36, 7),
                (40, 256),
                (4100, 7),
                (4108, header.len() as u32),
            ],
        );
        file.extend(&header);
        assert_eq!(installed(&file), Some(vec![wanted]));
        for size in 4..file.len() {
            assert!(installed(&file[..size]).is_none_or(|all| all.is_empty()));
        }
    }
}
