//! The code of programs that has already been changed, for others to have it.

use std::collections::HashMap;
#[cfg(target_os = "macos")]
use std::fs::File;
use std::ops::Range;
use std::rc::Rc;
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use silobox_common::packed::Writer;
use silobox_common::{Item, Piece};

use crate::data::{Data, Pages};
use crate::errno::Errno;
use crate::memory::is_same_kind;
use crate::rewrite::VERSION;
use crate::wire::Section;
use crate::{memory, thread};

/// In the mark of the code of [containers](memory::is_for_narrow) of 32 bits.
pub const FOR_NARROW: &str = "-n";

/// Where each `int3` leads.
pub static TRAPS: Mutex<Option<HashMap<u64, u64>>> = Mutex::new(None);

/// All the traps, for a child to have them.
pub fn traps() -> Vec<(u64, u64)> {
    let traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
    let all = traps.iter().flatten();
    all.map(|(&from, &to)| (from, to)).collect()
}

/// Changes all the traps. Not to be called with the lock of the container: they are only for
/// this process.
pub fn set_traps(new: &[(u64, u64)]) {
    let mut traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
    let traps = traps.get_or_insert_default();
    traps.clear();
    traps.extend(new.iter().copied());
}

/// The detour for the `int3` at `address`, if it is one of ours.
#[cfg_attr(unix, expect(dead_code, reason = "only for Windows"))]
pub fn trap(address: u64) -> Option<u64> {
    let traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
    traps.as_ref()?.get(&address).copied()
}

/// Where code comes from: the place in the section of the files, the size, and what tells the
/// contents from the ones that there have been there before.
pub type Origin = (u64, usize, u64);

/// Code of a layer that has been changed: what is needed to do it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Spot {
    /// From the start of the layer.
    pub at: u64,
    pub size: u64,
    /// The address where it was.
    pub base: u64,
    /// From there to its detours.
    pub distance: u64,
}

/// What there is of these ranges from `start` on, from there.
pub fn after(ranges: &[Range<u64>], start: u64) -> Vec<Range<usize>> {
    let from = |at: u64| at.saturating_sub(start) as usize;
    let ranges = ranges.iter().map(|r| from(r.start)..from(r.end));
    ranges.filter(|r| !r.is_empty()).collect()
}

/// Code of a file as it is after the changes, for processes to have it without a copy.
#[derive(Clone)]
pub struct Image {
    /// The code.
    pub code: Rc<Pages>,
    /// Its detours, and how far from it they have to be.
    pub detours: Option<Rc<Pages>>,
    /// The same.
    pub distance: u64,
    /// Where it was when it was changed.
    base: u64,
    traps: Rc<Vec<(u64, u64)>>,
}

impl Image {
    /// Notes the traps of code that has been put at `base`.
    pub fn use_at(&self, base: u64) {
        add_traps(&self.traps, base);
    }
}

fn add_traps(new: &[(u64, u64)], base: u64) {
    if new.is_empty() {
        return;
    }
    let mut traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
    let new = new.iter();
    traps
        .get_or_insert_default()
        .extend(new.map(|&(from, to)| (base.wrapping_add(from), base.wrapping_add(to))));
}

/// The traps in `code`, that is at `base`, from there.
fn traps_of(code: &[u8], base: u64) -> Vec<(u64, u64)> {
    let end = base + code.len() as u64;
    traps()
        .into_iter()
        .filter(|(from, _)| (base..end).contains(from))
        .map(|(from, to)| (from - base, to.wrapping_sub(base)))
        .collect()
}

/// Code that has already been changed, for the next process that has the same.
struct Ready {
    before: Vec<u8>,
    after: Vec<u8>,
    detours: Vec<u8>,
    /// From the code to its detours.
    distance: u64,
    /// From the start of the code.
    traps: Vec<(u64, u64)>,
}

/// How what is known of the code that runs in another place is called.
#[cfg(target_os = "macos")]
const KNOWN: &str = "known";

/// Writes code after its changes, for [`Codes::load`]. `detours` tells where they are, and what they
/// have.
pub fn write(
    writer: &mut Writer,
    place: Spot,
    code: &[u8],
    detours: (u64, &[u8]),
) -> std::io::Result<()> {
    let all: Vec<u8> = traps_of(code, place.base)
        .iter()
        .flat_map(|t| [t.0.to_le_bytes(), t.1.to_le_bytes()])
        .flatten()
        .collect();
    let at = writer.pages(code)?;
    let numbers = [
        place.at,
        place.size,
        detours.0.wrapping_sub(place.base),
        writer.pages(detours.1)?,
        detours.1.len() as u64,
        writer.pages(&all)?,
        all.len() as u64 / 16,
        place.base,
    ];
    let path = numbers.map(|n| n.to_string()).join(":");
    writer.add(item(path, Piece::File(at, place.size)));
    Ok(())
}

fn item(path: String, what: Piece) -> Item {
    Item {
        path,
        mode: 0,
        user: 0,
        group: 0,
        changed: (0, 0),
        extra: None,
        what,
    }
}

/// All the code already changed in a container. All of it is the same wherever it is, if the
/// detours are at the same distance.
#[derive(Default)]
pub struct Codes {
    ready: Vec<Ready>,
    size: usize,
    /// What comes from files. There may be several, with the detours in other places.
    images: HashMap<Origin, Vec<Image>>,
    /// Where there is code in the file that is being put in memory, and where in it that starts.
    parts: Option<(Vec<Range<u64>>, u64)>,
    /// That file.
    file: Data,
    /// The last programs that have been put in memory.
    #[cfg(windows)]
    pub loaded: Vec<crate::elf::Loaded>,
    /// What is known of the code that runs in another place.
    #[cfg(target_os = "macos")]
    pub known: crate::low::Known,
}

impl Codes {
    /// Tells where there is code in the file that is going to memory, from `offset` on.
    pub fn look_in(&mut self, file: &Data, offset: u64) {
        self.parts = crate::elf::code(file).map(|parts| (parts, offset));
        self.file = file.same();
    }

    /// Forgets the file.
    pub fn look_anywhere(&mut self) {
        self.parts = None;
        self.file = Data::default();
    }

    /// The same for what is `after` that start.
    pub fn parts(&self, after: u64) -> Option<Vec<Range<usize>>> {
        let (parts, offset) = self.parts.as_ref()?;
        Some(self::after(parts, offset + after))
    }

    /// Where the functions that the file tells about are, in the same way.
    pub fn functions(&self, after: u64) -> Vec<Range<usize>> {
        let Some((_, offset)) = &self.parts else {
            return Vec::new();
        };
        self::after(&crate::elf::functions(&self.file), offset + after)
    }

    /// The whole pages, of the first `size` bytes, out of which there is no code.
    pub fn around(&self, size: u64) -> Range<u64> {
        const PAGE: u64 = crate::memory::PAGE;
        let Some(parts) = self.parts(0) else {
            return 0..size;
        };
        let start = parts.iter().map(|p| p.start as u64).min().unwrap_or(size);
        let end = parts.iter().map(|p| p.end as u64).max().unwrap_or(0);
        let start = (start / PAGE * PAGE).min(size);
        start..end.next_multiple_of(PAGE).clamp(start, size)
    }

    /// Tells that a part of the file is not going to memory with the rest.
    pub fn skip(&mut self, size: u64) {
        if let Some((_, offset)) = &mut self.parts {
            *offset += size;
        }
    }

    /// Too little to be worth it, and the most to keep.
    const LEAST: usize = 16 << 10;
    const MOST: usize = 256 << 20;

    /// Changes `code`, which is at `base`, if it was seen before. `room` tells whether the
    /// detours can be at an address, and gets them.
    pub fn reuse(
        &self,
        code: &mut [u8],
        base: u64,
        mut room: impl FnMut(u64, &[u8]) -> bool,
    ) -> bool {
        for ready in &self.ready {
            if ready.before != code {
                continue;
            }
            if ready.detours.is_empty() || room(base.wrapping_add(ready.distance), &ready.detours) {
                code.copy_from_slice(&ready.after);
                add_traps(&ready.traps, base);
                return true;
            }
        }
        false
    }

    /// Keeps code to use it again.
    pub fn keep(&mut self, before: Vec<u8>, code: &[u8], base: u64, detours: u64, bytes: &[u8]) {
        let size = before.len() * 2 + bytes.len();
        if before.len() < Self::LEAST || self.size + size > Self::MOST {
            return;
        }
        self.size += size;
        self.ready.push(Ready {
            before,
            after: code.to_vec(),
            detours: bytes.to_vec(),
            distance: detours.wrapping_sub(base),
            traps: traps_of(code, base),
        });
    }

    /// Which code can be used again by another container: the one made for the same slots.
    pub fn mark() -> String {
        let [block, pointer, scratch, other, second, canary, _] = thread::slot_numbers();
        let kind = if memory::is_for_narrow() {
            FOR_NARROW
        } else {
            "-"
        };
        let own = Self::own_mark();
        format!("{own}{kind}{block}-{pointer}-{scratch}-{other}-{second}-{canary}")
    }

    /// The part of it that is of this silobox: how it makes code, and where that code looks for
    /// what it needs, which the compiler may change with anything that is added there.
    fn own_mark() -> String {
        format!("{VERSION}x{:x}", thread::LAYOUT)
    }

    /// Whether a mark is of another silobox, which made code in another way.
    pub fn is_other(mark: &str) -> bool {
        mark.split('-').next() != Some(Self::own_mark().as_str())
    }

    /// Takes what other containers know of the code that runs in another place.
    #[cfg(target_os = "macos")]
    pub fn load_known(&mut self, section: Section) -> Option<()> {
        let (items, all) = crate::pack::open(section).ok()?;
        for item in items {
            if let (KNOWN, Piece::File(at, size)) = (item.path.as_str(), &item.what) {
                let end = at.checked_add(*size)?;
                self.known.load(all.get(*at as usize..end as usize)?);
            }
        }
        Some(())
    }

    /// Takes the code that there is already for the layer that starts at `start`.
    pub fn load(&mut self, start: u64, section: Section) -> Option<()> {
        let (items, all) = crate::pack::open(section).ok()?;
        for item in items {
            let numbers: Vec<u64> = item
                .path
                .split(':')
                .map(|n| n.parse().ok())
                .collect::<Option<_>>()?;
            let &[
                offset,
                size,
                distance,
                detours,
                detours_size,
                traps,
                traps_count,
                base,
            ] = &numbers[..]
            else {
                return None;
            };
            let Piece::File(at, _) = item.what else {
                return None;
            };
            let get = |at: u64, size: u64| all.get(at as usize..at.checked_add(size)? as usize);
            let words = get(traps, traps_count * 16)?.as_chunks::<8>().0;
            let words: Vec<_> = words.iter().map(|w| u64::from_le_bytes(*w)).collect();
            let image = Image {
                code: Pages::fixed(get(at, size)?)?,
                detours: match detours_size {
                    0 => None,
                    _ => Some(Pages::fixed(get(detours, detours_size)?)?),
                },
                distance,
                base,
                traps: Rc::new(words.as_chunks().0.iter().map(|&[a, b]| (a, b)).collect()),
            };
            let origin = (start + offset, size as usize, 0);
            self.images.entry(origin).or_default().push(image);
        }
        Some(())
    }

    /// The code of a layer that this container has changed, if there is any. With `all`, also the one
    /// that was changed before, if there is something new.
    pub fn places(&self, layer: &Range<u64>, all: bool) -> Vec<Spot> {
        // Only what is as in any other program.
        let is_common = |o: &Origin| layer.contains(&o.0) && o.2 >> 63 == 0;
        let images = self.images.iter().filter(|(o, _)| is_common(o));
        let images = images.flat_map(|(o, images)| images.iter().map(move |i| (o, i)));
        let place = |(origin, image): (&Origin, &Image)| Spot {
            at: origin.0 - layer.start,
            size: origin.1 as u64,
            base: image.base,
            distance: image.distance,
        };
        let (old, mut new): (Vec<_>, Vec<_>) = images.partition(|(_, i)| i.code.is_fixed());
        if all && !new.is_empty() {
            new.extend(old);
        }
        new.into_iter().map(place).collect()
    }

    /// Leaves what is known of the code that runs in another place, if there is something new. If it
    /// is wrong, programs are only slower.
    #[cfg(target_os = "macos")]
    pub fn save_known(
        &self,
        make: impl FnOnce() -> std::io::Result<File>,
    ) -> std::io::Result<bool> {
        let (known, is_new) = self.known.save();
        if !is_new {
            return Ok(false);
        }
        let mut writer = Writer::new(make()?)?;
        let at = writer.pages(&known)?;
        writer.add(item(KNOWN.into(), Piece::File(at, known.len() as u64)));
        writer.finish()?;
        Ok(true)
    }

    /// What there is for the code of a file that goes to `start`.
    pub fn images(&self, origin: &Origin, start: u64) -> Vec<Image> {
        let all = self.images.get(origin).into_iter().flatten();
        all.filter(|i| is_same_kind(i.base, start))
            .cloned()
            .collect()
    }

    /// Keeps the code of a file, for all the processes to have the same one. `detours` tells
    /// where they are, and what they have.
    pub fn keep_image(
        &mut self,
        origin: Origin,
        code: &[u8],
        base: u64,
        detours: (u64, &[u8]),
    ) -> Result<(), Errno> {
        let image = Image {
            code: Pages::with(code)?,
            detours: match detours.1 {
                [] => None,
                bytes => Some(Pages::with(bytes)?),
            },
            distance: detours.0.wrapping_sub(base),
            base,
            traps: Rc::new(traps_of(code, base)),
        };
        self.images.entry(origin).or_default().push(image);
        Ok(())
    }
}
