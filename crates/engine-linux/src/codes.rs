//! The code of programs that has already been changed, for others to have it.

use std::collections::HashMap;
use std::fs::File;
use std::ops::Range;
use std::rc::Rc;
use std::sync::{Mutex, PoisonError};

use silobox_common::{Item, Piece, Writer};

use crate::data::{Data, Pages};
use crate::errno::Errno;
use crate::rewrite::VERSION;
use crate::thread;
use crate::wire::Section;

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
#[cfg_attr(target_os = "macos", expect(dead_code, reason = "only for Windows"))]
pub fn trap(address: u64) -> Option<u64> {
    let traps = TRAPS.lock().unwrap_or_else(PoisonError::into_inner);
    traps.as_ref()?.get(&address).copied()
}

/// Where code comes from: the place in the section of the files, the size, and what tells the
/// contents from the ones that there have been there before.
pub type Origin = (u64, usize, u64);

/// Code of a file as it is after the changes, for processes to have it without a copy.
#[derive(Clone)]
pub struct Image {
    /// The code.
    pub code: Rc<Pages>,
    /// Its detours, and how far from it they have to be.
    pub detours: Option<Rc<Pages>>,
    /// The same.
    pub distance: u64,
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
const KNOWN: &str = "known";

fn item(path: String, what: Piece) -> Item {
    Item {
        path,
        mode: 0,
        user: 0,
        group: 0,
        changed: (0, 0),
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
        let from = |at: u64| at.saturating_sub(offset + after) as usize;
        let parts = parts.iter().map(|p| from(p.start)..from(p.end));
        Some(parts.filter(|p| !p.is_empty()).collect())
    }

    /// Where the functions that the file tells about are, in the same way.
    pub fn functions(&self, after: u64) -> Vec<Range<usize>> {
        let Some((_, offset)) = &self.parts else {
            return Vec::new();
        };
        let from = |at: u64| at.saturating_sub(offset + after) as usize;
        let all = crate::elf::functions(&self.file).into_iter();
        let all = all.map(|f| from(f.start)..from(f.end));
        all.filter(|f| !f.is_empty()).collect()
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
        format!("{VERSION}-{block}-{pointer}-{scratch}-{other}-{second}-{canary}")
    }

    /// Whether a mark is of another silobox, which made code in another way.
    pub fn is_other(mark: &str) -> bool {
        mark.split('-').next() != Some(VERSION.to_string().as_str())
    }

    /// Takes the code that other containers have left for the layer that starts at `start`.
    pub fn load(&mut self, start: u64, section: Section) -> Option<()> {
        let (items, all) = crate::pack::open(section).ok()?;
        for item in items {
            #[cfg(target_os = "macos")]
            if let (KNOWN, Piece::File(at, size)) = (item.path.as_str(), &item.what) {
                let end = at.checked_add(*size)?;
                self.known.load(all.get(*at as usize..end as usize)?);
                continue;
            }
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
                traps: Rc::new(words.as_chunks().0.iter().map(|&[a, b]| (a, b)).collect()),
            };
            let origin = (start + offset, size as usize, 0);
            self.images.entry(origin).or_default().push(image);
        }
        Some(())
    }

    /// Leaves the code of a layer for other containers, if there is something new. The `last` one
    /// also has what is of no layer.
    pub fn save(
        &self,
        layer: Range<u64>,
        last: bool,
        make: impl FnOnce() -> std::io::Result<File>,
    ) -> std::io::Result<bool> {
        let mine = || {
            // Only what is as in any other program.
            let is_common = |o: &Origin| layer.contains(&o.0) && o.2 >> 63 == 0;
            let all = self.images.iter().filter(move |(o, _)| is_common(o));
            all.flat_map(|(o, images)| images.iter().map(move |i| (o, i)))
        };
        #[cfg(target_os = "macos")]
        let (known, is_new) = if last {
            self.known.save()
        } else {
            Default::default()
        };
        #[cfg(not(target_os = "macos"))]
        let (known, is_new) = (Vec::new(), last && false);
        if !is_new && mine().all(|(_, image)| image.code.is_fixed()) {
            return Ok(false);
        }
        let mut writer = Writer::new(make()?)?;
        if !known.is_empty() {
            let at = writer.pages(&known)?;
            writer.add(item(KNOWN.into(), Piece::File(at, known.len() as u64)));
        }
        for (origin, image) in mine() {
            let mut put = |bytes: &[u8]| writer.pages(bytes);
            let code = put(image.code.bytes())?;
            let detours = image.detours.as_ref().map_or(&[][..], |d| d.bytes());
            let detours = (put(detours)?, detours.len());
            let traps: Vec<u8> = image
                .traps
                .iter()
                .flat_map(|t| [t.0.to_le_bytes(), t.1.to_le_bytes()])
                .flatten()
                .collect();
            let traps = (put(&traps)?, image.traps.len());
            let path = format!(
                "{}:{}:{}:{}:{}:{}:{}",
                origin.0 - layer.start,
                origin.1,
                image.distance,
                detours.0,
                detours.1,
                traps.0,
                traps.1
            );
            writer.add(item(path, Piece::File(code, origin.1 as u64)));
        }
        writer.finish()?;
        Ok(true)
    }

    /// What there is for the code of a file.
    pub fn images(&self, origin: &Origin) -> Vec<Image> {
        self.images.get(origin).cloned().unwrap_or_default()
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
            traps: Rc::new(traps_of(code, base)),
        };
        self.images.entry(origin).or_default().push(image);
        Ok(())
    }
}
