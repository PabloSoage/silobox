//! Changes code again, for other containers to have it already changed.
//!
//! What a container leaves for the next ones cannot be what the [inner half](crate::inner) says that
//! the code is: a program could have got into it, and through there into the others. It only tells
//! which code there was to change. A process that has never seen the container, and that can do as
//! little as those of the programs, changes it from what the layer has.

#![cfg_attr(
    unix,
    allow(clippy::unnecessary_cast, reason = "handles are pointers in Windows")
)]

use std::fs::File;
use std::io::{ErrorKind, Result as Done};
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use silobox_common::packed::Writer;
use silobox_common::{Piece, list};

use crate::codes::{self, Codes, FOR_NARROW, Spot};
use crate::jail::{self, Cell};
use crate::memory::PAGE;
use crate::wire::{self, Raw, Section};
use crate::{WORKER, elf, limits, memory, pack, rewrite, shared};

/// What the process gets as its first argument.
pub const NAME: &str = "codes";
/// The most that it may take. The largest programs need a second.
const PATIENCE: Duration = Duration::from_secs(60);
/// How many times the size of its layer the code may take.
const TIMES: u64 = 4;

#[derive(Serialize, Deserialize)]
struct Work {
    layer: Section,
    to: usize,
    /// How the others have the code.
    mark: String,
    places: Vec<Spot>,
}

/// Leaves in `to` the code of these places of a layer.
pub fn make(layer: &Path, mut places: Vec<Spot>, to: &File) -> Result<(), String> {
    let bad = |e: std::io::Error| e.to_string();
    let section = pack::section(layer)?;
    places.sort_unstable();
    places.dedup();
    let most = (section.1 as u64).saturating_mul(TIMES);
    let mut size = 0_u64;
    places.retain(|p| {
        size = size.saturating_add(p.size);
        size <= most
    });
    let (theirs, mut orders) = wire::pipe().map_err(bad)?;
    let nowhere = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let nowhere = File::options().write(true).open(nowhere).map_err(bad)?;
    let handles = vec![section.0 as wire::HANDLE, theirs.raw(), to.raw()];
    let jail = Cell::new()?.for_supervisor(limits::own_job()?, handles, nowhere, true)?;
    let process = jail.start(&[WORKER, NAME, &(theirs.raw() as usize).to_string()])?;
    drop((jail, theirs));
    let work = Work {
        layer: section,
        to: to.raw() as usize,
        mark: Codes::mark(),
        places,
    };
    let sent = wire::send(&mut orders, &work);
    let until = Instant::now() + PATIENCE;
    let status = loop {
        match process.status() {
            Some(status) => break Some(status),
            None if sent.is_err() || Instant::now() > until => break None,
            None => std::thread::sleep(Duration::from_millis(1)),
        }
    };
    shared::close_section(section);
    if status == Some(0) {
        return Ok(());
    }
    process.kill();
    process.wait();
    Err(format!("it ended with {status:?}"))
}

/// The process.
pub fn run(from: usize) -> Result<(), String> {
    jail::lock_programs()?;
    let work: Work = wire::receive_all(&mut wire::take(from)).map_err(|e| e.to_string())?;
    if work.mark.contains(FOR_NARROW) {
        memory::be_for_narrow();
    }
    if work.mark != Codes::mark() {
        return Err("two processes have not started in the same way".into());
    }
    let all = shared::look_at(work.layer)?;
    write(all, &work.places, wire::take(work.to)).map_err(|e| e.to_string())
}

fn write(all: &[u8], places: &[Spot], to: File) -> Done<()> {
    let bad = || std::io::Error::from(ErrorKind::InvalidData);
    let mut files: Vec<_> = list(all)
        .ok_or_else(bad)?
        .into_iter()
        .filter_map(|item| match item.what {
            Piece::File(at, size) => Some((at, at.checked_add(size)?)),
            _ => None,
        })
        .collect();
    files.sort_unstable();
    let mut writer = Writer::new(to)?;
    for &place in places {
        let next = files.partition_point(|f| f.0 <= place.at);
        let file = next.checked_sub(1).map(|i| files[i]);
        let Some((start, end)) = file.filter(|f| place.at < f.1) else {
            continue;
        };
        let file = all.get(start as usize..end as usize).ok_or_else(bad)?;
        // Until the end of its last page.
        let is_right = place.size != 0
            && place.size.is_multiple_of(PAGE)
            && place.at.is_multiple_of(PAGE)
            && place.size <= end.next_multiple_of(PAGE) - place.at
            && place.base < 1 << 47;
        if !is_right {
            continue;
        }
        let there = &all[place.at as usize..];
        let mut code = vec![0; place.size as usize];
        let size = code.len().min(there.len());
        code[..size].copy_from_slice(&there[..size]);

        let offset = place.at - start;
        let parts = elf::code(file).map(|parts| codes::after(&parts, offset));
        let functions = || codes::after(&elf::functions(file), offset);
        codes::set_traps(&[]);
        let mut detours = (place.base, Vec::new());
        let is_narrow = elf::is_narrow(file);
        if let Some(plan) = rewrite::plan(&code, place.base, is_narrow, parts, functions) {
            if plan.room() != 0 {
                detours.0 = place.base.wrapping_add(place.distance);
            }
            match plan.apply(&mut code, detours.0) {
                Some(bytes) => detours.1 = bytes,
                // They are too far.
                None => continue,
            }
        }
        codes::write(&mut writer, place, &code, (detours.0, &detours.1))?;
    }
    writer.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use silobox_common::Item;

    #[test]
    fn only_what_is_in_a_file_is_changed() {
        const SIZE: u64 = 4 * PAGE;
        let folder = std::env::temp_dir().join(format!("silobox-again-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let (layer, out) = (folder.join("layer"), folder.join("out"));
        let mut writer = Writer::create(&layer).unwrap();
        let at = writer.pages(&vec![0x90; SIZE as usize]).unwrap();
        writer.add(Item {
            path: "a".into(),
            mode: 0,
            user: 0,
            group: 0,
            changed: (0, 0),
            extra: None,
            what: Piece::File(at, SIZE),
        });
        writer.finish().unwrap();
        let spot = |at, size, base, distance| Spot {
            at,
            size,
            base,
            distance,
        };
        let good = spot(at + PAGE, PAGE, 0x40_0000, 0);
        let spots = [
            good,
            spot(at, SIZE + PAGE, 0x40_0000, 0),
            spot(at + 1, PAGE, 0x40_0000, 0),
            spot(at, 0, 0x40_0000, 0),
            spot(0, PAGE, 0x40_0000, 0),
            spot(at + SIZE, PAGE, 0x40_0000, 0),
            spot(u64::MAX - PAGE + 1, PAGE, 0x40_0000, 0),
            spot(at, PAGE, u64::MAX, u64::MAX),
        ];
        let all = std::fs::read(&layer).unwrap();
        write(&all, &spots, File::create(&out).unwrap()).unwrap();
        let out = std::fs::read(&out).unwrap();
        let made = list(&out).unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        assert_eq!(made.len(), 1);
        let start = format!("{}:{}:", good.at, good.size);
        assert!(made[0].path.starts_with(&start), "{}", made[0].path);
        // Nothing to do in it.
        let Piece::File(at, size) = made[0].what else {
            panic!("no code");
        };
        assert_eq!(size, PAGE);
        assert!(
            out[at as usize..][..PAGE as usize]
                .iter()
                .all(|b| *b == 0x90)
        );
    }
}
