//! Layers of images, ready to be used: a file with the contents of all the files of a layer, one
//! after another, and the list of what there is.
//!
//! All the processes of a container have it in memory, so opening a container copies nothing.
//! What programs may map starts at a page.

use std::fs::OpenOptions;
use std::ops::Range;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use silobox_common::{Item, Piece, list};

use crate::data::{Data, STORE};
use crate::errno::Errno;
use crate::kernel::Kernel;
use crate::rewrite::Codes;
use crate::shared;
use crate::wire::{self, Section, Step, Want};

/// Opens a pack for the processes of a container.
pub fn section(path: &Path) -> Result<Section, String> {
    const READ_AND_RUN: u32 = 0xa000_0000;
    let file = OpenOptions::new().access_mode(READ_AND_RUN).open(path);
    let section = file.and_then(|f| shared::section_for_all(&f));
    section.map_err(|e| format!("{}: {e}", path.display()))
}

/// Puts a pack in the memory of all the processes, and returns its list and all of it.
pub fn open(section: Section) -> Result<(Vec<Item>, &'static [u8]), String> {
    let all = shared::add_section(section)?;
    let items = list(all).ok_or("a layer is damaged")?;
    Ok((items, all))
}

/// Where the layers of this container are in the store.
static LAYERS: Mutex<Vec<Range<u64>>> = Mutex::new(Vec::new());

fn layers() -> MutexGuard<'static, Vec<Range<u64>>> {
    LAYERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The files with code for a layer that this Windows and this silobox can use, and the start of
/// the name of a new one. Takes away those of other versions of silobox.
pub fn codes_of(layer: &Path) -> (Vec<PathBuf>, String) {
    let name = layer.file_name().unwrap_or_default().to_string_lossy();
    let start = format!("{name}.code-{}-", Codes::mark());
    let folder = layer.parent().unwrap_or(Path::new("."));
    let mut out: Vec<_> = std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .inspect(|e| {
            let found = e.file_name().to_string_lossy().into_owned();
            let mark = found.strip_prefix(&format!("{name}.code-"));
            if mark.is_some_and(Codes::is_other) {
                let _ = std::fs::remove_file(e.path());
            }
        })
        .filter(|e| e.file_name().to_string_lossy().starts_with(&start))
        .map(|e| e.path())
        .filter(|p| p.extension().is_none_or(|e| e != "new"))
        .collect();
    out.sort();
    (out, start)
}

/// Where to write code for a layer.
pub fn new_code(layer: &Path) -> PathBuf {
    let folder = layer.parent().unwrap_or(Path::new("."));
    let time = std::time::UNIX_EPOCH.elapsed().map_or(0, |t| t.as_nanos());
    folder.join(format!("{}{time:x}.new", codes_of(layer).1))
}

/// Leaves for others the code that has been written there, if it went well.
pub fn keep_code(layer: &Path, partial: &Path, well: bool) {
    if !well {
        let _ = std::fs::remove_file(partial);
        return;
    }
    let old = codes_of(layer).0;
    if std::fs::rename(partial, partial.with_extension("")).is_ok() {
        // The new one has them all. Those that others are using stay for now.
        for old in old {
            let _ = std::fs::remove_file(old);
        }
    }
}

/// Leaves the code that has been changed for this container, for the next ones not to do it
/// again. It does not matter if it cannot be done.
pub fn save_codes() {
    for (i, range) in layers().iter().enumerate() {
        let make = || {
            let file = wire::ask_file(&Want::Code(i));
            file.map_err(|_| std::io::ErrorKind::PermissionDenied.into())
        };
        let done = shared::kernel(|k| k.codes.save(range.clone(), make));
        if !matches!(done, Ok(false)) {
            let _ = wire::ask::<()>(&Want::CodeDone(i, done.is_ok()));
        }
    }
}

/// What each layer has, and the address where it starts.
pub fn lists() -> Vec<(Vec<Item>, u64)> {
    let all = layers();
    let lists = all.iter().filter_map(|range| {
        let start = STORE + range.start as usize;
        let size = (range.end - range.start) as usize;
        // SAFETY: the layer is there until the process ends, and does not change.
        let all = unsafe { std::slice::from_raw_parts(start as *const u8, size) };
        Some((list(all)?, start as u64))
    });
    lists.collect()
}

/// Puts the files of a container.
pub fn fill(k: &mut Kernel, steps: Vec<Step>) -> Result<(), String> {
    for step in steps {
        match step {
            Step::Layer(layer, codes) => {
                let all = add(k, layer)?;
                let start = (all.as_ptr() as usize - STORE) as u64;
                for code in codes {
                    let _ = k.codes.load(start, code);
                }
                shared::privately(|| layers().push(start..start + all.len() as u64));
            }
            Step::Changes(layer) => drop(add(k, layer)?),
            Step::System(name, hosts, servers) => {
                k.tree.add_devices()?;
                k.tree.add_proc()?;
                k.net.name.clone_from(&name);
                let own = k.net.own();
                crate::inner::add_host_files(&mut k.tree, own, &name, &hosts, &servers)?;
            }
        }
    }
    Ok(())
}

fn add(k: &mut Kernel, layer: Section) -> Result<&'static [u8], String> {
    let bad = |what: &str| format!("a layer: {what}");
    let (items, all) = open(layer)?;
    for item in items {
        let data = match item.what {
            Piece::File(at, size) => {
                let end = at.checked_add(size).ok_or_else(|| bad("damaged"))?;
                let bytes = all.get(at as usize..end as usize);
                Data::fixed(bytes.ok_or_else(|| bad("damaged"))?)
            }
            _ => Data::default(),
        };
        let name = item.path.clone();
        match k.tree.apply(item, data) {
            // Another name for something that is not there: nothing to be done.
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(bad(&format!("{name}: {e:?}"))),
        }
    }
    Ok(all)
}
