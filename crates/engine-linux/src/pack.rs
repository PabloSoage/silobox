//! Layers of images, ready to be used: a file with the contents of all the files of a layer, one
//! after another, and the list of what there is.
//!
//! All the processes of a container have it in memory, so opening a container copies nothing.
//! What programs may map starts at a page.

use std::ops::Range;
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
    shared::section_for_all(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Puts a pack in the memory of all the processes, and returns its list and all of it.
pub fn open(section: Section) -> Result<(Vec<Item>, &'static [u8]), String> {
    let all = shared::add_section(section)?;
    let items = list(all).ok_or("a layer is damaged")?;
    Ok((items, all))
}

/// Where the layers of this container are in the store, and how many files with code each has.
static LAYERS: Mutex<Vec<(Range<u64>, usize)>> = Mutex::new(Vec::new());

fn layers() -> MutexGuard<'static, Vec<(Range<u64>, usize)>> {
    LAYERS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The files with code for a layer that this Windows and this silobox can use, or with what is `known`
/// of it, and the start of the name of a new one. Takes away those of other versions of silobox.
pub fn codes_of(layer: &Path, known: bool) -> (Vec<PathBuf>, String) {
    let name = layer.file_name().unwrap_or_default().to_string_lossy();
    let kind = if known { "known-" } else { "" };
    let start = format!("{name}.code-{}-{kind}", Codes::mark());
    let is_it = |found: &str| {
        let rest = found.strip_prefix(&start);
        rest.is_some_and(|rest| known || !rest.starts_with("known-"))
    };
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
        .filter(|e| is_it(&e.file_name().to_string_lossy()))
        .map(|e| e.path())
        .filter(|p| p.extension().is_none_or(|e| e != "new"))
        .collect();
    out.sort();
    (out, start)
}

/// Where to write code for a layer.
pub fn new_code(layer: &Path, known: bool) -> PathBuf {
    let folder = layer.parent().unwrap_or(Path::new("."));
    let time = std::time::UNIX_EPOCH.elapsed().map_or(0, |t| t.as_nanos());
    folder.join(format!("{}{time:x}.new", codes_of(layer, known).1))
}

/// Leaves for others the code that has been written there, if it went well. If it is `all` that there
/// is, instead of the files that there were.
pub fn keep_code(layer: &Path, partial: &Path, well: bool, all: bool) {
    if !well {
        let _ = std::fs::remove_file(partial);
        return;
    }
    let name = partial.file_name().unwrap_or_default().to_string_lossy();
    let old = codes_of(layer, name.contains("-known-")).0;
    if std::fs::rename(partial, partial.with_extension("")).is_ok() && all {
        // Those that others are using stay for now.
        for old in old {
            let _ = std::fs::remove_file(old);
        }
    }
}

/// Leaves the code that has been changed for this container, for the next ones not to do it
/// again. It does not matter if it cannot be done.
pub fn save_codes() {
    /// With so many files for a layer, one with all takes their place.
    const MANY: usize = 6;
    /// The most that fit in a question.
    const MOST: usize = 20_000;
    let layers = layers();
    for (i, (range, files)) in layers.iter().enumerate() {
        let all = *files >= MANY;
        let mut places = shared::kernel(|k| {
            let places = k.codes.places(range, all);
            shared::privately(|| places.clone())
        });
        places.truncate(MOST);
        if !places.is_empty() {
            let _ = wire::ask::<()>(&Want::Codes(i, places, all));
        }
    }
    #[cfg(target_os = "macos")]
    if let Some(last) = layers.len().checked_sub(1) {
        let make = || {
            let file = wire::ask_file(&Want::Known(last));
            file.map_err(|_| std::io::ErrorKind::PermissionDenied.into())
        };
        let done = shared::kernel(|k| k.codes.save_known(make));
        if !matches!(done, Ok(false)) {
            let _ = wire::ask::<()>(&Want::KnownDone(last, done.is_ok()));
        }
    }
}

/// What each layer has, and the address where it starts.
pub fn lists() -> Vec<(Vec<Item>, u64)> {
    let all = layers();
    let lists = all.iter().filter_map(|(range, _)| {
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
            Step::Layer(layer, codes, known) => {
                let all = add(k, layer)?;
                let start = (all.as_ptr() as usize - STORE) as u64;
                let files = codes.len();
                for code in codes {
                    let _ = k.codes.load(start, code);
                }
                #[cfg(target_os = "macos")]
                for section in known {
                    let _ = k.codes.load_known(section);
                }
                #[cfg(not(target_os = "macos"))]
                drop(known);
                let range = start..start + all.len() as u64;
                shared::privately(|| layers().push((range, files)));
            }
            Step::Changes(layer) => drop(add(k, layer)?),
            Step::System(name, hosts, servers) => {
                k.tree.add_devices()?;
                k.tree.add_proc()?;
                k.net.name.clone_from(&name);
                let own = k.net.own();
                // Without a way out nobody could answer, and it is better to know it at once.
                let servers = if k.net.inside { Vec::new() } else { servers };
                shared::privately(|| k.net.servers.clone_from(&servers));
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
