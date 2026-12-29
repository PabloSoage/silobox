//! Containers whose programs do not reach the kernel of the computer: another engine, the one that runs
//! Linux programs where there is no Linux, serves their system calls. A fault of the kernel is then of no
//! use to them, but in the few calls that this engine makes itself.
//!
//! That engine has each layer in only one file, and here they are folders. So they are put
//! together the first time, and what the container changes goes back to a folder when it ends.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use engine::Streams;
use silobox_common::{Pack, Piece, Program, Writer, packed};

pub use engine::worker;

/// Where a layer is in only one file.
const PACKED: &str = "flat";

/// Where the changes go until the container ends.
static CHANGES: OnceLock<PathBuf> = OnceLock::new();

/// Whether the container of this process is one of these.
pub fn is_on() -> bool {
    CHANGES.get().is_some()
}

/// Puts what there is in a folder in one file.
fn pack(from: &Path, to: File) -> io::Result<()> {
    let (items, pack) = Pack::open(from)?;
    let mut writer = packed::Writer::new(to)?;
    for item in items {
        match item.what {
            Piece::File(at, size) => writer.put(item, &mut pack.part(at, size)?)?,
            _ => writer.put(item, &mut io::empty())?,
        };
    }
    writer.finish()
}

/// The opposite.
fn unpack(from: &Path, to: &Path) -> io::Result<()> {
    let (items, pack) = packed::Pack::open(from)?;
    let mut writer = Writer::create(to)?;
    for item in items {
        match item.what {
            Piece::File(at, size) => writer.put(item, &mut pack.part(at, size)?)?,
            _ => writer.put(item, &mut io::empty())?,
        };
    }
    writer.finish()
}

/// The file of a layer, which is made if it is not there.
fn packed_layer(layer: &Path) -> io::Result<PathBuf> {
    let path = layer.with_extension(PACKED);
    if path.exists() {
        return Ok(path);
    }
    // Two containers may be doing it at once: each its own, and both are the same.
    let partial = layer.with_extension(format!("{PACKED}{}", std::process::id()));
    let done = File::create(&partial).and_then(|to| pack(layer, to));
    if let Err(e) = done.and_then(|()| fs::rename(&partial, &path)) {
        let _ = fs::remove_file(&partial);
        return Err(e);
    }
    Ok(path)
}

/// What there is to put in the container.
pub struct Files<'a> {
    /// Its layers, from the one of the base on.
    pub layers: &'a [PathBuf],
    /// What it had changed.
    pub changes: Option<&'a Path>,
    /// Its name.
    pub name: &'a str,
    /// Other names, with their addresses.
    pub hosts: &'a [(String, String)],
}

/// Runs a program and the ones that it starts, and returns its exit code. What it changes is left where
/// the program says.
pub fn run(
    files: &Files,
    program: &Program,
    streams: Streams,
    started: impl FnOnce(&engine::Started),
) -> Result<i32, String> {
    let bad = |e: io::Error| format!("the files of the container: {e}");
    let own = silobox_common::private_folder().map_err(bad)?;
    let (before, after) = (own.join("before"), own.join("after"));
    let _ = CHANGES.set(after.clone());
    let mut own_program = program.clone();
    own_program.save = program.save.as_ref().map(|_| after.clone());
    let code = (|| {
        let changes = files.changes.filter(|c| c.exists());
        if let Some(changes) = changes {
            File::create(&before)
                .and_then(|to| pack(changes, to))
                .map_err(bad)?;
        }
        let fill = |setup: &mut engine::Setup| {
            for layer in files.layers {
                setup.add_layer(&packed_layer(layer).map_err(bad)?)?;
            }
            if changes.is_some() {
                setup.add_changes(&before)?;
            }
            setup.add_system(files.name, files.hosts)
        };
        let code = engine::run(fill, &own_program, streams, started)?;
        if let Some(save) = &program.save
            && after.exists()
        {
            unpack(&after, save).map_err(bad)?;
        }
        Ok(code)
    })();
    let _ = fs::remove_dir_all(own);
    code
}

/// Leaves at `path` what the container has changed until now.
pub fn copy_changes(path: &Path) -> Result<(), String> {
    let folder = silobox_common::private_folder().map_err(|e| e.to_string())?;
    let file = folder.join("changes");
    let done = engine::copy_changes(&file)
        .and_then(|()| unpack(&file, path).map_err(|e| e.to_string()));
    let _ = fs::remove_dir_all(folder);
    done
}
