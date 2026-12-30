//! Layers in only one file each, as the other engine and the machines want them. Here they are folders.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use silobox_common::{Pack, Piece, Writer, packed};

/// Where a layer is in only one file.
const PACKED: &str = "flat";

/// Puts what there is in a folder in one file.
pub fn pack(from: &Path, to: File) -> io::Result<()> {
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
pub fn unpack(from: &Path, to: &Path) -> io::Result<()> {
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
pub fn packed_layer(layer: &Path) -> io::Result<PathBuf> {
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

/// Unpacks a file in the place of a folder. Half of it is never taken for all.
pub fn replace(from: &Path, to: &Path) -> io::Result<()> {
    let partial = to.with_extension("partial");
    unpack(from, &partial)?;
    if to.exists() {
        silobox_common::discard(to)?;
    }
    fs::rename(&partial, to)
}

/// Runs something with the layers of a container, what it had changed and where it is to leave that, all of them as files.
pub fn flat(
    layers: &[PathBuf],
    changes: Option<&Path>,
    save: Option<&Path>,
    run: impl FnOnce(&[PathBuf], Option<&Path>, Option<&Path>) -> Result<i32, String>,
) -> Result<i32, String> {
    let bad = |e: io::Error| format!("the files of the container: {e}");
    let own = silobox_common::private_folder().map_err(bad)?;
    let (before, after) = (own.join("before"), own.join("after"));
    let code = (|| {
        let all = layers.iter().map(|l| packed_layer(l).map_err(bad));
        let all = all.collect::<Result<Vec<_>, _>>()?;
        let changes = changes.filter(|c| c.exists());
        if let Some(changes) = changes {
            let to = File::create(&before).map_err(bad)?;
            pack(changes, to).map_err(bad)?;
        }
        let code = run(
            &all,
            changes.map(|_| before.as_path()),
            save.map(|_| after.as_path()),
        )?;
        if let Some(save) = save
            && after.exists()
        {
            replace(&after, save).map_err(bad)?;
            if let Some(old) = changes.filter(|c| *c != save) {
                silobox_common::discard(old).map_err(bad)?;
            }
        }
        Ok(code)
    })();
    let _ = fs::remove_dir_all(own);
    code
}

/// Leaves in a folder what something leaves in a file.
pub fn unflat(path: &Path, leave: impl FnOnce(&Path) -> Result<(), String>) -> Result<(), String> {
    let folder = silobox_common::private_folder().map_err(|e| e.to_string())?;
    let file = folder.join("changes");
    let done = leave(&file).and_then(|()| unpack(&file, path).map_err(|e| e.to_string()));
    let _ = fs::remove_dir_all(folder);
    done
}
