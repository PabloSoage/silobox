//! The writable layer of a container, and the view that joins it with the image.

use std::io::Write;
use std::path::{Path, PathBuf};

use windows_sys::core::GUID;

use crate::export::{list_changes, write_tar};
use crate::timing::mark;
use crate::types::{Change, Error};
use crate::win::{check, wide};

#[repr(C)]
struct DriverInfo {
    flavour: i32,
    home: *const u16,
}

#[repr(C)]
struct LayerDescriptor {
    id: GUID,
    flags: u32,
    path: *const u16,
}

windows_link::link!("vmcompute.dll" "system" fn NameToGuid(name: *const u16, id: *mut GUID) -> i32);
windows_link::link!("vmcompute.dll" "system" fn CreateSandboxLayer(info: *const DriverInfo, id: *const u16, parent: usize, layers: *const LayerDescriptor, count: u32) -> i32);
windows_link::link!("vmcompute.dll" "system" fn ImportLayer(info: *const DriverInfo, id: *const u16, path: *const u16, layers: *const LayerDescriptor, count: u32) -> i32);
windows_link::link!("vmcompute.dll" "system" fn ExportLayer(info: *const DriverInfo, id: *const u16, path: *const u16, layers: *const LayerDescriptor, count: u32) -> i32);
windows_link::link!("vmcompute.dll" "system" fn ActivateLayer(info: *const DriverInfo, id: *const u16) -> i32);
windows_link::link!("vmcompute.dll" "system" fn PrepareLayer(info: *const DriverInfo, id: *const u16, layers: *const LayerDescriptor, count: u32) -> i32);
windows_link::link!("vmcompute.dll" "system" fn GetLayerMountPath(info: *const DriverInfo, id: *const u16, length: *mut usize, buffer: *mut u16) -> i32);
windows_link::link!("vmcompute.dll" "system" fn UnprepareLayer(info: *const DriverInfo, id: *const u16) -> i32);
windows_link::link!("vmcompute.dll" "system" fn DeactivateLayer(info: *const DriverInfo, id: *const u16) -> i32);
windows_link::link!("vmcompute.dll" "system" fn DestroyLayer(info: *const DriverInfo, id: *const u16) -> i32);

/// Calls `f` with the driver silobox uses (the file system filter) and no home directory.
fn with_driver<T>(f: impl FnOnce(*const DriverInfo) -> T) -> T {
    let home = 0u16;
    f(&DriverInfo {
        flavour: 1,
        home: &home,
    })
}

/// Identifier the service gives to the layer in `path`, from the name of its directory.
fn layer_id(path: &Path) -> Result<GUID, Error> {
    let name = path
        .file_name()
        .ok_or_else(|| Error::Layer(format!("{}: no name", path.display())))?;
    let mut id = GUID::from_u128(0);
    // SAFETY: the name is NUL-terminated and `id` is writable.
    check("NameToGuid", unsafe {
        NameToGuid(wide(name).as_ptr(), &mut id)
    })?;
    Ok(id)
}

/// The parents of a layer, as the service wants them: nearest first.
pub(crate) struct Parents {
    // What the descriptors point to. Moving the vectors does not move their contents.
    _names: Vec<Vec<u16>>,
    layers: Vec<LayerDescriptor>,
}

impl Parents {
    pub(crate) fn new(paths: &[PathBuf]) -> Result<Self, Error> {
        let names: Vec<Vec<u16>> = paths.iter().map(wide).collect();
        let layers = paths
            .iter()
            .zip(&names)
            .map(|(path, name)| {
                Ok(LayerDescriptor {
                    id: layer_id(path)?,
                    flags: 0,
                    path: name.as_ptr(),
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(Self {
            _names: names,
            layers,
        })
    }

    fn count(&self) -> u32 {
        self.layers.len() as u32
    }
}

/// Has Windows turn the unpacked layer in `staging` into the layer `target`.
pub(crate) fn import_layer(target: &Path, staging: &Path, parents: &Parents) -> Result<(), Error> {
    // SAFETY: the driver, the NUL-terminated paths and the descriptors outlive the call.
    check("ImportLayer", unsafe {
        with_driver(|d| {
            ImportLayer(
                d,
                wide(target).as_ptr(),
                wide(staging).as_ptr(),
                parents.layers.as_ptr(),
                parents.count(),
            )
        })
    })
}

pub(crate) fn format_guid(id: &GUID) -> String {
    let d = id.data4;
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        id.data1, id.data2, id.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    )
}

/// How far the scratch layer got, so that dropping it undoes exactly that.
#[derive(PartialEq, PartialOrd)]
enum Stage {
    Created,
    Active,
    Prepared,
}

/// The writable layer of one container, mounted. Dropping it unmounts it and, unless it is
/// [kept](Scratch::keep), deletes it.
pub struct Scratch {
    keep: bool,
    path: Vec<u16>,
    stage: Stage,
    volume: String,
    parents: Vec<(String, PathBuf)>,
}

impl Scratch {
    /// Creates a scratch layer in `path`, which must not exist, over `parents`, ordered from
    /// the nearest to the base.
    pub fn create(path: &Path, parents: &[PathBuf]) -> Result<Self, Error> {
        let layers = Parents::new(parents)?;
        let id = wide(path);

        // SAFETY: the driver, the NUL-terminated paths and the descriptors all outlive
        // the call.
        check("CreateSandboxLayer", unsafe {
            with_driver(|d| {
                CreateSandboxLayer(d, id.as_ptr(), 0, layers.layers.as_ptr(), layers.count())
            })
        })?;
        mark("CreateSandboxLayer");
        Self::mount(id, &layers, parents, false)
    }

    /// Mounts again the layer in `path`, made earlier over the same `parents`. It is kept if
    /// this fails.
    pub fn open(path: &Path, parents: &[PathBuf]) -> Result<Self, Error> {
        Self::mount(wide(path), &Parents::new(parents)?, parents, true)
    }

    fn mount(
        path: Vec<u16>,
        layers: &Parents,
        parents: &[PathBuf],
        keep: bool,
    ) -> Result<Self, Error> {
        let mut scratch = Self {
            keep,
            path,
            stage: Stage::Created,
            volume: String::new(),
            parents: layers
                .layers
                .iter()
                .map(|l| format_guid(&l.id))
                .zip(parents.iter().cloned())
                .collect(),
        };
        let id = scratch.path.as_ptr();
        // SAFETY: as above.
        check("ActivateLayer", unsafe {
            with_driver(|d| ActivateLayer(d, id))
        })?;
        scratch.stage = Stage::Active;
        mark("ActivateLayer");
        // SAFETY: as above.
        check("PrepareLayer", unsafe {
            with_driver(|d| PrepareLayer(d, id, layers.layers.as_ptr(), layers.count()))
        })?;
        scratch.stage = Stage::Prepared;
        mark("PrepareLayer");
        scratch.volume = scratch.mount_path()?;
        mark("GetLayerMountPath");
        Ok(scratch)
    }

    fn mount_path(&self) -> Result<String, Error> {
        // It is always `\\?\Volume{…}`. Asking for the length first takes as long as the answer.
        let mut buffer = [0u16; 260];
        let mut length = buffer.len();
        // SAFETY: the buffer has the length given.
        check("GetLayerMountPath", unsafe {
            with_driver(|d| {
                GetLayerMountPath(d, self.path.as_ptr(), &mut length, buffer.as_mut_ptr())
            })
        })?;
        let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        Ok(String::from_utf16_lossy(&buffer[..end]))
    }

    /// Makes it stay on disk when dropped, for [`Scratch::open`].
    pub fn keep(&mut self) {
        self.keep = true;
    }

    /// Writes what changed over the parents to `out`, as the tar of a layer, and deletes the
    /// container's own. `staging` is a directory to use meanwhile, which must not exist. The
    /// container must have ended. Directories of the root called as in `skip` are left out.
    pub fn export(self, staging: &Path, skip: &[&str], out: impl Write) -> Result<(), Error> {
        self.exported(staging, |_| write_tar(staging, skip, out))
    }

    /// The files that changed over the parents: whether each is new, changed or gone, and its
    /// path from the root. The same as for [`Scratch::export`] goes for the rest.
    pub fn changes(self, staging: &Path) -> Result<Vec<(Change, String)>, Error> {
        self.exported(staging, |parents| list_changes(staging, parents))
    }

    /// Writes the changes to `staging`, as Windows does, for `then` to do something with them.
    fn exported<T>(
        mut self,
        staging: &Path,
        then: impl FnOnce(&[PathBuf]) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let id = self.path.as_ptr();
        // SAFETY: the path is NUL-terminated and the layer is prepared.
        check("UnprepareLayer", unsafe {
            with_driver(|d| UnprepareLayer(d, id))
        })?;
        self.stage = Stage::Active;
        let paths: Vec<_> = self.parents.iter().map(|(_, path)| path.clone()).collect();
        let parents = Parents::new(&paths)?;
        std::fs::create_dir(staging)?;
        // SAFETY: the driver, the NUL-terminated paths and the descriptors outlive the call.
        let exported = check("ExportLayer", unsafe {
            with_driver(|d| {
                ExportLayer(
                    d,
                    id,
                    wide(staging).as_ptr(),
                    parents.layers.as_ptr(),
                    parents.count(),
                )
            })
        });
        mark("ExportLayer");
        let result = exported.and_then(|()| then(&paths));
        mark("changes read");
        std::fs::remove_dir_all(staging)?;
        result
    }

    /// Leaves it mounted, for [`discard_abandoned`] to delete.
    pub fn leave(self) {
        std::mem::forget(self);
    }

    /// Volume with the container's file system.
    pub fn volume(&self) -> &str {
        &self.volume
    }

    /// Identifier and directory of each parent, nearest first.
    pub fn parents(&self) -> impl Iterator<Item = (&str, &Path)> {
        self.parents
            .iter()
            .map(|(id, p)| (id.as_str(), p.as_path()))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let id = self.path.as_ptr();
        let report = |call: &str, code: i32| {
            if let Err(e) = check(call, code) {
                eprintln!("silobox: cleaning up: {e}");
            }
            mark(call);
        };
        if self.stage >= Stage::Prepared {
            // SAFETY: the path is NUL-terminated and the layer is prepared.
            report("UnprepareLayer", unsafe {
                with_driver(|d| UnprepareLayer(d, id))
            });
        }
        if self.stage >= Stage::Active {
            // SAFETY: the path is NUL-terminated and the layer is active.
            report("DeactivateLayer", unsafe {
                with_driver(|d| DeactivateLayer(d, id))
            });
        }
        if self.keep {
            return;
        }
        // SAFETY: the path is NUL-terminated and names the layer this value created.
        report("DestroyLayer", unsafe {
            with_driver(|d| DestroyLayer(d, id))
        });
    }
}

/// Unmounts and deletes the scratch layer of a container whose silobox died.
pub fn discard_abandoned(path: &Path) -> Result<(), Error> {
    unmount_abandoned(path);
    destroy_layer(path)
}

/// Unmounts the scratch layer in `path` if a silobox that died left it mounted.
pub fn unmount_abandoned(path: &Path) {
    let id = wide(path);
    // How far it got is unknown, so these may fail; whatever comes next decides.
    // SAFETY: the driver and the NUL-terminated path outlive the calls.
    unsafe {
        with_driver(|d| UnprepareLayer(d, id.as_ptr()));
        with_driver(|d| DeactivateLayer(d, id.as_ptr()));
    }
}

/// Deletes a layer from disk. Its files belong to the system, so an ordinary delete fails.
pub fn destroy_layer(path: &Path) -> Result<(), Error> {
    // SAFETY: the path is NUL-terminated.
    check("DestroyLayer", unsafe {
        with_driver(|d| DestroyLayer(d, wide(path).as_ptr()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_print_in_the_usual_order() {
        let id = GUID::from_u128(0x00112233_4455_6677_8899_aabbccddeeff);
        assert_eq!(format_guid(&id), "00112233-4455-6677-8899-aabbccddeeff");
    }
}
