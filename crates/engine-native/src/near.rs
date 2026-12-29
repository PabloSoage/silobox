//! Images in the disk of this computer, when the ones of silobox are in one of the network.
//!
//! In clusters the folder of each user is in a disk that many computers share, which takes long to open
//! each file. The first container uses the image where it is, and meanwhile another process copies it to
//! the disk of the computer, for the next ones.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use silobox_common::FILES;

use crate::WORKER;

/// First argument of the process that copies.
pub const NAME: &str = "near";
/// Where they are, if somebody wants another place, or `0` for nowhere.
const PLACE: &str = "SILOBOX_NEAR";
/// Images that nobody has used for so long go away.
const OLD: Duration = Duration::from_secs(7 * 24 * 3600);
/// What is left free in the disk, at least.
const FREE: u64 = 4 << 30;
/// What says of an image that somebody uses it, while it is held.
const USED: &str = "used";

/// Whether a folder is in a disk that is in the network.
fn is_far(path: &Path) -> bool {
    // Lustre, NFS, GPFS, BeeGFS, Ceph, SMB in its two versions, Panasas and AFS.
    const KINDS: [u32; 9] = [
        0x0bd0_0bd0,
        0x6969,
        0x4750_4653,
        0x1983_0326,
        0x00c3_6400,
        0xff53_4d42,
        0xfe53_4d42,
        0xaad7_aaea,
        0x5346_414f,
    ];
    rustix::fs::statfs(path).is_ok_and(|f| KINDS.contains(&(f.f_type as u32)))
}

/// Whether a folder is in memory.
fn is_memory(path: &Path) -> bool {
    const TMPFS: u32 = 0x0102_1994;
    rustix::fs::statfs(path).is_ok_and(|f| f.f_type as u32 == TMPFS)
}

/// The folder of this user in the disk of this computer, that nobody else can have made.
fn place() -> Option<PathBuf> {
    let place = match std::env::var_os(PLACE) {
        Some(none) if none == "0" => return None,
        Some(place) => PathBuf::from(place),
        None => std::env::temp_dir(),
    };
    if is_far(&place) || is_memory(&place) {
        return None;
    }
    // SAFETY: takes nothing.
    let user = unsafe { libc::geteuid() };
    let own = place.join(format!("silobox-near-{user}"));
    let _ = fs::DirBuilder::new().mode(0o700).create(&own);
    let found = fs::symlink_metadata(&own).ok()?;
    (found.is_dir() && found.uid() == user && found.mode() & 0o077 == 0).then_some(own)
}

/// The files of an image, `files`, from the disk of this computer if they are there. If they are not and
/// should be, this has them copied. As long as the second one is held, they stay.
pub fn nearest(files: PathBuf) -> (PathBuf, Option<File>) {
    let found = || {
        let layer = files.parent()?;
        if !is_far(&files) {
            return None;
        }
        let own = place()?.join(layer.file_name()?);
        if own.is_dir() {
            let used = File::open(own.join(USED)).ok()?;
            used.try_lock_shared().ok()?;
            let _ = used.set_modified(SystemTime::now());
            let near = own.join(FILES);
            return near.is_dir().then_some((near, Some(used)));
        }
        let mut copier = Command::new("/proc/self/exe");
        copier.args([WORKER, NAME]).arg(layer).arg(&own);
        copier.current_dir("/").stdin(Stdio::null());
        copier.stdout(Stdio::null()).stderr(Stdio::null());
        // SAFETY: only calls that are good between `fork` and `exec`, which take numbers. The container
        // is before this.
        unsafe {
            copier.pre_exec(|| {
                libc::setsid();
                libc::nice(10);
                Ok(())
            });
        }
        let _ = copier.spawn();
        None
    };
    found().unwrap_or((files, None))
}

/// Copies a layer to `to`, as the process that [`nearest`] starts.
pub fn run(layer: &str, to: &str) -> Result<(), String> {
    let (layer, to) = (Path::new(layer), Path::new(to));
    let bad = |e: io::Error| e.to_string();
    let place = to.parent().ok_or("wrong arguments")?;
    // Only one in each computer.
    let one = File::create(place.join("copying")).map_err(bad)?;
    if one.try_lock().is_err() || to.exists() {
        return Ok(());
    }
    clean(place);
    let is_full = || {
        let free = rustix::fs::statvfs(place).map(|f| f.f_bavail * f.f_frsize);
        free.is_ok_and(|free| free < FREE)
    };
    if is_full() {
        return Ok(());
    }
    let part = to.with_extension("part");
    let _ = silobox_common::discard(&part);
    let copy = || {
        silobox_common::flatten(&[layer.to_owned()], &part.join(FILES))?;
        File::create(part.join(USED))?;
        if is_full() {
            return Err(io::Error::from(io::ErrorKind::StorageFull));
        }
        fs::rename(&part, to)
    };
    copy().map_err(|e| {
        let _ = silobox_common::discard(&part);
        e.to_string()
    })
}

/// Takes away the images that nobody has used for long, and what was left half copied.
fn clean(place: &Path) {
    for entry in fs::read_dir(place).into_iter().flatten().flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let used = File::open(path.join(USED));
        let is_old = used.as_ref().map_or(true, |used| {
            let since = used.metadata().and_then(|m| m.modified());
            since.is_ok_and(|s| s.elapsed().is_ok_and(|e| e > OLD)) && used.try_lock().is_ok()
        });
        if is_old {
            let _ = silobox_common::discard(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_image_is_copied_once_and_goes_away_when_nobody_uses_it() {
        let folder = silobox_common::private_folder().unwrap();
        let (layer, place) = (folder.join("one.whole"), folder.join("near"));
        fs::create_dir_all(layer.join(FILES).join("etc")).unwrap();
        fs::create_dir(&place).unwrap();
        fs::write(layer.join(FILES).join("etc/a"), "text").unwrap();
        let to = place.join("one.whole");
        let copy = || run(layer.to_str().unwrap(), to.to_str().unwrap());
        // What another one left half done.
        fs::create_dir_all(to.with_extension("part")).unwrap();
        // It does not fail where the disk is too full, and then there is nothing to see.
        copy().unwrap();
        if to.is_dir() {
            let text = fs::read_to_string(to.join(FILES).join("etc/a"));
            assert_eq!(text.unwrap(), "text");
            let used = File::open(to.join(USED)).unwrap();
            used.set_modified(SystemTime::now() - OLD - OLD).unwrap();
            used.try_lock_shared().unwrap();
            clean(&place);
            assert!(to.is_dir());
            drop(used);
            clean(&place);
            assert!(!to.exists());
        }
        fs::remove_dir_all(folder).unwrap();
    }
}
