//! What somebody has said of a volume: its labels, and whether its files are in another folder.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
#[cfg(any(target_os = "linux", target_os = "android"))]
use silobox_engine_linux::{mount, unmount};
use silobox_host::{Mount, is_mounted};
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use silobox_host::{mount, unmount};

use crate::Failure;
use crate::arguments::UsageError;
use crate::home::{Home, is_attended};
use crate::record::Record;

/// What is written down of a volume, in `volume-settings/NAME.json`. Most have nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Definition {
    pub labels: BTreeMap<String, String>,
    /// The folder where its files are, if silobox does not keep them. It is not deleted with the
    /// volume.
    pub device: Option<PathBuf>,
    /// What is put in its place while some container has it.
    pub mounted: Option<Mounted>,
}

/// As `mount` takes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mounted {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "o")]
    pub options: String,
    pub device: String,
}

/// The kind whose files are in memory.
const IN_MEMORY: &str = "tmpfs";

impl Mounted {
    fn as_mount(&self) -> Mount<'_> {
        Mount {
            kind: &self.kind,
            options: &self.options,
            device: &self.device,
        }
    }

    fn is_in_memory(&self) -> bool {
        self.kind == IN_MEMORY
    }

    /// Whether it is the system who mounts it. If not, silobox has its files in a folder.
    fn is_of_system(&self) -> bool {
        if !self.is_in_memory() {
            return true;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        return silobox_host::is_root();
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        return false;
    }
}

impl Definition {
    /// As the `local` driver of Docker takes them: `type`, `o` and `device`.
    pub fn with_options(options: &BTreeMap<String, String>) -> Result<Self, UsageError> {
        let failed = |why: String| Err(UsageError(why));
        let kind = options.get("type").map_or("none", String::as_str);
        let words = options.get("o").map_or("", String::as_str);
        if let Some(other) = options
            .keys()
            .find(|k| !matches!(k.as_str(), "type" | "o" | "device"))
        {
            return failed(format!("a volume has no option {other}"));
        }
        if options.is_empty() {
            return Ok(Self::default());
        }
        if !matches!(kind, "none" | "bind") {
            let is_name = kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.');
            if kind.is_empty() || !is_name {
                return failed(format!("a volume cannot be of type {kind}"));
            }
            let device = match options.get("device") {
                Some(device) if !device.is_empty() => device,
                _ if kind == IN_MEMORY => IN_MEMORY,
                _ => return failed(format!("a volume of type {kind} needs device=")),
            };
            let of_windows = matches!(kind, IN_MEMORY | "cifs" | "smb3");
            if cfg!(windows) && !of_windows {
                let why = format!("a volume cannot be of type {kind} on Windows");
                return failed(why);
            }
            return Ok(Self {
                mounted: Some(Mounted {
                    kind: kind.into(),
                    options: words.into(),
                    device: device.into(),
                }),
                ..Self::default()
            });
        }
        let mut words = words.split(',').filter(|w| !w.is_empty());
        if let Some(other) = words.find(|w| !matches!(*w, "bind" | "rbind" | "rw")) {
            return failed(format!("a volume has no option o={other}"));
        }
        let Some(device) = options.get("device") else {
            return failed("the options of a volume need device=FOLDER".into());
        };
        let device = PathBuf::from(device);
        if !device.is_absolute() {
            return failed(format!("{}: not a whole path", device.display()));
        }
        Ok(Self {
            device: Some(device),
            ..Self::default()
        })
    }

    /// The same, as Docker shows them.
    pub fn options(&self) -> BTreeMap<&str, String> {
        if let Some(m) = &self.mounted {
            // Its password is for nobody else.
            let options = m.options.split(',').map(|o| match o.split_once('=') {
                Some((name @ ("password" | "pass"), _)) => format!("{name}=***"),
                _ => o.into(),
            });
            let options = options.collect::<Vec<_>>().join(",");
            let all = [
                ("type", m.kind.clone()),
                ("o", options),
                ("device", m.device.clone()),
            ];
            return all.into();
        }
        let Some(device) = &self.device else {
            return BTreeMap::new();
        };
        let device = device.to_string_lossy().into_owned();
        [
            ("type", "none".into()),
            ("o", "bind".into()),
            ("device", device),
        ]
        .into()
    }
}

impl Home {
    fn settings_of(&self, name: &str) -> PathBuf {
        let folder = self.folder("volume-settings");
        folder.join(format!("{name}.json"))
    }

    /// What was said of a volume.
    pub fn volume_settings(&self, name: &str) -> Result<Definition, Failure> {
        let path = self.settings_of(name);
        match fs::read(&path) {
            Ok(text) => Ok(
                serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", path.display()))?
            ),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Definition::default()),
            Err(e) => Err(format!("{}: {e}", path.display()).into()),
        }
    }

    /// Makes a volume with what is said of it. One that is there has to be the same.
    pub fn define_volume(&self, name: &str, wanted: &Definition) -> Result<(), Failure> {
        let _lock = self.lock()?;
        if self.existing_volume(name).is_ok() {
            // Labels do not change what is there.
            let known = self.volume_settings(name)?;
            if (known.device, known.mounted) != (wanted.device.clone(), wanted.mounted.clone()) {
                let why = "there is already a volume with that name, with its files elsewhere";
                return Err(format!("{name}: {why}").into());
            }
            return Ok(());
        }
        if let Some(device) = &wanted.device
            && !device.is_dir()
        {
            return Err(format!("{}: not a folder", device.display()).into());
        }
        self.volume_name(name)?;
        if let Some(mounted) = &wanted.mounted
            && !mounted.is_of_system()
            && !mounted.options.is_empty()
        {
            let why = "its files are in a folder until no container has it";
            eprintln!("silobox: {name}: o={} does nothing: {why}", mounted.options);
        }
        if *wanted != Definition::default() {
            // First, or it would be for a moment one like any other.
            let path = self.settings_of(name);
            fs::create_dir_all(self.folder("volume-settings"))?;
            let partial = path.with_extension("partial");
            // It can have a password.
            write_private(&partial, &serde_json::to_vec(wanted)?)?;
            fs::rename(&partial, &path)?;
        }
        self.volume(name).map(|_| ())
    }

    /// Where a volume has its files.
    pub fn volume_place(&self, name: &str) -> Result<PathBuf, Failure> {
        let settings = self.volume_settings(name)?;
        let usual = self.folder("volumes").join(name);
        let Some(mounted) = settings.mounted else {
            return Ok(settings.device.unwrap_or(usual));
        };
        if let Some(place) = mounted.as_mount().place() {
            return Ok(place);
        }
        if mounted.is_of_system() {
            // Not in the volume: whatever deletes it could take the files of another computer.
            return Ok(self.folder("mounts").join(name));
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(folder) = in_memory(self.root()) {
            return Ok(folder.join(name));
        }
        Ok(usual)
    }

    /// The volumes of a container that are mounted while somebody has them, and where.
    fn mounted_of(&self, record: &Record) -> Result<Vec<(String, Mounted, PathBuf)>, Failure> {
        let mut all = Vec::new();
        if !self.folder("volume-settings").is_dir() {
            return Ok(all);
        }
        for name in self.volumes()? {
            if let Some(mounted) = self.volume_settings(&name)?.mounted {
                let place = self.volume_place(&name)?;
                let folders = &record.settings.resources.folders;
                if folders.iter().any(|f| Path::new(&f.host_path) == place) {
                    all.push((name, mounted, place));
                }
            }
        }
        Ok(all)
    }

    /// Whether another container that is up has something in that folder.
    fn is_shared(&self, place: &Path, record: &Record) -> Result<bool, Failure> {
        Ok(self.records()?.iter().any(|other| {
            let mut folders = other.settings.resources.folders.iter();
            other.id != record.id
                && folders.any(|f| Path::new(&f.host_path) == place)
                && is_attended(&self.container(&other.id))
        }))
    }

    /// Mounts the volumes of a container that have to be, until what it returns is dropped.
    pub fn open_volumes(&self, record: &Record) -> Result<Option<InUse<'_>>, Failure> {
        // Before anything that has to be undone.
        let all = self.mounted_of(record)?;
        if all.is_empty() {
            return Ok(None);
        }
        // Dropped after the lock, which it takes too.
        let in_use = InUse {
            home: self,
            record: record.clone(),
        };
        let _lock = self.lock()?;
        for (name, mounted, place) in &all {
            let failed = |e| Failure::from(format!("the volume {name}: {e}"));
            if !mounted.is_of_system() {
                if !self.is_shared(place, record)? {
                    empty(place).map_err(|e| failed(e.to_string()))?;
                }
                make_private(place)?;
                continue;
            }
            if mounted.as_mount().place().is_none() {
                if is_mounted(place) {
                    continue;
                }
                make_private(place)?;
            }
            mount(mounted.as_mount(), place).map_err(|e| failed(e.to_string()))?;
        }
        Ok(Some(in_use))
    }

    /// Takes away what a volume that is going to be deleted has.
    pub fn close_volume(&self, name: &str) -> Result<(), Failure> {
        let Some(mounted) = self.volume_settings(name)?.mounted else {
            return Ok(());
        };
        self.release(&mounted, &self.volume_place(name)?)
    }

    fn release(&self, mounted: &Mounted, place: &Path) -> Result<(), Failure> {
        if mounted.as_mount().place().is_some() {
            return Ok(());
        }
        if !mounted.is_of_system() {
            return Ok(empty(place)?);
        }
        if is_mounted(place) {
            unmount(place)?;
        }
        // It only goes if nothing is in it.
        let _ = fs::remove_dir(place);
        Ok(())
    }

    /// Forgets what was said of a volume that is gone.
    pub fn forget_volume(&self, name: &str) -> Result<(), Failure> {
        match fs::remove_file(self.settings_of(name)) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

/// Whether there can be volumes to mount, for root in Linux. For the rest nobody has to stay outside.
pub fn are_mounted() -> bool {
    #[cfg(target_os = "linux")]
    if silobox_host::is_root() {
        // With compose they can be new.
        if std::env::args().nth(1).is_some_and(|a| a == "compose") {
            return true;
        }
        let files = fs::read_dir("/var/lib/silobox/volume-settings");
        return files.into_iter().flatten().flatten().any(|file| {
            let text = fs::read_to_string(file.path());
            text.is_ok_and(|t| t.contains("\"mounted\":{"))
        });
    }
    false
}

/// The volumes that a container has mounted.
pub struct InUse<'a> {
    home: &'a Home,
    record: Record,
}

impl Drop for InUse<'_> {
    fn drop(&mut self) {
        let close = || -> Result<(), Failure> {
            let _lock = self.home.lock()?;
            for (_, mounted, place) in self.home.mounted_of(&self.record)? {
                if !self.home.is_shared(&place, &self.record)? {
                    self.home.release(&mounted, &place)?;
                }
            }
            Ok(())
        };
        if let Err(e) = close() {
            eprintln!("silobox: a volume is still mounted: {e}");
        }
    }
}

/// Deletes what a folder has.
fn empty(folder: &Path) -> io::Result<()> {
    let all = match fs::read_dir(folder) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        all => all?,
    };
    for entry in all {
        let entry = entry?;
        match entry.file_type()?.is_dir() {
            true => fs::remove_dir_all(entry.path())?,
            false => fs::remove_file(entry.path())?,
        }
    }
    Ok(())
}

/// Makes a folder, inside one that only this user opens.
fn make_private(folder: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        if let Some(above) = folder.parent() {
            let mut make = fs::DirBuilder::new();
            make.recursive(true).mode(0o700).create(above)?;
            // Where all can write, another user could have put it before.
            let facts = above.symlink_metadata()?;
            let own = fs::File::open("/proc/self").and_then(|f| f.metadata());
            if !facts.is_dir() || own.is_ok_and(|o| o.uid() != facts.uid()) {
                return Err(io::Error::other(format!(
                    "{} is of others",
                    above.display()
                )));
            }
        }
    }
    fs::create_dir_all(folder)
}

/// Writes a file that only this user reads.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut how = fs::OpenOptions::new();
    how.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut how, 0o600);
    how.open(path)?.write_all(bytes)
}

/// A folder in memory for what this silobox has in `root`, if there is one in this computer.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn in_memory(root: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let memory = Path::new("/dev/shm");
    // Two that keep things in different folders have different volumes.
    let facts = root.metadata().ok()?;
    let own = format!("silobox-{:x}-{:x}", facts.dev(), facts.ino());
    memory.is_dir().then(|| memory.join(own))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(options: &[(&str, &str)]) -> Result<Definition, UsageError> {
        let options = options.iter().map(|(k, v)| ((*k).into(), (*v).into()));
        Definition::with_options(&options.collect())
    }

    #[test]
    fn options_are_understood_or_refused() {
        let folder = if cfg!(windows) { r"C:\data" } else { "/data" };
        let wanted = [("type", "none"), ("o", "bind,rw"), ("device", folder)];
        let one = read(&wanted).unwrap();
        assert_eq!(one.device.as_deref(), Some(folder.as_ref()));
        assert_eq!(one.options()["device"], folder);
        assert_eq!(read(&[]).unwrap(), Definition::default());
        for bad in [
            &[("type", "nfs")][..],
            &[("type", "-o"), ("device", folder)],
            &[("o", "bind,ro"), ("device", folder)],
            &[("o", "bind"), ("device", "data")],
            &[("o", "bind")],
            &[("size", "1g")],
        ] {
            assert!(read(bad).is_err(), "{bad:?}");
        }
        let shared = [
            ("type", "cifs"),
            ("o", "username=me,password=secret"),
            ("device", "//nas/data"),
        ];
        let one = read(&shared).unwrap();
        assert_eq!(one.options()["o"], "username=me,password=***");
        assert_eq!(one.mounted.unwrap().device, "//nas/data");
        let memory = read(&[("type", "tmpfs"), ("o", "size=1m")]).unwrap();
        assert_eq!(memory.options()["device"], "tmpfs");
    }
}
