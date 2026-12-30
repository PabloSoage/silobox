//! Where silobox keeps images and containers.

use std::fs::{self, File};
use std::io::{self, BufReader, Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use silobox_engine_windows::{
    Staged, System, create_private_dir, create_volume_dir, delete_network, destroy_layer,
    discard_abandoned, discard_connection, enable_layer_privileges, import, unmount_abandoned,
};
use silobox_host::{Credentials, Host, forget, hold, is_held};
use silobox_oci::{Descriptor, Digest, Image, Platform, Reference, Registry, Store};

use crate::Failure;
use crate::record::{Record, now};
use crate::{trust, unzip};

/// Files beside a container's directory.
const BESIDE: [&str; 6] = ["json", "log", "log.old", "stop", "name", "lock"];

/// What images are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    /// Linux programs, run by silobox itself.
    Linux,
    /// Windows programs, in containers of Windows.
    Windows,
}

impl Os {
    /// As images and `--platform` say it. The processor may follow.
    pub fn parse(text: &str) -> Option<Self> {
        match text.split('/').next()? {
            "linux" => Some(Self::Linux),
            "windows" => Some(Self::Windows),
            _ => None,
        }
    }

    /// The same word.
    pub fn name(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

/// For what an image is wanted, as `--platform` says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wanted {
    /// The kind.
    pub os: Os,
    /// The processor, if it was said, as images call it.
    pub processor: Option<&'static str>,
}

impl Wanted {
    /// Reads `linux`, or `linux/386`. Without an answer, no computer like this one can run it.
    pub fn parse(text: &str) -> Option<Self> {
        let os = Os::parse(text)?;
        let processor = match text.split_once('/').map(|t| t.1) {
            None => None,
            Some("amd64" | "x86_64" | "x86-64") => Some("amd64"),
            Some("arm64" | "arm64/v8" | "aarch64") => Some("arm64"),
            Some("386" | "i386" | "i686") => Some("386"),
            Some("arm" | "arm/v7" | "arm/v6" | "arm/v5" | "armhf") => Some("arm"),
            Some(_) => return None,
        };
        let runs = processor.is_none_or(|p| {
            p == architecture() || os == Os::Linux && (Some(p) == narrow() || is_intel(p))
        });
        runs.then_some(Self { os, processor })
    }
}

/// The processor of the programs of 32 bits that this one also runs, as images call it.
pub fn narrow() -> Option<&'static str> {
    match architecture() {
        "amd64" => Some("386"),
        "arm64" if cfg!(any(target_os = "linux", target_os = "android")) => Some("arm"),
        _ => None,
    }
}

/// Whether images for this processor, as they call it, are for x86, and this one is of ARM and has what translates them.
pub fn is_intel(processor: &str) -> bool {
    cfg!(all(target_os = "linux", target_arch = "aarch64")) && ["amd64", "386"].contains(&processor)
}

/// Where silobox keeps everything of one kind of images.
#[derive(Clone)]
pub struct Home {
    root: PathBuf,
    /// The kind.
    pub os: Os,
    /// The processor that its images have to be for, if that was said.
    pub processor: Option<&'static str>,
}

impl Home {
    /// The one for what is wanted.
    pub fn wanted(wanted: Wanted) -> Result<Self, Failure> {
        Ok(Self {
            processor: wanted.processor,
            ..Self::of(wanted.os)?
        })
    }

    /// The one of this kind.
    pub fn of(os: Os) -> Result<Self, Failure> {
        match os {
            Os::Linux => Self::linux(),
            Os::Windows => Self::windows(),
        }
    }

    /// The ones that can be used now: the one of Windows needs administrator rights.
    pub fn all() -> Result<Vec<Self>, Failure> {
        Ok([Some(Self::linux()?), Self::windows().ok()]
            .into_iter()
            .flatten()
            .collect())
    }

    /// The one that has a container, with its record.
    pub fn having(name: &str) -> Result<(Self, Record), Failure> {
        let mut homes = Self::all()?;
        let only = homes.len() == 1;
        let mut failure = None;
        while let Some(home) = homes.pop() {
            match home.find(name) {
                Ok(record) => return Ok((home, record)),
                Err(e) => failure = Some(e),
            }
        }
        let failure = failure.unwrap_or_else(|| "nowhere to look".into());
        Err(if only && cfg!(windows) {
            format!("{failure} (those of Windows need administrator rights)").into()
        } else {
            failure
        })
    }

    /// The one that has an image.
    pub fn having_image(reference: &Reference) -> Result<Self, Failure> {
        for home in Self::all()? {
            if home.store()?.image(reference)?.is_some() {
                return Ok(home);
            }
        }
        Err(format!("no such image: {reference}").into())
    }

    /// The one for an image, which is downloaded if none has it. Between both kinds, Linux.
    pub fn for_image(reference: &Reference, wanted: Option<Wanted>) -> Result<Self, Failure> {
        if let Some(wanted) = wanted {
            return Self::wanted(wanted);
        }
        if let Ok(home) = Self::having_image(reference) {
            return Ok(home);
        }
        let linux = Self::linux()?;
        match linux.pull(reference) {
            Ok(_) => Ok(linux),
            Err(e) if is_other_platform(&*e) => Self::windows(),
            Err(e) => Err(e),
        }
    }

    /// For Linux images. Nobody needs rights for it. In Windows it is `%LocalAppData%\silobox`,
    /// in Linux `~/.local/share/silobox`, or `/var/lib/silobox` for root, and in macOS the folder of
    /// silobox in `Library/Application Support`.
    pub fn linux() -> Result<Self, Failure> {
        let root = own_folder()?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        silobox_engine_native::live_in(&root);
        for name in [
            "layers",
            "containers",
            "volumes",
            "networks",
            "cache",
            "build",
        ] {
            fs::create_dir_all(root.join(name))?;
        }
        Ok(Self {
            root,
            os: Os::Linux,
            processor: None,
        })
    }

    /// `%ProgramData%\silobox`, closed to other users, for Windows images.
    pub fn windows() -> Result<Self, Failure> {
        if cfg!(not(windows)) {
            return Err("images of Windows need Windows".into());
        }
        let base = std::env::var_os("ProgramData").ok_or("ProgramData is not set")?;
        let root = PathBuf::from(base).join("silobox");
        // Also the check for administrator rights, before anything is downloaded.
        enable_layer_privileges()?;
        create_private_dir(&root)?;
        for name in [
            "layers",
            "containers",
            "volumes",
            "networks",
            "cache",
            "build",
        ] {
            fs::create_dir_all(root.join(name))?;
        }
        Ok(Self {
            root,
            os: Os::Windows,
            processor: None,
        })
    }

    /// The images.
    pub fn store(&self) -> Result<Store, Failure> {
        Ok(Store::open(&self.root)?)
    }

    /// Downloads what is missing of an image.
    pub fn pull(&self, reference: &Reference) -> Result<Image, Failure> {
        let store = self.store()?;
        let keys = trust::keys(reference)?;
        let pull = |processor: &str| {
            let platform = platform(self.os, processor);
            registry().pull(reference, &platform, &store, &keys, |layer| {
                eprintln!(
                    "silobox: downloading {} ({} MB)",
                    &layer.digest.hex()[..12],
                    layer.size / 1_000_000
                );
            })
        };
        let own = architecture();
        let image = match pull(self.processor.unwrap_or(own)) {
            // Some images are only for programs of 32 bits.
            Err(e @ silobox_oci::Error::Platform(_))
                if self.processor.is_none() && self.os == Os::Linux =>
            {
                match narrow().map(pull) {
                    Some(Ok(image)) => image,
                    _ if is_intel("amd64") => {
                        eprintln!(
                            "silobox: {reference} is only for linux/amd64: it will be translated"
                        );
                        pull("amd64")?
                    }
                    Some(e) => e?,
                    None => return Err(e.into()),
                }
            }
            other => other?,
        };
        self.tell("image", "pull", &reference.to_string(), []);
        Ok(image)
    }

    /// The image `reference`, downloaded if it is not here.
    pub fn image(&self, reference: &Reference) -> Result<Image, Failure> {
        // Those that do not say for which processor they are count as good.
        let is_good = |image: &Image| {
            let is = image.config.architecture.as_str();
            self.processor
                .is_none_or(|wanted| is.is_empty() || is == wanted)
        };
        match self.store()?.image(reference)? {
            Some(image) if is_good(&image) => Ok(image),
            _ => self.pull(reference),
        }
    }

    /// Held for short changes to what all containers share, by one silobox at a time.
    pub fn lock(&self) -> Result<File, Failure> {
        let file = File::create(self.root.join("lock"))?;
        file.lock()?;
        Ok(file)
    }

    /// Held while images and layers are being used that nothing refers to yet, so that
    /// [`Home::prune`] does not delete them.
    pub fn using(&self) -> Result<File, Failure> {
        let file = File::create(self.root.join("using"))?;
        file.lock_shared()?;
        Ok(file)
    }

    /// Directories of the image's layers, nearest first, unpacking what is missing.
    pub fn layers(&self, layers: &[Descriptor]) -> Result<Vec<PathBuf>, Failure> {
        let store = self.store()?;
        let open = |layer: &Descriptor| -> Result<Box<dyn Read>, Failure> {
            let blob = File::open(store.path(&layer.digest))?;
            open_layer(&layer.media_type, BufReader::with_capacity(1 << 20, blob))
        };
        if self.os == Os::Linux {
            return self.packs(layers, open);
        }
        let _lock = self.lock()?;
        let ids: Vec<_> = chain(layers).collect();
        let nearest_first: Vec<_> = ids.iter().rev().map(|id| self.layer(id)).collect();
        // A layer cannot be unpacked elsewhere and renamed: Windows writes the absolute path of
        // one of its virtual disks into another. So a mark beside it says it is whole.
        let is_ready = |target: &Path| target.with_extension("ready").is_file();
        let missing: Vec<_> = layers
            .iter()
            .zip(&ids)
            .map(|(layer, id)| (layer, self.layer(id)))
            .enumerate()
            .filter(|(_, (_, target))| !is_ready(target))
            .collect();
        for (_, (layer, target)) in &missing {
            if target.is_dir() {
                destroy_layer(target)?;
            }
            eprintln!("silobox: unpacking {}", &layer.digest.hex()[..12]);
        }
        thread::scope(|scope| {
            // The files of the upper layers are prepared while the lower ones are finished.
            let (sender, staged) = mpsc::sync_channel(1);
            let upper: Vec<_> = missing.iter().filter(|(i, _)| *i > 0).collect();
            scope.spawn(move || {
                for (_, (layer, target)) in upper {
                    let result = open(layer)
                        .and_then(|source| Ok(Staged::unpack(source, target)?))
                        .map_err(|e| e.to_string());
                    if sender.send(result).is_err() {
                        return;
                    }
                }
            });
            for (i, (layer, target)) in &missing {
                let parents = &nearest_first[layers.len() - i..];
                if *i == 0 {
                    import(open(layer)?, target, parents)?;
                } else {
                    staged
                        .recv()
                        .map_err(|_| "a layer could not be unpacked")??
                        .finish(parents)?;
                }
                File::create(target.with_extension("ready"))?;
            }
            Ok::<_, Failure>(())
        })?;
        if nearest_first.is_empty() {
            return Err("the image has no layers".into());
        }
        Ok(nearest_first)
    }

    /// Gives the files of each layer to `to`, as a tar, from the lowest one.
    pub fn read_layers(
        &self,
        layers: &[Descriptor],
        mut to: impl FnMut(Box<dyn Read>) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        let store = self.store()?;
        for layer in layers {
            let blob = File::open(store.path(&layer.digest))?;
            let blob = BufReader::with_capacity(1 << 20, blob);
            to(open_layer(&layer.media_type, blob)?)?;
        }
        Ok(())
    }

    /// Where the layer with this identifier is, or would be.
    pub fn layer(&self, id: &Digest) -> PathBuf {
        self.root.join("layers").join(id.hex())
    }

    /// One of its folders.
    pub fn folder(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// Where a container is, or would be.
    pub fn container(&self, id: &str) -> PathBuf {
        self.root.join("containers").join(id)
    }

    /// What has not started with Windows, and why.
    pub fn startup_log(&self) -> PathBuf {
        self.root.join("startup.log")
    }

    /// Where the result of the build step with this key is noted, or would be.
    pub fn cached(&self, key: &Digest) -> PathBuf {
        self.root.join("cache").join(key.hex())
    }

    /// A directory for something being built.
    pub fn build(&self, name: &str) -> PathBuf {
        self.root.join("build").join(name)
    }

    /// Where all of it is.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// What its images are for.
    pub fn os(&self) -> Os {
        self.os
    }

    /// The directory of the volume `name`, made if it is not there.
    pub fn volume(&self, name: &str) -> Result<PathBuf, Failure> {
        let path = self.volume_path(name)?;
        let settings = self.volume_settings(name)?;
        let is_new = !path.is_dir();
        match self.os {
            Os::Linux => fs::create_dir_all(&path)?,
            Os::Windows => create_volume_dir(&path)?,
        }
        if is_new {
            self.tell("volume", "create", name, []);
        }
        if settings.mounted.is_some() {
            // What has to be there comes when a container that has it starts.
            return self.volume_place(name);
        }
        match settings.device {
            Some(device) if !device.is_dir() => {
                let why = format!("the volume {name} is in {}", device.display());
                Err(format!("{why}, which is not there").into())
            }
            Some(device) => Ok(device),
            None => Ok(path),
        }
    }

    /// The volumes that only this container has, which nobody gave a name.
    pub fn own_volumes<'a>(&self, record: &'a Record) -> impl Iterator<Item = &'a Path> {
        let folders = record.settings.resources.folders.iter();
        folders.map(|f| Path::new(&f.host_path)).filter(|path| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            self.is_volume(path) && Self::is_unnamed(&name)
        })
    }

    /// Whether a folder is a volume.
    pub fn is_volume(&self, path: &Path) -> bool {
        path.parent() == Some(&self.root.join("volumes"))
    }

    /// Whether a folder is where a volume has its files, which may be elsewhere.
    pub fn is_of_volume(&self, path: &Path) -> bool {
        let has = |name: String| self.volume_place(&name).is_ok_and(|p| p == path);
        self.is_volume(path) || self.volumes().is_ok_and(|all| all.into_iter().any(has))
    }

    /// Fails if a volume cannot be called so.
    pub fn volume_name(&self, name: &str) -> Result<(), Failure> {
        self.volume_path(name).map(|_| ())
    }

    fn volume_path(&self, name: &str) -> Result<PathBuf, Failure> {
        if !is_name(name) {
            return Err(format!("not a name for a volume: {name}").into());
        }
        Ok(self.root.join("volumes").join(name))
    }

    /// Names of the volumes.
    pub fn volumes(&self) -> Result<Vec<String>, Failure> {
        let mut names = Vec::new();
        for entry in fs::read_dir(self.root.join("volumes"))? {
            names.extend(entry?.file_name().into_string());
        }
        names.sort();
        Ok(names)
    }

    /// Deletes a volume that no container has.
    pub fn remove_volume(&self, name: &str) -> Result<(), Failure> {
        let _lock = self.lock()?;
        let path = self.existing_volume(name)?;
        let place = &self.volume_place(name)?;
        for record in self.records()? {
            let folders = &record.settings.resources.folders;
            if !record.is_leaving() && folders.iter().any(|f| Path::new(&f.host_path) == place) {
                return Err(format!("{name} is used by {}", record.title()).into());
            }
        }
        self.close_volume(name)?;
        // That of one whose files are elsewhere is empty.
        insist(|| Ok(erase(&path)?))?;
        self.forget_volume(name)?;
        self.tell("volume", "destroy", name, []);
        Ok(())
    }

    /// Where a volume that there is, is.
    pub fn existing_volume(&self, name: &str) -> Result<PathBuf, Failure> {
        let path = self.volume_path(name)?;
        match path.is_dir() {
            true => Ok(path),
            false => Err(format!("no such volume: {name}").into()),
        }
    }

    /// Whether nobody gave a name to a volume with this one.
    pub fn is_unnamed(name: &str) -> bool {
        let id = name.split('-').next().unwrap_or_default();
        id.len() == 32 && number(id).is_ok()
    }

    /// Held while no other silobox may be making a container or an image.
    pub fn alone(&self) -> Result<File, Failure> {
        let using = File::create(self.root.join("using"))?;
        if using.try_lock().is_err() {
            return Err("another silobox is using images; try later".into());
        }
        Ok(using)
    }

    /// Deletes the volumes that no container has: those without a name, or `all`. Returns them.
    pub fn prune_volumes(&self, all: bool) -> Result<Vec<String>, Failure> {
        let _alone = self.alone()?;
        let mut deleted = Vec::new();
        for name in self.volumes()? {
            // It fails for those that are used.
            if (all || Self::is_unnamed(&name)) && self.remove_volume(&name).is_ok() {
                deleted.push(name);
            }
        }
        Ok(deleted)
    }

    /// The records of all containers, oldest first. A damaged one is only reported.
    pub fn records(&self) -> Result<Vec<Record>, Failure> {
        let mut records = Vec::new();
        for entry in fs::read_dir(self.root.join("containers"))? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "json") {
                match Record::load(&path) {
                    Ok(record) => records.extend(record),
                    Err(e) => eprintln!("silobox: {}: {e}", path.display()),
                }
            }
        }
        records.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        Ok(records)
    }

    /// The container called `name`, or whose identifier starts so.
    pub fn find(&self, name: &str) -> Result<Record, Failure> {
        let mut records = self.records()?;
        if let Some(i) = records
            .iter()
            .rposition(|r| r.name.as_deref() == Some(name))
        {
            return Ok(records.swap_remove(i));
        }
        records.retain(|r| !name.is_empty() && r.id.starts_with(name));
        match records.len() {
            0 => Err(format!("no such container: {name}").into()),
            1 => Ok(records.remove(0)),
            _ => Err(format!("several containers start with {name}").into()),
        }
    }

    /// Deletes a container that nobody is looking after, whose lock the caller holds.
    pub fn discard(&self, id: &str) -> Result<(), Failure> {
        let path = self.container(id);
        let record = Record::load(&path).ok().flatten();
        if path.is_dir() {
            // It may still be stopping, and then it cannot be deleted yet.
            insist(|| {
                if self.os == Os::Linux {
                    forget(id);
                    return Ok(erase(&path)?);
                }
                System::end_abandoned(id);
                discard_connection(number(id)?)?;
                Ok(discard_abandoned(&path)?)
            })?;
        }
        for extension in BESIDE {
            // Windows deletes it when it is let go, and does not let anybody until then.
            if cfg!(windows) && extension == "lock" {
                continue;
            }
            match fs::remove_file(path.with_extension(extension)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        if let Some(record) = &record {
            self.tell_of(record, "destroy", None);
        }
        if let Some(record) = record.filter(|r| !r.keep) {
            self.discard_volumes(&record)?;
        }
        Ok(())
    }

    /// Deletes the volumes that only this container had.
    pub fn discard_volumes(&self, record: &Record) -> Result<(), Failure> {
        for path in self.own_volumes(record) {
            if path.is_dir() {
                insist(|| Ok(erase(path)?))?;
            }
        }
        Ok(())
    }

    /// Unmounts what a silobox that was killed left of a container to be kept.
    pub fn recover(&self, id: &str) -> Result<(), Failure> {
        System::end_abandoned(id);
        insist(|| Ok(discard_connection(number(id)?)?))?;
        unmount_abandoned(&self.container(id));
        Ok(())
    }

    /// Deletes the containers whose silobox was killed, unless they are to be kept. A living
    /// one keeps its lock open.
    pub fn sweep(&self) -> Result<(), Failure> {
        let _lock = self.lock()?;
        for entry in fs::read_dir(self.root.join("containers"))? {
            let path = entry?.path();
            let Some(id) = path.file_stem().and_then(|n| n.to_str()) else {
                continue;
            };
            let container = self.container(id);
            // Its other files are looked at with the directory, if it is there.
            if (path != container && container.is_dir()) || is_attended(&container) {
                continue;
            }
            let record = Record::load(&container).ok().flatten();
            // One that has just been written down is about to get its lock.
            if record.is_some_and(|r| r.keep || now() < r.created + 60) {
                continue;
            }
            if let Ok(_lock) = lock_container(&container)
                && let Err(e) = self.discard(id)
            {
                eprintln!("silobox: deleting an abandoned container: {e}");
            }
        }
        Ok(())
    }

    /// Deletes layers and blobs that no image or container uses, and the network if there are
    /// no containers. Returns the bytes of the blobs, all that is quick to count.
    pub fn prune(&self) -> Result<u64, Failure> {
        let _alone = self.alone()?;
        self.sweep()?;
        let _lock = self.lock()?;
        let store = self.store()?;
        let records = self.records()?;
        let mut used: Vec<PathBuf> = records.iter().flat_map(|r| r.layers.clone()).collect();
        for stored in store.images()? {
            let layers = &stored.image.manifest.layers;
            match self.os {
                Os::Linux => used.extend(self.used(layers)),
                Os::Windows => used.extend(chain(layers).map(|id| self.layer(&id))),
            }
        }
        for entry in fs::read_dir(self.root.join("layers"))? {
            let path = entry?.path();
            if self.os == Os::Linux {
                // Beside each layer there may be its code, already changed.
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                let layer = name.split('.').next().unwrap_or_default();
                let layer = path.with_file_name(format!("{layer}.pack"));
                let is_gone = path.extension().is_some_and(|e| e == "gone");
                if is_gone || !used.contains(&layer) && !used.contains(&path) {
                    silobox_engine_linux::discard(&path)?;
                }
                continue;
            }
            let layer = path.with_extension("");
            if used.contains(&layer) {
                continue;
            }
            if path == layer {
                // First the mark, so that half a layer is never taken for a whole one.
                match fs::remove_file(path.with_extension("ready")) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                    // A container that has just ended may still be letting it go.
                    _ => insist(|| Ok(destroy_layer(&path)?))?,
                }
            } else if path.is_dir() {
                erase(&path)?;
            } else if !layer.is_dir() && path.exists() {
                fs::remove_file(&path)?;
            }
        }
        // Nothing is being built, or `using` would be taken.
        for entry in fs::read_dir(self.root.join("build"))? {
            erase(&entry?.path())?;
        }
        if records.is_empty() && self.os == Os::Windows {
            delete_network()?;
        }
        let freed = store.collect()?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        self.thin()?;
        for entry in fs::read_dir(self.root.join("cache"))? {
            let path = entry?.path();
            let step = fs::read(&path)
                .ok()
                .and_then(|text| serde_json::from_slice::<Made>(&text).ok());
            if !step.is_some_and(|s| store.contains(&s.layer.digest)) {
                fs::remove_file(&path)?;
            }
        }
        Ok(freed)
    }
}

/// The folder of the user for Linux images.
#[cfg(windows)]
pub fn own_folder() -> Result<PathBuf, Failure> {
    let base = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is not set")?;
    Ok(PathBuf::from(base).join("silobox"))
}

/// The folder of the user for Linux images, that nobody else can enter: what is inside can belong
/// to anybody, and have programs that run with the rights of their owner.
#[cfg(unix)]
pub fn own_folder() -> Result<PathBuf, Failure> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let mac = cfg!(target_os = "macos");
    let path = if silobox_host::is_root() {
        if mac {
            "/Library/Application Support/silobox".into()
        } else {
            "/var/lib/silobox".into()
        }
    } else if let Some(base) = std::env::var_os("XDG_DATA_HOME").filter(|b| !b.is_empty()) {
        PathBuf::from(base).join("silobox")
    } else {
        let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
        PathBuf::from(home).join(if mac {
            "Library/Application Support/silobox"
        } else {
            ".local/share/silobox"
        })
    };
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&path)?;
    let mode = fs::metadata(&path)?.permissions().mode();
    if mode & 0o077 != 0 {
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(path)
}

/// Whether an image exists, but not for the system that was asked for.
fn is_other_platform(error: &(dyn std::error::Error + 'static)) -> bool {
    let error = error.downcast_ref::<silobox_oci::Error>();
    matches!(error, Some(silobox_oci::Error::Platform(_)))
}

/// A layer made by a build step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Made {
    /// The layer, compressed.
    pub layer: Descriptor,
    /// Digest of its tar.
    pub diff_id: Digest,
}

/// Identifiers of the layers, from the base up.
pub fn chain(layers: &[Descriptor]) -> impl Iterator<Item = Digest> {
    layers
        .iter()
        .scan(None, |parent: &mut Option<Digest>, layer| {
            let id = match parent {
                Some(parent) => layer.digest.on(parent),
                None => layer.digest.clone(),
            };
            *parent = Some(id.clone());
            Some(id)
        })
}

/// The variant of images for a kind and a processor, in this computer.
pub fn platform(os: Os, processor: &str) -> Platform {
    Platform {
        os: os.name().into(),
        architecture: processor.into(),
        max_build: (os == Os::Windows).then(Host::build_number),
    }
}

/// A client that signs in with what `silobox login` keeps.
pub fn registry() -> Registry {
    Registry::new(|host| {
        // Without them the registry will say that it wants some.
        let known = Credentials::load(host).ok()??;
        Some((known.user, known.password))
    })
    .with_mirrors(mirrors(
        &std::env::var("SILOBOX_MIRRORS").unwrap_or_default(),
    ))
}

/// Reads `mirror.gcr.io,https://other/folder`. Encryption is not chosen here.
fn mirrors(list: &str) -> Vec<String> {
    list.split(',')
        .map(|one| {
            one.trim()
                .trim_start_matches("https://")
                .trim_end_matches('/')
        })
        .filter(|one| !one.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Deletes a folder with all that it has, also what a container left without any permission.
fn erase(path: &Path) -> io::Result<()> {
    let first = fs::remove_dir_all(path);
    #[cfg(unix)]
    if matches!(&first, Err(e) if e.kind() == io::ErrorKind::PermissionDenied) {
        open_up(path)?;
        return fs::remove_dir_all(path);
    }
    first
}

/// Lets this user look and write in a folder and in those inside. It does not follow links.
#[cfg(unix)]
fn open_up(folder: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::symlink_metadata(folder)?.permissions().mode();
    if mode & 0o700 != 0o700 {
        fs::set_permissions(folder, fs::Permissions::from_mode(mode | 0o700))?;
    }
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            open_up(&entry.path())?;
        }
    }
    Ok(())
}

/// Repeats what fails while a container is still stopping, for up to 10 seconds.
fn insist(f: impl Fn() -> Result<(), Failure>) -> Result<(), Failure> {
    for _ in 0..200 {
        if f().is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    f()
}

/// The number that the identifier of a container is.
pub fn number(id: &str) -> Result<u128, Failure> {
    Ok(u128::from_str_radix(id, 16)?)
}

/// Whether `text` can name a container or a volume.
pub fn is_name(text: &str) -> bool {
    text.len() <= 63
        && text.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !text.ends_with('.')
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Whether a silobox is looking after the container in `path`.
pub fn is_attended(path: &Path) -> bool {
    is_held(&path.with_extension("lock"))
}

/// Marks the container in `path` as in use, until silobox ends in whatever way.
pub fn lock_container(path: &Path) -> io::Result<File> {
    hold(&path.with_extension("lock"))
}

fn open_layer(
    media_type: &str,
    blob: impl Read + Send + 'static,
) -> Result<Box<dyn Read>, Failure> {
    if media_type.ends_with("gzip") {
        Ok(Box::new(Ahead::new(MultiGzDecoder::new(blob))))
    } else if media_type.ends_with("zstd") {
        Ok(Box::new(Ahead::new(unzip::open(blob)?)))
    } else if media_type.ends_with("tar") {
        Ok(Box::new(blob))
    } else {
        Err(format!("layers of type {media_type} are not supported yet").into())
    }
}

/// Reads from another thread, so that decompressing and using the result overlap.
struct Ahead {
    pieces: mpsc::Receiver<io::Result<Vec<u8>>>,
    piece: Cursor<Vec<u8>>,
}

impl Ahead {
    fn new(mut source: impl Read + Send + 'static) -> Self {
        const PIECE: u64 = 1 << 20;
        let (sender, pieces) = mpsc::sync_channel(16);
        // Ends when the source does, or when nobody receives.
        thread::spawn(move || {
            loop {
                let mut piece = Vec::with_capacity(PIECE as usize);
                let result = (&mut source).take(PIECE).read_to_end(&mut piece);
                let last = !matches!(result, Ok(1..));
                if sender.send(result.map(|_| piece)).is_err() || last {
                    return;
                }
            }
        });
        Self {
            pieces,
            piece: Cursor::default(),
        }
    }
}

impl Read for Ahead {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.piece.read(buffer)? {
                0 if !buffer.is_empty() => {}
                n => return Ok(n),
            }
            match self.pieces.recv() {
                Ok(piece) => self.piece = Cursor::new(piece?),
                Err(_) => return Ok(0),
            }
        }
    }
}

/// How images call the processor of this computer.
pub fn architecture() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn what_has_no_permissions_is_deleted_too() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("silobox-erase-{}", std::process::id()));
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::write(root.join("a/b/c"), "").unwrap();
        for name in ["a/b", "a"] {
            fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o0)).unwrap();
        }
        erase(&root).unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn platforms_are_those_that_run_here() {
        let parse = |text| Wanted::parse(text).map(|w| (w.os, w.processor));
        assert_eq!(parse("linux"), Some((Os::Linux, None)));
        let own = format!("linux/{}", architecture());
        assert_eq!(parse(&own), Some((Os::Linux, Some(architecture()))));
        for (text, name) in [("linux/386", "386"), ("linux/arm/v7", "arm")] {
            let runs = narrow() == Some(name) || is_intel(name);
            let is = runs.then_some((Os::Linux, Some(name)));
            assert_eq!(parse(text), is);
        }
        for text in ["windows/386", "linux/s390x", "linux/arm/v9", "plan9", ""] {
            assert_eq!(parse(text), None, "{text}");
        }
    }

    #[test]
    fn a_container_in_use_cannot_be_locked_again() {
        let path = std::env::temp_dir().join(format!("silobox-lock-{}", std::process::id()));
        let lock = lock_container(&path).unwrap();
        assert!(lock_container(&path).is_err());
        assert!(is_attended(&path));
        drop(lock);
        assert!(!is_attended(&path));
        let _ = fs::remove_file(path.with_extension("lock"));
    }

    #[test]
    fn reading_ahead_changes_nothing() {
        let data: Vec<u8> = (0..3_000_000u32).map(|n| (n % 251) as u8).collect();
        let mut out = Vec::new();
        Ahead::new(Cursor::new(data.clone()))
            .read_to_end(&mut out)
            .unwrap();
        assert!(out == data);
        // One that is not read to its end is no trouble.
        let mut one = [0];
        Ahead::new(io::repeat(7)).read_exact(&mut one).unwrap();
        assert_eq!(one, [7]);
    }

    #[test]
    fn names_are_safe_as_files_and_as_hosts() {
        for good in ["web", "a", "db-1", "my_app.web", "0"] {
            assert!(is_name(good), "{good}");
        }
        for bad in ["", ".", "..", "-x", "a/b", r"a\b", "a:b", "a b", "a.", "ñ"] {
            assert!(!is_name(bad), "{bad}");
        }
    }
}
