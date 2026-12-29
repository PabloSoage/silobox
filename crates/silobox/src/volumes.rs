//! What somebody has said of a volume: its labels, and whether its files are in another folder.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::Failure;
use crate::arguments::UsageError;
use crate::home::Home;

/// What is written down of a volume, in `volume-settings/NAME.json`. Most have nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Definition {
    pub labels: BTreeMap<String, String>,
    /// The folder where its files are, if silobox does not keep them. It is not deleted with the
    /// volume, and it does not start with what the image has there.
    pub device: Option<PathBuf>,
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
        if kind == "tmpfs" {
            return failed("a volume cannot be of type tmpfs: use --tmpfs in the container".into());
        }
        if !matches!(kind, "none" | "bind") {
            return failed(format!(
                "a volume cannot be of type {kind}: mount it in this computer, and give its folder"
            ));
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
            if self.volume_settings(name)?.device != wanted.device {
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
        if *wanted != Definition::default() {
            // First, or it would be for a moment one like any other.
            let path = self.settings_of(name);
            fs::create_dir_all(self.folder("volume-settings"))?;
            let partial = path.with_extension("partial");
            fs::write(&partial, serde_json::to_vec(wanted)?)?;
            fs::rename(&partial, &path)?;
        }
        self.volume(name).map(|_| ())
    }

    /// Forgets what was said of a volume that is gone.
    pub fn forget_volume(&self, name: &str) -> Result<(), Failure> {
        match fs::remove_file(self.settings_of(name)) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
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
            &[("type", "nfs"), ("device", folder)][..],
            &[("type", "tmpfs"), ("device", "tmpfs")],
            &[("o", "bind,ro"), ("device", folder)],
            &[("o", "bind"), ("device", "data")],
            &[("o", "bind")],
            &[("size", "1g")],
        ] {
            assert!(read(bad).is_err(), "{bad:?}");
        }
    }
}
