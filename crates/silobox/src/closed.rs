//! `--sandbox` with Windows images. Their programs start through silobox, which runs in the container
//! and takes from them all that they could change it with.

use std::fs;
use std::path::{Path, PathBuf};

use silobox_engine_windows::{Folder, create_volume_dir, open_to_closed, start_closed};

use crate::Failure;
use crate::container::new_id;
use crate::home::Home;
use crate::quote;
use crate::record::Settings;

/// The folder of the container with silobox.
const FOLDER: &str = r"C:\silobox-closed";
/// The one where all can write.
const TEMPORARY: &str = r"C:\silobox-temp";
/// The command of silobox that starts a program closed.
pub const COMMAND: &str = "closed";
/// The one that lets closed programs write in some folders.
pub const OPEN: &str = "open-to-closed";

/// A folder with silobox for the container, deleted at the end.
pub struct Inside(PathBuf);

impl Inside {
    /// Makes one that any user of the container can read.
    pub fn new(home: &Home) -> Result<Self, Failure> {
        let inside = Self(home.build(&new_id()));
        create_volume_dir(&inside.0)?;
        fs::copy(std::env::current_exe()?, inside.0.join("silobox.exe"))?;
        Ok(inside)
    }

    /// The folder, for the container.
    pub fn folder(&self) -> Result<Folder, Failure> {
        let path = self
            .0
            .to_str()
            .ok_or("the path of silobox is not Unicode")?;
        Ok(Folder {
            host_path: path.into(),
            container_path: FOLDER.into(),
            read_only: true,
        })
    }
}

impl Drop for Inside {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("silobox: cleaning up: {}: {e}", self.0.display());
        }
    }
}

/// The command line that starts another one closed.
pub fn through(settings: &Settings, command_line: &str) -> String {
    let most = settings.extra.processes.unwrap_or(512);
    format!(r"{FOLDER}\silobox.exe {COMMAND} {most} {command_line}")
}

/// The one that has to run before, as an administrator of the container.
pub fn opening(settings: &Settings) -> String {
    let mut words = vec![format!(r"{FOLDER}\silobox.exe"), OPEN.into()];
    let folders = settings.resources.folders.iter().filter(|f| !f.read_only);
    words.extend(folders.map(|f| f.container_path.clone()));
    quote::join(&words)
}

/// What [`opening`] does in the container.
pub fn open(folders: &[String]) -> Result<(), Failure> {
    let folders: Vec<_> = folders.iter().map(Path::new).collect();
    Ok(open_to_closed(Path::new(TEMPORARY), &folders)?)
}

/// What [`through`] does in the container. Gives how the program ended.
pub fn run() -> Result<u32, Failure> {
    for name in ["TEMP", "TMP"] {
        // SAFETY: there is only this thread.
        unsafe { std::env::set_var(name, TEMPORARY) };
    }
    Ok(start_closed(COMMAND)?)
}
