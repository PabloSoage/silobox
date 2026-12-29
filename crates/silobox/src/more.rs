//! Looks inside containers and images: `top`, `diff`, `export`, `commit`, `history` and `info`.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;
use silobox_engine_linux::{Change, Image};
use silobox_engine_windows::{self as files, Resources, Scratch, System};
use silobox_oci::Reference;

use crate::build_linux::Temporary;
use crate::builder::Stand;
use crate::container::LONGEST_START;
use crate::control;
use crate::home::{Home, Os, is_attended, lock_container};
use crate::linux;
use crate::manage::{print_line, shorten, size, table};
use crate::quote;
use crate::record::Record;
use crate::{Failure, describe, unzip};

/// A container of a Windows image that had ended, started without its program so that others can
/// be run in it. It ends again when dropped.
pub struct Visit {
    system: System,
    _scratch: Scratch,
    /// Last, so that nobody takes the rest for abandoned.
    _lock: File,
}

impl Drop for Visit {
    fn drop(&mut self) {
        // In order, so that all that was written reaches the disk.
        if let Err(e) = self.system.shut_down(Duration::from_secs(120)) {
            eprintln!("silobox: cleaning up: {e}");
        }
    }
}

impl Home {
    /// Starts a container that does not run, with its folders but without its program or network.
    pub fn visit(&self, record: &Record) -> Result<Visit, Failure> {
        let (scratch, lock) = match self.ended(record)? {
            Some(both) => both,
            None => {
                let path = self.container(&record.id);
                let lock = lock_container(&path)?;
                let mut scratch = Scratch::create(&path, &record.layers)?;
                scratch.keep();
                (scratch, lock)
            }
        };
        let resources = Resources {
            folders: record.settings.resources.folders.clone(),
            ..Resources::default()
        };
        let name = &record.settings.host_name;
        let system = System::create(&record.id, name, &scratch, None, &resources)?;
        system.start(LONGEST_START)?;
        Ok(Visit {
            system,
            _scratch: scratch,
            _lock: lock,
        })
    }

    /// Fails for what can only be done with one kind of container.
    fn only_linux(&self, what: &str) -> Result<(), Failure> {
        match self.os {
            Os::Linux => Ok(()),
            Os::Windows => Err(format!("{what} is only for containers of Linux images").into()),
        }
    }

    /// Prints the programs that run in a container.
    pub fn top(&self, record: &Record) -> Result<(), Failure> {
        if self.os == Os::Windows {
            let mut rows = vec![["PID", "TIME", "MEMORY", "COMMAND"].map(String::from)];
            for process in System::open(&record.id)?.processes()? {
                rows.push([
                    process.id.to_string(),
                    clock(process.processor),
                    size(process.memory),
                    process.name,
                ]);
            }
            print!("{}", table(&rows));
            return Ok(());
        }
        let mut rows = vec![["PID", "PPID", "USER", "TIME", "COMMAND"].map(String::from)];
        for process in control::processes(&record.id)? {
            rows.push([
                process.number.to_string(),
                process.parent.to_string(),
                process.user.to_string(),
                clock(process.time),
                quote::join(&process.arguments),
            ]);
        }
        print!("{}", table(&rows));
        Ok(())
    }

    /// A pack with what a container has changed, if it has changed anything.
    pub fn changes(&self, record: &Record, folder: &Temporary) -> Result<Option<PathBuf>, Failure> {
        let path = self.container(&record.id);
        if !is_attended(&path) {
            return Ok(linux::changes(&path).0);
        }
        let copy = folder.0.join("changes");
        control::changes(&record.id, &copy)?;
        Ok(Some(copy))
    }

    /// The files of a container of a Windows image, which has to have ended, and the mark that
    /// says that it is in use. Nothing if it has never started.
    fn ended(&self, record: &Record) -> Result<Option<(Scratch, File)>, Failure> {
        if self.is_going_on(record)? {
            let name = record.title();
            return Err(
                format!("{name} is running: with Windows images it has to end first").into(),
            );
        }
        let path = self.container(&record.id);
        let lock = lock_container(&path)?;
        if !path.is_dir() {
            return Ok(None);
        }
        self.recover(&record.id)?;
        let mut scratch = Scratch::open(&path, &record.layers)?;
        scratch.keep();
        Ok(Some((scratch, lock)))
    }

    /// Prints what a container has changed in the files of its image.
    pub fn diff(&self, record: &Record) -> Result<(), Failure> {
        if self.os == Os::Windows {
            let Some((scratch, _lock)) = self.ended(record)? else {
                return Ok(());
            };
            let staging = self.build(&format!("{}-diff", record.id));
            for (change, path) in scratch.changes(&staging)? {
                let letter = match change {
                    files::Change::New => 'A',
                    files::Change::Changed => 'C',
                    files::Change::Gone => 'D',
                };
                print_line(&format!(r"{letter} C:\{path}"));
            }
            return Ok(());
        }
        let folder = Temporary::new(self)?;
        if let Some(changes) = self.changes(record, &folder)? {
            for (change, path) in Image::open(&record.layers)?.changes(&changes)? {
                let letter = match change {
                    Change::New => 'A',
                    Change::Changed => 'C',
                    Change::Gone => 'D',
                };
                print_line(&format!("{letter} /{path}"));
            }
        }
        Ok(())
    }

    /// The files of a container, to look at them.
    pub fn files(&self, record: &Record, folder: &Temporary) -> Result<Image, Failure> {
        let mut layers: Vec<_> = self.changes(record, folder)?.into_iter().collect();
        layers.extend_from_slice(&record.layers);
        Ok(Image::open(&layers)?)
    }

    /// Writes all the files of a container as a tar.
    pub fn export(&self, record: &Record, to: Option<&str>) -> Result<(), Failure> {
        self.only_linux("export")?;
        let folder = Temporary::new(self)?;
        let image = self.files(record, &folder)?;
        let out: Box<dyn Write> = match to {
            Some(path) => Box::new(File::create(path).map_err(|e| format!("{path}: {e}"))?),
            None => Box::new(crate::attach::raw(false)?),
        };
        Ok(image.write_tar(BufWriter::with_capacity(1 << 20, out))?)
    }

    /// Makes an image with the files of a container, and with these `changes` as a Dockerfile
    /// writes them. Returns its full name.
    pub fn commit(
        &self,
        record: &Record,
        name: &str,
        note: &str,
        author: Option<&str>,
        changes: &[&str],
    ) -> Result<String, Failure> {
        let reference: Reference = name.parse()?;
        if reference.version.contains(':') {
            return Err("an image cannot be given a digest as its name".into());
        }
        let _using = self.using()?;
        let from: Reference = record.image.parse()?;
        let image = self.store()?.image(&from)?;
        let image = image.ok_or_else(|| format!("{from}, where it comes from, is not here"))?;
        let mut made = Stand::of(self, &image)?;
        if self.ground(&made.layers)? != record.layers {
            return Err(format!("{from} is not the image that the container was made from").into());
        }
        let folder = Temporary::new(self)?;
        if self.os == Os::Windows {
            if let Some((scratch, _lock)) = self.ended(record)? {
                made.note(note, Some(self.keep_changes(scratch, &record.id)?));
            }
        } else if let Some(changes) = self.changes(record, &folder)? {
            let mut own = changes;
            if !own.starts_with(&folder.0) {
                // The container goes on from its own one.
                let copy = folder.0.join("layer");
                #[cfg(windows)]
                fs::copy(&own, &copy)?;
                #[cfg(any(target_os = "linux", target_os = "android"))]
                silobox_engine_linux::copy(&own, &copy, &[])?;
                own = copy;
            }
            let layer = self.keep(&own)?;
            made.note(note, Some(layer));
        }
        self.configure(&mut made, changes)?;
        if let Some(author) = author {
            made.sign(author);
        }
        let manifest = self.write_image(&made)?;
        self.store()?.remember(&reference, &manifest)?;
        self.tell_of(record, "commit", Some(("comment", note.to_owned())));
        Ok(reference.to_string())
    }

    /// Makes an image from a tar with all its files, which may be compressed. Returns its full
    /// name.
    pub fn import(from: &str, name: &str, note: &str, changes: &[&str]) -> Result<String, Failure> {
        let home = Self::linux()?;
        let reference: Reference = name.parse()?;
        if reference.version.contains(':') {
            return Err("an image cannot be given a digest as its name".into());
        }
        let _using = home.using()?;
        let folder = Temporary::new(&home)?;
        let pack = folder.0.join("layer");
        let source: Box<dyn io::Read + Send> = match from {
            "-" => Box::new(io::stdin()),
            path => Box::new(File::open(path).map_err(|e| format!("{path}: {e}"))?),
        };
        let source = io::BufReader::with_capacity(1 << 20, source);
        silobox_engine_linux::pack(unzip::open(source)?, &pack)?;
        let mut made = Stand::empty(None);
        made.note(note, Some(home.keep(&pack)?));
        home.configure(&mut made, changes)?;
        let manifest = home.write_image(&made)?;
        home.store()?.remember(&reference, &manifest)?;
        home.tell("image", "import", &reference.to_string(), []);
        Ok(reference.to_string())
    }
}

/// Hours, minutes and seconds.
fn clock(time: Duration) -> String {
    let seconds = time.as_secs();
    let (hours, minutes) = (seconds / 3600, seconds / 60 % 60);
    format!("{hours}:{minutes:02}:{:02}", seconds % 60)
}

/// Prints how an image was made, the last step first.
pub fn history(home: &Home, name: &str, whole: bool) -> Result<(), Failure> {
    let image = describe::image(home, name)?;
    let reference = name.parse()?;
    let stored = home.store()?.image(&reference)?;
    let layers = stored.map(|i| i.manifest.layers).unwrap_or_default();
    let mut sizes = layers.iter().map(|l| l.size);
    let mut rows = Vec::new();
    for step in image["History"].as_array().into_iter().flatten() {
        let bytes = if step["empty_layer"] == Value::Bool(true) {
            0
        } else {
            sizes.next().unwrap_or(0)
        };
        let text = |name: &str| step[name].as_str().unwrap_or_default();
        let by = text("created_by").replace('\t', " ");
        let created = text("created");
        rows.push([
            created.get(..19).unwrap_or(created).to_owned(),
            size(bytes),
            if whole { by } else { shorten(&by, 80) },
        ]);
    }
    rows.push(["CREATED", "SIZE", "CREATED BY"].map(String::from));
    rows.reverse();
    print!("{}", table(&rows));
    Ok(())
}

/// Bytes of all that is in a folder.
fn weight(path: &std::path::Path) -> io::Result<u64> {
    let mut total = 0;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        total += if kind.is_dir() {
            weight(&entry.path()).unwrap_or(0)
        } else {
            entry.metadata().map_or(0, |m| m.len())
        };
    }
    Ok(total)
}

/// Prints how many things there are, where, and how much of the disk they take.
pub fn info() -> Result<(), Failure> {
    let mut rows = vec![["SYSTEM", "WHAT", "COUNT", "DISK"].map(String::from)];
    for home in Home::all()? {
        let records = home.records()?;
        let running = records.iter().filter(|r| home.is_running(r)).count();
        let counts = [
            ("images", home.store()?.images()?.len().to_string()),
            (
                "containers",
                format!("{} ({running} running)", records.len()),
            ),
            ("volumes", home.volumes()?.len().to_string()),
        ];
        let folders = [&["layers", "blobs"][..], &["containers"], &["volumes"]];
        for ((what, count), folders) in counts.into_iter().zip(folders) {
            let all = folders.iter().map(|f| weight(&home.folder(f)).unwrap_or(0));
            rows.push([home.os().name().into(), what.into(), count, size(all.sum())]);
        }
    }
    print!("{}", table(&rows));
    for home in Home::all()? {
        print_line(&format!(
            "{}: {}",
            home.os().name(),
            home.folder("").display()
        ));
    }
    Ok(())
}
