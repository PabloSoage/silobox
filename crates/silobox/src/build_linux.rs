//! The steps of `silobox build` that change the files of a Linux image.
//!
//! Only `RUN` runs anything, in a process of its own, because there is one container for each.
//! What the others do is written straight into a new layer.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use silobox_engine_linux::{Folder, Image, ImageKind, Layer, Notes, Program, Setup, Tag};
use silobox_engine_windows::{catch_interrupts, interrupted};
use silobox_oci::{Descriptor, Digest, Hashing, download};

use crate::Failure;
use crate::attach::Output;
use crate::builder::{Builder, Stand};
use crate::container::new_id;
use crate::context::{Plan, matches, plan};
use crate::control;
use crate::dockerfile::{Copy, Line};
use crate::git::{self, Repository};
use crate::gzip::Gzip;
use crate::home::{self, Home, Made};
use crate::linux::{PATH, shell};
use crate::unzip;

/// Where the plan of a copy believes that it puts things.
const PLANNED: &str = if cfg!(windows) { r"T:\" } else { "/" };

/// A `RUN`, for the process that does it.
#[derive(Debug, Serialize, Deserialize)]
pub struct Run {
    layers: Vec<PathBuf>,
    arguments: Vec<String>,
    environment: Vec<String>,
    user: String,
    directory: String,
    alone: bool,
    /// Folders of the computer, where they go, and whether they are only to be read.
    folders: Vec<(PathBuf, String, bool)>,
    /// Whether the programs are of 32 bits.
    narrow: bool,
    /// Whether they are for x86, and this processor is not.
    intel: bool,
    /// Where to leave what it changes.
    save: PathBuf,
    /// Where the build has its files together, if they have to be.
    whole: PathBuf,
}

/// Does a `RUN`, in a process only for it.
pub fn run(file: &Path) -> Result<ExitCode, Failure> {
    let run: Run = serde_json::from_slice(&fs::read(file)?)?;
    catch_interrupts()?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let saved = run.save.clone();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        silobox_engine_linux::live_in(&crate::home::own_folder()?);
        silobox_engine_linux::build_in(run.whole);
    }
    let folders = run.folders.into_iter();
    let folders = folders.map(|(path, target, read_only)| Folder {
        path,
        target,
        read_only,
        fill: false,
        alone: false,
    });
    let program = Program {
        arguments: run.arguments,
        environment: run.environment,
        user: run.user,
        directory: run.directory,
        alone: run.alone,
        save: Some(run.save),
        narrow: run.narrow,
        intel: run.intel,
        folders: folders.collect(),
        ..Program::default()
    };
    let fill = |setup: &mut Setup| {
        for layer in run.layers.iter().rev() {
            setup.add_layer(layer)?;
        }
        setup.add_system("build", &[])
    };
    let streams = control::streams(&Output::Here, false, false)?;
    let code = silobox_engine_linux::run(fill, &program, streams, |_| {
        thread::spawn(|| {
            while !interrupted() {
                thread::sleep(Duration::from_millis(50));
            }
            silobox_engine_linux::stop(9);
        });
    })?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if code == 0 {
        silobox_engine_linux::close(&saved)?;
    }
    Ok(ExitCode::from(code as u8))
}

/// A folder that is deleted at the end.
pub struct Temporary(pub PathBuf);

impl Temporary {
    pub fn new(home: &Home) -> Result<Self, Failure> {
        let folder = Self(home.build(&new_id()));
        fs::create_dir(&folder.0)?;
        Ok(folder)
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("silobox: cleaning up: {}: {e}", self.0.display());
        }
    }
}

type Open<'a> = Box<dyn FnOnce() -> std::io::Result<Box<dyn Read>> + 'a>;

/// What to put somewhere.
enum What<'a> {
    Directory,
    File(u64, Open<'a>),
    Link(String),
    /// What is inside goes in the target.
    Archive(Box<dyn Read>),
}

/// Something to be put under the target, or in its place if it is only one file.
struct Placing<'a> {
    to: String,
    what: What<'a>,
    mode: u32,
    changed: (i64, u32),
    extra: Notes,
}

/// An absolute path for `path`, seen from `current`. It keeps a `/` at its end, which says that it
/// is a directory.
pub fn absolute(current: &str, path: &str) -> String {
    // Whoever writes in Windows may use its separators.
    let whole = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{current}/{path}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in whole.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let is_folder = path.ends_with('/') || path == "." || path == ".." || path.ends_with("/.");
    let end = if is_folder && !parts.is_empty() {
        "/"
    } else {
        ""
    };
    format!("/{}{end}", parts.join("/"))
}

/// What the file of an address is called.
pub fn name_of(url: &str) -> Result<String, Failure> {
    let name = url.split(['?', '#']).next().unwrap_or(url);
    if name.ends_with(".git") || !url.starts_with("http") {
        return Err(format!("ADD {url}: only addresses of http and https").into());
    }
    let name = name.rsplit('/').next();
    let name = name.filter(|n| !["", ".", ".."].contains(n) && !n.contains(['\\', ':']));
    let name = name.ok_or_else(|| format!("{url}: it has no name of a file"))?;
    Ok(name.to_owned())
}

/// Brings what is at an address to a file, and checks that it is what was expected.
pub fn fetch(url: &str, path: &Path, sum: Option<&str>) -> Result<Digest, Failure> {
    let mut hash = Hashing::new(File::create(path)?);
    std::io::copy(&mut download(url)?, &mut hash)?;
    let digest = hash.finish().1;
    if sum.is_some_and(|sum| digest.hex() != sum) {
        return Err(format!("{url} has come as {digest}, and that is not --checksum").into());
    }
    Ok(digest)
}

/// Opens an archive for `ADD`, if it is one.
pub fn archive(path: &Path) -> Result<Option<Box<dyn Read>>, Failure> {
    let is_tar = |from: &mut dyn Read| {
        let mut first = Vec::new();
        let read = from.take(512).read_to_end(&mut first);
        read.is_ok() && first.get(257..262) == Some(b"ustar")
    };
    if !is_tar(&mut unzip::open(File::open(path)?)?) {
        return Ok(None);
    }
    Ok(Some(unzip::open(File::open(path)?)?))
}

/// The permissions of a file.
#[cfg(unix)]
fn mode_of(info: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    info.permissions().mode() & 0o7777
}

/// Windows does not say which ones can be run. Docker does the same.
#[cfg(windows)]
fn mode_of(_: &fs::Metadata) -> u32 {
    0o755
}

/// Seconds since 1970, and nanoseconds, of the last change of a file.
fn changed(path: &Path) -> Result<(i64, u32), Failure> {
    let time = fs::metadata(path)?.modified()?;
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    Ok((since.as_secs().cast_signed(), since.subsec_nanos()))
}

/// What a plan over the context brings.
fn from_context<'a>(folder: &Path, plan: &Plan, adds: bool) -> Result<Vec<Placing<'a>>, Failure> {
    let inside = |path: &Path| -> Result<String, Failure> {
        let path = path.strip_prefix(PLANNED)?;
        let path = path.to_string_lossy();
        Ok(if cfg!(windows) {
            path.replace('\\', "/")
        } else {
            path.into_owned()
        })
    };
    let mut all = Vec::new();
    for path in &plan.folders {
        all.push(Placing {
            to: inside(path)?,
            what: What::Directory,
            // Of those that are made to put others in.
            mode: 0o755,
            changed: (0, 0),
            extra: None,
        });
    }
    for file in &plan.files {
        let path = folder.join(&file.from);
        let to = inside(&file.to)?;
        if file.link {
            all.push(Placing {
                to,
                what: What::Link(fs::read_link(&path)?.to_string_lossy().into_owned()),
                mode: 0o777,
                changed: (0, 0),
                extra: None,
            });
            continue;
        }
        let unpacked = if adds && file.is_named {
            archive(&path)?
        } else {
            None
        };
        let changed = changed(&path)?;
        let info = fs::metadata(&path)?;
        let size = info.len();
        all.push(Placing {
            to,
            what: match unpacked {
                Some(archive) => What::Archive(archive),
                None => What::File(
                    size,
                    Box::new(move || Ok(Box::new(File::open(path)?) as Box<dyn Read>)),
                ),
            },
            mode: mode_of(&info),
            changed,
            extra: None,
        });
    }
    Ok(all)
}

/// Paths of an image that match `pattern`, as they really are, with the name they have there.
fn find(image: &Image, pattern: &str) -> Result<Vec<(String, String)>, Failure> {
    let clean = absolute("", pattern);
    let mut found = vec![String::new()];
    for part in clean.split('/').filter(|p| !p.is_empty()) {
        let mut next = Vec::new();
        for path in found {
            if part.contains(['*', '?', '[']) {
                let real = image.find(&path).unwrap_or_default();
                let names = image.names(&real).into_iter();
                let fit = names.filter(|name| matches(part, name, true));
                next.extend(fit.map(|name| format!("{path}/{name}")));
            } else {
                next.push(format!("{path}/{part}"));
            }
        }
        found = next;
    }
    let found = found.into_iter().filter_map(|path| {
        let name = path.rsplit('/').next().unwrap_or_default().to_owned();
        Some((image.find(&path)?, name))
    });
    let found: Vec<_> = found.filter(|(path, _)| image.at(path).is_some()).collect();
    if found.is_empty() {
        return Err(format!("{pattern}: not found").into());
    }
    Ok(found)
}

/// What `sources` are in an image.
fn from_image<'a>(image: &'a Image, sources: &[String]) -> Result<Vec<Placing<'a>>, Failure> {
    let mut all = Vec::new();
    for source in sources {
        for (path, name) in find(image, source)? {
            let is_folder = matches!(image.at(&path), Some((ImageKind::Directory, _)));
            // What is in a directory, and not the directory itself.
            let first = if is_folder { String::new() } else { name };
            let mut left = vec![(path, first)];
            while let Some((path, to)) = left.pop() {
                let Some((kind, tag)) = image.at(&path) else {
                    continue;
                };
                let what = match kind {
                    ImageKind::Directory => {
                        for name in image.names(&path) {
                            let to = if to.is_empty() {
                                name.clone()
                            } else {
                                format!("{to}/{name}")
                            };
                            left.push((format!("{path}/{name}"), to));
                        }
                        What::Directory
                    }
                    ImageKind::File(size) => What::File(
                        size,
                        Box::new(move || Ok(Box::new(image.read(&path)?) as Box<dyn Read>)),
                    ),
                    ImageKind::Link(to) => What::Link(to),
                    ImageKind::Other => continue,
                };
                all.push(Placing {
                    to,
                    what,
                    mode: tag.mode,
                    changed: tag.changed,
                    extra: tag.extra,
                });
            }
        }
    }
    Ok(all)
}

/// Puts everything in a layer.
fn place(
    layer: &mut Layer,
    target: &str,
    owner: Option<(u32, u32)>,
    mode: Option<u32>,
    all: Vec<Placing>,
) -> Result<(), Failure> {
    let real = layer.image.find(target);
    let exists =
        real.is_some_and(|at| matches!(layer.image.at(&at), Some((ImageKind::Directory, _))));
    let alone = matches!(
        &all[..],
        [Placing {
            what: What::File(..) | What::Link(_),
            ..
        }]
    );
    let itself = alone && !exists && !target.ends_with('/');
    let base = target.trim_end_matches('/');
    for one in all {
        let path = if itself || one.to.is_empty() {
            base.to_owned()
        } else {
            format!("{base}/{}", one.to)
        };
        let tag = Tag {
            owner: owner.unwrap_or_default(),
            mode: mode.unwrap_or(one.mode),
            changed: one.changed,
            extra: one.extra,
        };
        match one.what {
            What::Directory => drop(layer.directory(&path, tag)?),
            What::File(size, open) => {
                let mut from = open().map_err(|e| format!("{}: {e}", one.to))?;
                layer.file(&path, tag, size, &mut from)?;
            }
            What::Link(to) => layer.link(&path, tag, to)?,
            What::Archive(tar) => layer.archive(base, owner, tar)?,
        }
    }
    Ok(())
}

/// What `--mount` of a `RUN` says.
#[derive(Debug, Default, PartialEq)]
struct Mount {
    kind: String,
    target: String,
    source: String,
    from: String,
    id: String,
    writes: Option<bool>,
}

impl Mount {
    fn parse(text: &str) -> Result<Self, Failure> {
        let mut mount = Self {
            kind: "bind".into(),
            ..Self::default()
        };
        for part in text.split(',') {
            let (key, value) = part.split_once('=').unwrap_or((part, "true"));
            let value = value.trim_matches('"').to_owned();
            match key {
                "type" => mount.kind = value,
                "target" | "dst" | "destination" => mount.target = value,
                "source" | "src" => mount.source = value,
                "from" => mount.from = value,
                "id" => mount.id = value,
                "rw" | "readwrite" => mount.writes = Some(value == "true"),
                "ro" | "readonly" => mount.writes = Some(value != "true"),
                // Everything is of whoever uses it, and caches are always shared.
                "sharing" | "uid" | "gid" | "mode" | "size" => {}
                "required" if value == "true" => {}
                _ => return Err(format!("--mount {key} is not supported").into()),
            }
        }
        if mount.target.is_empty() && mount.kind != "secret" {
            return Err("--mount needs a target".into());
        }
        Ok(mount)
    }
}

impl Home {
    /// Makes the layer that is in a pack.
    pub fn keep(&self, pack: &Path) -> Result<Made, Failure> {
        let mut tar = Hashing::new(Gzip::new(self.store()?.create()?));
        silobox_engine_linux::unpack(pack, &mut tar)?;
        let (compressed, diff_id, _) = tar.finish();
        let (digest, size) = compressed.finish()?.finish()?;
        // It is ready to be used as it is.
        let ready = self.layer(&digest).with_extension("pack");
        if !ready.exists() {
            fs::rename(pack, ready)?;
        }
        Ok(Made {
            layer: Descriptor {
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
                digest,
                size,
            },
            diff_id,
        })
    }
}

impl Builder<'_> {
    /// The layers so far, as an image to look at.
    fn view(&self, layers: &[PathBuf]) -> Result<Image, Failure> {
        Ok(Image::open(layers)?)
    }

    /// `WORKDIR`: only a layer if the directory is not there.
    pub fn work_in(&self, made: &mut Stand, path: &str) -> Result<Option<Made>, Failure> {
        let image = self.view(&self.home.layers(&made.layers)?)?;
        let there = image.find(path).and_then(|at| image.at(&at));
        if matches!(there, Some((ImageKind::Directory, _))) {
            return Ok(None);
        }
        let user = made.config.user.clone();
        let made = self.layer(made, &["workdir", path, &user], |builder, _| {
            let folder = Temporary::new(&builder.home)?;
            let pack = folder.0.join("layer");
            let tag = Tag {
                owner: image.owner(&user)?,
                mode: 0o755,
                changed: (crate::record::now().cast_signed(), 0),
                extra: None,
            };
            let mut layer = Layer::new(image, &pack)?;
            layer.directory(path, tag)?;
            layer.finish()?;
            builder.home.keep(&pack)
        })?;
        Ok(Some(made))
    }

    /// `COPY` and `ADD`, with their variables already replaced.
    pub fn copy(&mut self, stage: usize, made: &mut Stand, copy: &Copy) -> Result<Made, Failure> {
        let target = absolute(&made.config.working_dir, &copy.target);
        let mode = match &copy.mode {
            Some(text) => Some(
                u32::from_str_radix(text, 8).map_err(|_| format!("--chmod={text}: not octal"))?,
            ),
            None => None,
        };
        let options = serde_json::to_string(&(&target, &copy.owner, mode, copy.adds))?;
        // Files first, and then what is only text.
        let mut on = vec!["copy".to_owned(), options];
        let folder = Temporary::new(&self.home)?;
        let mut downloads = Vec::new();
        let mut found = Plan::default();
        let mut other = None;
        let mut trees = Vec::new();
        if let Some(name) = &copy.from {
            let from = self.start(name, stage)?;
            on.push(from.key.to_string());
            on.push(serde_json::to_string(&copy.sources)?);
            other = Some(self.view(&self.home.layers(&from.layers)?)?);
        } else {
            let is_address = |s: &&String| copy.adds && s.contains("://");
            for url in copy.sources.iter().filter(is_address) {
                if let Some(from) = Repository::parse(url) {
                    let commit = from.commit()?;
                    if copy.sum.as_ref().is_some_and(|sum| commit != *sum) {
                        let why = format!("it is now at {commit}, and that is not --checksum");
                        return Err(format!("{url}: {why}").into());
                    }
                    let path = from.path()?;
                    on.push(format!("{} {commit} {path} {}", from.url, copy.keeps_git));
                    let tree = self.clone_git(stage, from.url, &commit, copy.keeps_git)?;
                    trees.push((tree, path));
                    continue;
                }
                let name = name_of(url)?;
                let path = folder.0.join(format!("download-{}", downloads.len()));
                let digest = fetch(url, &path, copy.sum.as_deref())?;
                on.push(format!("{name} {digest}"));
                downloads.push((name, path));
            }
            let files: Vec<_> = copy
                .sources
                .iter()
                .filter(|s| !is_address(s))
                .cloned()
                .collect();
            if copy.sum.is_some() && (!files.is_empty() || downloads.len() + trees.len() != 1) {
                return Err("ADD --checksum is of only one address".into());
            }
            if !files.is_empty() {
                found = plan(&self.context, &files, PLANNED, &self.ignored)?;
                on.push(self.fingerprint(&found)?);
            }
            for text in &copy.texts {
                on.push(serde_json::to_string(&(&text.name, &text.text))?);
            }
        }
        let on: Vec<_> = on.iter().map(String::as_str).collect();
        self.layer(made, &on, |builder, layers| {
            let image = builder.view(layers)?;
            let owner = copy.owner.as_deref().map(|o| image.owner(o)).transpose()?;
            let mut all = match &other {
                Some(other) => from_image(other, &copy.sources)?,
                None => from_context(&builder.context, &found, copy.adds)?,
            };
            for (tree, path) in &trees {
                all.extend(from_image(tree, std::slice::from_ref(path))?);
            }
            for (name, path) in downloads {
                all.push(Placing {
                    to: name,
                    mode: 0o600,
                    changed: (0, 0),
                    extra: None,
                    what: What::File(
                        fs::metadata(&path)?.len(),
                        Box::new(move || Ok(Box::new(File::open(path)?) as Box<dyn Read>)),
                    ),
                });
            }
            for text in &copy.texts {
                let bytes = text.text.clone().into_bytes();
                all.push(Placing {
                    to: text.name.clone(),
                    mode: 0o644,
                    changed: (0, 0),
                    extra: None,
                    what: What::File(
                        bytes.len() as u64,
                        Box::new(
                            move || Ok(Box::new(std::io::Cursor::new(bytes)) as Box<dyn Read>),
                        ),
                    ),
                });
            }
            let pack = folder.0.join("layer");
            let mut layer = Layer::new(image, &pack)?;
            place(&mut layer, &target, owner, mode, all)?;
            layer.finish()?;
            builder.home.keep(&pack)
        })
    }

    /// The files of a repository of git, in `/tree` of an image.
    pub fn clone_git(
        &mut self,
        stage: usize,
        url: &str,
        commit: &str,
        keeps: bool,
    ) -> Result<Image, Failure> {
        let mut made = self.start(git::IMAGE, stage)?;
        let keeps = keeps.to_string();
        let words = ["sh", "-c", git::CLONE, "sh", url, commit, &keeps];
        let line = Line::Exec(words.map(String::from).into());
        let known = git::ENVIRONMENT.map(|(name, value)| (name.into(), value.into()));
        let tree = self.run_linux(stage, &mut made, &line, &[], false, &known.into())?;
        made.layers.push(tree.layer);
        self.view(&self.home.layers(&made.layers)?)
    }

    /// `RUN`. `known` are the variables it sees.
    pub fn run_linux(
        &mut self,
        stage: usize,
        made: &mut Stand,
        line: &Line,
        mounts: &[String],
        alone: bool,
        known: &BTreeMap<String, String>,
    ) -> Result<Made, Failure> {
        let arguments = match line {
            Line::Shell(text) => shell(&made.config, text),
            Line::Exec(words) => words.clone(),
        };
        let mut environment: Vec<_> = known.iter().map(|(n, v)| format!("{n}={v}")).collect();
        if !known.contains_key("PATH") {
            environment.push(PATH.into());
        }
        let folder = Temporary::new(&self.home)?;
        let mut folders = Vec::new();
        let mut on = vec!["run".to_owned()];
        for (i, text) in mounts.iter().enumerate() {
            let mount = Mount::parse(text)?;
            on.push(text.clone());
            let target = absolute(&made.config.working_dir, &mount.target);
            let own = folder.0.join(format!("mount-{i}"));
            let (path, writes) = match mount.kind.as_str() {
                "cache" => {
                    let id = Some(mount.id.as_str()).filter(|i| !i.is_empty());
                    let id = Digest::of(id.unwrap_or(&target).as_bytes());
                    let path = self.home.build(&format!("cache-{}", id.hex()));
                    fs::create_dir_all(&path)?;
                    (path, mount.writes.unwrap_or(true))
                }
                "tmpfs" => {
                    fs::create_dir(&own)?;
                    (own, true)
                }
                "bind" if mount.writes == Some(true) => {
                    return Err("--mount with type=bind is only to read".into());
                }
                "bind" if mount.from.is_empty() => {
                    let source = if mount.source.is_empty() {
                        "."
                    } else {
                        &mount.source
                    };
                    let source = absolute("", source);
                    let path = self.context.join(source.trim_matches('/'));
                    let found = plan(&self.context, &[source], PLANNED, &self.ignored)?;
                    on.push(self.fingerprint(&found)?);
                    (path, false)
                }
                "bind" => {
                    let from = self.start(&mount.from, stage)?;
                    on.push(from.key.to_string());
                    let image = self.view(&self.home.layers(&from.layers)?)?;
                    (extract(&image, &mount.source, &own)?, false)
                }
                "secret" => {
                    let id = if mount.id.is_empty() {
                        &mount.source
                    } else {
                        &mount.id
                    };
                    let secret = self.build.secrets.get(id);
                    let secret = secret.ok_or_else(|| format!("no --secret with id={id}"))?;
                    let target = if mount.target.is_empty() {
                        format!("/run/secrets/{id}")
                    } else {
                        target
                    };
                    folders.push((std::path::absolute(secret)?, target, true));
                    continue;
                }
                other => return Err(format!("--mount type={other} is not supported").into()),
            };
            folders.push((path, target, !writes));
        }
        let user = made.config.user.clone();
        let directory = made.config.working_dir.clone();
        on.push(serde_json::to_string(&(
            &arguments,
            &environment,
            &user,
            &directory,
            alone,
        ))?);
        let on: Vec<_> = on.iter().map(String::as_str).collect();
        let narrow = home::narrow().is_some_and(|name| made.is_for(name));
        let intel = home::is_intel(made.processor());
        self.layer(made, &on, |builder, layers| {
            let save = folder.0.join("layer");
            let run = Run {
                layers: layers.to_vec(),
                arguments,
                environment,
                user,
                directory,
                alone,
                folders,
                narrow,
                intel,
                save: save.clone(),
                whole: builder.whole(),
            };
            let file = folder.0.join("run.json");
            fs::write(&file, serde_json::to_vec(&run)?)?;
            let status = Command::new(std::env::current_exe()?)
                .arg("step")
                .arg(&file)
                .stdin(Stdio::null())
                .status()?;
            if interrupted() {
                return Err("interrupted".into());
            }
            match status.code() {
                Some(0) => builder.home.keep(&save),
                Some(code) => Err(format!("the command failed with code {code}").into()),
                None => Err("the command could not be run".into()),
            }
        })
    }
}

/// The place in the folder `to` of something that an image calls `name`. It is never out of it: images
/// can have names that here would lead somewhere else, and links on the way to other names.
fn place_in(to: &Path, name: &str) -> Result<PathBuf, Failure> {
    let mut path = to.to_owned();
    for part in name.split('/').filter(|p| !p.is_empty()) {
        path.push(silobox_engine_linux::name_there(part));
        let is_inside = !matches!(part, "." | "..") && path.parent().is_some_and(|p| p != path);
        let is_link = fs::symlink_metadata(&path).is_ok_and(|m| m.is_symlink());
        if !is_inside || is_link {
            return Err(format!("{name}: it cannot be put in a folder of this computer").into());
        }
    }
    Ok(path)
}

/// Takes a file or a directory out of an image, as files of the computer in `to`.
pub fn extract(image: &Image, source: &str, to: &Path) -> Result<PathBuf, Failure> {
    let source = if source.is_empty() { "/" } else { source };
    let mut out = to.to_owned();
    fs::create_dir(to)?;
    let all = from_image(image, &[source.to_owned()])?;
    for one in all {
        let path = place_in(to, &one.to)?;
        match one.what {
            What::Directory => fs::create_dir_all(&path)?,
            What::File(_, open) => {
                if let Some(above) = path.parent() {
                    fs::create_dir_all(above)?;
                }
                std::io::copy(&mut open()?, &mut File::create(&path)?)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&path, fs::Permissions::from_mode(one.mode & 0o777))?;
                }
                if !one.to.contains('/') && image.find(source).is_some_and(|p| is_file(image, &p)) {
                    out = path;
                }
            }
            #[cfg(unix)]
            What::Link(link) => std::os::unix::fs::symlink(link, &path)?,
            // As the file where it leads.
            #[cfg(windows)]
            What::Link(link) => {
                let from = absolute(&format!("{source}/{}/..", one.to), &link);
                if let Some(real) = image.find(&from).filter(|p| is_file(image, p)) {
                    std::io::copy(&mut image.read(&real)?, &mut File::create(&path)?)?;
                }
            }
            What::Archive(_) => {}
        }
    }
    Ok(out)
}

fn is_file(image: &Image, path: &str) -> bool {
    matches!(image.at(path), Some((ImageKind::File(_), _)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_made_absolute() {
        assert_eq!(absolute("", "app"), "/app");
        assert_eq!(absolute("/app", "."), "/app/");
        assert_eq!(absolute("/app/", "../x/"), "/x/");
        assert_eq!(absolute("/app", "/x"), "/x");
        assert_eq!(absolute("", "../../"), "/");
    }

    #[test]
    fn what_an_image_has_stays_in_its_folder() {
        let folder = silobox_engine_linux::private_folder().unwrap();
        assert_eq!(place_in(&folder, "").unwrap(), folder);
        assert_eq!(
            place_in(&folder, "a/b").unwrap(),
            folder.join("a").join("b")
        );
        assert!(place_in(&folder, "a/../../b").is_err());
        for name in [r"a\..\..\b", r"C:\b", "C:b", r"\\a\b", "a:b", "..."] {
            let path = place_in(&folder, name).unwrap();
            assert_eq!(path.parent(), Some(&*folder), "{name}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/", folder.join("link")).unwrap();
            assert!(place_in(&folder, "link/x").is_err() && place_in(&folder, "link").is_err());
        }
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn mounts_are_read() {
        let mount = Mount::parse("type=cache,target=/a,sharing=locked,id=x").unwrap();
        assert_eq!(
            (&*mount.kind, &*mount.target, &*mount.id),
            ("cache", "/a", "x")
        );
        let mount = Mount::parse("source=a,target=/b,ro").unwrap();
        assert_eq!((&*mount.kind, mount.writes), ("bind", Some(false)));
        assert!(Mount::parse("type=cache").is_err());
        assert!(Mount::parse("target=/a,fly=1").is_err());
    }
}
