//! `silobox build`: makes an image from a Dockerfile.
//!
//! Each step that changes files runs in a container of its own, over the layers made so far,
//! and what it changed becomes one more layer. Its key, made of everything it depends on, is
//! noted so that the next build does not repeat it.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};
use silobox_engine_windows::{
    Connection, Folder, Network, ProcessSpec, Resources, Scratch, System, catch_interrupts,
    interrupted,
};
use silobox_oci::{Descriptor, Digest, Hashing, Image, Manifest, Reference, RunConfig};

use crate::Failure;
use crate::attach::{Output, attend};
use crate::build_linux;
use crate::build_linux::{Temporary, archive, extract, fetch, name_of};
use crate::container::{ADMINISTRATOR, LONGEST_START, new_id, shell_line};
use crate::context::{Gather, Ignored, PLAN, Plan, absolute, plan, taken_out};
use crate::dockerfile::{Copy, Instruction, Line, Step, escape_of, expand, parse};
use crate::git::Repository;
use crate::given::Given;
use crate::gzip::Gzip;
use crate::home::{Home, Made, Os, Wanted, lock_container, number};
use crate::log::utc;
use crate::quote;
use crate::recipe::{self, is_recipe};
use crate::record::now;

/// Folder of the root where a step finds what silobox hands it. It is left out of the layer.
const HANDED: &str = "silobox-build";
/// Folder of the root where the context is seen. Left out too.
const CONTEXT: &str = "silobox-context";

/// What to build, as the user asks for it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Build {
    /// Name of the image.
    pub name: String,
    /// Folder with the files.
    pub context: PathBuf,
    /// The Dockerfile, if it is not in the folder.
    pub file: Option<PathBuf>,
    /// Values for the variables declared with `ARG`.
    pub arguments: BTreeMap<String, String>,
    /// Stage to end at.
    pub target: Option<String>,
    /// Do again what was done before.
    pub no_cache: bool,
    /// No network for `RUN`.
    pub offline: bool,
    /// Only print the name of the image.
    pub quiet: bool,
    /// The kind of image, if it matters.
    pub platform: Option<Wanted>,
    /// Files that a `RUN` may ask for, by their names.
    pub secrets: BTreeMap<String, PathBuf>,
}

impl Build {
    /// Where the files are, if it is in a repository of git.
    fn repository(&self) -> Option<Repository<'_>> {
        Repository::parse(self.context.to_str()?)
    }
}

/// From one `FROM` to the next.
struct Stage<'a> {
    name: Option<String>,
    base: String,
    steps: &'a [Step],
}

/// An image being made.
#[derive(Clone)]
pub struct Stand {
    /// The whole configuration, with whatever silobox does not know.
    document: Value,
    pub config: RunConfig,
    pub layers: Vec<Descriptor>,
    /// Everything the files depend on.
    pub key: Digest,
}

impl Stand {
    /// An image as it is.
    pub fn of(home: &Home, image: &Image) -> Result<Self, Failure> {
        let digest = &image.manifest.config.digest;
        let document = serde_json::from_slice(&fs::read(home.store()?.path(digest))?)?;
        Ok(Self {
            document,
            config: image.config.config.clone(),
            layers: image.manifest.layers.clone(),
            key: digest.clone(),
        })
    }

    /// One of Linux with nothing.
    pub fn empty(processor: Option<&str>) -> Self {
        Self {
            document: json!({
                "architecture": processor.unwrap_or(crate::home::architecture()),
                "os": "linux",
                "rootfs": {"type": "layers", "diff_ids": []},
            }),
            config: RunConfig::default(),
            layers: Vec::new(),
            key: Digest::of(b"scratch"),
        }
    }

    /// Whether it is for a processor.
    pub fn is_for(&self, processor: &str) -> bool {
        self.document["architecture"] == processor
    }

    /// The processor it is for.
    pub fn processor(&self) -> &str {
        self.document["architecture"].as_str().unwrap_or_default()
    }

    /// Says who made it.
    pub fn sign(&mut self, author: &str) {
        self.document["author"] = json!(author);
    }

    /// Adds what a step has done to the configuration.
    pub fn note(&mut self, step: &str, layer: Option<Made>) {
        if let Some(new) = &layer {
            self.layers.push(new.layer.clone());
            let list = &mut self.document["rootfs"]["diff_ids"];
            match list.as_array_mut() {
                Some(list) => list.push(json!(new.diff_id)),
                None => *list = json!([new.diff_id]),
            }
        }
        let entry = json!({
            "created": utc(now() * 1000),
            "created_by": step,
            "empty_layer": layer.is_none(),
        });
        match self.document["history"].as_array_mut() {
            Some(list) => list.push(entry),
            None => self.document["history"] = json!([entry]),
        }
    }
}

pub struct Builder<'a> {
    pub home: Home,
    pub build: &'a Build,
    pub context: PathBuf,
    pub ignored: Ignored,
    escape: char,
    stages: Vec<Stage<'a>>,
    /// Variables declared before the first `FROM`.
    globals: BTreeMap<String, String>,
    done: HashMap<usize, Stand>,
}

impl Home {
    /// Builds an image and returns its full name. What it starts from says of which system it is.
    pub fn build_image(build: &Build) -> Result<String, Failure> {
        if let Some(from) = build.repository() {
            let mut build = build.clone();
            let _given = Self::linux()?.bring(&mut build, &from)?;
            return Self::build_image(&build);
        }
        let reference: Reference = build.name.parse()?;
        if reference.version.contains(':') {
            return Err("an image cannot be given a digest as its name".into());
        }
        Self::with_builder(build, |mut builder, last| {
            catch_interrupts()?;
            let home = builder.choose(last)?;
            builder.home = home.clone();
            builder.globals.extend(platform(&home));
            let using = home.using()?;
            home.sweep()?;
            let made = builder.make(last)?;
            let manifest = home.write_image(&made)?;
            home.store()?.remember(&reference, &manifest)?;
            home.tell("image", "build", &reference.to_string(), []);
            // It will be wanted at once, and a layer that cannot be unpacked is better known now.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if builder.whole().is_dir() {
                silobox_engine_linux::built(&home.layers(&made.layers)?, &builder.whole())?;
            }
            home.ground(&made.layers)?;
            drop(using);
            #[cfg(any(target_os = "linux", target_os = "android"))]
            home.thin_if_alone();
            Ok(reference.to_string())
        })
    }

    /// The home for the image that a build makes.
    pub fn for_build(build: &Build) -> Result<Self, Failure> {
        if build.repository().is_some() {
            // It is not here yet, and those are the usual ones.
            return Self::linux();
        }
        Self::with_builder(build, |builder, last| builder.choose(last))
    }

    /// Brings the files of a build from a repository. They go away with what this returns.
    fn bring(&self, build: &mut Build, from: &Repository) -> Result<Given, Failure> {
        catch_interrupts()?;
        let commit = from.commit()?;
        eprintln!("bringing {} at {commit}", from.url);
        let given = Given::new()?;
        let none = Build::default();
        let mut builder = self.builder(&none);
        let _using = self.using()?;
        let tree = builder.clone_git(0, from.url, &commit, false)?;
        extract(&tree, &from.path()?, &given.files())?;
        given.becomes(build)?;
        Ok(given)
    }

    /// One without stages yet.
    fn builder<'a>(&self, build: &'a Build) -> Builder<'a> {
        Builder {
            home: self.clone(),
            build,
            context: PathBuf::new(),
            ignored: Ignored::default(),
            escape: '\\',
            stages: Vec::new(),
            globals: BTreeMap::new(),
            done: HashMap::new(),
        }
    }

    /// Reads what a build needs, and calls `f` with it and the number of the last stage.
    fn with_builder<T>(
        build: &Build,
        f: impl FnOnce(Builder, usize) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let mut context = std::path::absolute(&build.context)?;
        let mut file = build.file.clone();
        // As they are given to Apptainer.
        if file.is_none() && context.is_file() && context.extension().is_some_and(|e| e == "def") {
            let above = context.parent().map(Path::to_owned);
            file = Some(std::mem::replace(&mut context, above.unwrap_or_default()));
        }
        if !context.is_dir() {
            return Err(format!("{}: not a folder", context.display()).into());
        }
        let file = file.unwrap_or_else(|| context.join("Dockerfile"));
        let text = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let ignored = match fs::read_to_string(context.join(".dockerignore")) {
            Ok(text) => Ignored::parse(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ignored::default(),
            Err(e) => return Err(format!(".dockerignore: {e}").into()),
        };
        let steps = if is_recipe(&text) {
            let folder = file.parent().unwrap_or(&context);
            recipe::read(&text, &build.arguments, folder)?
        } else {
            parse(&text)?
        };
        let escape = escape_of(&text);
        let home = Self::linux()?;
        let mut builder = Builder {
            globals: platform(&home),
            home,
            build,
            context,
            ignored,
            escape,
            stages: Vec::new(),
            done: HashMap::new(),
        };
        builder.split(&steps)?;
        let last = match &build.target {
            None => builder.stages.len() - 1,
            Some(target) => builder
                .stage(target)
                .ok_or_else(|| format!("no such stage: {target}"))?,
        };
        f(builder, last)
    }

    /// Changes how the programs of an image are run, as these lines of a Dockerfile say.
    pub fn configure(&self, made: &mut Stand, lines: &[&str]) -> Result<(), Failure> {
        if lines.is_empty() {
            return Ok(());
        }
        let build = Build::default();
        let mut builder = self.builder(&build);
        for step in &parse(&lines.join("\n"))? {
            if matches!(
                step.instruction,
                Instruction::From { .. }
                    | Instruction::Arg(_)
                    | Instruction::Run { .. }
                    | Instruction::Copy(_)
            ) {
                return Err(format!("--change cannot do this: {}", step.text).into());
            }
            builder.step(0, made, &mut BTreeMap::new(), step)?;
        }
        Ok(())
    }

    /// Stores the configuration of an image and returns its manifest.
    pub fn write_image(&self, made: &Stand) -> Result<String, Failure> {
        let mut document = made.document.clone();
        document["created"] = json!(utc(now() * 1000));
        merge(&mut document["config"], serde_json::to_value(&made.config)?);
        let text = serde_json::to_vec(&document)?;
        let digest = self.store()?.put(&text)?;
        let mut manifest = serde_json::to_value(Manifest {
            config: Descriptor {
                media_type: "application/vnd.oci.image.config.v1+json".into(),
                digest,
                size: text.len() as u64,
            },
            layers: made.layers.clone(),
        })?;
        manifest["schemaVersion"] = json!(2);
        manifest["mediaType"] = json!("application/vnd.oci.image.manifest.v1+json");
        Ok(manifest.to_string())
    }
}

/// The variables that say for what a build is.
fn platform(home: &Home) -> BTreeMap<String, String> {
    let (os, own) = (home.os.name(), crate::home::architecture());
    let mut all = BTreeMap::new();
    for (side, processor) in [("TARGET", home.processor.unwrap_or(own)), ("BUILD", own)] {
        all.insert(format!("{side}PLATFORM"), format!("{os}/{processor}"));
        all.insert(format!("{side}OS"), os.into());
        all.insert(format!("{side}ARCH"), processor.into());
        all.insert(format!("{side}VARIANT"), String::new());
    }
    all
}

/// Puts the fields of `new` in `old`, which keeps the others.
fn merge(old: &mut Value, new: Value) {
    if !old.is_object() {
        *old = json!({});
    }
    if let (Value::Object(old), Value::Object(new)) = (old, new) {
        for (key, value) in new {
            if value.is_null() {
                old.remove(&key);
            } else {
                old.insert(key, value);
            }
        }
    }
}

impl Drop for Builder<'_> {
    fn drop(&mut self) {
        // What is left by one that has failed. Most have none.
        let whole = self.whole();
        if whole.is_dir() {
            let _ = silobox_engine_linux::discard(&whole);
        }
        let _ = fs::remove_file(whole.with_extension("layers"));
    }
}

impl<'a> Builder<'a> {
    /// Where its steps have the files of the image together, in the systems that need it.
    pub fn whole(&self) -> PathBuf {
        self.home.build(&format!("whole-{}", std::process::id()))
    }

    /// Splits the steps into stages.
    fn split(&mut self, steps: &'a [Step]) -> Result<(), Failure> {
        let starts: Vec<_> = steps
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s.instruction, Instruction::From { .. }))
            .map(|(i, _)| i)
            .collect();
        let first = *starts.first().ok_or("the Dockerfile has no FROM")?;
        for step in &steps[..first] {
            let Instruction::Arg(list) = &step.instruction else {
                return Err(format!("line {}: only ARG can go before FROM", step.line).into());
            };
            for (name, default) in list {
                let value = self.argument(name, default.as_deref(), &BTreeMap::new())?;
                self.globals.extend(value.map(|v| (name.clone(), v)));
            }
        }
        for (i, &start) in starts.iter().enumerate() {
            if let Instruction::From { image, name } = &steps[start].instruction {
                let base = expand(image, self.escape, &|n| self.globals.get(n).cloned())?;
                let end = starts.get(i + 1).copied().unwrap_or(steps.len());
                self.stages.push(Stage {
                    name: name.clone(),
                    base,
                    steps: &steps[start + 1..end],
                });
            }
        }
        Ok(())
    }

    /// The home for what a stage starts from.
    fn choose(&self, mut stage: usize) -> Result<Home, Failure> {
        if let Some(platform) = self.build.platform {
            return Home::wanted(platform);
        }
        loop {
            let base = &self.stages[stage].base;
            match self.stage(base).filter(|&n| n < stage) {
                Some(earlier) => stage = earlier,
                None if base == "scratch" => return Home::linux(),
                None => return Home::for_image(&base.parse()?, None),
            }
        }
    }

    /// The value of a variable of the build: the one given, or the default, or the global one.
    fn argument(
        &self,
        name: &str,
        default: Option<&str>,
        known: &BTreeMap<String, String>,
    ) -> Result<Option<String>, Failure> {
        if let Some(value) = self.build.arguments.get(name) {
            return Ok(Some(value.clone()));
        }
        match default {
            Some(text) => expand(text, self.escape, &|n| known.get(n).cloned()).map(Some),
            None => Ok(self.globals.get(name).cloned()),
        }
    }

    fn stage(&self, name: &str) -> Option<usize> {
        self.stages
            .iter()
            .position(|s| s.name.as_deref() == Some(&name.to_lowercase()))
            .or_else(|| name.parse().ok().filter(|&n| n < self.stages.len()))
    }

    /// Where a stage or a `COPY --from` starts: an earlier stage, or an image.
    pub fn start(&mut self, name: &str, before: usize) -> Result<Stand, Failure> {
        match self.stage(name).filter(|&n| n < before) {
            Some(stage) => self.make(stage),
            None if name == "scratch" && self.home.os == Os::Linux => {
                Ok(Stand::empty(self.home.processor))
            }
            None => {
                let reference: Reference = name.parse()?;
                Stand::of(&self.home, &self.home.image(&reference)?)
            }
        }
    }

    /// Makes a stage, and first those it needs.
    fn make(&mut self, index: usize) -> Result<Stand, Failure> {
        if let Some(made) = self.done.get(&index) {
            return Ok(made.clone());
        }
        let base = self.stages[index].base.clone();
        let steps = self.stages[index].steps;
        let mut made = self.start(&base, index)?;
        let mut arguments = BTreeMap::new();
        // What the base image wants to be done first, and only once.
        let asked = made.document["config"]
            .as_object_mut()
            .and_then(|config| config.remove("OnBuild"));
        for text in asked
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            for step in &parse(text.as_str().unwrap_or_default())? {
                eprintln!("[on build] {}", step.text);
                self.step(index, &mut made, &mut arguments, step)
                    .map_err(|e| format!("ONBUILD {}: {e}", step.text))?;
            }
        }
        for (i, step) in steps.iter().enumerate() {
            eprintln!(
                "[{}{}/{}] {}",
                self.stages[index]
                    .name
                    .as_ref()
                    .map_or(String::new(), |n| format!("{n} ")),
                i + 1,
                steps.len(),
                step.text
            );
            self.step(index, &mut made, &mut arguments, step)
                .map_err(|e| format!("line {}: {e}", step.line))?;
        }
        self.done.insert(index, made.clone());
        Ok(made)
    }

    fn step(
        &mut self,
        stage: usize,
        made: &mut Stand,
        arguments: &mut BTreeMap<String, String>,
        step: &Step,
    ) -> Result<(), Failure> {
        let os = self.home.os;
        let known = known(&made.config, arguments, os);
        let escape = self.escape;
        let expand = |text: &str| expand(text, escape, &|n| find_variable(&known, n, os));
        let mut layer = None;
        match &step.instruction {
            Instruction::From { .. } | Instruction::Ignored => {}
            Instruction::Arg(list) => {
                for (name, default) in list {
                    let value = self.argument(name, default.as_deref(), &known)?;
                    arguments.extend(value.map(|v| (name.clone(), v)));
                }
            }
            Instruction::Env(list) => {
                for (name, value) in list {
                    let value = expand(value)?;
                    let list = made.config.env.get_or_insert_default();
                    list.retain(|pair| {
                        !pair
                            .split_once('=')
                            .is_some_and(|(old, _)| is_same(old, name, os))
                    });
                    list.push(format!("{name}={value}"));
                }
            }
            Instruction::Label(list) => {
                for (name, value) in list {
                    let labels = made.config.labels.get_or_insert_default();
                    labels.insert(name.clone(), expand(value)?);
                }
            }
            Instruction::User(user) => made.config.user = expand(user)?,
            Instruction::Shell(words) => made.config.shell = Some(words.clone()),
            Instruction::Cmd(line) => made.config.cmd = Some(words(line, &made.config, os)),
            Instruction::Entrypoint(line) => {
                made.config.entrypoint = Some(words(line, &made.config, os));
                // That of the base image was meant for its own program.
                made.config.cmd = None;
            }
            Instruction::Ready(recipe) if os == Os::Linux => {
                let line = recipe.install(&made.config)?;
                layer = Some(self.run_linux(stage, made, &line, &[], true, &known)?);
                recipe.set(&mut made.config);
            }
            Instruction::Ready(_) => return Err("only for Linux images".into()),
            Instruction::StopSignal(signal) => made.config.stop_signal = Some(expand(signal)?),
            Instruction::Volume(list) => {
                for path in list {
                    let path = expand(path)?;
                    made.document["config"]["Volumes"][path] = json!({});
                }
            }
            Instruction::OnBuild(text) => match made.document["config"]["OnBuild"].as_array_mut() {
                Some(list) => list.push(json!(text)),
                None => made.document["config"]["OnBuild"] = json!([text]),
            },
            Instruction::Health(check) => made.config.healthcheck = Some(check.clone()),
            Instruction::Expose(list) => {
                for port in list {
                    let mut port = expand(port)?;
                    if !port.contains('/') {
                        port.push_str("/tcp");
                    }
                    let ports = made.config.exposed_ports.get_or_insert_default();
                    ports.insert(port, json!({}));
                }
            }
            Instruction::Workdir(path) if os == Os::Linux => {
                let path = build_linux::absolute(&made.config.working_dir, &expand(path)?);
                let path = match path.trim_end_matches('/') {
                    "" => "/",
                    path => path,
                };
                layer = self.work_in(made, path)?;
                made.config.working_dir = path.to_owned();
            }
            Instruction::Workdir(path) => {
                let path = absolute(&made.config.working_dir, &expand(path)?);
                let path = match path.trim_end_matches('\\') {
                    drive if drive.len() == 2 => format!("{drive}\\"),
                    path => path.to_owned(),
                };
                let plan = Plan {
                    folders: vec![path.clone().into()],
                    ..Plan::default()
                };
                made.config.working_dir = path.clone();
                layer = Some(self.layer(made, &["workdir", &path], |builder, layers| {
                    let handed = Handed::new(&builder.home, &plan)?;
                    builder.place(layers, &handed, None)
                })?);
            }
            Instruction::Run {
                line,
                mounts,
                alone,
            } if os == Os::Linux => {
                let mounts = mounts
                    .iter()
                    .map(|m| expand(m))
                    .collect::<Result<Vec<_>, _>>()?;
                layer = Some(self.run_linux(
                    stage,
                    made,
                    line,
                    &mounts,
                    *alone || self.build.offline,
                    &known,
                )?);
            }
            Instruction::Run {
                line,
                mounts,
                alone,
            } => {
                if !mounts.is_empty() {
                    return Err("--mount is not supported with Windows images".into());
                }
                if matches!(line, Line::Shell(text) if text.contains('\n')) {
                    return Err("here-documents are not supported with Windows images".into());
                }
                let command_line = match line {
                    Line::Shell(text) => shell_line(&made.config, text),
                    Line::Exec(words) => quote::join(words),
                };
                let spec = ProcessSpec {
                    command_line,
                    user: made.config.user.clone(),
                    working_directory: made.config.working_dir.clone(),
                    environment: known.clone(),
                    create_std_out_pipe: true,
                    create_std_err_pipe: true,
                    ..ProcessSpec::default()
                };
                let on = serde_json::to_string(&spec)?;
                let network = !self.build.offline && !alone;
                layer = Some(self.layer(made, &["run", &on], |builder, layers| {
                    builder.run(layers, &spec, network, Vec::new())
                })?);
            }
            Instruction::Copy(copy) => {
                let mut copy = copy.clone();
                for text in copy.sources.iter_mut().chain([&mut copy.target]) {
                    *text = expand(text)?;
                }
                for text in copy.owner.iter_mut().chain(copy.mode.as_mut()) {
                    *text = expand(text)?;
                }
                for text in copy.texts.iter_mut().filter(|t| t.expands) {
                    text.text = expand(&text.text)?;
                }
                if os == Os::Linux {
                    layer = Some(self.copy(stage, made, &copy)?);
                    made.note(&step.text, layer);
                    return Ok(());
                }
                let Copy {
                    from,
                    sources,
                    target,
                    ..
                } = &copy;
                let target = absolute(&made.config.working_dir, target);
                layer = Some(match from {
                    None => self.copy_here(made, &copy, &target)?,
                    Some(name) => {
                        let other = self.start(name, stage)?;
                        let on = [
                            "copy from",
                            other.key.hex(),
                            &serde_json::to_string(&(sources, &target))?,
                        ];
                        self.layer(made, &on, |builder, layers| {
                            builder.place_from(&other, layers, sources, &target)
                        })?
                    }
                });
            }
        }
        made.note(&step.text, layer);
        Ok(())
    }

    /// The layer of a step that depends on the files so far and on what `on` says, made with
    /// `make` if there is none from before.
    pub fn layer(
        &self,
        made: &mut Stand,
        on: &[&str],
        make: impl FnOnce(&Self, &[PathBuf]) -> Result<Made, Failure>,
    ) -> Result<Made, Failure> {
        let mut key = made.key.to_string();
        for part in on {
            // The length keeps two parts from passing for others.
            key.push_str(&format!(" {} {part}", part.len()));
        }
        let key = Digest::of(key.as_bytes());
        let note = self.home.cached(&key);
        made.key = key;
        if !self.build.no_cache
            && let Some(step) = fs::read(&note)
                .ok()
                .and_then(|text| serde_json::from_slice::<Made>(&text).ok())
            && self.home.store()?.contains(&step.layer.digest)
        {
            eprintln!("  as before");
            return Ok(step);
        }
        let layers = match made.layers[..] {
            [] => Vec::new(),
            _ => self.home.layers(&made.layers)?,
        };
        let step = make(self, &layers)?;
        fs::write(&note, serde_json::to_vec(&step)?)?;
        Ok(step)
    }

    /// What the files of a plan depend on: their names and contents.
    pub fn fingerprint(&self, plan: &Plan) -> Result<String, Failure> {
        let digest = |file: &crate::context::Copy| -> Result<Digest, String> {
            let path = self.context.join(&file.from);
            let bad = |e: std::io::Error| format!("{}: {e}", path.display());
            if file.link {
                let to = std::fs::read_link(&path).map_err(bad)?;
                return Ok(Digest::of(to.as_os_str().as_encoded_bytes()));
            }
            let mut hash = Hashing::new(std::io::sink());
            let mut file = File::open(&path).map_err(bad)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = file.metadata().map_err(bad)?.permissions().mode();
                std::io::Write::write_all(&mut hash, &mode.to_le_bytes()).map_err(bad)?;
            }
            std::io::copy(&mut file, &mut hash).map_err(bad)?;
            Ok(hash.finish().1)
        };
        // Most of the time goes in opening them, and that can be done at once.
        let next = AtomicUsize::new(0);
        let work = || {
            let mut out = Vec::new();
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(file) = plan.files.get(i) else {
                    return Ok::<_, String>(out);
                };
                out.push((i, digest(file)?));
            }
        };
        let threads = thread::available_parallelism().map_or(1, |n| n.get());
        let mut digests = thread::scope(|scope| {
            let threads = 0..threads.min(plan.files.len());
            let threads: Vec<_> = threads.map(|_| scope.spawn(work)).collect();
            let mut all = Vec::new();
            for thread in threads {
                all.extend(thread.join().map_err(|_| "a file could not be read")??);
            }
            Ok::<_, String>(all)
        })?;
        digests.sort_by_key(|d| d.0);
        let mut all = serde_json::to_string(plan)?;
        for (_, digest) in digests {
            all.push_str(digest.hex());
        }
        Ok(Digest::of(all.as_bytes()).to_string())
    }

    /// `COPY` and `ADD` of what is out of the images, into a Windows one.
    fn copy_here(&self, made: &mut Stand, copy: &Copy, target: &str) -> Result<Made, Failure> {
        let is_address = |s: &&String| copy.adds && s.contains("://");
        let (urls, files): (Vec<_>, Vec<_>) = copy.sources.iter().partition(is_address);
        if copy.sum.is_some() && (urls.len() != 1 || !files.is_empty()) {
            return Err("ADD --checksum is of only one address".into());
        }
        let count = urls.len() + files.len() + copy.texts.len();
        let is_folder = target.ends_with('\\');
        if count > 1 && !is_folder {
            return Err(format!("{target}: with several files it has to end in \\").into());
        }
        // What is not in the context goes in a folder of its own, by its number.
        let own = Temporary::new(&self.home)?;
        let mut on = vec!["copy".to_owned()];
        let mut more = Vec::new();
        for url in urls {
            let (name, path) = (name_of(url)?, own.0.join(more.len().to_string()));
            let digest = fetch(url, &path, copy.sum.as_deref())?;
            on.push(format!("{name} {digest}"));
            more.push(name);
        }
        for text in &copy.texts {
            fs::write(own.0.join(more.len().to_string()), &text.text)?;
            on.push(serde_json::to_string(&(&text.name, &text.text))?);
            more.push(text.name.clone());
        }
        let files: Vec<_> = files.into_iter().cloned().collect();
        let mut plan = match files[..] {
            [] => Plan::default(),
            _ => plan(&self.context, &files, target, &self.ignored)?,
        };
        on.push(self.fingerprint(&plan)?);
        plan.from = PathBuf::from(r"C:\").join(CONTEXT);
        if copy.adds {
            let mut kept = Vec::new();
            for file in plan.files {
                if file.is_named && archive(&self.context.join(&file.from))?.is_some() {
                    on.push(format!("unpack {}", file.from.display()));
                    // It is what it has that goes there.
                    plan.archives
                        .push((plan.from.join(&file.from), target.into()));
                } else {
                    kept.push(file);
                }
            }
            plan.files = kept;
        }
        let given = PathBuf::from(r"C:\").join(HANDED).join("given");
        for (i, name) in more.iter().enumerate() {
            let to = PathBuf::from(target);
            plan.files.push(crate::context::Copy {
                from: given.join(i.to_string()),
                to: if is_folder { to.join(name) } else { to },
                ..crate::context::Copy::default()
            });
        }
        on.push(target.to_owned());
        let on: Vec<_> = on.iter().map(String::as_str).collect();
        self.layer(made, &on, |builder, layers| {
            let handed = Handed::new(&builder.home, &plan)?;
            fs::create_dir(handed.0.join("given"))?;
            for i in 0..more.len() {
                let i = i.to_string();
                fs::copy(own.0.join(&i), handed.0.join("given").join(&i))?;
            }
            builder.place(layers, &handed, Some(&builder.context))
        })
    }

    /// Does what the plan of `handed` says in a container over `layers`. `context` is the folder it
    /// copies from, if any.
    fn place(
        &self,
        layers: &[PathBuf],
        handed: &Handed,
        context: Option<&Path>,
    ) -> Result<Made, Failure> {
        let mut folders = vec![shared(&handed.0, HANDED, true)?];
        if let Some(context) = context {
            folders.push(shared(context, CONTEXT, true)?);
        }
        self.run(layers, &placer(), false, folders)
    }

    /// Copies files of another image: first out of it, and then to where they go.
    fn place_from(
        &self,
        other: &Stand,
        layers: &[PathBuf],
        sources: &[String],
        target: &str,
    ) -> Result<Made, Failure> {
        let from = self.home.layers(&other.layers)?;
        let root = PathBuf::from(r"C:\");
        let gather = Gather {
            sources: sources.to_vec(),
            target: target.into(),
            to: root.join(CONTEXT),
        };
        let handed = Handed::new(
            &self.home,
            &Plan {
                from: root.clone(),
                gather: Some(gather),
                ..Plan::default()
            },
        )?;
        // A folder with nothing else: what runs there could put a link in place of any other.
        let files = Temporary::new(&self.home)?;
        let container = Container::new(&self.home, &from)?;
        let folders = vec![
            shared(&handed.0, HANDED, true)?,
            shared(&files.0, CONTEXT, false)?,
        ];
        container.run(&placer(), false, folders)?;
        drop(container);
        let mut plan = taken_out(&files.0, target)?;
        plan.from = root.join(CONTEXT);
        let handed = Handed::new(&self.home, &plan)?;
        self.place(layers, &handed, Some(&files.0))
    }

    /// Runs a program in a container over `layers`, and makes a layer of what it changes.
    fn run(
        &self,
        layers: &[PathBuf],
        spec: &ProcessSpec,
        network: bool,
        folders: Vec<Folder>,
    ) -> Result<Made, Failure> {
        let container = Container::new(&self.home, layers)?;
        container.run(spec, network, folders)?;
        self.home.keep_changes(container.scratch, &container.id)
    }
}

impl Home {
    /// Makes a layer of what a container of a Windows image has changed.
    pub fn keep_changes(&self, scratch: Scratch, id: &str) -> Result<Made, Failure> {
        let staging = self.build(&format!("{id}-layer"));
        let mut tar = Hashing::new(Gzip::new(self.store()?.create()?));
        scratch.export(&staging, &[HANDED, CONTEXT], &mut tar)?;
        let (compressed, diff_id, _) = tar.finish();
        let (digest, size) = compressed.finish()?.finish()?;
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

/// A folder of the host seen in the root of the container as `name`.
fn shared(path: &Path, name: &str, read_only: bool) -> Result<Folder, Failure> {
    Ok(Folder {
        host_path: path
            .to_str()
            .ok_or_else(|| format!("{}: not Unicode", path.display()))?
            .into(),
        container_path: format!(r"C:\{name}"),
        read_only,
    })
}

/// Runs silobox itself in the container, to carry a plan out.
fn placer() -> ProcessSpec {
    ProcessSpec {
        command_line: format!(r"C:\{HANDED}\silobox.exe place C:\{HANDED}\plan.json"),
        user: ADMINISTRATOR.into(),
        create_std_out_pipe: true,
        create_std_err_pipe: true,
        ..ProcessSpec::default()
    }
}

/// A folder with silobox and a plan, deleted at the end.
struct Handed(PathBuf);

impl Handed {
    fn new(home: &Home, plan: &Plan) -> Result<Self, Failure> {
        let handed = Self(home.build(&new_id()));
        fs::create_dir(&handed.0)?;
        fs::copy(std::env::current_exe()?, handed.0.join("silobox.exe"))?;
        fs::write(handed.0.join(PLAN), serde_json::to_vec(plan)?)?;
        Ok(handed)
    }
}

impl Drop for Handed {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("silobox: cleaning up: {}: {e}", self.0.display());
        }
    }
}

/// A container for one step.
struct Container<'a> {
    home: &'a Home,
    id: String,
    scratch: Scratch,
    /// Last, so that nobody takes the rest for abandoned.
    _lock: File,
}

impl<'a> Container<'a> {
    fn new(home: &'a Home, layers: &[PathBuf]) -> Result<Self, Failure> {
        let id = new_id();
        let path = home.container(&id);
        let lock = lock_container(&path)?;
        Ok(Self {
            home,
            scratch: Scratch::create(&path, layers)?,
            id,
            _lock: lock,
        })
    }

    /// Runs a program to its end. Fails if it does.
    fn run(&self, spec: &ProcessSpec, network: bool, folders: Vec<Folder>) -> Result<(), Failure> {
        let connection = if network {
            let _lock = self.home.lock()?;
            Some(Connection::new(
                number(&self.id)?,
                &[],
                &Network::default(),
            )?)
        } else {
            None
        };
        let resources = Resources {
            folders,
            ..Resources::default()
        };
        let system = System::create(
            &self.id,
            &self.id[..12],
            &self.scratch,
            connection.as_ref(),
            &resources,
        )?;
        system.start(LONGEST_START)?;
        if let Some(connection) = &connection {
            connection.attach()?;
        }
        let mut process = system.spawn(spec)?;
        let (exit, _) = attend(&mut process, &Output::Here, None, interrupted, || {
            system.terminate();
        })?;
        if interrupted() {
            return Err("interrupted".into());
        }
        if exit.code != 0 {
            return Err(format!("the command failed with code {}", exit.code).into());
        }
        // Ended in order, so that what the registry still has in memory reaches the disk.
        system.shut_down(Duration::from_secs(120))?;
        Ok(())
    }
}

/// Whether two variables are the same one. For Windows, capital letters do not matter.
fn is_same(one: &str, other: &str, os: Os) -> bool {
    match os {
        Os::Linux => one == other,
        Os::Windows => one.eq_ignore_ascii_case(other),
    }
}

/// Variables that a step sees. Those of the image win over those of the build.
fn known(
    config: &RunConfig,
    arguments: &BTreeMap<String, String>,
    os: Os,
) -> BTreeMap<String, String> {
    let mut all = arguments.clone();
    for (name, value) in config
        .env
        .iter()
        .flatten()
        .filter_map(|pair| pair.split_once('='))
    {
        all.retain(|old, _| !is_same(old, name, os));
        all.insert(name.into(), value.into());
    }
    all
}

fn find_variable(all: &BTreeMap<String, String>, name: &str, os: Os) -> Option<String> {
    all.iter()
        .find(|(n, _)| is_same(n, name, os))
        .map(|(_, value)| value.clone())
}

/// The program and arguments that a line means.
fn words(line: &Line, config: &RunConfig, os: Os) -> Vec<String> {
    match line {
        Line::Exec(words) => words.clone(),
        Line::Shell(text) if os == Os::Linux => crate::linux::shell(config, text),
        Line::Shell(text) => {
            let mut words = config
                .shell
                .clone()
                .unwrap_or_else(|| ["cmd", "/S", "/C"].map(String::from).to_vec());
            words.push(text.clone());
            words
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_configuration_keeps_what_silobox_does_not_know() {
        let mut old = json!({"Volumes": {"x": {}}, "User": "a", "Cmd": ["b"]});
        let config = RunConfig {
            user: "c".into(),
            ..RunConfig::default()
        };
        merge(&mut old, serde_json::to_value(config).unwrap());
        assert_eq!(old["Volumes"], json!({"x": {}}));
        assert_eq!(old["User"], "c");
        assert!(old.get("Cmd").is_none());
    }

    #[test]
    fn the_image_wins_over_the_build() {
        let config = RunConfig {
            env: Some(vec!["PATH=image".into()]),
            ..RunConfig::default()
        };
        let arguments = [("Path", "build"), ("V", "1")].map(|(a, b)| (a.into(), b.into()));
        let all = known(&config, &arguments.into(), Os::Windows);
        assert_eq!(
            find_variable(&all, "path", Os::Windows).as_deref(),
            Some("image")
        );
        assert_eq!(find_variable(&all, "V", Os::Windows).as_deref(), Some("1"));
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn shell_commands_go_to_the_shell_of_the_image() {
        let line = Line::Shell("echo a".into());
        let mut config = RunConfig::default();
        assert_eq!(
            words(&line, &config, Os::Windows),
            ["cmd", "/S", "/C", "echo a"]
        );
        assert_eq!(
            words(&line, &config, Os::Linux),
            ["/bin/sh", "-c", "echo a"]
        );
        config.shell = Some(vec!["powershell".into()]);
        assert_eq!(words(&line, &config, Os::Windows), ["powershell", "echo a"]);
    }
}
