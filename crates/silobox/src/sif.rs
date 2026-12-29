//! Images of Apptainer and SingularityCE: only one file, `.sif`, with a file system of `squashfs` in it. They
//! are run and loaded as any other image, in every system, and any image can be saved as one.
//!
//! What Apptainer calls `run` is what these images do by themselves here, and what it calls `exec` is to give
//! them a command: both with the variables that the image sets in its scripts.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::thread;

use serde::Deserialize;
use serde_json::Value;
use silobox_engine_linux::Image;
use silobox_oci::{
    Digest, Hashing, Key, Reference, RunConfig, gocryptfs, key_in_message, luks, mark, signed_text,
};

use crate::Failure;
use crate::build_linux::Temporary;
use crate::builder::Stand;
use crate::container::new_id;
use crate::home::{Home, Os};
use crate::record::now;
use crate::squash::{Maker, Squash};
use crate::trust;

const LAUNCH: &[u8] = b"#!/usr/bin/env run-singularity\n";
const MAGIC: &[u8] = b"SIF_MAGIC\0";
const HEADER: usize = 128;
/// What tells of each part of the file.
const PART: usize = 585;
/// Places for those that tell of the parts, in the files made here: as many as Apptainer leaves.
const PLACES: usize = 48;
/// More than any file has.
const MOST_PARTS: usize = 1024;
const FIRST: usize = 4096;
/// No document comes near this.
const DOCUMENT: u64 = 8 << 20;

const FILES: i32 = 0x4004;
const SIGNATURE: i32 = 0x4005;
const JSON: i32 = 0x4006;
/// The key of the files, for who has another one.
const MESSAGE: i32 = 0x4008;
const SQUASH: i32 = 1;
/// Encrypted by root, and by anybody else.
const LUKS: i32 = 5;
const GOCRYPTFS: i32 = 6;
/// The files that a container starts with.
const MAIN: i32 = 2;
/// What a container has changed.
const CHANGES: i32 = 4;

/// The whole configuration, for silobox itself.
const CONFIG: &str = "silobox-config.json";
pub const OWN: &str = "/.singularity.d/";
pub const EXEC: &str = "/.singularity.d/actions/exec";
pub const RUN: &str = "/.singularity.d/runscript";

struct Part {
    kind: i32,
    number: u32,
    /// Those that go together, and what it is about if it is a signature.
    group: u32,
    about: u32,
    /// What a signature protects of what is told of it, but for its number.
    told: Vec<u8>,
    name: String,
    offset: u64,
    size: u64,
    /// Of those with files: how they are, what they are for, and for which processor.
    system: i32,
    purpose: i32,
    processor: [u8; 2],
}

fn number<const N: usize>(from: &[u8], at: usize) -> [u8; N] {
    std::array::from_fn(|i| from[at + i])
}

/// The head of a file, if it is one of these.
fn head(file: &mut File) -> io::Result<Option<[u8; HEADER]>> {
    let mut head = [0; HEADER];
    file.seek(SeekFrom::Start(0))?;
    match file.read_exact(&mut head) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        done => done?,
    }
    Ok((&head[32..42] == MAGIC).then_some(head))
}

fn parts(file: &mut File, head: &[u8; HEADER]) -> Result<Vec<Part>, Failure> {
    let total = i64::from_le_bytes(number(head, 88));
    let at = i64::from_le_bytes(number(head, 96));
    let total = usize::try_from(total).ok().filter(|t| *t <= MOST_PARTS);
    let total = total.ok_or("its list of parts is broken")?;
    let mut all = vec![0; total * PART];
    file.seek(SeekFrom::Start(u64::try_from(at)?))?;
    file.read_exact(&mut all)?;
    let mut out = Vec::new();
    for part in all.as_chunks::<PART>().0.iter().filter(|p| p[4] != 0) {
        let name = part[73..201].split(|b| *b == 0).next().unwrap_or(&[]);
        out.push(Part {
            kind: i32::from_le_bytes(number(part, 0)),
            number: u32::from_le_bytes(number(part, 5)),
            group: u32::from_le_bytes(number(part, 9)),
            about: u32::from_le_bytes(number(part, 13)),
            told: [&part[13..17], &part[25..33], &part[41..49], &part[57..]].concat(),
            name: String::from_utf8_lossy(name).into_owned(),
            offset: u64::try_from(i64::from_le_bytes(number(part, 17)))?,
            size: u64::try_from(i64::from_le_bytes(number(part, 25)))?,
            system: i32::from_le_bytes(number(part, 201)),
            purpose: i32::from_le_bytes(number(part, 205)),
            processor: number(part, 209),
        });
    }
    Ok(out)
}

/// The number that they give to a processor, and its name.
const PROCESSORS: [(&[u8; 2], &str); 9] = [
    (b"01", "386"),
    (b"02", "amd64"),
    (b"03", "arm"),
    (b"04", "arm64"),
    (b"05", "ppc64"),
    (b"06", "ppc64le"),
    (b"11", "s390x"),
    (b"12", "riscv64"),
    (b"13", "loong64"),
];

/// Whether a file is one of these.
pub fn is_sif(path: &Path) -> bool {
    File::open(path).is_ok_and(|mut f| head(&mut f).is_ok_and(|h| h.is_some()))
}

/// The name of the image for a file that is asked to be run, which is loaded if it has not been, or if the
/// file is another one now. Nothing if what is asked for is not one of these files.
pub fn as_image(asked: &str) -> Result<Option<String>, Failure> {
    let path = Path::new(asked);
    if !asked.ends_with(".sif") || !path.is_file() {
        return Ok(None);
    }
    let mut file = File::open(path)?;
    let Some(head) = head(&mut file)? else {
        return Err(format!("{asked} is not an image of Apptainer").into());
    };
    let about = file.metadata()?;
    let place = fs::canonicalize(path)?;
    let text = format!(
        "{} {:?} {}",
        place.display(),
        about.modified()?,
        about.len()
    );
    let mut key = text.into_bytes();
    key.extend(head);
    // One that was loaded before somebody was trusted has not been checked.
    key.extend(trust::told_of_files()?.as_bytes());
    let parts = parts(&mut file, &head)?;
    let main = parts.iter().find(|p| p.kind == FILES && p.purpose == MAIN);
    if main.is_some_and(|p| p.system != SQUASH) {
        // What was read once with its key is not for who does not have it.
        let settings = ["PEM_DATA", "PEM_PATH", "PASSPHRASE"].map(setting);
        key.extend(mark(&serde_json::to_vec(&settings)?, &head)?);
    }
    let key = Digest::of(&key);
    let reference: Reference = format!("{}:{}", name_of(path), &key.hex()[..16]).parse()?;
    if Home::having_image(&reference).is_err() {
        eprintln!("silobox: unpacking {asked}, only this time");
        load(path, &reference)?;
    }
    Ok(Some(reference.to_string()))
}

/// How an image of a file is called, without its version.
fn name_of(path: &Path) -> String {
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let mut name = String::new();
    for c in stem.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            name.push(c);
        } else if !name.is_empty() && !name.ends_with('-') {
            name.push('-');
        }
    }
    let name = name.trim_end_matches('-');
    format!(
        "localhost/sif/{}",
        if name.is_empty() { "image" } else { name }
    )
}

/// Brings the image in a file, and returns its name.
pub fn load_file(path: &Path) -> Result<String, Failure> {
    let reference: Reference = name_of(path).parse()?;
    load(path, &reference)?;
    Ok(reference.to_string())
}

/// What Apptainer reads of its variables, with either of its names.
fn setting(name: &str) -> Option<String> {
    let of = |who| std::env::var(format!("{who}_ENCRYPTION_{name}")).ok();
    of("APPTAINER")
        .or_else(|| of("SINGULARITY"))
        .filter(|v| !v.is_empty())
}

/// Writes the squashfs of a file whose files are encrypted.
fn decrypt(file: &mut File, main: &Part, parts: &[Part], to: &File) -> Result<(), Failure> {
    let private = match setting("PEM_DATA") {
        Some(text) => Some(text),
        None => match setting("PEM_PATH") {
            Some(path) => Some(fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?),
            None => None,
        },
    };
    let is_message = |p: &&Part| p.kind == MESSAGE && p.about == main.number && p.size <= DOCUMENT;
    let key = match (private, parts.iter().find(is_message)) {
        (Some(private), Some(part)) => {
            let mut message = String::new();
            file.seek(SeekFrom::Start(part.offset))?;
            (&mut *file).take(part.size).read_to_string(&mut message)?;
            key_in_message(&private, &message)?
        }
        (None, Some(_)) => {
            let why = "it is encrypted: set APPTAINER_ENCRYPTION_PEM_PATH to the file with the private key";
            return Err(why.into());
        }
        (_, None) => {
            let why = "it is encrypted: set APPTAINER_ENCRYPTION_PASSPHRASE to its password";
            setting("PASSPHRASE").ok_or(why)?.into_bytes()
        }
    };
    let mut to = io::BufWriter::with_capacity(1 << 20, to);
    if main.system == LUKS {
        luks(&mut *file, main.offset, &key, &mut to)?;
    } else {
        const SETTINGS: &str = "gocryptfs.conf";
        let mut outer = Squash::open(&mut *file, main.offset, main.size)?;
        let settings = outer.read_file(SETTINGS, DOCUMENT)?;
        let settings = settings.ok_or("what tells how it is encrypted is missing")?;
        let names = outer.names()?;
        let name = names.iter().find(|n| *n != SETTINGS);
        let name = name.ok_or("it has no files")?;
        let from = outer.open_file(name)?.ok_or("it has no files")?;
        gocryptfs(&settings, from, &key, &mut to)?;
    }
    Ok(to.flush()?)
}

/// What a signature says that it has seen.
#[derive(Deserialize)]
struct Seen {
    version: u32,
    header: SeenHead,
    objects: Vec<SeenPart>,
}

#[derive(Deserialize)]
struct SeenHead {
    digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SeenPart {
    relative_id: u32,
    descriptor_digest: String,
    object_digest: String,
}

/// Checks that one of `keys` has signed what is run of a file, and all that goes with it.
fn check(
    file: &mut File,
    head: &[u8; HEADER],
    parts: &[Part],
    keys: &[Key],
) -> Result<(), Failure> {
    /// What says that a number is that of a group.
    const GROUP: u32 = 0xf000_0000;
    let main = parts.iter().find(|p| p.kind == FILES && p.purpose == MAIN);
    let group = main.ok_or("it has no files")?.group;
    let all: Vec<_> = parts.iter().filter(|p| p.group == group).collect();
    let first = all.iter().map(|p| p.number).min().unwrap_or_default();
    let signatures = parts
        .iter()
        .filter(|p| p.kind == SIGNATURE && p.about == group && group & GROUP == GROUP);
    let mut why = "it is not signed";
    for part in signatures.filter(|p| p.size <= DOCUMENT) {
        why = "nobody trusted has signed it";
        let mut text = Vec::new();
        file.seek(SeekFrom::Start(part.offset))?;
        (&mut *file).take(part.size).read_to_end(&mut text)?;
        let Some(text) = signed_text(keys, &text, now()) else {
            continue;
        };
        let Ok(seen) = serde_json::from_slice::<Seen>(&text) else {
            why = "its signature is of the older kind, that does not protect all of it";
            continue;
        };
        why = "it is not as it was when it was signed";
        let is_same = |wanted: &str, from: &mut dyn Read| -> io::Result<bool> {
            // Of a longer sum there is no need: it is what Apptainer uses.
            let Some(wanted) = wanted.strip_prefix("sha256:") else {
                return Ok(false);
            };
            let mut sum = Hashing::new(io::sink());
            io::copy(from, &mut sum)?;
            Ok(sum.finish().1.hex() == wanted)
        };
        let start = [&head[..45], &head[48..64]].concat();
        let mut is_good = seen.version == 1
            && seen.objects.len() == all.len()
            && is_same(&seen.header.digest, &mut &start[..])?;
        for part in &all {
            let number = part.number - first;
            let one = seen.objects.iter().find(|o| o.relative_id == number);
            let Some(one) = one.filter(|_| is_good) else {
                is_good = false;
                break;
            };
            let kind = part.kind.to_le_bytes();
            let told = [&kind[..], &[1], &number.to_le_bytes(), &part.told].concat();
            file.seek(SeekFrom::Start(part.offset))?;
            is_good = is_same(&one.descriptor_digest, &mut &told[..])?
                && is_same(&one.object_digest, &mut (&mut *file).take(part.size))?;
        }
        if is_good {
            return Ok(());
        }
    }
    Err(why.into())
}

/// `silobox verify` of one of these files.
pub fn verify(path: &Path, keys: &[Key]) -> Result<(), Failure> {
    let shown = path.display();
    let mut file = File::open(path).map_err(|e| format!("{shown}: {e}"))?;
    let head = head(&mut file)?.ok_or_else(|| format!("{shown} is not an image of Apptainer"))?;
    let done = parts(&mut file, &head).and_then(|parts| check(&mut file, &head, &parts, keys));
    done.map_err(|e| format!("{shown}: {e}").into())
}

/// Brings the image in a file with this name.
pub fn load(path: &Path, reference: &Reference) -> Result<(), Failure> {
    let shown = path.display();
    let mut file = File::open(path).map_err(|e| format!("{shown}: {e}"))?;
    let home = Home::linux()?;
    let _using = home.using()?;
    let folder = Temporary::new(&home)?;
    let keys = trust::keys_of_files()?;
    if !keys.is_empty() {
        // Whoever can write in the file is not to change it once it has been checked.
        let own = folder.0.join("checked.sif");
        io::copy(&mut file, &mut File::create(&own)?)?;
        file = File::open(&own)?;
    }
    let head = head(&mut file)?.ok_or_else(|| format!("{shown} is not an image of Apptainer"))?;
    let mut parts = parts(&mut file, &head).map_err(|e| format!("{shown}: {e}"))?;
    if !keys.is_empty() {
        check(&mut file, &head, &parts, &keys).map_err(|e| format!("{shown}: {e}"))?;
        // Anything else could have been added by anybody.
        let main = parts.iter().find(|p| p.kind == FILES && p.purpose == MAIN);
        let group = main.map(|p| p.group);
        parts.retain(|p| Some(p.group) == group);
    }
    let main = parts.iter().find(|p| p.kind == FILES && p.purpose == MAIN);
    let main = main.ok_or_else(|| format!("{shown} has no files"))?;
    if !matches!(main.system, SQUASH | LUKS | GOCRYPTFS) {
        return Err(format!("{shown}: its files are not in a squashfs").into());
    }
    if parts.iter().any(|p| p.kind == SIGNATURE) {
        eprintln!(
            "silobox: {shown} is signed, and nobody is trusted for it: see `silobox trust add .sif`"
        );
    }
    if parts
        .iter()
        .any(|p| p.kind == FILES && p.purpose == CHANGES)
    {
        eprintln!("silobox: {shown} also has changes made over the image, which are left out");
    }
    let known = PROCESSORS.iter().find(|(n, _)| **n == main.processor);
    let (_, processor) = known.ok_or_else(|| format!("{shown}: for a processor not known"))?;

    let mut whole = None;
    let mut given = None;
    for part in parts
        .iter()
        .filter(|p| p.kind == JSON && p.size <= DOCUMENT)
    {
        file.seek(SeekFrom::Start(part.offset))?;
        let document = serde_json::from_reader::<_, Value>((&mut file).take(part.size));
        let Ok(document) = document else { continue };
        if part.name == CONFIG {
            whole = Some(serde_json::from_value(document)?);
        } else if ["Env", "Cmd", "Entrypoint"]
            .iter()
            .any(|n| document.get(n).is_some())
        {
            given = serde_json::from_value::<RunConfig>(document).ok();
        }
    }
    let mut squash = if main.system == SQUASH {
        Squash::open(file, main.offset, main.size)?
    } else {
        eprintln!(
            "silobox: {shown} is encrypted, but what it has is kept here as it is, for you only"
        );
        let plain = folder.0.join("plain");
        let to = File::create(&plain)?;
        decrypt(&mut file, main, &parts, &to).map_err(|e| format!("{shown}: {e}"))?;
        Squash::open(File::open(&plain)?, 0, to.metadata()?.len())?
    };
    let config = match whole {
        Some(config) => config,
        None => configure(&mut squash, given.unwrap_or_default())?,
    };

    let pack = folder.0.join("layer");
    pipe(
        |to| squash.write_tar(to),
        |from| silobox_engine_linux::pack(from, &pack),
    )
    .map_err(|e| format!("{shown}: {e}"))?;
    let mut made = Stand::empty(Some(processor));
    made.config = config;
    let what = path.file_name().unwrap_or_default().to_string_lossy();
    made.note(&format!("silobox load {what}"), Some(home.keep(&pack)?));
    let manifest = home.write_image(&made)?;
    home.store()?.remember(reference, &manifest)?;
    home.tell("image", "load", &reference.to_string(), []);
    Ok(())
}

/// What an image does, from what it has in its files and from what the one that it was made from said.
fn configure(squash: &mut Squash<File>, given: RunConfig) -> Result<RunConfig, Failure> {
    let mut has = |path: &str| squash.has(path);
    let has_shell = has("bin/sh")? || has("usr/bin/sh")?;
    let mut config = if has_shell && has(EXEC)? {
        RunConfig {
            entrypoint: Some(vec![EXEC.into()]),
            cmd: has(RUN)?.then(|| vec![RUN.into()]),
            env: given.env,
            working_dir: given.working_dir,
            ..RunConfig::default()
        }
    } else {
        // All its files are of root, so it is not run as anybody else.
        RunConfig {
            user: String::new(),
            ..given
        }
    };
    if let Some(labels) = squash.read_file("/.singularity.d/labels.json", DOCUMENT)?
        && let Ok(labels) = serde_json::from_slice::<BTreeMap<String, String>>(&labels)
    {
        config.labels = Some(labels);
    }
    Ok(config)
}

/// Runs one that writes and another one that reads what it writes, at the same time.
fn pipe<T>(
    write: impl FnOnce(io::PipeWriter) -> io::Result<()> + Send,
    read: impl FnOnce(io::BufReader<io::PipeReader>) -> io::Result<T>,
) -> io::Result<T> {
    let (from, to) = io::pipe()?;
    thread::scope(|scope| {
        let writer = scope.spawn(|| write(to));
        let read = read(io::BufReader::with_capacity(1 << 20, from));
        let wrote = writer
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("a thread has ended")));
        match wrote {
            // The other one gave up, and it knows why.
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe && read.is_err() => read,
            Err(e) => Err(e),
            Ok(()) => read,
        }
    })
}

impl Home {
    /// Writes an image to a file as Apptainer has them.
    pub fn save_sif(&self, name: &str, out: &Path) -> Result<(), Failure> {
        if self.os != Os::Linux {
            return Err("only images of Linux can be saved as .sif".into());
        }
        let _using = self.using()?;
        let reference: Reference = name.parse()?;
        let image = self.store()?.image(&reference)?;
        let image = image.ok_or_else(|| format!("no such image: {reference}"))?;
        let made = Stand::of(self, &image)?;
        let processor = made.processor();
        let known = PROCESSORS.iter().find(|(_, n)| *n == processor);
        let (processor, _) =
            known.ok_or_else(|| format!("for a processor not known: {processor}"))?;
        let files = Image::open(&self.ground(&made.layers)?)?;

        // Not over a good one until it is whole.
        let mut partial = out.as_os_str().to_owned();
        partial.push(format!(".{}.partial", std::process::id()));
        let partial = Path::new(&partial);
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(partial);
        let file = file.map_err(|e| format!("{}: {e}", partial.display()))?;
        let done = write_sif(file, &files, &made.config, **processor, &reference);
        let done = done.and_then(|()| Ok(fs::rename(partial, out)?));
        if done.is_err() {
            let _ = fs::remove_file(partial);
        }
        done
    }
}

fn write_sif(
    mut file: File,
    files: &Image,
    config: &RunConfig,
    processor: [u8; 2],
    name: &Reference,
) -> Result<(), Failure> {
    let recipe = format!("bootstrap: docker\nfrom: {name}\n");
    let document = serde_json::to_vec(config)?;
    file.seek(SeekFrom::Start((FIRST + PLACES * PART) as u64))?;
    let mut parts = Vec::new();
    for (kind, name, data) in [
        (0x4001, "recipe", recipe.as_bytes()),
        (JSON, CONFIG, &document[..]),
    ] {
        let at = file.stream_position()?;
        file.write_all(data)?;
        parts.push((kind, name, at, data.len() as u64, data.len() as u64));
    }
    let end = file.stream_position()?;
    let start = end.next_multiple_of(4096);
    file.seek(SeekFrom::Start(start))?;
    let mut maker = Maker::new(io::BufWriter::with_capacity(1 << 20, file))?;
    pipe(
        |to| files.write_tar(io::BufWriter::with_capacity(1 << 20, to)),
        |from| maker.add_tar(from),
    )?;
    add_own(&mut maker, config, &recipe)?;
    let (to, size) = maker.finish()?;
    let mut file = to.into_inner().map_err(io::IntoInnerError::into_error)?;
    parts.push((FILES, "files", start, size, start - end + size));

    let time = now();
    let mut head = vec![0; 32];
    head[..LAUNCH.len()].copy_from_slice(LAUNCH);
    head.extend(MAGIC);
    head.extend(b"01\0");
    head.extend(processor);
    head.push(0);
    let id = u128::from_str_radix(&new_id(), 16)?;
    // Random ones say so in themselves.
    let id = id & !(0xf << 76) & !(3 << 62) | 4 << 76 | 2 << 62;
    head.extend(id.to_be_bytes());
    let data = (FIRST + PLACES * PART) as u64;
    for n in [
        time,
        time,
        (PLACES - parts.len()) as u64,
        PLACES as u64,
        FIRST as u64,
        (PLACES * PART) as u64,
        data,
        start + size - data,
    ] {
        head.extend(n.to_le_bytes());
    }
    head.resize(FIRST, 0);
    for (i, (kind, name, at, size, padded)) in parts.into_iter().enumerate() {
        let mut part = Vec::with_capacity(PART);
        part.extend(i32::to_le_bytes(kind));
        part.push(1);
        // Its number, its group, which has a mark, and what it is linked to.
        for n in [i as u32 + 1, 0xf000_0001, 0] {
            part.extend(n.to_le_bytes());
        }
        for n in [at, size, padded, time, time, 0, 0] {
            part.extend(n.to_le_bytes());
        }
        part.extend(name.as_bytes());
        part.resize(201, 0);
        if kind == FILES {
            part.extend(SQUASH.to_le_bytes());
            part.extend(MAIN.to_le_bytes());
            part.extend(processor);
        }
        part.resize(PART, 0);
        head.extend(part);
    }
    head.resize(data as usize, 0);
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&head)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // So that it can be run by its name, as those of Apptainer.
        file.set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    Ok(file.sync_all()?)
}

/// Adds what Apptainer looks for in an image, if it does not have it because it came from there.
fn add_own<W: Write + Seek>(
    to: &mut Maker<W>,
    config: &RunConfig,
    recipe: &str,
) -> Result<(), Failure> {
    // It puts things there, and cannot make them.
    for folder in ["dev", "home", "proc", "root", "sys", "tmp", "var/tmp"] {
        if !to.has(folder) {
            to.add_folder(folder)?;
        }
    }
    for file in ["etc/hosts", "etc/resolv.conf", "etc/passwd", "etc/group"] {
        if !to.has(file) {
            to.add_file(file, 0o644, b"")?;
        }
    }
    let starts = config.entrypoint.as_deref().unwrap_or_default();
    if starts.first().is_some_and(|p| p == EXEC) && to.has(EXEC) {
        return Ok(());
    }
    let mut add = |name: &str, mode: u16, text: &str| {
        to.add_file(&format!("{OWN}{name}"), mode, text.as_bytes())
    };
    for (name, text) in scripts(config) {
        add(&name, 0o755, &text)?;
    }
    add("Singularity", 0o644, recipe)?;
    let labels = config.labels.clone().unwrap_or_default();
    add(
        "labels.json",
        0o644,
        &serde_json::to_string_pretty(&labels)?,
    )?;
    for (name, target) in [
        (".exec", ".singularity.d/actions/exec"),
        (".run", ".singularity.d/actions/run"),
        (".shell", ".singularity.d/actions/shell"),
        (".test", ".singularity.d/actions/test"),
        ("environment", ".singularity.d/env/90-environment.sh"),
        ("singularity", ".singularity.d/runscript"),
    ] {
        if !to.has(name) {
            to.add_link(name, target)?;
        }
    }
    Ok(())
}

/// The scripts that Apptainer runs, for an image that is so. Their names are in [`OWN`].
pub fn scripts(config: &RunConfig) -> Vec<(String, String)> {
    let all = "#!/bin/sh\nfor script in /.singularity.d/env/*.sh; do\n    \
               [ -f \"$script\" ] && . \"$script\"\ndone\n";
    let shell = "if [ -x /bin/bash ]; then exec /bin/bash --norc \"$@\"; fi\nexec /bin/sh \"$@\"\n";
    let script = script(config);
    [
        ("actions/exec", format!("{all}exec \"$@\"\n")),
        ("actions/run", format!("{all}exec {RUN} \"$@\"\n")),
        (
            "actions/start",
            format!("{all}exec /.singularity.d/startscript \"$@\"\n"),
        ),
        ("actions/shell", format!("{all}{shell}")),
        (
            "actions/test",
            format!("{all}[ ! -x {OWN}test ] || exec {OWN}test \"$@\"\n"),
        ),
        ("env/10-docker2singularity.sh", variables(config)),
        ("env/90-environment.sh", "#!/bin/sh\n".into()),
        ("runscript", script.clone()),
        ("startscript", script),
    ]
    .map(|(name, text)| (name.to_owned(), text))
    .into()
}

/// The script that sets the variables of an image. Those that whoever runs it has given are left alone.
fn variables(config: &RunConfig) -> String {
    let mut out = String::from("#!/bin/sh\n");
    for variable in config.env.iter().flatten() {
        let (name, value) = variable.split_once('=').unwrap_or((variable, ""));
        let is_name = name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && name.starts_with(|c: char| !c.is_ascii_digit());
        if !is_name {
            continue;
        }
        // Apptainer reads these itself, and does not take all that a shell does.
        let value = format!("\"{}\"", escape(value));
        if name == "PATH" {
            out += &format!("export PATH={value}\n");
        } else {
            out += &format!("[ -n \"${{{name}:-}}\" ] || {name}={value}\nexport {name}\n");
        }
    }
    out
}

/// The script that does what an image does, with the arguments of whoever runs it in place of its own ones.
fn script(config: &RunConfig) -> String {
    let words = |list: &Option<Vec<String>>| -> String {
        let list = list.iter().flatten();
        list.map(|word| quote(word) + " ").collect()
    };
    let (program, arguments) = (words(&config.entrypoint), words(&config.cmd));
    let mut out = String::from("#!/bin/sh\n");
    if !arguments.is_empty() {
        out += &format!("[ $# -gt 0 ] || set -- {}\n", arguments.trim_end());
    } else if program.is_empty() {
        out += "[ $# -gt 0 ] || set -- /bin/sh\n";
    }
    out + &format!("exec {program}\"$@\"\n")
}

/// What goes between double quotes to mean this.
fn escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if matches!(c, '"' | '\\' | '$' | '`') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A word for a shell, whatever it has.
pub fn quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_give_good_names() {
        for (file, name) in [
            ("a.sif", "localhost/sif/a"),
            ("/x/PyTorch_2.7 (new).sif", "localhost/sif/pytorch-2-7-new"),
            ("--.sif", "localhost/sif/image"),
        ] {
            assert_eq!(name_of(Path::new(file)), name);
            assert!(name.parse::<Reference>().is_ok());
        }
    }

    #[test]
    fn scripts_take_any_word() {
        let config = RunConfig {
            entrypoint: Some(vec!["it's".into()]),
            cmd: Some(vec!["$HOME".into(), "a b".into()]),
            env: Some(vec![
                "A=1 '$(x)'".into(),
                "a.b=2".into(),
                "PATH=/bin".into(),
            ]),
            ..RunConfig::default()
        };
        assert_eq!(
            script(&config),
            "#!/bin/sh\n[ $# -gt 0 ] || set -- '$HOME' 'a b'\nexec 'it'\\''s' \"$@\"\n"
        );
        assert_eq!(
            variables(&config),
            "#!/bin/sh\n[ -n \"${A:-}\" ] || A=\"1 '\\$(x)'\"\nexport A\nexport PATH=\"/bin\"\n"
        );
    }

    #[test]
    fn what_is_not_one_is_told_apart() {
        let path = std::env::temp_dir().join(format!("silobox-sif-{}", std::process::id()));
        fs::write(&path, b"short").unwrap();
        assert!(!is_sif(&path));
        // One whose list of parts is not in it.
        let mut text = vec![0xff; 300];
        text[32..42].copy_from_slice(MAGIC);
        fs::write(&path, &text).unwrap();
        assert!(is_sif(&path));
        assert!(load(&path, &"localhost/x".parse().unwrap()).is_err());
        fs::remove_file(&path).unwrap();
    }
}
