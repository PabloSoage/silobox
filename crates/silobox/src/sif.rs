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

use serde::{Deserialize, Serialize};
use serde_json::Value;
use silobox_engine_linux::Image;
use silobox_oci::{
    Digest, Hashing, Key, Lock, Reference, RunConfig, Signer, gocryptfs, key_in_message, luks,
    mark, message_with_key, new_key, signed_text,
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

/// The key in PEM that the variables say: the private one to read a file, and the public one to make it.
fn pem_setting() -> Result<Option<String>, Failure> {
    if let Some(text) = setting("PEM_DATA") {
        return Ok(Some(text));
    }
    let Some(path) = setting("PEM_PATH") else {
        return Ok(None);
    };
    Ok(Some(
        fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?,
    ))
}

/// How the name of the encrypted files starts, inside the one that has them: Apptainer looks for it.
const INNER: &str = "squashfs-";

/// Writes the squashfs of a file whose files are encrypted. What silobox says of the image, if it made it, is
/// what it returns.
fn decrypt(
    file: &mut File,
    main: &Part,
    parts: &[Part],
    to: &File,
) -> Result<Option<RunConfig>, Failure> {
    let private = pem_setting()?;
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
    let mut config = None;
    if main.system == LUKS {
        luks(&mut *file, main.offset, &key, &mut to)?;
    } else {
        const SETTINGS: &str = "gocryptfs.conf";
        let mut outer = Squash::open(&mut *file, main.offset, main.size)?;
        let settings = outer.read_file(SETTINGS, DOCUMENT)?;
        let settings = settings.ok_or("what tells how it is encrypted is missing")?;
        let names = outer.names()?;
        let name = names.iter().find(|n| n.starts_with(INNER));
        let name = name.ok_or("it has no files")?;
        let from = outer.open_file(name)?.ok_or("it has no files")?;
        gocryptfs(&settings, from, &key, &mut to)?;
        if let Some(sealed) = outer.read_file(CONFIG, DOCUMENT)? {
            let mut text = Vec::new();
            gocryptfs(&settings, &sealed[..], &key, &mut text)?;
            config = Some(serde_json::from_slice(&text)?);
        }
    }
    to.flush()?;
    Ok(config)
}

/// What a signature says that it has seen.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
struct Seen {
    version: u32,
    header: SeenHead,
    objects: Vec<SeenPart>,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
struct SeenHead {
    digest: String,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SeenPart {
    relative_id: u32,
    descriptor_digest: String,
    object_digest: String,
}

/// What says that a number is that of a group.
const GROUP: u32 = 0xf000_0000;

/// The group of what is run of a file.
fn main_group(parts: &[Part]) -> Result<u32, Failure> {
    let main = parts.iter().find(|p| p.kind == FILES && p.purpose == MAIN);
    Ok(main.ok_or("it has no files")?.group)
}

/// What somebody that signs what is run of a file, and all that goes with it, sees now.
fn see(file: &mut File, head: &[u8; HEADER], parts: &[Part]) -> Result<Seen, Failure> {
    let sum = |from: &mut dyn Read| -> io::Result<String> {
        let mut sum = Hashing::new(io::sink());
        io::copy(from, &mut sum)?;
        Ok(format!("sha256:{}", sum.finish().1.hex()))
    };
    let group = main_group(parts)?;
    let all: Vec<_> = parts.iter().filter(|p| p.group == group).collect();
    let first = all.iter().map(|p| p.number).min().unwrap_or_default();
    let mut objects = Vec::new();
    for part in all {
        let number = part.number - first;
        let kind = part.kind.to_le_bytes();
        let told = [&kind[..], &[1], &number.to_le_bytes(), &part.told].concat();
        file.seek(SeekFrom::Start(part.offset))?;
        objects.push(SeenPart {
            relative_id: number,
            descriptor_digest: sum(&mut &told[..])?,
            object_digest: sum(&mut (&mut *file).take(part.size))?,
        });
    }
    objects.sort_by_key(|o| o.relative_id);
    let digest = sum(&mut &[&head[..45], &head[48..64]].concat()[..])?;
    Ok(Seen {
        version: 1,
        header: SeenHead { digest },
        objects,
    })
}

/// Checks that one of `keys` has signed what is run of a file, and all that goes with it.
fn check(
    file: &mut File,
    head: &[u8; HEADER],
    parts: &[Part],
    keys: &[Key],
) -> Result<(), Failure> {
    let group = main_group(parts)?;
    let signatures = parts
        .iter()
        .filter(|p| p.kind == SIGNATURE && p.about == group && group & GROUP == GROUP);
    let mut why = "it is not signed";
    let mut is = None;
    for part in signatures.filter(|p| p.size <= DOCUMENT) {
        why = "nobody trusted has signed it";
        let mut text = Vec::new();
        file.seek(SeekFrom::Start(part.offset))?;
        (&mut *file).take(part.size).read_to_end(&mut text)?;
        let Some(text) = signed_text(keys, &text, now()) else {
            continue;
        };
        let Ok(mut seen) = serde_json::from_slice::<Seen>(&text) else {
            why = "its signature is of the older kind, that does not protect all of it";
            continue;
        };
        seen.objects.sort_by_key(|o| o.relative_id);
        if is.is_none() {
            is = Some(see(file, head, parts)?);
        }
        if is.as_ref() == Some(&seen) {
            return Ok(());
        }
        why = "it is not as it was when it was signed";
    }
    Err(why.into())
}

/// `silobox sign`: adds a signature to a file.
pub fn sign(path: &Path, signer: &Signer) -> Result<(), Failure> {
    let shown = path.display();
    let file = File::options().read(true).write(true).open(path);
    let mut file = file.map_err(|e| format!("{shown}: {e}"))?;
    let head = head(&mut file)?.ok_or_else(|| format!("{shown} is not an image of Apptainer"))?;
    add_signature(&mut file, &head, signer).map_err(|e| format!("{shown}: {e}").into())
}

fn add_signature(file: &mut File, head: &[u8; HEADER], signer: &Signer) -> Result<(), Failure> {
    let parts = parts(file, head)?;
    let group = main_group(&parts)?;
    if group & GROUP != GROUP {
        return Err("what it runs is not of a group, and only groups are signed".into());
    }
    let text = serde_json::to_vec(&see(file, head, &parts)?)?;
    let signature = signer.sign_text(&text)?;

    let [free, total, at] = [80, 88, 96].map(|n| i64::from_le_bytes(number(head, n)));
    let at = u64::try_from(at)?;
    let mut place = None;
    for i in 0..u64::try_from(total)? {
        let mut used = [0; 5];
        file.seek(SeekFrom::Start(at + i * PART as u64))?;
        file.read_exact(&mut used)?;
        if used[4] == 0 {
            place = Some(at + i * PART as u64);
            break;
        }
    }
    let place = place.ok_or("it has no room for one more signature")?;
    let start = file.seek(SeekFrom::End(0))?;
    file.write_all(&signature)?;
    // Before anything says that it is there.
    file.sync_all()?;
    let size = signature.len() as u64;
    let time = now();
    let part = Written {
        kind: SIGNATURE,
        name: "signature",
        at: start,
        size,
        padded: size,
        about: group,
        // SHA-256, as Go calls it.
        more: 5_u32.to_le_bytes().to_vec(),
    };
    let next = parts.iter().map(|p| p.number).max().unwrap_or_default() + 1;
    file.seek(SeekFrom::Start(place))?;
    file.write_all(&part.told(next, 0, time))?;
    let data = u64::from_le_bytes(number(head, 112));
    for (at, value) in [
        (72, time),
        (80, u64::try_from(free)?.saturating_sub(1)),
        (120, (start + size).saturating_sub(data)),
    ] {
        file.seek(SeekFrom::Start(at))?;
        file.write_all(&value.to_le_bytes())?;
    }
    Ok(file.sync_all()?)
}

/// One part of a file that is being written.
struct Written {
    kind: i32,
    name: &'static str,
    at: u64,
    size: u64,
    /// With what goes before it so that it starts where it has to.
    padded: u64,
    about: u32,
    /// What is only told of its kind.
    more: Vec<u8>,
}

impl Written {
    fn told(&self, number: u32, group: u32, time: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(PART);
        out.extend(self.kind.to_le_bytes());
        out.push(1);
        for n in [number, group, self.about] {
            out.extend(n.to_le_bytes());
        }
        for n in [self.at, self.size, self.padded, time, time, 0, 0] {
            out.extend(n.to_le_bytes());
        }
        out.extend(self.name.as_bytes());
        out.resize(201, 0);
        out.extend(&self.more);
        out.resize(PART, 0);
        out
    }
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
        let said = decrypt(&mut file, main, &parts, &to).map_err(|e| format!("{shown}: {e}"))?;
        // What is beside the encrypted files is not of who has the key.
        whole = said;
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
    /// Writes an image to a file as Apptainer has them. Encrypted, with the key that its variables say.
    pub fn save_sif(&self, name: &str, out: &Path, encrypt: bool) -> Result<(), Failure> {
        let secret = encrypt.then(Secret::new).transpose()?;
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
        let plain = partial.with_extension("plain");
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(partial);
        let file = file.map_err(|e| format!("{}: {e}", partial.display()))?;
        let secret = secret.map(|s| -> io::Result<_> { Ok((s, passing(&plain)?)) });
        let done = secret.transpose().map_err(Failure::from);
        let done = done.and_then(|secret| {
            write_sif(file, &files, &made.config, **processor, &reference, secret)
        });
        let done = done.and_then(|()| Ok(fs::rename(partial, out)?));
        if done.is_err() {
            let _ = fs::remove_file(partial);
        }
        done
    }
}

/// What opens the files that are to be written.
struct Secret {
    password: Vec<u8>,
    /// For who has a private key, if they are not for who knows the password.
    message: Option<String>,
}

impl Secret {
    fn new() -> Result<Self, Failure> {
        if let Some(public) = pem_setting()? {
            let password = new_key()?.into_bytes();
            let message = message_with_key(&public, &password)?;
            return Ok(Self {
                password,
                message: Some(message),
            });
        }
        let password = setting("PASSPHRASE").ok_or(
            "what to encrypt it with is missing: set APPTAINER_ENCRYPTION_PASSPHRASE to a password, or \
             APPTAINER_ENCRYPTION_PEM_PATH to the file with a public key of RSA",
        )?;
        if password.contains(['\n', '\r']) {
            return Err("a password of more than one line cannot be used by Apptainer".into());
        }
        Ok(Self {
            password: password.into_bytes(),
            message: None,
        })
    }
}

/// A file that goes away by itself, for what is not to be left written.
fn passing(path: &Path) -> io::Result<File> {
    let mut how = File::options();
    how.read(true).write(true).create_new(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const DELETE_ON_CLOSE: u32 = 0x0400_0000;
        how.custom_flags(DELETE_ON_CLOSE).share_mode(0);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        how.mode(0o600);
    }
    let file = how.open(path)?;
    #[cfg(unix)]
    fs::remove_file(path)?;
    Ok(file)
}

fn write_sif(
    mut file: File,
    files: &Image,
    config: &RunConfig,
    processor: [u8; 2],
    name: &Reference,
    secret: Option<(Secret, File)>,
) -> Result<(), Failure> {
    let encrypted = secret.is_some();
    let recipe = format!("bootstrap: docker\nfrom: {name}\n");
    let document = serde_json::to_vec(config)?;
    file.seek(SeekFrom::Start((FIRST + PLACES * PART) as u64))?;
    let mut parts = Vec::new();
    let mut add = |file: &mut File, kind, name, data: &[u8], about, more| -> io::Result<()> {
        let at = file.stream_position()?;
        file.write_all(data)?;
        let size = data.len() as u64;
        parts.push(Written {
            kind,
            name,
            at,
            size,
            padded: size,
            about,
            more,
        });
        Ok(())
    };
    add(&mut file, 0x4001, "recipe", recipe.as_bytes(), 0, vec![])?;
    if secret.is_none() {
        add(&mut file, JSON, CONFIG, &document, 0, vec![])?;
    }
    let end = file.stream_position()?;
    let start = end.next_multiple_of(4096);
    file.seek(SeekFrom::Start(start))?;
    let buffered = |file| io::BufWriter::with_capacity(1 << 20, file);
    let (to, message) = match secret {
        None => (write_files(buffered(file), files, config, &recipe)?, None),
        Some((secret, plain)) => {
            let to = write_files(buffered(plain), files, config, &recipe)?;
            let mut plain = to.into_inner().map_err(io::IntoInnerError::into_error)?;
            plain.seek(SeekFrom::Start(0))?;
            let lock = Lock::new(&secret.password)?;
            let mut maker = Maker::new(buffered(file))?;
            maker.add_file("gocryptfs.conf", 0o400, &lock.settings)?;
            let inner = format!("{INNER}{}", &new_id()[..12]);
            maker.add_from(&inner, 0o600, lock.lock(plain)?)?;
            maker.add_from(CONFIG, 0o600, lock.lock(&document[..])?)?;
            (maker.finish()?.0, secret.message)
        }
    };
    let mut file = to.into_inner().map_err(io::IntoInnerError::into_error)?;
    let size = file.seek(SeekFrom::End(0))? - start;
    let system = if encrypted { GOCRYPTFS } else { SQUASH };
    let more = [&system.to_le_bytes()[..], &MAIN.to_le_bytes(), &processor].concat();
    parts.push(Written {
        kind: FILES,
        name: "files",
        at: start,
        size,
        padded: start - end + size,
        about: 0,
        more,
    });
    if let Some(message) = message {
        let at = file.stream_position()?;
        file.write_all(message.as_bytes())?;
        let size = message.len() as u64;
        parts.push(Written {
            kind: MESSAGE,
            name: "key",
            at,
            size,
            padded: size,
            about: parts.len() as u32,
            // In PEM, with RSA and OAEP.
            more: [2_u32.to_le_bytes(), 0x200_u32.to_le_bytes()].concat(),
        });
    }
    let end = file.stream_position()?;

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
        end - data,
    ] {
        head.extend(n.to_le_bytes());
    }
    head.resize(FIRST, 0);
    for (i, part) in parts.into_iter().enumerate() {
        head.extend(part.told(i as u32 + 1, GROUP | 1, time));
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

/// Writes the squashfs with all the files of an image.
fn write_files<W: Write + Seek>(
    to: W,
    files: &Image,
    config: &RunConfig,
    recipe: &str,
) -> Result<W, Failure> {
    let mut maker = Maker::new(to)?;
    pipe(
        |to| files.write_tar(io::BufWriter::with_capacity(1 << 20, to)),
        |from| maker.add_tar(from),
    )?;
    add_own(&mut maker, config, recipe)?;
    Ok(maker.finish()?.0)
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
