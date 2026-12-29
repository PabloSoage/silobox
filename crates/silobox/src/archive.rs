//! `silobox save` and `silobox load`: images in a tar file, in the OCI layout. Docker
//! writes it too since version 25, and to read it wants a list of its own besides. What it wrote before, as
//! `podman save` still does, is read too.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use serde_json::{Value, json};
use silobox_oci::{Descriptor, Digest, Manifest, Reference, Store};

use crate::Failure;
use crate::home::{Home, Os};

/// No index comes near this.
const INDEX_LIMIT: u64 = 8 << 20;
const NAME: &str = "org.opencontainers.image.ref.name";
/// Where Docker and containerd write the whole name.
const FULL_NAME: &str = "io.containerd.image.name";

impl Home {
    /// Writes images to the file `out`.
    pub fn save(&self, names: &[String], out: &Path) -> Result<(), Failure> {
        let _using = self.using()?;
        let store = self.store()?;
        let mut images = Vec::new();
        for name in names {
            let reference: Reference = name.parse()?;
            let missing = || format!("no such image: {reference}");
            store.image(&reference)?.ok_or_else(missing)?;
            images.push((store.manifest(&reference)?.ok_or_else(missing)?, reference));
        }
        let file = File::create(out).map_err(|e| format!("{}: {e}", out.display()))?;
        let mut tar = tar::Builder::new(BufWriter::with_capacity(1 << 20, file));
        let mut add = |name: &str, size: u64, from: &mut dyn Read| -> Result<(), Failure> {
            let mut header = tar::Header::new_gnu();
            header.set_size(size);
            header.set_mode(0o644);
            Ok(tar.append_data(&mut header, name, from)?)
        };
        let layout = br#"{"imageLayoutVersion":"1.0.0"}"#;
        add("oci-layout", layout.len() as u64, &mut layout.as_slice())?;
        let mut done = HashSet::new();
        let mut entries = Vec::new();
        let mut for_docker = Vec::new();
        for (text, reference) in &images {
            let manifest: Manifest = serde_json::from_str(text)?;
            for blob in std::iter::once(&manifest.config).chain(&manifest.layers) {
                if done.insert(blob.digest.clone()) {
                    let file = File::open(store.path(&blob.digest))?;
                    let size = file.metadata()?.len();
                    add(&blob_name(&blob.digest), size, &mut BufReader::new(file))?;
                }
            }
            let digest = Digest::of(text.as_bytes());
            if done.insert(digest.clone()) {
                add(&blob_name(&digest), text.len() as u64, &mut text.as_bytes())?;
            }
            let kind = serde_json::from_str::<Value>(text)?["mediaType"]
                .as_str()
                .unwrap_or("application/vnd.oci.image.manifest.v1+json")
                .to_owned();
            for_docker.push(json!({
                "Config": blob_name(&manifest.config.digest),
                "RepoTags": [reference.to_string()],
                "Layers": manifest.layers.iter().map(|l| blob_name(&l.digest)).collect::<Vec<_>>(),
            }));
            entries.push(json!({
                "mediaType": kind,
                "digest": digest,
                "size": text.len(),
                "annotations": {FULL_NAME: reference.to_string(), NAME: reference.version},
            }));
        }
        let index = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": entries,
        })
        .to_string();
        add("index.json", index.len() as u64, &mut index.as_bytes())?;
        let list = serde_json::to_string(&for_docker)?;
        add("manifest.json", list.len() as u64, &mut list.as_bytes())?;
        tar.into_inner()?.flush()?;
        Ok(())
    }

    /// Brings the images in the file `from`, to where those of its kind are, and returns their
    /// names.
    pub fn load(from: &Path) -> Result<Vec<String>, Failure> {
        Self::of(kind(from)?)?.load_here(from)
    }

    fn load_here(&self, from: &Path) -> Result<Vec<String>, Failure> {
        let _using = self.using()?;
        let store = self.store()?;
        let file = File::open(from).map_err(|e| format!("{}: {e}", from.display()))?;
        let mut tar = tar::Archive::new(BufReader::with_capacity(1 << 20, file));
        let mut index = None;
        let mut old = Old::default();
        for entry in tar.entries()? {
            let mut entry = entry?;
            let name = String::from_utf8_lossy(&entry.path_bytes()).replace('\\', "/");
            let name = name.trim_start_matches("./");
            if let Some(hex) = name.strip_prefix("blobs/sha256/") {
                if entry.header().entry_type().is_file() {
                    // The store checks that it is what its name says.
                    let digest: Digest = format!("sha256:{hex}").parse()?;
                    if !store.contains(&digest) {
                        store.add(&digest, &mut entry)?;
                    }
                }
            } else if name == "index.json" {
                let mut text = Vec::new();
                entry.take(INDEX_LIMIT).read_to_end(&mut text)?;
                index = Some(serde_json::from_slice::<Value>(&text)?);
            } else {
                old.take(&store, name, &mut entry)?;
            }
        }
        let Some(index) = index else {
            let mut names = Vec::new();
            for (reference, manifest) in old.images(&store)? {
                store.remember(&reference, &manifest)?;
                self.tell("image", "load", &reference.to_string(), []);
                names.push(reference.to_string());
            }
            return Ok(names);
        };
        let mut names = Vec::new();
        for entry in index["manifests"].as_array().into_iter().flatten() {
            let Some(name) = entry["annotations"][FULL_NAME]
                .as_str()
                .or(entry["annotations"][NAME].as_str())
            else {
                continue;
            };
            let reference: Reference = name.parse()?;
            let digest: Digest = entry["digest"].as_str().unwrap_or("").parse()?;
            let manifest = self
                .whole_manifest(&digest, 0)?
                .ok_or_else(|| format!("{reference}: part of it is not in the file"))?;
            store.remember(&reference, &manifest)?;
            self.tell("image", "load", &reference.to_string(), []);
            names.push(reference.to_string());
        }
        if names.is_empty() {
            return Err("the images in the file have no name".into());
        }
        Ok(names)
    }

    /// The text of the first manifest in `digest`, itself one or a list of them, whose blobs
    /// are all here.
    fn whole_manifest(&self, digest: &Digest, depth: u8) -> Result<Option<String>, Failure> {
        let store = self.store()?;
        if depth > 3 || !store.contains(digest) {
            return Ok(None);
        }
        let mut text = String::new();
        File::open(store.path(digest))?
            .take(INDEX_LIMIT)
            .read_to_string(&mut text)?;
        let document: Value = serde_json::from_str(&text)?;
        if let Some(list) = document["manifests"].as_array() {
            for entry in list {
                // Docker also lists where the image was built, as if it were one more.
                if entry["platform"]["os"] == "unknown" {
                    continue;
                }
                if let Ok(digest) = entry["digest"].as_str().unwrap_or("").parse()
                    && let Some(found) = self.whole_manifest(&digest, depth + 1)?
                {
                    return Ok(Some(found));
                }
            }
            return Ok(None);
        }
        let manifest: Manifest = serde_json::from_value(document)?;
        let whole = std::iter::once(&manifest.config)
            .chain(&manifest.layers)
            .all(|b| store.contains(&b.digest));
        Ok(whole.then_some(text))
    }
}

/// What there is in a file as Docker made them before: the layers and the configurations with names
/// of their own, and the list of images in `manifest.json`.
#[derive(Default)]
struct Old {
    list: Option<Value>,
    /// The kind, digest and size of each one.
    blobs: HashMap<String, Descriptor>,
    /// Layers that are the same as another one.
    links: HashMap<String, String>,
}

impl Old {
    fn take(&mut self, store: &Store, name: &str, entry: &mut impl Entry) -> Result<(), Failure> {
        let is_layer = Path::new(name).extension().is_some_and(|e| e == "tar");
        let is_document = Path::new(name).extension().is_some_and(|e| e == "json");
        if is_layer && let Some(link) = entry.link() {
            self.links.insert(name.to_owned(), beside(name, &link));
        } else if name == "manifest.json" {
            self.list = Some(serde_json::from_slice(&small(entry)?)?);
        } else if is_layer {
            let mut start = Vec::new();
            entry.take(4).read_to_end(&mut start)?;
            let kind = match start[..] {
                [0x1f, 0x8b, ..] => "tar+gzip",
                [0x28, 0xb5, 0x2f, 0xfd] => "tar+zstd",
                _ => "tar",
            };
            let mut blob = store.create()?;
            std::io::copy(&mut start.as_slice().chain(entry), &mut blob)?;
            let (digest, size) = blob.finish()?;
            let media_type = format!("application/vnd.oci.image.layer.v1.{kind}");
            self.keep(name, media_type, digest, size);
        } else if is_document {
            let text = small(entry)?;
            let kind = "application/vnd.oci.image.config.v1+json".to_owned();
            self.keep(name, kind, store.put(&text)?, text.len() as u64);
        }
        Ok(())
    }

    fn keep(&mut self, name: &str, media_type: String, digest: Digest, size: u64) {
        let blob = Descriptor {
            media_type,
            digest,
            size,
        };
        self.blobs.insert(name.to_owned(), blob);
    }

    fn find(&self, name: &Value) -> Result<&Descriptor, Failure> {
        let name = name.as_str().unwrap_or("").trim_start_matches("./");
        let real = self.links.get(name).map_or(name, String::as_str);
        let missing = || format!("{name} is not in the file");
        Ok(self.blobs.get(real).ok_or_else(missing)?)
    }

    /// The images, with their manifests.
    fn images(&self, store: &Store) -> Result<Vec<(Reference, String)>, Failure> {
        let list = self.list.as_ref();
        let list = list.ok_or("it is not an image file: it has no list of images")?;
        let mut out = Vec::new();
        for image in list.as_array().into_iter().flatten() {
            let config = self.find(&image["Config"])?;
            let layers = image["Layers"].as_array().into_iter().flatten();
            let layers: Vec<_> = layers.map(|l| self.find(l)).collect::<Result<_, _>>()?;
            // The configuration says what the layers are.
            let text = std::fs::read(store.path(&config.digest))?;
            let text: Value = serde_json::from_slice(&text)?;
            let wanted = text["rootfs"]["diff_ids"].as_array();
            let wanted = wanted.map_or(&[][..], Vec::as_slice);
            let is_right = |(layer, wanted): (&&Descriptor, &Value)| {
                !layer.media_type.ends_with("tar") || *wanted == layer.digest.to_string()
            };
            if wanted.len() != layers.len() || !layers.iter().zip(wanted).all(is_right) {
                return Err("the layers in the file are not the ones of the image".into());
            }
            let manifest = json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": config,
                "layers": layers,
            })
            .to_string();
            for name in image["RepoTags"].as_array().into_iter().flatten() {
                out.push((name.as_str().unwrap_or("").parse()?, manifest.clone()));
            }
        }
        if out.is_empty() {
            return Err("the images in the file have no name".into());
        }
        Ok(out)
    }
}

/// What is asked of what there is in a tar.
trait Entry: Read {
    /// Where it leads, if it is a link.
    fn link(&self) -> Option<String>;
}

impl<R: Read> Entry for tar::Entry<'_, R> {
    fn link(&self) -> Option<String> {
        let kind = self.header().entry_type();
        let link = self.link_name_bytes().filter(|_| kind.is_symlink())?;
        Some(String::from_utf8_lossy(&link).into_owned())
    }
}

fn small(from: &mut impl Read) -> Result<Vec<u8>, Failure> {
    let mut text = Vec::new();
    from.take(INDEX_LIMIT).read_to_end(&mut text)?;
    Ok(text)
}

/// The name that `link`, in the file `name`, leads to.
fn beside(name: &str, link: &str) -> String {
    let mut parts: Vec<_> = name.split('/').collect();
    parts.pop();
    for part in link.split('/') {
        match part {
            "" | "." => {}
            ".." => drop(parts.pop()),
            part => parts.push(part),
        }
    }
    parts.join("/")
}

fn blob_name(digest: &Digest) -> String {
    format!("blobs/sha256/{}", digest.hex())
}
/// What the first image in a file is for.
fn kind(from: &Path) -> Result<Os, Failure> {
    /// Larger than any configuration.
    const LIMIT: u64 = 8 << 20;
    let file = File::open(from).map_err(|e| format!("{}: {e}", from.display()))?;
    let mut tar = tar::Archive::new(file);
    for entry in tar.entries_with_seek()? {
        let entry = entry?;
        let name = entry.path_bytes();
        let name = name.strip_prefix(b"./").unwrap_or(&name);
        let may_say = name.starts_with(b"blobs/sha256/") || name.ends_with(b".json");
        if !may_say || entry.size() > LIMIT {
            continue;
        }
        let document = serde_json::from_reader::<_, Value>(BufReader::new(entry));
        let known = document.ok().and_then(|d| Os::parse(d["os"].as_str()?));
        if let Some(os) = known {
            return Ok(os);
        }
    }
    Err("it is not an image file: nothing in it says for which system it is".into())
}
