//! `silobox save` and `silobox load`: images in a tar file, in the OCI layout. Docker
//! writes it too since version 25, and to read it wants a list of its own besides.

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use serde_json::{Value, json};
use silobox_oci::{Digest, Manifest, Reference};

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
            }
        }
        let index = index.ok_or("it is not an image file: there is no index.json")?;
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
        if !name.starts_with(b"blobs/sha256/") || entry.size() > LIMIT {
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
