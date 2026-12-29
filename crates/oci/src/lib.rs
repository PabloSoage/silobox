//! Container images: references, registries and the local blob store.

mod crypt;
mod flaws;
mod pgp;
mod reference;
mod registry;
mod release;
pub mod seal;
mod signature;
mod store;

pub use crypt::{Lock, gocryptfs, key_in_message, luks, mark, message_with_key, new_key};
pub use flaws::{Flaw, Package, Severity, known};
pub use reference::Reference;
pub use registry::{Platform, Registry, download};
pub use release::{Asset, Release, Releases, version};
pub use signature::{Key, Signer, signed_text};
pub use store::{Digest, Hashing, NewBlob, Store, Stored};

use serde::{Deserialize, Serialize};

use std::collections::BTreeMap;

/// What can go wrong with an image.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The text is not an image reference.
    #[error("invalid image reference: {0}")]
    Reference(String),
    /// The text is not a sha256 digest.
    #[error("invalid digest: {0}")]
    Digest(String),
    /// The registry could not be reached or refused.
    #[error("registry: {0}")]
    Http(#[from] Box<ureq::Error>),
    /// The registry answered something unexpected.
    #[error("registry: {0}")]
    Protocol(String),
    /// A version of a program could not be brought.
    #[error("{0}")]
    Release(String),
    /// The registry wants a name and a password, or others.
    #[error("{0} does not let you in: sign in with `silobox login`")]
    SignIn(String),
    /// What arrived is not what was asked for.
    #[error("{expected} arrived as {actual}")]
    Mismatch {
        /// The digest asked for.
        expected: Digest,
        /// The digest of the bytes received.
        actual: Digest,
    },
    /// Nobody of those that had to has signed the image.
    #[error("{0} is not signed by any of the keys that it needs")]
    Unsigned(String),
    /// The key cannot be used.
    #[error("the key is not good: {0}")]
    Key(String),
    /// The image exists, but not for this platform.
    #[error("the image has no variant for {0}")]
    Platform(String),
    /// Reading or writing the store failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A document from the registry is not valid.
    #[error("invalid image document: {0}")]
    Json(#[from] serde_json::Error),
}

/// A pointer to a blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Descriptor {
    /// Kind of document or layer.
    pub media_type: String,
    /// Digest of its bytes.
    pub digest: Digest,
    /// Size in bytes.
    pub size: u64,
}

/// An image for one platform.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    /// Where its configuration is.
    pub config: Descriptor,
    /// Its layers, from the base up.
    pub layers: Vec<Descriptor>,
}

/// The parts of an image configuration silobox uses.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImageConfig {
    /// `windows` or `linux`.
    #[serde(default)]
    pub os: String,
    /// The processor: `amd64`, `arm64` or `386`.
    #[serde(default)]
    pub architecture: String,
    /// How to run it.
    #[serde(default)]
    pub config: RunConfig,
}

/// Defaults for the containers of an image.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct RunConfig {
    /// User the process runs as.
    pub user: String,
    /// `NAME=value` pairs.
    pub env: Option<Vec<String>>,
    /// Program that always runs.
    pub entrypoint: Option<Vec<String>>,
    /// Default arguments, or the program if there is no entrypoint.
    pub cmd: Option<Vec<String>>,
    /// Directory the process starts in.
    pub working_dir: String,
    /// Shell for commands given as text, if it is not `cmd`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shell: Option<Vec<String>>,
    /// The signal that asks the program to end, on Linux.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_signal: Option<String>,
    /// How to know whether the program is well.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub healthcheck: Option<Healthcheck>,
    /// Ports it listens on, such as `80/tcp`. Only information.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exposed_ports: Option<BTreeMap<String, serde_json::Value>>,
    /// Free text for people and tools.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<BTreeMap<String, String>>,
}

/// A command that says whether a program is well. Times are in nanoseconds; 0 means the default.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct Healthcheck {
    /// `NONE`; `CMD` and the arguments; or `CMD-SHELL` and a line for the shell.
    pub test: Vec<String>,
    /// Time between checks; 30 s by default.
    pub interval: u64,
    /// Time a check may take; 30 s by default.
    pub timeout: u64,
    /// Time in which failures do not count.
    pub start_period: u64,
    /// Failures in a row that mean it is not well; 3 by default.
    pub retries: u32,
}

/// An image whose blobs are all in the store.
#[derive(Debug, Clone)]
pub struct Image {
    /// Its layers.
    pub manifest: Manifest,
    /// Its configuration.
    pub config: ImageConfig,
}
