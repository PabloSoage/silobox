//! What is said about containers, wherever silobox runs.

use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// What a container may use and see of the host.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Resources {
    /// Folders of the host to share with it.
    pub folders: Vec<Folder>,
    /// Share the graphics cards with it.
    pub gpus: bool,
    /// Only these ones, as `nvidia-smi` numbers them. Windows does not do this one:
    /// who starts the programs has to.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub only_gpus: Vec<u32>,
    /// The classes of devices that it gets, as Windows calls them. They are found out at each start.
    #[serde(skip)]
    pub classes: Vec<String>,
    /// What to add to its registry. It is found out at each start.
    #[serde(skip)]
    pub registry: Vec<RegistryValue>,
    /// Pipes of the host that it has: their name there, and in it. They are made at each start.
    #[serde(skip)]
    pub pipes: Vec<(String, String)>,
    /// The most memory it may commit, in MB; no limit if none.
    pub memory_mb: Option<u64>,
    /// The most processor time it may use, in hundredths of a percent of the whole computer.
    pub processor: Option<u32>,
}

/// A text for the registry of a container.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistryValue {
    /// Where, below `SYSTEM`.
    pub key: String,
    /// Its name.
    pub name: String,
    /// The text.
    pub value: String,
}

/// What a container is using.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// Time it has been running.
    pub uptime: Duration,
    /// Processor time used, added over all processors.
    pub processor: Duration,
    /// Memory in use that is only its own, in bytes.
    pub memory: u64,
}

/// A program that runs in a container.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Running {
    /// Its number, the same as outside.
    pub id: u32,
    /// The name of its file.
    pub name: String,
    /// Processor time that it has used.
    pub processor: Duration,
    /// Memory in use that is only its own, in bytes.
    pub memory: u64,
}

/// A folder of the host that the container sees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Folder {
    /// The folder, as an absolute path.
    pub host_path: String,
    /// Where it is seen, as an absolute path.
    pub container_path: String,
    /// Whether the container can only read it.
    pub read_only: bool,
}

/// What to run in a container.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ProcessSpec {
    /// Whole command line, already quoted.
    pub command_line: String,
    /// User inside the container; empty for the default.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user: String,
    /// Directory to start in; empty for the default.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub working_directory: String,
    /// Variables added to the container's own.
    pub environment: BTreeMap<String, String>,
    /// Give it a pipe for input.
    pub create_std_in_pipe: bool,
    /// Give it a pipe for output.
    pub create_std_out_pipe: bool,
    /// Give it a pipe for errors.
    pub create_std_err_pipe: bool,
    /// Give it a terminal, which writes everything to the pipe for output.
    pub emulate_console: bool,
    /// Rows and columns of the terminal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub console_size: Option<[u16; 2]>,
}

/// Our ends of the pipes of a process.
pub struct Console {
    /// What we write, it reads.
    pub stdin: Option<File>,
    /// Its output.
    pub stdout: Option<File>,
    /// Its errors.
    pub stderr: Option<File>,
}

/// How a process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    /// Its exit code.
    pub code: u32,
}

/// Protocol of a published port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// A port of the host that leads to one of the container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Port {
    /// The only address of the host where it is, if not all of them. Windows cannot do that for
    /// its containers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    /// Port of the host.
    pub host: u16,
    /// Port of the container.
    pub container: u16,
    /// Its protocol.
    pub protocol: Protocol,
}

impl std::fmt::Display for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let protocol = match self.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        };
        match self.address {
            Some(IpAddr::V6(address)) => write!(f, "[{address}]:")?,
            Some(address) => write!(f, "{address}:")?,
            None => {}
        }
        write!(f, "{}:{}/{protocol}", self.host, self.container)
    }
}

/// What a container of Windows is told about its network.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Network {
    /// Who it asks for names, instead of who the host does.
    pub names: Vec<String>,
    /// Whether it asks itself, at its own address: Windows does not ask at `127.0.0.1`.
    pub itself: bool,
    /// Where it looks for names that are not whole, instead of where the host does.
    pub search: Vec<String>,
}

/// Who a container may reach.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reach {
    /// Only these others of the network, or all those that let it if there is no list.
    pub near: Option<Vec<std::net::Ipv4Addr>>,
    /// Neither the host nor what there is out of it.
    pub inside: bool,
    /// The same, but others can come from there: it goes out in another way.
    pub led: bool,
}

/// What can go wrong running a container.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A Windows call failed.
    #[error("{call}: {source}")]
    Windows {
        /// The call, with what it was about.
        call: String,
        /// The error Windows gave.
        source: io::Error,
    },
    /// The Host Compute Service refused, and said why.
    #[error("{call}: {source}\n{details}")]
    Compute {
        /// The call.
        call: &'static str,
        /// Its error code.
        source: io::Error,
        /// The JSON document that came with it.
        details: String,
    },
    /// Windows has not started the container in all the time that there was.
    #[error("Windows does not start the container")]
    Stuck,
    /// A layer is damaged, or tries something it must not.
    #[error("invalid layer: {0}")]
    Layer(String),
    /// The service answered something silobox does not understand.
    #[error("unexpected answer from the Host Compute Service: {0}")]
    Answer(String),
    /// There is no graphics card with this number, of so many.
    #[error("there is no graphics card {0}: this computer has {1}, numbered from 0")]
    NoCard(u32, usize),
    /// Reading or writing files failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// What has happened to a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// It was not there.
    New,
    /// It was there, with something else in it.
    Changed,
    /// It is not there any more.
    Gone,
}

/// The cards that a container is to see.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cards {
    /// The numbers that Windows gives them, with the one of the card that is only a program.
    pub numbers: Vec<[u32; 2]>,
    /// The PCI buses of the ones of NVIDIA.
    pub buses: Vec<u32>,
    /// Whether it is to see all the cards, whatever the ones above are.
    pub all: bool,
    /// The names of the devices of all the cards, without the NUL, and their numbers.
    pub names: Vec<(Vec<u16>, [u32; 2])>,
}
