//! What to run in a container, and what there is to tell of it.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::{Extra, UsbDevice};

/// What to run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Program {
    /// Its name or path, and its arguments.
    pub arguments: Vec<String>,
    /// `NAME=value` pairs.
    pub environment: Vec<String>,
    /// Who runs it: `USER` or `USER:GROUP`, by name or by number. Nothing for root.
    pub user: String,
    /// Where it starts. Nothing for the root. For the first one, it is made if needed.
    pub directory: String,
    /// Addresses of this computer, and the ports of the container where they lead.
    pub ports: Vec<(SocketAddr, u16)>,
    /// The same for packets.
    pub packets: Vec<(SocketAddr, u16)>,
    /// Whether it cannot reach anything outside.
    pub alone: bool,
    /// Its address, 172.30.0.N, if other containers can come to it.
    pub address: Option<Ipv4Addr>,
    /// The networks where it is, each closed to the others. Nothing for the one that all have by default.
    #[serde(default)]
    pub networks: Vec<String>,
    /// Whether those networks have no way out: neither to the internet nor to this computer.
    #[serde(default)]
    pub inside: bool,
    /// The other containers of its networks. None if it is only in the default one, where nobody has to be
    /// told apart.
    #[serde(default)]
    pub near: Option<Vec<Near>>,
    /// If its network is that of a card of this computer. It is then its only one, and the address is of it.
    #[serde(default)]
    pub lan: Option<Lan>,
    /// The most memory that its programs may have, in bytes.
    pub memory: Option<u64>,
    /// The most processor time that they may use, in hundredths of a percent of the whole computer.
    pub processor: Option<u32>,
    /// Columns and rows of its terminal, if it has one.
    pub terminal: Option<(u16, u16)>,
    /// Directories that start empty and that anybody can write in, as those of `tmpfs`.
    pub empty: Vec<String>,
    /// Where to leave what it has changed in the files, for `Setup::add_changes`.
    pub save: Option<PathBuf>,
    /// Whether it can use the graphics cards.
    pub graphics: bool,
    /// Only these ones, as `nvidia-smi` numbers them. Nothing for all.
    pub cards: Vec<u32>,
    /// Whether its programs are of 32 bits, as those of an image for `linux/386`. In others they can
    /// run too, but slower.
    #[serde(default)]
    pub narrow: bool,
    /// Whether they are for x86, of 64 or 32 bits, and the processor is of ARM.
    #[serde(default)]
    pub intel: bool,
    /// The devices of USB that it has when it starts.
    #[serde(default)]
    pub usb: Vec<UsbDevice>,
    /// How many samples to take per second of what it does, since it starts. None if nothing is said.
    #[serde(default)]
    pub profile: Option<u32>,
    /// A program of this computer to run in it, as the image does not have it. The arguments are for it.
    #[serde(default)]
    pub tool: Option<PathBuf>,
    /// What people call the container, and its image.
    #[serde(default)]
    pub title: String,
    /// Folders and files of this computer that it uses.
    pub folders: Vec<Folder>,
    /// What only Linux itself can do.
    #[serde(default)]
    pub extra: Extra,
}

/// The network of a card of this computer, for the containers to be in it as other computers are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lan {
    /// Whether all have the address of the card for those next to it, `ipvlan`, as some networks only take one. If
    /// not, each has its own, `macvlan`.
    pub shares_address: bool,
    /// The card.
    pub parent: String,
    /// The number of the VLAN, if they are in one.
    pub vlan: Option<u16>,
    /// How many bits of the address are those of the network.
    pub bits: u8,
    /// Who takes the rest to other networks, if anybody does.
    pub gateway: Option<Ipv4Addr>,
}

/// The address of another container, and the network where it is found.
pub type Near = (Ipv4Addr, String);

/// What a container has used.
#[derive(Debug, Clone, Copy, Default)]
pub struct Usage {
    /// Time since it started.
    pub uptime: Duration,
    /// Time of all the processors.
    pub processor: Duration,
    /// Memory, in bytes: of its programs, and of the files that it has changed.
    pub memory: u64,
}

/// A program that runs in a container.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Its number.
    pub number: u32,
    /// The number of the one that started it.
    pub parent: u32,
    /// The number of its user.
    pub user: u32,
    /// The time of the processors that it has used.
    pub time: Duration,
    /// What it was started with.
    pub arguments: Vec<String>,
}

/// A folder to put in a container.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Folder {
    /// Where it is in this computer. It has to be there.
    pub path: PathBuf,
    /// Where it goes in the container.
    pub target: String,
    /// Whether programs cannot change it.
    pub read_only: bool,
    /// Whether it gets what the image has in its place, if there is nothing in it.
    pub fill: bool,
    /// Whether nobody else uses it, and so what is new can get to the disk a little later.
    pub alone: bool,
}

/// Where the input of a program comes from, and where its output goes.
pub struct Streams {
    /// Its input. Without one, it is empty.
    pub input: Option<Box<dyn Read + Send>>,
    /// Its output, and with a terminal also its errors.
    pub output: Box<dyn Write + Send>,
    /// Its errors.
    pub errors: Box<dyn Write + Send>,
}

impl Streams {
    /// The ones of this process.
    pub fn own() -> Self {
        Self {
            input: Some(Box::new(std::io::stdin())),
            output: Box::new(std::io::stdout()),
            errors: Box::new(std::io::stderr()),
        }
    }
}
