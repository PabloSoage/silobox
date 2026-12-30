//! What needs Windows, where there is none. The first thing that anybody needs for containers of
//! Windows says that it cannot be, so of what is made later there is never one.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::types::{
    Cards, Change, Console, Error, Exit, Network, Port, ProcessSpec, Reach, RegistryValue,
    Resources, Running, Usage,
};

/// There is none.
enum Never {}

fn no<T>() -> Result<T, Error> {
    Err(Error::Io(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows images need Windows",
    )))
}

macro_rules! never {
    ($($(#[$text:meta])* $name:ident { $($(#[$about:meta])* fn $function:ident(&self $(, $argument:ident: $type:ty)*) -> $result:ty;)* })*) => {
        $(
            $(#[$text])*
            pub struct $name(Never);

            impl $name {
                $(
                    $(#[$about])*
                    pub fn $function(&self $(, $argument: $type)*) -> $result {
                        $(let _ = $argument;)*
                        match self.0 {}
                    }
                )*
            }
        )*
    };
}

never! {
    /// A container of Windows.
    System {
        /// Asks its programs to end.
        fn shut_down(&self, timeout: Duration) -> Result<(), Error>;
        /// What it uses.
        fn usage(&self) -> Result<Usage, Error>;
        /// The programs that run in it.
        fn processes(&self) -> Result<Vec<Running>, Error>;
        /// Starts it.
        fn start(&self, longest: Duration) -> Result<(), Error>;
        /// Starts a program in it.
        fn spawn(&self, spec: &ProcessSpec) -> Result<Process, Error>;
        /// Stops it.
        fn terminate(&self) -> ();
    }
    /// Carries one connection.
    Pipe {
        /// Reads a message.
        fn read(&self, to: &mut [u8]) -> io::Result<usize>;
        /// Writes one.
        fn write(&self, from: &[u8]) -> io::Result<()>;
    }
    /// Where they come.
    Listener {}
    /// Ends a program of a container.
    Killer {
        /// Closes its input.
        fn close_input(&self) -> Result<(), Error>;
        /// Ends it.
        fn terminate(&self) -> Result<(), Error>;
    }
    /// Its connection to the network.
    Connection {
        /// Gives it to the container.
        fn attach(&self) -> Result<(), Error>;
        /// Its address.
        fn address(&self) -> Result<Ipv4Addr, Error>;
        /// Where it is.
        fn namespace(&self) -> String;
    }
    /// The files of a container.
    Scratch {
        /// Where it is mounted.
        fn volume(&self) -> &str;
    }
    /// The packets of a network.
    Capture {
    }
    /// A layer that is being unpacked.
    Staged {
    }
}

/// A program in a container.
pub struct Process {
    never: Never,
    /// Its number.
    pub id: u32,
    /// Its pipes.
    pub console: Console,
}

impl Process {
    /// Waits for it to end.
    pub fn wait(&self, _: Duration) -> Result<Option<Exit>, Error> {
        match self.never {}
    }
    /// Changes the size of its terminal.
    pub fn resize(&self, _: [u16; 2]) -> Result<(), Error> {
        match self.never {}
    }
    /// Ends it.
    pub fn terminate(&self) -> Result<(), Error> {
        match self.never {}
    }
    /// What ends it from anywhere.
    pub fn killer(&self) -> Killer {
        match self.never {}
    }
}

impl Drop for System {
    fn drop(&mut self) {}
}

impl System {
    /// Makes one.
    pub fn create(
        _: &str,
        _: &str,
        _: &Scratch,
        _: Option<&Connection>,
        _: &Resources,
    ) -> Result<Self, Error> {
        no()
    }
    /// Ends one whose silobox was killed.
    pub fn end_abandoned(_: &str) {}
    /// Opens one that there is.
    pub fn open(_: &str) -> Result<Self, Error> {
        no()
    }
    /// Leaves it to others.
    pub fn leave(self) {
        match self.0 {}
    }
}

impl Connection {
    /// Makes one.
    pub fn new(_: u128, _: &[Port], _: &Network) -> Result<Self, Error> {
        no()
    }
    /// Closes it to those that are not of its networks.
    pub fn fence(&self, _: &Reach) -> Result<(), Error> {
        match self.0 {}
    }
    /// Brings its connections to a port of its own.
    pub fn lead(&self, _: u16) -> Result<(), Error> {
        match self.0 {}
    }
    /// The address of this computer.
    pub fn gate(&self) -> Result<Ipv4Addr, Error> {
        match self.0 {}
    }
    /// How much of its address is that of the network.
    pub fn length(&self) -> Result<u8, Error> {
        match self.0 {}
    }
    /// Leaves it to others.
    pub fn leave(self) {
        match self.0 {}
    }
}

impl Scratch {
    /// Makes it.
    pub fn create(_: &Path, _: &[PathBuf]) -> Result<Self, Error> {
        no()
    }
    /// Opens one that there is.
    pub fn open(_: &Path, _: &[PathBuf]) -> Result<Self, Error> {
        no()
    }
    /// Keeps it at the end.
    pub fn keep(&mut self) {
        match self.0 {}
    }
    /// Writes what has changed in it.
    pub fn export(self, _: &Path, _: &[&str], _: impl Write) -> Result<(), Error> {
        match self.0 {}
    }
    /// What has changed in it.
    pub fn changes(self, _: &Path) -> Result<Vec<(Change, String)>, Error> {
        match self.0 {}
    }
    /// Leaves it to others.
    pub fn leave(self) {
        match self.0 {}
    }
    /// The layers under it.
    pub fn parents(&self) -> impl Iterator<Item = (&str, &Path)> {
        std::iter::empty()
    }
}

impl Capture {
    /// Starts in the network of a container.
    pub fn inside(_: u128, _: Ipv4Addr) -> Result<Self, Error> {
        no()
    }
    /// Starts in the network of this computer.
    pub fn start(_: IpAddr) -> Result<Self, Error> {
        no()
    }
    /// The next packet.
    pub fn next<'a>(&self, _: &'a mut [u8]) -> Result<Option<&'a [u8]>, Error> {
        match self.0 {}
    }
}

impl Staged {
    /// Starts to unpack one.
    pub fn unpack(_: impl Read, _: &Path) -> Result<Self, Error> {
        no()
    }
    /// Ends it.
    pub fn finish(self, _: &[PathBuf]) -> Result<(), Error> {
        match self.0 {}
    }
}

impl Cards {
    /// What the registry says of them.
    pub fn registry(&self) -> Vec<RegistryValue> {
        Vec::new()
    }
}

/// Unpacks a layer.
pub fn import(_: impl Read, _: &Path, _: &[PathBuf]) -> Result<(), Error> {
    no()
}

/// Asks for the rights that layers need.
pub fn enable_layer_privileges() -> Result<(), Error> {
    no()
}

/// Makes a folder that nobody else can enter.
pub fn create_private_dir(_: &Path) -> Result<(), Error> {
    no()
}

/// Makes a folder for a volume.
pub fn create_volume_dir(_: &Path) -> Result<(), Error> {
    no()
}

/// Makes a folder for who carries connections.
pub fn create_carrier_dir(_: &Path) -> Result<(), Error> {
    no()
}

/// Who carries connections.
pub const CARRIER: &str = "";

/// Something to stop by.
#[derive(Clone)]
pub struct Stop;

impl Stop {
    /// Makes one.
    pub fn new() -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Stops.
    pub fn now(&self) {}
}

impl Listener {
    /// Makes one.
    pub fn new(_: &str, _: Stop) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// The next one that comes.
    pub fn accept(&mut self) -> io::Result<Pipe> {
        match self.0 {}
    }
}

impl Pipe {
    /// Opens one.
    pub fn open(_: &str) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Carries a connection.
    pub fn carry(self, _: &std::net::TcpStream) {
        match self.0 {}
    }
}

/// Where a connection was going.
pub fn wanted(_: &std::net::TcpStream) -> Option<std::net::SocketAddrV4> {
    None
}

/// Ends a connection badly.
pub fn cut(_: &std::net::TcpStream) {}

/// Deletes the network.
pub fn delete_network() -> Result<(), Error> {
    no()
}

/// Deletes a layer.
pub fn destroy_layer(_: &Path) -> Result<(), Error> {
    no()
}

/// Deletes the files of a container that nobody looks after.
pub fn discard_abandoned(_: &Path) -> Result<(), Error> {
    no()
}

/// Deletes a connection.
pub fn discard_connection(_: u128) -> Result<(), Error> {
    no()
}

/// Unmounts what nobody looks after.
pub fn unmount_abandoned(_: &Path) {}

/// Looks for graphics cards.
pub fn find_cards(_: &[u32]) -> Result<Cards, Error> {
    no()
}

/// Lets closed programs write in some folders.
pub fn open_to_closed(_: &Path, _: &[&Path]) -> Result<(), Error> {
    no()
}

/// Starts a program that cannot change its container.
pub fn start_closed(_: &str) -> Result<u32, Error> {
    no()
}

/// Starts a program with a library.
pub fn start_with(_: Option<&Path>, _: &str) -> Result<u32, Error> {
    no()
}
