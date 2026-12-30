//! What goes between the machine and the computer.

use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use silobox_common::{Pack, Piece, Writer, packed};

/// One of the sockets with the computer. It is closed when nobody has it.
pub struct Socket(File);

/// Goes to a port of the computer.
pub fn connect(port: u32) -> io::Result<Socket> {
    // SAFETY: the address is right for that kind, and as long as it says. Nobody else has the socket.
    unsafe {
        let socket = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if socket < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = OwnedFd::from_raw_fd(socket);
        let mut to: libc::sockaddr_vm = std::mem::zeroed();
        to.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        to.svm_cid = libc::VMADDR_CID_HOST;
        to.svm_port = port;
        let size = size_of_val(&to) as libc::socklen_t;
        match libc::connect(socket.as_raw_fd(), (&raw const to).cast(), size) {
            0 => Ok(Socket(socket.into())),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

impl Socket {
    pub fn try_clone(&self) -> io::Result<Self> {
        self.0.try_clone().map(Self)
    }

    /// There is no more to send, but it can still be read.
    pub fn end_writing(&self) -> io::Result<()> {
        // SAFETY: it only takes numbers.
        match unsafe { libc::shutdown(self.0.as_raw_fd(), libc::SHUT_WR) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

impl Read for Socket {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        self.0.read(to)
    }
}

impl Write for Socket {
    fn write(&mut self, from: &[u8]) -> io::Result<usize> {
        self.0.write(from)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Leaves all that comes in a file without a name.
pub fn keep(mut from: Socket) -> io::Result<File> {
    // SAFETY: the name is a text, and nobody else has the file.
    let mut file = unsafe {
        match libc::memfd_create(c"before".as_ptr(), libc::MFD_CLOEXEC) {
            -1 => return Err(io::Error::last_os_error()),
            file => File::from_raw_fd(file),
        }
    };
    io::copy(&mut from, &mut file)?;
    file.rewind()?;
    Ok(file)
}

/// Puts what there is in a folder in one file.
pub fn pack(from: &Path, to: &Path) -> io::Result<()> {
    let (items, pack) = Pack::open(from)?;
    let mut writer = packed::Writer::new(File::create(to)?)?;
    for item in items {
        match item.what {
            Piece::File(at, size) => writer.put(item, &mut pack.part(at, size)?)?,
            _ => writer.put(item, &mut io::empty())?,
        };
    }
    writer.finish()
}

/// The opposite.
pub fn unpack(from: &File, to: &Path) -> Result<(), String> {
    let path = format!("/proc/self/fd/{}", from.as_raw_fd());
    let done = (|| {
        let (items, pack) = packed::Pack::open(Path::new(&path))?;
        let mut writer = Writer::create(to)?;
        for item in items {
            match item.what {
                Piece::File(at, size) => writer.put(item, &mut pack.part(at, size)?)?,
                _ => writer.put(item, &mut io::empty())?,
            };
        }
        writer.finish()
    })();
    done.map_err(|e: io::Error| format!("what it had changed: {e}"))
}
