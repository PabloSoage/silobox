//! What the one that looks after a container and those that go in tell each other.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use silobox_common::{Program, UsbNews};

/// What to do inside.
#[derive(Debug, Serialize, Deserialize)]
pub enum Order {
    /// To make a container and run its program.
    Start(Box<Start>),
    /// To run another one in the container of this process.
    Join(i32, Box<Program>),
    /// To put files of `/dev` in the container of this process, and to take others away.
    Plug(Box<Plug>),
    /// The same in one without namespaces, that has to be told all again.
    Enter(Box<Start>),
}

/// What changes in the devices of a container that runs.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Plug {
    /// The first process of the container.
    pub first: i32,
    /// The files that come.
    pub put: Vec<String>,
    /// The ones that go.
    pub take: Vec<String>,
    /// What to tell to the programs of the container: whether it comes, and what.
    pub news: Vec<(bool, UsbNews)>,
}

/// What a container is made of.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Start {
    /// What to run.
    pub program: Program,
    /// Its name.
    pub name: String,
    /// What loads its programs, if it has no namespaces.
    pub guest: Option<PathBuf>,
    /// What it has to know of the proxy and the names, if there is something.
    pub led: Option<String>,
    /// Whether nothing can be put over its image, which can only be read.
    pub bare: bool,
    /// The layers of its image, nearest first.
    pub layers: Vec<PathBuf>,
    /// The one that it changes.
    pub changes: PathBuf,
    /// The files that are only of it: where each is, and where it goes.
    pub own: Vec<(PathBuf, String)>,
    /// The files of the drivers of the graphics cards, in the same way, and the devices.
    pub graphics: Vec<(PathBuf, String)>,
}

/// What is told from inside.
#[derive(Debug, Serialize, Deserialize)]
pub enum Reply {
    /// The number of the process that is going to be the program.
    Process(i32),
    /// All is ready for it. If it has a terminal, it comes with this. These paths have been made
    /// only for other files to be there.
    Ready(Vec<String>),
    /// Here comes where its programs ask for sockets, and whether only for a few kinds.
    Sockets(bool),
    /// Here comes where a container without namespaces asks for all that has a path, what it can see,
    /// and the most threads that it can have.
    Warden(Vec<crate::warden::Root>, Option<u64>),
    /// It cannot be, and why, and with which code it ends if it is a matter of the program.
    Failed(String, Option<i32>),
}

/// Sends something, and maybe a file.
pub fn send(to: &UnixStream, what: &impl Serialize, file: Option<&OwnedFd>) -> io::Result<()> {
    let body = serde_json::to_vec(what)?;
    let mut all = (body.len() as u32).to_le_bytes().to_vec();
    all.extend(body);
    let Some(file) = file else {
        return (&*to).write_all(&all);
    };
    let mut space = [0_u64; 4];
    let mut part = libc::iovec {
        iov_base: all.as_mut_ptr().cast(),
        iov_len: all.len(),
    };
    // SAFETY: zero is good for the structure. What it has lives until the end of the function, and
    // `space` is large enough, and in its place, for one file.
    let sent = unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut part;
        message.msg_iovlen = 1;
        message.msg_control = space.as_mut_ptr().cast();
        message.msg_controllen = libc::CMSG_SPACE(4) as _;
        let head = libc::CMSG_FIRSTHDR(&message);
        (*head).cmsg_level = libc::SOL_SOCKET;
        (*head).cmsg_type = libc::SCM_RIGHTS;
        (*head).cmsg_len = libc::CMSG_LEN(4) as _;
        libc::CMSG_DATA(head)
            .cast::<i32>()
            .write_unaligned(file.as_raw_fd());
        libc::sendmsg(to.as_raw_fd(), &message, libc::MSG_NOSIGNAL)
    };
    match usize::try_from(sent) {
        Err(_) => Err(io::Error::last_os_error()),
        // The file goes with the first byte.
        Ok(sent) => (&*to).write_all(&all[sent..]),
    }
}

/// Receives something, and the file that may come with it. Nothing if the other end has closed.
pub fn receive<T: DeserializeOwned>(from: &UnixStream) -> io::Result<Option<(T, Option<OwnedFd>)>> {
    let mut size = [0_u8; 4];
    let mut space = [0_u64; 4];
    let mut part = libc::iovec {
        iov_base: size.as_mut_ptr().cast(),
        iov_len: size.len(),
    };
    let mut file = None;
    // SAFETY: as in `send`. What Linux writes there says where the number of the file is.
    let read = unsafe {
        let mut message: libc::msghdr = std::mem::zeroed();
        message.msg_iov = &mut part;
        message.msg_iovlen = 1;
        message.msg_control = space.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&space) as _;
        let read = loop {
            let read = libc::recvmsg(from.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC);
            if read >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break read;
            }
        };
        let head = libc::CMSG_FIRSTHDR(&message);
        if read > 0 && !head.is_null() && (*head).cmsg_type == libc::SCM_RIGHTS {
            let number = libc::CMSG_DATA(head).cast::<i32>().read_unaligned();
            file = Some(OwnedFd::from_raw_fd(number));
        }
        read
    };
    match usize::try_from(read) {
        Err(_) => return Err(io::Error::last_os_error()),
        Ok(0) => return Ok(None),
        Ok(read) => (&*from).read_exact(&mut size[read..])?,
    }
    let mut body = vec![0; u32::from_le_bytes(size) as usize];
    (&*from).read_exact(&mut body)?;
    Ok(Some((serde_json::from_slice(&body)?, file)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_goes_with_what_is_said() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut read, write) = io::pipe().unwrap();
        send(&a, &Reply::Process(7), None).unwrap();
        send(&a, &Reply::Ready(vec!["x".into()]), Some(&write.into())).unwrap();
        drop(a);
        let (reply, file) = receive::<Reply>(&b).unwrap().unwrap();
        assert!(matches!(reply, Reply::Process(7)) && file.is_none());
        let (_, file) = receive::<Reply>(&b).unwrap().unwrap();
        std::fs::File::from(file.unwrap())
            .write_all(b"hey")
            .unwrap();
        let mut text = String::new();
        read.read_to_string(&mut text).unwrap();
        assert_eq!(text, "hey");
        assert!(receive::<Reply>(&b).unwrap().is_none());
    }
}
