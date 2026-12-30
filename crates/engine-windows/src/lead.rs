//! What a container that goes out by silobox needs of Windows: pipes that carry a connection each
//! between it and this computer, and where a connection that Windows turned aside was going.

use std::io;
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream};
use std::os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0,
};
use windows_sys::Win32::Networking::WinSock::{
    LINGER, SO_LINGER, SOCKET, SOL_SOCKET, WSAIoctl, setsockopt,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_MESSAGE, PIPE_UNLIMITED_INSTANCES, SetNamedPipeHandleState, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects,
};

use crate::win::wide;

/// Who carries the connections of a container, in it: a user that its programs do not have.
pub const CARRIER: &str = r"NT AUTHORITY\LocalService";
/// How Windows knows that one.
pub(crate) const CARRIER_ID: &str = "S-1-5-19";
/// To read and write in a pipe, and change how it is read. To write as everybody asks for it is also to be
/// able to listen in the place of this computer.
const READ_AND_WRITE: u32 = 0x0012_019b;
/// The most that is moved at once.
const ROOM: usize = 1 << 16;
/// `SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT`.
const WHERE_TO: u32 = 0x9800_00dd;

fn check(done: i32) -> io::Result<()> {
    if done == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// One that stays as it is put.
fn event() -> io::Result<OwnedHandle> {
    // SAFETY: with no name nor attributes. What it gives is only ours.
    unsafe {
        let handle = CreateEventW(null(), 1, 0, null());
        check(i32::from(!handle.is_null()))?;
        Ok(OwnedHandle::from_raw_handle(handle))
    }
}

/// Something that others can be told to stop by.
#[derive(Debug, Clone)]
pub struct Stop(Arc<OwnedHandle>);

impl Stop {
    /// One that nobody has asked for yet.
    pub fn new() -> io::Result<Self> {
        Ok(Self(Arc::new(event()?)))
    }

    /// Ends all that waits by it, now and later.
    pub fn now(&self) {
        // SAFETY: the event is ours.
        unsafe { SetEvent(self.0.as_raw_handle()) };
    }
}

/// One end of a pipe. Each message is read whole or in parts, and an empty one says that no more come.
#[derive(Debug)]
pub struct Pipe {
    handle: Arc<OwnedHandle>,
    /// Of what is being done. So each thread has its own `Pipe`.
    done: OwnedHandle,
    stop: Stop,
}

impl Pipe {
    fn new(handle: OwnedHandle, stop: Stop) -> io::Result<Self> {
        Ok(Self {
            handle: Arc::new(handle),
            done: event()?,
            stop,
        })
    }

    /// Opens the end of here of one that somebody listens to.
    pub fn open(name: &str) -> io::Result<Self> {
        let name = wide(name);
        loop {
            // SAFETY: the name is NUL-terminated, and what it gives is only ours.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    READ_AND_WRITE,
                    0,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                // SAFETY: as above.
                let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
                let how = PIPE_READMODE_MESSAGE;
                // SAFETY: the pipe is open and `how` is there.
                check(unsafe {
                    SetNamedPipeHandleState(handle.as_raw_handle(), &how, null(), null())
                })?;
                return Self::new(handle, Stop::new()?);
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
                return Err(error);
            }
            // Many come at once, and there is always one more soon.
            // SAFETY: the name is NUL-terminated.
            check(unsafe { WaitNamedPipeW(name.as_ptr(), 10_000) })?;
        }
    }

    /// The same one, for another thread.
    fn twin(&self) -> io::Result<Self> {
        Ok(Self {
            handle: self.handle.clone(),
            done: event()?,
            stop: self.stop.clone(),
        })
    }

    /// Does something with it and waits until it is done, or it is told to stop.
    fn wait(&self, how: impl FnOnce(*mut OVERLAPPED) -> i32) -> io::Result<usize> {
        let handle = self.handle.as_raw_handle();
        // SAFETY: zeros are right for it. It stays here until Windows has ended with it, which the last
        // call waits for.
        unsafe {
            let mut state: OVERLAPPED = std::mem::zeroed();
            state.hEvent = self.done.as_raw_handle();
            if how(&raw mut state) == 0 {
                let error = io::Error::last_os_error();
                match error.raw_os_error().map(|e| e as u32) {
                    Some(ERROR_IO_PENDING) => {
                        let both = [state.hEvent, self.stop.0.as_raw_handle()];
                        if WaitForMultipleObjects(2, both.as_ptr(), 0, INFINITE) != WAIT_OBJECT_0 {
                            CancelIoEx(handle, &raw const state);
                        }
                    }
                    Some(ERROR_MORE_DATA) => {}
                    _ => return Err(error),
                }
            }
            let mut size = 0;
            if GetOverlappedResult(handle, &raw const state, &mut size, 1) == 0 {
                let error = io::Error::last_os_error();
                // The rest of the message comes with the next one.
                if error.raw_os_error() != Some(ERROR_MORE_DATA as i32) {
                    return Err(error);
                }
            }
            Ok(size as usize)
        }
    }

    /// Reads a message, or what fits of it.
    pub fn read(&self, to: &mut [u8]) -> io::Result<usize> {
        let handle = self.handle.as_raw_handle();
        // SAFETY: `to` has that much room, and `wait` does not return before it is done.
        self.wait(|state| unsafe {
            ReadFile(handle, to.as_mut_ptr(), to.len() as u32, null_mut(), state)
        })
    }

    /// Writes a message.
    pub fn write(&self, from: &[u8]) -> io::Result<()> {
        let handle = self.handle.as_raw_handle();
        // SAFETY: as in `read`.
        let size = self.wait(|state| unsafe {
            WriteFile(handle, from.as_ptr(), from.len() as u32, null_mut(), state)
        })?;
        if size == from.len() {
            Ok(())
        } else {
            Err(io::ErrorKind::WriteZero.into())
        }
    }

    /// Carries a connection until both ends have said all.
    pub fn carry(self, socket: &TcpStream) {
        let Ok(twin) = self.twin() else {
            return cut(socket);
        };
        // Whoever writes already joins what is small, or does not want to.
        let _ = socket.set_nodelay(true);
        let is_bad = AtomicBool::new(false);
        let left = AtomicUsize::new(2);
        let over = |result: io::Result<()>, pipe: &Self| {
            left.fetch_sub(1, Ordering::Relaxed);
            if result.is_err() && !is_bad.swap(true, Ordering::Relaxed) {
                cut(socket);
                // The other direction waits for one of the two. It may be about to, so more than once.
                pipe.stop.now();
                while left.load(Ordering::Relaxed) > 0 {
                    // SAFETY: the socket is open.
                    unsafe { CancelIoEx(socket.as_raw_socket() as HANDLE, null()) };
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        };
        let there = || {
            use std::io::Read;
            let (mut from, mut room) = (socket, vec![0; ROOM]);
            loop {
                let size = from.read(&mut room)?;
                twin.write(&room[..size])?;
                if size == 0 {
                    return Ok(());
                }
            }
        };
        let back = || {
            use std::io::Write;
            let (mut to, mut room) = (socket, vec![0; ROOM]);
            loop {
                let size = self.read(&mut room)?;
                if size == 0 {
                    // It may be gone already.
                    let _ = socket.shutdown(Shutdown::Write);
                    return Ok(());
                }
                to.write_all(&room[..size])?;
            }
        };
        std::thread::scope(|scope| {
            scope.spawn(|| over(there(), &twin));
            over(back(), &self);
        });
    }
}

/// The end of this computer of the pipes of a container.
#[derive(Debug)]
pub struct Listener {
    name: Vec<u16>,
    next: Pipe,
    stop: Stop,
}

impl Listener {
    /// Listens until `stop`. Only [`CARRIER`] can come, besides who runs silobox.
    pub fn new(name: &str, stop: Stop) -> io::Result<Self> {
        let name = wide(name);
        // Nobody else may have been before with this name.
        let next = instance(&name, &stop, FILE_FLAG_FIRST_PIPE_INSTANCE)?;
        Ok(Self { name, next, stop })
    }

    /// Waits for the next one that comes.
    pub fn accept(&mut self) -> io::Result<Pipe> {
        let handle = self.next.handle.as_raw_handle();
        // SAFETY: the pipe is open, and `wait` does not return before it is done.
        let came = self
            .next
            .wait(|state| unsafe { ConnectNamedPipe(handle, state) });
        match came {
            Err(e) if e.raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32) => return Err(e),
            _ => {}
        }
        let next = instance(&self.name, &self.stop, 0)?;
        let mut came = std::mem::replace(&mut self.next, next);
        // From here on it is only for its own connection.
        came.stop = Stop::new()?;
        Ok(came)
    }
}

fn instance(name: &[u16], stop: &Stop, more: u32) -> io::Result<Pipe> {
    // All for Windows and its administrators. The other one reads and writes, and makes no more of them.
    let who = wide(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;{READ_AND_WRITE:#x};;;{CARRIER_ID})"
    ));
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 0,
    };
    // SAFETY: the texts are NUL-terminated, the descriptor is the one just made and is freed once, and
    // what is made is only ours.
    let handle = unsafe {
        check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            who.as_ptr(),
            SDDL_REVISION_1,
            &mut attributes.lpSecurityDescriptor,
            null_mut(),
        ))?;
        let handle = CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | more,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            ROOM as u32,
            ROOM as u32,
            0,
            &attributes,
        );
        let error = io::Error::last_os_error();
        LocalFree(attributes.lpSecurityDescriptor);
        if handle == INVALID_HANDLE_VALUE {
            return Err(error);
        }
        OwnedHandle::from_raw_handle(handle)
    };
    Pipe::new(handle, stop.clone())
}

/// Where a connection was going before Windows brought it here.
pub fn wanted(connection: &TcpStream) -> Option<SocketAddrV4> {
    // The network service keeps the address and the port, as numbers of this processor.
    let mut told = [0_u8; 64];
    let mut size = 0;
    // SAFETY: the socket is open, and it says how much room there is.
    let done = unsafe {
        WSAIoctl(
            connection.as_raw_socket() as SOCKET,
            WHERE_TO,
            null(),
            0,
            told.as_mut_ptr().cast(),
            told.len() as u32,
            &mut size,
            null_mut(),
            None,
        )
    };
    match (done, size) {
        (0, 6) => {
            let [a, b, c, d, e, f] = *told.first_chunk()?;
            let ip = Ipv4Addr::from_bits(u32::from_le_bytes([a, b, c, d]));
            Some(SocketAddrV4::new(ip, u16::from_le_bytes([e, f])))
        }
        _ => None,
    }
}

/// Has a connection end, when it is let go, as if nobody was there.
pub fn cut(connection: &TcpStream) {
    let how = LINGER {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: the structure is there, with its size.
    unsafe {
        setsockopt(
            connection.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_LINGER,
            (&raw const how).cast(),
            size_of_val(&how) as i32,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    use super::*;

    /// Two sockets that are joined.
    fn joined() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let one = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (one, listener.accept().unwrap().0)
    }

    #[test]
    fn connections_are_carried_whole() {
        let name = format!(r"\\.\pipe\silobox-test-{}", std::process::id());
        let stop = Stop::new().unwrap();
        let mut listener = Listener::new(&name, stop.clone()).unwrap();
        assert!(Listener::new(&name, stop.clone()).is_err());
        let ((mut program, inside), (outside, mut server)) = (joined(), joined());
        let sent: Vec<u8> = (0..3_000_000_u32).map(|n| (n % 251) as u8).collect();
        let program = &mut program;
        let mut says = program.try_clone().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| listener.accept().unwrap().carry(&outside));
            scope.spawn(|| Pipe::open(&name).unwrap().carry(&inside));
            // One says all, and the other still answers.
            let mut heard = Vec::new();
            scope.spawn(|| {
                says.write_all(&sent).unwrap();
                says.shutdown(Shutdown::Write).unwrap();
            });
            server.read_to_end(&mut heard).unwrap();
            assert!(heard == sent);
            server.write_all(b"answer").unwrap();
            drop(server);
            let mut answer = String::new();
            (&*program).read_to_string(&mut answer).unwrap();
            assert_eq!(answer, "answer");
        });
        std::thread::scope(|scope| {
            scope.spawn(|| assert!(listener.accept().is_err()));
            stop.now();
        });
    }

    #[test]
    fn when_one_ends_badly_so_does_the_other() {
        let name = format!(r"\\.\pipe\silobox-cut-{}", std::process::id());
        let mut listener = Listener::new(&name, Stop::new().unwrap()).unwrap();
        let ((mut program, inside), (outside, server)) = (joined(), joined());
        std::thread::scope(|scope| {
            scope.spawn(move || listener.accept().unwrap().carry(&outside));
            scope.spawn(move || Pipe::open(&name).unwrap().carry(&inside));
            program.write_all(b"x").unwrap();
            (&server).read_exact(&mut [0]).unwrap();
            cut(&server);
            drop(server);
            assert!(program.read(&mut [0; 9]).is_err());
        });
    }

    #[test]
    fn connections_that_nobody_turned_aside_go_nowhere() {
        assert_eq!(wanted(&joined().0), None);
    }
}
