//! Reads the packets that go through a network interface of the computer.
//!
//! It uses a Winsock raw socket, so there is no driver to install and nothing to undo. In
//! return it only sees IPv4, from the IP header on.

use std::io;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::ptr::{null, null_mut};

use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetCurrentThreadCompartmentId, SetCurrentThreadCompartmentId,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, INVALID_SOCKET, IPPROTO_IP,
    IPPROTO_IPV6, RCVALL_ON, SIO_RCVALL, SO_RCVBUF, SO_RCVTIMEO, SOCK_RAW, SOCKADDR, SOCKADDR_IN,
    SOCKADDR_IN6, SOCKET, SOL_SOCKET, WSA_FLAG_OVERLAPPED, WSAEMSGSIZE, WSAETIMEDOUT,
    WSAGetLastError, WSAIoctl, WSASocketW, bind, closesocket, recv, setsockopt,
};

use crate::network::compartment;
use crate::types::Error;

/// A capture going on. It ends when dropped.
pub struct Capture(SOCKET);

fn last(call: &str) -> Error {
    // SAFETY: takes no arguments.
    let code = unsafe { WSAGetLastError() };
    Error::Windows {
        call: call.into(),
        source: io::Error::from_raw_os_error(code),
    }
}

/// Puts this thread in the network compartment `number` until dropped. The sockets it makes
/// meanwhile stay there.
struct Inside {
    before: u32,
}

impl Inside {
    fn enter(number: u32) -> Result<Self, Error> {
        // SAFETY: takes no arguments.
        let before = unsafe { GetCurrentThreadCompartmentId() };
        // SAFETY: takes a number, and only changes this thread.
        let code = unsafe { SetCurrentThreadCompartmentId(number) };
        if code != 0 {
            return Err(Error::Windows {
                call: format!("SetCurrentThreadCompartmentId({number})"),
                source: io::Error::from_raw_os_error(code as i32),
            });
        }
        Ok(Self { before })
    }
}

impl Drop for Inside {
    fn drop(&mut self) {
        // SAFETY: as above, with the number it had.
        unsafe { SetCurrentThreadCompartmentId(self.before) };
    }
}

impl Capture {
    /// Starts reading what goes through the interface of the container `id` that has
    /// `address`. Needs administrator rights.
    pub fn inside(id: u128, address: Ipv4Addr) -> Result<Self, Error> {
        // From outside there is little to see: Windows does not show the packets it forwards.
        let _inside = Inside::enter(compartment(id)?)?;
        Self::start(address.into())
    }

    /// The same with an interface of the computer.
    pub fn start(address: IpAddr) -> Result<Self, Error> {
        // The standard library starts Winsock with its first socket.
        drop(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?);
        // Without this flag Windows ignores the time limit set below.
        let (family, protocol) = match address {
            IpAddr::V4(_) => (AF_INET, IPPROTO_IP),
            IpAddr::V6(_) => (AF_INET6, IPPROTO_IPV6),
        };
        // SAFETY: only numbers, and no protocol description.
        let socket = unsafe {
            WSASocketW(
                family.into(),
                SOCK_RAW,
                protocol,
                null(),
                0,
                WSA_FLAG_OVERLAPPED,
            )
        };
        if socket == INVALID_SOCKET {
            return Err(last("WSASocketW"));
        }
        let capture = Self(socket);
        let code = match address {
            IpAddr::V4(address) => {
                let name = SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: 0,
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes(address.octets()),
                        },
                    },
                    sin_zero: [0; 8],
                };
                let size = size_of::<SOCKADDR_IN>() as i32;
                // SAFETY: `name` is an IPv4 address of that size.
                unsafe { bind(socket, (&raw const name).cast::<SOCKADDR>(), size) }
            }
            IpAddr::V6(address) => {
                let name = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_addr: IN6_ADDR {
                        u: IN6_ADDR_0 {
                            Byte: address.octets(),
                        },
                    },
                    ..Default::default()
                };
                let size = size_of::<SOCKADDR_IN6>() as i32;
                // SAFETY: `name` is an IPv6 address of that size.
                unsafe { bind(socket, (&raw const name).cast::<SOCKADDR>(), size) }
            }
        };
        if code != 0 {
            return Err(last(&format!("bind to {address}")));
        }
        // Often enough to notice Ctrl+C, and room for bursts.
        for (option, value) in [(SO_RCVTIMEO, 200_i32), (SO_RCVBUF, 16 << 20)] {
            let size = size_of::<i32>() as i32;
            // SAFETY: both options take a 32-bit number.
            let code =
                unsafe { setsockopt(socket, SOL_SOCKET, option, (&raw const value).cast(), size) };
            if code != 0 {
                return Err(last("setsockopt"));
            }
        }
        let on = RCVALL_ON as u32;
        let mut returned = 0;
        // SAFETY: the input is a 32-bit number, there is no output, and the call is not
        // overlapped, so nothing outlives it.
        let code = unsafe {
            WSAIoctl(
                socket,
                SIO_RCVALL,
                (&raw const on).cast(),
                size_of::<u32>() as u32,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
                None,
            )
        };
        if code != 0 {
            return Err(last("SIO_RCVALL"));
        }
        Ok(capture)
    }

    /// The next packet, or nothing if none comes in a moment. `buffer` should hold 64 KB.
    pub fn next<'a>(&self, buffer: &'a mut [u8]) -> Result<Option<&'a [u8]>, Error> {
        let size = i32::try_from(buffer.len()).unwrap_or(i32::MAX);
        // SAFETY: `buffer` is writable for `size` bytes.
        let n = unsafe { recv(self.0, buffer.as_mut_ptr(), size, 0) };
        if let Ok(n) = usize::try_from(n) {
            return Ok(Some(&buffer[..n]));
        }
        // SAFETY: takes no arguments.
        match unsafe { WSAGetLastError() } {
            WSAETIMEDOUT => Ok(None),
            // What fits of a packet that does not.
            WSAEMSGSIZE => Ok(Some(buffer)),
            _ => Err(last("recv")),
        }
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        // SAFETY: the socket is ours and nobody uses it any more.
        unsafe { closesocket(self.0) };
    }
}
