//! The packets of the network of the computer.

use std::io;
use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// All that goes through every card.
pub struct Packets {
    socket: OwnedFd,
    room: Vec<u8>,
}

/// `ETH_P_ALL`, `ETH_P_IP` and `ETH_P_IPV6`, as they go in the network.
const ALL: u16 = 3_u16.to_be();
const IP: u16 = 0x0800_u16.to_be();
const IP6: u16 = 0x86dd_u16.to_be();

impl Packets {
    pub fn listen() -> io::Result<Self> {
        let memory: libc::c_int = 64 << 20;
        let how = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // SAFETY: takes numbers.
        let fd = unsafe { libc::socket(libc::AF_PACKET, how, ALL.into()) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just opened.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: the value has that size. With less memory it works too.
        unsafe {
            let size = size_of_val(&memory) as u32;
            let at = (&raw const memory).cast();
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, at, size);
        }
        Ok(Self {
            socket,
            room: vec![0; 1 << 17],
        })
    }

    /// The next one, from its IP header on. The inner one is nothing if it is of another kind.
    pub fn next(&mut self) -> Option<Option<&[u8]>> {
        // SAFETY: zero is good for this structure.
        let mut from: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        let mut size = size_of_val(&from) as u32;
        // SAFETY: there is so much room in both places.
        let count = unsafe {
            let from = (&raw mut from).cast();
            let to = self.room.as_mut_ptr().cast();
            libc::recvfrom(
                self.socket.as_raw_fd(),
                to,
                self.room.len(),
                0,
                from,
                &mut size,
            )
        };
        let count = usize::try_from(count).ok()?;
        // What stays in the computer is seen as it goes and as it comes.
        let is_twice =
            from.sll_hatype == libc::ARPHRD_LOOPBACK && from.sll_pkttype == libc::PACKET_OUTGOING;
        let is_ip = matches!(from.sll_protocol, IP | IP6) && !is_twice;
        Some(self.room.get(..count).filter(|_| is_ip))
    }

    /// How many could not be kept since the last time that it was asked.
    pub fn lost(&self) -> u32 {
        // `struct tpacket_stats`.
        let mut all = [0_u32; 2];
        let mut size = size_of_val(&all) as u32;
        // SAFETY: there is so much room.
        unsafe {
            let to = all.as_mut_ptr().cast();
            let fd = self.socket.as_raw_fd();
            libc::getsockopt(fd, libc::SOL_PACKET, libc::PACKET_STATISTICS, to, &mut size);
        }
        all[1]
    }
}

/// The addresses of this computer.
pub fn addresses() -> Vec<IpAddr> {
    let mut first = MaybeUninit::uninit();
    let mut out = Vec::new();
    // SAFETY: it gives a list, that is read to its end and given back.
    unsafe {
        if libc::getifaddrs(first.as_mut_ptr()) != 0 {
            return out;
        }
        let first = first.assume_init();
        let mut one = first;
        while let Some(card) = one.as_ref() {
            if let Some(address) = card.ifa_addr.as_ref() {
                match i32::from(address.sa_family) {
                    libc::AF_INET => {
                        let ip = &*card.ifa_addr.cast::<libc::sockaddr_in>();
                        out.push(IpAddr::from(ip.sin_addr.s_addr.to_ne_bytes()));
                    }
                    libc::AF_INET6 => {
                        let ip = &*card.ifa_addr.cast::<libc::sockaddr_in6>();
                        out.push(IpAddr::from(ip.sin6_addr.s6_addr));
                    }
                    _ => {}
                }
            }
            one = card.ifa_next;
        }
        libc::freeifaddrs(first);
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn it_has_an_address() {
        assert!(super::addresses().contains(&std::net::Ipv4Addr::LOCALHOST.into()));
    }
}
