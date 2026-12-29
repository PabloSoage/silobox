//! What Windows tells of the network, and who has each port.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ptr::null;

use silobox_engine_windows::Event;

use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
    GetExtendedTcpTable, GetExtendedUdpTable, IP_ADAPTER_ADDRESSES_LH, TCP_TABLE_OWNER_PID_ALL,
    UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};

use crate::ports::{Ports, TCP, UDP};

/// The kernel says that a process moves something.
pub fn told(ports: &mut Ports, event: &Event, is_own: bool) {
    let port = |name| event.number(name).map(|port| (port as u16).swap_bytes());
    let ip = |name| {
        Some(match event.bytes(name) {
            Some(bytes) => IpAddr::from(*bytes.first_chunk::<16>()?),
            None => Ipv4Addr::from((event.number(name)? as u32).to_le_bytes()).into(),
        })
    };
    let protocol = match event.id {
        10..=18 | 26..=34 => TCP,
        42 | 43 | 58 | 59 => UDP,
        _ => return,
    };
    let (Some(a), Some(b), Some(to), Some(from)) =
        (port("dport"), port("sport"), ip("daddr"), ip("saddr"))
    else {
        return;
    };
    let (mut own, mut other) = (SocketAddr::new(from, b), SocketAddr::new(to, a));
    if !ports.is_here(own.ip()) && ports.is_here(other.ip()) {
        (own, other) = (other, own);
    }
    let size = event.number("size").unwrap_or(0);
    let moved = match event.id {
        10 | 26 | 42 | 58 => Some((true, size)),
        11 | 27 | 43 | 59 => Some((false, size)),
        _ => None,
    };
    ports.told((protocol, own.port()), is_own, Some(other), moved);
}

/// Which process has a port now.
pub fn owner(protocol: u8, port: u16) -> Option<u32> {
    let mut room = vec![0_u32; 1 << 14];
    for family in [AF_INET, AF_INET6] {
        let mut size = 0;
        loop {
            size = size.max(size_of_val(&room[..]) as u32);
            // SAFETY: there is so much room, aligned as the tables need.
            let code = unsafe {
                let to = room.as_mut_ptr().cast();
                match protocol {
                    TCP => GetExtendedTcpTable(
                        to,
                        &mut size,
                        0,
                        family.into(),
                        TCP_TABLE_OWNER_PID_ALL,
                        0,
                    ),
                    _ => {
                        GetExtendedUdpTable(to, &mut size, 0, family.into(), UDP_TABLE_OWNER_PID, 0)
                    }
                }
            };
            const MORE: u32 = 122;
            match code {
                0 => break,
                MORE if size < 64 << 20 => room.resize(size as usize / 4 + 1024, 0),
                _ => return None,
            }
        }
        // How many numbers each row has, and where its port and its process are.
        let (long, at, who) = match (protocol, family) {
            (TCP, AF_INET) => (6, 2, 5),
            (TCP, _) => (14, 5, 13),
            (_, AF_INET) => (3, 1, 2),
            (_, _) => (7, 5, 6),
        };
        let count = room[0] as usize;
        let rows = room[1..].chunks_exact(long).take(count);
        // One that is over has nobody: its process is 0.
        let mut found = rows.filter(|row| (row[at] as u16).swap_bytes() == port && row[who] != 0);
        if let Some(row) = found.next() {
            return Some(row[who]);
        }
    }
    None
}

/// The addresses of this computer.
pub fn addresses() -> Vec<IpAddr> {
    let mut room = vec![0_u64; 1 << 13];
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 0;
    for _ in 0..4 {
        size = size.max(size_of_val(&room[..]) as u32);
        // SAFETY: there is so much room, and aligned.
        let code =
            unsafe { GetAdaptersAddresses(0, flags, null(), room.as_mut_ptr().cast(), &mut size) };
        if code == 0 {
            break;
        }
        room.fill(0);
        room.resize(size as usize / 8 + 1024, 0);
    }
    let mut all = Vec::new();
    // SAFETY: Windows left a list there, whose links are in the same room.
    unsafe {
        let mut card = room.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !card.is_null() && size > 0 {
            let mut one = (*card).FirstUnicastAddress;
            while (*card).OperStatus == IfOperStatusUp && !one.is_null() {
                let name = (*one).Address.lpSockaddr;
                match (*name).sa_family {
                    AF_INET => {
                        let ip = (*name.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr;
                        all.push(IpAddr::from(ip.to_ne_bytes()));
                    }
                    AF_INET6 => {
                        all.push(IpAddr::from(
                            (*name.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte,
                        ));
                    }
                    _ => {}
                }
                one = (*one).Next;
            }
            card = (*card).Next;
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};

    #[test]
    fn ports_have_an_owner() {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = UdpSocket::bind("[::1]:0").unwrap();
        let port = |a: SocketAddr| a.port();
        assert_eq!(
            owner(TCP, port(tcp.local_addr().unwrap())),
            Some(std::process::id())
        );
        assert_eq!(
            owner(UDP, port(udp.local_addr().unwrap())),
            Some(std::process::id())
        );
        assert!(addresses().contains(&Ipv4Addr::LOCALHOST.into()));
    }
}
