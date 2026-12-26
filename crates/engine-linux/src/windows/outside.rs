//! What the guard asks Windows about the network.

use std::net::{Ipv4Addr, UdpSocket};

use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FIXED_INFO_W2KSP1, GetNetworkParams, ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle,
    IcmpCreateFile, IcmpSendEcho,
};

use crate::errno::Errno;
use crate::wire::Echoed;

/// Milliseconds to wait for an echo.
const PATIENCE: u32 = 5000;

/// The place of a container in the network, while it is there.
pub type Held = UdpSocket;

/// Takes the place of a container in the network, unless there is one with it.
pub fn hold_place(address: Ipv4Addr) -> Option<Held> {
    /// Nothing uses it: it was for finding out what services a computer had.
    const PORT: u16 = 1;
    UdpSocket::bind((address, PORT)).ok()
}

/// The servers of names that this computer uses.
pub fn name_servers() -> Vec<String> {
    let mut size = 0;
    // SAFETY: the first call only tells the size, and the second has it. The list is inside.
    unsafe {
        GetNetworkParams(std::ptr::null_mut(), &mut size);
        let mut buffer = vec![0_u64; (size as usize).div_ceil(8).max(1)];
        let info = buffer.as_mut_ptr().cast::<FIXED_INFO_W2KSP1>();
        if GetNetworkParams(info, &mut size) != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut next = &raw const (*info).DnsServerList;
        while let Some(server) = next.as_ref() {
            let text = server.IpAddress.String.iter().take_while(|&&c| c != 0);
            let text: String = text.map(|&c| c as u8 as char).collect();
            if !text.is_empty() {
                out.push(text);
            }
            next = server.Next;
        }
        out
    }
}

/// Sends an echo and waits for the answer.
pub fn echo(to: Ipv4Addr, hops: u8, data: &[u8]) -> Result<Echoed, Errno> {
    // With room for the message of a mistake, as they ask for.
    let mut buffer = vec![0_u64; (size_of::<ICMP_ECHO_REPLY>() + data.len() + 64).div_ceil(8)];
    let options = IP_OPTION_INFORMATION {
        Ttl: hops,
        ..Default::default()
    };
    let size = u16::try_from(data.len()).map_err(|_| Errno::MSGSIZE)?;
    // SAFETY: the sizes are the ones of the buffers, and the handle is closed once.
    let reply = unsafe {
        let handle = IcmpCreateFile();
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(Errno::IO);
        }
        let count = IcmpSendEcho(
            handle,
            u32::from_ne_bytes(to.octets()),
            data.as_ptr().cast(),
            size,
            &options,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            PATIENCE,
        );
        IcmpCloseHandle(handle);
        if count == 0 {
            return Err(Errno::TIMEDOUT);
        }
        buffer.as_ptr().cast::<ICMP_ECHO_REPLY>().read()
    };
    Ok(Echoed {
        status: reply.Status,
        from: reply.Address.to_ne_bytes(),
        hops: reply.Options.Ttl,
    })
}
