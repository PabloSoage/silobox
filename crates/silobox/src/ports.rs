//! Published ports: how they are written, and which ones when that does not matter.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket};

use silobox_engine_windows::{Port, Protocol};

use crate::Failure;
use crate::arguments::UsageError;

/// Reads `[[ADDRESS:]HOST:]CONTAINER[/PROTOCOL]`, where both ports can be ranges. Without the one
/// of the host, it is 0: [`choose`] gives it one.
pub fn parse_ports(text: &str) -> Result<Vec<Port>, UsageError> {
    let (ports, protocol) = match text.split_once('/') {
        None => (text, Protocol::Tcp),
        Some((ports, "tcp")) => (ports, Protocol::Tcp),
        Some((ports, "udp")) => (ports, Protocol::Udp),
        Some(_) => return Err(UsageError(format!("unknown protocol: {text}"))),
    };
    let read = || {
        let number = |text: &str| text.parse::<u16>().ok().filter(|&n| n != 0);
        // 0 is any that is free.
        let is_any = |host: &str| matches!(host, "" | "0");
        let range = |text: &str| match text.split_once('-') {
            None => number(text).map(|n| n..=n),
            Some((first, last)) => Some(number(first)?..=number(last)?).filter(|r| !r.is_empty()),
        };
        let (host, container) = match ports.rsplit_once(':') {
            Some((host, container)) => (Some(host), range(container)?),
            None => (None, range(ports)?),
        };
        let (address, host) = match host.map(|h| h.rsplit_once(':').ok_or(h)) {
            None => (None, None),
            Some(Err(host)) if is_any(host) && !host.is_empty() => (None, None),
            Some(Err(host)) => (None, Some(range(host)?)),
            Some(Ok((address, host))) => {
                let inside = address.strip_prefix('[').and_then(|a| a.strip_suffix(']'));
                let address = inside.unwrap_or(address).parse().ok()?;
                let host = (!is_any(host)).then(|| range(host));
                (
                    Some(address),
                    match host {
                        Some(host) => Some(host?),
                        None => None,
                    },
                )
            }
        };
        let port = |host, container| Port {
            address,
            host,
            container,
            protocol,
        };
        match host {
            None => Some(container.map(|c| port(0, c)).collect()),
            Some(host) if host.len() == container.len() => {
                Some(host.zip(container).map(|(h, c)| port(h, c)).collect())
            }
            Some(_) => None,
        }
    };
    read().ok_or_else(|| UsageError(format!("not [[ADDRESS:]HOST:]CONTAINER: {text}")))
}

/// Gives a free port of this computer to the ones without one. They keep it for ever, so the
/// container is always at the same place.
pub fn choose(ports: &mut Vec<Port>) -> Result<(), Failure> {
    // What `-P` adds may already be there.
    let given: HashSet<_> = ports
        .iter()
        .filter(|p| p.host != 0)
        .map(|p| (p.container, p.protocol == Protocol::Udp))
        .collect();
    let mut seen = HashSet::new();
    ports.retain(|p| {
        let key = (p.container, p.protocol == Protocol::Udp);
        p.host != 0 || !given.contains(&key) && seen.insert(key)
    });
    // Open until all have one, for them to be different.
    let (mut streams, mut packets) = (Vec::new(), Vec::new());
    for port in ports.iter_mut().filter(|p| p.host == 0) {
        let at = (port.address.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), 0);
        port.host = if port.protocol == Protocol::Udp {
            let socket = UdpSocket::bind(at)?;
            let number = socket.local_addr()?.port();
            packets.push(socket);
            number
        } else {
            let listener = TcpListener::bind(at)?;
            let number = listener.local_addr()?.port();
            streams.push(listener);
            number
        };
    }
    Ok(())
}

/// Where the ports of a container are, or only `wanted`, as Docker tells it.
pub fn tell(ports: &[Port], wanted: Option<&str>) -> Result<Vec<String>, Failure> {
    let mut out = Vec::new();
    for port in ports {
        let protocol = match port.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        };
        let inside = format!("{}/{protocol}", port.container);
        let address = port.address.unwrap_or(Ipv4Addr::UNSPECIFIED.into());
        let place = std::net::SocketAddr::from((address, port.host));
        match wanted {
            None => out.push(format!("{inside} -> {place}")),
            Some(one) if one == inside || one == port.container.to_string() => {
                out.push(place.to_string());
            }
            Some(_) => {}
        }
    }
    match wanted {
        Some(one) if out.is_empty() => Err(format!("{one} is not published").into()),
        _ => Ok(out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_read() {
        for text in ["8080:80/tcp", "127.0.0.1:53:53/udp", "[::1]:80:80/tcp"] {
            assert_eq!(parse_ports(text).unwrap()[0].to_string(), text);
        }
        let several = parse_ports("8000-8002:80-82").unwrap();
        let text: Vec<_> = several.iter().map(Port::to_string).collect();
        assert_eq!(text, ["8000:80/tcp", "8001:81/tcp", "8002:82/tcp"]);
        for text in [
            "",
            "80:0",
            "1-2:80",
            "3-2",
            "x:80",
            "80:80/x",
            "nowhere:1:1",
            "70000",
        ] {
            assert!(parse_ports(text).is_err(), "{text}");
        }
    }

    #[test]
    fn free_ones_are_chosen() {
        for text in ["0:80", "127.0.0.1:0:80"] {
            assert_eq!(parse_ports(text).unwrap()[0].host, 0, "{text}");
        }
        let mut ports = parse_ports("127.0.0.1::80").unwrap();
        ports.extend(parse_ports("81").unwrap());
        ports.extend(parse_ports("9:82").unwrap());
        ports.extend(parse_ports("81-82").unwrap());
        choose(&mut ports).unwrap();
        assert_eq!(ports.len(), 3);
        assert!(ports.iter().all(|p| p.host != 0) && ports[0].host != ports[1].host);
        assert_eq!(tell(&ports, Some("82")).unwrap(), ["0.0.0.0:9"]);
        assert!(tell(&ports, Some("83")).is_err());
    }
}
