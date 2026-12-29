//! For the tests of networks with Windows images, that bring no program that listens:
//! `meet serve NAME` says its name to those that come, by a connection and by a packet, and
//! `meet ask ADDRESS...` tells who answers in each one, as `NAME/NAME`.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::Duration;

const WAIT: Duration = Duration::from_millis(1500);

fn serve(name: String) {
    for any in ["0.0.0.0", "[::]"] {
        let packets = UdpSocket::bind(format!("{any}:5400")).unwrap();
        let connections = TcpListener::bind(format!("{any}:80")).unwrap();
        let (one, other) = (name.clone(), name.clone());
        thread::spawn(move || {
            loop {
                // Windows tells here that somebody did not get what was sent before.
                if let Ok((_, from)) = packets.recv_from(&mut [0; 16]) {
                    let _ = packets.send_to(one.as_bytes(), from);
                }
            }
        });
        thread::spawn(move || {
            for connection in connections.incoming().flatten() {
                let _ = (&connection).write_all(other.as_bytes());
                // What has not been read when it is closed takes with it what was sent.
                let _ = connection.shutdown(Shutdown::Write);
                let _ = connection.set_read_timeout(Some(WAIT));
                let _ = (&connection).read_to_end(&mut Vec::new());
            }
        });
    }
    loop {
        thread::park();
    }
}

fn by_connection(to: SocketAddr) -> std::io::Result<String> {
    let mut connection = TcpStream::connect_timeout(&to, WAIT)?;
    connection.set_read_timeout(Some(WAIT))?;
    let mut name = String::new();
    connection.read_to_string(&mut name)?;
    Ok(name)
}

fn by_packet(to: SocketAddr) -> std::io::Result<String> {
    let any = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = UdpSocket::bind(any)?;
    socket.set_read_timeout(Some(WAIT))?;
    socket.send_to(b"?", to)?;
    let mut name = [0; 64];
    let (length, _) = socket.recv_from(&mut name)?;
    Ok(String::from_utf8_lossy(&name[..length]).into())
}

fn main() {
    let mut arguments = std::env::args().skip(1);
    let what = arguments.next();
    if what.as_deref() == Some("serve") {
        serve(arguments.next().unwrap());
    }
    let mut all = Vec::new();
    for address in arguments {
        let at = |port| {
            let bare = if address.contains(':') {
                format!("[{address}]:{port}")
            } else {
                format!("{address}:{port}")
            };
            bare.parse().unwrap()
        };
        let (one, other) = (by_connection(at(80)), by_packet(at(5400)));
        if one.is_ok() || other.is_ok() {
            all.push(format!(
                "{}/{}",
                one.unwrap_or_default(),
                other.unwrap_or_default()
            ));
        }
    }
    println!("[{}]", all.join(" "));
}
