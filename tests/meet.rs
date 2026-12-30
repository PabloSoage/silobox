//! For the tests of networks with Windows images, that bring no program that listens:
//! `meet serve NAME` says its name to those that come, by a connection and by a packet, and
//! `meet ask ADDRESS...` tells who answers in each one, as `NAME/NAME`. `meet name NAME [SERVER]` asks for the
//! address of a name by a connection, to the server of the container itself if no other is said.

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

/// Twice by the same connection, as those that keep it do.
fn name(name: &str, server: Option<String>) -> std::io::Result<String> {
    let own = || {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        // Nothing is sent: it only says from where it would.
        socket.connect("1.1.1.1:53")?;
        Ok::<_, std::io::Error>(socket.local_addr()?.ip().to_string())
    };
    let server = server.map_or_else(own, Ok)?;
    let mut question = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0".to_vec();
    for part in name.split('.') {
        question.push(part.len() as u8);
        question.extend(part.as_bytes());
    }
    question.extend(b"\0\0\x01\0\x01");
    let mut connection = TcpStream::connect(format!("{server}:53"))?;
    connection.set_read_timeout(Some(5 * WAIT))?;
    let mut all = Vec::new();
    for _ in 0..2 {
        connection.write_all(&[&(question.len() as u16).to_be_bytes(), &question[..]].concat())?;
        let mut size = [0; 2];
        connection.read_exact(&mut size)?;
        let mut answer = vec![0; usize::from(u16::from_be_bytes(size))];
        connection.read_exact(&mut answer)?;
        // The address is what comes last, if there is one and nothing more has been asked for.
        let end: Vec<String> = answer[answer.len() - 4..]
            .iter()
            .map(u8::to_string)
            .collect();
        all.push(end.join("."));
    }
    Ok(all.join(" "))
}

fn main() {
    let mut arguments = std::env::args().skip(1);
    let what = arguments.next();
    if what.as_deref() == Some("serve") {
        serve(arguments.next().unwrap());
    }
    if what.as_deref() == Some("name") {
        let wanted = arguments.next().unwrap();
        return println!("{:?}", name(&wanted, arguments.next()));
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
