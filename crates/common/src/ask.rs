//! Questions about names that come by a connection, one after another, each with its size before. What does
//! not fit in a packet comes so, and some programs ask always like this.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// The time that each part may take.
const PATIENCE: Duration = Duration::from_secs(10);
/// The time for a server to be there. There may be another one.
const SHORT_PATIENCE: Duration = Duration::from_secs(3);

/// Answers all that comes by a connection, until it ends. Without an answer, it ends too.
pub fn answer_all(
    mut from: &TcpStream,
    mut answer: impl FnMut(&[u8]) -> Option<Vec<u8>>,
) -> io::Result<()> {
    prepare(from, PATIENCE)?;
    loop {
        let question = hear(from)?;
        let Some(answer) = answer(&question) else {
            return Ok(());
        };
        say(&mut from, &answer)?;
    }
}

/// Asks the first of the servers that answers.
pub fn ask(servers: &[SocketAddr], question: &[u8]) -> Option<Vec<u8>> {
    let ask = |server: &SocketAddr| {
        let mut to = TcpStream::connect_timeout(server, SHORT_PATIENCE)?;
        prepare(&to, PATIENCE)?;
        say(&mut to, question)?;
        hear(&to)
    };
    servers.iter().find_map(|server| ask(server).ok())
}

fn prepare(one: &TcpStream, patience: Duration) -> io::Result<()> {
    one.set_nonblocking(false)?;
    one.set_nodelay(true)?;
    one.set_read_timeout(Some(patience))?;
    one.set_write_timeout(Some(patience))
}

fn hear(mut from: impl Read) -> io::Result<Vec<u8>> {
    let mut size = [0; 2];
    from.read_exact(&mut size)?;
    let mut all = vec![0; usize::from(u16::from_be_bytes(size))];
    from.read_exact(&mut all)?;
    Ok(all)
}

fn say(mut to: impl Write, what: &[u8]) -> io::Result<()> {
    let size = u16::try_from(what.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    // All at once: some do not wait for the rest of a size that comes alone.
    let mut all = size.to_be_bytes().to_vec();
    all.extend(what);
    to.write_all(&all)
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn one_after_another_until_there_is_no_answer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (from, _) = listener.accept().unwrap();
                let _ = answer_all(&from, |q| (q != b"no").then(|| q.repeat(3000)));
            }
        });
        let mut to = TcpStream::connect(at).unwrap();
        for question in [&b"one"[..], b"others"] {
            say(&mut to, question).unwrap();
            assert_eq!(hear(&to).unwrap(), question.repeat(3000));
        }
        drop(to);
        // Nobody is at the first.
        let closed: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert_eq!(ask(&[closed, at], b"no"), None);
        server.join().unwrap();
    }
}
