//! Asks `systemd` for a control group, which is who has them in almost all computers with Linux.
//!
//! It is only one question, so what it takes of D-Bus is written here: a socket where both know who
//! the other is, and a message with a list of things that have a type.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// A value of a property.
pub enum Value {
    Flag(bool),
    Number(u64),
    Numbers(Vec<u32>),
    Text(String),
}

/// What a message is made of. Each thing starts at a multiple of its size.
#[derive(Default)]
struct Body(Vec<u8>);

impl Body {
    fn fill(&mut self, step: usize) {
        self.0.resize(self.0.len().next_multiple_of(step), 0);
    }
    fn number(&mut self, number: u32) {
        self.fill(4);
        self.0.extend(number.to_le_bytes());
    }
    fn text(&mut self, text: &str) {
        self.number(text.len() as u32);
        self.0.extend(text.as_bytes());
        self.0.push(0);
    }
    fn kind(&mut self, kind: &str) {
        self.0.push(kind.len() as u8);
        self.0.extend(kind.as_bytes());
        self.0.push(0);
    }
    /// A list, whose size goes before and does not count what is left empty to start it.
    fn list(&mut self, step: usize, inside: impl FnOnce(&mut Self)) {
        self.number(0);
        let place = self.0.len() - 4;
        self.fill(step);
        let start = self.0.len();
        inside(self);
        let size = (self.0.len() - start) as u32;
        self.0[place..place + 4].copy_from_slice(&size.to_le_bytes());
    }
    fn value(&mut self, value: &Value) {
        match value {
            Value::Flag(flag) => {
                self.kind("b");
                self.number((*flag).into());
            }
            Value::Number(number) => {
                self.kind("t");
                self.fill(8);
                self.0.extend(number.to_le_bytes());
            }
            Value::Numbers(all) => {
                self.kind("au");
                self.list(4, |b| all.iter().for_each(|n| b.number(*n)));
            }
            Value::Text(text) => {
                self.kind("s");
                self.text(text);
            }
        }
    }
}

/// A question: something that `systemd` does, the types of what it needs, and that.
fn question(what: &str, types: &str, body: &Body) -> Vec<u8> {
    // Little endian, a call, nothing special, and the first version.
    let mut whole = Body(vec![b'l', 1, 0, 1]);
    whole.number(body.0.len() as u32);
    whole.number(1);
    whole.list(8, |b| {
        for (what, kind, text) in [
            (1, "o", "/org/freedesktop/systemd1"),
            (2, "s", "org.freedesktop.systemd1.Manager"),
            (3, "s", what),
            (6, "s", "org.freedesktop.systemd1"),
        ] {
            b.fill(8);
            b.0.push(what);
            b.kind(kind);
            b.text(text);
        }
        b.fill(8);
        b.0.push(8);
        b.kind("g");
        b.kind(types);
    });
    whole.fill(8);
    whole.0.extend(&body.0);
    whole.0
}

/// Where the `systemd` of the user listens. Root has the one of the computer.
fn place(user: u32) -> PathBuf {
    if user == 0 {
        return "/run/systemd/private".into();
    }
    let base = std::env::var_os("XDG_RUNTIME_DIR");
    let base = base.map_or_else(|| format!("/run/user/{user}").into(), PathBuf::from);
    base.join("systemd").join("private")
}

/// Asks for a group with these properties, for as long as it `matters`. `user` is the number that
/// the computer has for the one of this process.
pub fn start_unit(
    user: u32,
    name: &str,
    properties: &[(&str, Value)],
    matters: impl Fn() -> bool,
) -> io::Result<()> {
    let mut body = Body::default();
    body.text(name);
    body.text("fail");
    body.list(8, |b| {
        for (name, value) in properties {
            b.fill(8);
            b.text(name);
            b.value(value);
        }
    });
    body.list(8, |_| {});
    let whole = question("StartTransientUnit", "ssa(sv)a(sa(sv))", &body);
    ask(user, &whole, PATIENCE, matters)
}

/// Asks for a process to go in a group that there is, when Linux does not let its user do it: they
/// may have nothing above the one where it is and that one.
pub fn attach(user: u32, name: &str, process: i32) -> io::Result<()> {
    let mut body = Body::default();
    body.text(name);
    body.text("");
    body.list(4, |b| b.number(process as u32));
    ask(
        user,
        &question("AttachProcessesToUnit", "ssau", &body),
        PATIENCE,
        || true,
    )
}

/// Asks for a group to go away.
pub fn stop_unit(user: u32, name: &str) -> io::Result<()> {
    let mut body = Body::default();
    body.text(name);
    body.text("replace");
    // Nobody needs to know how it went.
    let little = Duration::from_secs(1);
    ask(user, &question("StopUnit", "ss", &body), little, || true)
}

/// The most that an answer can take.
const PATIENCE: Duration = Duration::from_secs(10);

/// Asks, and waits for the answer until the time is over or it does not matter any more. It has to
/// be the time of it all, and not that of each message: `systemd` tells everybody what happens in
/// the computer, and that of Ubuntu 24.04 never answers about a process that has already ended.
fn ask(user: u32, question: &[u8], time: Duration, matters: impl Fn() -> bool) -> io::Result<()> {
    let until = Instant::now() + time;
    let socket = UnixStream::connect(place(user))?;
    socket.set_write_timeout(Some(time))?;
    socket.set_read_timeout(Some(Duration::from_millis(20)))?;
    let read = |to: &mut [u8]| {
        let mut done = 0;
        while done < to.len() {
            match (&socket).read(&mut to[done..]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(size) => done += size,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            if done < to.len() && (Instant::now() > until || !matters()) {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
        }
        Ok(())
    };
    // Who it is goes in hexadecimal, digit by digit. Linux tells the other end whether it is true.
    let digits: String = user
        .to_string()
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    (&socket).write_all(format!("\0AUTH EXTERNAL {digits}\r\n").as_bytes())?;
    let mut line = Vec::new();
    let mut one = [0];
    while !line.ends_with(b"\r\n") {
        read(&mut one)?;
        line.push(one[0]);
    }
    if !line.starts_with(b"OK ") {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    (&socket).write_all(b"BEGIN\r\n")?;
    (&socket).write_all(question)?;
    loop {
        let mut head = [0_u8; 16];
        read(&mut head)?;
        let number = |at: usize| u32::from_le_bytes([0, 1, 2, 3].map(|i| head[at + i])) as usize;
        let (body, fields) = (number(4), number(12));
        if body > 1 << 20 || fields > 1 << 20 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut rest = vec![0; fields.next_multiple_of(8) + body];
        read(&mut rest)?;
        match head[1] {
            2 => return Ok(()),
            3 => {
                let text = rest[fields.next_multiple_of(8)..].get(4..);
                let text = text.unwrap_or_default().split(|b| *b == 0).next();
                let text = String::from_utf8_lossy(text.unwrap_or_default()).into_owned();
                return Err(io::Error::other(format!("systemd: {text}")));
            }
            // Something else that it tells to anybody.
            _ if Instant::now() > until || !matters() => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_thing_is_in_its_place() {
        let mut body = Body::default();
        body.text("ab");
        body.list(8, |b| b.value(&Value::Number(5)));
        // 4 + 3, one to fill, 4 of the size, 4 to fill, then the kind and the number.
        assert_eq!(body.0.len(), 32);
        assert_eq!(body.0[8..12], 16_u32.to_le_bytes());
        assert_eq!(body.0[16..19], [1, b't', 0]);
        assert_eq!(body.0[24], 5);
        assert_eq!(question("a", "s", &body).len() % 8, 0);
    }
}
