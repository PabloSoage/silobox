//! A screen in a browser: a server that only this computer reaches, and a page that draws what it says.
//!
//! The address has a key that is good once. The first browser that has it is given another one, that
//! only that browser has, and all the rest is asked for with it.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use serde_json::Value;
use silobox_panel::rfb::{self, News};

use super::Line;
use crate::Failure;

const PAGE: &str = include_str!("web/page.html");
const SCRIPT: &str = include_str!("web/page.js");
/// The most that a head can have, and what is said at once.
const HEAD: u64 = 16 << 10;
const SAID: u64 = 4 << 20;
/// How long a browser has to say what it wants. Nothing has to be waited for but the next thing that it
/// asks.
const PATIENCE: Duration = Duration::from_secs(120);

/// Shows it until it is interrupted.
pub fn serve(target: &str, port: u16) -> Result<(), Failure> {
    // If it cannot be seen, this tells why.
    drop(Line::new(target)?);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    let port = listener.local_addr()?.port();
    let key = silobox_oci::new_key()?;
    crate::print_line(&format!("http://127.0.0.1:{port}/?key={key}"));
    io::stdout().flush()?;
    let site = Arc::new(Site {
        target: target.to_owned(),
        port,
        cookie: silobox_oci::new_key()?,
        key: Mutex::new(Some(key)),
        say: Mutex::new(None),
    });
    for visitor in listener.incoming() {
        let (Ok(visitor), site) = (visitor, site.clone()) else {
            continue;
        };
        thread::spawn(move || {
            // The browser has gone, or does not talk as it should.
            let _ = site.attend(&visitor);
        });
    }
    Ok(())
}

struct Site {
    target: String,
    port: u16,
    /// What the browser that is let in has.
    cookie: String,
    /// The key of the address, until somebody uses it.
    key: Mutex<Option<String>>,
    /// Where to say things to the screen, for the last one that looks.
    say: Mutex<Option<Sender<Said>>>,
}

/// What a page says.
#[derive(Debug, PartialEq, Eq)]
enum Said {
    /// It has drawn what there was.
    Drawn,
    /// It has room for this.
    Room(u16, u16),
    /// For the server.
    Bytes(Vec<u8>),
    /// Text to be pasted.
    Paste(String),
}

/// What a browser asks for.
#[derive(Debug, Default)]
struct Asked {
    method: String,
    path: String,
    host: String,
    origin: Option<String>,
    cookies: String,
    length: u64,
}

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether two are the same, in a time that does not tell where they are different.
fn is_same(a: &str, b: &str) -> bool {
    let pairs = a.bytes().zip(b.bytes());
    a.len() == b.len() && pairs.fold(0, |sum, (a, b)| sum | (a ^ b)) == 0
}

fn read_head(from: &mut impl BufRead) -> io::Result<Option<Asked>> {
    let mut from = from.take(HEAD);
    let mut line = String::new();
    if from.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let mut words = line.split_whitespace().map(String::from);
    let mut asked = Asked {
        method: words.next().unwrap_or_default(),
        path: words.next().unwrap_or_default(),
        ..Asked::default()
    };
    loop {
        line.clear();
        if from.read_line(&mut line)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let line = line.trim_end();
        if line.is_empty() {
            return Ok(Some(asked));
        }
        let (name, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "host" => asked.host = value.into(),
            "origin" => asked.origin = Some(value.into()),
            "cookie" => asked.cookies = value.into(),
            "content-length" => {
                asked.length = value.parse().map_err(|_| io::ErrorKind::InvalidData)?;
            }
            _ => {}
        }
    }
}

fn answer(to: &mut impl Write, status: &str, more: &str, body: &[u8]) -> io::Result<()> {
    // Nothing of others is loaded, and nobody can put it in a page of theirs.
    let rest = "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n\
                Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; \
                connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
    let length = body.len();
    let head = format!("HTTP/1.1 {status}\r\nContent-Length: {length}\r\n{rest}\r\n{more}\r\n");
    to.write_all(head.as_bytes())?;
    to.write_all(body)?;
    to.flush()
}

impl Site {
    fn attend(&self, visitor: &TcpStream) -> io::Result<()> {
        visitor.set_nodelay(true)?;
        visitor.set_read_timeout(Some(PATIENCE))?;
        let (mut from, mut to) = (BufReader::new(visitor), visitor);
        while let Some(asked) = read_head(&mut from)? {
            if asked.length > SAID {
                return answer(
                    &mut to,
                    "413 Content Too Large",
                    "Connection: close\r\n",
                    b"",
                );
            }
            let mut body = vec![0; asked.length as usize];
            from.read_exact(&mut body)?;
            if !self.is_for_here(&asked) {
                answer(&mut to, "403 Forbidden", "", b"")?;
                continue;
            }
            let (path, rest) = asked.path.split_once('?').unwrap_or((&asked.path, ""));
            if let ("GET", "/", Some(key)) = (&*asked.method, path, rest.strip_prefix("key=")) {
                let mut own = lock(&self.key);
                if own.as_deref().is_some_and(|own| is_same(own, key)) {
                    *own = None;
                    let (port, cookie) = (self.port, &self.cookie);
                    let more = format!(
                        "Location: /\r\nSet-Cookie: silobox-{port}={cookie}; HttpOnly; SameSite=Strict; Path=/\r\n"
                    );
                    answer(&mut to, "303 See Other", &more, b"")?;
                    continue;
                }
            }
            if !self.is_known(&asked) {
                let why = b"This address was only good for the first browser that opened it.\n";
                answer(
                    &mut to,
                    "403 Forbidden",
                    "Content-Type: text/plain\r\n",
                    why,
                )?;
                continue;
            }
            match (&*asked.method, path) {
                ("GET", "/") => {
                    let more = "Content-Type: text/html; charset=utf-8\r\n";
                    answer(&mut to, "200 OK", more, PAGE.as_bytes())?;
                }
                ("GET", "/page.js") => {
                    let more = "Content-Type: text/javascript; charset=utf-8\r\n";
                    answer(&mut to, "200 OK", more, SCRIPT.as_bytes())?;
                }
                ("GET", "/see") => {
                    let result = self.show(&mut to);
                    let _ = visitor.shutdown(std::net::Shutdown::Both);
                    return result;
                }
                ("POST", "/say") => {
                    let status = match understand(&body) {
                        Some(all) => {
                            let say = lock(&self.say).clone();
                            let is_there =
                                say.is_some_and(|say| all.into_iter().all(|s| say.send(s).is_ok()));
                            if is_there {
                                "204 No Content"
                            } else {
                                "410 Gone"
                            }
                        }
                        None => "400 Bad Request",
                    };
                    answer(&mut to, status, "", b"")?;
                }
                _ => answer(&mut to, "404 Not Found", "", b"")?,
            }
        }
        Ok(())
    }

    /// Whether who asks knows that it is this, and no page of others is behind. Names of others can lead
    /// here too.
    fn is_for_here(&self, asked: &Asked) -> bool {
        let names = [
            format!("127.0.0.1:{}", self.port),
            format!("localhost:{}", self.port),
        ];
        let is_own = |origin: &String| {
            origin
                .strip_prefix("http://")
                .is_some_and(|o| *o == asked.host)
        };
        names.contains(&asked.host) && asked.origin.as_ref().is_none_or(is_own)
    }

    fn is_known(&self, asked: &Asked) -> bool {
        let name = format!("silobox-{}", self.port);
        let mut all = asked
            .cookies
            .split(';')
            .filter_map(|c| c.trim().split_once('='));
        all.any(|(n, value)| n == name && is_same(value, &self.cookie))
    }

    /// Tells a page all that the screen does, until one of the two ends.
    fn show(&self, to: &mut &TcpStream) -> io::Result<()> {
        let (mut line, mut out) =
            Line::new(&self.target).map_err(|e| io::Error::other(e.to_string()))?;
        let (say, said) = mpsc::channel();
        *lock(&self.say) = Some(say.clone());
        let about = Arc::new(Mutex::new(About {
            size: line.size,
            ..About::default()
        }));
        let shared = about.clone();
        thread::spawn(move || {
            while let Ok(said) = said.recv() {
                let bytes = lock(&shared).what(said);
                if out.write_all(&bytes).and_then(|()| out.flush()).is_err() {
                    return;
                }
            }
        });
        to.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\n\
              X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        )?;
        let mut to = io::BufWriter::with_capacity(256 << 10, *to);
        tell(&mut to, 0, &[line.size.0, line.size.1], &[])?;
        loop {
            let news = line.reader.news()?;
            let short = |n: usize| n as u16;
            match &news {
                News::Size(width, height) => {
                    lock(&about).size = line.reader.size();
                    tell(&mut to, 0, &[short(*width), short(*height)], &[])?;
                }
                News::Points(p, points) => {
                    let place = [p.x, p.y, p.width, p.height].map(short);
                    tell(&mut to, 1, &place, points)?;
                }
                News::Copy(from, p) => {
                    let place = [from.0, from.1, p.x, p.y, p.width, p.height].map(short);
                    tell(&mut to, 2, &place, &[])?;
                }
                News::Whole => {
                    // The next one is asked for when the page has drawn this one.
                    tell(&mut to, 3, &[], &[])?;
                    to.flush()?;
                }
                News::Text(text) => {
                    tell(&mut to, 4, &[], text.as_bytes())?;
                    to.flush()?;
                }
                News::TakesSizes(number) => lock(&about).number = Some(*number),
                News::TakesAllLetters => {
                    lock(&about).takes_all = true;
                    let _ = say.send(Said::Bytes(rfb::take_all_letters()));
                }
                News::OffersText => _ = say.send(Said::Bytes(rfb::ask_for_text())),
                News::AsksForText => {
                    let text = rfb::give_text(&lock(&about).text);
                    let _ = say.send(Said::Bytes(text));
                }
            }
        }
    }
}

/// How much there is, what it is, its numbers and the rest.
fn tell(to: &mut impl Write, kind: u8, numbers: &[u16], rest: &[u8]) -> io::Result<()> {
    let length = 1 + numbers.len() * 2 + rest.len();
    to.write_all(&(length as u32).to_le_bytes())?;
    to.write_all(&[kind])?;
    for number in numbers {
        to.write_all(&number.to_le_bytes())?;
    }
    to.write_all(rest)
}

/// What is known of the server.
#[derive(Default)]
struct About {
    size: (u16, u16),
    /// The number of its screen, if it takes sizes.
    number: Option<u32>,
    takes_all: bool,
    /// What was pasted last.
    text: String,
}

impl About {
    /// How to say it to the server.
    fn what(&mut self, said: Said) -> Vec<u8> {
        match said {
            Said::Drawn => rfb::ask_for(self.size, true),
            Said::Room(width, height) => {
                let size = (width.clamp(64, 8192), height.clamp(64, 8192));
                let is_new = size != self.size;
                let number = self.number.filter(|_| is_new);
                number.map_or(Vec::new(), |n| rfb::resize(size, n))
            }
            Said::Bytes(bytes) => bytes,
            Said::Paste(text) => {
                let out = match self.takes_all {
                    true => rfb::offer_text(),
                    false => rfb::text(&text),
                };
                self.text = text;
                out
            }
        }
    }
}

/// The number that X has for a key, by the name that browsers give it.
fn number(name: &str) -> Option<u32> {
    let mut letters = name.chars();
    if let (Some(letter), None) = (letters.next(), letters.next()) {
        return Some(rfb::letter(letter));
    }
    Some(match name {
        "Backspace" => 0xff08,
        "Tab" => 0xff09,
        "Enter" => 0xff0d,
        "Escape" => 0xff1b,
        "Home" => 0xff50,
        "ArrowLeft" => 0xff51,
        "ArrowUp" => 0xff52,
        "ArrowRight" => 0xff53,
        "ArrowDown" => 0xff54,
        "PageUp" => 0xff55,
        "PageDown" => 0xff56,
        "End" => 0xff57,
        "Insert" => 0xff63,
        "ContextMenu" => 0xff67,
        "Shift" => 0xffe1,
        "Control" => 0xffe3,
        "CapsLock" => 0xffe5,
        "Alt" => 0xffe9,
        "Meta" => 0xffeb,
        "AltGraph" => 0xfe03,
        "Delete" => 0xffff,
        _ => {
            let number: u32 = name.strip_prefix('F')?.parse().ok()?;
            (1..=24).contains(&number).then_some(0xffbd + number)?
        }
    })
}

/// What a page has said, or nothing if it is not right.
fn understand(body: &[u8]) -> Option<Vec<Said>> {
    let all: Vec<Value> = serde_json::from_slice(body).ok()?;
    all.iter()
        .map(|one| {
            let one = one.as_array()?;
            let short = |i: usize| u16::try_from(one.get(i)?.as_u64()?).ok();
            Some(match one.first()?.as_str()? {
                "drawn" => Said::Drawn,
                "room" => Said::Room(short(1)?, short(2)?),
                "key" => {
                    let is_down = one.get(2)?.as_bool()?;
                    let number = number(one.get(1)?.as_str()?);
                    Said::Bytes(number.map_or(Vec::new(), |n| rfb::key(n, is_down)))
                }
                "mouse" => {
                    let buttons = u8::try_from(short(3)?).ok()?;
                    Said::Bytes(rfb::mouse((short(1)?, short(2)?), buttons))
                }
                "paste" => Said::Paste(one.get(1)?.as_str()?.into()),
                _ => return None,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site() -> Site {
        Site {
            target: "x".into(),
            port: 80,
            cookie: "good".into(),
            key: Mutex::new(Some("key".into())),
            say: Mutex::new(None),
        }
    }

    fn asked(text: &str) -> Asked {
        read_head(&mut text.as_bytes()).unwrap().unwrap()
    }

    #[test]
    fn only_the_page_of_here_is_attended() {
        let site = site();
        let with = |host: &str, rest: &str| {
            asked(&format!("GET /see HTTP/1.1\r\nHost: {host}\r\n{rest}\r\n"))
        };
        assert!(site.is_for_here(&with("127.0.0.1:80", "")));
        assert!(site.is_for_here(&with("localhost:80", "Origin: http://localhost:80\r\n")));
        for (host, rest) in [
            ("evil.example:80", ""),
            ("127.0.0.1:81", ""),
            ("127.0.0.1:80", "Origin: http://evil.example\r\n"),
            ("127.0.0.1:80", "Origin: null\r\n"),
            ("127.0.0.1:80", "Origin: http://localhost:80\r\n"),
        ] {
            assert!(!site.is_for_here(&with(host, rest)), "{host} {rest}");
        }
        assert!(site.is_known(&with("", "Cookie: a=b; silobox-80=good\r\n")));
        assert!(!site.is_known(&with("", "Cookie: silobox-80=goo\r\n")));
        assert!(!site.is_known(&with("", "Cookie: silobox-81=good\r\n")));
        assert!(!site.is_known(&with("", "")));
    }

    #[test]
    fn the_key_is_good_once() {
        let site = Arc::new(Site { port: 0, ..site() });
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let site = Arc::new(Site {
            port,
            target: site.target.clone(),
            cookie: site.cookie.clone(),
            key: Mutex::new(Some("key".into())),
            say: Mutex::new(None),
        });
        let own = site.clone();
        thread::spawn(move || {
            for visitor in listener.incoming().flatten() {
                let _ = own.attend(&visitor);
            }
        });
        let ask = |path: &str, cookie: &str| {
            let mut to = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            let head = format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie}\r\n\r\n"
            );
            to.write_all(head.as_bytes()).unwrap();
            to.shutdown(std::net::Shutdown::Write).unwrap();
            let mut said = String::new();
            to.read_to_string(&mut said).unwrap();
            said
        };
        assert!(ask("/", "").starts_with("HTTP/1.1 403"));
        assert!(ask("/?key=other", "").starts_with("HTTP/1.1 403"));
        let first = ask("/?key=key", "");
        assert!(first.starts_with("HTTP/1.1 303"));
        assert!(first.contains(&format!("silobox-{port}=good; HttpOnly; SameSite=Strict")));
        assert!(ask("/?key=key", "").starts_with("HTTP/1.1 403"));
        let page = ask("/", &format!("silobox-{port}=good"));
        assert!(page.starts_with("HTTP/1.1 200") && page.contains("page.js"));
    }

    #[test]
    fn what_a_page_says_is_looked_at() {
        let said = br#"[["drawn"],["room",800,600],["key","a",true],["key","F5",false],["mouse",3,4,1],["paste","x"]]"#;
        let all = understand(said).unwrap();
        assert_eq!(all.len(), 6);
        assert_eq!(all[2], Said::Bytes(rfb::key(0x61, true)));
        assert_eq!(all[3], Said::Bytes(rfb::key(0xffc2, false)));
        assert_eq!(all[4], Said::Bytes(rfb::mouse((3, 4), 1)));
        for bad in [
            "",
            "{}",
            "[[]]",
            r#"[["mouse",70000,1,1]]"#,
            r#"[["mouse",1,1,256]]"#,
            r#"[["mouse",-1,1,1]]"#,
            r#"[["other"]]"#,
        ] {
            assert_eq!(understand(bad.as_bytes()), None, "{bad}");
        }
        assert_eq!(number("F25"), None);
        assert_eq!(number("Unidentified"), None);
    }
}
