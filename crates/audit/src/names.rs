//! What the first bytes of a connection say of whom it is with, and the questions for names.

use std::net::IpAddr;

/// A name that is asked for, and the addresses of the answer.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Asked {
    pub name: String,
    pub kind: u16,
    pub is_answer: bool,
    pub addresses: Vec<IpAddr>,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, size: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(size)?;
        self.0 = rest;
        Some(part)
    }

    /// A number of so many bytes.
    fn number(&mut self, size: usize) -> Option<usize> {
        let part = self.take(size)?;
        Some(part.iter().fold(0, |all, &b| all << 8 | usize::from(b)))
    }

    /// What has its size before.
    fn part(&mut self, size: usize) -> Option<Self> {
        let size = self.number(size)?;
        self.take(size).map(Self)
    }
}

/// Reads a name of a message, and says where it ends.
fn name(message: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut end = None;
    // Each jump goes back in a right one. A wrong one could go round for ever.
    for _ in 0..128 {
        let size = usize::from(*message.get(at)?);
        match size {
            0 => return Some((out, end.unwrap_or(at + 1))),
            1..64 => {
                let label = message.get(at + 1..at + 1 + size)?;
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(&String::from_utf8_lossy(label));
                at += 1 + size;
            }
            0xc0.. => {
                end = end.or(Some(at + 2));
                at = (size & 0x3f) << 8 | usize::from(*message.get(at + 1)?);
            }
            _ => return None,
        }
        if out.len() > 255 {
            return None;
        }
    }
    None
}

/// Reads a message of DNS.
pub fn question(message: &[u8]) -> Option<Asked> {
    let head: &[u8; 12] = message.first_chunk()?;
    let count = |at: usize| usize::from(u16::from_be_bytes([head[at], head[at + 1]]));
    if count(4) != 1 {
        return None;
    }
    let (asked, mut at) = name(message, 12)?;
    let number = |at: usize| {
        Some(u16::from_be_bytes([
            *message.get(at)?,
            *message.get(at + 1)?,
        ]))
    };
    let mut out = Asked {
        name: asked,
        kind: number(at)?,
        is_answer: head[2] & 0x80 != 0,
        addresses: Vec::new(),
    };
    at += 4;
    for _ in 0..count(6).min(256) {
        let Some((_, next)) = name(message, at) else {
            break;
        };
        let (Some(kind), Some(size)) = (number(next), number(next + 8)) else {
            break;
        };
        at = next + 10 + usize::from(size);
        let Some(data) = message.get(next + 10..at) else {
            break;
        };
        let found = match kind {
            1 => <[u8; 4]>::try_from(data).ok().map(IpAddr::from),
            28 => <[u8; 16]>::try_from(data).ok().map(IpAddr::from),
            _ => None,
        };
        out.addresses.extend(found);
    }
    Some(out)
}

/// The name that a message asks for, if it is a question.
pub fn name_asked(message: &[u8]) -> Option<String> {
    let asked = question(message)?;
    (!asked.is_answer).then_some(asked.name)
}

/// The name and the kind that an answer is for, and the addresses that it has.
pub fn answered(message: &[u8]) -> Option<(String, u16, Vec<IpAddr>)> {
    let said = question(message)?;
    said.is_answer
        .then_some((said.name, said.kind, said.addresses))
}

/// What a kind of question is called.
pub fn kind(number: u16) -> String {
    match number {
        1 => "A".into(),
        5 => "CNAME".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        65 => "HTTPS".into(),
        other => format!("type {other}"),
    }
}

/// What the first bytes that a program sends in a connection say.
#[derive(Debug, PartialEq, Eq)]
pub enum Hello {
    /// It is encrypted, and it says to whom, if it does.
    Tls(Option<String>),
    /// It is of the web and not encrypted: what it asks, and to whom.
    Web(String, String),
    /// There are not enough yet.
    More,
    /// Anything else.
    Other,
}

pub fn hello(bytes: &[u8]) -> Hello {
    if bytes.is_empty() {
        return Hello::More;
    }
    if bytes[0] == 22 {
        return tls(bytes);
    }
    let methods = [
        "GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "PATCH ", "OPTIONS ", "CONNECT ",
    ];
    let starts = |m: &str| {
        let size = m.len().min(bytes.len());
        m.as_bytes()[..size] == bytes[..size]
    };
    if !methods.into_iter().any(starts) {
        return Hello::Other;
    }
    let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Hello::More;
    };
    let text = String::from_utf8_lossy(&bytes[..end]);
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    let first = first.rsplit_once(" HTTP/").map_or(first, |f| f.0);
    let host = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("host"));
    let host = host.map_or("", |(_, host)| host.trim());
    Hello::Web(first.to_owned(), host.to_owned())
}

/// Reads the first message of who begins a connection with TLS.
fn tls(bytes: &[u8]) -> Hello {
    // It may come in several pieces, each with its head.
    let mut message = Vec::new();
    let mut rest = Reader(bytes);
    let whole = loop {
        if let Some(size) = message.get(1..4) {
            let size = Reader(size).number(3).unwrap_or(0);
            if message[0] != 1 {
                return Hello::Tls(None);
            }
            if message.len() >= size + 4 {
                break &message[4..size + 4];
            }
        }
        match rest.take(3) {
            Some([22, 3, _]) => {}
            Some(_) => {
                return if message.is_empty() {
                    Hello::Other
                } else {
                    Hello::Tls(None)
                };
            }
            None => return Hello::More,
        }
        let Some(part) = rest.part(2) else {
            return Hello::More;
        };
        message.extend(part.0);
    };
    Hello::Tls(server_name(whole))
}

fn server_name(hello: &[u8]) -> Option<String> {
    let mut rest = Reader(hello);
    rest.take(34)?;
    rest.part(1)?;
    rest.part(2)?;
    rest.part(1)?;
    let mut extensions = rest.part(2)?;
    while let Some(kind) = extensions.number(2) {
        let mut one = extensions.part(2)?;
        if kind == 0 {
            let mut names = one.part(2)?;
            names.take(1)?;
            return Some(String::from_utf8_lossy(names.part(2)?.0).into_owned());
        }
    }
    None
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// The first message of a connection with TLS to a name.
    pub fn hello_to(name: &str) -> Vec<u8> {
        let sized = |body: &[u8]| [&(body.len() as u16).to_be_bytes(), body].concat();
        let names = sized(&[&[0], &sized(name.as_bytes())[..]].concat());
        let extension = [&[0, 0], &sized(&names)[..]].concat();
        let mut body = vec![3; 34];
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        // Another one goes first.
        body.extend(sized(&[&[0, 23, 0, 0], &extension[..]].concat()));
        let size = body.len() as u32;
        let message = [&[1], &size.to_be_bytes()[1..], &body].concat();
        [&[22, 3, 1], &sized(&message)[..]].concat()
    }

    pub fn dns(name: &str, answer: Option<[u8; 4]>) -> Vec<u8> {
        let mut out = vec![
            1,
            2,
            if answer.is_some() { 0x81 } else { 1 },
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        out[7] = u8::from(answer.is_some());
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend(label.bytes());
        }
        out.extend([0, 0, 1, 0, 1]);
        if let Some(ip) = answer {
            out.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4]);
            out.extend(ip);
        }
        out
    }

    #[test]
    fn tls_says_to_whom() {
        let whole = hello_to("example.org");
        assert_eq!(hello(&whole), Hello::Tls(Some("example.org".into())));
        for size in 0..whole.len() {
            assert_eq!(hello(&whole[..size]), Hello::More, "{size}");
        }
        assert_eq!(hello(&[22, 3, 1, 0, 4, 2, 0, 0, 0]), Hello::Tls(None));
    }

    #[test]
    fn the_web_says_what() {
        let asks = b"POST /a?b HTTP/1.1\r\nX: 1\r\nhost: example.org\r\n\r\nbody";
        let web = Hello::Web("POST /a?b".into(), "example.org".into());
        assert_eq!(hello(asks), web);
        assert_eq!(hello(b"PO"), Hello::More);
        assert_eq!(hello(b"SSH-2.0-x"), Hello::Other);
    }

    #[test]
    fn names_are_read() {
        let asked = question(&dns("www.example.org", None)).unwrap();
        assert_eq!(
            (asked.name.as_str(), asked.is_answer),
            ("www.example.org", false)
        );
        let whole = dns("a.org", Some([1, 2, 3, 4]));
        let answer = question(&whole).unwrap();
        assert_eq!(answer.addresses, ["1.2.3.4".parse::<IpAddr>().unwrap()]);
        for size in 0..whole.len() {
            let _ = question(&whole[..size]);
        }
        // One that goes round.
        assert_eq!(
            question(&[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1]),
            None
        );
    }

    #[test]
    fn nothing_breaks_with_noise() {
        let noise = crate::tests::noise(60_000);
        for start in 0..20_000 {
            let mut part = noise[start..start + 200].to_vec();
            let _ = (question(&part), hello(&part));
            part[..6].copy_from_slice(&[22, 3, 1, 0, 190, 1]);
            let _ = hello(&part);
            part[4..6].copy_from_slice(&[0, 1]);
            let _ = question(&part);
        }
    }
}
