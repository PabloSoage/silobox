//! What a program says when it can be read before it is encrypted: HTTP, of its two versions.

use std::collections::VecDeque;

/// How many bits each byte has in the code of Huffman of HTTP/2, and the end (RFC 7541, appendix B). Those with
/// the same go in order.
const BITS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

/// The names and values that all know (RFC 7541, appendix A).
const KNOWN: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// The most that is remembered of what a side said, as both agree.
const TABLE: usize = 64 << 10;
/// The largest thing that is waited for.
const LARGEST: usize = 1 << 20;

fn huffman(bytes: &[u8]) -> Option<Vec<u8>> {
    // How many there are of each size, and all in order.
    let mut counts = [0_u32; 31];
    BITS.iter().for_each(|&b| counts[usize::from(b)] += 1);
    let mut order: Vec<u16> = (0..257).collect();
    order.sort_by_key(|&s| BITS[usize::from(s)]);
    let mut out = Vec::new();
    let (mut code, mut first, mut before, mut size) = (0_u32, 0_u32, 0_u32, 0_usize);
    for bit in bytes
        .iter()
        .flat_map(|b| (0..8).rev().map(move |i| b >> i & 1))
    {
        code = code << 1 | u32::from(bit);
        first = (first + counts[size]) << 1;
        before += counts[size];
        size += 1;
        let far = code - first;
        if far < counts[size] {
            let symbol = order[(before + far) as usize];
            out.push(u8::try_from(symbol).ok()?);
            (code, first, before, size) = (0, 0, 0, 0);
        } else if size == 30 {
            return None;
        }
    }
    // Only ones are left, and not a whole byte.
    (size < 8 && code + 1 == 1 << size).then_some(out)
}

/// The names and values that a side sends, which are told by what it said before.
#[derive(Default)]
struct Names {
    all: VecDeque<(String, String)>,
    size: usize,
}

fn number(rest: &mut &[u8], bits: u32) -> Option<usize> {
    let (&first, more) = rest.split_first()?;
    *rest = more;
    let most = (1 << bits) - 1;
    let mut value = usize::from(first) & most;
    if value < most {
        return Some(value);
    }
    for i in 0..4 {
        let (&byte, more) = rest.split_first()?;
        *rest = more;
        value += (usize::from(byte) & 127) << (7 * i);
        if byte < 128 {
            return Some(value);
        }
    }
    None
}

fn text(rest: &mut &[u8]) -> Option<String> {
    let is_short = rest.first()? & 128 != 0;
    let size = number(rest, 7)?;
    let (bytes, more) = rest.split_at_checked(size)?;
    *rest = more;
    let bytes = if is_short {
        huffman(bytes)?
    } else {
        bytes.to_vec()
    };
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

impl Names {
    fn get(&self, at: usize) -> Option<(String, String)> {
        let own = |(a, b): &(&str, &str)| ((*a).to_owned(), (*b).to_owned());
        let at = at.checked_sub(1)?;
        KNOWN
            .get(at)
            .map(own)
            .or_else(|| self.all.get(at - KNOWN.len()).cloned())
    }

    fn shrink(&mut self, most: usize) {
        while self.size > most
            && let Some((name, value)) = self.all.pop_back()
        {
            self.size -= name.len() + value.len() + 32;
        }
    }

    fn read(&mut self, mut rest: &[u8]) -> Option<Vec<(String, String)>> {
        let mut out = Vec::new();
        while let Some(&first) = rest.first() {
            if first & 128 != 0 {
                out.push(self.get(number(&mut rest, 7)?)?);
                continue;
            }
            if first >> 5 == 1 {
                let most = number(&mut rest, 5)?;
                self.shrink(most);
                continue;
            }
            let is_kept = first >> 6 == 1;
            let at = number(&mut rest, if is_kept { 6 } else { 4 })?;
            let name = if at == 0 {
                text(&mut rest)?
            } else {
                self.get(at)?.0
            };
            let one = (name, text(&mut rest)?);
            if is_kept {
                self.size += one.0.len() + one.1.len() + 32;
                self.all.push_front(one.clone());
                self.shrink(TABLE);
            }
            out.push(one);
        }
        Some(out)
    }
}

/// What a side of a conversation says.
#[derive(Default)]
pub struct Side {
    kind: Option<Kind>,
    waiting: Vec<u8>,
    names: Names,
    /// The headers of HTTP/2 that come in several parts.
    parts: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Web,
    Web2,
    Other,
}

impl Side {
    /// Takes what comes, and gives what is asked for in it: the method with the path, and to whom.
    pub fn take(&mut self, bytes: &[u8]) -> Vec<(String, String)> {
        const START: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let kind = *self.kind.get_or_insert_with(|| {
            if bytes.starts_with(START) {
                Kind::Web2
            } else if matches!(
                super::names::hello(bytes),
                super::names::Hello::Web(..) | super::names::Hello::More
            ) {
                Kind::Web
            } else {
                Kind::Other
            }
        });
        match kind {
            Kind::Other => Vec::new(),
            // Each thing that is asked starts a new piece, and most of them are in one.
            Kind::Web => match super::names::hello(bytes) {
                super::names::Hello::Web(asks, host) => vec![(asks, host)],
                _ => Vec::new(),
            },
            Kind::Web2 => {
                self.waiting.extend(bytes);
                if self.waiting.starts_with(START) {
                    self.waiting.drain(..START.len());
                }
                self.frames()
            }
        }
    }

    fn frames(&mut self) -> Vec<(String, String)> {
        const HEADERS: u8 = 1;
        const MORE: u8 = 9;
        const IS_ALL: u8 = 4;
        const HAS_FILLING: u8 = 8;
        const HAS_ORDER: u8 = 32;
        let mut out = Vec::new();
        while let Some(head) = self.waiting.first_chunk::<9>().copied() {
            let size = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            if size > LARGEST {
                self.kind = Some(Kind::Other);
                break;
            }
            let Some(inside) = self.waiting.get(9..9 + size) else {
                break;
            };
            let (kind, flags) = (head[3], head[4]);
            if matches!(kind, HEADERS | MORE) {
                let mut rest = inside;
                if kind == HEADERS {
                    self.parts.clear();
                    let filling = if flags & HAS_FILLING != 0 {
                        let filling = rest.first().map_or(0, |b| usize::from(*b));
                        rest = rest.get(1..).unwrap_or_default();
                        filling
                    } else {
                        0
                    };
                    let start = if flags & HAS_ORDER != 0 { 5 } else { 0 };
                    let end = rest.len().saturating_sub(filling);
                    rest = rest.get(start..end).unwrap_or_default();
                }
                if self.parts.len() + rest.len() < LARGEST {
                    self.parts.extend(rest);
                }
                if flags & IS_ALL != 0 {
                    let Some(all) = self.names.read(&std::mem::take(&mut self.parts)) else {
                        // What comes later would be read wrong.
                        self.kind = Some(Kind::Other);
                        break;
                    };
                    let get = |name: &str| {
                        let found = all.iter().find(|(n, _)| n == name);
                        found.map_or("", |(_, value)| value.as_str())
                    };
                    let method = get(":method");
                    if !method.is_empty() {
                        out.push((
                            format!("{method} {}", get(":path")),
                            get(":authority").into(),
                        ));
                    }
                }
            }
            self.waiting.drain(..9 + size);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let text: String = text.split_whitespace().collect();
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn the_examples_of_the_standard_are_read() {
        // RFC 7541, C.4.
        let mut names = Names::default();
        let all = names
            .read(&hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"))
            .unwrap();
        assert_eq!(all[0], (":method".into(), "GET".into()));
        assert_eq!(all[3], (":authority".into(), "www.example.com".into()));
        let all = names.read(&hex("8286 84be 5886 a8eb 1064 9cbf")).unwrap();
        assert_eq!(all[3].1, "www.example.com");
        assert_eq!(all[4], ("cache-control".into(), "no-cache".into()));
        let more = hex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf");
        let all = names.read(&more).unwrap();
        assert_eq!(all[4], ("custom-key".into(), "custom-value".into()));
        assert_eq!(names.size, 164);
    }

    #[test]
    fn both_versions_are_understood() {
        let mut side = Side::default();
        let first = side.take(b"POST /tell HTTP/1.1\r\nHost: a.example\r\n\r\nall");
        assert_eq!(first, [("POST /tell".into(), "a.example".into())]);
        assert!(side.take(b"more of it").is_empty());
        let headers = hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff");
        let mut all = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        all.extend([0, 0, 0, 4, 0, 0, 0, 0, 0]);
        all.extend([0, 0, headers.len() as u8, 1, 4, 0, 0, 0, 1]);
        all.extend(headers);
        let mut side = Side::default();
        let (a, b) = all.split_at(40);
        assert!(side.take(a).is_empty());
        assert_eq!(side.take(b), [("GET /".into(), "www.example.com".into())]);
    }

    #[test]
    fn nothing_that_comes_breaks_it() {
        let noise = crate::tests::noise(200_000);
        for part in noise.chunks(97) {
            let _ = Names::default().read(part);
            let _ = huffman(part);
            let mut side = Side {
                kind: Some(Kind::Web2),
                ..Side::default()
            };
            let mut frame = vec![0, 0, 80, 1, part[0]];
            frame.extend([0; 4]);
            frame.extend(part);
            side.take(&frame);
        }
    }
}
