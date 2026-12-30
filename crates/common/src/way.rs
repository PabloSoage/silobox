//! What a container is told about names, and the proxy that it goes out by without knowing it.
//!
//! Nothing here talks to anybody: it says what to answer and what to send, and each engine does it.
//!
//! With a proxy, names are never asked for outside. Each one gets an address of those kept for
//! tests of networks, and when a program goes to it, the proxy is asked for the name.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// The addresses for names, 198.18.0.0/15: no computer of the internet has them.
const FIRST: u32 = 0xc612_0000;
const COUNT: u32 = 1 << 17;
/// The seconds that an answer is good for. Little, as they can be others in the next start.
const LASTS: u32 = 5;
/// The most that a proxy can say before it lets anything through.
const MOST_SAID: usize = 16 << 10;

const HEADER: usize = 12;
const A: u16 = 1;
const AAAA: u16 = 28;
const NOT_THERE: u8 = 3;

/// What is said of a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// In small letters. `*.` at the start is for all that end so, and `*` alone is for all.
    name: String,
    /// None of them: the name does not exist.
    addresses: Vec<IpAddr>,
}

impl Rule {
    /// Reads `NAME=ADDRESS[,ADDRESS...]`, or `NAME=none`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = |why: &str| format!("{text}: {why}; it is NAME=ADDRESS or NAME=none");
        let (name, addresses) = text.split_once('=').ok_or_else(|| bad("there is no ="))?;
        let name = plain(name);
        let rest = name.strip_prefix("*.").unwrap_or(&name);
        if name != "*" && !is_name(rest) {
            return Err(bad("that is not a name"));
        }
        let addresses = match addresses {
            "none" => Vec::new(),
            all => {
                let all = all.split(',').map(str::parse).collect::<Result<_, _>>();
                all.map_err(|_| bad("that is not an address"))?
            }
        };
        Ok(Self { name, addresses })
    }
}

/// Whether `name` is one of those of `pattern`, both in small letters.
fn is_like(pattern: &str, name: &str) -> bool {
    match pattern.strip_prefix('*') {
        // With the dot, so that `*.a.com` is not `ba.com`. Nor is it `a.com`.
        Some(end) => name.len() > end.len() && name.ends_with(end),
        None => pattern == name,
    }
}

fn plain(name: &str) -> String {
    let name = name.trim();
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

fn is_name(name: &str) -> bool {
    let is_part = |part: &str| {
        let is_letter = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        !part.is_empty() && part.len() < 64 && part.bytes().all(is_letter)
    };
    name.len() < 254 && name.split('.').all(is_part)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Http,
    Socks,
}

/// Who all goes out by.
#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    kind: Kind,
    /// Its name or address, without brackets.
    pub host: String,
    /// Where it listens.
    pub port: u16,
    user: Option<(String, String)>,
}

impl std::fmt::Debug for Proxy {
    /// Without the password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?} {}:{}", self.kind, self.host, self.port)
    }
}

impl Proxy {
    /// Reads `http://[USER:PASSWORD@]HOST[:PORT]`, or the same with `socks5://`.
    pub fn parse(text: &str) -> Result<Self, String> {
        // What has a password is not said again.
        let bad =
            |why: &str| format!("the proxy: {why}; it is http://HOST:PORT or socks5://HOST:PORT");
        let (kind, rest) = text
            .split_once("://")
            .ok_or_else(|| bad("there is no ://"))?;
        let (kind, usual) = match kind {
            "http" => (Kind::Http, 8080),
            "socks5" | "socks5h" => (Kind::Socks, 1080),
            _ => return Err(bad("only http and socks5 are known")),
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (user, at) = match rest.rsplit_once('@') {
            Some((user, at)) => {
                let (user, password) = user.split_once(':').unwrap_or((user, ""));
                let read =
                    |text| decoded(text).ok_or_else(|| bad("a % is not followed by its number"));
                (Some((read(user)?, read(password)?)), at)
            }
            None => (None, rest),
        };
        if let Some((name, password)) = &user {
            let is_long = |t: &str| t.is_empty() || t.len() > 255;
            if kind == Kind::Socks && (is_long(name) || is_long(password)) {
                return Err(bad("socks5 needs a user and a password of 1 to 255 bytes"));
            }
        }
        let (host, port) = match at.strip_prefix('[').and_then(|r| r.split_once(']')) {
            Some((host, rest)) => (host, rest.strip_prefix(':')),
            None => match at.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (at, None),
            },
        };
        let port = port.map_or(Ok(usual), str::parse);
        let port = port.map_err(|_| bad("that is not a port"))?;
        if host.parse::<IpAddr>().is_err() && !is_name(host) || port == 0 {
            return Err(bad("that is not a computer"));
        }
        let host = host.to_owned();
        Ok(Self {
            kind,
            host,
            port,
            user,
        })
    }
}

/// A text of an address of the web, without its `%40`.
fn decoded(text: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'%' => {
                let digit = |b: Option<u8>| char::from(b?).to_digit(16);
                (digit(bytes.next())? * 16 + digit(bytes.next())?) as u8
            }
            byte => byte,
        });
    }
    String::from_utf8(out).ok()
}

/// Where somebody goes, as a proxy is asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A name, for the proxy to look for it.
    Name(String, u16),
    /// An address that the program already knew.
    Address(SocketAddr),
}

/// What to do with what goes to an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// As if there was no proxy.
    Direct,
    /// By the proxy, which is asked for this.
    Proxy(Target),
    /// Nowhere: an address of a name that nobody has asked for.
    Closed,
}

/// Who answers for names.
#[derive(Debug, PartialEq, Eq)]
pub enum Said {
    /// This.
    Answer(Vec<u8>),
    /// The server that was asked.
    Ask,
    /// Nobody: it is no question.
    Nothing,
}

/// All that is said to a container.
#[derive(Debug, Default)]
pub struct Way {
    rules: Vec<Rule>,
    proxy: Option<Proxy>,
    /// Names as in rules, addresses and networks, that do not go by the proxy.
    direct: Vec<String>,
    /// The addresses given to names, and the names in the order that they came.
    given: HashMap<String, u32>,
    names: HashMap<u32, String>,
    order: VecDeque<u32>,
    /// The addresses that servers have told of names that do not go by the proxy.
    learned: HashSet<IpAddr>,
}

impl Way {
    /// One with these rules, and what goes `direct` even if there is a proxy.
    pub fn new(rules: Vec<Rule>, proxy: Option<Proxy>, direct: &[String]) -> Self {
        Self {
            rules,
            proxy,
            direct: direct.iter().map(|d| plain(d)).collect(),
            ..Self::default()
        }
    }

    /// Whether it changes anything.
    pub fn is_used(&self) -> bool {
        !self.rules.is_empty() || self.proxy.is_some()
    }

    /// Who all goes out by, if somebody.
    pub fn proxy(&self) -> Option<&Proxy> {
        self.proxy.as_ref()
    }

    /// The address that a name has for the container.
    fn address(&mut self, name: &str) -> Ipv4Addr {
        if let Some(&at) = self.given.get(name) {
            return (FIRST + at).into();
        }
        // The first one ends in 0, which some programs do not take.
        let at = match self.order.len() as u32 + 1 {
            next if next < COUNT - 1 => next,
            // All are taken: the oldest one goes away.
            _ => {
                let at = self.order.pop_front().unwrap_or(1);
                if let Some(old) = self.names.remove(&at) {
                    self.given.remove(&old);
                }
                at
            }
        };
        self.order.push_back(at);
        self.given.insert(name.to_owned(), at);
        self.names.insert(at, name.to_owned());
        (FIRST + at).into()
    }

    /// Answers a question about names, if it is for it to do it.
    pub fn answer(&mut self, question: &[u8]) -> Said {
        let Some((name, kind, end)) = read(question) else {
            // Without a proxy, let the server say what it thinks of it.
            return match self.proxy {
                Some(_) => Said::Nothing,
                None => Said::Ask,
            };
        };
        if let Some(rule) = self.rules.iter().find(|r| is_like(&r.name, &name)) {
            let code = if rule.addresses.is_empty() {
                NOT_THERE
            } else {
                0
            };
            return Said::Answer(write(question, end, kind, code, &rule.addresses));
        }
        if self.proxy.is_none() || self.is_direct(&name) {
            return Said::Ask;
        }
        // An address read backwards, to know its name: nobody knows it.
        if name.ends_with(".arpa") {
            return Said::Answer(write(question, end, kind, NOT_THERE, &[]));
        }
        let address = match kind {
            A => vec![self.address(&name).into()],
            _ => Vec::new(),
        };
        Said::Answer(write(question, end, kind, 0, &address))
    }

    /// Whether the answers of the servers of names matter to it.
    pub fn learns(&self) -> bool {
        self.proxy.is_some() && !self.direct.is_empty()
    }

    /// Takes the answer of a server, to know the addresses of the names that do not go by the proxy.
    pub fn learn(&mut self, answer: &[u8]) {
        /// More than any program uses. A server that says more does not fill the memory.
        const MOST: usize = 1 << 16;
        if !self.learns() {
            return;
        }
        let Some((name, addresses)) = told(answer) else {
            return;
        };
        if self.is_direct(&name) && self.learned.len() < MOST {
            self.learned.extend(addresses);
        }
    }

    fn is_direct(&self, name: &str) -> bool {
        self.direct.iter().any(|d| is_like(d, name))
    }

    /// By where to go to an address.
    pub fn route(&self, to: SocketAddr) -> Route {
        if self.proxy.is_none() {
            return Route::Direct;
        }
        let ip = to.ip().to_canonical();
        if let IpAddr::V4(ip) = ip
            && let Some(at) = u32::from(ip).checked_sub(FIRST)
            && at < COUNT
        {
            return match self.names.get(&at) {
                Some(name) => Route::Proxy(Target::Name(name.clone(), to.port())),
                None => Route::Closed,
            };
        }
        if ip.is_loopback()
            || self.learned.contains(&ip)
            || self.direct.iter().any(|d| is_within(d, ip))
        {
            return Route::Direct;
        }
        Route::Proxy(Target::Address((ip, to.port()).into()))
    }
}

/// Whether an address is `network`, or is in it.
fn is_within(network: &str, ip: IpAddr) -> bool {
    let (base, size) = match network.split_once('/') {
        Some((base, size)) => (base, size.parse().ok()),
        None => (network, Some(128)),
    };
    let (Ok(base), Some(size)) = (base.parse::<IpAddr>(), size) else {
        return false;
    };
    let same = |a: u128, b: u128, bits: u32| {
        let left = bits - size.min(bits);
        a.checked_shr(left).unwrap_or(0) == b.checked_shr(left).unwrap_or(0)
    };
    match (base, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => same(u32::from(a).into(), u32::from(b).into(), 32),
        (IpAddr::V6(a), IpAddr::V6(b)) => same(a.into(), b.into(), 128),
        _ => false,
    }
}

/// The name of a question, what is asked of it, and where the question ends.
fn read(question: &[u8]) -> Option<(String, u16, usize)> {
    let header = question.get(..HEADER)?;
    // An answer, or something else than a question.
    if header[2] & 0xf8 != 0 {
        return None;
    }
    read_name(question)
}

/// The same, also of an answer.
fn read_name(question: &[u8]) -> Option<(String, u16, usize)> {
    if question.get(4..6)? != [0, 1] {
        return None;
    }
    let (mut at, mut name) = (HEADER, String::new());
    loop {
        let size = usize::from(*question.get(at)?);
        at += 1;
        match size {
            0 => break,
            // In a question there is nothing before that it could point to.
            64.. => return None,
            _ => {}
        }
        let part = question.get(at..at + size)?;
        at += size;
        if !name.is_empty() {
            name.push('.');
        }
        // Whatever is not a letter could be a dot, or a line for the proxy.
        if !part.iter().all(|&b| b.is_ascii_graphic() && b != b'.') {
            return None;
        }
        name.push_str(std::str::from_utf8(part).ok()?);
    }
    let rest = question.get(at..at + 4)?;
    let is_internet = rest[2..] == [0, 1];
    (name.len() < 254 && is_internet).then(|| {
        let kind = u16::from_be_bytes([rest[0], rest[1]]);
        (name.to_ascii_lowercase(), kind, at + 4)
    })
}

/// The name that an answer is about, and the addresses in it.
fn told(answer: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    let header = answer.get(..HEADER)?;
    if header[2] & 0x80 == 0 {
        return None;
    }
    let (name, _, mut at) = read_name(answer)?;
    let mut all = Vec::new();
    for _ in 0..u16::from_be_bytes([header[6], header[7]]) {
        // The name, which may end in the place of another.
        loop {
            match *answer.get(at)? {
                0 => break at += 1,
                192.. => break at += 2,
                size => at += 1 + usize::from(size),
            }
        }
        let head = answer.get(at..at + 10)?;
        let size = usize::from(u16::from_be_bytes([head[8], head[9]]));
        let data = answer.get(at + 10..at + 10 + size)?;
        match u16::from_be_bytes([head[0], head[1]]) {
            A => all.extend(<[u8; 4]>::try_from(data).map(IpAddr::from)),
            AAAA => all.extend(<[u8; 16]>::try_from(data).map(IpAddr::from)),
            _ => {}
        }
        at += 10 + size;
    }
    Some((name, all))
}

/// An answer to a question that ends at `end`, with the addresses that are of the kind asked for.
fn write(question: &[u8], end: usize, kind: u16, code: u8, addresses: &[IpAddr]) -> Vec<u8> {
    let mut out = question[..end].to_vec();
    let mut count = 0_u16;
    for address in addresses {
        let bytes = match address {
            IpAddr::V4(ip) if kind == A => ip.octets().to_vec(),
            IpAddr::V6(ip) if kind == AAAA => ip.octets().to_vec(),
            _ => continue,
        };
        count += 1;
        // Of the name that is after the header.
        out.extend([0xc0, HEADER as u8]);
        out.extend(kind.to_be_bytes());
        out.extend([0, 1]);
        out.extend(LASTS.to_be_bytes());
        out.extend((bytes.len() as u16).to_be_bytes());
        out.extend(bytes);
    }
    // An answer, to somebody who may want others to be asked, by one that can.
    out[2] = 0x80 | question[2] & 1;
    out[3] = 0x80 | code;
    out[6..8].copy_from_slice(&count.to_be_bytes());
    out[8..12].fill(0);
    out
}

/// What to do in a talk with a proxy.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Send this, which may be nothing, and wait for more.
    Send(Vec<u8>),
    /// All that comes after this many of the last bytes is of the other end, and all that is sent goes to it.
    Done(usize),
    /// It does not let through.
    Failed(Failure),
}

/// Why a proxy did not let through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Nobody listens there.
    Refused,
    /// There is no way to it, or the proxy does not want.
    Unreachable,
    /// Nobody answered there.
    TimedOut,
    /// What it says is not understood, or it does not know who we are.
    Proxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Waits {
    Method,
    Entry,
    Reply,
    Head,
}

/// What is said to a proxy until it lets through.
#[derive(Debug)]
pub struct Talk {
    waits: Waits,
    said: Vec<u8>,
    user: Option<(String, String)>,
    target: Target,
}

impl Talk {
    /// Starts one, with the first thing to send.
    pub fn new(proxy: &Proxy, target: Target) -> (Self, Vec<u8>) {
        let (waits, first) = match proxy.kind {
            Kind::Http => (Waits::Head, connect_text(proxy, &target).into_bytes()),
            Kind::Socks if proxy.user.is_some() => (Waits::Method, vec![5, 2, 0, 2]),
            Kind::Socks => (Waits::Method, vec![5, 1, 0]),
        };
        let talk = Self {
            waits,
            said: Vec::new(),
            user: proxy.user.clone(),
            target,
        };
        (talk, first)
    }

    /// Takes what the proxy has said.
    pub fn hear(&mut self, bytes: &[u8]) -> Step {
        let before = self.said.len();
        self.said.extend(bytes);
        // How much of what has come now has been used.
        let used = |end: usize| Step::Done(end.saturating_sub(before));
        let more = || Step::Send(Vec::new());
        let said = &self.said[..];
        match self.waits {
            Waits::Head => match said.windows(4).position(|w| w == b"\r\n\r\n") {
                Some(end) => match status(said) {
                    Some(200..=299) => used(end + 4),
                    Some(504) => Step::Failed(Failure::TimedOut),
                    Some(403 | 502 | 503) => Step::Failed(Failure::Unreachable),
                    _ => Step::Failed(Failure::Proxy),
                },
                None if said.len() > MOST_SAID => Step::Failed(Failure::Proxy),
                None => more(),
            },
            Waits::Method => match (said, &self.user) {
                ([] | [5], _) => more(),
                ([5, 0], _) => self.ask(),
                ([5, 2], Some((user, password))) => {
                    let mut out = vec![1];
                    for text in [user, password] {
                        out.push(text.len() as u8);
                        out.extend(text.as_bytes());
                    }
                    self.waits = Waits::Entry;
                    self.said.clear();
                    Step::Send(out)
                }
                _ => Step::Failed(Failure::Proxy),
            },
            Waits::Entry => match said {
                [] | [_] => more(),
                [_, 0] => self.ask(),
                _ => Step::Failed(Failure::Proxy),
            },
            Waits::Reply => {
                match said {
                    [] | [5] | [5, 0] => return more(),
                    [5, 0, ..] => {}
                    [5, 3 | 4, ..] => return Step::Failed(Failure::Unreachable),
                    [5, 5, ..] => return Step::Failed(Failure::Refused),
                    [5, 6, ..] => return Step::Failed(Failure::TimedOut),
                    [5, 2, ..] => return Step::Failed(Failure::Unreachable),
                    _ => return Step::Failed(Failure::Proxy),
                }
                // Where it goes out from, which nobody asked for.
                let size = match said.get(3..5) {
                    None => return more(),
                    Some([1, _]) => 4,
                    Some([4, _]) => 16,
                    Some([3, size]) => 1 + usize::from(*size),
                    Some(_) => return Step::Failed(Failure::Proxy),
                };
                let end = 4 + size + 2;
                if said.len() < end { more() } else { used(end) }
            }
        }
    }

    fn ask(&mut self) -> Step {
        let mut out = vec![5, 1, 0];
        let port = match &self.target {
            Target::Name(name, port) => {
                out.extend([3, name.len() as u8]);
                out.extend(name.as_bytes());
                *port
            }
            Target::Address(at) => {
                match at.ip() {
                    IpAddr::V4(ip) => {
                        out.push(1);
                        out.extend(ip.octets());
                    }
                    IpAddr::V6(ip) => {
                        out.push(4);
                        out.extend(ip.octets());
                    }
                }
                at.port()
            }
        };
        out.extend(port.to_be_bytes());
        self.waits = Waits::Reply;
        self.said.clear();
        Step::Send(out)
    }
}

/// The number that a server of the web answers with.
fn status(head: &[u8]) -> Option<u16> {
    let line = head.split(|&b| b == b'\r').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let mut parts = line.split(' ');
    parts.next()?.strip_prefix("HTTP/1.")?;
    parts.next()?.parse().ok()
}

fn connect_text(proxy: &Proxy, target: &Target) -> String {
    let to = match target {
        Target::Name(name, port) => format!("{name}:{port}"),
        Target::Address(at) => at.to_string(),
    };
    let user = proxy.user.as_ref().map(|(user, password)| {
        let both = base64(format!("{user}:{password}").as_bytes());
        format!("Proxy-Authorization: Basic {both}\r\n")
    });
    let user = user.unwrap_or_default();
    format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n{user}\r\n")
}

fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for part in bytes.chunks(3) {
        let byte = |i: usize| u32::from(part.get(i).copied().unwrap_or(0));
        let all = byte(0) << 16 | byte(1) << 8 | byte(2);
        for i in 0..4 {
            out.push(match i <= part.len() {
                true => LETTERS[(all >> (18 - 6 * i)) as usize & 63].into(),
                false => '=',
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question(name: &str, kind: u16) -> Vec<u8> {
        let mut out = vec![7, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for part in name.split('.') {
            out.push(part.len() as u8);
            out.extend(part.as_bytes());
        }
        out.push(0);
        out.extend(kind.to_be_bytes());
        out.extend([0, 1]);
        out
    }

    /// The code and the bytes of each address of an answer.
    fn told(way: &mut Way, name: &str, kind: u16) -> Option<(u8, Vec<u8>)> {
        let asked = question(name, kind);
        let Said::Answer(said) = way.answer(&asked) else {
            return None;
        };
        assert_eq!(said[..2], asked[..2]);
        assert_eq!(said[HEADER..asked.len()], asked[HEADER..]);
        Some((said[3] & 15, said[asked.len()..].to_vec()))
    }

    fn way(rules: &[&str], proxy: Option<&str>, direct: &[&str]) -> Way {
        let rules = rules.iter().map(|r| Rule::parse(r).unwrap()).collect();
        let direct: Vec<_> = direct.iter().map(ToString::to_string).collect();
        Way::new(rules, proxy.map(|p| Proxy::parse(p).unwrap()), &direct)
    }

    #[test]
    fn rules_say_what_a_name_is() {
        let mut way = way(&["*.A.com=10.0.0.5,::1", "x.b.com.=none"], None, &[]);
        let (code, four) = told(&mut way, "one.a.COM", A).unwrap();
        assert_eq!((code, four.len()), (0, 16));
        assert_eq!(four[12..], [10, 0, 0, 5]);
        assert_eq!(told(&mut way, "one.a.com", AAAA).unwrap().1.len(), 28);
        // It exists, without what is asked for.
        assert_eq!(told(&mut way, "one.a.com", 16), Some((0, vec![])));
        assert_eq!(told(&mut way, "x.b.com", A), Some((NOT_THERE, vec![])));
        for other in ["a.com", "ba.com", "b.com"] {
            assert_eq!(told(&mut way, other, A), None);
        }
    }

    #[test]
    fn what_is_not_a_rule_is_refused() {
        for bad in [
            "a.com",
            "=1.1.1.1",
            "a..b=1.1.1.1",
            "a.com=",
            "a.com=x",
            "a*.b=none",
        ] {
            assert!(Rule::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_name_comes_back_from_its_address() {
        let mut way = way(&[], Some("socks5://p:1"), &["*.near.com", "10.0.0.0/8"]);
        let first = told(&mut way, "a.com", A).unwrap().1;
        assert_eq!(first[12..], [198, 18, 0, 1]);
        assert_eq!(told(&mut way, "a.com", A).unwrap().1, first);
        assert_eq!(told(&mut way, "b.com", A).unwrap().1[12..], [198, 18, 0, 2]);
        assert_eq!(told(&mut way, "a.com", AAAA), Some((0, vec![])));
        assert_eq!(told(&mut way, "x.near.com", A), None);
        let route = |to: &str| way.route(to.parse().unwrap());
        assert_eq!(
            route("198.18.0.2:443"),
            Route::Proxy(Target::Name("b.com".into(), 443))
        );
        assert_eq!(route("198.18.0.3:443"), Route::Closed);
        assert_eq!(route("[::ffff:10.1.2.3]:80"), Route::Direct);
        let out = "1.1.1.1:53";
        assert_eq!(
            route(out),
            Route::Proxy(Target::Address(out.parse().unwrap()))
        );
    }

    #[test]
    fn what_a_server_says_of_a_direct_name_is_direct() {
        let mut way = way(&[], Some("http://p"), &["*.near.com"]);
        for (name, is_direct) in [("a.near.com", true), ("far.com", false)] {
            let asked = question(name, A);
            let last = 1 + u8::from(is_direct);
            let ip = IpAddr::from([9, 9, 9, last]);
            let answer = write(&asked, asked.len(), A, 0, &[ip]);
            for size in 0..answer.len() {
                way.learn(&answer[..size]);
            }
            assert_ne!(way.route((ip, 1).into()), Route::Direct);
            way.learn(&answer);
            assert_eq!(way.route((ip, 1).into()) == Route::Direct, is_direct);
        }
    }

    #[test]
    fn addresses_are_used_again_from_the_oldest() {
        let mut way = way(&[], Some("http://p"), &[]);
        let all: Vec<_> = (0..COUNT).map(|i| way.address(&format!("n{i}"))).collect();
        assert_eq!(all[0], all[COUNT as usize - 2]);
        let last = SocketAddr::from((all[0], 1));
        let name = format!("n{}", COUNT - 2);
        assert_eq!(way.route(last), Route::Proxy(Target::Name(name, 1)));
        assert_eq!(way.names.len(), way.given.len());
    }

    #[test]
    fn what_is_no_question_does_not_end_it() {
        let mut way = way(&["*=none"], Some("http://p"), &[]);
        let good = question("a.com", A);
        for size in 0..good.len() {
            assert_eq!(way.answer(&good[..size]), Said::Nothing);
        }
        // A name that points to itself, and one with a line inside.
        let mut round = good.clone();
        round[HEADER] = 0xc0;
        assert_eq!(way.answer(&round), Said::Nothing);
        assert_eq!(way.answer(&question("a\r\nb", A)), Said::Nothing);
    }

    #[test]
    fn a_proxy_of_the_web() {
        let proxy = Proxy::parse("http://me:a%40b@proxy.com:3128/").unwrap();
        assert_eq!((proxy.host.as_str(), proxy.port), ("proxy.com", 3128));
        let (mut talk, first) = Talk::new(&proxy, Target::Name("a.com".into(), 443));
        let first = String::from_utf8(first).unwrap();
        assert!(first.starts_with("CONNECT a.com:443 HTTP/1.1\r\n"));
        assert!(first.contains("Basic bWU6YUBi\r\n\r\n"), "{first}");
        assert_eq!(talk.hear(b"HTTP/1.1 200 OK\r\n\r"), Step::Send(vec![]));
        assert_eq!(talk.hear(b"\nhello"), Step::Done(1));
        let (mut talk, _) = Talk::new(&proxy, Target::Name("a.com".into(), 443));
        let no = talk.hear(b"HTTP/1.1 407 Who\r\n\r\n");
        assert_eq!(no, Step::Failed(Failure::Proxy));
        assert!(!format!("{proxy:?}").contains("a@b"));
    }

    #[test]
    fn a_proxy_of_socks() {
        let proxy = Proxy::parse("socks5://u:p@[::1]").unwrap();
        assert_eq!((proxy.host.as_str(), proxy.port), ("::1", 1080));
        let (mut talk, first) = Talk::new(&proxy, Target::Name("a.b".into(), 80));
        assert_eq!(first, [5, 2, 0, 2]);
        assert_eq!(talk.hear(&[5]), Step::Send(vec![]));
        assert_eq!(talk.hear(&[2]), Step::Send(vec![1, 1, b'u', 1, b'p']));
        let ask = vec![5, 1, 0, 3, 3, b'a', b'.', b'b', 0, 80];
        assert_eq!(talk.hear(&[1, 0]), Step::Send(ask));
        assert_eq!(talk.hear(&[5, 0, 0, 1, 1, 1]), Step::Send(vec![]));
        assert_eq!(talk.hear(&[1, 1, 0, 9, b'x']), Step::Done(4));
        let proxy = Proxy::parse("socks5://p").unwrap();
        let (mut talk, _) = Talk::new(&proxy, Target::Address(([1, 1, 1, 1], 1).into()));
        talk.hear(&[5, 0]);
        assert_eq!(talk.hear(&[5, 5]), Step::Failed(Failure::Refused));
    }

    #[test]
    fn what_is_not_a_proxy_is_refused() {
        for bad in [
            "p:1",
            "https://p",
            "http://",
            "http://p:0",
            "http://p:x",
            "socks5://u@p",
        ] {
            assert!(Proxy::parse(bad).is_err(), "{bad}");
        }
    }
}
