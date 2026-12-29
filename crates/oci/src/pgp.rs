//! Signatures of OpenPGP over a text, as [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580) says, for the
//! images of Apptainer. Only what those have: keys and signatures of the version 4, made by the main key, and
//! with what is still good today. What is not understood is not a good signature.

use aws_lc_rs::digest;
use aws_lc_rs::rsa::PublicKeyComponents;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ECDSA_P521_SHA512_FIXED, ED25519,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512,
    UnparsedPublicKey, VerificationAlgorithm,
};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;

const KEY: &str = "PUBLIC KEY BLOCK";
const SIGNATURE: &str = "SIGNATURE";
const TEXT: &str = "-----BEGIN PGP SIGNED MESSAGE-----";

/// The numbers of what a packet is.
const IS_SIGNATURE: u8 = 2;
const IS_KEY: u8 = 6;

/// The main key of somebody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    made: Made,
    created: u64,
    /// When it stops being good, if it does.
    ends: Option<u64>,
    print: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Made {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// The size of its numbers, and its point.
    Curve(usize, Vec<u8>),
    Ed25519(Vec<u8>),
}

/// Reads from the start of some bytes.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (now, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(now)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn number(&mut self, size: usize) -> Option<usize> {
        let bytes = self.take(size)?;
        Some(bytes.iter().fold(0, |n, b| n << 8 | usize::from(*b)))
    }

    /// A large number, that says before how many bits it has.
    fn large(&mut self) -> Option<&'a [u8]> {
        let bits = self.number(2)?;
        let bytes = self.take(bits.div_ceil(8))?;
        let zeros = bytes.iter().take_while(|b| **b == 0).count();
        Some(&bytes[zeros..])
    }

    /// The next packet: what it is, and what it has.
    fn packet(&mut self) -> Option<(u8, &'a [u8])> {
        let first = self.byte()?;
        let (kind, size) = match first >> 6 {
            2 => (
                first >> 2 & 15,
                self.number([1, 2, 4].get(usize::from(first & 3)).copied()?)?,
            ),
            3 => (first & 63, self.size(224)?),
            _ => return None,
        };
        Some((kind, self.take(size)?))
    }

    /// A size as the new ones are. From `parts` on it is something else, but in the lists of a signature.
    fn size(&mut self, parts: u8) -> Option<usize> {
        match self.byte()? {
            n @ ..192 => Some(n.into()),
            255 => self.number(4),
            n if n < parts => Some(((usize::from(n) - 192) << 8) + usize::from(self.byte()?) + 192),
            _ => None,
        }
    }
}

/// The bytes in the first block of a kind, and the text that follows it.
fn block<'a>(text: &'a str, kind: &str) -> Option<(Vec<u8>, &'a str)> {
    let (_, rest) = text.split_once(&format!("-----BEGIN PGP {kind}-----"))?;
    let (body, rest) = rest.split_once(&format!("-----END PGP {kind}-----"))?;
    let mut lines = body.lines().map(str::trim).skip(1);
    // Up to an empty line there is only talk.
    lines.by_ref().find(|l| l.is_empty())?;
    // And the last one, a sum that finds mistakes and no lies.
    let body: String = lines.take_while(|l| !l.starts_with('=')).collect();
    Some((BASE64_STANDARD.decode(body).ok()?, rest))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Whether a text looks like one of these keys.
pub fn is_key(text: &str) -> bool {
    text.contains(&format!("-----BEGIN PGP {KEY}-----"))
}

impl Key {
    /// Reads what `gpg --armor --export` and `apptainer key export` write.
    pub fn read(text: &str) -> Result<Self, &'static str> {
        const BROKEN: &str = "it is not a whole key of OpenPGP";
        if text.contains("PRIVATE KEY BLOCK") {
            return Err("it is the private key: the public one is wanted");
        }
        let (bytes, rest) = block(text, KEY).ok_or(BROKEN)?;
        if is_key(rest) {
            return Err("it has more than one key");
        }
        let mut bytes = Bytes(&bytes);
        let (kind, first) = bytes.packet().ok_or(BROKEN)?;
        if kind != IS_KEY {
            return Err(BROKEN);
        }
        let mut key = Self::main(first).ok_or("only RSA, ECDSA and Ed25519 are known")?;
        let mut newest = 0;
        while !bytes.0.is_empty() {
            let (kind, body) = bytes.packet().ok_or(BROKEN)?;
            match kind {
                IS_KEY => return Err("it has more than one key"),
                IS_SIGNATURE => {
                    let Some(signature) = Signature::read(body) else {
                        continue;
                    };
                    match signature.kind {
                        0x20 => {
                            return Err("whoever made it says that it is not to be used any more");
                        }
                        // What it says of itself. The last one is what holds.
                        0x10..=0x13 | 0x1f if signature.created >= newest => {
                            newest = signature.created;
                            let life = signature.key_life.filter(|n| *n != 0);
                            key.ends = life.map(|n| key.created + n);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        Ok(key)
    }

    fn main(body: &[u8]) -> Option<Self> {
        let mut bytes = Bytes(body);
        if bytes.byte()? != 4 {
            return None;
        }
        let created = bytes.number(4)? as u64;
        let made = match bytes.byte()? {
            1 | 3 => Made::Rsa {
                n: bytes.large()?.into(),
                e: bytes.large()?.into(),
            },
            kind @ (19 | 22) => {
                let size = bytes.byte()?.into();
                let curve = bytes.take(size)?;
                let point = bytes.large()?;
                match (kind, curve) {
                    (19, [0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]) => Made::Curve(32, point.into()),
                    (19, [0x2b, 0x81, 4, 0, 0x22]) => Made::Curve(48, point.into()),
                    (19, [0x2b, 0x81, 4, 0, 0x23]) => Made::Curve(66, point.into()),
                    (22, [0x2b, 6, 1, 4, 1, 0xda, 0x47, 0x0f, 1]) => {
                        Made::Ed25519(point.strip_prefix(&[0x40])?.into())
                    }
                    _ => return None,
                }
            }
            27 => Made::Ed25519(bytes.take(32)?.into()),
            _ => return None,
        };
        let mut whole = vec![0x99];
        whole.extend(u16::try_from(body.len()).ok()?.to_be_bytes());
        whole.extend(body);
        let print = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &whole);
        Some(Self {
            made,
            created,
            ends: None,
            print: hex(print.as_ref()),
        })
    }

    /// The number that people know it by.
    pub fn print(&self) -> &str {
        &self.print
    }

    /// Whether it has made a signature over these bytes.
    fn has_signed(&self, signature: &Signature, text: &[u8], now: u64) -> bool {
        let is_now = |starts: u64, ends: Option<u64>| starts <= now && ends.is_none_or(|e| now < e);
        let ends = signature.life.filter(|n| *n != 0);
        if !is_now(signature.created, ends.map(|n| signature.created + n))
            || !is_now(self.created, self.ends)
            || signature.created < self.created
        {
            return false;
        }
        let mut whole = text.to_vec();
        whole.extend(&signature.head);
        whole.extend([4, 0xff]);
        whole.extend((signature.head.len() as u32).to_be_bytes());
        let padded = |number: &[u8], size: usize| {
            let mut out = vec![0; size.saturating_sub(number.len())];
            out.extend(number);
            out
        };
        match (&self.made, signature.way, &signature.numbers[..]) {
            (Made::Rsa { n, e }, 1 | 3, [number]) => {
                let how = match signature.hash {
                    8 => &RSA_PKCS1_2048_8192_SHA256,
                    9 => &RSA_PKCS1_2048_8192_SHA384,
                    10 => &RSA_PKCS1_2048_8192_SHA512,
                    _ => return false,
                };
                let key = PublicKeyComponents { n, e };
                key.verify(how, &whole, &padded(number, n.len())).is_ok()
            }
            (Made::Curve(size, point), 19, [r, s]) => {
                let how: &dyn VerificationAlgorithm = match (size, signature.hash) {
                    (32, 8) => &ECDSA_P256_SHA256_FIXED,
                    (48, 9) => &ECDSA_P384_SHA384_FIXED,
                    (66, 10) => &ECDSA_P521_SHA512_FIXED,
                    _ => return false,
                };
                let both = [padded(r, *size), padded(s, *size)].concat();
                UnparsedPublicKey::new(how, point)
                    .verify(&whole, &both)
                    .is_ok()
            }
            (Made::Ed25519(point), 22 | 27, [r, s]) => {
                let how = match signature.hash {
                    8 => &digest::SHA256,
                    9 => &digest::SHA384,
                    10 => &digest::SHA512,
                    _ => return false,
                };
                let sum = digest::digest(how, &whole);
                let both = [padded(r, 32), padded(s, 32)].concat();
                let key = UnparsedPublicKey::new(&ED25519, point);
                key.verify(sum.as_ref(), &both).is_ok()
            }
            _ => false,
        }
    }
}

struct Signature {
    kind: u8,
    way: u8,
    hash: u8,
    created: u64,
    life: Option<u64>,
    key_life: Option<u64>,
    /// What of itself is signed too.
    head: Vec<u8>,
    numbers: Vec<Vec<u8>>,
}

impl Signature {
    fn read(body: &[u8]) -> Option<Self> {
        let mut bytes = Bytes(body);
        let [4, kind, way, hash] = *bytes.take(4)? else {
            return None;
        };
        let size = bytes.number(2)?;
        let mut told = Bytes(bytes.take(size)?);
        let head = body[..6 + size].to_vec();
        let (mut created, mut life, mut key_life) = (None, None, None);
        while !told.0.is_empty() {
            let size = told.size(255)?;
            let mut one = Bytes(told.take(size)?);
            let kind = one.byte()?;
            match kind & 0x7f {
                2 => created = Some(one.number(4)? as u64),
                3 => life = Some(one.number(4)? as u64),
                9 => key_life = Some(one.number(4)? as u64),
                // Of what the key is for, or prefers, and who has made it.
                11 | 16 | 21..=23 | 25 | 27 | 30 | 33 | 34 => {}
                // It asks not to be taken for good by whoever does not know it.
                _ if kind & 0x80 != 0 => return None,
                _ => {}
            }
        }
        // What follows is not signed, so nothing is taken from it.
        let size = bytes.number(2)?;
        bytes.take(size)?;
        bytes.take(2)?;
        let mut numbers = Vec::new();
        if way == 27 {
            let (r, s) = bytes.take(64)?.split_at(32);
            numbers.extend([r.to_vec(), s.to_vec()]);
        }
        while !bytes.0.is_empty() {
            numbers.push(bytes.large()?.to_vec());
        }
        Some(Self {
            kind,
            way,
            hash,
            created: created?,
            life,
            key_life,
            head,
            numbers,
        })
    }
}

/// Whether something is a text with a signature of these.
pub fn is_signed(text: &[u8]) -> bool {
    text.starts_with(TEXT.as_bytes())
}

/// What a signed text says, if one of `keys` has signed it. It is what was signed and nothing else, whatever
/// more there is.
pub fn opened(keys: &[&Key], text: &[u8], now: u64) -> Option<String> {
    let text = std::str::from_utf8(text).ok()?.strip_prefix(TEXT)?;
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    lines.next().filter(|l| l.trim().is_empty())?;
    // Only which sums there are can be before.
    for line in lines.by_ref() {
        if line.trim().is_empty() {
            break;
        }
        line.strip_prefix("Hash: ")?;
    }
    let mut said = Vec::new();
    let mut is_whole = false;
    for line in lines {
        if line == "-----BEGIN PGP SIGNATURE-----" {
            is_whole = true;
            break;
        }
        let line = match line.strip_prefix("- ") {
            Some(line) => line,
            None if line.starts_with('-') => return None,
            None => line,
        };
        said.push(line.trim_end_matches([' ', '\t']));
    }
    let said = said.join("\r\n");
    let (bytes, _) = block(text, SIGNATURE).filter(|_| is_whole)?;
    let mut bytes = Bytes(&bytes);
    while !bytes.0.is_empty() {
        let (kind, body) = bytes.packet()?;
        // Over a text, or over bytes, which are the same here.
        let signature = (kind == IS_SIGNATURE).then_some(body);
        let signature = signature.and_then(Signature::read).filter(|s| s.kind <= 1);
        if signature.is_some_and(|s| keys.iter().any(|k| k.has_signed(&s, said.as_bytes(), now))) {
            return Some(said);
        }
    }
    None
}
