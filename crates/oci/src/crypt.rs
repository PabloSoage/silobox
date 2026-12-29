//! Reads the files that Apptainer encrypts: with LUKS2 if root makes them, and with gocryptfs if not. What
//! comes out is written in order, so nothing of the system is needed for it. The second kind is also made.

use std::io::{self, Read, Seek, SeekFrom, Write};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, KeyInit};
use aes::{Aes128, Aes256, Block};
use aes_gcm::AesGcm;
use aes_gcm::aead::{Aead, Payload, consts::U16};
use aws_lc_rs::rsa::{
    OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey, OaepPublicEncryptingKey,
    PrivateDecryptingKey, PublicEncryptingKey,
};
use aws_lc_rs::{digest, hkdf, pbkdf2, rand};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use serde::Deserialize;
use serde_json::Value;

const SECTOR: u64 = 512;
/// The most memory that a file can ask for to try a key, in KiB: what `cryptsetup` does.
const MOST_MEMORY: u32 = 4 << 20;

fn wrong(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// What says that a key is not the one.
fn other_key() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "it is not encrypted with that key",
    )
}

fn decode(text: &str) -> io::Result<Vec<u8>> {
    let decoded = BASE64_STANDARD.decode(text);
    decoded.map_err(|_| wrong("something is not base64"))
}

/// Something that tells a password from others, and from which nobody can find it by trying them quickly.
pub fn mark(password: &[u8], about: &[u8]) -> io::Result<[u8; 32]> {
    let mut out = [0; 32];
    scrypt::Params::new(15, 8, 1)
        .ok()
        .and_then(|how| scrypt::scrypt(password, about, &how, &mut out).ok())
        .ok_or_else(|| wrong("scrypt cannot be so"))?;
    Ok(out)
}

/// What there is between the lines of a PEM file of this kind.
pub(crate) fn pem(text: &str, kind: &str) -> Option<Vec<u8>> {
    let (_, rest) = text.split_once(&format!("-----BEGIN {kind}-----"))?;
    let (body, _) = rest.split_once(&format!("-----END {kind}-----"))?;
    let body: String = body.split_whitespace().collect();
    BASE64_STANDARD.decode(body).ok()
}

/// Something as DER has it: its kind, its size, and what it has.
fn der(kind: u8, inside: &[u8]) -> Vec<u8> {
    let size = inside.len().to_be_bytes();
    let from = size.iter().position(|b| *b != 0).unwrap_or(size.len() - 1);
    let mut out = vec![kind];
    if inside.len() >= 128 {
        out.push(0x80 | (size.len() - from) as u8);
    }
    out.extend(&size[from..]);
    out.extend(inside);
    out
}

/// What a thing of DER has, if it is of this kind and there is nothing after it.
fn in_der(kind: u8, bytes: &[u8]) -> Option<&[u8]> {
    let (&[first, size], rest) = bytes.split_first_chunk()?;
    let (size, rest) = match size {
        ..128 => (usize::from(size), rest),
        _ => {
            let (size, rest) = rest.split_at_checked(usize::from(size & 0x7f))?;
            if size.len() > 4 {
                return None;
            }
            (size.iter().fold(0, |n, b| n << 8 | usize::from(*b)), rest)
        }
    };
    (first == kind && rest.len() == size).then_some(rest)
}

/// The key of the files in what an image says beside them, for who has this private key of RSA, in PEM.
pub fn key_in_message(private: &str, message: &str) -> io::Result<Vec<u8>> {
    let whole = match pem(private, "PRIVATE KEY") {
        Some(key) => key,
        // As Apptainer asks for them: without what says of which kind they are.
        None => {
            let key = pem(private, "RSA PRIVATE KEY").filter(|_| !private.contains("ENCRYPTED"));
            let key = key.ok_or_else(|| {
                wrong("a private key of RSA in PEM, without a password, is what is wanted")
            })?;
            let rsa = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
            let inside = [b"\x02\x01\x00", &rsa[..], &der(4, &key)].concat();
            der(0x30, &inside)
        }
    };
    let key = PrivateDecryptingKey::from_pkcs8(&whole).ok();
    let key = key.and_then(|k| OaepPrivateDecryptingKey::new(k).ok());
    let key = key.ok_or_else(|| wrong("the private key is not one of RSA from 2048 bits"))?;
    let message = pem(message, "MESSAGE");
    let message = message.as_deref().and_then(|m| in_der(4, m));
    let message = message.ok_or_else(|| wrong("the key of its files is broken"))?;
    let mut out = Vec::new();
    for part in message.chunks(key.key_size_bytes()) {
        let mut to = vec![0; key.min_output_size()];
        let told = key.decrypt(&OAEP_SHA256_MGF1SHA256, part, &mut to, None);
        out.extend_from_slice(told.map_err(|_| other_key())?);
    }
    Ok(out)
}

/// A new key for files, that nobody can guess.
pub fn new_key() -> io::Result<String> {
    Ok(crate::pgp::hex(&random::<32>()?))
}

fn random<const N: usize>() -> io::Result<[u8; N]>
where
    [u8; N]: rand::RandomlyConstructable,
{
    let out = rand::generate(&rand::SystemRandom::new());
    let out = out.map_err(|_| io::Error::other("the system gives no random numbers"))?;
    Ok(out.expose())
}

/// What is said beside some files for who has the private key of this public one of RSA, in PEM, to get theirs.
pub fn message_with_key(public: &str, key: &[u8]) -> io::Result<String> {
    let whole = match pem(public, "PUBLIC KEY") {
        Some(whole) => whole,
        None => {
            let key = pem(public, "RSA PUBLIC KEY");
            let key = key.ok_or_else(|| wrong("a public key of RSA in PEM is what is wanted"))?;
            let rsa = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
            let inside = [&rsa[..], &der(3, &[&[0], &key[..]].concat())].concat();
            der(0x30, &inside)
        }
    };
    let public = PublicEncryptingKey::from_der(&whole).ok();
    let public = public.and_then(|k| OaepPublicEncryptingKey::new(k).ok());
    let public = public.ok_or_else(|| wrong("the public key is not one of RSA from 2048 bits"))?;
    let mut message = Vec::new();
    for part in key.chunks(public.max_plaintext_size(&OAEP_SHA256_MGF1SHA256)) {
        let mut to = vec![0; public.ciphertext_size()];
        let made = public.encrypt(&OAEP_SHA256_MGF1SHA256, part, &mut to, None);
        message.extend_from_slice(made.map_err(|_| wrong("the key could not be encrypted"))?);
    }
    let text = BASE64_STANDARD.encode(der(4, &message));
    let mut out = String::from("-----BEGIN MESSAGE-----\n");
    for line in text.as_bytes().chunks(64) {
        out.extend(line.iter().map(|b| char::from(*b)));
        out.push('\n');
    }
    out.push_str("-----END MESSAGE-----\n");
    Ok(out)
}

/// AES in the way of disks: each sector by its number.
enum Xts {
    Short(Box<[Aes128; 2]>),
    Long(Box<[Aes256; 2]>),
}

impl Xts {
    fn new(key: &[u8]) -> io::Result<Self> {
        let (data, tweak) = key.split_at(key.len() / 2);
        let short = Aes128::new_from_slice(data).ok();
        let long = Aes256::new_from_slice(data).ok();
        if let Some((data, tweak)) = short.zip(Aes128::new_from_slice(tweak).ok()) {
            return Ok(Self::Short(Box::new([data, tweak])));
        }
        let both = long.zip(Aes256::new_from_slice(tweak).ok());
        let (data, tweak) = both.ok_or_else(|| wrong("a key of a size that is not known"))?;
        Ok(Self::Long(Box::new([data, tweak])))
    }

    fn decrypt(&self, number: u64, sector: &mut [u8]) {
        match self {
            Self::Short(keys) => decrypt(&keys[0], &keys[1], number, sector),
            Self::Long(keys) => decrypt(&keys[0], &keys[1], number, sector),
        }
    }
}

fn decrypt<C>(data: &C, tweak: &C, number: u64, sector: &mut [u8])
where
    C: BlockCipherEncrypt + BlockCipherDecrypt + BlockSizeUser<BlockSize = U16>,
{
    let mut first = Block::default();
    first[..8].copy_from_slice(&number.to_le_bytes());
    tweak.encrypt_block(&mut first);
    let mut now = u128::from_le_bytes(first.into());
    let mut next = || {
        let this = now;
        now = now << 1 ^ if now >> 127 == 1 { 0x87 } else { 0 };
        this
    };
    let mut blocks = [Block::default(); 32];
    let mut masks = [0; 32];
    // Many at once, which the processor does at the same time.
    for part in sector.chunks_mut(16 * 32) {
        let (part, _) = part.as_chunks_mut::<16>();
        for (i, from) in part.iter().enumerate() {
            masks[i] = next();
            let word = u128::from_le_bytes(*from);
            blocks[i] = (word ^ masks[i]).to_le_bytes().into();
        }
        data.decrypt_blocks(&mut blocks[..part.len()]);
        for (i, to) in part.iter_mut().enumerate() {
            let word = u128::from_le_bytes(blocks[i].into()) ^ masks[i];
            *to = word.to_le_bytes();
        }
    }
}

/// How much a squashfs says that it has.
fn used(start: &[u8]) -> io::Result<u64> {
    if !start.starts_with(b"hsqs") || start.len() < 48 {
        return Err(wrong("what is encrypted is not a squashfs"));
    }
    Ok(u64::from_le_bytes(
        start[40..48].try_into().unwrap_or_default(),
    ))
}

fn sum_of(name: &str) -> io::Result<&'static digest::Algorithm> {
    match name {
        "sha1" => Ok(&digest::SHA1_FOR_LEGACY_USE_ONLY),
        "sha256" => Ok(&digest::SHA256),
        "sha512" => Ok(&digest::SHA512),
        _ => Err(wrong("a sum that is not known")),
    }
}

fn derive(hash: &str, rounds: u32, salt: &[u8], key: &[u8], out: &mut [u8]) -> io::Result<()> {
    let how = match hash {
        "sha1" => pbkdf2::PBKDF2_HMAC_SHA1,
        "sha256" => pbkdf2::PBKDF2_HMAC_SHA256,
        "sha512" => pbkdf2::PBKDF2_HMAC_SHA512,
        _ => return Err(wrong("a sum that is not known")),
    };
    let rounds = rounds.try_into().map_err(|_| wrong("no rounds"))?;
    pbkdf2::derive(how, rounds, salt, key, out);
    Ok(())
}

/// Puts together a key that has been spread so that it can be wiped from a disk.
fn merge(parts: &[u8], size: usize, how: &'static digest::Algorithm) -> Vec<u8> {
    let mut out = vec![0; size];
    let mut all = parts.chunks_exact(size).peekable();
    while let Some(part) = all.next() {
        out.iter_mut().zip(part).for_each(|(o, p)| *o ^= p);
        if all.peek().is_none() {
            break;
        }
        let mut mixed = Vec::with_capacity(size);
        for (i, piece) in out.chunks(how.output_len()).enumerate() {
            let mut sum = digest::Context::new(how);
            sum.update(&(i as u32).to_be_bytes());
            sum.update(piece);
            mixed.extend(&sum.finish().as_ref()[..piece.len()]);
        }
        out = mixed;
    }
    out
}

/// A number of the document of LUKS2, where the large ones are texts.
fn number(from: &Value) -> io::Result<u64> {
    let text = from.as_str().and_then(|t| t.parse().ok());
    let number = from.as_u64().or(text);
    number.ok_or_else(|| wrong("a number is missing in what LUKS says"))
}

fn small(from: &Value) -> io::Result<u32> {
    let number = number(from)?;
    u32::try_from(number).map_err(|_| wrong("a number of LUKS is too large"))
}

fn text(from: &Value) -> &str {
    from.as_str().unwrap_or_default()
}

/// The key of the files, if `key` opens this place of LUKS2.
fn open_place(
    from: &mut (impl Read + Seek),
    at: u64,
    slot: &Value,
    key: &[u8],
) -> io::Result<Vec<u8>> {
    let area = &slot["area"];
    let how = &slot["kdf"];
    if text(&slot["type"]) != "luks2" || text(&area["encryption"]) != "aes-xts-plain64" {
        return Err(wrong("only AES in the way XTS is known in LUKS"));
    }
    let salt = decode(text(&how["salt"]))?;
    let size = small(&area["key_size"])? as usize;
    let whole = small(&slot["key_size"])? as usize;
    let stripes = small(&slot["af"]["stripes"])? as usize;
    if !matches!(size, 32 | 64) || !matches!(whole, 32 | 64) || !(1..=8000).contains(&stripes) {
        return Err(wrong("the sizes of LUKS are not right"));
    }
    let mut first = vec![0; size];
    match text(&how["type"]) {
        "pbkdf2" => {
            let rounds = small(&how["iterations"])?;
            derive(text(&how["hash"]), rounds, &salt, key, &mut first)?;
        }
        kind @ ("argon2i" | "argon2id") => {
            let memory = small(&how["memory"])?;
            if memory > MOST_MEMORY {
                return Err(wrong("trying the key needs too much memory"));
            }
            let (time, cpus) = (small(&how["time"])?, small(&how["cpus"])?);
            let settings = argon2::Params::new(memory, time, cpus, Some(size));
            let settings = settings.map_err(|_| wrong("Argon2 cannot be so"))?;
            let kind = match kind {
                "argon2i" => argon2::Algorithm::Argon2i,
                _ => argon2::Algorithm::Argon2id,
            };
            argon2::Argon2::new(kind, argon2::Version::V0x13, settings)
                .hash_password_into(key, &salt, &mut first)
                .map_err(|_| wrong("Argon2 cannot be so"))?;
        }
        _ => return Err(wrong("LUKS makes its key in a way that is not known")),
    }
    let mut spread = vec![0; (whole * stripes).next_multiple_of(SECTOR as usize)];
    from.seek(SeekFrom::Start(at + number(&area["offset"])?))?;
    from.read_exact(&mut spread)?;
    let cipher = Xts::new(&first)?;
    for (i, sector) in spread.chunks_mut(SECTOR as usize).enumerate() {
        cipher.decrypt(i as u64, sector);
    }
    let sum = sum_of(text(&slot["af"]["hash"]))?;
    Ok(merge(&spread[..whole * stripes], whole, sum))
}

/// Writes the squashfs that there is in a LUKS2 which starts at `at`.
pub fn luks(mut from: impl Read + Seek, at: u64, key: &[u8], mut to: impl Write) -> io::Result<()> {
    let mut head = [0; 4096];
    from.seek(SeekFrom::Start(at))?;
    from.read_exact(&mut head)?;
    if !head.starts_with(b"LUKS\xba\xbe\x00\x02") {
        return Err(wrong("it is not encrypted with LUKS2"));
    }
    let size = u64::from_be_bytes(head[8..16].try_into().unwrap_or_default());
    if !(4097..=4 << 20).contains(&size) {
        return Err(wrong("the head of LUKS is broken"));
    }
    let mut document = vec![0; size as usize - head.len()];
    from.read_exact(&mut document)?;
    let ends = document.iter().position(|b| *b == 0);
    let document: Value = serde_json::from_slice(&document[..ends.unwrap_or(document.len())])?;

    let none = serde_json::Map::new();
    let of = |name: &str| document[name].as_object().unwrap_or(&none).clone();
    let segments = of("segments");
    let (name, segment) = segments
        .iter()
        .next()
        .ok_or_else(|| wrong("LUKS has nothing"))?;
    if segments.len() != 1
        || text(&segment["type"]) != "crypt"
        || text(&segment["encryption"]) != "aes-xts-plain64"
    {
        return Err(wrong("only AES in the way XTS is known in LUKS"));
    }
    let has = |list: &Value, name: &str| {
        let list = list.as_array().into_iter().flatten();
        list.into_iter().any(|n| n == name)
    };
    let mut found = None;
    for sum in of("digests").values().filter(|d| has(&d["segments"], name)) {
        for (_, slot) in of("keyslots").iter().filter(|s| has(&sum["keyslots"], s.0)) {
            let whole = open_place(&mut from, at, slot, key)?;
            let wanted = decode(text(&sum["digest"]))?;
            let mut got = vec![0; wanted.len()];
            let (rounds, salt) = (small(&sum["iterations"])?, decode(text(&sum["salt"]))?);
            derive(text(&sum["hash"]), rounds, &salt, &whole, &mut got)?;
            if !wanted.is_empty() && got == wanted {
                found = Some(whole);
            }
        }
    }
    let cipher = Xts::new(&found.ok_or_else(other_key)?)?;
    let sector = number(&segment["sector_size"])?;
    if !matches!(sector, 512 | 1024 | 2048 | 4096) {
        return Err(wrong("the sizes of LUKS are not right"));
    }
    from.seek(SeekFrom::Start(at + number(&segment["offset"])?))?;
    // Each one goes by where it is, always counted in the small ones.
    let mut place = number(&segment["iv_tweak"])?;
    let mut left = None;
    let mut block = vec![0; 1 << 20];
    while left != Some(0) {
        let wanted = left.map_or(block.len() as u64, |n: u64| n.min(block.len() as u64));
        let wanted = wanted.next_multiple_of(sector) as usize;
        let mut got = 0;
        while got < wanted {
            match from.read(&mut block[got..wanted])? {
                0 => break,
                n => got += n,
            }
        }
        let whole = got - got % sector as usize;
        for one in block[..whole].chunks_mut(sector as usize) {
            cipher.decrypt(place, one);
            place += sector / SECTOR;
        }
        let rest = match left {
            Some(left) => left,
            None => used(&block[..whole])?,
        };
        let now = rest.min(whole as u64);
        if now == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        to.write_all(&block[..now as usize])?;
        left = Some(rest - now);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Settings {
    encrypted_key: String,
    scrypt_object: Scrypt,
    version: u32,
    feature_flags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Scrypt {
    salt: String,
    n: u64,
    r: u32,
    p: u32,
}

type Gcm = AesGcm<Aes256, U16>;

/// The size of what is encrypted at once, and of what goes with it: a number, and a proof that it is as it was.
const PIECE: usize = 4096;
const NONCE: usize = 16;
const PROOF: usize = 16;

/// The key for the contents that is made from another.
fn for_contents(key: &[u8]) -> io::Result<Gcm> {
    let info = [&b"AES-GCM file content encryption"[..]];
    let mut key: [u8; 32] = key.try_into().map_err(|_| wrong("a key of another size"))?;
    hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
        .extract(&key)
        .expand(&info, hkdf::HKDF_SHA256)
        .and_then(|made| made.fill(&mut key))
        .map_err(|_| wrong("no key could be made"))?;
    Gcm::new_from_slice(&key).map_err(|_| wrong("no key could be made"))
}

fn open_piece(cipher: &Gcm, piece: &[u8], about: &[u8]) -> Option<Vec<u8>> {
    let (nonce, msg) = piece.split_first_chunk::<NONCE>()?;
    let payload = Payload { msg, aad: about };
    cipher.decrypt(&(*nonce).into(), payload).ok()
}

fn seal_piece(cipher: &Gcm, msg: &[u8], about: &[u8]) -> io::Result<Vec<u8>> {
    let nonce = random::<NONCE>()?;
    let payload = Payload { msg, aad: about };
    let sealed = cipher.encrypt(&nonce.into(), payload);
    let sealed = sealed.map_err(|_| io::Error::other("it could not be encrypted"))?;
    Ok([&nonce[..], &sealed].concat())
}

/// Encrypts files as gocryptfs does.
pub struct Lock {
    /// What `gocryptfs.conf` has.
    pub settings: Vec<u8>,
    cipher: Gcm,
}

impl Lock {
    /// Another one each time, that this password opens.
    pub fn new(password: &[u8]) -> io::Result<Self> {
        // What it does by itself: 64 MiB for each try.
        const COST: u8 = 16;
        let salt = random::<32>()?;
        let how = scrypt::Params::new(COST, 8, 1).map_err(|_| wrong("scrypt cannot be so"))?;
        let mut first = [0; 32];
        scrypt::scrypt(password, &salt, &how, &mut first)
            .map_err(|_| wrong("scrypt cannot be so"))?;
        let whole = random::<32>()?;
        let sealed = seal_piece(&for_contents(&first)?, &whole, &[0; 8])?;
        let settings = serde_json::json!({
            "Creator": "silobox",
            "EncryptedKey": BASE64_STANDARD.encode(sealed),
            "ScryptObject": {
                "Salt": BASE64_STANDARD.encode(salt), "N": 1 << COST, "R": 8, "P": 1, "KeyLen": 32,
            },
            "Version": 2,
            "FeatureFlags": ["HKDF", "GCMIV128", "PlaintextNames"],
        });
        Ok(Self {
            settings: serde_json::to_vec_pretty(&settings)?,
            cipher: for_contents(&whole)?,
        })
    }

    /// A file with what there is to read, encrypted.
    pub fn lock<'a>(&'a self, from: impl Read + 'a) -> io::Result<impl Read + 'a> {
        let id = random::<16>()?;
        Ok(Locking {
            cipher: &self.cipher,
            from,
            id,
            number: 0,
            ready: [&[0, 2], &id[..]].concat(),
            given: 0,
        })
    }
}

struct Locking<'a, R> {
    cipher: &'a Gcm,
    from: R,
    id: [u8; 16],
    number: u64,
    /// What is already encrypted, and how much of it has been read.
    ready: Vec<u8>,
    given: usize,
}

impl<R: Read> Read for Locking<'_, R> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        if self.given == self.ready.len() {
            let mut piece = Vec::with_capacity(PIECE);
            self.from
                .by_ref()
                .take(PIECE as u64)
                .read_to_end(&mut piece)?;
            if piece.is_empty() {
                return Ok(0);
            }
            let about = [&self.number.to_be_bytes()[..], &self.id].concat();
            self.ready = seal_piece(self.cipher, &piece, &about)?;
            self.given = 0;
            self.number += 1;
        }
        let now = (&self.ready[self.given..]).read(to)?;
        self.given += now;
        Ok(now)
    }
}

/// Writes what there is in a file of gocryptfs, whose settings are those of `gocryptfs.conf`.
pub fn gocryptfs(
    settings: &[u8],
    mut from: impl Read,
    key: &[u8],
    mut to: impl Write,
) -> io::Result<()> {
    let settings: Settings = serde_json::from_slice(settings)?;
    let has = |name: &str| settings.feature_flags.iter().any(|f| f == name);
    if settings.version != 2
        || !has("HKDF")
        || !has("GCMIV128")
        || has("AESSIV")
        || has("XChaCha20Poly1305")
    {
        return Err(wrong("only what gocryptfs does by itself is known"));
    }
    let Scrypt { salt, n, r, p } = &settings.scrypt_object;
    // Not more memory than what it does by itself, by much.
    if !n.is_power_of_two() || n.saturating_mul((*r).into()) > 8 << 20 {
        return Err(wrong("trying the key needs too much memory"));
    }
    let how = scrypt::Params::new(n.ilog2() as u8, *r, *p);
    let how = how.map_err(|_| wrong("scrypt cannot be so"))?;
    let mut first = [0; 32];
    scrypt::scrypt(key, &decode(salt)?, &how, &mut first)
        .map_err(|_| wrong("scrypt cannot be so"))?;
    let whole = decode(&settings.encrypted_key)?;
    let whole = open_piece(&for_contents(&first)?, &whole, &[0; 8]).ok_or_else(other_key)?;

    let cipher = for_contents(&whole)?;
    let mut head = [0; 18];
    from.read_exact(&mut head)?;
    if head[..2] != [0, 2] {
        return Err(wrong("a file of gocryptfs of another version"));
    }
    let mut piece = Vec::new();
    for number in 0_u64.. {
        piece.clear();
        let size = NONCE + PIECE + PROOF;
        from.by_ref().take(size as u64).read_to_end(&mut piece)?;
        if piece.is_empty() {
            break;
        }
        // A hole is not encrypted.
        if piece.len() == size && piece.iter().all(|b| *b == 0) {
            to.write_all(&[0; PIECE])?;
            continue;
        }
        let about = [&number.to_be_bytes()[..], &head[2..]].concat();
        let text = open_piece(&cipher, &piece, &about);
        to.write_all(&text.ok_or_else(|| wrong("its encrypted files are broken"))?)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_locked_is_opened_with_its_key_only() {
        // Less than a piece, whole ones, and none.
        for size in [0, 5, PIECE, 3 * PIECE + 7] {
            let text: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let pass = new_key().unwrap();
            let pass = pass.as_bytes();
            let lock = Lock::new(pass).unwrap();
            let mut locked = Vec::new();
            lock.lock(&text[..])
                .unwrap()
                .read_to_end(&mut locked)
                .unwrap();
            let open = |key: &[u8], locked: &[u8]| {
                let mut out = Vec::new();
                gocryptfs(&lock.settings, locked, key, &mut out).map(|()| out)
            };
            assert_eq!(open(pass, &locked).unwrap(), text);
            assert!(open(&pass[1..], &locked).is_err());
            if size > 0 {
                *locked.last_mut().unwrap() ^= 1;
                assert!(open(pass, &locked).is_err());
            }
        }
    }
}
