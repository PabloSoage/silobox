//! The signatures of the versions of silobox, made at home and not in GitHub.
//!
//! Each package has a file beside it with two signatures: one of Ed25519, and one of ML-DSA-65, that a
//! quantum computer cannot forge. Both have to be good, so it is as strong as the best of the two. What
//! is signed has the name of the package, and so its version: an old one cannot be given as new.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::pbkdf2::{PBKDF2_HMAC_SHA256, derive};
use aws_lc_rs::rand;
use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair,
    UnparsedPublicKey, VerificationAlgorithm,
};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;

use crate::Error;

/// What the name of the file with the signatures has after that of the package.
pub const END: &str = ".sig";
/// The most that such a file can be.
pub const MOST: u64 = 16 << 10;
/// The public key of the versions. While it is empty nothing has to be signed.
const OWN: &str = include_str!("release.pub");
/// How many times the password is mixed.
const TURNS: std::num::NonZeroU32 = std::num::NonZeroU32::new(1_000_000).unwrap();
/// The parts of the file of the secret key: what goes with the password, and the number of the seal.
const SALT: usize = 16;
const NUMBER: usize = 12;
const SEED: usize = 32;

fn wrong(why: &str) -> Error {
    Error::Key(why.into())
}

/// What is signed of a package. `digest` is its SHA-256, in hexadecimal.
fn text(name: &str, digest: &str) -> Vec<u8> {
    format!(
        "silobox release 1\n{name}\n{}\n",
        digest.to_ascii_lowercase()
    )
    .into_bytes()
}

/// Two lines of base64: that of Ed25519, and that of ML-DSA-65.
fn pair(text: &str) -> Option<[Vec<u8>; 2]> {
    let mut lines = text.split_whitespace().map(|l| BASE64_STANDARD.decode(l));
    let both = [lines.next()?.ok()?, lines.next()?.ok()?];
    lines.next().is_none().then_some(both)
}

fn two_lines(one: &[u8], other: &[u8]) -> String {
    let [one, other] = [one, other].map(|b| BASE64_STANDARD.encode(b));
    format!("{one}\n{other}\n")
}

/// Whether versions have to be signed to be put here.
pub fn is_needed() -> bool {
    !OWN.trim().is_empty()
}

/// Checks both signatures of a package.
pub fn check(name: &str, digest: &str, signatures: &str) -> Result<(), Error> {
    check_with(OWN, name, digest, signatures)
}

fn check_with(public: &str, name: &str, digest: &str, signatures: &str) -> Result<(), Error> {
    let bad = || Error::Release(format!("{name}: it is not signed by who makes silobox"));
    let keys = pair(public).ok_or_else(|| wrong("that of the versions is broken"))?;
    let signatures = pair(signatures).ok_or_else(bad)?;
    let ways: [&'static dyn VerificationAlgorithm; 2] = [&ED25519, &ML_DSA_65];
    let text = text(name, digest);
    for ((way, key), signature) in ways.into_iter().zip(keys).zip(signatures) {
        let key = UnparsedPublicKey::new(way, key);
        key.verify(&text, &signature).map_err(|_| bad())?;
    }
    Ok(())
}

/// The secret key of the versions.
pub struct Signer {
    old: Ed25519KeyPair,
    new: PqdsaKeyPair,
}

impl Signer {
    fn from_seeds(seeds: &[u8]) -> Result<Self, Error> {
        let bad = |_| wrong("it is broken");
        let (old, new) = seeds
            .split_at_checked(SEED)
            .ok_or_else(|| wrong("it is cut"))?;
        Ok(Self {
            old: Ed25519KeyPair::from_seed_unchecked(old).map_err(bad)?,
            new: PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, new).map_err(bad)?,
        })
    }

    fn seal(password: &str, salt: &[u8]) -> Result<LessSafeKey, Error> {
        if password.chars().count() < 12 {
            return Err(wrong("its password needs 12 letters or more"));
        }
        let mut key = [0; 32];
        derive(
            PBKDF2_HMAC_SHA256,
            TURNS,
            salt,
            password.as_bytes(),
            &mut key,
        );
        let key = UnboundKey::new(&AES_256_GCM, &key).map_err(|_| wrong("it cannot be used"))?;
        Ok(LessSafeKey::new(key))
    }

    /// Makes a new one. Gives what to keep in its file, that is of no use without the password.
    pub fn new(password: &str) -> Result<(Self, Vec<u8>), Error> {
        let mut file = [0; SALT + NUMBER];
        let mut seeds = vec![0; 2 * SEED];
        for bytes in [&mut file[..], &mut seeds] {
            rand::fill(bytes).map_err(|_| wrong("there are no random numbers"))?;
        }
        let own = Self::from_seeds(&seeds)?;
        let (salt, number) = file.split_at(SALT);
        let number = Nonce::try_assume_unique_for_key(number).map_err(|_| wrong("no number"))?;
        Self::seal(password, salt)?
            .seal_in_place_append_tag(number, Aad::empty(), &mut seeds)
            .map_err(|_| wrong("it cannot be closed"))?;
        Ok((own, [&file[..], &seeds].concat()))
    }

    /// Opens the one of a file.
    pub fn open(file: &[u8], password: &str) -> Result<Self, Error> {
        let cut = || wrong("it is cut");
        let (salt, rest) = file.split_at_checked(SALT).ok_or_else(cut)?;
        let (number, seeds) = rest.split_at_checked(NUMBER).ok_or_else(cut)?;
        let number = Nonce::try_assume_unique_for_key(number).map_err(|_| cut())?;
        let mut seeds = seeds.to_vec();
        let seeds = Self::seal(password, salt)?
            .open_in_place(number, Aad::empty(), &mut seeds)
            .map_err(|_| wrong("that is not its password, or it is broken"))?;
        Self::from_seeds(seeds)
    }

    /// What goes in `release.pub`.
    pub fn public(&self) -> String {
        let [old, new]: [&[u8]; 2] = [
            self.old.public_key().as_ref(),
            self.new.public_key().as_ref(),
        ];
        two_lines(old, new)
    }

    /// What goes in the file beside a package.
    pub fn sign(&self, name: &str, digest: &str) -> Result<String, Error> {
        let text = text(name, digest);
        let bad = |_| wrong("it cannot sign");
        let mut new = vec![0; ML_DSA_65_SIGNING.signature_len()];
        let size = self.new.sign(&text, &mut new).map_err(bad)?;
        Ok(two_lines(self.old.sign(&text).as_ref(), &new[..size]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_password() -> String {
        let mut bytes = [0; 16];
        aws_lc_rs::rand::fill(&mut bytes).unwrap();
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn both_signatures_are_needed() {
        let digest = "ab".repeat(32);
        let password = &new_password();
        let (first, file) = Signer::new(password).unwrap();
        assert!(Signer::open(&file, &new_password()).is_err());
        assert!(Signer::open(&file[..40], password).is_err());
        let signer = Signer::open(&file, password).unwrap();
        assert_eq!(first.public(), signer.public());
        let name = "silobox-v1.0.0-x86_64-linux.tar.gz";
        let (public, good) = (signer.public(), signer.sign(name, &digest).unwrap());
        assert!(good.len() as u64 <= MOST);
        let is_good =
            |name: &str, digest: &str, s: &str| check_with(&public, name, digest, s).is_ok();
        assert!(is_good(name, &digest, &good));
        assert!(is_good(name, &digest.to_uppercase(), &good));
        // Another version, another package, and each half with that of somebody else.
        assert!(!is_good(
            "silobox-v2.0.0-x86_64-linux.tar.gz",
            &digest,
            &good
        ));
        assert!(!is_good(name, &"cd".repeat(32), &good));
        let other = Signer::new(password)
            .unwrap()
            .0
            .sign(name, &digest)
            .unwrap();
        let lines = |s: &str| s.lines().map(str::to_owned).collect::<Vec<_>>();
        let (good, other) = (lines(&good), lines(&other));
        assert!(!is_good(
            name,
            &digest,
            &format!("{}\n{}\n", good[0], other[1])
        ));
        assert!(!is_good(
            name,
            &digest,
            &format!("{}\n{}\n", other[0], good[1])
        ));
        for bad in [
            "",
            "AA==",
            &good[0],
            &format!("{}\n{}\nAA==", good[0], good[1]),
        ] {
            assert!(!is_good(name, &digest, bad));
        }
    }

    #[test]
    fn the_own_key_can_be_read() {
        assert!(!is_needed() || pair(OWN).is_some());
    }
}
