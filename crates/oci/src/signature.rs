//! Who made an image: the signatures of cosign, with a key.
//!
//! A digest tells that what has come is what the registry says, and a signature that who has the key
//! has seen that digest. They are beside the image, in one of two shapes. The older one is another
//! image, with the tag `sha256-HEX.sig`: each layer is a text about the digest, with its signature
//! written next to it. The one since cosign 3 is a
//! [bundle](https://github.com/sigstore/cosign/blob/main/specs/BUNDLE_SPEC.md), that the registry
//! gives as something that refers to the image or, if it does not know how to, is in a list with the
//! tag `sha256-HEX`.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA256_ASN1,
    ECDSA_P384_SHA384_ASN1, ECDSA_P521_SHA256_ASN1, ECDSA_P521_SHA512_ASN1, ED25519, EcdsaKeyPair,
    Ed25519KeyPair, ParsedPublicKey, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256,
    RSA_PSS_2048_8192_SHA256, RsaKeyPair, VerificationAlgorithm,
};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::crypt::pem;
use crate::pgp;
use crate::{Descriptor, Digest, Error, Reference, Registry};

/// How each kind of key signs. A key is only good for its own kind.
const WAYS: [&dyn VerificationAlgorithm; 8] = [
    &ECDSA_P256_SHA256_ASN1,
    &ECDSA_P384_SHA256_ASN1,
    &ECDSA_P384_SHA384_ASN1,
    &ECDSA_P521_SHA256_ASN1,
    &ECDSA_P521_SHA512_ASN1,
    &ED25519,
    &RSA_PKCS1_2048_8192_SHA256,
    &RSA_PSS_2048_8192_SHA256,
];
/// The kind of a bundle, that ends with its version.
const BUNDLE: &str = "application/vnd.dev.sigstore.bundle";
/// What the texts say that they are about. Nothing else that the same key signs is a signature.
const SIMPLE: &str = "cosign container image signature";
const STATEMENT: &str = "https://sigstore.dev/cosign/sign/v1";
/// The most signatures to look at of an image: anybody that can write in the registry adds them.
const MOST: usize = 32;
/// The kind of what is signed of a file of Apptainer.
const OF_FILES: &str = "application/vnd.sylabs.sif-metadata+json";
const LIST: &str = "application/vnd.oci.image.index.v1+json";
const ONE: &str = "application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json";

/// The public key of somebody.
#[derive(Debug)]
pub struct Key {
    /// Of a PEM file, in each way that it can sign.
    ways: Vec<ParsedPublicKey>,
    /// Of OpenPGP. Images in a registry are not signed with these.
    pgp: Option<pgp::Key>,
}

impl Key {
    /// Reads the PEM file that `cosign generate-key-pair` and `openssl pkey -pubout` make, or a key of
    /// OpenPGP as `gpg --armor --export` writes it.
    pub fn read(text: &str) -> Result<Self, Error> {
        let wrong = |why: &str| Error::Key(why.into());
        if pgp::is_key(text) {
            let key = pgp::Key::read(text).map_err(wrong)?;
            return Ok(Self {
                ways: Vec::new(),
                pgp: Some(key),
            });
        }
        let start = "-----BEGIN PUBLIC KEY-----";
        let (_, rest) = text
            .split_once(start)
            .ok_or_else(|| wrong("it does not have BEGIN PUBLIC KEY"))?;
        let (body, rest) = rest
            .split_once("-----END PUBLIC KEY-----")
            .ok_or_else(|| wrong("it is cut"))?;
        if rest.contains("-----BEGIN") {
            return Err(wrong("it has more than one"));
        }
        let body: String = body.split_whitespace().collect();
        let bytes = BASE64_STANDARD
            .decode(body)
            .map_err(|_| wrong("it is not base64"))?;
        let ways = WAYS.iter();
        let good: Vec<_> = ways
            .filter_map(|way| ParsedPublicKey::new(*way, &bytes).ok())
            .collect();
        if good.is_empty() {
            return Err(wrong(
                "only ECDSA, Ed25519 and RSA from 2048 bits are known",
            ));
        }
        Ok(Self {
            ways: good,
            pgp: None,
        })
    }

    /// The number of a key of OpenPGP, if it is one.
    pub fn print(&self) -> Option<&str> {
        self.pgp.as_ref().map(pgp::Key::print)
    }

    fn has_signed(&self, text: &[u8], signature: &[u8]) -> bool {
        self.ways
            .iter()
            .any(|k| k.verify_sig(text, signature).is_ok())
    }
}

/// Whether one of `keys` has signed that text, the older one, about `digest`.
fn is_simple(keys: &[Key], digest: &Digest, text: &[u8], signature: &str) -> bool {
    let Ok(signature) = BASE64_STANDARD.decode(signature) else {
        return false;
    };
    if !keys.iter().any(|k| k.has_signed(text, &signature)) {
        return false;
    }
    let text: Value = serde_json::from_slice(text).unwrap_or_default();
    let critical = &text["critical"];
    critical["type"] == SIMPLE
        && critical["image"]["docker-manifest-digest"] == digest.to_string().as_str()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bundle {
    dsse_envelope: Envelope,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    payload: String,
    payload_type: String,
    signatures: Vec<Signature>,
}

#[derive(Serialize, Deserialize)]
struct Signature {
    sig: String,
}

/// What is signed of a text in an envelope: it has the kind of the text too, each with its size.
fn in_envelope(kind: &str, text: &[u8]) -> Vec<u8> {
    let mut out = format!("DSSEv1 {} {kind} {} ", kind.len(), text.len()).into_bytes();
    out.extend(text);
    out
}

/// The private key of somebody.
pub struct Signer(Private);

enum Private {
    Ec(EcdsaKeyPair),
    Edwards(Ed25519KeyPair),
    Rsa(RsaKeyPair),
}

impl Signer {
    /// Reads a PEM file as `openssl genpkey`, `ecparam` and `genrsa` make them.
    pub fn read(text: &str) -> Result<Self, Error> {
        let wrong = |why: &str| Error::Key(why.into());
        if text.contains("ENCRYPTED") {
            return Err(wrong(
                "a private key with a password is not read: write it without one with openssl pkey",
            ));
        }
        let ec = |key: &[u8]| {
            let key = EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_ASN1_SIGNING, key);
            key.ok().map(Private::Ec)
        };
        let any = |key: Vec<u8>| {
            let edwards = || Ed25519KeyPair::from_pkcs8_maybe_unchecked(&key).ok();
            let rsa = || RsaKeyPair::from_pkcs8(&key).ok();
            ec(&key)
                .or_else(|| edwards().map(Private::Edwards))
                .or_else(|| rsa().map(Private::Rsa))
        };
        let found = if let Some(key) = pem(text, "PRIVATE KEY") {
            any(key)
        } else if let Some(key) = pem(text, "EC PRIVATE KEY") {
            ec(&key)
        } else if let Some(key) = pem(text, "RSA PRIVATE KEY") {
            RsaKeyPair::from_der(&key).ok().map(Private::Rsa)
        } else {
            return Err(wrong("it does not have a private key in PEM"));
        };
        found.map(Self).ok_or_else(|| {
            wrong("only private keys of ECDSA P-256, Ed25519 and RSA from 2048 bits are known")
        })
    }

    fn sign(&self, text: &[u8]) -> Result<Vec<u8>, Error> {
        let random = SystemRandom::new();
        let wrong = |_| Error::Key("it could not sign".into());
        Ok(match &self.0 {
            Private::Ec(key) => key.sign(&random, text).map_err(wrong)?.as_ref().to_vec(),
            Private::Edwards(key) => key.sign(text).as_ref().to_vec(),
            Private::Rsa(key) => {
                let mut out = vec![0; key.public_modulus_len()];
                key.sign(&RSA_PKCS1_SHA256, &random, text, &mut out)
                    .map_err(wrong)?;
                out
            }
        })
    }

    /// A signature for an image of Apptainer, that [`signed_text`] reads.
    pub fn sign_text(&self, text: &[u8]) -> Result<Vec<u8>, Error> {
        let sig = self.sign(&in_envelope(OF_FILES, text))?;
        let envelope = Envelope {
            payload: BASE64_STANDARD.encode(text),
            payload_type: OF_FILES.into(),
            signatures: vec![Signature {
                sig: BASE64_STANDARD.encode(sig),
            }],
        };
        serde_json::to_vec(&envelope).map_err(|e| Error::Key(e.to_string()))
    }
}

/// The text in an envelope, if it is of that kind and one of `keys` has signed it.
fn opened(keys: &[Key], e: &Envelope, wanted: &str) -> Option<Vec<u8>> {
    let text = BASE64_STANDARD.decode(&e.payload).ok()?;
    let kind = &e.payload_type;
    let signed = in_envelope(kind, &text);
    let is_good = e.signatures.iter().take(MOST).any(|s| {
        let signature = BASE64_STANDARD.decode(&s.sig).unwrap_or_default();
        keys.iter().any(|k| k.has_signed(&signed, &signature))
    });
    (is_good && kind == wanted).then_some(text)
}

/// What a signature in an image of Apptainer says, if one of `keys` has made it. It can be of OpenPGP, or an
/// envelope as those of cosign.
pub fn signed_text(keys: &[Key], signature: &[u8], now: u64) -> Option<Vec<u8>> {
    if pgp::is_signed(signature) {
        let keys: Vec<_> = keys.iter().filter_map(|k| k.pgp.as_ref()).collect();
        return pgp::opened(&keys, signature, now).map(String::into_bytes);
    }
    let envelope = serde_json::from_slice(signature).ok()?;
    opened(keys, &envelope, OF_FILES)
}

/// Whether one of `keys` has signed a bundle about `digest`.
fn is_bundle(keys: &[Key], digest: &Digest, bundle: &[u8]) -> bool {
    let Ok(Bundle { dsse_envelope: e }) = serde_json::from_slice(bundle) else {
        return false;
    };
    let Some(text) = opened(keys, &e, "application/vnd.in-toto+json") else {
        return false;
    };
    let text: Value = serde_json::from_slice(&text).unwrap_or_default();
    let subjects = text["subject"].as_array();
    text["predicateType"] == STATEMENT
        && subjects.is_some_and(|all| all.iter().any(|s| s["digest"]["sha256"] == digest.hex()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Referrers {
    manifests: Vec<Referrer>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Referrer {
    digest: Digest,
    artifact_type: Option<String>,
}

#[derive(Deserialize)]
struct Signed {
    layers: Vec<Layer>,
}

#[derive(Deserialize)]
struct Layer {
    #[serde(flatten)]
    blob: Descriptor,
    #[serde(default)]
    annotations: std::collections::BTreeMap<String, String>,
}

impl Registry {
    /// Whether one of `keys` has signed the image of `image` whose digest is `digest`.
    pub(crate) fn is_signed(
        &self,
        image: &Reference,
        digest: &Digest,
        keys: &[Key],
    ) -> Result<bool, Error> {
        let tag = format!("sha256-{}", digest.hex());
        // The newer ones first.
        let places = [format!("referrers/{digest}"), format!("manifests/{tag}")];
        for place in places {
            let Some(list) = self.document(image, &place, LIST)? else {
                continue;
            };
            // It may be anything: somebody else may use the same tag.
            let Ok(list) = serde_json::from_slice::<Referrers>(&list) else {
                continue;
            };
            let bundles = list.manifests.into_iter().filter(|m| {
                let kind = m.artifact_type.as_deref();
                kind.is_some_and(|k| k.starts_with(BUNDLE))
            });
            for one in bundles.take(MOST) {
                let place = format!("manifests/{}", one.digest);
                for layer in self.layers(image, &place)?.iter().take(1) {
                    let place = format!("blobs/{}", layer.blob.digest);
                    let bundle = self.document(image, &place, "*/*")?;
                    if bundle.is_some_and(|b| is_bundle(keys, digest, &b)) {
                        return Ok(true);
                    }
                }
            }
        }
        for layer in self.layers(image, &format!("manifests/{tag}.sig"))? {
            let mark = "dev.cosignproject.cosign/signature";
            let Some(signature) = layer.annotations.get(mark) else {
                continue;
            };
            let place = format!("blobs/{}", layer.blob.digest);
            let text = self.document(image, &place, "*/*")?;
            if text.is_some_and(|t| is_simple(keys, digest, &t, signature)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The parts of something that is beside an image, if it is there.
    fn layers(&self, image: &Reference, place: &str) -> Result<Vec<Layer>, Error> {
        let Some(body) = self.document(image, place, ONE)? else {
            return Ok(Vec::new());
        };
        let signed = serde_json::from_slice::<Signed>(&body);
        let mut layers = signed.map_or(Vec::new(), |s| s.layers);
        layers.truncate(MOST);
        Ok(layers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // All of them made by cosign 3.1.7 with a key for these tests.
    const KEY: &str = "-----BEGIN PUBLIC KEY-----\n\
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAF7l9hk8tweqjVNg30ntt6Hn0nUT\n\
        rg2ILORb4szeHWp1+NJxThKHqrJaUEyIgw2Lkuvo50fSPCcHRCb8NJyH5Q==\n\
        -----END PUBLIC KEY-----\n";
    const DIGEST: &str = "sha256:4982316723c1242097cdb63f1362899011d8f95168da8a619a774453b7d9e1c1";
    const TEXT: &str = r#"{"critical":{"identity":{"docker-reference":"localhost:5055/app"},"image":{"docker-manifest-digest":"sha256:4982316723c1242097cdb63f1362899011d8f95168da8a619a774453b7d9e1c1"},"type":"cosign container image signature"},"optional":null}"#;
    const SIGNATURE: &str = "MEQCIDdlgpwi7IMxmHDuVdXAI3WVPJnGacKvxk8e8KgWtNKhAiBYlM0b3TGbLli9SP6DqCUeFi/jYzlHUPVnwwIDEQbGQQ==";
    const SEALED: &str = r#"{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{"publicKey":{"hint":"pUYr8E0D1EY7LYdd7LCDrmiFE1CmF650CwDsR8rspYI="}},"dsseEnvelope":{"payload":"eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJzdWJqZWN0IjpbeyJkaWdlc3QiOnsic2hhMjU2IjoiNDk4MjMxNjcyM2MxMjQyMDk3Y2RiNjNmMTM2Mjg5OTAxMWQ4Zjk1MTY4ZGE4YTYxOWE3NzQ0NTNiN2Q5ZTFjMSJ9LCJhbm5vdGF0aW9ucyI6e319XSwicHJlZGljYXRlVHlwZSI6Imh0dHBzOi8vc2lnc3RvcmUuZGV2L2Nvc2lnbi9zaWduL3YxIiwicHJlZGljYXRlIjp7fX0=","payloadType":"application/vnd.in-toto+json","signatures":[{"sig":"MEUCIEPdpuQD6y2F4m4W1Ssuludl2u83gpIjv2qj/qYSilNRAiEAq8gST6J3L5hQacUQLOQOmTyRYvODfVC9W0BiDvrn2vs="}]}}"#;

    #[test]
    fn what_cosign_signs_is_good() {
        let keys = [Key::read(KEY).unwrap()];
        let digest = DIGEST.parse().unwrap();
        assert!(is_simple(&keys, &digest, TEXT.as_bytes(), SIGNATURE));
        assert!(is_bundle(&keys, &digest, SEALED.as_bytes()));
    }

    #[test]
    fn anything_else_is_not() {
        let keys = [Key::read(KEY).unwrap()];
        let digest: Digest = DIGEST.parse().unwrap();
        // About another image.
        let other: Digest = DIGEST.replace("4982", "4983").parse().unwrap();
        assert!(!is_simple(&keys, &other, TEXT.as_bytes(), SIGNATURE));
        assert!(!is_bundle(&keys, &other, SEALED.as_bytes()));
        // Changed to be about that one.
        let text = TEXT.replace("4982", "4983");
        assert!(!is_simple(&keys, &other, text.as_bytes(), SIGNATURE));
        let sealed = SEALED.replace("IjoiNDk4Mj", "IjoiNDk4Mz");
        assert_ne!(sealed, SEALED);
        assert!(!is_bundle(&keys, &other, sealed.as_bytes()));
        let sealed = SEALED.replace("application/vnd.in-toto+json", "text/plain");
        assert!(!is_bundle(&keys, &digest, sealed.as_bytes()));
        // By nobody known.
        assert!(!is_simple(&[], &digest, TEXT.as_bytes(), SIGNATURE));
        assert!(!is_bundle(&[], &digest, SEALED.as_bytes()));
        assert!(!is_simple(&keys, &digest, TEXT.as_bytes(), ""));
        assert!(!is_bundle(&keys, &digest, b"{}"));
    }

    #[test]
    fn only_public_keys_are_read() {
        for bad in [
            "",
            "-----BEGIN PUBLIC KEY-----",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
            &KEY.replace("PUBLIC", "PRIVATE"),
            &format!("{KEY}{KEY}"),
        ] {
            assert!(Key::read(bad).is_err(), "{bad}");
        }
    }
}
