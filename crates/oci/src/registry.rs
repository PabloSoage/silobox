use std::collections::HashMap;
use std::io::Read;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use serde::Deserialize;
use ureq::http::Method;

use crate::{Digest, Error, Image, Key, Manifest, Reference, Store};

const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json";
/// No manifest or configuration comes near this.
const DOCUMENT_LIMIT: u64 = 8 << 20;
/// Layers downloaded at the same time.
const DOWNLOADS: usize = 3;
/// How many times a download is taken up again after a cut.
const RETRIES: u32 = 4;
/// How many times something is asked for again if the registry has a trouble that may pass soon, and
/// how long to wait before the first of them.
const TIMES: u32 = 3;
const PAUSE: Duration = Duration::from_millis(if cfg!(test) { 1 } else { 1000 });
/// How long a connection may give nothing, before trying with another one.
const SILENCE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 60 });

/// Which variant of an image to take.
#[derive(Debug, Clone)]
pub struct Platform {
    /// `windows` or `linux`.
    pub os: String,
    /// `amd64`, `arm64` or `386`.
    pub architecture: String,
    /// Highest Windows build that can run here; newer variants are skipped.
    pub max_build: Option<u32>,
}

#[derive(Deserialize)]
struct Index {
    manifests: Vec<IndexEntry>,
}

#[derive(Deserialize)]
struct IndexEntry {
    digest: Digest,
    platform: Option<EntryPlatform>,
}

#[derive(Deserialize)]
struct EntryPlatform {
    os: String,
    architecture: String,
    /// Which one of those of the same name: `v7`.
    variant: Option<String>,
    #[serde(rename = "os.version")]
    os_version: Option<String>,
}

impl Platform {
    /// The entry to use: right system and processor, the newest one of those for `arm` and, on
    /// Windows, the newest build that is not newer than the host.
    fn choose(&self, index: Index) -> Option<Digest> {
        let build = |p: &EntryPlatform| -> u32 {
            if self.architecture == "arm" {
                let variant = p.variant.as_deref().and_then(|v| v.strip_prefix('v'));
                return variant.and_then(|v| v.parse().ok()).unwrap_or(0);
            }
            p.os_version
                .as_deref()
                .and_then(|v| v.split('.').nth(2)?.parse().ok())
                .unwrap_or(0)
        };
        index
            .manifests
            .into_iter()
            .filter_map(|e| Some((e.platform?, e.digest)))
            .filter(|(p, _)| p.os == self.os && p.architecture == self.architecture)
            .map(|(p, digest)| (build(&p), digest))
            .filter(|(b, _)| self.max_build.is_none_or(|max| *b <= max))
            // `max_by_key` keeps the last of equals; the first one is the publisher's choice.
            .rev()
            .max_by_key(|(b, _)| *b)
            .map(|(_, digest)| digest)
    }
}

/// Finds the name and the password for a registry, if there are any.
type SignIn = Box<dyn Fn(&str) -> Option<(String, String)> + Send + Sync>;

/// Client for the registry protocol.
pub struct Registry {
    agent: ureq::Agent,
    /// For those of this computer, that may do without encryption.
    near: ureq::Agent,
    sign_in: SignIn,
    /// Those that have the images of Docker Hub too, and are asked before it.
    mirrors: Vec<String>,
    /// What to send as `Authorization` for each repository.
    tokens: Mutex<HashMap<String, String>>,
}

/// What a request carries.
struct Call<'a> {
    method: Method,
    url: &'a str,
    headers: Vec<(&'static str, String)>,
    /// To send the same token to the same place, and what to ask to do there.
    scope: &'a str,
    actions: &'static str,
}

type Response = ureq::http::Response<ureq::Body>;

/// Who asks. If it `is_closed`, nothing goes without encryption, not even if the server sends it to
/// another place.
fn agent(is_closed: bool) -> ureq::Agent {
    ureq::Agent::config_builder()
        // A 401 carries the address to ask for a token, so it is not an error.
        .http_status_as_error(false)
        .https_only(is_closed)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_per_read(Some(SILENCE))
        .timeout_per_write(Some(SILENCE))
        .build()
        .into()
}

/// Downloads a file from any address. One that starts with encryption stays with it.
pub fn download(url: &str) -> Result<impl std::io::Read, Error> {
    let is_closed = url
        .get(..6)
        .is_some_and(|s| s.eq_ignore_ascii_case("https:"));
    let response = agent(is_closed).get(url).call().map_err(Box::new)?;
    Ok(succeed(response, url)?.into_body().into_reader())
}

impl Registry {
    /// A client that asks `sign_in` for the name and password of a registry.
    pub fn new(sign_in: impl Fn(&str) -> Option<(String, String)> + Send + Sync + 'static) -> Self {
        Self {
            agent: agent(true),
            near: agent(false),
            sign_in: Box::new(sign_in),
            mirrors: Vec::new(),
            tokens: Mutex::default(),
        }
    }

    /// The same, but the images of Docker Hub are first looked for in `mirrors`, as `mirror.gcr.io`. What
    /// `sign_in` gives for Docker Hub is not for them.
    pub fn with_mirrors(mut self, mirrors: Vec<String>) -> Self {
        self.mirrors = mirrors;
        self
    }

    /// Checks that the registry takes the name and the password.
    pub fn check(&self, registry: &str) -> Result<(), Error> {
        let url = format!("{}/v2/", address(registry));
        let response = self.send(
            registry,
            Call {
                method: Method::GET,
                url: &url,
                headers: Vec::new(),
                scope: "",
                actions: "",
            },
            None,
        )?;
        succeed(response, &url).map(drop)
    }

    /// Sends an image whose manifest is `manifest`, with those of its blobs that the registry
    /// does not have. `progress` hears about each of them.
    pub fn push(
        &self,
        image: &Reference,
        manifest: &str,
        store: &Store,
        progress: impl Fn(&crate::Descriptor),
    ) -> Result<(), Error> {
        let parts: Manifest = serde_json::from_str(manifest)?;
        let base = format!("{}/v2/{}", address(&image.registry), image.repository);
        let call = |method, url: &str, headers, body: Option<(&mut dyn Read, u64)>| {
            self.send(
                &image.registry,
                Call {
                    method,
                    url,
                    headers,
                    scope: &image.repository,
                    actions: "pull,push",
                },
                body,
            )
        };
        for blob in parts.layers.iter().chain([&parts.config]) {
            let url = format!("{base}/blobs/{}", blob.digest);
            if call(Method::HEAD, &url, Vec::new(), None)?.status() == 200 {
                continue;
            }
            progress(blob);
            let url = format!("{base}/blobs/uploads/");
            let length = ("Content-Length", "0".to_owned());
            let started = succeed(call(Method::POST, &url, vec![length], None)?, &url)?;
            let place = started
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| Error::Protocol("nowhere to upload to".into()))?;
            let place = if place.starts_with('/') {
                format!("{}{place}", address(&image.registry))
            } else {
                place.to_owned()
            };
            let mark = if place.contains('?') { '&' } else { '?' };
            let url = format!("{place}{mark}digest={}", blob.digest);
            let mut file = std::fs::File::open(store.path(&blob.digest))?;
            let size = file.metadata()?.len();
            let kind = ("Content-Type", "application/octet-stream".to_owned());
            succeed(
                call(Method::PUT, &url, vec![kind], Some((&mut file, size)))?,
                &url,
            )?;
        }
        let kind = serde_json::from_str::<serde_json::Value>(manifest)?["mediaType"]
            .as_str()
            .unwrap_or("application/vnd.oci.image.manifest.v1+json")
            .to_owned();
        let url = format!("{base}/manifests/{}", image.version);
        let mut body = manifest.as_bytes();
        let size = body.len() as u64;
        let sent = call(
            Method::PUT,
            &url,
            vec![("Content-Type", kind)],
            Some((&mut body, size)),
        )?;
        succeed(sent, &url).map(drop)
    }

    /// Finds the document of an image for a platform. If there are `keys`, one of them has to have
    /// signed it, or the list where it is.
    fn find(&self, image: &Reference, platform: &Platform, keys: &[Key]) -> Result<Vec<u8>, Error> {
        let (top, body) = self.manifest(image, &image.version)?;
        let is_good = |body: &[u8]| -> Result<bool, Error> {
            Ok(keys.is_empty() || self.is_signed(image, &Digest::of(body), keys)?)
        };
        let is_signed = is_good(&body)?;
        let unsigned = || Error::Unsigned(image.to_string());
        if top.manifests.is_none() {
            return is_signed.then_some(body).ok_or_else(unsigned);
        }
        let chosen = platform
            .choose(serde_json::from_slice(&body)?)
            .ok_or_else(|| Error::Platform(format!("{}/{}", platform.os, platform.architecture)))?;
        let body = self.manifest(image, &chosen.to_string())?.1;
        match is_signed || is_good(&body)? {
            true => Ok(body),
            false => Err(unsigned()),
        }
    }

    /// Checks that one of `keys` has signed an image, and gives the digest of the one for this
    /// platform. It downloads nothing else.
    pub fn verify(
        &self,
        image: &Reference,
        platform: &Platform,
        keys: &[Key],
    ) -> Result<Digest, Error> {
        if keys.is_empty() {
            return Err(Error::Unsigned(image.to_string()));
        }
        Ok(Digest::of(&self.find(image, platform, keys)?))
    }

    /// Brings an image and all its blobs into `store`. If there are `keys`, only if one of them has
    /// signed it. `progress` hears about each layer that has to be downloaded.
    pub fn pull(
        &self,
        image: &Reference,
        platform: &Platform,
        store: &Store,
        keys: &[Key],
        progress: impl Fn(&crate::Descriptor) + Sync,
    ) -> Result<Image, Error> {
        let body = self.find(image, platform, keys)?;
        let manifest: Manifest = serde_json::from_slice(&body)?;
        self.blob(image, &manifest.config, store)?;
        let missing: Vec<_> = manifest
            .layers
            .iter()
            .filter(|l| !store.contains(&l.digest))
            .collect();
        let next = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..missing.len().min(DOWNLOADS))
                .map(|_| {
                    scope.spawn(|| {
                        while let Some(layer) = missing.get(next.fetch_add(1, Ordering::Relaxed)) {
                            progress(layer);
                            self.blob(image, layer, store)?;
                        }
                        Ok(())
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|w| w.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
                .collect::<Result<Vec<()>, Error>>()
        })?;
        let config: crate::ImageConfig =
            serde_json::from_slice(&std::fs::read(store.path(&manifest.config.digest))?)?;
        if config.os != platform.os {
            return Err(Error::Platform(platform.os.clone()));
        }
        let body = String::from_utf8(body)
            .map_err(|_| Error::Protocol("a manifest that is not text".into()))?;
        store.remember(image, &body)?;
        Ok(Image { manifest, config })
    }

    /// Downloads a blob if it is missing, going on after a cut.
    fn blob(
        &self,
        image: &Reference,
        blob: &crate::Descriptor,
        store: &Store,
    ) -> Result<(), Error> {
        let mut attempt = 0;
        while !store.contains(&blob.digest) {
            let result = store.fetch(&blob.digest, |have| {
                let range = (have > 0 && have < blob.size).then(|| format!("bytes={have}-"));
                let path = format!("blobs/{}", blob.digest);
                let response = self.get(image, &path, "*/*", range.as_deref())?;
                let is_rest = range.is_some() && response.status() == 206;
                let start = if is_rest { have } else { 0 };
                // One byte over the announced size is enough to make the digest fail.
                let rest = (blob.size - start).saturating_add(1);
                Ok((start, response.into_body().into_reader().take(rest)))
            });
            match result {
                Err(Error::Io(_) | Error::Http(_) | Error::Mismatch { .. })
                    if attempt < RETRIES =>
                {
                    attempt += 1;
                    std::thread::sleep(Duration::from_secs(1 << attempt));
                }
                other => other?,
            }
        }
        Ok(())
    }

    fn manifest(&self, image: &Reference, version: &str) -> Result<(Kind, Vec<u8>), Error> {
        let mut response = self.get(image, &format!("manifests/{version}"), ACCEPT, None)?;
        let mut body = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take(DOCUMENT_LIMIT)
            .read_to_end(&mut body)?;
        if let Ok(expected) = version.parse::<Digest>() {
            let actual = Digest::of(&body);
            if actual != expected {
                return Err(Error::Mismatch { expected, actual });
            }
        }
        Ok((serde_json::from_slice(&body)?, body))
    }

    /// Something small that is beside an image, or nothing if it is not there. What is asked for by its
    /// digest is that.
    pub(crate) fn document(
        &self,
        image: &Reference,
        path: &str,
        accept: &str,
    ) -> Result<Option<Vec<u8>>, Error> {
        let (response, url) = self.ask(image, path, accept, None)?;
        // Some do not know what is asked for, and say so in one of these ways.
        if matches!(response.status().as_u16(), 400 | 404 | 405) {
            return Ok(None);
        }
        let mut body = Vec::new();
        succeed(response, &url)?
            .body_mut()
            .as_reader()
            .take(DOCUMENT_LIMIT)
            .read_to_end(&mut body)?;
        let name = path.rsplit('/').next().unwrap_or_default();
        if let Ok(expected) = name.parse::<Digest>()
            && !path.starts_with("referrers/")
        {
            let actual = Digest::of(&body);
            if actual != expected {
                return Err(Error::Mismatch { expected, actual });
            }
        }
        Ok(Some(body))
    }

    fn get(
        &self,
        image: &Reference,
        path: &str,
        accept: &str,
        range: Option<&str>,
    ) -> Result<Response, Error> {
        let (response, url) = self.ask(image, path, accept, range)?;
        succeed(response, &url)
    }

    /// Asks for something of an image. The answer may be that there is no such thing.
    fn ask(
        &self,
        image: &Reference,
        path: &str,
        accept: &str,
        range: Option<&str>,
    ) -> Result<(Response, String), Error> {
        let mut headers = vec![("Accept", accept.to_owned())];
        headers.extend(range.map(|range| ("Range", range.to_owned())));
        for mirror in self
            .mirrors
            .iter()
            .filter(|_| image.registry == "docker.io")
        {
            let (host, folder) = mirror.split_once('/').unwrap_or((mirror, ""));
            let mark = if folder.is_empty() { "" } else { "/" };
            let repository = format!("{folder}{mark}{}", image.repository);
            let url = format!("{}/v2/{repository}/{path}", address(host));
            let call = Call {
                method: Method::GET,
                url: &url,
                headers: headers.clone(),
                scope: &repository,
                actions: "pull",
            };
            // Whatever is wrong with it, there is still where the image is from.
            if let Ok(response) = self.send(host, call, None)
                && response.status().is_success()
            {
                return Ok((response, url));
            }
        }
        let url = format!(
            "{}/v2/{}/{path}",
            address(&image.registry),
            image.repository
        );
        let mut attempt = 0;
        loop {
            let response = self.send(
                &image.registry,
                Call {
                    method: Method::GET,
                    url: &url,
                    headers: headers.clone(),
                    scope: &image.repository,
                    actions: "pull",
                },
                None,
            )?;
            if attempt == TIMES || !is_passing(response.status().as_u16()) {
                return Ok((response, url));
            }
            std::thread::sleep(PAUSE * (1 << attempt));
            attempt += 1;
        }
    }

    /// Sends a request, signing in if the registry asks for it.
    fn send(
        &self,
        registry: &str,
        call: Call,
        mut body: Option<(&mut dyn Read, u64)>,
    ) -> Result<Response, Error> {
        let host = address(registry);
        // Some registries take blobs elsewhere, and what they give to sign in is not for there.
        let ours = call.url.starts_with(&format!("{host}/"));
        let key = format!("{host} {} {}", call.scope, call.actions);
        let agent = match host.starts_with("https:") {
            true => &self.agent,
            false => &self.near,
        };
        let mut request = |token: Option<&String>| -> Result<Response, Error> {
            let mut request = ureq::http::Request::builder()
                .method(call.method.clone())
                .uri(call.url);
            for (name, value) in &call.headers {
                request = request.header(*name, value);
            }
            if let Some(token) = token.filter(|_| ours) {
                request = request.header("Authorization", token);
            }
            let invalid = |e| Error::Protocol(format!("{}: {e}", call.url));
            let response = match &mut body {
                None => agent.run(request.body(()).map_err(invalid)?),
                Some((from, size)) => agent.run(
                    request
                        .header("Content-Length", *size)
                        .body(ureq::SendBody::from_reader(from))
                        .map_err(invalid)?,
                ),
            };
            Ok(response.map_err(Box::new)?)
        };

        let tokens = || self.tokens.lock().unwrap_or_else(|e| e.into_inner());
        let known = tokens().get(&key).cloned();
        let response = request(known.as_ref())?;
        if response.status() != 401 || !ours {
            return Ok(response);
        }
        let known = (self.sign_in)(registry);
        let header = response
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let token = if let Some(challenge) = parse_challenge(header) {
            let token = self.fetch_token(&challenge, call.scope, call.actions, known)?;
            format!("Bearer {token}")
        } else if header
            .get(..5)
            .is_some_and(|h| h.eq_ignore_ascii_case("basic"))
        {
            let known = known.ok_or_else(|| Error::SignIn(registry.into()))?;
            basic(&known)
        } else {
            return Err(Error::Protocol(format!(
                "{host} asks for an unknown sign-in"
            )));
        };
        // A body is only sent after another request to the same place, so it is still whole.
        let response = request(Some(&token))?;
        if response.status() == 401 || response.status() == 403 {
            return Err(Error::SignIn(registry.into()));
        }
        tokens().insert(key, token);
        Ok(response)
    }

    fn fetch_token(
        &self,
        challenge: &Challenge,
        repository: &str,
        actions: &str,
        known: Option<(String, String)>,
    ) -> Result<String, Error> {
        #[derive(Deserialize)]
        struct Token {
            // Docker Hub sends both names, other registries only one.
            token: Option<String>,
            access_token: Option<String>,
        }
        let mut request = self.agent.get(&challenge.realm);
        if !repository.is_empty() {
            request = request.query("scope", format!("repository:{repository}:{actions}"));
        }
        if let Some(service) = &challenge.service {
            request = request.query("service", service);
        }
        if let Some(known) = &known {
            request = request.header("Authorization", basic(known));
        }
        let response = request.call().map_err(Box::new)?;
        if response.status() == 401 || response.status() == 403 {
            return Err(Error::SignIn(challenge.service.clone().unwrap_or_default()));
        }
        let mut body = Vec::new();
        succeed(response, &challenge.realm)?
            .body_mut()
            .as_reader()
            .take(DOCUMENT_LIMIT)
            .read_to_end(&mut body)?;
        let answer: Token = serde_json::from_slice(&body)?;
        answer
            .token
            .or(answer.access_token)
            .ok_or_else(|| Error::Protocol("the sign-in answer has no token".into()))
    }
}

fn basic((user, password): &(String, String)) -> String {
    let text = BASE64_STANDARD.encode(format!("{user}:{password}"));
    format!("Basic {text}")
}

/// Whether the server says that it is not the question that is wrong, but how it is now.
fn is_passing(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504)
}

fn succeed(response: Response, url: &str) -> Result<Response, Error> {
    if response.status().is_success() {
        return Ok(response);
    }
    Err(Error::Protocol(format!("{} for {url}", response.status())))
}

/// Where a registry answers. Only one in this computer may do without encryption.
fn address(registry: &str) -> String {
    let host = match registry {
        "docker.io" => "registry-1.docker.io",
        other => other,
    };
    let local = host == "localhost" || host.starts_with("localhost:");
    format!("{}://{host}", if local { "http" } else { "https" })
}

#[derive(Deserialize)]
struct Kind {
    manifests: Option<serde::de::IgnoredAny>,
}

#[derive(Debug, PartialEq)]
struct Challenge {
    realm: String,
    service: Option<String>,
}

/// Reads `Bearer realm="…",service="…"`.
fn parse_challenge(header: &str) -> Option<Challenge> {
    let fields = header.strip_prefix("Bearer ")?;
    let field = |name: &str| {
        let start = fields.find(&format!("{name}=\""))? + name.len() + 2;
        let end = start + fields[start..].find('"')?;
        Some(fields[start..end].to_owned())
    };
    Some(Challenge {
        realm: field("realm").filter(|r| r.starts_with("https://"))?,
        service: field("service"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_agreed_on_with_ml_kem() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let first = provider.kx_groups[0].name();
        assert_eq!(first, rustls::NamedGroup::X25519MLKEM768);
    }

    /// Asks a server that tells which one it was.
    #[test]
    #[ignore = "it needs the Internet"]
    fn a_server_agrees() {
        let mut text = String::new();
        let mut page = download("https://pq.cloudflareresearch.com/cdn-cgi/trace").unwrap();
        std::io::Read::read_to_string(&mut page, &mut text).unwrap();
        assert!(text.contains("kex=X25519MLKEM768"), "{text}");
        assert!(text.contains("tls=TLSv1.3"), "{text}");
    }

    fn index() -> Index {
        let entry = |fill: &str, os: &str, version: &str| {
            format!(
                r#"{{"digest":"sha256:{}","platform":{{"os":"{os}","architecture":"amd64","os.version":"{version}"}}}}"#,
                fill.repeat(64)
            )
        };
        let entries = [
            entry("a", "windows", "10.0.20348.1"),
            entry("b", "windows", "10.0.26100.1"),
            entry("c", "windows", "10.0.29000.1"),
            entry("d", "linux", ""),
        ];
        serde_json::from_str(&format!(r#"{{"manifests":[{}]}}"#, entries.join(","))).unwrap()
    }

    fn choose(os: &str, max_build: Option<u32>) -> Option<String> {
        let platform = Platform {
            os: os.into(),
            architecture: "amd64".into(),
            max_build,
        };
        platform.choose(index()).map(|d| d.hex()[..1].to_owned())
    }

    #[test]
    fn windows_takes_the_newest_build_the_host_can_run() {
        assert_eq!(choose("windows", Some(26300)).as_deref(), Some("b"));
        assert_eq!(choose("windows", Some(20348)).as_deref(), Some("a"));
        assert_eq!(choose("windows", Some(19045)), None);
        assert_eq!(choose("linux", None).as_deref(), Some("d"));
    }

    #[test]
    fn a_token_is_only_asked_for_over_https() {
        let ok = parse_challenge(r#"Bearer realm="https://a.example/token",service="s""#);
        assert_eq!(
            ok,
            Some(Challenge {
                realm: "https://a.example/token".into(),
                service: Some("s".into())
            })
        );
        assert_eq!(
            parse_challenge(r#"Bearer realm="http://a.example/token""#),
            None
        );
        assert_eq!(parse_challenge("Basic realm=\"x\""), None);
    }

    /// A registry in this computer that takes and gives images, asks for a password, and cuts
    /// each download the first time, the long ones without telling. The first manifest is not there
    /// at once.
    fn serve(listener: std::net::TcpListener) {
        use std::io::{BufRead, BufReader, Write};
        let blobs = Mutex::new(HashMap::<String, Vec<u8>>::new());
        let cut = Mutex::new(HashMap::<String, ()>::new());
        let mut silent = Vec::new();
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                lines.push(line.trim().to_owned());
            }
            let header = |name: &str| {
                lines.iter().find_map(|l| {
                    let (key, value) = l.split_once(':')?;
                    key.eq_ignore_ascii_case(name)
                        .then(|| value.trim().to_owned())
                })
            };
            let Some(first) = lines.first() else { continue };
            let mut words = first.split(' ');
            let (method, path) = (words.next().unwrap(), words.next().unwrap());
            let size = header("content-length").map_or(0, |n| n.parse().unwrap());
            let mut body = vec![0; size];
            reader.read_exact(&mut body).unwrap();
            let mut answer = |status: &str, headers: &str, body: &[u8], announced: usize| {
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {announced}\r\nConnection: close\r\n{headers}\r\n"
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body);
            };
            // ana:secreto
            if header("authorization").as_deref() != Some("Basic YW5hOnNlY3JldG8=") {
                answer("401 No", "WWW-Authenticate: Basic realm=\"x\"\r\n", b"", 0);
                continue;
            }
            let name = path.rsplit(['/', '=']).next().unwrap().to_owned();
            let mut blobs = blobs.lock().unwrap();
            match (method, blobs.get(&name)) {
                ("POST", _) => answer("202 Go on", "Location: /v2/up?state=1\r\n", b"", 0),
                ("PUT", _) => {
                    blobs.insert(name, body);
                    answer("201 Made", "", b"", 0);
                }
                (_, None) => answer("404 Not here", "", b"", 0),
                ("HEAD", Some(blob)) => answer("200 OK", "", b"", blob.len()),
                // It has a bad moment.
                _ if path.contains("/manifests/")
                    && cut.lock().unwrap().insert("moment".into(), ()).is_none() =>
                {
                    answer("502 Bad Gateway", "", b"", 0);
                }
                (_, Some(blob)) => match header("range") {
                    Some(range) => {
                        let start = range["bytes=".len()..range.len() - 1].parse().unwrap();
                        answer("206 Rest", "", &blob[start..], blob.len() - start);
                    }
                    None if path.contains("/blobs/")
                        && cut.lock().unwrap().insert(name, ()).is_none() =>
                    {
                        answer("200 OK", "", &blob[..blob.len() / 2], blob.len());
                        if blob.len() > 1000 {
                            silent.push(stream);
                        }
                    }
                    None => answer("200 OK", "", blob, blob.len()),
                },
            }
        }
    }

    #[test]
    fn encryption_is_not_lost_on_the_way() {
        let listener = std::net::TcpListener::bind("localhost:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://localhost:{port}/");
        // As it would be when a server sends there.
        let error = agent(true).get(&url).call().unwrap_err();
        assert!(matches!(error, ureq::Error::RequireHttpsOnly(_)), "{error}");
        assert!(Registry::new(|_| None).agent.config().https_only());
    }

    #[test]
    fn an_image_goes_and_comes_back_even_with_cuts() {
        let listener = std::net::TcpListener::bind("localhost:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || serve(listener));
        let root = std::env::temp_dir().join(format!("silobox-push-{}", std::process::id()));
        let from = Store::open(&root.join("from")).unwrap();
        let to = Store::open(&root.join("to")).unwrap();
        let config = br#"{"os":"windows"}"#;
        let layer: Vec<u8> = (0..100_000_u32).flat_map(u32::to_le_bytes).collect();
        let part = |bytes: &[u8]| crate::Descriptor {
            media_type: "x".into(),
            digest: from.put(bytes).unwrap(),
            size: bytes.len() as u64,
        };
        let manifest = serde_json::to_string(&Manifest {
            config: part(config),
            layers: vec![part(&layer)],
        })
        .unwrap();
        let image: Reference = format!("localhost:{port}/app:1").parse().unwrap();
        let registry =
            |password: &'static str| Registry::new(move |_| Some(("ana".into(), password.into())));
        let refused = registry("otra").push(&image, &manifest, &from, |_| {});
        assert!(matches!(refused, Err(Error::SignIn(_))), "{refused:?}");
        registry("secreto").check(&image.registry).unwrap_err();
        let sent = AtomicUsize::new(0);
        let push = || {
            registry("secreto").push(&image, &manifest, &from, |_| {
                sent.fetch_add(1, Ordering::Relaxed);
            })
        };
        push().unwrap();
        // The second time everything is there.
        push().unwrap();
        assert_eq!(sent.load(Ordering::Relaxed), 2);
        let platform = Platform {
            os: "windows".into(),
            architecture: "amd64".into(),
            max_build: None,
        };
        let back = registry("secreto")
            .pull(&image, &platform, &to, &[], |_| {})
            .unwrap();
        let layer_back = std::fs::read(to.path(&back.manifest.layers[0].digest)).unwrap();
        assert!(layer_back == layer);

        // The same, as if it were of Docker Hub, from a mirror after one that does not answer.
        let other = Store::open(&root.join("other")).unwrap();
        let registry = registry("secreto")
            .with_mirrors(vec!["localhost:1".into(), format!("localhost:{port}")]);
        let image: Reference = "ana/app:1".parse().unwrap();
        let near: Reference = format!("localhost:{port}/ana/app:1").parse().unwrap();
        registry.push(&near, &manifest, &from, |_| {}).unwrap();
        registry
            .pull(&image, &platform, &other, &[], |_| {})
            .unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    #[ignore = "needs the network"]
    fn manifests_from_real_registries() {
        let registry = Registry::new(|_| None);
        for name in ["nanoserver:ltsc2025", "alpine"] {
            let image: Reference = name.parse().unwrap();
            let (kind, _) = registry.manifest(&image, &image.version).unwrap();
            assert!(kind.manifests.is_some(), "{name}");
        }
    }
}
