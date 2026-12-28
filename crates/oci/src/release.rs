//! The versions of a program that GitHub has, and the files of each one.
//!
//! What is downloaded comes from GitHub and nowhere else, ciphered in each step, and it is only
//! kept if its hash is the one that GitHub tells.

use std::io::{Read, Write};

use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::Error;

/// The place of the files, and those that it sends to.
const HOSTS: [&str; 3] = [
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];
/// The most that an answer can be.
const MOST: u64 = 16 << 20;
/// The most times that it can be sent to another place.
const STEPS: usize = 5;

/// A version that has been published.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Release {
    /// Its number, such as `v0.1.0`.
    #[serde(rename = "tag_name")]
    pub tag: String,
    /// What it brings.
    pub body: Option<String>,
    /// Its page.
    pub html_url: String,
    /// Nobody can see it yet.
    pub draft: bool,
    /// It is to be tried.
    pub prerelease: bool,
    /// Its files.
    pub assets: Vec<Asset>,
}

/// A file of a version.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Asset {
    /// Its name.
    pub name: String,
    /// Its size in bytes.
    pub size: u64,
    /// Its hash, as `sha256:` and the number.
    pub digest: Option<String>,
    /// Where it is.
    pub browser_download_url: String,
}

/// Where the versions are.
pub struct Releases {
    agent: ureq::Agent,
    api: String,
    /// The scheme and the places that files can come from.
    from: (&'static str, Vec<String>),
}

impl Releases {
    /// Those of a repository of GitHub, such as `someone/something`.
    pub fn new(repository: &str) -> Self {
        let api = format!("https://api.github.com/repos/{repository}/releases");
        Self::at(api, "https", HOSTS.map(String::from).into())
    }

    fn at(api: String, scheme: &'static str, hosts: Vec<String>) -> Self {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            // Each step is looked at here.
            .max_redirects(0)
            .timeout_connect(Some(std::time::Duration::from_secs(15)))
            .user_agent("silobox")
            .build();
        Self {
            agent: agent.into(),
            api,
            from: (scheme, hosts),
        }
    }

    fn ask(&self, url: &str) -> Result<Option<Vec<u8>>, Error> {
        let request = self.agent.get(url);
        let request = request.header("Accept", "application/vnd.github+json");
        let response = request.call().map_err(Box::new)?;
        match response.status().as_u16() {
            200 => {}
            404 => return Ok(None),
            403 | 429 => {
                let why = "GitHub does not want to answer more for now; try later";
                return Err(Error::Protocol(why.into()));
            }
            other => return Err(Error::Protocol(format!("{other} for {url}"))),
        }
        let mut text = Vec::new();
        let mut body = response.into_body().into_reader().take(MOST);
        body.read_to_end(&mut text)?;
        Ok(Some(text))
    }

    /// Those that there are, the last one first. Those that are only to be tried, if it is said.
    pub fn list(&self, also_to_try: bool) -> Result<Vec<Release>, Error> {
        // The list can be hours late, and the other one tells only one, and never of those that are
        // to be tried. If one of them answers, it is enough.
        let list = || -> Result<Vec<Release>, Error> {
            let text = self.ask(&format!("{}?per_page=50", self.api))?;
            Ok(text.map_or_else(|| Ok(Vec::new()), |t| serde_json::from_slice(&t))?)
        };
        let last = || -> Result<Option<Release>, Error> {
            let text = self.ask(&format!("{}/latest", self.api))?;
            Ok(text.map(|t| serde_json::from_slice(&t)).transpose()?)
        };
        let mut all = match (list(), last()) {
            (Ok(mut all), last) => {
                all.extend(last.ok().flatten());
                all
            }
            (Err(_), Ok(Some(last))) => vec![last],
            (Err(error), _) => return Err(error),
        };
        all.retain(|r| !r.draft && (also_to_try || !r.prerelease) && version(&r.tag).is_some());
        all.sort_by_key(|r| std::cmp::Reverse(version(&r.tag)));
        all.dedup_by(|a, b| a.tag == b.tag);
        Ok(all)
    }

    /// Whether a file can come from there.
    fn is_trusted(&self, url: &str) -> bool {
        let (scheme, hosts) = &self.from;
        let rest = url.strip_prefix(scheme);
        let Some(rest) = rest.and_then(|r| r.strip_prefix("://")) else {
            return false;
        };
        let host = rest.split(['/', '?', '#', '\\']).next().unwrap_or(rest);
        hosts.iter().any(|h| h == host)
    }

    /// Downloads a file, and says what there is of it each time. It is not good until this ends
    /// well.
    pub fn fetch(
        &self,
        asset: &Asset,
        to: &mut impl Write,
        mut tell: impl FnMut(u64),
    ) -> Result<(), Error> {
        let wrong = |why: String| Error::Protocol(format!("{}: {why}", asset.name));
        let digest = asset.digest.as_deref();
        let digest = digest.and_then(|d| d.strip_prefix("sha256:"));
        let digest = digest.filter(|d| d.len() == 64);
        let digest = digest.ok_or_else(|| wrong("GitHub does not tell its hash".into()))?;
        let mut url = asset.browser_download_url.clone();
        let mut steps = 0..STEPS;
        let response = loop {
            if steps.next().is_none() || !self.is_trusted(&url) {
                return Err(wrong(format!("it is in {url}, which is not of GitHub")));
            }
            let response = self.agent.get(&url).call().map_err(Box::new)?;
            let status = response.status();
            if status.is_success() {
                break response;
            }
            let next = response.headers().get("location");
            match next.and_then(|n| n.to_str().ok()) {
                Some(next) if status.is_redirection() => url = next.to_owned(),
                _ => return Err(wrong(status.to_string())),
            }
        };
        // Not one byte more than what it says.
        let mut from = response.into_body().into_reader().take(asset.size + 1);
        let (mut hash, mut done) = (Sha256::new(), 0);
        let mut buffer = vec![0; 64 << 10];
        loop {
            let size = from.read(&mut buffer)?;
            if size == 0 {
                break;
            }
            hash.update(&buffer[..size]);
            to.write_all(&buffer[..size])?;
            done += size as u64;
            tell(done);
        }
        let found: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if done != asset.size || !found.eq_ignore_ascii_case(digest) {
            return Err(wrong("what has arrived is not what was published".into()));
        }
        Ok(())
    }
}

/// What a version is worth: its numbers, whether it has nothing after them, and what it has.
pub type Version = ([u32; 3], bool, Vec<(u32, String)>);

/// The numbers of a version, such as `v0.2.0-beta.1`, that can be put in order. One without the
/// last part goes after all those with it.
pub fn version(text: &str) -> Option<Version> {
    let text = text.strip_prefix('v').unwrap_or(text);
    let text = text.split('+').next()?;
    let (numbers, rest) = text.split_once('-').unwrap_or((text, ""));
    let mut numbers = numbers.split('.').map(|n| n.parse().ok());
    let all = [numbers.next()??, numbers.next()??, numbers.next()??];
    let rest: Vec<_> = rest
        .split('.')
        .filter(|p| !p.is_empty())
        // Numbers go before words, and by what they are worth.
        .map(|p| match p.parse() {
            Ok(number) => (number, String::new()),
            Err(_) => (u32::MAX, p.to_owned()),
        })
        .collect();
    numbers
        .next()
        .is_none()
        .then_some((all, rest.is_empty(), rest))
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::Arc;

    use super::*;

    #[test]
    fn versions_go_by_their_numbers() {
        let all = [
            "0.1.0-beta.2",
            "v0.1.0-beta.10",
            "v0.1.0",
            "v0.1.9",
            "v0.1.10",
            "v0.2.0-rc",
            "1.0.0",
        ];
        for pair in all.windows(2) {
            assert!(version(pair[0]) < version(pair[1]), "{pair:?}");
        }
        assert_eq!(version("v1.2.3"), version("1.2.3+build"));
        for text in ["", "v", "1.2", "1.2.3.4", "one.2.3", "history-2024"] {
            assert_eq!(version(text), None, "{text}");
        }
    }

    /// Answers each path with what there is for it: how, where else to go, and with what.
    fn serve(all: Vec<(&'static str, u16, String, Vec<u8>)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let own = listener.local_addr().unwrap().to_string();
        let all = Arc::new(all);
        let me = own.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                let first = lines.next().unwrap().unwrap();
                while lines.next().is_some_and(|l| !l.unwrap().is_empty()) {}
                let path = first.split(' ').nth(1).unwrap();
                let found = all.iter().find(|a| a.0 == path);
                let (status, to, body) = match found {
                    Some((_, status, to, body)) => (*status, to.as_str(), body.as_slice()),
                    None => (404, "", &b""[..]),
                };
                let to = to.replace("HERE", &me);
                let text = String::from_utf8(body.to_vec());
                let body = text.map_or(body.to_vec(), |t| t.replace("HERE", &me).into_bytes());
                let size = body.len();
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} x\r\nlocation: {to}\r\ncontent-length: {size}\r\nconnection: close\r\n\r\n"
                );
                let _ = stream.write_all(&body);
            }
        });
        own
    }

    fn at(own: &str) -> Releases {
        Releases::at(format!("http://{own}/r"), "http", vec![own.to_owned()])
    }

    fn sum(bytes: &[u8]) -> String {
        let all = Sha256::digest(bytes);
        format!(
            "sha256:{}",
            all.iter().map(|b| format!("{b:02x}")).collect::<String>()
        )
    }

    #[test]
    fn the_last_one_goes_first() {
        let list = r#"[{"tag_name":"v0.1.9"},{"tag_name":"v0.3.0","draft":true},
            {"tag_name":"v0.2.0-beta","prerelease":true,"body":null},{"tag_name":"other"}]"#;
        let own = serve(vec![
            ("/r?per_page=50", 200, String::new(), list.into()),
            (
                "/r/latest",
                200,
                String::new(),
                br#"{"tag_name":"v0.1.10"}"#.into(),
            ),
        ]);
        let tags = |also| -> Vec<String> {
            let all = at(&own).list(also).unwrap();
            all.into_iter().map(|r| r.tag).collect()
        };
        assert_eq!(tags(false), ["v0.1.10", "v0.1.9"]);
        assert_eq!(tags(true), ["v0.2.0-beta", "v0.1.10", "v0.1.9"]);
    }

    #[test]
    fn one_that_has_none_is_not_a_mistake() {
        assert!(at(&serve(Vec::new())).list(true).unwrap().is_empty());
    }

    #[test]
    fn only_what_was_published_is_taken() {
        let good = b"the program".to_vec();
        let own = serve(vec![
            ("/good", 302, "http://HERE/file".into(), Vec::new()),
            ("/file", 200, String::new(), good.clone()),
            ("/away", 302, "http://example.invalid/file".into(), vec![]),
            ("/round", 302, "http://HERE/round".into(), Vec::new()),
        ]);
        let asset = |path: &str, bytes: &[u8]| Asset {
            name: "x".into(),
            size: bytes.len() as u64,
            digest: Some(sum(bytes)),
            browser_download_url: format!("http://{own}{path}"),
        };
        let fetch = |asset: &Asset| {
            let mut to = Vec::new();
            at(&own).fetch(asset, &mut to, |_| ()).map(|()| to)
        };
        assert_eq!(fetch(&asset("/good", &good)).unwrap(), good);
        assert!(fetch(&asset("/file", b"the pr0gram")).is_err());
        assert!(fetch(&asset("/file", b"the")).is_err());
        for path in ["/away", "/round", "/none"] {
            assert!(fetch(&asset(path, &good)).is_err(), "{path}");
        }
        let without = Asset {
            digest: None,
            ..asset("/file", &good)
        };
        assert!(fetch(&without).is_err());
    }

    #[test]
    fn only_github_is_trusted() {
        let github = Releases::new("a/b");
        assert!(github.is_trusted("https://github.com/a/b/x.zip"));
        for url in [
            "http://github.com/a",
            "https://github.com.example.com/a",
            "https://github.com@example.com/a",
            "https://github.com:444/a",
            "https://example.com/github.com",
            "github.com/a",
        ] {
            assert!(!github.is_trusted(url), "{url}");
        }
    }
}
