//! Repositories of git that a build asks for. Only which commit is wanted is asked from here. The rest
//! is done by git itself, in a container, as repositories have more than once been a way to do harm to
//! whoever clones them.

use std::io::Read;

use silobox_oci::download;

use crate::Failure;

/// The image that has git.
pub const IMAGE: &str = "docker.io/alpine/git:latest";

/// Leaves the files in `/tree`. It is given the address, the commit, and whether git's own are wanted.
pub const CLONE: &str = r#"set -e
git init -q /tree; cd /tree; git remote add origin "$1"
git fetch -q --depth 1 origin "$2" 2>/dev/null || git fetch -q origin
git checkout -q "$2"; git submodule update -q --init --recursive --depth 1
[ "$3" = true ] || find . -name .git -prune -exec rm -rf {} +"#;

/// Nobody is asked for a password, and what is in a repository only comes from the network.
pub const ENVIRONMENT: [(&str, &str); 2] = [
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_ALLOW_PROTOCOL", "http:https"),
];

/// The most that the names of a repository can take.
const MOST: u64 = 256 << 20;

/// `ADDRESS.git#REFERENCE:FOLDER`.
#[derive(Debug, PartialEq, Eq)]
pub struct Repository<'a> {
    pub url: &'a str,
    reference: Option<&'a str>,
    folder: &'a str,
}

impl<'a> Repository<'a> {
    /// Nothing if it is not the address of one.
    pub fn parse(text: &'a str) -> Option<Self> {
        let (url, rest) = text.split_once('#').unwrap_or((text, ""));
        let is_web = url.starts_with("https://") || url.starts_with("http://");
        if !is_web || !url.ends_with(".git") {
            return None;
        }
        let (reference, folder) = rest.split_once(':').unwrap_or((rest, ""));
        Some(Self {
            url,
            reference: Some(reference).filter(|r| !r.is_empty()),
            folder,
        })
    }

    /// Where the wanted files are in the container.
    pub fn path(&self) -> Result<String, Failure> {
        if self.folder.split('/').any(|p| p == "..") {
            return Err(
                format!("{}: a folder of a repository cannot have `..`", self.folder).into(),
            );
        }
        Ok(format!("/tree/{}", self.folder.trim_matches('/')))
    }

    /// The commit that is wanted now.
    pub fn commit(&self) -> Result<String, Failure> {
        if let Some(commit) = self.reference.filter(|r| is_commit(r)) {
            return Ok(commit.to_ascii_lowercase());
        }
        let list = format!("{}/info/refs?service=git-upload-pack", self.url);
        let ask = || -> Result<Vec<u8>, Failure> {
            let mut text = Vec::new();
            download(&list)?.take(MOST).read_to_end(&mut text)?;
            Ok(text)
        };
        // Now and then a connection is cut.
        let text = ask().or_else(|_| ask())?;
        find(&text, self.reference).ok_or_else(|| {
            let wanted = self.reference.unwrap_or("HEAD");
            format!(
                "{}: it has no branch, tag or whole commit called {wanted}",
                self.url
            )
            .into()
        })
    }
}

/// Whether it is the whole number of a commit.
pub fn is_commit(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The commit of a name, in what a server says that it has: lines with their size before.
fn find(list: &[u8], wanted: Option<&str>) -> Option<String> {
    let mut all = Vec::new();
    let mut rest = list;
    while let Some(size) = rest.get(..4) {
        let size = usize::from_str_radix(std::str::from_utf8(size).ok()?, 16).ok()?;
        // Those of less than four are marks.
        let line = rest.get(4..size.max(4))?;
        rest = &rest[size.max(4)..];
        // What the server can do is after the first name.
        let line = line.split(|b| *b == 0).next().unwrap_or_default();
        let line = std::str::from_utf8(line).unwrap_or_default().trim_end();
        all.extend(line.split_once(' ').filter(|(commit, _)| is_commit(commit)));
    }
    let names = match wanted {
        None => vec!["HEAD".into()],
        // Tags with a text of their own say after it which commit they are.
        Some(name) => vec![
            format!("refs/heads/{name}"),
            format!("refs/tags/{name}^{{}}"),
            format!("refs/tags/{name}"),
            format!("{name}^{{}}"),
            name.into(),
        ],
    };
    let of = |name: &String| all.iter().find(|(_, n)| n == name);
    names
        .iter()
        .find_map(of)
        .map(|(commit, _)| (*commit).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_understood() {
        let of = |text| Repository::parse(text).map(|r| (r.url, r.reference, r.folder));
        let url = "https://a.b/c.git";
        assert_eq!(of(url), Some((url, None, "")));
        assert_eq!(
            of("https://a.b/c.git#v1:d/e"),
            Some((url, Some("v1"), "d/e"))
        );
        assert_eq!(of("https://a.b/c.git#:d"), Some((url, None, "d")));
        for other in [
            "https://a.b/c",
            "file:///c.git",
            "git@a.b:c.git",
            "https://a.b/c#x.git",
            "c.git",
        ] {
            assert_eq!(of(other), None, "{other}");
        }
        assert!(
            Repository::parse("https://a.b/c.git#x:../y")
                .unwrap()
                .path()
                .is_err()
        );
        assert_eq!(
            Repository::parse("https://a.b/c.git#x:/y/")
                .unwrap()
                .path()
                .unwrap(),
            "/tree/y"
        );
    }

    #[test]
    fn a_commit_is_found_by_its_name() {
        let [one, two, three] = ["1", "2", "3"].map(|c| c.repeat(40));
        let mut list = b"001e# service=git-upload-pack\n0000".to_vec();
        for line in [
            format!("{one} HEAD\0multi_ack thin-pack\n"),
            format!("{one} refs/heads/main\n"),
            format!("{two} refs/tags/v1\n"),
            format!("{three} refs/tags/v1^{{}}\n"),
        ] {
            list.extend(format!("{:04x}{line}", line.len() + 4).bytes());
        }
        list.extend(b"0000");
        for (name, wanted) in [
            (None, Some(&one)),
            (Some("main"), Some(&one)),
            (Some("v1"), Some(&three)),
            (Some("refs/heads/main"), Some(&one)),
            (Some("v2"), None),
        ] {
            assert_eq!(find(&list, name).as_ref(), wanted, "{name:?}");
        }
        for size in 0..list.len() {
            find(&list[..size], Some("v2"));
        }
    }
}
