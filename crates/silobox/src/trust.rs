//! Whom images have to be signed by.
//!
//! What is said here holds for everything that comes from a registry afterwards: without a good
//! signature nothing of the image is downloaded. If the list cannot be read, neither.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use silobox_oci::{Error, Key, Reference, Signer};

use crate::Failure;
use crate::arguments::{Options, UsageError, parse_platform};
use crate::home::{Home, Os, architecture, own_folder, platform, registry};
use crate::manage::print_line;
use crate::sif;

/// Images whose name starts with `prefix` need the signature of `key`, or of another with the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Rule {
    prefix: String,
    /// The file as it was, in PEM.
    key: String,
}

/// The rule for the files of Apptainer, wherever they are.
const FILES: &str = ".sif";

fn place() -> Result<PathBuf, Failure> {
    Ok(own_folder()?.join("trust.json"))
}

fn rules() -> Result<Vec<Rule>, Failure> {
    let path = place()?;
    match fs::read(&path) {
        Ok(text) => {
            Ok(serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", path.display()))?)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{}: {e}", path.display()).into()),
    }
}

/// Changes the list, all of it or nothing.
fn change<T>(how: impl FnOnce(&mut Vec<Rule>) -> T) -> Result<T, Failure> {
    let _lock = Home::linux()?.lock()?;
    let (path, mut all) = (place()?, rules()?);
    let result = how(&mut all);
    let partial = path.with_extension("partial");
    fs::write(&partial, serde_json::to_vec_pretty(&all)?)?;
    fs::rename(&partial, &path)?;
    Ok(result)
}

/// The start of the names of images that somebody means, whole: the registry, and what follows if
/// there is something. With a bar at the end it is a folder of images, and so is a registry alone.
fn whole(prefix: &str) -> Result<String, UsageError> {
    if prefix == FILES {
        return Ok(prefix.into());
    }
    let folder = prefix.trim_end_matches('/');
    let host = folder.split(':').next().unwrap_or_default();
    let is_registry = !folder.contains('/') && (host == "localhost" || host.contains('.'));
    let is_folder = is_registry || folder != prefix;
    let text = format!("{folder}{}", if is_folder { "/x" } else { "" });
    let image: Reference = text
        .parse()
        .map_err(|_| UsageError(format!("{prefix}: not the start of the name of an image")))?;
    let name = format!("{}/{}", image.registry, image.repository);
    // What goes after the name is lost.
    let is_whole = name.ends_with(&text);
    let name = if is_folder {
        name.strip_suffix("/x")
    } else {
        Some(&*name)
    };
    name.filter(|_| is_whole).map(str::to_owned).ok_or_else(|| {
        let why = "signatures are for all the versions, so it goes without one";
        UsageError(format!("{prefix}: {why}"))
    })
}

/// Those that say something of an image: of the prefixes that it has, only the longest one counts.
fn of<'a>(all: &'a [Rule], image: &Reference) -> Vec<&'a Rule> {
    let name = format!("{}/{}", image.registry, image.repository);
    let has = |rule: &&Rule| {
        let rest = name.strip_prefix(&rule.prefix);
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    let longest = all.iter().filter(has).map(|r| r.prefix.len()).max();
    let mut good: Vec<_> = all.iter().filter(has).collect();
    good.retain(|r| Some(r.prefix.len()) == longest);
    good
}

/// The keys that an image needs one of. If there are none, it does not need any.
pub fn keys(image: &Reference) -> Result<Vec<Key>, Failure> {
    let all = rules()?;
    let keys = of(&all, image).into_iter().map(|r| Key::read(&r.key));
    Ok(keys.collect::<Result<_, Error>>()?)
}

/// The keys for the files of Apptainer, as they were given.
pub fn told_of_files() -> Result<String, Failure> {
    let all = rules()?.into_iter().filter(|r| r.prefix == FILES);
    Ok(all.map(|r| r.key).collect())
}

/// Those that a file of Apptainer needs one of, in the same way.
pub fn keys_of_files() -> Result<Vec<Key>, Failure> {
    let all = rules()?;
    let all = all.iter().filter(|r| r.prefix == FILES);
    let keys = all.map(|r| Key::read(&r.key));
    Ok(keys.collect::<Result<_, Error>>()?)
}

fn read(path: &str) -> Result<String, Failure> {
    let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    Key::read(&text).map_err(|e| format!("{path}: {e}"))?;
    Ok(text)
}

/// `silobox trust`.
pub fn trust(arguments: &[String]) -> Result<(), Failure> {
    let Some((order, rest)) = arguments.split_first() else {
        return Err(UsageError("trust needs add, ls or rm".into()).into());
    };
    match order.as_str() {
        "add" => {
            let options = Options::parse(rest, &[], &["--key"])?;
            let prefix = whole(&options.names(1..=1)?[0])?;
            let key = options.value("--key");
            let key = read(key.ok_or_else(|| UsageError("trust add needs --key FILE".into()))?)?;
            if prefix != FILES && Key::read(&key)?.print().is_some() {
                let why =
                    "keys of OpenPGP are only for the files of Apptainer: silobox trust add .sif";
                return Err(UsageError(why.into()).into());
            }
            let rule = Rule { prefix, key };
            let name = rule.prefix.clone();
            change(|all| {
                if !all.contains(&rule) {
                    all.push(rule);
                }
            })?;
            print_line(&name);
        }
        "ls" => {
            Options::parse(rest, &[], &[])?.names(0..=0)?;
            for rule in rules()? {
                if let Some(print) = Key::read(&rule.key)?.print() {
                    print_line(&format!("{}  {print}", rule.prefix));
                    continue;
                }
                let lines = rule.key.lines().filter(|l| !l.starts_with('-'));
                let key: String = lines.map(str::trim).collect();
                print_line(&format!("{}  {key}", rule.prefix));
            }
        }
        "rm" => {
            let options = Options::parse(rest, &[], &[])?;
            for prefix in options.names(1..=usize::MAX)? {
                let prefix = whole(prefix)?;
                let count = change(|all| {
                    let before = all.len();
                    all.retain(|r| r.prefix != prefix);
                    before - all.len()
                })?;
                if count == 0 {
                    return Err(format!("{prefix} needs no signature").into());
                }
                print_line(&prefix);
            }
        }
        other => return Err(UsageError(format!("trust has no {other}")).into()),
    }
    Ok(())
}

/// `silobox sign`.
pub fn sign(arguments: &[String]) -> Result<(), Failure> {
    let options = Options::parse(arguments, &[], &["--key"])?;
    let name = &options.names(1..=1)?[0];
    let key = options.value("--key");
    let key =
        key.ok_or_else(|| UsageError("sign needs --key FILE, a private key in PEM".into()))?;
    if !name.ends_with(FILES) {
        let why = "only files .sif are signed here: for images in a registry there is cosign";
        return Err(UsageError(format!("{name}: {why}")).into());
    }
    let text = fs::read_to_string(key).map_err(|e| format!("{key}: {e}"))?;
    let signer = Signer::read(&text).map_err(|e| format!("{key}: {e}"))?;
    sif::sign(Path::new(name), &signer)?;
    print_line(name);
    Ok(())
}

/// `silobox verify`.
pub fn verify(arguments: &[String]) -> Result<(), Failure> {
    let options = Options::parse(arguments, &[], &["--key", "--platform"])?;
    let name = &options.names(1..=1)?[0];
    let path = Path::new(name);
    if name.ends_with(FILES) && path.is_file() {
        let keys = match options.value("--key") {
            Some(key) => vec![Key::read(&read(key)?)?],
            None => keys_of_files()?,
        };
        if keys.is_empty() {
            let why =
                "nobody is trusted for these files: use --key FILE, or silobox trust add .sif";
            return Err(format!("{name}: {why}").into());
        }
        sif::verify(path, &keys)?;
        print_line(name);
        return Ok(());
    }
    let image: Reference = name.parse()?;
    let keys = match options.value("--key") {
        Some(path) => vec![Key::read(&read(path)?)?],
        None => keys(&image)?,
    };
    if keys.is_empty() {
        let why = "nobody is trusted for it: use --key FILE, or silobox trust add";
        return Err(format!("{image}: {why}").into());
    }
    let wanted = options
        .value("--platform")
        .map(parse_platform)
        .transpose()?;
    let (os, processor) = wanted.map_or((Os::Linux, None), |w| (w.os, w.processor));
    let platform = platform(os, processor.unwrap_or(architecture()));
    let digest = registry().verify(&image, &platform, &keys)?;
    print_line(&digest.to_string());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prefix_goes_by_whole_parts() {
        let rule = |prefix: &str, key: &str| Rule {
            prefix: whole(prefix).unwrap(),
            key: key.into(),
        };
        let all = [
            rule("ghcr.io/me", "a"),
            rule("ghcr.io/me/", "b"),
            rule("ghcr.io/me/app", "c"),
            rule("alpine", "d"),
            rule("localhost:5000", "e"),
        ];
        let of = |image: &str| -> String {
            let found = of(&all, &image.parse().unwrap());
            found.iter().map(|r| r.key.as_str()).collect()
        };
        assert_eq!(of("ghcr.io/me/other:2"), "ab");
        assert_eq!(
            (of("ghcr.io/me/app"), of("ghcr.io/me/app/x")),
            ("c".into(), "c".into())
        );
        assert_eq!(
            (of("ghcr.io/mean/app"), of("ghcr.io/me/apple")),
            (String::new(), "ab".into())
        );
        assert_eq!(
            (of("alpine:3"), of("me/alpine")),
            ("d".into(), String::new())
        );
        assert_eq!(
            of(
                "localhost:5000/x@sha256:1111111111111111111111111111111111111111111111111111111111111111"
            ),
            "e"
        );
    }

    #[test]
    fn a_prefix_is_a_name() {
        assert_eq!(whole("docker.io").unwrap(), "docker.io");
        assert_eq!(whole("me/app").unwrap(), "docker.io/me/app");
        assert_eq!(whole("me/").unwrap(), "docker.io/me");
        assert_eq!(whole("box:5000/").unwrap(), "box:5000");
        for bad in ["", "/", "alpine:3", "ghcr.io/me/app:1", "UP/x", "a//b"] {
            assert!(whole(bad).is_err(), "{bad}");
        }
    }
}
