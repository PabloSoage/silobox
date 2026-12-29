//! `silobox scan`: which known flaws the packages of an image have.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use serde_json::{Value, json};
use silobox_oci::{Flaw, Package, Severity};

use crate::arguments::Options;
use crate::home::Home;
use crate::made_of::{self, Part};
use crate::manage::{print_line, table};
use crate::{Failure, rpm};

/// The biggest file of which something is read.
const MOST: u64 = 512 << 20;
/// What Go leaves in its programs before saying what they are made of.
const GO: &[u8] = b"\xff Go buildinf:";

/// What is read of an image: for each file, the packages that it tells of. Those that are in a
/// layer and not in the ones over it do not count.
#[derive(Default)]
pub struct Found {
    texts: BTreeMap<String, Vec<u8>>,
    programs: BTreeMap<String, Vec<Part>>,
    /// Archives of Java that do not say what they are.
    silent: BTreeMap<String, usize>,
}

const RELEASES: [&str; 2] = ["etc/os-release", "usr/lib/os-release"];
const APK: [&str; 2] = ["lib/apk/db/installed", "usr/lib/apk/db/installed"];
const DPKG: &str = "var/lib/dpkg/status";
const RPM: [&str; 6] = [
    "var/lib/rpm/rpmdb.sqlite",
    "usr/lib/sysimage/rpm/rpmdb.sqlite",
    // Those of before `SQLite`, and of SUSE.
    "var/lib/rpm/Packages",
    "usr/lib/sysimage/rpm/Packages",
    "var/lib/rpm/Packages.db",
    "usr/lib/sysimage/rpm/Packages.db",
];

fn is_wanted(path: &str) -> bool {
    let is_module = |rest: &str| {
        let name = rest.strip_suffix("/package.json").unwrap_or("/");
        name.split('/').count() == 1 + usize::from(name.starts_with('@'))
    };
    [&RELEASES[..], &APK, &RPM, &[DPKG]]
        .concat()
        .contains(&path)
        // Images without a manager, such as distroless.
        || path
            .strip_prefix("var/lib/dpkg/status.d/")
            .is_some_and(|n| !n.ends_with(".md5sums"))
        || path.ends_with(".dist-info/METADATA")
        || path
            .rsplit_once("node_modules/")
            .is_some_and(|(_, rest)| is_module(rest))
}

impl Found {
    /// Reads a layer, over the ones before.
    pub fn add(&mut self, layer: impl Read) -> Result<(), Failure> {
        let mut archive = tar::Archive::new(layer);
        // What a layer takes away is of those below, wherever it says it.
        let (mut texts, mut programs) = (BTreeMap::new(), BTreeMap::new());
        let mut silent = BTreeMap::new();
        for entry in archive.entries()? {
            let entry = entry?;
            let bytes = entry.path_bytes().into_owned();
            let path = String::from_utf8_lossy(&bytes);
            let path = path.trim_start_matches("./").trim_matches('/').to_owned();
            let (above, name) = path.rsplit_once('/').unwrap_or(("", &path));
            let above = if above.is_empty() {
                String::new()
            } else {
                format!("{above}/")
            };
            if name == ".wh..wh..opq" {
                self.forget(&above, None);
                continue;
            }
            if let Some(gone) = name.strip_prefix(".wh.") {
                let gone = format!("{above}{gone}");
                self.forget(&format!("{gone}/"), Some(&gone));
                continue;
            }
            let kind = entry.header().entry_type();
            if kind.is_dir() {
                continue;
            }
            self.forget(&format!("{path}/"), Some(&path));
            if !kind.is_file() || entry.size() > MOST {
                continue;
            }
            let may_run = entry.header().mode().is_ok_and(|m| m & 0o111 != 0);
            if is_wanted(&path) {
                let mut text = Vec::new();
                entry.take(MOST).read_to_end(&mut text)?;
                texts.insert(path, text);
            } else if made_of::is_java(&path) {
                let mut bytes = Vec::new();
                entry.take(MOST).read_to_end(&mut bytes)?;
                let (parts, others) = made_of::of_java(&bytes, MOST);
                if others > 0 {
                    silent.insert(path.clone(), others);
                }
                programs.insert(path, parts);
            } else if may_run {
                let parts = program(entry.take(MOST))?;
                if !parts.is_empty() {
                    programs.insert(path, parts);
                }
            }
        }
        self.texts.extend(texts);
        self.programs.extend(programs);
        self.silent.extend(silent);
        Ok(())
    }

    fn forget(&mut self, folder: &str, file: Option<&str>) {
        let stays = |path: &String| !path.starts_with(folder) && Some(path.as_str()) != file;
        self.texts.retain(|path, _| stays(path));
        self.programs.retain(|path, _| stays(path));
        self.silent.retain(|path, _| stays(path));
    }

    /// The packages that there are, and what could not be looked at.
    pub fn packages(&self) -> (BTreeSet<Package>, Vec<String>) {
        let text = |path: &str| self.texts.get(path).map(|b| String::from_utf8_lossy(b));
        let release = RELEASES.iter().find_map(|p| text(p)).unwrap_or_default();
        let field = |name: &str| {
            let value = release.lines().find_map(|l| l.strip_prefix(name))?;
            Some(value.trim_matches(['"', '\'']).to_owned())
        };
        let (id, version) = (
            field("ID=").unwrap_or_default(),
            field("VERSION_ID=").unwrap_or_default(),
        );
        let system = ecosystem(&id, &version, field("VERSION=").as_deref());
        let (mut out, mut unknown) = (BTreeSet::new(), Vec::new());
        let mut add = |ecosystem: &str, name: &str, version: &str| {
            if !name.is_empty() && !version.is_empty() {
                out.insert(Package {
                    ecosystem: ecosystem.into(),
                    name: name.into(),
                    version: version.into(),
                });
            }
        };
        let mut of_system = Vec::new();
        for path in APK {
            of_system.extend(text(path).iter().flat_map(|t| apk(t)));
        }
        for (path, bytes) in &self.texts {
            if path == DPKG || path.starts_with("var/lib/dpkg/status.d/") {
                of_system.extend(dpkg(&String::from_utf8_lossy(bytes)));
            } else if RPM.contains(&path.as_str()) {
                match rpm::installed(bytes) {
                    Some(all) => of_system.extend(all.into_iter().map(|p| (p.name, p.version))),
                    None => unknown.push(format!("{path} is not understood")),
                }
            } else if path.ends_with(".dist-info/METADATA") {
                let text = String::from_utf8_lossy(bytes);
                let head = text.split("\n\n").next().unwrap_or_default();
                add(
                    "PyPI",
                    &python_name(head_field(head, "Name")),
                    head_field(head, "Version"),
                );
            } else if path.ends_with("/package.json") {
                let about: Value = serde_json::from_slice(bytes).unwrap_or_default();
                let field = |name: &str| about[name].as_str().unwrap_or_default();
                add("npm", field("name"), field("version"));
            }
        }
        match &system {
            Some(system) => of_system.iter().for_each(|(n, v)| add(system, n, v)),
            None if of_system.is_empty() => {}
            None => unknown.push(format!(
                "nobody tells of the flaws of the {} packages of {id} {version}",
                of_system.len()
            )),
        }
        for (ecosystem, name, version) in self.programs.values().flatten() {
            add(ecosystem, name, version);
        }
        let silent: usize = self.silent.values().sum();
        if silent > 0 {
            unknown.push(format!(
                "{silent} archives of Java do not say what they are"
            ));
        }
        (out, unknown)
    }
}

/// How OSV calls a distribution.
fn ecosystem(id: &str, version: &str, whole: Option<&str>) -> Option<String> {
    let mut parts = version.split('.');
    let (first, second) = (parts.next().unwrap_or_default(), parts.next());
    let is_long = whole.is_some_and(|w| w.contains("LTS"));
    Some(match id {
        "alpine" => format!("Alpine:v{first}.{}", second?),
        "debian" if !first.is_empty() => format!("Debian:{first}"),
        "ubuntu" if is_long => format!("Ubuntu:{version}:LTS"),
        "ubuntu" => format!("Ubuntu:{version}"),
        "rhel" if !first.is_empty() => format!("Red Hat:{version}"),
        "rocky" => format!("Rocky Linux:{first}"),
        "almalinux" => format!("AlmaLinux:{first}"),
        "opensuse-leap" => format!("openSUSE:Leap {version}"),
        "opensuse-tumbleweed" => "openSUSE:Tumbleweed".into(),
        "wolfi" => "Wolfi".into(),
        "chainguard" => "Chainguard".into(),
        _ => return None,
    })
}

/// The value of a field, in the way of the headers of mail.
fn head_field<'a>(text: &'a str, name: &str) -> &'a str {
    text.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
        .map_or("", str::trim)
}

/// All the ways in which a name can be written are the same one.
fn python_name(name: &str) -> String {
    let parts = name.split(['-', '_', '.']).filter(|p| !p.is_empty());
    parts.collect::<Vec<_>>().join("-").to_ascii_lowercase()
}

/// Flaws are told of the package of the source, that several can come from.
fn apk(text: &str) -> Vec<(String, String)> {
    let one = |part: &str| {
        let field = |name: &str| part.lines().find_map(|l| l.strip_prefix(name));
        let name = field("o:").or_else(|| field("P:"))?;
        Some((name.to_owned(), field("V:")?.to_owned()))
    };
    text.split("\n\n").filter_map(one).collect()
}

fn dpkg(text: &str) -> Vec<(String, String)> {
    let one = |part: &str| {
        let status = head_field(part, "Status");
        if !status.is_empty() && !status.ends_with(" installed") {
            return None;
        }
        let (own, version) = (head_field(part, "Package"), head_field(part, "Version"));
        // `name`, or `name (version)` if it is not the same one.
        let source = head_field(part, "Source");
        let (name, other) = source.split_once(' ').unwrap_or((source, ""));
        let other = other.trim_matches(['(', ')', ' ']);
        let name = if name.is_empty() { own } else { name };
        let version = if other.is_empty() { version } else { other };
        Some((name.to_owned(), version.to_owned()))
    };
    text.split("\n\n").filter_map(one).collect()
}

/// What a program is made of, if it is one of Go or of Rust and says it.
fn program(mut file: impl Read) -> Result<Vec<Part>, Failure> {
    let mut start = [0; 4];
    if file.read_exact(&mut start).is_err() || start != *b"\x7fELF" {
        return Ok(Vec::new());
    }
    let mut bytes = start.to_vec();
    file.read_to_end(&mut bytes)?;
    if let Some(parts) = made_of::of_rust(&bytes, MOST) {
        return Ok(parts);
    }
    let modules = go_info(&bytes).unwrap_or_default().into_iter();
    Ok(modules
        .map(|(name, version)| ("Go", name, version))
        .collect())
}

/// The modules of a program of Go, and the version of Go.
fn go_info(bytes: &[u8]) -> Option<Vec<(String, String)>> {
    let at = find(bytes, GO)?;
    let head = bytes.get(at..)?;
    // Since Go 1.18 the texts are here, and before they were somewhere else.
    if head.get(15)? & 2 == 0 {
        return None;
    }
    let mut rest = head.get(32..)?;
    let mut text = || {
        let mut size = 0_usize;
        for i in 0..5 {
            let byte = *rest.get(i)?;
            size |= usize::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                let out = rest.get(i + 1..(i + 1).checked_add(size)?)?;
                rest = &rest[i + 1 + size..];
                return Some(out);
            }
        }
        None
    };
    let version = std::str::from_utf8(text()?).ok()?;
    let version = version.strip_prefix("go")?.split(' ').next()?;
    let mut out = vec![("stdlib".to_owned(), version.to_owned())];
    // Between two marks of 16 bytes.
    let modules = text().unwrap_or_default();
    let modules = modules.get(16..modules.len().saturating_sub(16));
    let modules = String::from_utf8_lossy(modules.unwrap_or_default());
    let mut is_last_kept = false;
    for line in modules.lines() {
        let mut parts = line.split('\t');
        let kind = parts.next();
        let (Some(name), Some(version)) = (parts.next(), parts.next()) else {
            continue;
        };
        if kind == Some("=>") {
            // It is used in the place of the one before.
            if is_last_kept {
                out.pop();
            }
        } else if !matches!(kind, Some("dep" | "mod")) {
            continue;
        }
        is_last_kept = version.starts_with('v');
        if let Some(version) = version.strip_prefix('v') {
            out.push((name.to_owned(), version.to_owned()));
        }
    }
    Some(out)
}

fn find(all: &[u8], wanted: &[u8]) -> Option<usize> {
    // It is always at a multiple of 16, but not of the file for sure.
    let mut from = 0;
    while let Some(at) = all[from..].iter().position(|b| *b == wanted[0]) {
        if all[from + at..].starts_with(wanted) {
            return Some(from + at);
        }
        from += at + 1;
    }
    None
}

fn shown(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Unknown => "not said",
    }
}

/// Prints them, and says whether there are any that are as bad as what was asked for.
pub fn scan(arguments: &[String]) -> Result<bool, Failure> {
    let options = Options::parse(
        arguments,
        &["--fixed", "--json", "--packages"],
        &["--fail-on", "--severity"],
    )?;
    let name = &options.names(1..=1)?[0];
    let level = |option: &str| -> Result<Option<Severity>, Failure> {
        let Some(text) = options.value(option) else {
            return Ok(None);
        };
        Ok(Some(match text {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            "any" => Severity::Unknown,
            _ => {
                let why = format!("{option} is any, low, medium, high or critical, and not {text}");
                return Err(why.into());
            }
        }))
    };
    let (fail, least) = (level("--fail-on")?, level("--severity")?);
    let reference = name.parse()?;
    let home = Home::having_image(&reference)?;
    let _using = home.using()?;
    let image = home.store()?.image(&reference)?;
    let image = image.ok_or_else(|| format!("no such image: {name}"))?;
    if image.config.os == "windows" {
        return Err("only Linux images say which packages they have".into());
    }
    let mut found = Found::default();
    home.read_layers(&image.manifest.layers, |layer| found.add(layer))?;
    let (packages, unknown) = found.packages();
    for what in &unknown {
        eprintln!("silobox: {what}, so that has not been looked at");
    }
    if options.has("--packages") {
        if options.has("--json") {
            print_line(&serde_json::to_string_pretty(&packages)?);
        } else {
            let mut rows = vec![["PACKAGE", "VERSION", "OF"].map(String::from)];
            rows.extend(
                packages
                    .into_iter()
                    .map(|p| [p.name, p.version, p.ecosystem]),
            );
            print_line(table(&rows).trim_end());
        }
        return Ok(false);
    }
    if packages.is_empty() {
        return Err(
            "no packages have been found in the image, which does not mean that it has no flaws"
                .into(),
        );
    }
    eprintln!("silobox: asking osv.dev about {} packages", packages.len());
    let mut flaws = silobox_oci::known(&packages)?;
    let is_bad = fail.is_some_and(|f| flaws.iter().any(|flaw| flaw.severity >= f));
    flaws.retain(|f| {
        (!options.has("--fixed") || !f.fixed.is_empty()) && least.is_none_or(|l| f.severity >= l)
    });
    show(&flaws, options.has("--json"))?;
    Ok(is_bad)
}

fn show(flaws: &[Flaw], as_json: bool) -> Result<(), Failure> {
    if as_json {
        print_line(&serde_json::to_string_pretty(&json!(flaws))?);
        return Ok(());
    }
    if flaws.is_empty() {
        print_line(
            "No known flaws. If the distribution is no longer looked after, nobody tells of them.",
        );
        return Ok(());
    }
    let mut rows = vec![["SEVERITY", "PACKAGE", "VERSION", "FLAW", "FIXED IN"].map(String::from)];
    rows.extend(flaws.iter().map(|f| {
        // Of a notice about many, only some.
        let is_cve = |n: &&String| n.starts_with("CVE-");
        let all: Vec<_> = f.names.iter().filter(is_cve).map(String::as_str).collect();
        let names = match all.len() {
            0 => f.names.first().cloned().unwrap_or_default(),
            1..=3 => all.join(" "),
            more => format!("{} and {} more", all[..2].join(" "), more - 2),
        };
        let package = f.package.name.clone();
        let version = f.package.version.clone();
        let fixed = f.fixed.join(" or ");
        [shown(f.severity).into(), package, version, names, fixed]
    }));
    print_line(table(&rows).trim_end());
    let mut counts: BTreeMap<_, usize> = BTreeMap::new();
    for flaw in flaws {
        *counts.entry(std::cmp::Reverse(flaw.severity)).or_default() += 1;
    }
    let counts = counts.iter().map(|(s, n)| format!("{n} {}", shown(s.0)));
    eprintln!(
        "silobox: {} flaws: {}. Having one in a package does not always mean that it can be used.",
        flaws.len(),
        counts.collect::<Vec<_>>().join(", ")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layer(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for (path, bytes, mode) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(*mode);
            tar.append_data(&mut header, path, *bytes).unwrap();
        }
        tar.into_inner().unwrap()
    }

    fn all(found: &Found) -> Vec<String> {
        let (all, _) = found.packages();
        let text = |p: &Package| format!("{} {} {}", p.ecosystem, p.name, p.version);
        all.iter().map(text).collect()
    }

    #[test]
    fn packages_are_those_that_are_left() {
        let mut found = Found::default();
        let release = b"ID=debian\nVERSION_ID=\"13\"\n";
        let status = b"Package: libssl3\nStatus: install ok installed\nSource: openssl (3.5.1-1)\nVersion: 3.5.1-1+b1\n\n\
            Package: gone\nStatus: deinstall ok config-files\nVersion: 1\n\nPackage: bash\nStatus: install ok installed\nVersion: 5.2\n";
        let python = b"Metadata-Version: 2.1\nName: Foo_Bar\nVersion: 1.2\n\nVersion: 9\n";
        let mut go = b"\x7fELF--------------".to_vec();
        go.extend(GO);
        go.extend([8, 2]);
        go.resize(go.len() + 16, 0);
        go.extend(b"\x08go1.22.1");
        let modules = "0123456789abcdefpath\ta\nmod\ta\t(devel)\ndep\tb.org/b\tv1.0.0\th\ndep\tc\tv1\n=>\td\tv2.0.0\th\n0123456789abcdef";
        go.push(modules.len() as u8);
        go.extend(modules.as_bytes());
        let first = layer(&[
            ("etc/os-release", release, 0o644),
            (DPKG, status, 0o644),
            (
                "usr/lib/python3/site-packages/foo_bar-1.2.dist-info/METADATA",
                python,
                0o644,
            ),
            (
                "app/node_modules/@a/b/package.json",
                br#"{"name":"@a/b","version":"3.0.0"}"#,
                0o644,
            ),
            (
                "app/node_modules/@a/b/test/package.json",
                br#"{"name":"no","version":"1"}"#,
                0o644,
            ),
            ("usr/bin/tool", &go, 0o755),
        ]);
        found.add(&first[..]).unwrap();
        assert_eq!(
            all(&found),
            [
                "Debian:13 bash 5.2",
                "Debian:13 openssl 3.5.1-1",
                "Go b.org/b 1.0.0",
                "Go d 2.0.0",
                "Go stdlib 1.22.1",
                "PyPI foo-bar 1.2",
                "npm @a/b 3.0.0",
            ]
        );
        let second = layer(&[
            ("app/.wh.node_modules", b"", 0o644),
            ("usr/bin/tool", b"#!/bin/sh", 0o755),
            ("usr/lib/python3/site-packages/.wh..wh..opq", b"", 0o644),
        ]);
        found.add(&second[..]).unwrap();
        assert_eq!(
            all(&found),
            ["Debian:13 bash 5.2", "Debian:13 openssl 3.5.1-1"]
        );
    }

    #[test]
    fn distributions_have_the_name_of_osv() {
        let name = |id, version, whole| ecosystem(id, version, whole).unwrap_or_default();
        assert_eq!(name("alpine", "3.25.1", None), "Alpine:v3.25");
        assert_eq!(
            name("ubuntu", "24.04", Some("24.04.1 LTS (Noble)")),
            "Ubuntu:24.04:LTS"
        );
        assert_eq!(name("ubuntu", "25.10", Some("25.10 (Q)")), "Ubuntu:25.10");
        assert_eq!(name("rocky", "9.5", None), "Rocky Linux:9");
        assert_eq!(name("mine", "1", None), "");
    }

    #[test]
    fn programs_that_are_cut_do_no_harm() {
        let mut bytes = GO.to_vec();
        bytes.extend([8, 2]);
        bytes.resize(32, 0);
        bytes.extend(b"\xff\xff\xff\xff\x7fgo1");
        for size in 0..bytes.len() {
            assert!(go_info(&bytes[..size]).is_none());
        }
    }
}
