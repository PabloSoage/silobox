//! Asks [OSV](https://osv.dev), which gathers the known flaws of most distributions and languages,
//! which of them some packages have. It is told their names and versions, and nothing else.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::Error;

const API: &str = "https://api.osv.dev/v1";
/// The most packages that it takes at once.
const AT_ONCE: usize = 1000;
/// How many flaws are read at the same time.
const READERS: usize = 16;
/// The most that an answer can be.
const MOST: u64 = 64 << 20;

/// A package, as OSV knows it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Package {
    /// Who has it, such as `Debian:13`, `npm`, or `Red Hat:9.4`, that OSV has in several parts.
    pub ecosystem: String,
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
}

impl Package {
    /// All that OSV calls who has it.
    fn ecosystems(&self) -> Vec<String> {
        let Some(version) = self.ecosystem.strip_prefix("Red Hat:") else {
            return vec![self.ecosystem.clone()];
        };
        let major = version.split('.').next().unwrap_or_default();
        let all = |rest: String| format!("Red Hat:enterprise_linux:{major}{rest}");
        if matches!(major, "8" | "9") {
            return ["baseos", "appstream"]
                .map(|part| all(format!("::{part}")))
                .into();
        }
        // Each one tells only of what was mended in it, so those that came later count too. There are
        // eleven of each.
        (0..=10).map(|m| all(format!(".{m}"))).collect()
    }
}

/// How bad a flaw is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Nobody has said.
    Unknown,
    /// Hardly.
    Low,
    /// Somewhat.
    Medium,
    /// Quite.
    High,
    /// As bad as they come.
    Critical,
}

/// A flaw that a package has.
#[derive(Debug, Clone, Serialize)]
pub struct Flaw {
    /// The one that has it.
    pub package: Package,
    /// Its names, that of CVE first if it has it.
    pub names: Vec<String>,
    /// How bad it is.
    pub severity: Severity,
    /// The first versions without it, one for each branch.
    pub fixed: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Answers {
    results: Vec<Answer>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Answer {
    vulns: Vec<Id>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

/// Those that these packages have, the worst first.
pub fn known(packages: &BTreeSet<Package>) -> Result<Vec<Flaw>, Error> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(Duration::from_secs(120)))
        .user_agent("silobox")
        .build()
        .into();
    let mut found: BTreeMap<String, Vec<&Package>> = BTreeMap::new();
    let all: Vec<(&Package, String, Option<String>)> = packages
        .iter()
        .flat_map(|p| p.ecosystems().into_iter().map(move |e| (p, e, None)))
        .collect();
    for part in all.chunks(AT_ONCE) {
        let mut left = part.to_vec();
        while !left.is_empty() {
            let queries: Vec<_> = left
                .iter()
                .map(|(p, ecosystem, page)| {
                    let package = json!({"name": p.name, "ecosystem": ecosystem});
                    let mut query = json!({"package": package, "version": p.version});
                    if let Some(page) = page {
                        query["page_token"] = page.as_str().into();
                    }
                    query
                })
                .collect();
            let body = json!({"queries": queries}).to_string();
            let request = agent.post(format!("{API}/querybatch"));
            let request = request.header("Content-Type", "application/json");
            let answers: Answers = read(request.send(body.as_bytes()).map_err(Box::new)?)?;
            if answers.results.len() != left.len() {
                return Err(Error::Release("osv.dev answered something else".into()));
            }
            let mut next = Vec::new();
            for ((package, ecosystem, _), answer) in left.into_iter().zip(answers.results) {
                for flaw in answer.vulns {
                    let all = found.entry(flaw.id).or_default();
                    if !all.contains(&package) {
                        all.push(package);
                    }
                }
                if let Some(page) = answer.next_page_token {
                    next.push((package, ecosystem, Some(page)));
                }
            }
            left = next;
        }
    }
    let ids: Vec<_> = found.iter().collect();
    let (next, out) = (AtomicUsize::new(0), Mutex::new(Ok(Vec::new())));
    std::thread::scope(|scope| {
        for _ in 0..READERS.min(ids.len()) {
            scope.spawn(|| {
                while let Some((id, packages)) = ids.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let about = about(&agent, id);
                    let Ok(mut out) = out.lock() else { return };
                    match (&mut *out, about) {
                        (Ok(all), Ok(about)) => {
                            all.extend(packages.iter().filter_map(|p| flaw(p, &about)));
                        }
                        (out @ Ok(_), Err(error)) => *out = Err(error),
                        (Err(_), _) => return,
                    }
                }
            });
        }
    });
    let all = out.into_inner().unwrap_or_else(|e| e.into_inner())?;
    Ok(together(all))
}

fn read<T: serde::de::DeserializeOwned>(
    response: ureq::http::Response<ureq::Body>,
) -> Result<T, Error> {
    let mut text = Vec::new();
    let mut body = response.into_body().into_reader().take(MOST);
    body.read_to_end(&mut text)?;
    Ok(serde_json::from_slice(&text)?)
}

fn about(agent: &ureq::Agent, id: &str) -> Result<Value, Error> {
    let is_name = |b: u8| b.is_ascii_alphanumeric() || b"-_.:".contains(&b);
    if !id.bytes().all(is_name) {
        return Err(Error::Release(format!("osv.dev has a flaw called {id:?}")));
    }
    let ask = || agent.get(format!("{API}/vulns/{id}")).call();
    // One of hundreds may fail by chance.
    let response = ask().or_else(|_| ask()).map_err(Box::new)?;
    read(response)
}

/// What is said of a flaw, for one package. `None` if it is no longer one.
fn flaw(package: &Package, about: &Value) -> Option<Flaw> {
    if !about["withdrawn"].is_null() {
        return None;
    }
    let texts = |name: &str| {
        let all = about[name].as_array().into_iter().flatten();
        all.filter_map(Value::as_str).map(String::from)
    };
    let id = about["id"].as_str()?.to_owned();
    let others = texts("aliases").chain(texts("upstream"));
    let mut names: Vec<_> = others.filter(|n| n.starts_with("CVE-")).collect();
    names.sort();
    names.dedup();
    if !names.contains(&id) {
        names.push(id);
    }
    let ecosystems = package.ecosystems();
    let affected = about["affected"].as_array().into_iter().flatten();
    let own: Vec<_> = affected
        .filter(|a| {
            let field = |name: &str| a["package"][name].as_str().unwrap_or_default();
            field("name") == package.name && ecosystems.iter().any(|e| e == field("ecosystem"))
        })
        .collect();
    let mut fixed = Vec::new();
    for event in own
        .iter()
        .flat_map(|a| a["ranges"].as_array().into_iter().flatten())
        .filter(|r| r["type"] != "GIT")
        .flat_map(|r| r["events"].as_array().into_iter().flatten())
    {
        if let Some(version) = event["fixed"].as_str().map(String::from)
            && !fixed.contains(&version)
        {
            fixed.push(version);
        }
    }
    // Numbers first; then the words of each one.
    let of = |v: &Value| v["severity"].as_array().cloned().unwrap_or_default();
    let mut scores = of(about);
    scores.extend(own.iter().flat_map(|a| of(a)));
    let score = scores
        .iter()
        .filter_map(|s| base_score(s["score"].as_str()?))
        .max();
    let said = [
        &about["database_specific"]["severity"],
        own.first()
            .map_or(&Value::Null, |a| &a["ecosystem_specific"]["severity"]),
    ]
    .into_iter()
    .chain(scores.iter().map(|s| &s["score"]))
    .filter_map(|v| word(v.as_str()?))
    .max();
    let severity = score.map(severity).or(said).unwrap_or(Severity::Unknown);
    Some(Flaw {
        package: package.clone(),
        names,
        severity,
        fixed,
    })
}

fn word(text: &str) -> Option<Severity> {
    Some(match text.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" | "important" => Severity::High,
        "medium" | "moderate" => Severity::Medium,
        "low" | "negligible" => Severity::Low,
        _ => return None,
    })
}

fn severity(tenths: u32) -> Severity {
    match tenths {
        90.. => Severity::Critical,
        70..90 => Severity::High,
        40..70 => Severity::Medium,
        1..40 => Severity::Low,
        0 => Severity::Unknown,
    }
}

/// The number of a vector of CVSS 3, in tenths, as its specification works it out.
fn base_score(vector: &str) -> Option<u32> {
    let rest = vector.strip_prefix("CVSS:3.")?;
    let all: BTreeMap<_, _> = rest
        .split('/')
        .skip(1)
        .filter_map(|p| p.split_once(':'))
        .collect();
    let is_changed = *all.get("S")? == "C";
    let one = |name: &str, values: &[(&str, f64)]| {
        let own = all.get(name)?;
        values.iter().find(|(n, _)| n == own).map(|(_, v)| *v)
    };
    let way = one("AV", &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)])?;
    let hard = one("AC", &[("L", 0.77), ("H", 0.44)])?;
    let (low, high) = if is_changed {
        (0.68, 0.5)
    } else {
        (0.62, 0.27)
    };
    let rights = one("PR", &[("N", 0.85), ("L", low), ("H", high)])?;
    let person = one("UI", &[("N", 0.85), ("R", 0.62)])?;
    let lost = |name| one(name, &[("H", 0.56), ("L", 0.22), ("N", 0.0)]);
    let kept = (1.0 - lost("C")?) * (1.0 - lost("I")?) * (1.0 - lost("A")?);
    let sum = 1.0 - kept;
    let impact = if is_changed {
        7.52 * (sum - 0.029) - 3.25 * (sum - 0.02).powi(15)
    } else {
        6.42 * sum
    };
    if impact <= 0.0 {
        return Some(0);
    }
    let whole = impact + 8.22 * way * hard * rights * person;
    let whole = if is_changed { 1.08 * whole } else { whole }.min(10.0);
    // Up to the next tenth, in whole numbers so that 4.0 is not 4.1.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "from 0 to 10"
    )]
    let parts = (whole * 100_000.0).round() as u32;
    Some(parts.div_ceil(10_000))
}

/// The same flaw is often told by several, each with its name.
fn together(all: Vec<Flaw>) -> Vec<Flaw> {
    let mut out: Vec<Flaw> = Vec::new();
    let mut places: BTreeMap<(Package, String), usize> = BTreeMap::new();
    for flaw in all {
        let keys: Vec<_> = flaw
            .names
            .iter()
            .map(|n| (flaw.package.clone(), n.clone()))
            .collect();
        // A notice about several CVE is not the same as one of them.
        let is_one = flaw.names.iter().filter(|n| n.starts_with("CVE-")).count() < 2;
        let place = keys.iter().find_map(|k| places.get(k)).copied();
        let place = place.filter(|&p| {
            is_one
                && out[p]
                    .names
                    .iter()
                    .filter(|n| n.starts_with("CVE-"))
                    .count()
                    < 2
        });
        let at = place.unwrap_or(out.len());
        match place {
            Some(at) => {
                let own = &mut out[at];
                own.severity = own.severity.max(flaw.severity);
                for (to, from) in [(&mut own.names, flaw.names), (&mut own.fixed, flaw.fixed)] {
                    for text in from {
                        if !to.contains(&text) {
                            to.push(text);
                        }
                    }
                }
            }
            None => out.push(flaw),
        }
        if is_one {
            places.extend(keys.into_iter().map(|k| (k, at)));
        }
    }
    for flaw in &mut out {
        flaw.names.sort_by_key(|n| !n.starts_with("CVE-"));
    }
    out.sort_by(|a, b| {
        let key = |f: &Flaw| (std::cmp::Reverse(f.severity), f.package.clone());
        key(a).cmp(&key(b)).then_with(|| b.names.cmp(&a.names))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn those_of_red_hat_are_in_parts() {
        let of = |ecosystem: &str| {
            let package = Package {
                ecosystem: ecosystem.into(),
                name: "bash".into(),
                version: "5".into(),
            };
            package.ecosystems().join(" ")
        };
        assert_eq!(of("Debian:12"), "Debian:12");
        let nine = "Red Hat:enterprise_linux:9::baseos Red Hat:enterprise_linux:9::appstream";
        assert_eq!(of("Red Hat:9.4"), nine);
        let ten = of("Red Hat:10.1");
        assert!(ten.starts_with("Red Hat:enterprise_linux:10.0 Red Hat:enterprise_linux:10.1 "));
        assert!(ten.ends_with(" Red Hat:enterprise_linux:10.10"));
    }

    #[test]
    fn scores_are_those_of_the_specification() {
        for (vector, score) in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 98),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 100),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 75),
            ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 61),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 78),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0),
        ] {
            assert_eq!(base_score(vector), Some(score), "{vector}");
        }
        assert_eq!(base_score("CVSS:4.0/AV:N"), None);
        assert_eq!(base_score("CVSS:3.1/AV:N/AC:L"), None);
    }

    #[test]
    fn the_same_flaw_is_told_once() {
        let package = Package {
            ecosystem: "PyPI".into(),
            name: "a".into(),
            version: "1".into(),
        };
        let one = |id: &str, more: Value| {
            let affected = json!([{
                "package": {"name": "a", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2"}]}],
            }]);
            let mut all = json!({"id": id, "aliases": ["CVE-2026-1"], "affected": affected});
            all["database_specific"] = more;
            flaw(&package, &all).unwrap()
        };
        let all = vec![
            one("PYSEC-1", Value::Null),
            one("GHSA-1", json!({"severity": "HIGH"})),
        ];
        let all = together(all);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].names, ["CVE-2026-1", "PYSEC-1", "GHSA-1"]);
        assert_eq!(
            (all[0].severity, &all[0].fixed[..]),
            (Severity::High, &["2".to_owned()][..])
        );
        let gone = json!({"id": "X", "withdrawn": "2026-01-01T00:00:00Z"});
        assert!(flaw(&package, &gone).is_none());
    }
}
