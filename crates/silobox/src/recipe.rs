//! Reads the definition files of Apptainer, as the steps of a Dockerfile that do the same.

use std::collections::BTreeMap;
use std::path::Path;

use silobox_oci::RunConfig;

use crate::Failure;
use crate::dockerfile::{Instruction, Line, Step};
use crate::sif::{self, EXEC, OWN, RUN, as_image, quote};

/// Where the files of `%files` are while they are copied, inside [`OWN`].
const FILES: &str = "files";
/// Where `%post` can leave variables for later.
const LATER: &str = "/.singularity.d/env/91-environment.sh";
/// What no Dockerfile starts with, and all of these do.
const FIRST: &str = "bootstrap";

/// What an image has for Apptainer, apart from what it has installed.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Recipe {
    environment: String,
    run: Option<String>,
    start: Option<String>,
    test: Option<String>,
    help: Option<String>,
    labels: BTreeMap<String, String>,
    text: String,
}

/// A part of the file, such as `%post`.
struct Section<'a> {
    line: usize,
    name: &'a str,
    options: Vec<String>,
    lines: Vec<&'a str>,
}

/// From one `Bootstrap` to the next.
#[derive(Default)]
struct Stage<'a> {
    line: usize,
    header: BTreeMap<String, String>,
    sections: Vec<Section<'a>>,
}

/// Whether a text is one of these files, and not a Dockerfile.
pub fn is_recipe(text: &str) -> bool {
    let mut lines = text.lines().map(str::trim);
    let first = lines.find(|l| !l.is_empty() && !l.starts_with('#'));
    // What gives values to its names may be before.
    first.is_some_and(|l| key(l).is_some_and(|k| k.0 == FIRST) || l.starts_with("%arguments"))
}

fn key(line: &str) -> Option<(String, &str)> {
    let (name, value) = line.split_once(':')?;
    Some((name.trim().to_ascii_lowercase(), value.trim()))
}

/// Reads one of these files. `values` are for what it calls `{{ NAME }}`, and images in other files are
/// looked for from `folder`.
pub fn read(
    text: &str,
    values: &BTreeMap<String, String>,
    folder: &Path,
) -> Result<Vec<Step>, Failure> {
    let text = text.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    let text = replace(&text, values)?;
    let mut steps = Vec::new();
    for stage in split(&text)? {
        steps.extend(stage.steps(&text, folder)?);
    }
    Ok(steps)
}

/// Puts the values where the file has `{{ NAME }}`.
fn replace(text: &str, values: &BTreeMap<String, String>) -> Result<String, Failure> {
    let mut known = BTreeMap::new();
    let mut inside = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('%') {
            inside = line == "%arguments";
        } else if inside
            && !line.starts_with('#')
            && let Some((name, value)) = line.split_once('=')
        {
            known.insert(name.trim(), value.trim());
        }
    }
    known.extend(values.iter().map(|(n, v)| (n.as_str(), v.as_str())));
    let mut out = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("{{") {
        out += before;
        let name = after.split_once("}}");
        let name = name.filter(|(n, _)| {
            let n = n.trim();
            !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        });
        let Some((name, after)) = name else {
            // Something of a script.
            out += "{{";
            rest = after;
            continue;
        };
        let name = name.trim();
        let value = known
            .get(name)
            .ok_or_else(|| format!("{{{{ {name} }}}} has no value: give it with --build-arg"))?;
        out += value;
        rest = after;
    }
    Ok(out + rest)
}

fn split(text: &str) -> Result<Vec<Stage<'_>>, Failure> {
    const KNOWN: [&str; 11] = [
        "arguments",
        "setup",
        "files",
        "post",
        "environment",
        "runscript",
        "startscript",
        "test",
        "labels",
        "help",
        "pre",
    ];
    let mut stages: Vec<Stage> = Vec::new();
    // The one where the lines go, if it is not the head of a stage.
    let mut section: Option<Section> = None;
    for (i, line) in text.lines().enumerate() {
        let number = i + 1;
        let starts = key(line).filter(|(name, _)| name == FIRST && !line.starts_with([' ', '\t']));
        if let Some(rest) = line
            .strip_prefix('%')
            .filter(|r| r.starts_with(|c: char| c.is_ascii_lowercase()))
        {
            let name = rest.split_whitespace().next().unwrap_or_default();
            if name.starts_with("app") {
                let why = "the parts of several programs in an image are not supported";
                return Err(format!("line {number}: %{name}: {why}").into());
            }
            if !KNOWN.contains(&name) {
                return Err(format!("line {number}: there is no %{name}").into());
            }
            if let (Some(done), Some(stage)) = (section.take(), stages.last_mut()) {
                stage.sections.push(done);
            }
            section = Some(Section {
                line: number,
                name,
                options: words(&rest[name.len()..])?,
                lines: Vec::new(),
            });
        } else if let Some((name, value)) = starts {
            if let (Some(done), Some(stage)) = (section.take(), stages.last_mut()) {
                stage.sections.push(done);
            }
            stages.push(Stage {
                line: number,
                header: [(name, value.to_owned())].into(),
                sections: Vec::new(),
            });
        } else if let Some(section) = &mut section {
            section.lines.push(line);
        } else if !line.trim().is_empty() && !line.trim_start().starts_with('#') {
            let (stage, (name, value)) = stages
                .last_mut()
                .zip(key(line))
                .ok_or_else(|| format!("line {number}: not understood: {line}"))?;
            let value = value.split(" #").next().unwrap_or_default().trim();
            stage.header.insert(name, value.to_owned());
        }
    }
    let last = stages.last_mut().ok_or("there is no Bootstrap")?;
    last.sections.extend(section);
    Ok(stages)
}

/// The words of a line, as a shell would have them. `*` and the like are left as they are.
fn words(line: &str) -> Result<Vec<String>, Failure> {
    let mut out = Vec::new();
    let mut word: Option<String> = None;
    let mut inside = None;
    let mut all = line.chars();
    while let Some(c) = all.next() {
        match (inside, c) {
            (None, ' ' | '\t') => out.extend(word.take()),
            (None, '\'' | '"') => {
                inside = Some(c);
                word.get_or_insert_default();
            }
            (Some(quote), c) if c == quote => inside = None,
            (None | Some('"'), '\\') => word.get_or_insert_default().extend(all.next()),
            _ => word.get_or_insert_default().push(c),
        }
    }
    if inside.is_some() {
        return Err(format!("a quote is not closed: {line}").into());
    }
    out.extend(word);
    Ok(out)
}

/// The words of a shell that mean this path, where `*`, `?` and `[]` still mean others.
fn pattern(path: &str) -> String {
    let special = |c: char| matches!(c, '*' | '?' | '[' | ']');
    let mut out = String::new();
    for part in path.split_inclusive(special) {
        let plain = part.trim_end_matches(special);
        if !plain.is_empty() {
            out += &quote(plain);
        }
        out += &part[plain.len()..];
    }
    out
}

impl Section<'_> {
    fn text(&self) -> String {
        self.lines.iter().map(|l| format!("{l}\n")).collect()
    }

    /// The program that a script says that is for it, with `-c`.
    fn shell(&self) -> Result<Option<&str>, Failure> {
        match &self.options[..] {
            [] => Ok(None),
            [c, shell] if c == "-c" => Ok(Some(shell)),
            _ => Err(format!("line {}: %{} only takes -c SHELL", self.line, self.name).into()),
        }
    }

    /// As a file that can be run.
    fn script(&self) -> Result<String, Failure> {
        let text = self.text();
        let is_whole = text.trim_start().starts_with("#!");
        Ok(match self.shell()? {
            None if is_whole => text.trim_start().into(),
            shell => format!("#!{}\n{text}", shell.unwrap_or("/bin/sh")),
        })
    }

    /// The command that copies what `%files` says. It has to be as `cp` does, that puts a folder inside
    /// another one if that is there already.
    fn copy(&self) -> Result<(Vec<String>, String), Failure> {
        let from = match &self.options[..] {
            [] => None,
            [word, stage] if word == "from" => Some(stage),
            _ => return Err(format!("line {}: not `%files from STAGE`", self.line).into()),
        };
        let mut mounts = Vec::new();
        let mut script = String::new();
        for line in &self.lines {
            if line.trim_start().starts_with('#') {
                continue;
            }
            let words = words(line.trim())?;
            let (source, target) = match &words[..] {
                [] => continue,
                [one] => (one, one),
                [source, target] => (source, target),
                _ => return Err(format!("%files: more than two names: {line}").into()),
            };
            let whole = source.trim_end_matches('/');
            // All the folder, if only some of it is wanted.
            let (above, name) = whole.rsplit_once('/').unwrap_or(("", whole));
            if above.contains(['*', '?', '[']) {
                return Err(format!("%files: {source}: only the last name can have * or ?").into());
            }
            let is_some = name.contains(['*', '?', '[']);
            let is_folder = matches!(name, "" | "." | "..");
            let at = format!("{OWN}{FILES}/{}", mounts.len());
            let (bound, at, wanted) = if is_some {
                (
                    above,
                    at.clone(),
                    format!("{}/{}", quote(&at), pattern(name)),
                )
            } else if is_folder {
                (whole, at.clone(), format!("{}/.", quote(&at)))
            } else {
                let at = format!("{at}/{name}");
                (whole, at.clone(), quote(&at))
            };
            let from = from.map_or(String::new(), |from| format!(",from={from}"));
            // What is in another image is said from its root, and what is here from the folder.
            let bound = if bound.is_empty() { "." } else { bound };
            mounts.push(format!("type=bind{from},source={bound},target={at}"));
            let target = format!("/{}", target.trim_start_matches('/'));
            let folder = match target.rsplit_once('/') {
                Some((above, _)) if !above.is_empty() => above,
                _ => "/",
            };
            script += &format!(
                "mkdir -p {}\ncp -fLr {wanted} {}\n",
                quote(folder),
                quote(&target)
            );
        }
        Ok((mounts, script))
    }
}

impl Stage<'_> {
    fn steps(&self, text: &str, folder: &Path) -> Result<Vec<Step>, Failure> {
        let here = |why: String| format!("line {}: {why}", self.line);
        let agent = self.header.get(FIRST).map_or("", String::as_str);
        let from = self.header.get("from").map_or("", String::as_str);
        let image = match agent {
            "scratch" => "scratch".into(),
            _ if from.is_empty() => return Err(here(format!("{agent} needs From")).into()),
            "docker" => {
                let from = from.trim_start_matches("docker:").trim_start_matches("//");
                match self.header.get("registry") {
                    Some(registry) => format!("{registry}/{from}"),
                    None => from.into(),
                }
            }
            "localimage" => {
                let path = folder.join(from).to_string_lossy().into_owned();
                as_image(&path)?.ok_or_else(|| here(format!("{from}: not a .sif file")))?
            }
            other => {
                let why = "only docker, localimage and scratch are supported";
                return Err(here(format!("Bootstrap: {other}: {why}")).into());
            }
        };
        let step = |line: usize, text: String, instruction| Step {
            line,
            text,
            instruction,
        };
        let run = |words: Vec<String>, mounts| Instruction::Run {
            line: Line::Exec(words),
            mounts,
            alone: false,
        };
        let shell = |script: String| vec!["/bin/sh".into(), "-e".into(), "-c".into(), script];
        let name = self.header.get("stage").cloned();
        let mut steps = vec![step(
            self.line,
            format!("From: {from}"),
            Instruction::From { image, name },
        )];
        if from == "scratch" || agent == "scratch" {
            steps[0].text = "Bootstrap: scratch".into();
        }
        // The scripts are for the root, whoever the image was for.
        steps.push(step(
            self.line,
            "as root".into(),
            Instruction::User("0".into()),
        ));
        let of = |name: &'static str| self.sections.iter().filter(move |s| s.name == name);
        for section in ["setup", "pre"].into_iter().flat_map(of) {
            if section.text().trim().is_empty() {
                continue;
            }
            let why = "it would run in this computer, out of any container, so it is not supported";
            return Err(format!("line {}: %{}: {why}", section.line, section.name).into());
        }
        for section in of("files") {
            let (mounts, script) = section.copy()?;
            if !mounts.is_empty() {
                let said: Vec<_> = section
                    .lines
                    .iter()
                    .map(|l| l.trim())
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .collect();
                let said = format!("%files {}", said.join("; "));
                steps.push(step(section.line, said, run(shell(script), mounts)));
            }
        }
        for section in of("post") {
            let first = section.lines.iter().find(|l| !l.trim().is_empty());
            let said = first
                .and_then(|l| l.trim().strip_prefix("#!"))
                .map(str::trim);
            let with = section.shell()?.or(said).unwrap_or("/bin/sh");
            let script = format!(
                "{{ set +x; mkdir -p {OWN}env; }} 2>/dev/null; \
                 export APPTAINER_ENVIRONMENT={LATER} SINGULARITY_ENVIRONMENT={LATER}; set -x\n{}",
                section.text()
            );
            let mut words = crate::recipe::words(with)?;
            words.extend(["-e".into(), "-c".into(), script]);
            steps.push(step(section.line, "%post".into(), run(words, Vec::new())));
        }
        let mut recipe = Recipe {
            text: text.into(),
            ..Recipe::default()
        };
        for section in &self.sections {
            match section.name {
                "environment" => recipe.environment += &section.text(),
                "runscript" => recipe.run = Some(section.script()?),
                "startscript" => recipe.start = Some(section.script()?),
                "test" => recipe.test = Some(section.script()?),
                "help" => recipe.help = Some(section.text()),
                "labels" => {
                    for line in section.lines.iter().map(|l| l.trim()) {
                        if line.is_empty() || line.starts_with('#') {
                            continue;
                        }
                        let (name, value) =
                            line.split_once(char::is_whitespace).unwrap_or((line, ""));
                        let value = value.trim().trim_matches('"');
                        recipe.labels.insert(name.into(), value.into());
                    }
                }
                _ => {}
            }
        }
        let tests = recipe.test.is_some();
        let ready = Instruction::Ready(Box::new(recipe));
        steps.push(step(self.line, "its scripts and variables".into(), ready));
        if tests {
            let words = vec![EXEC.into(), format!("{OWN}test")];
            steps.push(step(self.line, "%test".into(), run(words, Vec::new())));
        }
        Ok(steps)
    }
}

impl Recipe {
    /// The script that leaves its files in an image that is so until now.
    pub fn install(&self, config: &RunConfig) -> Result<Line, Failure> {
        let mut script =
            format!("umask 022\nrm -rf {OWN}{FILES}\nmkdir -p {OWN}actions {OWN}env\n");
        let mut write = |name: &str, mode: &str, how: &str, text: &str| {
            script += &format!("printf %s {} {how} {OWN}{name}\n", quote(text));
            script += &format!("chmod {mode} {OWN}{name}\n");
        };
        let labels = self.labels(config);
        if !is_ready(config) {
            for (name, text) in sif::scripts(config) {
                write(&name, "755", ">", &text);
            }
        }
        if !self.environment.trim().is_empty() {
            let text = format!("\n{}", self.environment);
            write("env/90-environment.sh", "755", ">>", &text);
        }
        for (name, text) in [
            ("runscript", &self.run),
            ("startscript", &self.start),
            ("test", &self.test),
            ("runscript.help", &self.help),
        ] {
            if let Some(text) = text {
                write(name, "755", ">", text);
            }
        }
        write("Singularity", "644", ">", &self.text);
        write(
            "labels.json",
            "644",
            ">",
            &serde_json::to_string_pretty(&labels)?,
        );
        Ok(Line::Exec(vec![
            "/bin/sh".into(),
            "-e".into(),
            "-c".into(),
            script,
        ]))
    }

    fn labels(&self, config: &RunConfig) -> BTreeMap<String, String> {
        let mut labels = config.labels.clone().unwrap_or_default();
        labels.extend(self.labels.clone());
        labels
    }

    /// Has an image do what the scripts say.
    pub fn set(&self, config: &mut RunConfig) {
        config.labels = Some(self.labels(config)).filter(|l| !l.is_empty());
        config.entrypoint = Some(vec![EXEC.into()]);
        config.cmd = Some(vec![RUN.into()]);
        config.user = String::new();
    }
}

/// Whether an image already has the scripts.
fn is_ready(config: &RunConfig) -> bool {
    let first = config.entrypoint.iter().flatten().next();
    first.is_some_and(|p| p == EXEC)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    const TEXT: &str = "\
# A comment
Bootstrap: docker
From: golang:{{ GO }}  # which one
Stage: build

%arguments
    GO=1-alpine

%post
    echo {{ GO }} \"{{.x}}\"

Bootstrap: docker
From: docker://alpine:3
%files from build
    /go/bin/x* /usr/bin/
%files
    # nothing
    'a b' /opt/c
    data
%post -c /bin/bash
    true
%environment
    export A=1
%runscript
    echo \"$@\"
%labels
    Author  Somebody Else
%test
    #!/bin/sh
    true
";

    fn names(steps: &[Step]) -> BTreeSet<&str> {
        let all = steps.iter().filter_map(|s| match &s.instruction {
            Instruction::From { name, .. } => name.as_deref(),
            _ => None,
        });
        all.collect()
    }

    #[test]
    fn a_whole_one_is_read() {
        assert!(is_recipe(TEXT) && !is_recipe("FROM alpine") && is_recipe("%arguments\nA=1"));
        let given = [("GO".to_owned(), "1.25".to_owned())].into();
        let steps = read(TEXT, &given, Path::new(".")).unwrap();
        assert_eq!(names(&steps), ["build"].into());
        let From { image, .. } = &steps[0].instruction else {
            panic!()
        };
        assert_eq!(image, "golang:1.25");
        let texts: Vec<_> = steps.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(texts[2], "%post");
        let runs: Vec<_> = steps
            .iter()
            .filter_map(|s| match &s.instruction {
                Instruction::Run {
                    line: Line::Exec(words),
                    mounts,
                    ..
                } => Some((words, mounts)),
                _ => None,
            })
            .collect();
        assert!(runs[0].0[3].contains("echo 1.25 \"{{.x}}\""), "{runs:?}");
        assert_eq!(
            runs[1].1[..],
            ["type=bind,from=build,source=/go/bin,target=/.singularity.d/files/0"]
        );
        assert!(runs[1].0[3].contains("cp -fLr '/.singularity.d/files/0'/'x'* '/usr/bin/'"));
        assert_eq!(runs[2].1.len(), 2);
        assert!(runs[2].0[3].contains("cp -fLr '/.singularity.d/files/1/data' '/data'"));
        assert_eq!(runs[3].0[0], "/bin/bash");
        assert_eq!(runs[4].0[1], "/.singularity.d/test");
        let ready = steps.iter().find_map(|s| match &s.instruction {
            Instruction::Ready(recipe) if !recipe.labels.is_empty() => Some(recipe),
            _ => None,
        });
        let ready = ready.unwrap();
        assert_eq!(ready.labels["Author"], "Somebody Else");
        assert_eq!(ready.run.as_deref(), Some("#!/bin/sh\n    echo \"$@\"\n"));
        assert_eq!(ready.test.as_deref(), Some("#!/bin/sh\n    true\n"));
    }

    use crate::dockerfile::Instruction::From;

    #[test]
    fn what_is_not_supported_is_said() {
        for bad in [
            "Bootstrap: yum\nFrom: x",
            "Bootstrap: docker",
            "Bootstrap: docker\nFrom: x\n%setup\ntrue",
            "Bootstrap: docker\nFrom: x\n%nothing",
            "Bootstrap: docker\nFrom: x\n%appinstall y",
            "Bootstrap: docker\nFrom: {{ NOBODY }}",
            "Bootstrap: docker\nFrom: x\n%files\na b c",
            "Bootstrap: docker\nFrom: x\n%files\n'a",
        ] {
            assert!(
                read(bad, &BTreeMap::new(), Path::new(".")).is_err(),
                "{bad}"
            );
        }
    }
}
