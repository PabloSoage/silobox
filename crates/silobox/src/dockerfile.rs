//! Reads Dockerfiles.

use std::collections::BTreeMap;

use silobox_oci::Healthcheck;

use crate::Failure;
use crate::arguments::parse_time;
use crate::git::is_commit;
use crate::recipe::Recipe;

/// One instruction, with where it is.
#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    /// Line it starts at.
    pub line: usize,
    /// Its text, for people.
    pub text: String,
    /// What it says. Variables are still to be replaced.
    pub instruction: Instruction,
}

/// A command, as text for the shell or as a program with its arguments.
#[derive(Debug, Clone, PartialEq)]
pub enum Line {
    /// For the shell.
    Shell(String),
    /// To run as it is.
    Exec(Vec<String>),
}

/// The instructions silobox knows.
#[derive(Debug, Clone, PartialEq)]
pub enum Instruction {
    /// Start a stage from an image or an earlier stage.
    From {
        /// The image or stage.
        image: String,
        /// Name of the new stage.
        name: Option<String>,
    },
    /// Declare a variable of the build, with its default.
    Arg(Vec<(String, Option<String>)>),
    /// Set variables.
    Env(Vec<(String, String)>),
    /// Add labels.
    Label(Vec<(String, String)>),
    /// Run a command.
    Run {
        /// The command.
        line: Line,
        /// What each `--mount` says.
        mounts: Vec<String>,
        /// Whether it has no network.
        alone: bool,
    },
    /// Bring files from the context, or from another stage or image.
    Copy(Copy),
    /// Change the directory, making it if needed.
    Workdir(String),
    /// Change the user.
    User(String),
    /// Default command.
    Cmd(Line),
    /// Program that always runs.
    Entrypoint(Line),
    /// Change the shell.
    Shell(Vec<String>),
    /// Note ports.
    Expose(Vec<String>),
    /// How to check the health.
    Health(Healthcheck),
    /// The signal that asks the program to end.
    StopSignal(String),
    /// Directories with data to be kept. Only information.
    Volume(Vec<String>),
    /// An instruction for the images made from this one.
    OnBuild(String),
    /// Leave the scripts and the variables of a definition file of Apptainer. No Dockerfile has it.
    Ready(Box<Recipe>),
    /// Nothing that matters here.
    Ignored,
}

/// What `COPY` and `ADD` say.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Copy {
    /// The stage or image; the context if none.
    pub from: Option<String>,
    /// What to bring.
    pub sources: Vec<String>,
    /// Files whose text is in the Dockerfile itself.
    pub texts: Vec<Text>,
    /// Where to.
    pub target: String,
    /// `USER:GROUP` of what is copied.
    pub owner: Option<String>,
    /// Its permissions, in octal.
    pub mode: Option<String>,
    /// Whether it is `ADD`, that unpacks archives and downloads.
    pub adds: bool,
    /// The SHA-256 of what `ADD` downloads.
    pub sum: Option<String>,
    /// Whether what git keeps for itself in a repository is wanted.
    pub keeps_git: bool,
}

/// A here-document.
#[derive(Debug, Clone, PartialEq)]
pub struct Text {
    /// The word that ends it, which is its name too.
    pub name: String,
    /// What it says.
    pub text: String,
    /// Whether there are variables to be replaced.
    pub expands: bool,
}

/// Reads a whole Dockerfile.
pub fn parse(text: &str) -> Result<Vec<Step>, Failure> {
    let text = text.trim_start_matches('\u{feff}');
    let escape = escape(text)?;
    let mut steps = Vec::new();
    let mut lines = text.lines().enumerate().map(|(i, l)| (i + 1, l));
    while let Some((number, first)) = lines.next() {
        if first.trim().is_empty() || first.trim_start().starts_with('#') {
            continue;
        }
        let mut whole = String::new();
        let mut next = Some(first);
        while let Some(line) = next {
            // The mark must be the last thing, but spaces after it are forgiven.
            let start = line.trim_end().strip_suffix(escape);
            // Comments and empty lines in between do not count.
            next = start.and_then(|_| {
                lines
                    .by_ref()
                    .map(|(_, l)| l)
                    .find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
            });
            // With nothing to join, it is only a character.
            whole.push_str(start.filter(|_| next.is_some()).unwrap_or(line));
        }
        let whole = whole.trim();
        let mut texts = Vec::new();
        for (mark, trims, expands) in marks(whole) {
            let mut text = String::new();
            loop {
                let (_, line) = lines.next().ok_or_else(|| {
                    format!("Dockerfile, line {number}: the text up to {mark} does not end")
                })?;
                let line = if trims {
                    line.trim_start_matches('\t')
                } else {
                    line
                };
                if line == mark {
                    break;
                }
                text += line;
                text.push('\n');
            }
            texts.push(Text {
                name: mark,
                text,
                expands,
            });
        }
        let instruction = instruction(whole, escape, texts)
            .map_err(|e| format!("Dockerfile, line {number}: {e}"))?;
        steps.push(Step {
            line: number,
            text: whole.split_whitespace().collect::<Vec<_>>().join(" "),
            instruction,
        });
    }
    Ok(steps)
}

/// The character that joins lines, from `# escape=` at the very top.
fn escape(text: &str) -> Result<char, Failure> {
    for line in text.lines() {
        let Some((key, value)) = line
            .trim()
            .strip_prefix('#')
            .and_then(|comment| comment.split_once('='))
        else {
            break;
        };
        if key.trim().eq_ignore_ascii_case("escape") {
            return match value.trim() {
                "`" => Ok('`'),
                "\\" => Ok('\\'),
                other => Err(format!("escape can be \\ or `, not {other}").into()),
            };
        }
    }
    Ok('\\')
}

/// The here-documents that an instruction announces: the word that ends each one, whether it
/// loses its first tabs, and whether its variables are replaced.
fn marks(whole: &str) -> Vec<(String, bool, bool)> {
    let whole = match whole.split_once(char::is_whitespace) {
        Some((onbuild, rest)) if onbuild.eq_ignore_ascii_case("onbuild") => rest.trim_start(),
        _ => whole,
    };
    let (name, rest) = whole.split_once(char::is_whitespace).unwrap_or_default();
    if !["run", "copy", "add"].contains(&&*name.to_lowercase()) {
        return Vec::new();
    }
    let read = |word: &str| {
        // A number before it is what the shell calls it.
        let word = word.trim_start_matches(|c: char| c.is_ascii_digit());
        let word = word.strip_prefix("<<")?;
        let (word, trims) = match word.strip_prefix('-') {
            Some(rest) => (rest, true),
            None => (word, false),
        };
        let bare = ['"', '\'']
            .iter()
            .find_map(|&q| word.strip_prefix(q)?.strip_suffix(q));
        let name = bare.unwrap_or(word);
        let good = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.';
        let is_name = !name.is_empty() && name.chars().all(good);
        is_name.then(|| (name.to_owned(), trims, bare.is_none()))
    };
    rest.split_whitespace().filter_map(read).collect()
}

/// The command of a `RUN` with here-documents. The shell knows them, except when there is nothing
/// but one: then it is a script.
fn script(rest: &str, texts: &[Text]) -> String {
    if let [only] = texts
        && rest.starts_with("<<")
        && !rest.contains(char::is_whitespace)
    {
        if !only.text.starts_with("#!") {
            return only.text.clone();
        }
        let (name, text) = (&only.name, &only.text);
        return format!(
            "f=$(mktemp) && cat > $f <<'{name}'\n{text}{name}\n\
             chmod +x $f && $f; r=$?; rm -f $f; exit $r"
        );
    }
    let mut out = format!("{rest}\n");
    for text in texts {
        out += &format!("{}{}\n", text.text, text.name);
    }
    out
}

fn instruction(text: &str, escape: char, texts: Vec<Text>) -> Result<Instruction, Failure> {
    let (name, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
    let name = name.to_ascii_uppercase();
    let rest = rest.trim();
    if rest.is_empty() {
        return Err(format!("{name} needs something after it").into());
    }
    Ok(match name.as_str() {
        "FROM" => {
            let (_, words) = options(&name, rest, &["platform"], escape)?;
            match &words[..] {
                [image] => Instruction::From {
                    image: image.clone(),
                    name: None,
                },
                [image, separator, stage] if separator.eq_ignore_ascii_case("as") => {
                    Instruction::From {
                        image: image.clone(),
                        name: Some(stage.to_lowercase()),
                    }
                }
                _ => return Err("not FROM IMAGE [AS NAME]".into()),
            }
        }
        "ARG" => Instruction::Arg(
            words(rest, escape)?
                .into_iter()
                .map(|word| match word.split_once('=') {
                    Some((name, value)) => (name.to_owned(), Some(value.to_owned())),
                    None => (word, None),
                })
                .collect(),
        ),
        "ENV" => Instruction::Env(pairs(rest, escape)?),
        "LABEL" => Instruction::Label(pairs(rest, escape)?),
        "RUN" => {
            let mut rest = rest;
            let mut mounts = Vec::new();
            let mut alone = false;
            while let Some(option) = rest.strip_prefix("--") {
                let (option, after) = option
                    .split_once(char::is_whitespace)
                    .ok_or("RUN needs a command")?;
                match option.split_once('=') {
                    Some(("mount", mount)) => mounts.push(mount.to_owned()),
                    Some(("network", "none")) => alone = true,
                    Some(("network", "default")) | Some(("security", "sandbox")) => {}
                    _ => return Err(format!("RUN --{option} is not supported").into()),
                }
                rest = after.trim_start();
            }
            Instruction::Run {
                line: if texts.is_empty() {
                    line(rest)
                } else {
                    Line::Shell(script(rest, &texts))
                },
                mounts,
                alone,
            }
        }
        "COPY" | "ADD" => {
            let (options, mut words) = match exec_after_options(&name, rest, escape)? {
                Some(both) => both,
                None => options(&name, rest, &COPY, escape)?,
            };
            let target = words.pop().unwrap_or_default();
            if words.is_empty() {
                return Err(format!("{name} needs a source and a target").into());
            }
            let sum = options.get("checksum").map(|sum| {
                // Of a file, or the commit of a repository of git.
                let hex = sum.strip_prefix("sha256:").filter(|h| h.len() == 64);
                let hex = hex.unwrap_or(sum);
                let hex = Some(hex).filter(|h| name == "ADD" && is_commit(h));
                hex.map(str::to_ascii_lowercase).ok_or_else(|| {
                    format!("{name} --checksum={sum}: only sha256:HEX or a commit, and in ADD")
                })
            });
            let sum = sum.transpose()?;
            words.retain(|w| marks(&format!("COPY {w}")).is_empty() || texts.is_empty());
            Instruction::Copy(Copy {
                from: options.get("from").cloned(),
                sources: words,
                texts,
                target,
                owner: options.get("chown").cloned(),
                mode: options.get("chmod").cloned(),
                adds: name == "ADD",
                keeps_git: options
                    .get("keep-git-dir")
                    .is_some_and(|k| !matches!(&**k, "false" | "0")),
                sum,
            })
        }
        "WORKDIR" => Instruction::Workdir(one(rest, escape)?),
        "USER" => Instruction::User(one(rest, escape)?),
        "CMD" => Instruction::Cmd(line(rest)),
        "ENTRYPOINT" => Instruction::Entrypoint(line(rest)),
        "SHELL" => match line(rest) {
            Line::Exec(words) if !words.is_empty() => Instruction::Shell(words),
            _ => return Err(r#"SHELL needs a list such as ["powershell", "-Command"]"#.into()),
        },
        "EXPOSE" => Instruction::Expose(words(rest, escape)?),
        "HEALTHCHECK" => Instruction::Health(health(rest, escape)?),
        "STOPSIGNAL" => Instruction::StopSignal(one(rest, escape)?),
        "VOLUME" => Instruction::Volume(match line(rest) {
            Line::Exec(words) => words,
            Line::Shell(text) => words(&text, escape)?,
        }),
        "ONBUILD" => {
            let next = rest.split_whitespace().next().unwrap_or_default();
            let next = next.to_ascii_uppercase();
            if ["ONBUILD", "FROM", "MAINTAINER"].contains(&&*next) {
                return Err(format!("ONBUILD {next} is not possible").into());
            }
            let mut whole = rest.to_owned();
            for text in &texts {
                whole += &format!("\n{}{}", text.text, text.name);
            }
            // For a mistake to be seen now.
            instruction(rest, escape, texts)?;
            Instruction::OnBuild(whole)
        }
        "MAINTAINER" => Instruction::Ignored,
        _ => return Err(format!("{name} is not supported").into()),
    })
}

/// Options of `COPY` and `ADD`. Layers are never linked to others here, so `--link` is nothing.
const COPY: [&str; 6] = ["from", "chown", "chmod", "link", "checksum", "keep-git-dir"];

/// The JSON form if it is one, and otherwise text for the shell, as Docker does.
fn line(text: &str) -> Line {
    match text.starts_with('[').then(|| serde_json::from_str(text)) {
        Some(Ok(words)) => Line::Exec(words),
        _ => Line::Shell(text.into()),
    }
}

/// Splits off the options before the rest, refusing those not in `known`.
fn split_options<'a>(
    name: &str,
    mut text: &'a str,
    known: &[&str],
) -> Result<(BTreeMap<String, String>, &'a str), Failure> {
    let mut options = BTreeMap::new();
    while let Some(option) = text.strip_prefix("--") {
        let (option, rest) = option
            .split_once(char::is_whitespace)
            .unwrap_or((option, ""));
        let (key, value) = option.split_once('=').unwrap_or((option, ""));
        if !known.contains(&key) {
            return Err(format!("{name} --{key} is not supported").into());
        }
        options.insert(key.into(), value.into());
        text = rest.trim_start();
    }
    Ok((options, text))
}

type Words = (BTreeMap<String, String>, Vec<String>);

fn options(name: &str, text: &str, known: &[&str], escape: char) -> Result<Words, Failure> {
    let (options, rest) = split_options(name, text, known)?;
    Ok((options, words(rest, escape)?))
}

/// `COPY` with its files as a JSON list, for names with spaces.
fn exec_after_options(name: &str, text: &str, _escape: char) -> Result<Option<Words>, Failure> {
    let (options, rest) = split_options(name, text, &COPY)?;
    Ok(match line(rest) {
        Line::Exec(words) => Some((options, words)),
        Line::Shell(_) => None,
    })
}

fn one(text: &str, escape: char) -> Result<String, Failure> {
    // A path may have spaces without quotes.
    Ok(words(text, escape)?.join(" "))
}

/// `NAME=VALUE ...`, or the old `NAME VALUE` for only one.
fn pairs(text: &str, escape: char) -> Result<Vec<(String, String)>, Failure> {
    let first = text.split_whitespace().next().unwrap_or("");
    if !first.contains('=') {
        let (name, value) = text
            .split_once(char::is_whitespace)
            .ok_or("not NAME=VALUE")?;
        return Ok(vec![(name.into(), value.trim().into())]);
    }
    words(text, escape)?
        .into_iter()
        .map(|word| match word.split_once('=') {
            Some((name, value)) if !name.is_empty() => Ok((name.into(), value.into())),
            _ => Err(format!("not NAME=VALUE: {word}").into()),
        })
        .collect()
}

/// Splits at spaces, except inside quotes, which are taken away.
fn words(text: &str, escape: char) -> Result<Vec<String>, Failure> {
    let mut out = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        // Only what would mean something else can be escaped, so that C:\x stays as it is.
        if c == escape
            && quote != Some('\'')
            && let Some(&next) = chars.peek()
            && (next == '"' || next == escape || (next == ' ' && quote.is_none()))
            && !(next == escape && escape == '\\')
        {
            word.get_or_insert_default().push(next);
            chars.next();
        } else if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && (c == '"' || c == '\'') {
            quote = Some(c);
            word.get_or_insert_default();
        } else if quote.is_none() && c.is_whitespace() {
            out.extend(word.take());
        } else {
            word.get_or_insert_default().push(c);
        }
    }
    if quote.is_some() {
        return Err("a quote is not closed".into());
    }
    out.extend(word);
    Ok(out)
}

fn health(text: &str, _escape: char) -> Result<Healthcheck, Failure> {
    if text.eq_ignore_ascii_case("none") {
        return Ok(Healthcheck {
            test: vec!["NONE".into()],
            ..Healthcheck::default()
        });
    }
    let known = ["interval", "timeout", "start-period", "retries"];
    let (options, rest) = split_options("HEALTHCHECK", text, &known)?;
    let (command, rest) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    if !command.eq_ignore_ascii_case("cmd") || rest.trim().is_empty() {
        return Err("HEALTHCHECK needs CMD and a command, or NONE".into());
    }
    let time = |key: &str| {
        options
            .get(key)
            .map_or(Ok(0), |text| parse_time(text).map_err(Failure::from))
    };
    Ok(Healthcheck {
        test: match line(rest.trim()) {
            Line::Exec(words) => [vec!["CMD".into()], words].concat(),
            Line::Shell(text) => vec!["CMD-SHELL".into(), text],
        },
        interval: time("interval")?,
        timeout: time("timeout")?,
        start_period: time("start-period")?,
        retries: options.get("retries").map_or(Ok(0), |n| n.parse())?,
    })
}

/// Replaces `$NAME`, `${NAME}`, `${NAME:-default}` and `${NAME:+other}`. One that is not set
/// is replaced by nothing. After `escape`, a `$` is only that.
pub fn expand(
    text: &str,
    escape: char,
    value: &dyn Fn(&str) -> Option<String>,
) -> Result<String, Failure> {
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find('$') {
        let after = &rest[i + 1..];
        // An escaped backslash in a Windows path is rare, and `\$` in one is not a variable.
        if rest[..i].ends_with(escape) {
            out.push_str(&rest[..i - escape.len_utf8()]);
            out.push('$');
            rest = after;
            continue;
        }
        out.push_str(&rest[..i]);
        if let Some(inside) = after.strip_prefix('{') {
            let end = inside
                .find('}')
                .ok_or_else(|| format!("}} is missing: {text}"))?;
            let (name, change) = match inside[..end].find(|c| !is_name(c)) {
                Some(n) => inside[..end].split_at(n),
                None => (&inside[..end], ""),
            };
            let set = value(name).filter(|v| !v.is_empty());
            match change {
                "" => out.push_str(&set.unwrap_or_default()),
                _ if change.starts_with(":-") => {
                    out.push_str(&set.unwrap_or_else(|| change[2..].into()));
                }
                _ if change.starts_with(":+") => {
                    if set.is_some() {
                        out.push_str(&change[2..]);
                    }
                }
                _ => return Err(format!("not supported: ${{{}}}", &inside[..end]).into()),
            }
            rest = &inside[end + 1..];
        } else {
            let end = after.find(|c| !is_name(c)).unwrap_or(after.len());
            if end == 0 {
                out.push('$');
            } else {
                out.push_str(&value(&after[..end]).unwrap_or_default());
            }
            rest = &after[end..];
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// The character that joins lines in this Dockerfile, which [`expand`] needs too.
pub fn escape_of(text: &str) -> char {
    escape(text.trim_start_matches('\u{feff}')).unwrap_or('\\')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn only(text: &str) -> Instruction {
        let mut steps = parse(text).unwrap();
        assert_eq!(steps.len(), 1, "{text}");
        steps.remove(0).instruction
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|&s| s.into()).collect()
    }

    #[test]
    fn lines_are_joined_with_the_chosen_character() {
        let steps = parse(
            "# escape=`\n# nothing\nFROM nanoserver:x AS Base\n\nRUN a `\n  # between\n\n  && b\nWORKDIR C:\\app\\\n",
        )
        .unwrap();
        assert_eq!(steps.len(), 3);
        assert_eq!(
            steps[0].instruction,
            Instruction::From {
                image: "nanoserver:x".into(),
                name: Some("base".into())
            }
        );
        assert_eq!((steps[1].line, &*steps[1].text), (5, "RUN a && b"));
        assert_eq!(
            steps[2].instruction,
            Instruction::Workdir(r"C:\app\".into())
        );
    }

    #[test]
    fn windows_paths_survive() {
        assert_eq!(
            only(r"COPY a.txt b\c.txt C:\dir\"),
            Instruction::Copy(Copy {
                sources: strings(&["a.txt", r"b\c.txt"]),
                target: r"C:\dir\".into(),
                ..Copy::default()
            })
        );
        assert_eq!(
            only(r#"COPY --from=build ["C:\\a b", "C:\\c"]"#),
            Instruction::Copy(Copy {
                from: Some("build".into()),
                sources: strings(&[r"C:\a b"]),
                target: r"C:\c".into(),
                ..Copy::default()
            })
        );
    }

    #[test]
    fn commands_have_two_forms() {
        assert_eq!(
            only(r#"CMD ["a", "b c"]"#),
            Instruction::Cmd(Line::Exec(strings(&["a", "b c"])))
        );
        assert_eq!(
            only(r#"RUN echo "a  b" [x]"#),
            Instruction::Run {
                line: Line::Shell(r#"echo "a  b" [x]"#.into()),
                mounts: Vec::new(),
                alone: false,
            }
        );
        assert_eq!(
            only("HEALTHCHECK --interval=5s --retries=2 CMD exit 0"),
            Instruction::Health(Healthcheck {
                test: strings(&["CMD-SHELL", "exit 0"]),
                interval: 5_000_000_000,
                retries: 2,
                ..Healthcheck::default()
            })
        );
    }

    #[test]
    fn texts_can_be_inside() {
        let run = |text: &str| match only(text) {
            Instruction::Run {
                line: Line::Shell(line),
                mounts,
                ..
            } => (line, mounts),
            other => panic!("{other:?}"),
        };
        assert_eq!(run("RUN <<EOF\na\nb\nEOF").0, "a\nb\n");
        assert_eq!(run("RUN cat <<-A\n\tx\n\tA").0, "cat <<-A\nx\nA\n");
        assert!(run("RUN <<E\n#!/bin/x\ny\nE").0.contains("chmod"));
        // The shift of a number is not one.
        assert_eq!(run("RUN echo $((1<<2)) 1 << 2").0, "echo $((1<<2)) 1 << 2");
        let (line, mounts) = run("RUN --mount=type=cache,target=/a --mount=type=tmpfs x");
        assert_eq!((&*line, mounts.len()), ("x", 2));
        let Instruction::Copy(copy) = only("COPY --chown=1:2 <<A <<'B' c /d/\n$x\nA\ny\nB") else {
            panic!("not a copy");
        };
        assert_eq!((copy.sources, copy.target), (strings(&["c"]), "/d/".into()));
        assert_eq!(copy.owner.as_deref(), Some("1:2"));
        let texts: Vec<_> = copy.texts.iter().map(|t| (&*t.text, t.expands)).collect();
        assert_eq!(texts, [("$x\n", true), ("y\n", false)]);
        assert_eq!(
            only("ONBUILD RUN <<A\nx\nA"),
            Instruction::OnBuild("RUN <<A\nx\nA".into())
        );
    }

    #[test]
    fn pairs_have_two_forms() {
        let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
        assert_eq!(
            only(r#"ENV A=1 B="x y" C=C:\x"#),
            Instruction::Env(vec![pair("A", "1"), pair("B", "x y"), pair("C", r"C:\x")])
        );
        assert_eq!(
            only("ENV A some words"),
            Instruction::Env(vec![pair("A", "some words")])
        );
        assert_eq!(
            only("ARG V=1"),
            Instruction::Arg(vec![("V".into(), Some("1".into()))])
        );
    }

    #[test]
    fn what_is_not_supported_says_so() {
        for bad in [
            "FROM",
            "FROM a b",
            "FROM a\nFLY x",
            "COPY a",
            "RUN --security=insecure x",
            "RUN <<EOF\nx",
            "ENV \"A=1",
            "SHELL powershell",
            "ONBUILD FROM x",
            "ONBUILD FLY x",
            "# escape=x\nFROM a",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let error = parse("FROM a\n\nFLY x").unwrap_err().to_string();
        assert!(error.contains("line 3"), "{error}");
    }

    #[test]
    fn variables_are_replaced() {
        let value = |name: &str| (name == "V").then(|| "1.2".to_owned());
        let expand = |text: &str| expand(text, '`', &value).unwrap();
        assert_eq!(expand("a:$V-x"), "a:1.2-x");
        assert_eq!(expand("${V}${N}${N:-d}${V:+s}${N:+s}"), "1.2ds");
        assert_eq!(expand("`$V $ 5$"), "$V $ 5$");
        assert_eq!(expand(r"C:\$V"), r"C:\1.2");
        assert!(super::expand("${V", '`', &value).is_err());
        assert!(super::expand("${V%x}", '`', &value).is_err());
    }
}
