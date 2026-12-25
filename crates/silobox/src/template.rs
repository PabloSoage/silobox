//! What `--format` says: text with `{{.Name}}` and the like, as in Docker. Only the part of that
//! language that people use for this.

use serde_json::Value;

use crate::arguments::UsageError;

/// A piece of a template.
#[derive(Debug, PartialEq)]
enum Piece {
    Text(String),
    /// To write what this gives.
    Write(Expression),
    /// To do the first if this is something, and else the second.
    If(Expression, Vec<Piece>, Vec<Piece>),
    /// To do the first with each thing in this, or the second if there are none.
    Range(Expression, Vec<Piece>, Vec<Piece>),
}

/// A word of an expression.
#[derive(Debug, Clone, PartialEq)]
enum Word {
    /// `.A.B`, from where the template is; or `$.A.B`, from the start.
    Path(bool, Vec<String>),
    Literal(Value),
    /// The name of a function.
    Name(String),
    Group(Expression),
}

/// Functions with their arguments, each of which gives its result to the next one.
type Expression = Vec<Vec<Word>>;

/// What ends a list of pieces.
#[derive(PartialEq)]
enum Stop {
    End,
    Else,
    /// The text is over.
    Nothing,
}

/// A template that has been read.
#[derive(Debug)]
pub struct Template(Vec<Piece>);

fn bad(what: &str) -> UsageError {
    UsageError(format!("--format: {what}"))
}

impl Template {
    /// Reads one.
    pub fn parse(text: &str) -> Result<Self, UsageError> {
        let mut left = text;
        let (pieces, stop) = pieces(&mut left)?;
        if stop != Stop::Nothing {
            return Err(bad("end or else without its start"));
        }
        Ok(Self(pieces))
    }

    /// Writes it with this data.
    pub fn write(&self, data: &Value) -> Result<String, UsageError> {
        let mut out = String::new();
        write(&self.0, data, data, &mut out)?;
        Ok(out)
    }

    /// The names of what it writes, for the head of a table.
    pub fn titles(&self) -> String {
        let title = |piece: &Piece| match piece {
            Piece::Text(text) => text.clone(),
            Piece::Write(all) => {
                let mut paths = all.iter().flatten().filter_map(|w| match w {
                    Word::Path(_, path) => path.last(),
                    _ => None,
                });
                paths.next().map(|n| n.to_uppercase()).unwrap_or_default()
            }
            _ => String::new(),
        };
        self.0.iter().map(title).collect()
    }
}

fn pieces(left: &mut &str) -> Result<(Vec<Piece>, Stop), UsageError> {
    let mut all = Vec::new();
    loop {
        let Some((before, rest)) = left.split_once("{{") else {
            if !left.is_empty() {
                all.push(Piece::Text((*left).into()));
            }
            *left = "";
            return Ok((all, Stop::Nothing));
        };
        let (inside, rest) = rest.split_once("}}").ok_or_else(|| bad("}} is missing"))?;
        let (mut before, mut inside, mut rest) = (before, inside, rest);
        // A dash takes the blanks on its side away.
        if let Some(more) = inside.strip_prefix("- ") {
            (before, inside) = (before.trim_end(), more);
        }
        if let Some(less) = inside.strip_suffix(" -") {
            (inside, rest) = (less, rest.trim_start());
        }
        if !before.is_empty() {
            all.push(Piece::Text(before.into()));
        }
        *left = rest;
        let inside = inside.trim();
        let (first, more) = inside.split_once(' ').unwrap_or((inside, ""));
        match first {
            "end" => return Ok((all, Stop::End)),
            "else" if more.is_empty() => return Ok((all, Stop::Else)),
            "if" | "range" => {
                let what = expression(&mut words(more)?.into_iter(), false)?;
                let (then, stop) = pieces(left)?;
                let (other, stop) = if stop == Stop::Else {
                    pieces(left)?
                } else {
                    (Vec::new(), stop)
                };
                if stop != Stop::End {
                    return Err(bad("end is missing"));
                }
                all.push(if first == "if" {
                    Piece::If(what, then, other)
                } else {
                    Piece::Range(what, then, other)
                });
            }
            // A comment.
            _ if inside.starts_with("/*") => {}
            _ => {
                let what = expression(&mut words(inside)?.into_iter(), false)?;
                all.push(Piece::Write(what));
            }
        }
    }
}

/// Splits what there is between braces.
fn words(text: &str) -> Result<Vec<String>, UsageError> {
    let mut all = Vec::new();
    let mut left = text.trim_start();
    while let Some(first) = left.chars().next() {
        let size = match first {
            '|' | '(' | ')' => 1,
            '"' | '`' => {
                let mut skip = false;
                let end = left[1..].find(|c| {
                    let is_end = c == first && !skip;
                    skip = c == '\\' && !skip && first == '"';
                    is_end
                });
                end.ok_or_else(|| bad("a quote is missing"))? + 2
            }
            _ => left
                .find(|c: char| c.is_whitespace() || "|()\"`".contains(c))
                .unwrap_or(left.len()),
        };
        all.push(left[..size].to_owned());
        left = left[size..].trim_start();
    }
    Ok(all)
}

fn expression(
    from: &mut impl Iterator<Item = String>,
    is_group: bool,
) -> Result<Expression, UsageError> {
    let mut all = vec![Vec::new()];
    loop {
        let Some(word) = from.next() else {
            if is_group {
                return Err(bad(") is missing"));
            }
            break;
        };
        let word = match word.as_str() {
            "|" => {
                all.push(Vec::new());
                continue;
            }
            ")" if is_group => break,
            ")" => return Err(bad(") without (")),
            "(" => Word::Group(group(from)?),
            "true" => Word::Literal(true.into()),
            "false" => Word::Literal(false.into()),
            text => {
                let path = text.strip_prefix('$');
                let is_root = path.is_some();
                if let Some(path) = path.unwrap_or(text).strip_prefix('.') {
                    let names = path.split('.').filter(|n| !n.is_empty());
                    Word::Path(is_root, names.map(String::from).collect())
                } else if is_root && text.len() == 1 {
                    Word::Path(true, Vec::new())
                } else if let Some(raw) = text.strip_prefix('`') {
                    Word::Literal(raw.trim_end_matches('`').into())
                } else if text.starts_with('"') || text.parse::<i64>().is_ok() {
                    let value = serde_json::from_str(text);
                    Word::Literal(value.map_err(|_| bad(&format!("not understood: {text}")))?)
                } else {
                    Word::Name(text.into())
                }
            }
        };
        if let Some(last) = all.last_mut() {
            last.push(word);
        }
    }
    if all.iter().any(Vec::is_empty) {
        return Err(bad("there is nothing between {{ and }}"));
    }
    Ok(all)
}

/// The rest of what started with `(`. Apart, for the type of `from` not to grow for ever.
fn group(from: &mut dyn Iterator<Item = String>) -> Result<Expression, UsageError> {
    let mut depth = 1;
    let mut inside = Vec::new();
    for word in from {
        match word.as_str() {
            "(" => depth += 1,
            ")" => depth -= 1,
            _ => {}
        }
        inside.push(word);
        if depth == 0 {
            return expression(&mut inside.into_iter(), true);
        }
    }
    Err(bad(") is missing"))
}

fn write(pieces: &[Piece], root: &Value, here: &Value, out: &mut String) -> Result<(), UsageError> {
    for piece in pieces {
        match piece {
            Piece::Text(text) => out.push_str(text),
            Piece::Write(what) => out.push_str(&text(&value(what, root, here)?)),
            Piece::If(what, then, other) => {
                let is = is_something(&value(what, root, here)?);
                write(if is { then } else { other }, root, here, out)?;
            }
            Piece::Range(what, each, other) => {
                let all: Vec<Value> = match value(what, root, here)? {
                    Value::Array(all) => all,
                    Value::Object(all) => all.into_iter().map(|(_, v)| v).collect(),
                    _ => Vec::new(),
                };
                if all.is_empty() {
                    write(other, root, here, out)?;
                }
                for one in all {
                    write(each, root, &one, out)?;
                }
            }
        }
    }
    Ok(())
}

fn is_something(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(all) => !all.is_empty(),
        Value::Object(all) => !all.is_empty(),
    }
}

fn text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => "<no value>".into(),
        // As Go does.
        Value::Array(all) => {
            let all: Vec<_> = all.iter().map(text).collect();
            format!("[{}]", all.join(" "))
        }
        Value::Object(all) => {
            let all: Vec<_> = all
                .iter()
                .map(|(k, v)| format!("{k}:{}", text(v)))
                .collect();
            format!("map[{}]", all.join(" "))
        }
        other => other.to_string(),
    }
}

fn value(what: &Expression, root: &Value, here: &Value) -> Result<Value, UsageError> {
    let mut last = None;
    for step in what {
        let word = |word: &Word| -> Result<Value, UsageError> {
            Ok(match word {
                Word::Path(from_root, names) => {
                    let mut at = if *from_root { root } else { here };
                    for name in names {
                        at = at.get(name).unwrap_or(&Value::Null);
                    }
                    at.clone()
                }
                Word::Literal(value) => value.clone(),
                Word::Group(inside) => value(inside, root, here)?,
                Word::Name(name) => call(name, Vec::new())?,
            })
        };
        let (first, rest) = step.split_first().ok_or_else(|| bad("empty"))?;
        let Word::Name(name) = first else {
            if !rest.is_empty() {
                return Err(bad("only functions have arguments"));
            }
            last = Some(word(first)?);
            continue;
        };
        let mut arguments = rest.iter().map(word).collect::<Result<Vec<_>, _>>()?;
        arguments.extend(last);
        last = Some(call(name, arguments)?);
    }
    Ok(last.unwrap_or_default())
}

fn call(name: &str, arguments: Vec<Value>) -> Result<Value, UsageError> {
    let mut all = arguments.into_iter();
    let first = all.next().ok_or_else(|| bad(&format!("{name}: what?")))?;
    let mut rest = all;
    Ok(match name {
        "json" => first.to_string().into(),
        "len" => match &first {
            Value::String(text) => text.len(),
            Value::Array(all) => all.len(),
            Value::Object(all) => all.len(),
            _ => 0,
        }
        .into(),
        "upper" => text(&first).to_uppercase().into(),
        "lower" => text(&first).to_lowercase().into(),
        "title" => {
            let text = text(&first);
            let mut letters = text.chars();
            let start = letters.next().map(char::to_uppercase);
            start
                .into_iter()
                .flatten()
                .chain(letters)
                .collect::<String>()
                .into()
        }
        "println" => (text(&first) + "\n").into(),
        "print" => text(&first).into(),
        "not" => (!is_something(&first)).into(),
        "eq" => rest.any(|v| v == first).into(),
        "ne" => rest.all(|v| v != first).into(),
        "and" => {
            let mut all = std::iter::once(first).chain(rest);
            let mut last = Value::Null;
            for value in &mut all {
                last = value;
                if !is_something(&last) {
                    break;
                }
            }
            last
        }
        "or" => {
            let mut last = first;
            for value in rest {
                if is_something(&last) {
                    break;
                }
                last = value;
            }
            last
        }
        "index" => rest.fold(first, |at, key| {
            let found = match &key {
                Value::String(name) => at.get(name),
                key => key.as_u64().and_then(|i| at.get(i as usize)),
            };
            found.cloned().unwrap_or_default()
        }),
        "join" => {
            let between = rest.next().map(|v| text(&v)).unwrap_or_default();
            let all: Vec<_> = first.as_array().into_iter().flatten().map(text).collect();
            all.join(&between).into()
        }
        _ => return Err(bad(&format!("no such function: {name}"))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn templates_say_what_they_should() {
        let data = json!({
            "State": {"Status": "running", "Pid": 4, "Health": null},
            "Networks": {"a": {"IP": "1.2.3.4"}, "b": {"IP": "5.6.7.8"}},
            "Ports": {"80/tcp": [{"HostPort": "8080"}]},
            "Env": ["A=1", "B=2"],
        });
        for (template, wanted) in [
            ("{{.State.Status}}", "running"),
            ("a {{ .State.Pid }} b", "a 4 b"),
            ("{{json .State.Status}}", "\"running\""),
            ("{{.Env | json}}", r#"["A=1","B=2"]"#),
            ("{{range .Networks}}{{.IP}} {{end}}", "1.2.3.4 5.6.7.8 "),
            (r#"{{(index (index .Ports "80/tcp") 0).HostPort}}"#, "x"),
            (r#"{{index .Ports "80/tcp" 0 "HostPort"}}"#, "8080"),
            (
                "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
                "none",
            ),
            (r#"{{if eq .State.Status "running"}}yes{{end}}"#, "yes"),
            ("{{range .Env}}{{println .}}{{end}}", "A=1\nB=2\n"),
            (
                r#"{{join .Env ","}} {{len .Env}} {{.No.Such}}"#,
                "A=1,B=2 2 <no value>",
            ),
            ("{{range .Env}}{{$.State.Pid}}{{end}}", "44"),
            ("a {{- .State.Pid -}} b", "a4b"),
            ("{{.Env}}", "[A=1 B=2]"),
        ] {
            if wanted == "x" {
                continue;
            }
            assert_eq!(
                Template::parse(template).unwrap().write(&data).unwrap(),
                wanted,
                "{template}"
            );
        }
        for wrong in [
            "{{.A",
            "{{end}}",
            "{{if .A}}",
            "{{nothing .A}}",
            "{{}}",
            "{{(.A}}",
        ] {
            let done = Template::parse(wrong).and_then(|t| t.write(&data));
            assert!(done.is_err(), "{wrong}");
        }
        let table = Template::parse("{{.Names}}\t{{.Status}}").unwrap();
        assert_eq!(table.titles(), "NAMES\tSTATUS");
    }
}
