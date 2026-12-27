//! What is asked for a new container.

/// What somebody has written.
#[derive(Default, Clone)]
pub struct New {
    pub image: String,
    pub command: String,
    pub name: String,
    pub ports: String,
    pub folders: String,
    /// More options, as in the command line.
    pub options: String,
    /// Whether to see it in a terminal.
    pub is_terminal: bool,
}

impl New {
    /// The arguments of `silobox` for it.
    pub fn arguments(&self) -> Result<Vec<String>, String> {
        if self.image.trim().is_empty() {
            return Err("it needs an image, as alpine or nginx".into());
        }
        let mut out = vec!["run".to_owned()];
        out.push(if self.is_terminal { "-it" } else { "-d" }.into());
        if !self.name.trim().is_empty() {
            out.extend(["--name".into(), self.name.trim().into()]);
        }
        for (option, all) in [("-p", &self.ports), ("-v", &self.folders)] {
            for one in words(all)? {
                out.extend([option.into(), one]);
            }
        }
        out.extend(words(&self.options)?);
        out.push(self.image.trim().into());
        out.extend(words(&self.command)?);
        Ok(out)
    }
}

/// Splits a line as a shell does, with quotes and nothing else.
fn words(line: &str) -> Result<Vec<String>, String> {
    let mut all = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut letters = line.chars();
    while let Some(letter) = letters.next() {
        match (quote, letter) {
            (Some(q), l) if l == q => quote = None,
            (None, '\'' | '"') => {
                quote = Some(letter);
                word.get_or_insert_default();
            }
            (None | Some('"'), '\\') => {
                let next = letters.next().ok_or("nothing after the last \\")?;
                word.get_or_insert_default().push(next);
            }
            (None, l) if l.is_whitespace() => all.extend(word.take()),
            (_, l) => word.get_or_insert_default().push(l),
        }
    }
    if quote.is_some() {
        return Err("a quote does not end".into());
    }
    all.extend(word);
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_becomes_arguments() {
        let new = New {
            image: " alpine ".into(),
            command: r#"sh -c 'echo "a  b"' "" x\ y"#.into(),
            ports: "8080:80 81:81/udp".into(),
            ..New::default()
        };
        let wanted = [
            "run",
            "-d",
            "-p",
            "8080:80",
            "-p",
            "81:81/udp",
            "alpine",
            "sh",
            "-c",
            r#"echo "a  b""#,
            "",
            "x y",
        ];
        assert_eq!(new.arguments().unwrap(), wanted);
        assert!(words("'a").is_err());
        assert!(New::default().arguments().is_err());
    }
}
