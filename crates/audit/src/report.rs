//! What a person reads.

use std::collections::BTreeMap;
use std::fmt::Write;

use silobox_profile::Frame;

use crate::{Event, Kind, Level, plain};

/// How many lines each part has, if not all are wanted.
const LINES: usize = 20;

/// How many functions are told, if not all are wanted.
const FRAMES: usize = 4;
/// Before what goes under a line, and before the instructions there.
const UNDER: &str = "                 ";
const CODE: &str = "    ";

/// Lines that are the same but for how many times.
/// The last ones are those that go under it.
type Line = (Level, String, String, String, Vec<String>);

/// Tells what a file of events has, which is what `text` is. With `all`, every line.
pub fn report(text: &str, all: bool) -> Result<String, String> {
    let mut lines: BTreeMap<Kind, BTreeMap<Line, (f64, u64, u64)>> = BTreeMap::new();
    let mut ends = [None, None];
    for (number, line) in text.lines().enumerate() {
        let event: Result<Event, _> = serde_json::from_str(line);
        let event = match event {
            Ok(event) => event,
            // The last one may be half written.
            Err(_) if number > 0 && number + 1 == text.lines().count() => break,
            Err(e) => return Err(format!("line {}: {e}", number + 1)),
        };
        // The file may come from anybody.
        let [who, about, what] = [&event.who, &event.about, &event.what].map(|t| plain(t));
        match event.kind {
            Kind::Start => ends[0] = Some((event.at, about, what)),
            Kind::End => ends[1] = Some((event.at, about, what)),
            kind => {
                let part = lines.entry(kind).or_default();
                let one = part
                    .entry((event.level, who, about, what, frames(&event.calls)))
                    .or_insert((event.at, 0, 0));
                one.0 = one.0.min(event.at);
                one.1 = one.1.saturating_add(event.times);
                one.2 = one.2.saturating_add(event.bytes);
            }
        }
    }
    let [Some((_, name, command)), end] = ends else {
        return Err("it is not a file of silobox run --audit".into());
    };
    let mut out = format!("{name}: {command}\n");
    let _ = match end {
        Some((at, _, how)) => writeln!(out, "{how}, after {at:.1} s"),
        None => writeln!(out, "It had not ended when this was written, or it was cut"),
    };
    let matters: Vec<_> = lines
        .iter()
        .filter(|(kind, _)| **kind != Kind::Blind)
        .flat_map(|(_, part)| part)
        .filter(|(line, _)| line.0 > Level::Note)
        .collect();
    if matters.is_empty() {
        out += "\nNothing that stands out has been seen.\n";
    } else {
        out += "\nWHAT TO LOOK AT\n";
        let mut matters = matters;
        matters.sort_by(|a, b| (b.0.0, a.0).cmp(&(a.0.0, b.0)));
        write_lines(&mut out, &matters, all);
    }
    for (kind, title) in [
        (Kind::Program, "PROGRAMS"),
        (Kind::Network, "NETWORK"),
        (Kind::Usb, "USB"),
        (Kind::Radio, "BLUETOOTH, OF THE WHOLE COMPUTER"),
        (Kind::Serial, "SERIAL PORTS"),
        (Kind::File, "FILES OF THE COMPUTER"),
        (Kind::Registry, "REGISTRY OF WINDOWS"),
        (Kind::Device, "DISKS AND OTHER DEVICES"),
        (Kind::Process, "OTHER PROGRAMS OF THE COMPUTER"),
        (Kind::Left, "WHAT IS NEW IN THE COMPUTER AT THE END"),
        (Kind::Watched, "WHETHER IT IS LOOKED AT"),
        (Kind::Refused, "WHAT IT WAS NOT LET DO"),
        (Kind::Caller, "WHICH FUNCTION ASKED"),
        (Kind::Blind, "WHAT IS NOT KNOWN"),
    ] {
        let Some(part) = lines.get(&kind) else {
            continue;
        };
        let _ = writeln!(out, "\n{title}");
        let mut part: Vec<_> = part.iter().collect();
        // In the order that they began.
        part.sort_by(|a, b| a.1.0.total_cmp(&b.1.0));
        write_lines(&mut out, &part, all);
    }
    out += "\nThat something is not here does not prove that the program is safe: it may know that it is\n\
            being looked at, or wait. What is encrypted is seen so.\n";
    Ok(out)
}

fn write_lines(out: &mut String, lines: &[(&Line, &(f64, u64, u64))], all: bool) {
    let most = if all { usize::MAX } else { LINES };
    for ((level, who, about, what, under), (at, times, bytes)) in lines.iter().take(most) {
        let mark = match level {
            Level::Note => "  ",
            Level::Care => "! ",
            Level::Danger => "!!",
        };
        let _ = write!(out, "{mark} {at:8.2}  {about}");
        if !about.is_empty() && !what.is_empty() {
            out.push_str(": ");
        }
        out.push_str(what);
        if *bytes > 0 {
            let _ = write!(out, " {}", size(*bytes));
        }
        if *times > 1 {
            let _ = write!(out, " ({times} times)");
        }
        if !who.is_empty() {
            let _ = write!(out, " [{who}]");
        }
        out.push('\n');
        for line in under
            .iter()
            .filter(|l| all || !l.starts_with(CODE))
            .take(if all { usize::MAX } else { FRAMES })
        {
            let _ = writeln!(out, "{UNDER}{line}");
        }
    }
    if lines.len() > most {
        let _ = writeln!(
            out,
            "   … and {} more: see them with --all",
            lines.len() - most
        );
    }
}

/// The functions as lines, from the innermost, each with the instructions around it if it has them.
fn frames(all: &[Frame]) -> Vec<String> {
    let mut out = Vec::new();
    for one in all {
        let name = if one.function.is_empty() {
            "?"
        } else {
            &one.function
        };
        let likely = if one.is_guess { "probably " } else { "" };
        out.push(plain(&format!(
            "{likely}{name} ({}:0x{:x})",
            one.file, one.address
        )));
        out.extend(one.code.iter().map(|line| format!("{CODE}{}", plain(line))));
    }
    out
}

fn size(bytes: u64) -> String {
    let mut size = bytes as f64;
    let mut units = ["B", "kB", "MB", "GB", "TB"].into_iter();
    let mut unit = units.next().unwrap_or_default();
    while size >= 1000.0
        && let Some(next) = units.next()
    {
        (size, unit) = (size / 1000.0, next);
    }
    if unit == "B" {
        return format!("{bytes} B");
    }
    format!("{size:.1} {unit}")
}

/// The same as a page, whole in one file.
pub fn page(text: &str) -> Result<String, String> {
    let report = report(text, true)?;
    let mut lines = report.lines();
    let title = escape(lines.next().unwrap_or_default());
    let mut body = String::new();
    let (mut in_part, mut in_calls) = (false, false);
    for line in lines.filter(|l| !l.is_empty()) {
        if in_part && let Some(line) = line.strip_prefix(UNDER) {
            body += if in_calls {
                ""
            } else {
                "<details><summary>functions</summary><pre>"
            };
            let _ = writeln!(body, "{}", escape(line));
            in_calls = true;
            continue;
        }
        body += if std::mem::take(&mut in_calls) {
            "</pre></details>"
        } else {
            ""
        };
        let is_title = line.chars().all(|c| c.is_ascii_uppercase() || c == ' ');
        if is_title {
            body += if in_part { "</table>" } else { "" };
            let _ = write!(body, "<h2>{line}</h2><table>");
            in_part = true;
            continue;
        }
        let mark = line.get(..2).unwrap_or_default();
        let time = line.get(3..11).map(str::trim).unwrap_or_default();
        if in_part && matches!(mark, "  " | "! " | "!!") && time.parse::<f64>().is_ok() {
            let (class, word) = match mark {
                "!!" => ("danger", "danger"),
                "! " => ("care", "look"),
                _ => ("note", ""),
            };
            let rest = escape(line.get(11..).unwrap_or_default().trim());
            let _ = write!(
                body,
                "<tr class={class}><td>{word}<td class=time>{time} s<td>{rest}"
            );
            continue;
        }
        body += if in_part { "</table>" } else { "" };
        in_part = false;
        let _ = write!(body, "<p>{}</p>", escape(line));
    }
    body += if in_part { "</table>" } else { "" };
    // Nothing of it can run, whatever the program chose as names.
    Ok(format!(
        "<!doctype html><html lang=en><meta charset=utf-8>\
         <meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">\
         <meta name=viewport content=\"width=device-width\"><title>Audit of {title}</title><style>{STYLE}</style>\
         <h1>{title}</h1>{body}</html>\n"
    ))
}

const STYLE: &str = "\
:root{color-scheme:light dark;--line:#8884;--danger:#c62828;--care:#9a6700}\
@media(prefers-color-scheme:dark){:root{--danger:#ff8a80;--care:#e3b341}}\
body{font:15px/1.5 system-ui,sans-serif;max-width:70rem;margin:2rem auto;padding:0 1rem}\
h1{font-size:1.3rem;overflow-wrap:anywhere}h2{font-size:.95rem;margin:2rem 0 .3rem}\
table{border-collapse:collapse;width:100%}td{border-top:1px solid var(--line);padding:.3rem .8rem .3rem 0;\
vertical-align:top;overflow-wrap:anywhere}td:first-child{width:4rem;font-weight:600}\
.time{width:6rem;white-space:nowrap;font-variant-numeric:tabular-nums}\
summary{cursor:pointer}pre{overflow-x:auto;margin:.3rem 0}\
.danger td:first-child{color:var(--danger)}.care td:first-child{color:var(--care)}";

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '>' => out += "&gt;",
            '"' => out += "&quot;",
            other => out.push(other),
        }
    }
    out
}
