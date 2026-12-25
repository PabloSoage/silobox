//! What happens to containers, images and volumes, for `silobox events`. There is nobody who knows
//! about all of them, so each silobox writes down what it does in a file that all share.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use silobox_engine_windows::{catch_interrupts, interrupted};

use crate::Failure;
use crate::arguments::UsageError;
use crate::home::Home;
use crate::log::{append, milliseconds, utc};
use crate::manage::{print_all, print_line};
use crate::record::{Health, Record, State, Status};

/// When the file is this long, it is put aside and a new one started. Only one old one is kept.
const LIMIT: u64 = 4 << 20;

/// Something that has happened.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Event {
    /// Milliseconds since 1970.
    time: u64,
    /// `container`, `image` or `volume`.
    kind: String,
    action: String,
    /// What it happened to.
    id: String,
    attributes: BTreeMap<String, String>,
}

impl Event {
    /// As Docker writes it for people.
    fn line(&self) -> String {
        let all = self.attributes.iter().map(|(n, v)| format!("{n}={v}"));
        let all: Vec<_> = all.collect();
        let all = if all.is_empty() {
            String::new()
        } else {
            format!(" ({})", all.join(", "))
        };
        let (time, kind) = (utc(self.time), &self.kind);
        format!("{time} {kind} {} {}{all}", self.action, self.id)
    }

    /// As Docker writes it for programs.
    fn value(&self) -> Value {
        json!({
            "Type": self.kind,
            "Action": self.action,
            "Actor": {"ID": self.id, "Attributes": self.attributes},
            "scope": "local",
            "time": self.time / 1000,
            "timeNano": self.time * 1_000_000,
        })
    }

    /// Whether it is one of those that a filter such as `event=start` wants.
    fn fits(&self, what: &str, text: &str) -> bool {
        let named = |name: &str| self.attributes.get(name).is_some_and(|value| value == text);
        let is_it = |kind: &str| {
            let starts = text.len() >= 4 && self.id.starts_with(text);
            self.kind == kind && (starts || named("name"))
        };
        match what {
            "type" => self.kind == text,
            // Some say more after it.
            "event" => self.action == text || self.action.split(':').next() == Some(text),
            "container" => is_it("container"),
            "volume" => is_it("volume"),
            "image" => named("image") || self.kind == "image" && self.id.contains(text),
            _ => match text.split_once('=') {
                Some((name, value)) => self.attributes.get(name).is_some_and(|v| v == value),
                None => self.attributes.contains_key(text),
            },
        }
    }
}

/// Which events are wanted.
#[derive(Debug, Default)]
pub struct Wanted<'a> {
    /// From when on, in milliseconds since 1970, instead of from now on.
    pub since: Option<u64>,
    /// Until when, instead of for ever.
    pub until: Option<u64>,
    /// Filters by their names. Of those with the same one, any will do.
    pub filters: BTreeMap<&'a str, Vec<&'a str>>,
    /// How to write them.
    pub format: Option<&'a str>,
}

impl<'a> Wanted<'a> {
    /// Adds a filter such as `event=start`.
    pub fn filter(&mut self, text: &'a str) -> Result<(), UsageError> {
        const NAMES: [&str; 6] = ["type", "event", "container", "image", "volume", "label"];
        let (name, value) = text
            .split_once('=')
            .filter(|(name, _)| NAMES.contains(name))
            .ok_or_else(|| UsageError(format!("not a filter such as event=start: {text}")))?;
        self.filters.entry(name).or_default().push(value);
        Ok(())
    }

    fn has(&self, event: &Event) -> bool {
        self.since.is_none_or(|since| event.time >= since)
            && self.until.is_none_or(|until| event.time <= until)
            && self
                .filters
                .iter()
                .all(|(name, all)| all.iter().any(|text| event.fits(name, text)))
    }

    fn print(&self, event: &Event) -> Result<(), Failure> {
        match self.format {
            None => print_line(&event.line()),
            Some(format) => print_all(format, &[event.value()])?,
        }
        Ok(())
    }
}

impl Home {
    /// Writes down that something has happened. It is not worth failing for it.
    pub fn tell(
        &self,
        kind: &str,
        action: &str,
        id: &str,
        attributes: impl IntoIterator<Item = (String, String)>,
    ) {
        let event = Event {
            time: milliseconds(),
            kind: kind.into(),
            action: action.into(),
            id: id.into(),
            attributes: attributes.into_iter().collect(),
        };
        let write = || -> io::Result<()> {
            let path = self.folder("events");
            let mut file = append(&path)?;
            if file.metadata()?.len() > LIMIT
                && fs::rename(&path, path.with_extension("old")).is_ok()
            {
                file = append(&path)?;
            }
            let mut line = serde_json::to_vec(&event)?;
            line.push(b'\n');
            // At once, so that those of others are not in the middle.
            file.write_all(&line)
        };
        let _ = write();
    }

    /// The same of a container.
    pub fn tell_of(&self, record: &Record, action: &str, more: Option<(&str, String)>) {
        let labels = record.settings.labels.clone().into_iter();
        let mut all: BTreeMap<_, _> = labels.collect();
        all.insert("image".into(), record.image.clone());
        all.insert("name".into(), record.title().to_owned());
        all.extend(more.map(|(name, value)| (name.into(), value)));
        self.tell("container", action, &record.id, all);
    }

    /// The same of what has changed in how a container is.
    pub fn tell_change(&self, record: &Record, before: &State) {
        let now = &record.state;
        let (ran, runs) = (
            before.status == Status::Running,
            now.status == Status::Running,
        );
        if runs && !ran {
            self.tell_of(record, "start", None);
        }
        if now.paused != before.paused && ran && runs {
            let action = if now.paused { "pause" } else { "unpause" };
            self.tell_of(record, action, None);
        }
        if let Some(health @ (Health::Healthy | Health::Unhealthy)) = now.health
            && now.health != before.health
        {
            let action = format!("health_status: {}", health.name());
            self.tell_of(record, &action, None);
        }
        if ran && !runs {
            let code = now.exit_code.unwrap_or(0).to_string();
            self.tell_of(record, "die", Some(("exitCode", code)));
        }
    }
}

/// The file with the events of a home, being read.
struct Source {
    path: PathBuf,
    reader: Option<BufReader<File>>,
}

impl Source {
    /// What has been written since the last time.
    fn next(&mut self) -> io::Result<Vec<Event>> {
        let mut events = Vec::new();
        loop {
            if self.reader.is_none() {
                self.reader = match File::open(&self.path) {
                    Ok(file) => Some(BufReader::new(file)),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(events),
                    Err(e) => return Err(e),
                };
            }
            let Some(reader) = &mut self.reader else {
                return Ok(events);
            };
            read(reader, &mut events)?;
            let is_whole = match fs::metadata(&self.path) {
                Ok(now) => now.len() >= reader.stream_position()?,
                Err(_) => false,
            };
            if is_whole {
                return Ok(events);
            }
            // Put aside: the rest of this one, and then the new one.
            read(reader, &mut events)?;
            self.reader = None;
        }
    }
}

/// Reads whole lines. One that is still being written is left for the next time, and a damaged
/// one is left out.
fn read(reader: &mut BufReader<File>, events: &mut Vec<Event>) -> io::Result<()> {
    loop {
        let start = reader.stream_position()?;
        let mut line = Vec::new();
        reader.read_until(b'\n', &mut line)?;
        if !line.ends_with(b"\n") {
            if !line.is_empty() {
                reader.seek(SeekFrom::Start(start))?;
            }
            return Ok(());
        }
        events.extend(serde_json::from_slice::<Event>(&line));
    }
}

/// Prints what happens in these homes, until it is enough.
pub fn show(homes: &[Home], mut wanted: Wanted) -> Result<(), Failure> {
    catch_interrupts()?;
    let past = wanted.since.is_some();
    // Nothing of before is wanted.
    wanted.since = wanted.since.or(Some(milliseconds()));
    let mut events = Vec::new();
    let mut sources = Vec::new();
    for home in homes {
        let path = home.folder("events");
        if past && let Ok(file) = File::open(path.with_extension("old")) {
            read(&mut BufReader::new(file), &mut events)?;
        }
        sources.push(Source { path, reader: None });
    }
    loop {
        // Asked first, so that what came before the end is not missed.
        let over = interrupted() || wanted.until.is_some_and(|until| until < milliseconds());
        for source in &mut sources {
            events.append(&mut source.next()?);
        }
        events.sort_by_key(|event| event.time);
        for event in events.drain(..).filter(|event| wanted.has(event)) {
            wanted.print(&event)?;
        }
        if over {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> Event {
        let attributes = [("image", "nginx:1"), ("name", "web"), ("tier", "front")];
        Event {
            time: 1_798_761_599_000,
            kind: "container".into(),
            action: "health_status: healthy".into(),
            id: "0123456789".into(),
            attributes: attributes.map(|(n, v)| (n.into(), v.into())).into(),
        }
    }

    #[test]
    fn events_are_chosen() {
        for (filters, fits) in [
            (&["event=health_status"][..], true),
            (&["event=start", "event=health_status: healthy"], true),
            (&["event=health_status", "type=image"], false),
            (&["container=web", "image=nginx:1"], true),
            (&["container=0123"], true),
            (&["container=other"], false),
            (&["label=tier"], true),
            (&["label=tier=back"], false),
        ] {
            let mut wanted = Wanted::default();
            for filter in filters {
                wanted.filter(filter).unwrap();
            }
            assert_eq!(wanted.has(&event()), fits, "{filters:?}");
        }
        assert!(Wanted::default().filter("color=red").is_err());
    }

    #[test]
    fn events_are_for_people() {
        let line = "2026-12-31T23:59:59.000Z container health_status: healthy 0123456789 \
                    (image=nginx:1, name=web, tier=front)";
        assert_eq!(event().line(), line);
    }
}
