//! The commands about containers and images that already exist.

use std::collections::BTreeMap;
use std::io::{IsTerminal as _, Write as _};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use serde_json::Value;
use silobox_engine_windows::{System, Terminal, Usage, catch_interrupts, interrupted};
use silobox_oci::Reference;

use crate::Failure;
use crate::attach::{Output, attend, raw};
use crate::cards;
use crate::container::exit_code;
use crate::control;
use crate::describe;
use crate::home::{Home, Os, is_attended, is_name, lock_container, registry};
use crate::linux;
use crate::log;
use crate::quote;
use crate::record::{Record, Status, now};
use crate::template::Template;

/// Time a container has to end after being asked to.
pub const GRACE: u64 = 10;

/// What to run in a container that exists.
#[derive(Debug, Default, PartialEq)]
pub struct Exec {
    /// Its name or identifier.
    pub container: String,
    /// The program and its arguments.
    pub command: Vec<String>,
    /// Leave it running, and do not wait for it.
    pub behind: bool,
    /// Pass input on.
    pub interactive: bool,
    /// Give it a terminal.
    pub terminal: bool,
    /// User to run as, instead of the container's.
    pub user: Option<String>,
    /// Directory to start in, instead of the container's.
    pub directory: Option<String>,
    /// Variables added to those of the container.
    pub environment: BTreeMap<String, String>,
}

/// How to attach to a container.
pub struct Attach {
    /// To see also what it has written since then, in milliseconds since 1970.
    pub since: Option<u64>,
    /// To write to it.
    pub input: bool,
    /// Ctrl+C is for it.
    pub signals: bool,
}

impl Home {
    /// Whether the container is running. A record alone may be from a silobox that was killed.
    pub fn is_running(&self, record: &Record) -> bool {
        record.state.status == Status::Running && is_attended(&self.container(&record.id))
    }

    /// Whether the container goes on. If its program has ended and it is only being put away,
    /// waits until that is done.
    pub fn is_going_on(&self, record: &Record) -> Result<bool, Failure> {
        let path = self.container(&record.id);
        while is_attended(&path) {
            // It may also be about to start again, and then it says so in a moment.
            match Record::load(&path)? {
                Some(record) if record.state.status != Status::Exited => return Ok(true),
                _ => thread::sleep(Duration::from_millis(20)),
            }
        }
        Ok(false)
    }

    /// Lists the containers of a group.
    pub fn ps_of(&self, group: Option<&str>) -> Result<(), Failure> {
        Self::list(
            std::slice::from_ref(self),
            true,
            false,
            None,
            |record, _| group.is_none() || record.settings.group.as_deref() == group,
        )
    }

    /// Lists the containers of these homes: the running ones, or `all`.
    pub fn list(
        homes: &[Self],
        all: bool,
        quiet: bool,
        format: Option<&str>,
        wanted: impl Fn(&Record, &str) -> bool,
    ) -> Result<(), Failure> {
        let mut rows =
            vec![["CONTAINER", "IMAGE", "COMMAND", "STATUS", "PORTS", "NAME"].map(String::from)];
        let mut records = Vec::new();
        let mut values = Vec::new();
        for home in homes {
            records.extend(home.records()?.into_iter().map(|r| (home, r)));
        }
        records.sort_by_key(|(_, r)| r.created);
        for (home, record) in records {
            let attended = is_attended(&home.container(&record.id));
            if !wanted(&record, describe::state_name(home, &record)) {
                continue;
            }
            // One that is being deleted is as good as gone.
            if record.is_leaving() || !attended && !(all && record.keep) {
                continue;
            }
            if quiet {
                println!("{}", record.id);
                continue;
            }
            if format.is_some() {
                values.push(describe::row(home, &record));
                continue;
            }
            let ports: Vec<_> = record
                .settings
                .ports
                .iter()
                .map(ToString::to_string)
                .collect();
            rows.push([
                record.id[..12].into(),
                record.image.clone(),
                shorten(&record.process.command_line, 30),
                status(&record, attended, now()),
                ports.join(", "),
                record.name.clone().unwrap_or_default(),
            ]);
        }
        match format {
            Some(format) => print_all(format, &values),
            None if quiet => Ok(()),
            None => {
                print!("{}", table(&rows));
                Ok(())
            }
        }
    }

    /// Prints what a container has written, and with `follow` what it goes on writing.
    pub fn logs(
        &self,
        name: &str,
        part: log::Part,
        follow: bool,
        timestamps: bool,
    ) -> Result<(), Failure> {
        let path = self.container(&self.find(name)?.id);
        catch_interrupts()?;
        let follow = || follow && !interrupted() && is_attended(&path);
        Ok(log::print(
            &path.with_extension("log"),
            part,
            timestamps,
            &mut raw(false)?,
            &mut raw(true)?,
            follow,
        )?)
    }

    /// Stops the programs of a container where they are, or lets them go on.
    pub fn pause(&self, record: &Record, paused: bool) -> Result<(), Failure> {
        if self.os == Os::Windows {
            return Err("containers of Windows images cannot be paused".into());
        }
        if !self.is_running(record) {
            return Err(format!("{} is not running", record.title()).into());
        }
        if record.state.paused == paused {
            let not = if paused { "already" } else { "not" };
            return Err(format!("{} is {not} paused", record.title()).into());
        }
        control::pause(&record.id, paused)?;
        // Whoever looks after it writes it down in a moment.
        for _ in 0..100 {
            if self.find(&record.id)?.state.paused == paused {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    /// Sees what a container writes and writes to it, until it ends. Returns its exit code.
    pub fn attach(&self, record: &Record, how: &Attach) -> Result<ExitCode, Failure> {
        let path = self.container(&record.id);
        catch_interrupts()?;
        let left = |code: Option<i32>| match code {
            Some(code) => ExitCode::from(code as u8),
            None => {
                eprintln!("silobox: {} goes on", record.title());
                ExitCode::SUCCESS
            }
        };
        if self.os == Os::Linux && self.is_running(record) {
            if record.state.paused {
                return Err(format!("{} is paused; unpause it first", record.title()).into());
            }
            let input = how.input && record.process.create_std_in_pipe;
            let keys = input && record.process.emulate_console && std::io::stdin().is_terminal();
            let code = control::attach(&record.id, how.since.is_some(), input, keys, how.signals);
            // It may have ended just now, and then all that it wrote is in its log.
            if code.is_ok() || how.since.is_none() {
                return code.map(left);
            }
        } else if how.since.is_none() && !self.is_running(record) {
            return Err(format!("{} is not running", record.title()).into());
        }
        let part = log::Part {
            last: how.since.is_none().then_some(0),
            since: how.since.unwrap_or(0),
        };
        let follow = || !interrupted() && is_attended(&path);
        let log = path.with_extension("log");
        log::print(&log, part, false, &mut raw(false)?, &mut raw(true)?, follow)?;
        if is_attended(&path) {
            return Ok(left(None));
        }
        let now = Record::load(&path)?;
        let code = now.and_then(|r| r.state.exit_code).unwrap_or(0);
        Ok(ExitCode::from(code as u8))
    }

    /// Runs one more program in a container.
    pub fn exec(&self, exec: &Exec) -> Result<ExitCode, Failure> {
        let record = self.find(&exec.container)?;
        // It may also be up only for files to be copied.
        let visited = || {
            self.os == Os::Windows
                && is_attended(&self.container(&record.id))
                && System::open(&record.id).is_ok()
        };
        if !self.is_running(&record) && !visited() {
            return Err(format!("{} is not running", record.title()).into());
        }
        if self.os == Os::Linux {
            let more = exec.environment.iter().map(|(n, v)| format!("{n}={v}"));
            let mut command = linux::command(
                &record,
                exec.command.clone(),
                more,
                exec.terminal,
                exec.interactive,
            );
            if let Some(user) = &exec.user {
                command.user.clone_from(user);
            }
            if let Some(directory) = &exec.directory {
                command.directory.clone_from(directory);
            }
            command.behind = exec.behind;
            catch_interrupts()?;
            return Ok(ExitCode::from(control::exec(&record.id, command)? as u8));
        }
        if exec.behind {
            return Err("in Windows images, exec has no -d".into());
        }
        let mut spec = record.process;
        spec.command_line = quote::join(&exec.command);
        if record.settings.resources.gpus {
            spec.command_line = cards::through(&spec.command_line);
        }
        if let Some(user) = &exec.user {
            spec.user.clone_from(user);
        }
        if let Some(directory) = &exec.directory {
            spec.working_directory.clone_from(directory);
        }
        for (name, value) in &exec.environment {
            spec.environment
                .retain(|old, _| !old.eq_ignore_ascii_case(name));
            spec.environment.insert(name.clone(), value.clone());
        }
        spec.create_std_in_pipe = exec.interactive;
        spec.create_std_err_pipe = !exec.terminal;
        spec.emulate_console = exec.terminal;
        spec.console_size = None;
        let terminal = exec.terminal.then(Terminal::take).transpose()?;
        if terminal.is_some() {
            spec.console_size = Terminal::size();
        }
        catch_interrupts()?;
        let system = System::open(&record.id)?;
        let mut process = system.spawn(&spec)?;
        let killer = process.killer();
        let (exit, _) = attend(
            &mut process,
            &Output::Here,
            terminal.as_ref(),
            interrupted,
            || {
                // If it has just ended, there is nothing to end.
                let _ = killer.terminate();
            },
        )?;
        if interrupted() {
            return Ok(ExitCode::from(130));
        }
        Ok(exit_code(exit))
    }

    /// Ends a container, giving it `seconds` to do so by itself, or what it was made with.
    pub fn stop(&self, record: &Record, seconds: Option<u64>) -> Result<(), Failure> {
        let seconds = seconds.or(record.settings.stop_seconds).unwrap_or(GRACE);
        let path = self.container(&record.id);
        if !is_attended(&path) {
            return Ok(());
        }
        std::fs::write(path.with_extension("stop"), seconds.to_string())?;
        // Taking the storage and the network away has its own time.
        for _ in 0..(seconds + 60) * 20 {
            if !is_attended(&path) {
                self.tell_of(record, "stop", None);
                return Ok(());
            }
            thread::sleep(Duration::from_millis(50));
        }
        Err(format!("{} does not stop", record.title()).into())
    }

    /// Sends a signal to the program of a container. The one that cannot be refused ends all.
    pub fn kill(&self, record: &Record, signal: &str) -> Result<(), Failure> {
        const KILL: u32 = 9;
        let number = linux::signal_number(signal);
        let number = number.ok_or_else(|| format!("no such signal: {signal}"))?;
        if !self.is_running(record) {
            return Err(format!("{} is not running", record.title()).into());
        }
        match self.os {
            _ if number == KILL => self.stop(record, Some(0)),
            Os::Linux => {
                control::signal(&record.id, number)?;
                self.tell_of(record, "kill", Some(("signal", number.to_string())));
                Ok(())
            }
            Os::Windows => Err("there are no signals in Windows, other than KILL".into()),
        }
    }

    /// Gives a container another name.
    pub fn rename(&self, record: &Record, name: &str) -> Result<(), Failure> {
        if !is_name(name) {
            return Err(format!("not a name for a container: {name}").into());
        }
        let _lock = self.lock()?;
        let mut all = self.records()?.into_iter();
        if all.any(|r| r.name.as_deref() == Some(name) && !r.is_leaving()) {
            return Err(format!("there is already a container called {name}").into());
        }
        let path = self.container(&record.id);
        let request = path.with_extension("name");
        // Whoever looks after it has the record, and would write the old name again.
        for _ in 0..500 {
            if let Ok(_mine) = lock_container(&path) {
                let _ = std::fs::remove_file(&request);
                let mut record = Record::load(&path)?.ok_or("no such container")?;
                record.name = Some(name.into());
                record.save(&path)?;
                self.tell_of(&record, "rename", None);
                return Ok(());
            }
            if !request.exists() {
                if self.find(&record.id)?.name.is_some_and(|now| now == name) {
                    return Ok(());
                }
                let partial = path.with_extension("name.partial");
                std::fs::write(&partial, name)?;
                std::fs::rename(&partial, &request)?;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = std::fs::remove_file(&request);
        Err(format!("{} does not answer", record.title()).into())
    }

    /// Deletes a container, and with `force` even one that is running.
    pub fn remove(&self, record: &Record, force: bool) -> Result<(), Failure> {
        let path = self.container(&record.id);
        if self.is_going_on(record)? {
            if !force {
                return Err(format!("{} is running; stop it, or use -f", record.title()).into());
            }
            self.stop(record, Some(0))?;
        }
        let _lock = lock_container(&path)?;
        self.discard(&record.id)
    }

    /// Waits until a container ends, and tells its exit code.
    pub fn wait(&self, name: &str) -> Result<u32, Failure> {
        let mut record = self.find(name)?;
        let path = self.container(&record.id);
        while is_attended(&path) {
            thread::sleep(Duration::from_millis(50));
            // If it is deleted when it ends, the last thing known stands.
            if let Some(new) = Record::load(&path)? {
                record = new;
            }
        }
        record
            .state
            .exit_code
            .ok_or_else(|| format!("{} did not say how it ended", record.title()).into())
    }

    /// Prints what the running containers of these homes use, or only those with these names.
    pub fn stats(homes: &[Self], names: &[String]) -> Result<(), Failure> {
        const SAMPLE: Duration = Duration::from_millis(500);
        let mut running = Vec::new();
        for home in homes {
            for record in home.records()? {
                if home.is_running(&record) && (names.is_empty() || record.is_one_of(names)) {
                    let system = match home.os {
                        Os::Linux => None,
                        Os::Windows => Some(System::open(&record.id)?),
                    };
                    running.push((system, record));
                }
            }
        }
        let ask = |system: &Option<System>, record: &Record| match system {
            Some(system) => system.usage().ok(),
            None => {
                let usage = control::usage(&record.id).ok()?;
                Some(Usage {
                    uptime: usage.uptime,
                    processor: usage.processor,
                    memory: usage.memory,
                })
            }
        };
        let sample = || -> Vec<Option<Usage>> {
            running
                .iter()
                .map(|(system, record)| ask(system, record))
                .collect()
        };
        let before = sample();
        thread::sleep(SAMPLE);
        let mut rows = vec![["CONTAINER", "NAME", "CPU", "MEMORY"].map(String::from)];
        for (((_, record), before), after) in running.iter().zip(before).zip(sample()) {
            // One that has ended meanwhile is left out.
            if let (Some(before), Some(after)) = (before, after) {
                let time = after.uptime.saturating_sub(before.uptime).as_secs_f64();
                let used = after.processor.saturating_sub(before.processor);
                rows.push([
                    record.id[..12].into(),
                    record.name.clone().unwrap_or_default(),
                    // Of one processor, so it can go over 100.
                    format!("{:.1}%", 100.0 * used.as_secs_f64() / time.max(0.001)),
                    size(after.memory),
                ]);
            }
        }
        print!("{}", table(&rows));
        Ok(())
    }

    /// Lists the images of these homes.
    pub fn list_images(homes: &[Self], quiet: bool, format: Option<&str>) -> Result<(), Failure> {
        let mut rows = vec![["IMAGE", "SYSTEM", "ID", "SINCE", "SIZE"].map(String::from)];
        let mut images = Vec::new();
        for home in homes {
            images.extend(home.store()?.images()?.into_iter().map(|i| (home.os, i)));
        }
        if let Some(format) = format {
            let rows = images.iter().map(|(os, i)| describe::image_row(*os, i));
            return print_all(format, &rows.collect::<Vec<_>>());
        }
        for (os, stored) in images {
            if quiet {
                println!("{}", stored.name);
                continue;
            }
            let since = stored
                .since
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let manifest = &stored.image.manifest;
            rows.push([
                stored.name.clone(),
                os.name().into(),
                manifest.config.digest.hex()[..12].into(),
                format!("{} ago", span(now().saturating_sub(since))),
                size(manifest.layers.iter().map(|l| l.size).sum()),
            ]);
        }
        if !quiet {
            print!("{}", table(&rows));
        }
        Ok(())
    }

    /// Gives an image one more name.
    pub fn tag(&self, name: &str, new: &str) -> Result<(), Failure> {
        let (reference, new): (Reference, Reference) = (name.parse()?, new.parse()?);
        if new.version.contains(':') {
            return Err("an image cannot be given a digest as its name".into());
        }
        let store = self.store()?;
        let manifest = store
            .manifest(&reference)?
            .ok_or_else(|| format!("no such image: {reference}"))?;
        store.remember(&new, &manifest)?;
        self.tell("image", "tag", &new.to_string(), []);
        Ok(())
    }

    /// Sends an image to the registry in its name.
    pub fn push(&self, name: &str) -> Result<(), Failure> {
        let _using = self.using()?;
        let reference: Reference = name.parse()?;
        let store = self.store()?;
        let missing = || format!("no such image: {reference}");
        store.image(&reference)?.ok_or_else(missing)?;
        let manifest = store.manifest(&reference)?.ok_or_else(missing)?;
        registry().push(&reference, &manifest, &store, |blob| {
            eprintln!(
                "silobox: sending {} ({})",
                &blob.digest.hex()[..12],
                size(blob.size)
            );
        })?;
        Ok(())
    }

    /// Forgets an image. Its files go with the next [`Home::prune`].
    pub fn remove_image(&self, name: &str) -> Result<(), Failure> {
        let reference: Reference = name.parse()?;
        if !self.store()?.forget(&reference)? {
            return Err(format!("no such image: {reference}").into());
        }
        self.tell("image", "untag", &reference.to_string(), []);
        Ok(())
    }

    /// Forgets the images that no container has, and returns their names.
    pub fn remove_unused_images(&self) -> Result<Vec<String>, Failure> {
        let _alone = self.alone()?;
        let records = self.records()?;
        let mut names = Vec::new();
        for stored in self.store()?.images()? {
            if !records.iter().any(|r| r.image == stored.name) {
                self.remove_image(&stored.name)?;
                names.push(stored.name);
            }
        }
        Ok(names)
    }

    /// Deletes the containers that have ended.
    pub fn remove_ended(&self) -> Result<(), Failure> {
        for record in self.records()? {
            if record.keep && !is_attended(&self.container(&record.id)) {
                self.remove(&record, false)?;
                println!("{}", record.title());
            }
        }
        Ok(())
    }
}

pub fn status(record: &Record, attended: bool, now: u64) -> String {
    let state = &record.state;
    let since = |time: Option<u64>| span(now.saturating_sub(time.unwrap_or(now)));
    match state.status {
        Status::Running if attended => {
            let health = state
                .health
                .map_or(String::new(), |h| format!(" ({})", h.name()));
            let paused = if state.paused { " (paused)" } else { "" };
            format!("up {}{health}{paused}", since(state.started))
        }
        Status::Created if attended => "starting".into(),
        Status::Restarting if attended => "restarting".into(),
        Status::Exited if attended => "stopping".into(),
        Status::Exited if state.exit_code.is_some() => format!(
            "exited ({}) {} ago",
            state.exit_code.unwrap_or_default(),
            since(state.finished)
        ),
        Status::Created => "created".into(),
        // Windows stops a container when its silobox goes, whatever it was doing.
        _ => "cut off".into(),
    }
}

/// Writes a line for each of these, as `--format` says.
pub fn print_all(format: &str, values: &[Value]) -> Result<(), Failure> {
    if format == "json" {
        values.iter().for_each(|v| print_line(&v.to_string()));
        return Ok(());
    }
    let format = format.replace(r"\t", "\t").replace(r"\n", "\n");
    let (titled, format) = match format.strip_prefix("table ") {
        Some(rest) => (true, rest),
        None => (false, format.as_str()),
    };
    let template = Template::parse(format)?;
    let mut lines: Vec<_> = titled.then(|| template.titles()).into_iter().collect();
    for value in values {
        lines.push(template.write(value)?);
    }
    if titled {
        lines = columns(&lines);
    }
    lines.iter().for_each(|line| print_line(line));
    Ok(())
}

/// Aligns what tabulators separate.
fn columns(lines: &[String]) -> Vec<String> {
    let mut widths = Vec::new();
    for line in lines {
        for (i, cell) in line.split('\t').enumerate() {
            let width = cell.chars().count();
            match widths.get_mut(i) {
                Some(old) => *old = width.max(*old),
                None => widths.push(width),
            }
        }
    }
    let align = |line: &String| {
        let cells = line.split('\t').zip(&widths);
        let line: String = cells.map(|(c, &w)| format!("{c:<w$}   ")).collect();
        line.trim_end().to_owned()
    };
    lines.iter().map(align).collect()
}

/// Aligns the columns. Empty cells at the end take no room.
pub fn table<const N: usize>(rows: &[[String; N]]) -> String {
    let mut out = String::new();
    for row in rows {
        let mut line = String::new();
        for (i, cell) in row.iter().enumerate() {
            let width = rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0);
            line.push_str(&format!("{cell:<width$}  "));
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

pub fn shorten(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        text.into()
    } else {
        text.chars().take(limit - 1).chain(['…']).collect()
    }
}

/// A time for people, in its largest unit.
pub fn span(seconds: u64) -> String {
    let (n, unit) = match seconds {
        0..60 => (seconds, "second"),
        60..3600 => (seconds / 60, "minute"),
        3600..86_400 => (seconds / 3600, "hour"),
        _ => (seconds / 86_400, "day"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// Bytes for people.
pub fn size(bytes: u64) -> String {
    let bytes = bytes as f64;
    if bytes >= 1e9 {
        format!("{:.1} GB", bytes / 1e9)
    } else if bytes >= 1e6 {
        format!("{:.0} MB", bytes / 1e6)
    } else {
        format!("{:.0} kB", bytes / 1e3)
    }
}

/// Prints without failing when nobody reads.
pub fn print_line(text: &str) {
    let _ = writeln!(std::io::stdout(), "{text}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns_are_aligned() {
        let rows = [["A", "B"], ["long", ""], ["x", "y"]].map(|r| r.map(String::from));
        assert_eq!(table(&rows), "A     B\nlong\nx     y\n");
    }

    #[test]
    fn columns_of_a_format_are_aligned() {
        let lines = ["NAMES\tIMAGE", "a\tb", "longer\tc"].map(String::from);
        assert_eq!(
            columns(&lines),
            ["NAMES    IMAGE", "a        b", "longer   c"]
        );
    }

    #[test]
    fn amounts_are_for_people() {
        assert_eq!(span(1), "1 second");
        assert_eq!(span(7200), "2 hours");
        assert_eq!(size(1_500_000_000), "1.5 GB");
        assert_eq!(size(2_000), "2 kB");
        assert_eq!(shorten("abcdef", 4), "abc…");
    }

    #[test]
    fn a_container_without_its_silobox_is_not_running() {
        let mut record = Record::default();
        record.state.status = Status::Running;
        record.state.started = Some(100);
        assert_eq!(status(&record, true, 160), "up 1 minute");
        assert_eq!(status(&record, false, 160), "cut off");
        record.state.status = Status::Exited;
        record.state.exit_code = Some(3);
        record.state.finished = Some(158);
        assert_eq!(status(&record, false, 160), "exited (3) 2 seconds ago");
    }
}
