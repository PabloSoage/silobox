//! `silobox profile`: where the programs of a container spend their time.

use std::fs;
use std::path::Path;
use std::time::Duration;

use silobox_engine_windows::catch_interrupts;
use silobox_profile::{FASTEST, Format, Profile, RATE, compare, summary, write};

use crate::Failure;
use crate::arguments::{Options, UsageError};
use crate::control;
use crate::home::{Home, Os};
use crate::manage::print_line;

/// How many functions are told, if nobody says.
const LINES: usize = 25;

/// How a file is written, by its name.
pub fn format_of(file: &str) -> Result<Format, UsageError> {
    Format::for_file(file).ok_or_else(|| {
        let ends = ".svg, .json, .txt, .folded, .perf or .chrome";
        UsageError(format!(
            "{file}: its name has to end in {ends}, to know how to write it"
        ))
    })
}

/// Reads what follows `profile`, and does it.
pub fn profile(rest: &[String]) -> Result<(), Failure> {
    let values = [
        "-t", "--time", "-r", "--rate", "-n", "-o", "--output", "--format", "--read",
    ];
    let options = Options::parse(rest, &["--compare"], &values)?;
    let value = |short, long| options.value(short).or(options.value(long));
    let number = |text: &str| -> Result<f64, UsageError> {
        let number = text.parse().ok().filter(|n| *n > 0.0 && *n < 1e6);
        number.ok_or_else(|| UsageError(format!("not a number that makes sense: {text}")))
    };
    let lines = options.value("-n").map_or(Ok(LINES as f64), number)? as usize;
    if options.has("--compare") {
        let names = options.names(2..=2)?;
        let [before, after] = [read(&names[0])?, read(&names[1])?];
        print_line(compare(&before, &after, lines).trim_end());
        return Ok(());
    }
    let output = value("-o", "--output");
    let format = match (options.value("--format"), output) {
        (Some(name), _) => {
            let format = Format::of(name);
            Some(format.ok_or_else(|| UsageError(format!("unknown format: {name}")))?)
        }
        (None, Some(file)) => Some(format_of(file)?),
        (None, None) => None,
    };
    let made = if let Some(file) = options.value("--read") {
        options.names(0..=0)?;
        read(file)?
    } else {
        let time = value("-t", "--time").map_or(Ok(10.0), number)?;
        let rate = value("-r", "--rate").map_or(Ok(f64::from(RATE)), number)?;
        if !(1.0..=f64::from(FASTEST)).contains(&rate) {
            return Err(UsageError(format!("from 1 to {FASTEST} samples per second")).into());
        }
        let (home, record) = Home::having(&options.names(1..=1)?[0])?;
        if home.os != Os::Linux {
            return Err("only for containers of Linux images".into());
        }
        if !home.is_running(&record) {
            return Err(format!("{} is not running", record.title()).into());
        }
        catch_interrupts()?;
        eprintln!("looking for {time} s; Ctrl+C to end");
        control::profile(&record.id, rate as u32, Duration::from_secs_f64(time))?
    };
    match (output, format) {
        (Some(file), Some(format)) => {
            save(&made, Path::new(file), format)?;
            print_line(summary(&made, lines.min(5)).trim_end());
        }
        (None, Some(format)) => {
            use std::io::Write;
            std::io::stdout().write_all(&write(&made, format))?;
        }
        _ => print_line(summary(&made, lines).trim_end()),
    }
    Ok(())
}

fn read(file: &str) -> Result<Profile, Failure> {
    let bytes = fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    Profile::read(&bytes).map_err(|e| format!("{file} is not a profile: {e}").into())
}

fn save(made: &Profile, file: &Path, format: Format) -> Result<(), Failure> {
    let shown = file.display();
    fs::write(file, write(made, format)).map_err(|e| format!("{shown}: {e}").into())
}

/// Waits for the container that this process runs to end, and writes where its time went.
pub fn keep(path: &Path) {
    let made = silobox_engine_linux::profile(None, None).map_err(Failure::from);
    let done = made.and_then(|made| {
        let format = format_of(&path.to_string_lossy())?;
        save(&made, path, format)
    });
    if let Err(error) = done {
        eprintln!("silobox: no profile: {error}");
    }
}
