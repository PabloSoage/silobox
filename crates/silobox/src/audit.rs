//! `silobox audit`: what a container of `run --audit`, or a program of this computer, did with it.

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use crate::Failure;
use crate::arguments::{Options, UsageError};
use crate::manage::print_line;
use crate::quote;

pub const USAGE: &str = "\
Usage: silobox run --audit FILE [OPTIONS] IMAGE [COMMAND]
       silobox audit --run FILE [--sandbox [--device PATH] | --elevated] [--open-tls]
                     PROGRAM [ARGUMENTS]
       silobox audit [--all] [--html PAGE] FILE

With --audit, `run` writes in FILE all that the programs of the container do with
what is out of it: whom they talk to and what they ask, what they tell each
device of USB or serial port, which files of the computer they read, change or
delete, which programs they run, and what they were not let do. FILE.pcapng has
all the bytes of the network and of USB, for Wireshark.

Programs run as always and see nothing different. It goes with --sandbox, for
what you do not trust, and then --usb gives it only that device.

In Windows and Linux, `audit --run` does the same with a program of the computer
itself, and with all those that it starts. It is the system who tells what they do,
so nothing is put in them. It needs a terminal of an administrator, or sudo, but the
program gets only the rights that it would have if you opened it:

  --sandbox   It cannot change your files nor your settings, only read them. It
              does have the network
  --device PATH  With --sandbox in Linux, a device that it can use even so, as
              /dev/ttyUSB0 or one of /dev/bus/usb. Can be repeated
  --open-tls  In Linux, also what it sends and gets encrypted by OpenSSL or GnuTLS,
              before it is. The kernel changes a byte of those libraries in its
              memory, and a program that looks for it would know
  --elevated  It gets the rights of an administrator or root, as installers
              ask for

It also compares what runs by itself in the computer before and after.

`audit FILE` prints what matters first:

  !!  what may do harm or cannot be undone: another firmware, erasing a device,
      files that could be read and now look encrypted
  !   what is worth knowing

  --all        Every line, and not only the first ones of each part
  --html PAGE  Write it as a page for a browser

A program may know that it is in a container, or wait for another day: a report
with nothing in it does not prove that it is safe. What is encrypted is seen so.";

pub fn audit(rest: &[String]) -> Result<ExitCode, Failure> {
    // What goes after the program is for it.
    if let Some(asked) = Asked::parse(rest)? {
        return run(&asked);
    }
    let options = Options::parse(rest, &["--all"], &["--html"])?;
    let file = &options.names(1..=1)?[0];
    let text = fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    if let Some(page) = options.value("--html") {
        let html = silobox_audit::page(&text).map_err(|e| format!("{file}: {e}"))?;
        fs::write(page, html).map_err(|e| format!("{page}: {e}"))?;
        return Ok(ExitCode::SUCCESS);
    }
    let report = silobox_audit::report(&text, options.has("--all"));
    print_line(report.map_err(|e| format!("{file}: {e}"))?.trim_end());
    Ok(ExitCode::SUCCESS)
}

/// A program of this computer to look at.
#[derive(Debug, PartialEq)]
struct Asked<'a> {
    file: &'a str,
    is_closed: bool,
    is_elevated: bool,
    is_open: bool,
    devices: Vec<&'a str>,
    program: &'a [String],
}

impl<'a> Asked<'a> {
    fn parse(mut rest: &'a [String]) -> Result<Option<Self>, UsageError> {
        let (mut file, mut is_closed, mut is_elevated) = (None, false, false);
        let mut is_open = false;
        let mut devices = Vec::new();
        while let Some((first, more)) = rest.split_first() {
            match first.as_str() {
                "--run" | "--device" => {
                    let (name, more) = more
                        .split_first()
                        .ok_or_else(|| UsageError(format!("{first} needs a value")))?;
                    rest = more;
                    match first.as_str() {
                        "--run" => file = Some(name.as_str()),
                        _ => devices.push(name.as_str()),
                    }
                    continue;
                }
                "--sandbox" => is_closed = true,
                "--elevated" => is_elevated = true,
                "--open-tls" => is_open = true,
                "--" => {
                    rest = more;
                    break;
                }
                _ => match first.split_once('=') {
                    Some(("--run", name)) => file = Some(name),
                    Some(("--device", name)) => devices.push(name),
                    _ => break,
                },
            }
            rest = more;
        }
        let Some(file) = file else {
            return Ok(None);
        };
        if is_closed && is_elevated {
            return Err(UsageError("--sandbox does not go with --elevated".into()));
        }
        if is_open && cfg!(not(target_os = "linux")) {
            let why = "--open-tls is only for Linux: in Windows, what goes through its own libraries is always told";
            return Err(UsageError(why.into()));
        }
        if !devices.is_empty() && (cfg!(not(target_os = "linux")) || !is_closed) {
            let why = "--device is for --sandbox in Linux: without it, a program has all those of the user";
            return Err(UsageError(why.into()));
        }
        if rest.is_empty() || rest[0].starts_with('-') {
            return Err(UsageError("which program?".into()));
        }
        Ok(Some(Self {
            file,
            is_closed,
            is_elevated,
            is_open,
            devices,
            program: rest,
        }))
    }
}

/// Where a program is, as a terminal would look for it.
#[cfg(not(windows))]
fn find(name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let can_run = |path: &PathBuf| {
        let about = path.metadata();
        about.is_ok_and(|a| a.is_file() && a.permissions().mode() & 0o111 != 0)
    };
    if name.contains('/') {
        return std::path::absolute(name).ok().filter(can_run);
    }
    let folders = std::env::var_os("PATH").unwrap_or_default();
    let mut all = std::env::split_paths(&folders).map(|folder| folder.join(name));
    all.find(can_run)
}

/// Where a program is, as a terminal would look for it.
#[cfg(windows)]
fn find(name: &str) -> Option<PathBuf> {
    let ends = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
    let with_ends = |at: PathBuf| {
        let own = at.extension().is_some().then(|| at.clone());
        let more = ends.split(';').map(move |end| {
            let mut name = at.clone().into_os_string();
            name.push(end.to_lowercase());
            PathBuf::from(name)
        });
        own.into_iter().chain(more).find(|path| path.is_file())
    };
    if Path::new(name).components().count() > 1 {
        return with_ends(std::path::absolute(name).ok()?);
    }
    let folders = std::env::var_os("PATH").unwrap_or_default();
    let here = std::env::current_dir().ok();
    let mut all = here.into_iter().chain(std::env::split_paths(&folders));
    all.find_map(|folder| with_ends(folder.join(name)))
}

/// What Windows has to be told to run a file, as only programs run by themselves.
fn line(path: &Path, arguments: &[String]) -> String {
    let mut all = vec![path.to_string_lossy().into_owned()];
    all.extend_from_slice(arguments);
    let end = path
        .extension()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();
    match end.as_str() {
        "bat" | "cmd" => format!("cmd.exe /d /s /c \"{}\"", quote::join(&all)),
        "ps1" => format!(
            "powershell.exe -ExecutionPolicy Bypass -File {}",
            quote::join(&all)
        ),
        "msi" => format!("msiexec.exe /i {}", quote::join(&all)),
        _ => quote::join(&all),
    }
}

fn run(asked: &Asked) -> Result<ExitCode, Failure> {
    let name = &asked.program[0];
    let path = find(name).ok_or_else(|| format!("{name}: there is no such program"))?;
    let look = silobox_look::Look {
        file: std::path::absolute(asked.file).map_err(|e| format!("{}: {e}", asked.file))?,
        command: line(&path, &asked.program[1..]),
        arguments: asked.program[1..].to_vec(),
        program: path.to_string_lossy().into_owned(),
        is_closed: asked.is_closed,
        is_elevated: asked.is_elevated,
        is_open: asked.is_open,
        devices: asked.devices.iter().map(Into::into).collect(),
    };
    silobox_engine_windows::catch_interrupts()?;
    let code =
        silobox_look::run(&look, silobox_engine_windows::interrupted).map_err(|e| e.to_string())?;
    eprintln!(
        "silobox: what it did is in {0}: silobox audit {0}",
        asked.file
    );
    // Windows gives numbers of 32 bits, and here only 8 are left.
    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
}

/// Whether a file is where the container could change it.
pub fn is_exposed<'a>(file: &Path, mut folders: impl Iterator<Item = &'a Path>) -> bool {
    // It may not be there yet, but its folder is.
    let real = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_owned());
    let name = file.file_name().unwrap_or_default();
    let above = file.parent().map_or_else(PathBuf::new, real);
    let file = real(&above.join(name));
    let has_dots = file.components().any(|c| c == Component::ParentDir);
    has_dots || folders.any(|folder| file.starts_with(real(folder)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_after_the_program_is_for_it() {
        let words = |text: &str| -> Vec<String> { text.split(' ').map(Into::into).collect() };
        let all = words("--run f --sandbox a.exe --elevated -x");
        let asked = Asked::parse(&all).unwrap().unwrap();
        assert_eq!(
            (asked.file, asked.is_closed, asked.is_elevated),
            ("f", true, false)
        );
        assert_eq!(asked.program, words("a.exe --elevated -x"));
        assert!(Asked::parse(&words("--all f")).unwrap().is_none());
        for bad in [
            "--run f",
            "--run",
            "--run f --sandbox --elevated a",
            "--run f --other a",
        ] {
            assert!(Asked::parse(&words(bad)).is_err(), "{bad}");
        }
        let script = line(Path::new("/a b/x.cmd"), &words("1 2"));
        assert_eq!(script, "cmd.exe /d /s /c \"\"/a b/x.cmd\" 1 2\"");
    }

    #[test]
    fn it_is_known_where_the_file_is() {
        let folder = std::env::temp_dir().join(format!("silobox-exposed-{}", std::process::id()));
        fs::create_dir_all(folder.join("in")).unwrap();
        let inside = folder.join("in");
        let is = |file: &Path| is_exposed(file, [inside.as_path()].into_iter());
        assert!(is(&inside.join("new")) && is(&folder.join("in/../in/new")));
        assert!(!is(&folder.join("new")) && !is(&folder.join("inside")));
        fs::remove_dir_all(folder).unwrap();
    }
}
