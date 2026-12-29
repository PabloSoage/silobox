//! `silobox audit`: what a container of `run --audit` did with the computer.

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::Failure;
use crate::arguments::Options;
use crate::manage::print_line;

pub const USAGE: &str = "\
Usage: silobox run --audit FILE [OPTIONS] IMAGE [COMMAND]
       silobox audit [--all] [--html PAGE] FILE

With --audit, `run` writes in FILE all that the programs of the container do with
what is out of it: whom they talk to and what they ask, what they tell each
device of USB or serial port, which files of the computer they read, change or
delete, which programs they run, and what they were not let do. FILE.pcapng has
all the bytes of the network and of USB, for Wireshark.

Programs run as always and see nothing different. It goes with --sandbox, for
what you do not trust, and then --usb gives it only that device.

`audit` prints what matters first:

  !!  what may do harm or cannot be undone: another firmware, erasing a device,
      files that could be read and now look encrypted
  !   what is worth knowing

  --all        Every line, and not only the first ones of each part
  --html PAGE  Write it as a page for a browser

A program may know that it is in a container, or wait for another day: a report
with nothing in it does not prove that it is safe. What is encrypted is seen so.";

pub fn audit(rest: &[String]) -> Result<(), Failure> {
    let options = Options::parse(rest, &["--all"], &["--html"])?;
    let file = &options.names(1..=1)?[0];
    let text = fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    if let Some(page) = options.value("--html") {
        let html = silobox_audit::page(&text).map_err(|e| format!("{file}: {e}"))?;
        fs::write(page, html).map_err(|e| format!("{page}: {e}"))?;
        return Ok(());
    }
    let report = silobox_audit::report(&text, options.has("--all"));
    print_line(report.map_err(|e| format!("{file}: {e}"))?.trim_end());
    Ok(())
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
