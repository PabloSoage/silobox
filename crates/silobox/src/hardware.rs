//! What this computer has soldered or plugged that containers can use: `silobox hardware`.

use std::path::Path;

use silobox_engine_linux::Extra;
use silobox_host::hardware::{HardwareWanted, Thing, list};

use crate::Failure;
use crate::arguments::Options;
use crate::manage::table;
use crate::print_line;

/// Whether this user can write in a file of `/dev`. It is not opened, as that does something in some.
#[cfg(unix)]
fn is_open(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes())
        // SAFETY: the text ends in NUL.
        .is_ok_and(|path| unsafe { libc::access(path.as_ptr(), libc::R_OK | libc::W_OK) } == 0)
}

#[cfg(not(unix))]
fn is_open(_: &Path) -> bool {
    false
}

/// Does what follows `hardware`.
pub fn hardware(arguments: &[String]) -> Result<(), Failure> {
    let options = Options::parse(arguments, &["-q"], &[])?;
    options.names(0..=0)?;
    let all = list();
    if options.has("-q") {
        all.iter()
            .for_each(|t| print_line(&format!("{}={}", t.kind, t.name)));
        return Ok(());
    }
    let mut rows = vec![["KIND", "NAME", "WHAT IT IS", "FILES", "CONTAINERS"].map(String::from)];
    rows.extend(all.iter().map(|thing| {
        let paths = || thing.files.iter().chain(&thing.folders);
        let files: Vec<_> = paths().map(|f| f.display().to_string()).collect();
        let open = thing.files.iter().filter(|f| is_open(f)).count();
        let can = match thing.files.len() {
            all if all == open => "all",
            _ if open == 0 => "nothing, without being root",
            _ => "a part",
        };
        let about = [thing.kind, &thing.name, &thing.about].map(String::from);
        let [kind, name, about] = about;
        [kind, name, about, files.join(" "), can.into()]
    }));
    print_line(table(&rows).trim_end());
    Ok(())
}

/// Finds now what the container asks for, and adds its files.
pub fn find(extra: &mut Extra) -> Result<(), Failure> {
    if extra.hardware.is_empty() {
        return Ok(());
    }
    let all = list();
    for wanted in &extra.hardware {
        let wanted: HardwareWanted = wanted.parse()?;
        for thing in wanted.of(&all)? {
            warn(thing);
            for file in &thing.files {
                let to = file.to_string_lossy().into_owned();
                if !extra.devices.iter().any(|d| d.1 == to) {
                    extra.devices.push((file.clone(), to));
                }
            }
            extra.knobs.extend(thing.folders.iter().cloned());
        }
    }
    Ok(())
}

fn warn(thing: &Thing) {
    if !thing.files.is_empty() && !thing.files.iter().any(|f| is_open(f)) {
        let file = thing.files[0].display();
        eprintln!(
            "silobox: your user cannot use {file}, so the container cannot either; a rule of udev or its group gives it"
        );
    }
}
