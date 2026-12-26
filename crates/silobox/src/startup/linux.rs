//! What makes Linux call silobox when it starts: a unit of `systemd`, of the user or, for root, of
//! the computer.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::Command;

use silobox_host::is_root;

use crate::Failure;
use crate::home::Os;

const NAME: &str = "silobox.service";

fn unit() -> Result<PathBuf, Failure> {
    if is_root() {
        return Ok(PathBuf::from("/etc/systemd/system").join(NAME));
    }
    let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|b| !b.is_empty()) {
        Some(base) => PathBuf::from(base),
        None => PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set")?).join(".config"),
    };
    Ok(base.join("systemd/user").join(NAME))
}

/// What the unit says. The containers go on when it ends, as nobody of silobox is always running.
fn text(program: &str, target: &str) -> String {
    // What `systemd` would take for something else.
    let program = program.replace('\\', "\\\\").replace('"', "\\\"");
    let program = program.replace('%', "%%").replace('$', "$$");
    format!(
        "[Unit]\n\
         Description=Containers of silobox that have to be always running\n\
         Wants=network-online.target\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         RemainAfterExit=yes\n\
         KillMode=process\n\
         ExecStart=\"{program}\" startup now\n\
         \n\
         [Install]\n\
         WantedBy={target}\n"
    )
}

fn systemd(arguments: &[&str]) -> Result<(), Failure> {
    let mut program = Command::new("systemctl");
    if !is_root() {
        program.arg("--user");
    }
    let output = program.args(arguments).output()?;
    if output.status.success() {
        return Ok(());
    }
    let why = String::from_utf8_lossy(&output.stderr);
    Err(format!("systemctl {}: {}", arguments.join(" "), why.trim()).into())
}

/// Makes the containers start with Linux from now on.
pub fn turn_on(_: Os) -> Result<(), Failure> {
    let program = std::env::current_exe()?;
    let program = program
        .to_str()
        .ok_or("the path of silobox is not Unicode")?;
    let unit = unit()?;
    if let Some(folder) = unit.parent() {
        fs::create_dir_all(folder)?;
    }
    let target = if is_root() {
        "multi-user.target"
    } else {
        "default.target"
    };
    fs::write(&unit, text(program, target))?;
    systemd(&["daemon-reload"])?;
    systemd(&["enable", NAME])?;
    if !is_root() {
        // Without this, what is of the user starts when they sign in and ends when they leave.
        let done = Command::new("loginctl").arg("enable-linger").output();
        if !done.is_ok_and(|d| d.status.success()) {
            eprintln!(
                "silobox: the containers will start when you sign in and end when you leave; \
                 for them to be always there, as root: loginctl enable-linger USER"
            );
        }
    }
    Ok(())
}

/// Undoes [`turn_on`].
pub fn turn_off(os: Os) -> Result<(), Failure> {
    if !is_on(os)? {
        return Ok(());
    }
    systemd(&["disable", NAME])?;
    match fs::remove_file(unit()?) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    systemd(&["daemon-reload"])
}

/// Whether the containers start with Linux.
pub fn is_on(_: Os) -> Result<bool, Failure> {
    Ok(unit()?.exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_strange_path_is_still_a_path() {
        let text = text("/a b/50%/$x/silobox", "default.target");
        assert!(text.contains("ExecStart=\"/a b/50%%/$$x/silobox\" startup now\n"));
    }
}
