//! What makes macOS call silobox when it starts: an agent of the user, that runs when they sign
//! in, or, for root, a daemon that waits for nobody.

use std::fs;
use std::io;
use std::path::PathBuf;

use silobox_host::is_root;

use crate::Failure;
use crate::home::Os;

const NAME: &str = "silobox.startup";

fn file() -> Result<PathBuf, Failure> {
    let folder = if is_root() {
        "/Library/LaunchDaemons".into()
    } else {
        let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
        PathBuf::from(home).join("Library/LaunchAgents")
    };
    Ok(folder.join(format!("{NAME}.plist")))
}

/// What the file says. The containers go on when it ends, as nobody of silobox is always running.
fn text(program: &str) -> String {
    let program = program.replace('&', "&amp;");
    let program = program.replace('<', "&lt;").replace('>', "&gt;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{NAME}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{program}</string>
		<string>startup</string>
		<string>now</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>AbandonProcessGroup</key>
	<true/>
</dict>
</plist>
"#
    )
}

/// Makes the containers start with macOS from now on. It reads that folder each time.
pub fn turn_on(_: Os) -> Result<(), Failure> {
    let program = std::env::current_exe()?;
    let program = program
        .to_str()
        .ok_or("the path of silobox is not Unicode")?;
    let file = file()?;
    if let Some(folder) = file.parent() {
        fs::create_dir_all(folder)?;
    }
    Ok(fs::write(&file, text(program))?)
}

/// Undoes [`turn_on`].
pub fn turn_off(_: Os) -> Result<(), Failure> {
    match fs::remove_file(file()?) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Whether the containers start with macOS.
pub fn is_on(_: Os) -> Result<bool, Failure> {
    Ok(file()?.exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_strange_path_is_still_a_path() {
        assert!(text("/a & <b>/silobox").contains("<string>/a &amp; &lt;b&gt;/silobox</string>"));
    }
}
