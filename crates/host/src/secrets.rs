//! Names and passwords for registries: in macOS in the keychain of the user who runs silobox, and in
//! Linux in a file that only they can read.

use std::io::{self, BufRead, IsTerminal, Write};

use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "secrets/file.rs"]
mod kept;
#[cfg(target_os = "macos")]
#[path = "secrets/keychain.rs"]
mod kept;

/// A name and its password.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Credentials {
    /// The name.
    pub user: String,
    /// The password, or a token used as one.
    pub password: String,
}

/// Reads a line from the input. On a terminal, asks for it with `question`, and does not show
/// what is typed if it is `secret`.
pub fn ask(question: &str, secret: bool) -> io::Result<String> {
    let input = io::stdin();
    let terminal = input.is_terminal();
    if terminal {
        eprint!("{question}: ");
        io::stderr().flush()?;
    }
    let mut before = None;
    if terminal && secret {
        let mode = tcgetattr(&input)?;
        let mut quiet = mode.clone();
        quiet.local_modes &= !LocalModes::ECHO;
        tcsetattr(&input, OptionalActions::Now, &quiet)?;
        before = Some(mode);
    }
    let mut line = String::new();
    let read = input.lock().read_line(&mut line);
    if let Some(mode) = before {
        tcsetattr(&input, OptionalActions::Now, &mode)?;
        eprintln!();
    }
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).into())
}
