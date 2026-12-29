//! Signs the packages of a version, at home. It is not given with silobox.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use sha2::{Digest, Sha256};
use silobox_oci::seal::{END, Signer};

const HELP: &str = "silobox-sign new KEY           Make a key, and print what goes in release.pub
silobox-sign public KEY        Print it again
silobox-sign sign KEY FILE...  Leave the signatures of each package beside it

The password of the key is in SILOBOX_SIGN_PASSWORD.";

type Failure = Box<dyn std::error::Error>;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Failure> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let password = || std::env::var("SILOBOX_SIGN_PASSWORD").map_err(|_| HELP);
    let open =
        |key: &str| -> Result<Signer, Failure> { Ok(Signer::open(&fs::read(key)?, &password()?)?) };
    match arguments[..] {
        ["new", key] => {
            let (signer, text) = Signer::new(&password()?)?;
            // Never over another one.
            let mut file = File::create_new(key)?;
            file.write_all(&text)?;
            file.sync_all()?;
            print!("{}", signer.public());
        }
        ["public", key] => print!("{}", open(key)?.public()),
        ["sign", key, ref files @ ..] if !files.is_empty() => {
            let signer = open(key)?;
            for file in files {
                let hash = Sha256::digest(fs::read(file)?);
                let digest: String = hash.iter().map(|b| format!("{b:02x}")).collect();
                let name = Path::new(file).file_name().and_then(|n| n.to_str());
                let name = name.ok_or("a package without a name")?;
                fs::write(format!("{file}{END}"), signer.sign(name, &digest)?)?;
                println!("{name}{END}");
            }
        }
        _ => return Err(HELP.into()),
    }
    Ok(())
}
