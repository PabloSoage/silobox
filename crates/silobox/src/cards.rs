//! What Windows leaves for others to do in a container with graphics cards. Its programs start
//! through silobox, which lets them find the libraries of graphics that Server Core does not have
//! and, when they are not to see all the cards, loads a library of its own in them.

use std::fs;
use std::path::PathBuf;

use silobox_engine_windows::{Cards, Folder, find_cards, start_with};

use crate::Failure;
use crate::container::new_id;
use crate::home::Home;

/// The library, that `build.rs` compiles.
const LIBRARY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cards.dll"));
/// What comes before the table in it.
const MARK: &[u8] = b"silobox: visible";
/// The most cards that the table can have.
const MOST: usize = 16;
/// The folder of the container with silobox and the library.
const FOLDER: &str = r"C:\silobox-cards";
/// The libraries of the computer that programs and drivers use with the cards. The ones that the
/// image has win over them.
const SYSTEM: [&str; 5] = [
    "avicap32.dll",
    "dxva2.dll",
    "glu32.dll",
    "msvfw32.dll",
    "opengl32.dll",
];
/// The command of silobox that starts a program with all this.
pub const COMMAND: &str = "with-cards";

/// A folder with what the container needs, deleted at the end.
pub struct Handed(PathBuf);

impl Handed {
    /// Makes one that lets only the cards with these numbers be seen, or all if there are none.
    pub fn new(home: &Home, numbers: &[u32]) -> Result<Self, Failure> {
        let handed = Self(home.build(&new_id()));
        fs::create_dir(&handed.0)?;
        fs::copy(std::env::current_exe()?, handed.0.join("silobox.exe"))?;
        if !numbers.is_empty() {
            fs::write(handed.0.join("cards.dll"), library(&find_cards(numbers)?)?)?;
        }
        let system = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
        let system = PathBuf::from(system).join("System32");
        for name in SYSTEM {
            // Not every edition of Windows has them all.
            if system.join(name).exists() {
                fs::copy(system.join(name), handed.0.join(name))?;
            }
        }
        Ok(handed)
    }

    /// The folder, for the container.
    pub fn folder(&self) -> Result<Folder, Failure> {
        let path = self
            .0
            .to_str()
            .ok_or("the path of silobox is not Unicode")?;
        Ok(Folder {
            host_path: path.into(),
            container_path: FOLDER.into(),
            read_only: true,
        })
    }
}

impl Drop for Handed {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("silobox: cleaning up: {}: {e}", self.0.display());
        }
    }
}

/// The command line that starts another one with all this.
pub fn through(command_line: &str) -> String {
    format!(r"{FOLDER}\silobox.exe {COMMAND} {command_line}")
}

/// Runs, in the container, the program that comes after the name of the command. Gives how it
/// ended.
pub fn run() -> Result<u32, Failure> {
    let silobox = std::env::current_exe()?;
    let library = silobox.with_file_name("cards.dll");
    let mut path = std::env::var_os("PATH").unwrap_or_default();
    path.push(format!(";{FOLDER}"));
    // SAFETY: there is only this thread.
    unsafe { std::env::set_var("PATH", path) };
    let library = library.exists().then_some(library.as_path());
    Ok(start_with(library, COMMAND)?)
}

/// The library, with the table filled in.
fn library(cards: &Cards) -> Result<Vec<u8>, Failure> {
    let mut library = LIBRARY.to_vec();
    let mut places = library.windows(MARK.len()).enumerate();
    let mark = places
        .find(|(_, bytes)| *bytes == MARK)
        .map(|(at, _)| at + MARK.len())
        .ok_or("the library of the graphics cards is not right")?;
    if cards.numbers.len() > MOST {
        return Err("too many graphics cards".into());
    }
    let mut table = vec![cards.numbers.len() as u32, cards.buses.len() as u32];
    table.extend(cards.numbers.iter().flatten());
    table.resize(2 + 2 * MOST, 0);
    table.extend(&cards.buses);
    for (i, number) in table.into_iter().enumerate() {
        library[mark + 4 * i..][..4].copy_from_slice(&number.to_le_bytes());
    }
    Ok(library)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_written_after_its_mark() {
        let cards = Cards {
            numbers: vec![[1, 2], [3, 4]],
            buses: vec![5],
        };
        let library = library(&cards).unwrap();
        assert_eq!(library.len(), LIBRARY.len());
        let changed: Vec<_> = (0..library.len())
            .filter(|&i| library[i] != LIBRARY[i])
            .collect();
        let start = changed[0];
        let at = |i: usize| library[start + 4 * i];
        assert_eq!(
            [at(0), at(1), at(2), at(3), at(4), at(5)],
            [2, 1, 1, 2, 3, 4]
        );
        assert_eq!(at(2 + 2 * MOST), 5);
    }
}
