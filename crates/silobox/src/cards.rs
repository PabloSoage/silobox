//! What Windows leaves for others to do in a container with graphics cards. Its programs start
//! through silobox, which lets them find the libraries of graphics that Server Core does not have
//! and loads a library of its own in them, that finds the cards and hides the ones not chosen.

use std::fs;
use std::path::PathBuf;

use silobox_engine_windows::{Cards, Folder, RegistryValue, find_cards, start_with};

use crate::Failure;
use crate::container::new_id;
use crate::home::Home;

/// The library, that `build.rs` compiles.
const LIBRARY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cards.dll"));
/// What comes before the table in it.
const MARK: &[u8] = b"silobox: visible";
/// The most cards that the table can have.
const MOST: usize = 16;
/// The longest name of a device that it can have, with its NUL.
const NAME: usize = 200;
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

/// A folder with what the container needs, deleted at the end, and what goes in its registry.
pub struct Handed(PathBuf, Vec<RegistryValue>);

impl Handed {
    /// Makes one that lets only the cards with these numbers be seen, or all if there are none.
    pub fn new(home: &Home, numbers: &[u32]) -> Result<Self, Failure> {
        let cards = find_cards(numbers)?;
        let handed = Self(home.build(&new_id()), cards.registry());
        fs::create_dir(&handed.0)?;
        fs::copy(std::env::current_exe()?, handed.0.join("silobox.exe"))?;
        fs::write(handed.0.join("cards.dll"), library(&cards)?)?;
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

    /// What to add to the registry of the container.
    pub fn registry(&self) -> Vec<RegistryValue> {
        self.1.clone()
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
    Ok(start_with(Some(&library), COMMAND)?)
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
    table.resize(2 + 3 * MOST, 0);
    // One that does not fit is not found by its name, as without this library.
    let names = cards.names.iter().filter(|n| n.0.len() < NAME).take(MOST);
    let names: Vec<_> = names.collect();
    table.extend([cards.all.into(), names.len() as u32]);
    table.extend(names.iter().flat_map(|n| n.1));
    table.resize(4 + 5 * MOST, 0);
    let mut bytes: Vec<u8> = table.into_iter().flat_map(u32::to_le_bytes).collect();
    for (name, _) in names {
        let end = bytes.len() + 2 * NAME;
        bytes.extend(name.iter().flat_map(|c| c.to_le_bytes()));
        bytes.resize(end, 0);
    }
    library[mark..][..bytes.len()].copy_from_slice(&bytes);
    Ok(library)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_written_after_its_mark() {
        let cards = Cards {
            numbers: vec![[1, 2], [3, 4]],
            buses: vec![5],
            all: true,
            names: vec![(vec![7, 8], [6, 0])],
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
        assert_eq!([at(2 + 3 * MOST), at(3 + 3 * MOST)], [1, 1]);
        assert_eq!(at(4 + 3 * MOST), 6);
        let name = start + 4 * (4 + 5 * MOST);
        assert_eq!(library[name..][..6], [7, 0, 8, 0, 0, 0]);
    }
}
