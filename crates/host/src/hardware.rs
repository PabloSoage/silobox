//! What is soldered or plugged in a computer with Linux and is not USB: cards with an FPGA, memory of
//! an FPGA that is in the bus of the processor (AXI), pins, buses of small chips, JTAG...
//!
//! Linux gives each of them as files of `/dev`, or of `/sys`. This finds which ones there are, by the
//! names that their drivers give them.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// A kind of these things.
struct Kind {
    name: &'static str,
    /// How their files of `/dev` start. What follows is a number, or something like `1.0`.
    files: &'static [&'static str],
    /// The folder of `/sys/class` with those that are used through files of `/sys`.
    class: Option<&'static str>,
}

const KINDS: [Kind; 9] = [
    Kind {
        name: "gpio",
        files: &["gpiochip", "gpiomem"],
        class: None,
    },
    Kind {
        name: "i2c",
        files: &["i2c-"],
        class: None,
    },
    Kind {
        name: "spi",
        files: &["spidev"],
        class: None,
    },
    // Registers and memory that programs map: how Linux gives what is in the AXI bus of a
    // Zynq or a Versal, with the memory that both sides share.
    Kind {
        name: "uio",
        files: &["uio", "udmabuf", "u-dma-buf"],
        class: None,
    },
    Kind {
        name: "serial",
        files: &[
            "ttyAMA", "ttyPS", "ttyUL", "ttymxc", "ttyS", "ttyUSB", "ttyACM",
        ],
        class: None,
    },
    // Those that are USB are given as such.
    Kind {
        name: "jtag",
        files: &["jtag", "xvc", "xilinx_xvc", "xfpga/xvc_pub.u"],
        class: None,
    },
    Kind {
        name: "iio",
        files: &["iio:device"],
        class: Some("iio"),
    },
    Kind {
        name: "pwm",
        files: &[],
        class: Some("pwm"),
    },
    Kind {
        name: "vfio",
        files: &["vfio/"],
        class: None,
    },
];

/// The cards with an FPGA, found by who drives them.
const FPGA: &str = "fpga";
/// The drivers that give their memory and their programs. Others, such as `xclmgmt`, are for who
/// looks after the card.
const DRIVERS: [&str; 10] = [
    "xocl",
    "zocl-drm",
    "zocl",
    "xdma",
    "xdma-chr",
    "qdma-pf",
    "qdma-vf",
    "dfl-pci",
    "intel-fpga-pci",
    "litepcie",
];

/// One of these things.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Thing {
    /// What it is, such as `gpio`.
    pub kind: &'static str,
    /// Which one: the name of its file, or the number of the card.
    pub name: String,
    /// What Linux tells about it.
    pub about: String,
    /// Its files of `/dev`.
    pub files: Vec<PathBuf>,
    /// Its folders of `/sys`, if it is used through them.
    pub folders: Vec<PathBuf>,
}

/// Which ones somebody wants: `gpio`, `gpio=gpiochip0`, `fpga=0,1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareWanted {
    kind: String,
    names: Vec<String>,
}

impl std::str::FromStr for HardwareWanted {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let (kind, names) = text.split_once('=').unwrap_or((text, ""));
        if kind != FPGA && !KINDS.iter().any(|k| k.name == kind) {
            let kinds: Vec<_> = KINDS.iter().map(|k| k.name).collect();
            return Err(format!(
                "{kind}: not a kind of hardware; there are {FPGA}, {}",
                kinds.join(", ")
            ));
        }
        let names = names.split(',').filter(|n| !n.is_empty() && *n != "all");
        Ok(Self {
            kind: kind.into(),
            names: names
                .map(|n| n.trim_start_matches("/dev/").into())
                .collect(),
        })
    }
}

impl std::fmt::Display for HardwareWanted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.kind)?;
        if !self.names.is_empty() {
            write!(f, "={}", self.names.join(","))?;
        }
        Ok(())
    }
}

impl HardwareWanted {
    /// Whether it is for cards with an FPGA.
    pub fn is_fpga(&self) -> bool {
        self.kind == FPGA
    }

    /// Those that it takes of `all`. It is an error if one that it names is not there.
    pub fn of<'a>(&self, all: &'a [Thing]) -> Result<Vec<&'a Thing>, String> {
        let mut kind = all.iter().filter(|t| t.kind == self.kind).peekable();
        if kind.peek().is_none() {
            return Err(format!("this computer has no {self}; see silobox hardware"));
        }
        if self.names.is_empty() {
            return Ok(kind.collect());
        }
        let kind: Vec<_> = kind.collect();
        let one = |name: &String| {
            let found = kind.iter().find(|t| t.name == *name);
            let missing = || {
                format!(
                    "this computer has no {} {name}; see silobox hardware",
                    self.kind
                )
            };
            found.copied().ok_or_else(missing)
        };
        self.names.iter().map(one).collect()
    }
}

/// All that there is now.
pub fn list() -> Vec<Thing> {
    if cfg!(any(target_os = "linux", target_os = "android")) {
        list_in(Path::new("/"))
    } else {
        Vec::new()
    }
}

fn list_in(root: &Path) -> Vec<Thing> {
    let mut all = cards(root);
    let mut files = names(&root.join("dev"));
    for folder in ["vfio", "xfpga"] {
        let inside = names(&root.join("dev").join(folder));
        files.extend(inside.into_iter().map(|name| format!("{folder}/{name}")));
    }
    for kind in &KINDS {
        let mut found: BTreeMap<(usize, String), Thing> = BTreeMap::new();
        let mut add = |name: &str, file: Option<PathBuf>, folder: Option<PathBuf>| {
            let thing = found.entry((name.len(), name.into())).or_default();
            (thing.kind, thing.name) = (kind.name, name.into());
            thing.files.extend(file);
            thing.folders.extend(folder);
        };
        for name in &files {
            let is_one = kind.files.iter().any(|start| {
                let rest = name.strip_prefix(start);
                let is_number = |c: char| c.is_ascii_digit() || matches!(c, '.' | '-');
                // Without a number they are of Linux, and not of the hardware, as `/dev/udmabuf`.
                let is_whole = kind.name == "vfio" || name == "gpiomem";
                rest.is_some_and(|r| is_whole || !r.is_empty() && r.chars().all(is_number))
            });
            if is_one && (kind.name != "serial" || is_real_port(root, name)) {
                add(name, Some(Path::new("/dev").join(name)), None);
            }
        }
        if let Some(class) = kind.class {
            for name in names(&root.join("sys/class").join(class)) {
                if let Some(folder) = real(root, &format!("sys/class/{class}/{name}")) {
                    add(&name, None, Some(folder));
                }
            }
        }
        all.extend(found.into_values().map(|mut thing| {
            thing.about = about(root, &thing.name);
            thing
        }));
    }
    all
}

fn names(folder: &Path) -> Vec<String> {
    let entries = fs::read_dir(folder).into_iter().flatten().flatten();
    let mut all: Vec<_> = entries
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    all.sort();
    all
}

fn text(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let text = text.trim_matches(['\0', '\n', ' ']);
    (!text.is_empty()).then(|| text.to_owned())
}

/// Where a link of `/sys` leads, as seen from `root`.
fn real(root: &Path, path: &str) -> Option<PathBuf> {
    let root = root.canonicalize().ok()?;
    let path = root.join(path).canonicalize().ok()?;
    Some(Path::new("/").join(path.strip_prefix(&root).ok()?))
}

/// Linux has files for serial ports that the computer does not have.
fn is_real_port(root: &Path, name: &str) -> bool {
    let kind = text(&root.join(format!("sys/class/tty/{name}/type")));
    !name.starts_with("ttyS") || kind.is_some_and(|k| k != "0")
}

fn about(root: &Path, file: &str) -> String {
    let name = file.rsplit('/').next().unwrap_or(file);
    let of = |class: &str, what: &str| text(&root.join(format!("sys/class/{class}/{name}/{what}")));
    of("i2c-dev", "name")
        .or_else(|| of("uio", "name"))
        .or_else(|| of("iio", "name"))
        .or_else(|| of("spidev", "device/modalias"))
        .or_else(|| text(&root.join(format!("sys/bus/gpio/devices/{name}/of_node/name"))))
        .or_else(|| {
            let path = format!("sys/bus/gpio/devices/{name}/../uevent");
            let about = text(&root.join(path))?;
            let driver = about.lines().find_map(|l| l.strip_prefix("DRIVER="))?;
            Some(driver.to_owned())
        })
        .unwrap_or_default()
}

/// The cards, and the FPGA that is in the chip of the processor. Several devices of PCI can be the
/// same card.
fn cards(root: &Path) -> Vec<Thing> {
    let mut places: BTreeMap<String, Vec<(String, PathBuf)>> = BTreeMap::new();
    for bus in ["pci", "platform"] {
        let folder = format!("sys/bus/{bus}/devices");
        for name in names(&root.join(&folder)) {
            let driver = fs::read_link(root.join(&folder).join(&name).join("driver"));
            let driver = driver
                .ok()
                .and_then(|d| Some(d.file_name()?.to_str()?.to_owned()));
            let Some(driver) = driver.filter(|d| DRIVERS.contains(&d.as_str())) else {
                continue;
            };
            let Some(place) = real(root, &format!("{folder}/{name}")) else {
                continue;
            };
            let card = name.rsplit_once('.').filter(|_| bus == "pci");
            let card = card.map_or(name.as_str(), |c| c.0).to_owned();
            places.entry(card).or_default().push((driver, place));
        }
    }
    let card = |(number, (place, parts)): (usize, (String, Vec<(String, PathBuf)>))| {
        let mut thing = Thing {
            kind: FPGA,
            name: number.to_string(),
            ..Thing::default()
        };
        for (driver, folder) in &parts {
            let seen = root.join(folder.strip_prefix("/").unwrap_or(folder));
            add_files(root, &seen, 6, &mut thing.files);
            // This driver does not tell whose they are.
            let numbers = place.split_once(':').map(|(_, n)| n.replace(':', ""));
            if let Some(start) = numbers.filter(|_| driver.starts_with("qdma")) {
                let own = names(&root.join("dev")).into_iter();
                let own = own.filter(|n| n.starts_with(&format!("qdma{start}")));
                thing.files.extend(own.map(|n| Path::new("/dev").join(n)));
            }
            let name = ["board_name", "device"]
                .iter()
                .find_map(|f| text(&seen.join(f)));
            thing.about = format!("{} ({driver}, {place})", name.unwrap_or_default());
        }
        thing.files.sort();
        thing.files.dedup();
        thing
    };
    places.into_iter().enumerate().map(card).collect()
}

/// The files of `/dev` of a device and of what is in it.
fn add_files(root: &Path, folder: &Path, depth: u32, files: &mut Vec<PathBuf>) {
    if let Some(about) = text(&folder.join("uevent"))
        && let Some(name) = about.lines().find_map(|l| l.strip_prefix("DEVNAME="))
    {
        let name = name.trim_start_matches("/dev/");
        // Where Linux says `xvc_pub.u1!0` it is a folder.
        let name = name.replace('!', "/");
        if !name.split('/').any(|part| part == "..") && root.join("dev").join(&name).exists() {
            files.push(Path::new("/dev").join(name));
        }
    }
    if depth == 0 {
        return;
    }
    for name in names(folder) {
        let inside = folder.join(&name);
        if fs::symlink_metadata(&inside).is_ok_and(|m| m.is_dir()) {
            add_files(root, &inside, depth - 1, files);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn what_there_is_is_found_by_the_names_of_linux() {
        let root = std::env::temp_dir().join(format!("silobox-hardware-{}", std::process::id()));
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        let device = "sys/devices/pci0000:97/0000:98:00.1";
        write(&format!("{device}/board_name"), "u250\n");
        write(
            &format!("{device}/drm/renderD128/uevent"),
            "MAJOR=226\nDEVNAME=dri/renderD128\n",
        );
        write(
            &format!("{device}/xvc/uevent"),
            "DEVNAME=../../etc/shadow\n",
        );
        write(
            "sys/devices/pci0000:97/0000:98:00.0/xclmgmt/uevent",
            "DEVNAME=xclmgmt1\n",
        );
        fs::create_dir_all(root.join("sys/bus/pci/devices")).unwrap();
        for (end, driver) in [("0", "xclmgmt"), ("1", "xocl")] {
            let name = format!("0000:98:00.{end}");
            let place = root.join("sys/devices/pci0000:97").join(&name);
            symlink(
                format!("../../../devices/pci0000:97/{name}"),
                root.join("sys/bus/pci/devices").join(&name),
            )
            .unwrap();
            symlink(
                format!("../../../bus/pci/drivers/{driver}"),
                place.join("driver"),
            )
            .unwrap();
        }
        for file in [
            "dri/renderD128",
            "xclmgmt1",
            "gpiochip0",
            "gpiochip10",
            "gpiochip2",
            "uio0",
            "uiox",
            "udmabuf",
            "ttyS0",
            "ttyS1",
            "null",
        ] {
            write(&format!("dev/{file}"), "");
        }
        write("sys/class/tty/ttyS0/type", "4\n");
        write("sys/class/tty/ttyS1/type", "0\n");
        write("sys/class/uio/uio0/name", "axi_dma\n");
        write("sys/class/pwm/pwmchip0/npwm", "2\n");
        let all = list_in(&root);
        fs::remove_dir_all(&root).unwrap();
        let found: Vec<_> = all
            .iter()
            .map(|t| format!("{} {}", t.kind, t.name))
            .collect();
        assert_eq!(
            found,
            [
                "fpga 0",
                "gpio gpiochip0",
                "gpio gpiochip2",
                "gpio gpiochip10",
                "uio uio0",
                "serial ttyS0",
                "pwm pwmchip0"
            ]
        );
        assert_eq!(all[0].files, [Path::new("/dev/dri/renderD128")]);
        assert_eq!(all[0].about, "u250 (xocl, 0000:98:00)");
        assert_eq!(all[4].about, "axi_dma");
        assert_eq!(all[6].folders, [Path::new("/sys/class/pwm/pwmchip0")]);
        let wanted = |text: &str| text.parse::<HardwareWanted>().unwrap();
        assert_eq!(wanted("gpio").of(&all).unwrap().len(), 3);
        assert_eq!(
            wanted("gpio=/dev/gpiochip2").of(&all).unwrap()[0].name,
            "gpiochip2"
        );
        assert!(wanted("gpio=gpiochip7").of(&all).is_err());
        assert!(wanted("spi").of(&all).is_err());
        assert!("disk".parse::<HardwareWanted>().is_err());
    }
}
