//! The graphics cards of the computer, for a container.
//!
//! The devices are not enough: the libraries that talk to them have to be of the same version as
//! the driver, so they are put in the container too. Those of Mesa come in the images.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use silobox_common::Program;

/// Where the libraries of the driver go.
const LIBRARIES: &str = "/usr/local/lib/silobox";
/// Where Windows leaves them for its own Linux.
const WSL: &str = "/usr/lib/wsl";

/// How the libraries of NVIDIA are called.
const NAMES: [&str; 9] = [
    "libcuda.",
    "libcudadebugger.",
    "libnvcuvid.",
    "libnvidia-",
    "libnvoptix.",
    "libGLX_nvidia.",
    "libEGL_nvidia.",
    "libGLESv2_nvidia.",
    "libGLESv1_CM_nvidia.",
];

fn inside(folder: &str) -> Vec<PathBuf> {
    let entries = fs::read_dir(folder).into_iter().flatten().flatten();
    let mut all: Vec<_> = entries.map(|e| e.path()).filter(|p| !p.is_dir()).collect();
    all.sort();
    all
}

/// The libraries of the driver that the computer has for programs of 64 bits, from what
/// `ldconfig -p` says: `name (what it is for) => path`.
fn libraries(text: &str) -> Vec<(String, PathBuf)> {
    let lines = text.lines().filter_map(|line| {
        let (name, path) = line.trim().split_once(" => ")?;
        let (name, kind) = name.split_once(' ')?;
        let is_ours = NAMES.iter().any(|n| name.starts_with(n)) && kind.contains("64");
        is_ours.then(|| (name.to_owned(), PathBuf::from(path)))
    });
    lines.collect()
}

/// Tells a program where the libraries are, and which cards it has.
pub fn tell(program: &mut Program) {
    let is_wsl = Path::new(WSL).is_dir();
    let folder = if is_wsl {
        "/usr/lib/wsl/lib"
    } else {
        LIBRARIES
    };
    let environment = &mut program.environment;
    let name = "LD_LIBRARY_PATH=";
    match environment.iter_mut().find(|v| v.starts_with(name)) {
        Some(other) => *other = format!("{other}:{folder}"),
        None => environment.push(format!("{name}{folder}")),
    }
    if !is_wsl {
        return;
    }
    if let Some(path) = environment.iter_mut().find(|v| v.starts_with("PATH=")) {
        // `nvidia-smi` is there too.
        *path = format!("{path}:{folder}");
    }
    if !program.cards.is_empty() {
        // Where the devices are not enough to tell which ones.
        let numbers: Vec<_> = program.cards.iter().map(u32::to_string).collect();
        for (name, value) in [
            ("CUDA_DEVICE_ORDER", "PCI_BUS_ID".to_owned()),
            ("CUDA_VISIBLE_DEVICES", numbers.join(",")),
        ] {
            if !environment.iter().any(|v| v.starts_with(name)) {
                environment.push(format!("{name}={value}"));
            }
        }
    }
}

/// What has to be put in the container, and where. The program gets the variables that it needs.
pub fn files(program: &mut Program) -> Result<Vec<(PathBuf, String)>, String> {
    let mut all: Vec<(PathBuf, String)> = Vec::new();
    let same = |path: PathBuf| {
        let to = path.to_string_lossy().into_owned();
        (path, to)
    };
    let numbers: Vec<_> = program.cards.iter().map(u32::to_string).collect();
    for path in inside("/dev") {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let card = name.strip_prefix("nvidia");
        let is_other = card.is_some_and(|n| {
            !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && !numbers.is_empty()
        }) && !numbers.iter().any(|n| card == Some(n));
        if (card.is_some() || matches!(&*name, "dxg" | "kfd")) && !is_other {
            all.push(same(path));
        }
    }
    let is_nvidia = !all.is_empty();
    all.extend(
        ["/dev/nvidia-caps", "/dev/dri"]
            .into_iter()
            .flat_map(inside)
            .map(same),
    );
    if all.is_empty() {
        return Err("this computer has no graphics cards that containers can use".into());
    }
    if Path::new(WSL).is_dir() {
        all.push(same(WSL.into()));
    } else if is_nvidia {
        let known = ["/sbin/ldconfig", "/usr/sbin/ldconfig"]
            .iter()
            .find_map(|program| {
                let done = Command::new(program).arg("-p").output().ok()?;
                Some(String::from_utf8_lossy(&done.stdout).into_owned())
            });
        for (name, path) in libraries(&known.unwrap_or_default()) {
            all.push((path, format!("{LIBRARIES}/{name}")));
        }
        for path in [
            "/usr/bin/nvidia-smi",
            "/usr/share/vulkan/icd.d/nvidia_icd.json",
            "/usr/share/glvnd/egl_vendor.d/10_nvidia.json",
        ] {
            if Path::new(path).is_file() {
                all.push(same(path.into()));
            }
        }
    }
    tell(program);
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_libraries_of_the_driver_and_of_64_bits() {
        let text = "3 libs found in cache `/etc/ld.so.cache'\n\
            \tlibcuda.so.1 (libc6,x86-64) => /usr/lib/x86_64-linux-gnu/libcuda.so.1\n\
            \tlibcuda.so.1 (libc6) => /usr/lib/i386-linux-gnu/libcuda.so.1\n\
            \tlibc.so.6 (libc6,x86-64) => /usr/lib/x86_64-linux-gnu/libc.so.6\n";
        let found = libraries(text);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "libcuda.so.1");
    }
}
