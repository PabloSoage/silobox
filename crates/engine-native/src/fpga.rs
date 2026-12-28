//! What the computer has to use its cards with an FPGA, for the containers that get one.
//!
//! The library of AMD for them, XRT, has to go with the driver, so the one of the computer is put in the
//! containers whose image does not have its own. What it needs of the system, as Boost, is of the image.

use std::path::{Path, PathBuf};

use silobox_common::Program;

const XRT: &str = "/opt/xilinx/xrt";
/// What goes with it: the base that is loaded in each card, and who to ask for OpenCL.
const OTHERS: [&str; 4] = [
    "/opt/xilinx/platforms",
    "/opt/xilinx/firmware",
    // Where the links of the one above go.
    "/lib/firmware/xilinx",
    "/etc/OpenCL/vendors/xilinx.icd",
];

/// What has to be put in the container, and where. The program gets the variables that it needs.
/// `layers` are the files of the image.
pub fn files(program: &mut Program, layers: &[PathBuf]) -> Vec<(PathBuf, String)> {
    let is_wanted = program.extra.hardware.iter().any(|h| h.starts_with("fpga"));
    let in_image = |path: &str| {
        let path = path.trim_start_matches('/');
        layers
            .iter()
            .any(|l| l.join(path).symlink_metadata().is_ok())
    };
    if !is_wanted || !Path::new(XRT).is_dir() || in_image(XRT) {
        return Vec::new();
    }
    let all = OTHERS
        .iter()
        .filter(|p| Path::new(p).exists() && !in_image(p));
    let all = std::iter::once(&XRT).chain(all);
    let all = all.map(|&path| (PathBuf::from(path), path.to_owned()));
    let environment = &mut program.environment;
    if !environment.iter().any(|v| v.starts_with("XILINX_XRT=")) {
        environment.push(format!("XILINX_XRT={XRT}"));
    }
    for (name, folder) in [
        ("LD_LIBRARY_PATH=", "lib"),
        ("PATH=", "bin"),
        ("PYTHONPATH=", "python"),
    ] {
        match environment.iter_mut().find(|v| v.starts_with(name)) {
            Some(other) => *other = format!("{other}:{XRT}/{folder}"),
            // Without a `PATH`, programs would not be found in the usual places.
            None if name == "PATH=" => {}
            None => environment.push(format!("{name}{XRT}/{folder}")),
        }
    }
    all.collect()
}
