//! Compiles the library that hides graphics cards, to carry it inside, and says how to link:
//! the Host Compute Service is loaded on first use, so that `silobox doctor` still starts,
//! and can say what is missing, on a Windows without it. So is what only the terminal interface
//! and USB devices use: `silobox build` runs silobox inside Nano Server, which does not have them.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    cards();
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        for library in [
            "vmcompute.dll",
            "computecore.dll",
            "computenetwork.dll",
            // These bring the libraries for windows, that a program without a screen, as one started over
            // SSH, cannot even load in its jail.
            "api-ms-win-shcore-scaling-l1-1-1.dll",
            "combase.dll",
            "shell32.dll",
            "user32.dll",
            "cfgmgr32.dll",
            "hid.dll",
            "newdev.dll",
            "setupapi.dll",
            "winusb.dll",
            // It is only there if that feature of Windows is on.
            "winhvplatform.dll",
        ] {
            println!("cargo:rustc-link-arg-bins=/DELAYLOAD:{library}");
        }
        println!("cargo:rustc-link-arg-bins=delayimp.lib");
        // The first thread of a program also calls the drivers of graphics cards, and the one of
        // Intel compiles in it. It only takes what is used.
        println!("cargo:rustc-link-arg-bins=/STACK:{}", 4 << 20);
    }
}

fn cards() {
    if std::env::var("CARGO_CFG_WINDOWS").is_err() {
        // Nobody else has them so.
        let folder = std::env::var("OUT_DIR").expect("cargo sets it");
        std::fs::write(std::path::Path::new(&folder).join("cards.dll"), "").expect("it is ours");
        return;
    }
    const SOURCE: &str = "../cards/src/lib.rs";
    println!("cargo:rerun-if-changed={SOURCE}");
    let variable = |name| std::env::var(name).expect("cargo sets it");
    let status = std::process::Command::new(variable("RUSTC"))
        .args([
            "--edition=2024",
            "--crate-name=cards",
            "--crate-type=cdylib",
        ])
        .args(["-Copt-level=s", "-Cpanic=abort", "-Cstrip=symbols"])
        .args(["-Ctarget-feature=+crt-static", "--target"])
        .arg(variable("TARGET"))
        .arg("-o")
        .arg(std::path::Path::new(&variable("OUT_DIR")).join("cards.dll"))
        .arg(SOURCE)
        .status()
        .expect("rustc runs");
    assert!(status.success(), "the library of the graphics cards");
}
