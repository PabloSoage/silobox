//! Compiles the library that hides graphics cards, to carry it inside, and says how to link:
//! the Host Compute Service is loaded on first use, so that `silobox doctor` still starts,
//! and can say what is missing, on a Windows without it. So is what only the terminal interface
//! uses: uild runs silobox inside Nano Server, which does not have it.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    cards();
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        for library in [
            "vmcompute.dll",
            "computecore.dll",
            "computenetwork.dll",
            "user32.dll",
        ] {
            println!("cargo:rustc-link-arg-bins=/DELAYLOAD:{library}");
        }
        println!("cargo:rustc-link-arg-bins=delayimp.lib");
    }
}

fn cards() {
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
