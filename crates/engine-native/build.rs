//! With `SILOBOX_GUEST`, carries `silobox-guest` inside, for `silobox` to be the only file that is needed.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=SILOBOX_GUEST");
    println!("cargo:rustc-check-cfg=cfg(carries_guest)");
    let Some(path) = std::env::var_os("SILOBOX_GUEST") else {
        return;
    };
    let path = PathBuf::from(path);
    println!("cargo:rerun-if-changed={}", path.display());
    let program = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut hash = DefaultHasher::new();
    program.hash(&mut hash);
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets it"));
    std::fs::write(out.join("guest"), program).expect("the folder of what is compiled is writable");
    println!("cargo:rustc-env=GUEST_MARK={:016x}", hash.finish());
    println!("cargo:rustc-cfg=carries_guest");
}
