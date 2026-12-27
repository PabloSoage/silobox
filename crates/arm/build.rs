//! How it is linked: alone, and wherever in memory. In others it is only a message.
fn main() {
    let is = |name: &str, value: &str| std::env::var(name).is_ok_and(|v| v == value);
    if !is("CARGO_CFG_TARGET_OS", "linux") || !is("CARGO_CFG_TARGET_ARCH", "aarch64") {
        return;
    }
    for argument in [
        "-nostartfiles",
        "-nostdlib",
        "-static-pie",
        "-Wl,-z,max-page-size=16384",
        "-Wl,-z,relro,-z,now",
        "-Wl,--no-dynamic-linker",
    ] {
        println!("cargo::rustc-link-arg-bins={argument}");
    }
}
