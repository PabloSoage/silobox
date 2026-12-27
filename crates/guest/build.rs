//! How it is linked: alone, wherever in memory, and also for pages of 16 KB.
fn main() {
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
