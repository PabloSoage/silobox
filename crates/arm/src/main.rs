//! Runs a program for ARM of 32 bits: `silobox-arm PROGRAM [ARGUMENTS]`.

#![cfg_attr(all(target_os = "linux", target_arch = "aarch64"), no_std, no_main)]

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod start;

#[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
fn main() {
    println!("This only runs in Linux, with a processor of ARM of 64 bits.");
}
