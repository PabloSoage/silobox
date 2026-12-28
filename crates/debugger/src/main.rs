//! Runs in a container, and lets a debugger of outside look at one of its programs. Both talk with the
//! remote protocol of GDB, over the input and the output of this one: so nothing has to be in the
//! image, and no port has to be open.
//!
//! `silobox-debug PID` looks at one that runs, and `silobox-debug -- PROGRAM...` starts it.

#![cfg_attr(not(target_os = "linux"), allow(unused))]

#[cfg(target_os = "linux")]
mod files;
mod packets;
mod registers;
#[cfg(target_os = "linux")]
mod session;
#[cfg(target_os = "linux")]
mod target;

#[cfg(target_os = "linux")]
fn main() {
    let words: Vec<_> = std::env::args().skip(1).collect();
    let done = match words.split_first() {
        Some((first, program)) if first == "--" && !program.is_empty() => {
            session::with_new(program)
        }
        Some((number, [])) if number.parse::<i32>().is_ok_and(|n| n > 0) => {
            session::with_old(number.parse().unwrap_or_default())
        }
        _ => {
            eprintln!("usage: silobox-debug PID | silobox-debug -- PROGRAM [ARGUMENT...]");
            std::process::exit(2);
        }
    };
    if let Err(error) = done {
        eprintln!("silobox-debug: {error}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("this only runs in containers");
    std::process::exit(1);
}
