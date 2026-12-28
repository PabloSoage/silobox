//! The names of the system calls of Linux.

use std::sync::OnceLock;

/// In order, from the headers of Linux.
#[cfg(target_arch = "x86_64")]
const NAMES: &str = include_str!("calls-x86_64.txt");
#[cfg(target_arch = "aarch64")]
const NAMES: &str = include_str!("calls-aarch64.txt");

/// How a call is told, by its number.
pub fn call_name(number: u64) -> &'static str {
    static ALL: OnceLock<Vec<String>> = OnceLock::new();
    let all = ALL.get_or_init(|| NAMES.split_whitespace().map(|n| format!("[{n}]")).collect());
    let name = usize::try_from(number).ok().and_then(|n| all.get(n));
    name.filter(|n| *n != "[-]")
        .map_or("[system call]", String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_have_their_names() {
        let (write, futex) = if cfg!(target_arch = "x86_64") {
            (1, 202)
        } else {
            (64, 98)
        };
        assert_eq!(call_name(write), "[write]");
        assert_eq!(call_name(futex), "[futex]");
        assert_eq!(call_name(435), "[clone3]");
        assert_eq!(call_name(u64::MAX), "[system call]");
        assert_eq!(call_name(400), "[system call]");
    }
}
