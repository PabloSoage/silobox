//! What a container can ask Linux for. The rest is refused before Linux looks at it, so that a
//! fault in what nobody uses is of no use to anybody.
//!
//! The list is that of Docker, and so what runs there runs here.

mod table;

use std::io;
use std::os::fd::{FromRawFd, OwnedFd};

use crate::sys;

type Ranges = &'static [(u32, u32)];

/// The calls of a processor, by number.
struct Table {
    always: Ranges,
    /// Those that need a right: its number, and them.
    with_right: &'static [(u32, Ranges)],
    /// The last one that was known when this was made.
    last: u32,
    clone: u32,
    clone3: u32,
    socket: u32,
    personality: u32,
    /// The one that does everything with sockets, and makes them with 1 and 8.
    all_sockets: Option<u32>,
    /// Those that nearly no program needs, and have let some go too far: to look at others and at their
    /// memory, to join files and pipes without copying, to read without waiting, memory and messages by
    /// number, and keys.
    risky: Ranges,
    /// Those that only this processor has: the first and the last.
    private: Option<(u32, u32)>,
}

/// The right to do almost anything, `CAP_SYS_ADMIN`.
const ADMIN: u32 = 21;

// The instructions: to load a word, to compare it in several ways, and to answer.
pub const LOAD: u16 = 0x20;
pub const EQUAL: u16 = 0x15;
const GREATER: u16 = 0x25;
const AT_LEAST: u16 = 0x35;
const ANY_BIT: u16 = 0x45;
const JUMP: u16 = 0x05;
pub const ANSWER: u16 = 0x06;

pub const ALLOWED: u32 = 0x7fff_0000;
/// `EPERM`.
pub const REFUSED: u32 = 0x0005_0001;
/// `ENOSYS`: programs then do it in the way of before.
pub const UNKNOWN: u32 = 0x0005_0026;
pub const KILLED: u32 = 0x8000_0000;

/// Whoever has what [`apply`] returns says.
pub const ASKED: u32 = 0x7fc0_0000;

/// The kinds of sockets that containers can have. Those that are left out nobody needs in one, and some
/// have a bad past: `AF_ALG`, `AF_VSOCK`, and others that Docker leaves out too.
const SOCKETS: [(u32, u32); 9] = [
    (0, 2),
    (7, 10),
    (13, 18),
    (21, 22),
    (24, 24),
    (26, 33),
    (35, 36),
    (39, 39),
    (41, 45),
];

/// For the ones that are closed as much as they can be: of files, and of the internet.
const FEW_SOCKETS: [(u32, u32); 2] = [(1, 2), (10, 10)];

fn sockets(tight: bool) -> Ranges {
    if tight { &FEW_SOCKETS } else { &SOCKETS }
}

/// Whether a container can have sockets of this kind.
#[cfg(target_arch = "x86_64")]
pub fn is_open(family: u32, tight: bool) -> bool {
    sockets(tight)
        .iter()
        .any(|(a, b)| (*a..=*b).contains(&family))
}

/// Where what is being asked is: the number, the processor, and the low half of the first argument.
pub const NUMBER: u32 = 0;
pub const PROCESSOR: u32 = 4;
pub const FIRST: u32 = 16;

pub fn step(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// The program for one processor.
fn rules(table: &Table, rights: u64, tight: bool) -> Vec<libc::sock_filter> {
    let has = |right: u32| rights >> right & 1 == 1;
    let mut out = vec![step(LOAD, NUMBER, 0, 0)];
    let mut answer = |number: u32, checks: &[libc::sock_filter]| {
        out.push(step(EQUAL, number, 0, checks.len() as u8));
        out.extend(checks);
    };
    if has(ADMIN) {
        answer(table.clone, &[step(ANSWER, ALLOWED, 0, 0)]);
        answer(table.clone3, &[step(ANSWER, ALLOWED, 0, 0)]);
    } else {
        // Without new namespaces. What the other one is asked for is where this cannot look.
        const NAMESPACES: u32 = 0x7e02_0000;
        let checks = [
            step(LOAD, FIRST, 0, 0),
            step(ANY_BIT, NAMESPACES, 0, 1),
            step(ANSWER, REFUSED, 0, 0),
            step(ANSWER, ALLOWED, 0, 0),
        ];
        answer(table.clone, &checks);
        answer(table.clone3, &[step(ANSWER, UNKNOWN, 0, 0)]);
    }
    let mut checks = vec![step(LOAD, FIRST, 0, 0)];
    for likes in [0, 8, 0x2_0000, 0x2_0008, u32::MAX] {
        checks.extend([step(EQUAL, likes, 0, 1), step(ANSWER, ALLOWED, 0, 0)]);
    }
    checks.push(step(ANSWER, REFUSED, 0, 0));
    answer(table.personality, &checks);
    let mut checks = vec![step(LOAD, FIRST, 0, 0)];
    checks.extend(among(sockets(tight), REFUSED));
    answer(table.socket, &checks);
    if let Some(number) = table.all_sockets {
        let checks = [
            step(LOAD, FIRST, 0, 0),
            step(EQUAL, 1, 1, 0),
            step(EQUAL, 8, 0, 1),
            step(ANSWER, ASKED, 0, 0),
            step(ANSWER, ALLOWED, 0, 0),
        ];
        answer(number, &checks);
    }

    if let Some((first, last)) = table.private {
        for number in first..=last {
            answer(number, &[step(ANSWER, ALLOWED, 0, 0)]);
        }
    }
    let mut numbers: Vec<_> = table.always.to_vec();
    for (_, more) in table.with_right.iter().filter(|(right, _)| has(*right)) {
        numbers.extend(*more);
    }
    if tight {
        numbers = without(&numbers, table.risky);
    }
    numbers.sort_unstable();
    // What did not exist yet, as if it still did not.
    out.extend([step(GREATER, table.last, 0, 1), step(ANSWER, UNKNOWN, 0, 0)]);
    out.extend(among(&numbers, REFUSED));
    out
}

/// What is in the first ranges and not in the others.
fn without(all: &[(u32, u32)], others: Ranges) -> Vec<(u32, u32)> {
    let mut left = all.to_vec();
    for &(first, last) in others {
        left = left
            .into_iter()
            .flat_map(|(a, b)| {
                let before = (a < first).then(|| (a, b.min(first.saturating_sub(1))));
                let after = (b > last).then(|| (a.max(last + 1), b));
                before.into_iter().chain(after)
            })
            .collect();
    }
    left
}

/// Allows what is in one of these ranges, that come in order.
fn among(ranges: &[(u32, u32)], or: u32) -> Vec<libc::sock_filter> {
    let mut out = Vec::new();
    for &(first, last) in ranges {
        out.extend([
            step(AT_LEAST, first, 1, 0),
            step(ANSWER, or, 0, 0),
            step(GREATER, last, 1, 0),
            step(ANSWER, ALLOWED, 0, 0),
        ]);
    }
    out.push(step(ANSWER, or, 0, 0));
    out
}

/// All of it: first, which processor it is for.
fn program(rights: u64, tight: bool) -> Vec<libc::sock_filter> {
    const AMD64: u32 = 0xc000_003e;
    const X86: u32 = 0x4000_0003;
    const ARM64: u32 = 0xc000_00b7;
    const ARM: u32 = 0x4000_0028;
    let all: &[(u32, &Table)] = if cfg!(target_arch = "aarch64") {
        &[(ARM64, &table::ARM64), (ARM, &table::ARM)]
    } else {
        &[(AMD64, &table::AMD64), (X86, &table::X86)]
    };
    let mut out = vec![step(LOAD, PROCESSOR, 0, 0)];
    for (processor, table) in all {
        let rules = rules(table, rights, tight);
        out.extend([
            step(EQUAL, *processor, 1, 0),
            step(JUMP, rules.len() as u32, 0, 0),
        ]);
        out.extend(rules);
    }
    out.push(step(ANSWER, KILLED, 0, 0));
    out
}

/// From now on, this process and those that it starts can only ask for that, whoever they are.
///
/// Returns where what the filter cannot tell is asked, if there is something and Linux can. Without
/// anybody there, it is as if Linux did not know it.
pub fn apply(rights: u64, tight: bool) -> io::Result<Option<OwnedFd>> {
    let mut steps = program(rights, tight);
    if cfg!(target_arch = "x86_64")
        && let Ok(line) = put_asking(&mut steps, tight)
    {
        return Ok(Some(line));
    }
    put(&mut steps, 0, tight).map(|_| None)
}

/// The same, with nobody to ask.
pub fn apply_alone(rights: u64, tight: bool) -> io::Result<()> {
    put(&mut program(rights, tight), 0, tight).map(drop)
}

/// Adds a filter that asks, and returns where. Only one over a process can.
pub fn put_asking(steps: &mut [libc::sock_filter], tight: bool) -> io::Result<OwnedFd> {
    const ASKS: libc::c_long = 1 << 3;
    /// Only the death of who asks takes back what it has asked, and not any signal. Not in Linux before
    /// 5.19.
    const FIRMLY: libc::c_long = 1 << 5;
    let line = put(steps, ASKS | FIRMLY, tight).or_else(|_| put(steps, ASKS, tight))?;
    // SAFETY: just made for this process.
    Ok(unsafe { OwnedFd::from_raw_fd(line as i32) })
}

/// Before 5.16, Linux also makes the processor guess less in a process with a filter, unless told not to,
/// and then Python takes half as long again. Docker does not want that either. It is left when `tight`.
fn put(steps: &mut [libc::sock_filter], how: libc::c_long, tight: bool) -> io::Result<i64> {
    const FILTER: libc::c_long = 1;
    const GUESSES: libc::c_long = 1 << 2;
    let program = libc::sock_fprog {
        len: steps.len() as u16,
        filter: steps.as_mut_ptr(),
    };
    let put = |how: libc::c_long| {
        // SAFETY: the program has the length that it says, and lives until the call ends.
        sys::check(unsafe { libc::syscall(libc::SYS_seccomp, FILTER, how, &program) })
    };
    if !tight && let Ok(line) = put(how | GUESSES) {
        return Ok(line);
    }
    put(how)
}
#[cfg(test)]
mod tests {
    use super::*;

    /// What the program answers.
    fn run(rights: u64, processor: u32, number: u32, first: u32) -> u32 {
        run_in(&program(rights, false), processor, number, first)
    }

    fn run_in(program: &[libc::sock_filter], processor: u32, number: u32, first: u32) -> u32 {
        assert!(program.len() < 4096);
        let (mut at, mut word) = (0, 0);
        loop {
            let s = program[at];
            at += 1;
            let is = match s.code {
                LOAD => {
                    word = match s.k {
                        NUMBER => number,
                        PROCESSOR => processor,
                        FIRST => first,
                        _ => panic!("nothing there"),
                    };
                    continue;
                }
                JUMP => {
                    at += s.k as usize;
                    continue;
                }
                ANSWER => return s.k,
                EQUAL => word == s.k,
                GREATER => word > s.k,
                AT_LEAST => word >= s.k,
                ANY_BIT => word & s.k != 0,
                _ => panic!("no such instruction"),
            };
            at += usize::from(if is { s.jt } else { s.jf });
        }
    }

    #[test]
    fn what_is_asked_gets_the_right_answer() {
        const THIS: u32 = if cfg!(target_arch = "aarch64") {
            0xc000_00b7
        } else {
            0xc000_003e
        };
        for (number, first, answer) in [
            (libc::SYS_read, 0, ALLOWED),
            (libc::SYS_execve, 0, ALLOWED),
            (libc::SYS_chroot, 0, REFUSED),
            (libc::SYS_mount, 0, REFUSED),
            (libc::SYS_unshare, 0, REFUSED),
            (libc::SYS_bpf, 0, REFUSED),
            (libc::SYS_keyctl, 0, REFUSED),
            (libc::SYS_io_uring_setup, 0, REFUSED),
            (libc::SYS_clone, 0x11, ALLOWED),
            (libc::SYS_clone, libc::CLONE_NEWUSER as u32, REFUSED),
            (libc::SYS_clone3, 0, UNKNOWN),
            (libc::SYS_socket, libc::AF_INET as u32, ALLOWED),
            (libc::SYS_socket, libc::AF_PACKET as u32, ALLOWED),
            (libc::SYS_socket, libc::AF_ALG as u32, REFUSED),
            (libc::SYS_socket, libc::AF_VSOCK as u32, REFUSED),
            (libc::SYS_personality, 0x2_0000, ALLOWED),
            (libc::SYS_personality, 0x40_0000, REFUSED),
            (5000, 0, UNKNOWN),
            (0x4000_0000, 0, UNKNOWN),
        ] {
            assert_eq!(run(0, THIS, number as u32, first), answer, "{number}");
        }
        let admin = 1 << ADMIN;
        assert_eq!(run(admin, THIS, libc::SYS_mount as u32, 0), ALLOWED);
        // A processor of another kind, and `write` and `mount` of 32 bits.
        assert_eq!(run(0, 0x1234, 4, 0), KILLED);
        if cfg!(target_arch = "x86_64") {
            assert_eq!(run(0, 0x4000_0003, 4, 0), ALLOWED);
            assert_eq!(run(0, 0x4000_0003, 21, 0), REFUSED);
            // `socketcall`, to make one, a pair, and to connect.
            assert_eq!(run(0, 0x4000_0003, 102, 1), ASKED);
            assert_eq!(run(0, 0x4000_0003, 102, 8), ASKED);
            assert_eq!(run(0, 0x4000_0003, 102, 3), ALLOWED);
        }
    }

    #[test]
    fn the_tight_one_has_less() {
        const THIS: u32 = if cfg!(target_arch = "aarch64") {
            0xc000_00b7
        } else {
            0xc000_003e
        };
        let tight = program(0, true);
        for (number, first, answer) in [
            (libc::SYS_read, 0, ALLOWED),
            (libc::SYS_openat, 0, ALLOWED),
            (libc::SYS_futex, 0, ALLOWED),
            (libc::SYS_ptrace, 0, REFUSED),
            (libc::SYS_splice, 0, REFUSED),
            (libc::SYS_process_vm_writev, 0, REFUSED),
            (libc::SYS_io_setup, 0, REFUSED),
            (libc::SYS_msgget, 0, REFUSED),
            (libc::SYS_socket, libc::AF_INET as u32, ALLOWED),
            (libc::SYS_socket, libc::AF_NETLINK as u32, REFUSED),
            (libc::SYS_socket, libc::AF_PACKET as u32, REFUSED),
        ] {
            assert_eq!(
                run_in(&tight, THIS, number as u32, first),
                answer,
                "{number}"
            );
        }
    }

    #[test]
    fn ranges_lose_a_part() {
        assert_eq!(
            without(&[(0, 9), (20, 20)], &[(3, 4), (9, 12), (20, 20)]),
            [(0, 2), (5, 8)]
        );
    }
}
