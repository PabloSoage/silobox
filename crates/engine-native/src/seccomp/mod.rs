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
    /// Those that only this processor has: the first and the last.
    private: Option<(u32, u32)>,
}

/// The right to do almost anything, `CAP_SYS_ADMIN`.
const ADMIN: u32 = 21;

// The instructions: to load a word, to compare it in several ways, and to answer.
const LOAD: u16 = 0x20;
const EQUAL: u16 = 0x15;
const GREATER: u16 = 0x25;
const AT_LEAST: u16 = 0x35;
const ANY_BIT: u16 = 0x45;
const JUMP: u16 = 0x05;
const ANSWER: u16 = 0x06;

const ALLOWED: u32 = 0x7fff_0000;
/// `EPERM`.
const REFUSED: u32 = 0x0005_0001;
/// `ENOSYS`: programs then do it in the way of before.
const UNKNOWN: u32 = 0x0005_0026;
const KILLED: u32 = 0x8000_0000;

/// Whoever has what [`apply`] returns says.
const ASKED: u32 = 0x7fc0_0000;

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

/// Whether a container can have sockets of this kind.
#[cfg(target_arch = "x86_64")]
pub fn is_open(family: u32) -> bool {
    SOCKETS.iter().any(|(a, b)| (*a..=*b).contains(&family))
}

/// Where what is being asked is: the number, the processor, and the low half of the first argument.
const NUMBER: u32 = 0;
const PROCESSOR: u32 = 4;
const FIRST: u32 = 16;

fn step(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// The program for one processor.
fn rules(table: &Table, rights: u64) -> Vec<libc::sock_filter> {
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
    checks.extend(among(&SOCKETS, REFUSED));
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
    numbers.sort_unstable();
    // What did not exist yet, as if it still did not.
    out.extend([step(GREATER, table.last, 0, 1), step(ANSWER, UNKNOWN, 0, 0)]);
    out.extend(among(&numbers, REFUSED));
    out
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
fn program(rights: u64) -> Vec<libc::sock_filter> {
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
        let rules = rules(table, rights);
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
pub fn apply(rights: u64) -> io::Result<Option<OwnedFd>> {
    const FILTER: libc::c_long = 1;
    const ASKS: libc::c_long = 1 << 3;
    /// Only the death of who asks takes back what it has asked, and not any signal.
    const FIRMLY: libc::c_long = 1 << 5;
    let mut steps = program(rights);
    let program = libc::sock_fprog {
        len: steps.len() as u16,
        filter: steps.as_mut_ptr(),
    };
    let set = |how: libc::c_long| {
        // SAFETY: the program has the length that it says, and lives until the call ends.
        sys::check(unsafe { libc::syscall(libc::SYS_seccomp, FILTER, how, &program) })
    };
    if cfg!(target_arch = "x86_64") {
        // The first is not in Linux before 5.19. Only one filter over a process can ask.
        if let Ok(line) = set(ASKS | FIRMLY).or_else(|_| set(ASKS)) {
            // SAFETY: just made for this process.
            return Ok(Some(unsafe { OwnedFd::from_raw_fd(line as i32) }));
        }
    }
    set(0).map(|_| None)
}
#[cfg(test)]
mod tests {
    use super::*;

    /// What the program answers.
    fn run(rights: u64, processor: u32, number: u32, first: u32) -> u32 {
        let program = program(rights);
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
}
