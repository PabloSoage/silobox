//! The system calls of arm64 by the numbers that they have in x86-64, which are the ones that
//! this engine uses.

/// Those that only x86-64 has are not here, as the C library does without them.
const NUMBERS: [u16; 294] = [
    206, 207, 209, 210, 208, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 79, 212,
    290, 291, 233, 281, 32, 292, 72, 294, 254, 255, 16, 251, 252, 73, 259, 258, 263, 266, 265, 264,
    166, 165, 155, 180, 137, 138, 76, 77, 285, 269, 80, 81, 161, 91, 268, 260, 93, 257, 3, 153,
    293, 179, 217, 8, 0, 1, 19, 20, 17, 18, 295, 296, 40, 270, 271, 289, 278, 275, 276, 267, 262,
    5, 162, 74, 75, 277, 283, 286, 287, 280, 163, 125, 126, 135, 60, 231, 247, 218, 272, 202, 273,
    274, 35, 36, 38, 246, 175, 176, 222, 224, 225, 223, 226, 227, 228, 229, 230, 103, 101, 142,
    144, 145, 143, 203, 204, 24, 146, 147, 148, 219, 62, 200, 234, 131, 130, 13, 14, 127, 128, 129,
    15, 141, 140, 169, 114, 106, 113, 105, 117, 118, 119, 120, 122, 123, 100, 109, 121, 124, 112,
    115, 116, 63, 170, 171, 97, 160, 98, 95, 157, 309, 96, 164, 159, 39, 110, 102, 107, 104, 108,
    186, 99, 240, 241, 242, 243, 244, 245, 68, 71, 70, 69, 64, 66, 220, 65, 29, 31, 30, 67, 41, 53,
    49, 50, 43, 42, 51, 52, 44, 45, 54, 55, 48, 46, 47, 187, 12, 11, 25, 248, 249, 250, 56, 59, 9,
    221, 167, 168, 10, 26, 149, 150, 151, 152, 27, 28, 216, 237, 239, 238, 256, 279, 297, 298, 288,
    299, NONE, NONE, NONE, NONE, NONE, NONE, NONE, NONE, NONE, NONE, NONE, NONE, NONE, NONE, NONE,
    NONE, 61, 302, 300, 301, 303, 304, 305, 306, 308, 307, 310, 311, 312, 313, 314, 315, 316, 317,
    318, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 332, 333, 334,
];

/// A call that nobody has.
const NONE: u16 = 0xffff;

/// The flags to open files that are not the same: in arm64 and in x86-64.
const FLAGS: [(u64, u64); 4] = [
    (0o40_000, 0o200_000),
    (0o100_000, 0o400_000),
    (0o200_000, 0o40_000),
    (0o400_000, 0o100_000),
];

/// The flags to open files, from those of arm64.
pub fn flags(flags: u64) -> u64 {
    let all = FLAGS.iter().fold(0, |all, f| all | f.0);
    let changed = FLAGS.iter().filter(|f| flags & f.0 != 0);
    changed.fold(flags & !all, |new, f| new | f.1)
}

/// The opposite of [`flags`].
pub fn flags_there(flags: u64) -> u64 {
    let all = FLAGS.iter().fold(0, |all, f| all | f.1);
    let changed = FLAGS.iter().filter(|f| flags & f.1 != 0);
    changed.fold(flags & !all, |new, f| new | f.0)
}

/// A call with its number and what the program gives it, as in x86-64.
pub fn call(number: u64, mut a: [u64; 6]) -> (u64, [u64; 6]) {
    let number = match NUMBERS.get(number as usize) {
        Some(&number) => number.into(),
        // From there on they are the same for all.
        None if (424..1000).contains(&number) => number,
        None => NONE.into(),
    };
    match number {
        // openat
        257 => a[2] = flags(a[2] & 0xffff_ffff),
        // fcntl, to change the flags.
        72 if a[1] == 4 => a[2] = flags(a[2] & 0xffff_ffff),
        // clone
        56 => a.swap(3, 4),
        _ => {}
    }
    (number, a)
}

/// What a call answers, as in arm64.
pub fn answer(number: u64, a: &[u64; 6], answer: u64) -> u64 {
    match number {
        72 if a[1] == 3 && answer.cast_signed() >= 0 => flags_there(answer),
        _ => answer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_have_the_numbers_of_the_others() {
        let number = |n| call(n, [0; 6]).0;
        // read, exit_group, futex, brk, clone, execve, mmap, wait4, getrandom, rseq, openat2
        for (there, here) in [
            (63, 0),
            (94, 231),
            (98, 202),
            (139, 15),
            (172, 39),
            (178, 186),
            (198, 41),
            (214, 12),
            (220, 56),
            (221, 59),
            (222, 9),
            (243, 299),
            (260, 61),
            (278, 318),
            (293, 334),
            (437, 437),
        ] {
            assert_eq!(number(there), here, "{there}");
        }
        assert_eq!(number(250), 0xffff);
        assert_eq!(number(5000), 0xffff);
    }

    #[test]
    fn flags_go_and_come_back() {
        // O_DIRECTORY and O_CLOEXEC.
        assert_eq!(flags(0o2_040_000), 0o2_200_000);
        for all in [0o40_000, 0o100_000, 0o640_002, 0o2_400_101] {
            assert_eq!(flags_there(flags(all)), all);
        }
    }
}
