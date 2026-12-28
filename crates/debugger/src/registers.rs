//! What the registers are called, and where Linux has each one.

use std::fmt::Write as _;

/// Where a register is.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Place {
    /// In the general ones, which are always asked for first.
    General(usize),
    /// In the others.
    Vector(usize),
    /// Which registers of 80 bits are in use: a bit for each, that debuggers want as two.
    Tags(usize),
}

/// A register.
#[derive(Debug, Clone)]
pub struct Register {
    pub name: String,
    pub size: usize,
    /// How many bytes of it there are. The others are zeros.
    pub kept: usize,
    pub place: Place,
    kind: &'static str,
    /// The piece of the description where it goes.
    feature: &'static str,
}

/// A kind of processor, for a program.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Wide,
    Narrow,
    Arm,
}

impl Kind {
    /// The one of a program whose general registers take so much.
    pub fn of(size: usize) -> Option<Self> {
        if cfg!(target_arch = "aarch64") {
            return (size == 272).then_some(Self::Arm);
        }
        match size {
            216 => Some(Self::Wide),
            68 => Some(Self::Narrow),
            _ => None,
        }
    }

    /// The set of Linux where the other registers are.
    pub fn vectors(self) -> i32 {
        match self {
            Self::Arm => 2,
            _ => 0x202,
        }
    }

    /// Where the address of the next instruction is, in the general ones, and its size.
    pub fn place(self) -> (usize, usize) {
        match self {
            Self::Wide => (16 * 8, 8),
            Self::Narrow => (12 * 4, 4),
            Self::Arm => (32 * 8, 8),
        }
    }

    /// What stops a program, and how far it is by then.
    pub fn stop(self) -> (&'static [u8], u64) {
        match self {
            Self::Arm => (&[0, 0, 0x20, 0xd4], 0),
            _ => (&[0xcc], 1),
        }
    }

    pub fn registers(self) -> Vec<Register> {
        let mut out = Vec::new();
        let mut add = |name: &str, size, place, kind, feature| {
            out.push(Register {
                name: name.to_owned(),
                size,
                kept: size,
                place,
                kind,
                feature,
            });
        };
        if self == Self::Arm {
            const CORE: &str = "org.gnu.gdb.aarch64.core";
            const VECTORS: &str = "org.gnu.gdb.aarch64.fpu";
            for i in 0..31 {
                add(&format!("x{i}"), 8, Place::General(i * 8), "int", CORE);
            }
            add("sp", 8, Place::General(31 * 8), "data_ptr", CORE);
            add("pc", 8, Place::General(32 * 8), "code_ptr", CORE);
            add("cpsr", 4, Place::General(33 * 8), "int", CORE);
            for i in 0..32 {
                add(
                    &format!("v{i}"),
                    16,
                    Place::Vector(i * 16),
                    "uint128",
                    VECTORS,
                );
            }
            add("fpsr", 4, Place::Vector(512), "int", VECTORS);
            add("fpcr", 4, Place::Vector(516), "int", VECTORS);
            return out;
        }
        const CORE: &str = "org.gnu.gdb.i386.core";
        const VECTORS: &str = "org.gnu.gdb.i386.sse";
        // The name of each, and which of the words of Linux it is.
        let wide: &[(&str, usize)] = &[
            ("rax", 10),
            ("rbx", 5),
            ("rcx", 11),
            ("rdx", 12),
            ("rsi", 13),
            ("rdi", 14),
            ("rbp", 4),
            ("rsp", 19),
            ("r8", 9),
            ("r9", 8),
            ("r10", 7),
            ("r11", 6),
            ("r12", 3),
            ("r13", 2),
            ("r14", 1),
            ("r15", 0),
            ("rip", 16),
            ("eflags", 18),
            ("cs", 17),
            ("ss", 20),
            ("ds", 23),
            ("es", 24),
            ("fs", 25),
            ("gs", 26),
        ];
        let narrow: &[(&str, usize)] = &[
            ("eax", 6),
            ("ecx", 1),
            ("edx", 2),
            ("ebx", 0),
            ("esp", 15),
            ("ebp", 5),
            ("esi", 3),
            ("edi", 4),
            ("eip", 12),
            ("eflags", 14),
            ("cs", 13),
            ("ss", 16),
            ("ds", 7),
            ("es", 8),
            ("fs", 9),
            ("gs", 10),
        ];
        let is_wide = self == Self::Wide;
        let (names, word) = if is_wide { (wide, 8) } else { (narrow, 4) };
        for (i, &(name, at)) in names.iter().enumerate() {
            let size = if is_wide && i < 17 { 8 } else { 4 };
            let kind = match name {
                "rip" | "eip" => "code_ptr",
                "rsp" | "esp" | "rbp" | "ebp" => "data_ptr",
                _ if size == 8 => "int64",
                _ => "int32",
            };
            add(name, size, Place::General(at * word), kind, CORE);
        }
        for i in 0..8 {
            add(
                &format!("st{i}"),
                10,
                Place::Vector(32 + i * 16),
                "i387_ext",
                CORE,
            );
        }
        for (name, place) in [
            ("fctrl", Place::Vector(0)),
            ("fstat", Place::Vector(2)),
            ("ftag", Place::Tags(4)),
            ("fiseg", Place::Vector(12)),
            ("fioff", Place::Vector(8)),
            ("foseg", Place::Vector(20)),
            ("fooff", Place::Vector(16)),
            ("fop", Place::Vector(6)),
        ] {
            add(name, 4, place, "int", CORE);
        }
        let count = if is_wide { 16 } else { 8 };
        for i in 0..count {
            add(
                &format!("xmm{i}"),
                16,
                Place::Vector(160 + i * 16),
                "uint128",
                VECTORS,
            );
        }
        add("mxcsr", 4, Place::Vector(24), "int", VECTORS);
        let call = if is_wide {
            ("orig_rax", 15 * 8)
        } else {
            ("orig_eax", 11 * 4)
        };
        let kind = if is_wide { "int64" } else { "int32" };
        add(
            call.0,
            word,
            Place::General(call.1),
            kind,
            "org.gnu.gdb.i386.linux",
        );
        if is_wide {
            const SEGMENTS: &str = "org.gnu.gdb.i386.segments";
            add("fs_base", 8, Place::General(21 * 8), "int64", SEGMENTS);
            add("gs_base", 8, Place::General(22 * 8), "int64", SEGMENTS);
        }
        for i in 0..count {
            let place = Place::Vector(576 + i * 16);
            add(
                &format!("ymm{i}h"),
                16,
                place,
                "uint128",
                "org.gnu.gdb.i386.avx",
            );
        }
        // Those that have less than what they are given.
        for register in &mut out {
            match register.name.as_str() {
                "fctrl" | "fstat" | "fiseg" | "foseg" | "fop" => register.kept = 2,
                "ftag" => register.kept = 1,
                _ => {}
            }
        }
        out
    }

    /// What tells debuggers all that.
    pub fn description(self) -> String {
        let name = match self {
            Self::Wide => "i386:x86-64",
            Self::Narrow => "i386",
            Self::Arm => "aarch64",
        };
        let mut out = format!(
            "<?xml version=\"1.0\"?><!DOCTYPE target SYSTEM \"gdb-target.dtd\"><target>\
             <architecture>{name}</architecture><osabi>GNU/Linux</osabi>"
        );
        let mut feature = "";
        for register in self.registers() {
            if register.feature != feature {
                if !feature.is_empty() {
                    out += "</feature>";
                }
                feature = register.feature;
                // Writing in a string cannot go wrong.
                let _ = write!(out, "<feature name=\"{feature}\">");
            }
            let (name, bits, kind) = (&register.name, register.size * 8, register.kind);
            let _ = write!(
                out,
                "<reg name=\"{name}\" bitsize=\"{bits}\" type=\"{kind}\"/>"
            );
        }
        out + "</feature></target>"
    }
}

/// The registers of a thread, as Linux has them.
pub struct Values {
    pub general: Vec<u8>,
    pub vectors: Vec<u8>,
}

impl Values {
    fn set(&mut self, place: Place) -> (&mut Vec<u8>, usize) {
        match place {
            Place::General(at) => (&mut self.general, at),
            Place::Vector(at) | Place::Tags(at) => (&mut self.vectors, at),
        }
    }

    /// What a register has, or nothing if this processor does not have it.
    pub fn get(&mut self, register: &Register) -> Option<Vec<u8>> {
        let (all, at) = self.set(register.place);
        let mut out = all.get(at..at + register.kept)?.to_vec();
        if let Place::Tags(_) = register.place {
            let used = out[0];
            let tags = (0..8).fold(0_u16, |all, i| {
                all | if used >> i & 1 == 0 { 3 << (2 * i) } else { 0 }
            });
            out = tags.to_le_bytes().to_vec();
        }
        out.resize(register.size, 0);
        Some(out)
    }

    pub fn put(&mut self, register: &Register, new: &[u8]) -> Option<()> {
        if new.len() != register.size {
            return None;
        }
        let (all, at) = self.set(register.place);
        let there = all.get_mut(at..at + register.kept)?;
        if let Place::Tags(_) = register.place {
            let tags = u16::from_le_bytes([new[0], new[1]]);
            there[0] = (0..8).fold(0, |all, i| all | u8::from(tags >> (2 * i) & 3 != 3) << i);
            return Some(());
        }
        there.copy_from_slice(&new[..register.kept]);
        if matches!(register.place, Place::Vector(_)) && self.vectors.len() >= 576 {
            // The kinds of registers that are not as at first.
            let which = if register.name.starts_with("ymm") {
                4
            } else {
                3
            };
            self.vectors[512] |= which;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_registers_are_where_debuggers_expect_them() {
        let all = Kind::Wide.registers();
        let sizes: usize = all.iter().take(24).map(|r| r.size).sum();
        assert_eq!((sizes, all[24].name.as_str()), (17 * 8 + 7 * 4, "st0"));
        assert_eq!(all[40].name, "xmm0");
        assert_eq!(Kind::Narrow.registers()[32].name, "xmm0");
    }

    #[test]
    fn tags_go_and_come_back() {
        let all = Kind::Wide.registers();
        let tags = all.iter().find(|r| r.name == "ftag").unwrap();
        let mut values = Values {
            general: vec![0; 216],
            vectors: vec![0; 832],
        };
        assert_eq!(values.get(tags), Some(vec![0xff, 0xff, 0, 0]));
        values.vectors[4] = 0x81;
        let told = values.get(tags).unwrap();
        assert_eq!(told, [0xfc, 0x3f, 0, 0]);
        values.vectors[4] = 0;
        values.put(tags, &told).unwrap();
        assert_eq!(values.vectors[4], 0x81);
    }

    #[test]
    fn what_a_processor_lacks_is_not_told() {
        let all = Kind::Wide.registers();
        let mut values = Values {
            general: vec![0; 216],
            vectors: vec![0; 576],
        };
        assert_eq!(values.get(all.last().unwrap()), None);
    }
}
