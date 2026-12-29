//! Where the kernel that runs has each thing, from what it tells of its own types (BTF).

use std::collections::HashMap;

const FILE: &str = "/sys/kernel/btf/vmlinux";

const STRUCT: u32 = 4;
const UNION: u32 = 5;
const FUNCTION: u32 = 12;
const SHAPE: u32 = 13;

/// One type: its name, its kind with how many things it has, its size or another type, and where those
/// things are.
#[derive(Clone, Copy)]
struct Type {
    name: u32,
    kind: u32,
    count: u32,
    has_bits: bool,
    more: u32,
    at: usize,
}

/// All of them.
pub struct Types {
    bytes: Vec<u8>,
    texts: usize,
    types: Vec<Type>,
    by_name: HashMap<Vec<u8>, Vec<u32>>,
}

fn four(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(*bytes.get(at..)?.first_chunk()?))
}

impl Types {
    pub fn read() -> Result<Self, String> {
        let bytes = std::fs::read(FILE).map_err(|e| format!("{FILE}: {e}"))?;
        Self::understand(bytes).ok_or_else(|| format!("{FILE}: it is of a kind that is not known"))
    }

    fn understand(bytes: Vec<u8>) -> Option<Self> {
        const MAGIC: [u8; 2] = 0xeb9f_u16.to_ne_bytes();
        if bytes.get(..2)? != MAGIC {
            return None;
        }
        let head = four(&bytes, 4)? as usize;
        let [start, size, texts] = [8, 12, 16].map(|at| four(&bytes, at));
        let (start, texts) = (head + start? as usize, head + texts? as usize);
        let end = start + size? as usize;
        // The first one is nothing.
        let nothing = Type {
            name: 0,
            kind: 0,
            count: 0,
            has_bits: false,
            more: 0,
            at: 0,
        };
        let mut types = vec![nothing];
        let mut at = start;
        while at < end {
            let info = four(&bytes, at + 4)?;
            let one = Type {
                name: four(&bytes, at)?,
                kind: info >> 24 & 31,
                count: info & 0xffff,
                has_bits: info >> 31 != 0,
                more: four(&bytes, at + 8)?,
                at: at + 12,
            };
            let count = one.count as usize;
            at = one.at
                + match one.kind {
                    1 | 14 | 17 => 4,
                    3 => 12,
                    STRUCT | UNION | 15 | 19 => 12 * count,
                    6 | SHAPE => 8 * count,
                    2 | 7..=FUNCTION | 16 | 18 => 0,
                    _ => return None,
                };
            types.push(one);
        }
        let mut it = Self {
            bytes,
            texts,
            types,
            by_name: HashMap::new(),
        };
        for number in 1..it.types.len() as u32 {
            let one = it.types[number as usize];
            if matches!(one.kind, STRUCT | FUNCTION) && one.name != 0 {
                let name = it.text(one.name).to_vec();
                it.by_name.entry(name).or_default().push(number);
            }
        }
        Some(it)
    }

    fn text(&self, at: u32) -> &[u8] {
        let rest = self.bytes.get(self.texts + at as usize..);
        let mut parts = rest.unwrap_or_default().split(|b| *b == 0);
        parts.next().unwrap_or_default()
    }

    fn named(&self, name: &str, kind: u32) -> Option<Type> {
        let all = self.by_name.get(name.as_bytes())?.iter();
        let mut all = all.map(|n| self.types[*n as usize]);
        all.find(|t| t.kind == kind)
    }

    /// What a type is, without what is only another name for it.
    fn real(&self, mut number: u32) -> Option<Type> {
        // Names, and what says that it does not change.
        for _ in 0..16 {
            let one = *self.types.get(number as usize)?;
            if !matches!(one.kind, 8..=11 | 18) {
                return Some(one);
            }
            number = one.more;
        }
        None
    }

    /// Where a member is, in bits, and of which type.
    fn member(&self, whole: Type, name: &str) -> Option<(u32, u32)> {
        for i in 0..whole.count as usize {
            let at = whole.at + 12 * i;
            let [label, kind, place] = [0, 4, 8].map(|n| four(&self.bytes, at + n));
            let (label, kind, place) = (label?, kind?, place?);
            let place = if whole.has_bits {
                place & 0xff_ffff
            } else {
                place
            };
            if self.text(label) == name.as_bytes() {
                return Some((place, kind));
            }
            // What is in one without a name is as if it were outside.
            if label == 0
                && let Some(inside) = self.real(kind)
                && matches!(inside.kind, STRUCT | UNION)
                && let Some((more, kind)) = self.member(inside, name)
            {
                return Some((place + more, kind));
            }
        }
        None
    }

    /// Where something is in a structure, as in `file` and `f_path.dentry`.
    pub fn place(&self, structure: &str, path: &str) -> Option<i64> {
        let mut whole = self.named(structure, STRUCT)?;
        let mut at = 0;
        for name in path.split('.') {
            let (place, kind) = self.member(whole, name)?;
            at += place;
            whole = self.real(kind)?;
        }
        Some(i64::from(at / 8))
    }

    /// Which argument of a function has this name, from 1.
    pub fn argument(&self, function: &str, name: &str) -> Option<usize> {
        let shape = self.named(function, FUNCTION)?.more;
        let shape = *self.types.get(shape as usize)?;
        let mut all = (0..shape.count as usize).map(|i| four(&self.bytes, shape.at + 8 * i));
        let found = all.position(|n| n.is_some_and(|n| self.text(n) == name.as_bytes()))?;
        Some(found + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_kernel_is_understood() {
        // Not all have it.
        let Ok(types) = Types::read() else {
            return;
        };
        assert_eq!(types.place("list_head", "prev"), Some(8));
        assert!(types.place("file", "f_path.dentry").is_some());
        assert_eq!(types.place("file", "nothing"), None);
        assert_eq!(types.argument("vfs_write", "count"), Some(3));
    }

    #[test]
    fn what_is_broken_is_told() {
        assert!(Types::understand(vec![0; 40]).is_none());
        let mut bytes = vec![0; 28];
        bytes[..2].copy_from_slice(&0xeb9f_u16.to_ne_bytes());
        bytes[12] = 200;
        assert!(Types::understand(bytes).is_none());
    }
}
