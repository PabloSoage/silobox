//! What Linux finds in memory when it starts, as `Documentation/arch/x86/boot.rst` and `zero-page.rst` of it say: it is
//! entered in 64 bits, with the first memory where it is.

use crate::memory::{FIRST, Memory, REST};
use crate::{Error, Plan};

/// Where a machine says that it has ended.
pub const END: u16 = 0x604;

const TABLES: usize = 0x1000;
const GLOBAL: usize = 0x500;
const PARAMETERS: usize = 0x8000;
const ARGUMENTS: usize = 0x9000;
const ACPI: usize = 0xe0000;
/// Where memory ends for what old computers had there.
const LOW: u64 = 0xa0000;
const HIGH: u64 = 0x10_0000;
const LARGE: usize = 0x20_0000;

/// How its first processor starts.
pub struct Start {
    pub entry: u64,
    pub parameters: u64,
    pub tables: u64,
    pub global: u64,
    pub global_size: u16,
}

pub const CODE: u16 = 0x10;
pub const DATA: u16 = 0x18;

pub fn load(memory: &Memory, plan: &Plan) -> Result<Start, Error> {
    let first = memory.size().min(FIRST as usize);
    let (entry, end) = kernel(memory, &plan.kernel)?;
    // As far as can be, out of the way of what it takes at first.
    let files = (first.saturating_sub(plan.first_files.len())) & !0xfff;
    if files < end {
        return Err("it needs more memory".into());
    }
    memory.write(files, &plan.first_files)?;

    // Its devices are where PCI says, and not in the tables; and when it ends or breaks, that is all.
    let own = "console=ttyS0 pci=noacpi reboot=acpi panic=-1";
    let mut arguments =
        format!("{own} {} {}", crate::host::arguments(), plan.arguments).into_bytes();
    arguments.push(0);
    if arguments.len() > 2048 {
        return Err("too many arguments for the kernel".into());
    }
    memory.write(ARGUMENTS, &arguments)?;

    let root = acpi(memory, plan.processors)?;
    let mut page = vec![0; 4096];
    let mut put = |at: usize, data: &[u8]| page[at..at + data.len()].copy_from_slice(data);
    put(0x70, &(root as u64).to_le_bytes());
    put(0x1fe, &0xaa55_u16.to_le_bytes());
    put(0x202, b"HdrS");
    put(0x206, &0x020f_u16.to_le_bytes());
    // Who starts it is not one that it knows.
    put(0x210, &[0xff]);
    put(0x218, &(files as u32).to_le_bytes());
    put(0x21c, &(plan.first_files.len() as u32).to_le_bytes());
    put(0x228, &(ARGUMENTS as u32).to_le_bytes());
    let mut ranges = vec![(0, LOW), (HIGH, first as u64 - HIGH)];
    if memory.size() > first {
        ranges.push((REST, (memory.size() - first) as u64));
    }
    put(0x1e8, &[ranges.len() as u8]);
    for (i, (from, size)) in ranges.into_iter().enumerate() {
        let at = 0x2d0 + i * 20;
        put(at, &from.to_le_bytes());
        put(at + 8, &size.to_le_bytes());
        put(at + 16, &1_u32.to_le_bytes());
    }
    memory.write(PARAMETERS, &page)?;

    // The first 4 GB where they are, in pages of 2 MB.
    let mut tables = vec![0_u64; 512 * 6];
    tables[0] = (TABLES + 0x1000) as u64 | 3;
    for i in 0..4 {
        tables[512 + i] = (TABLES + 0x2000 + i * 0x1000) as u64 | 3;
    }
    for i in 0..2048 {
        tables[1024 + i] = (i * LARGE) as u64 | 0x83;
    }
    let tables: Vec<u8> = tables.into_iter().flat_map(u64::to_le_bytes).collect();
    memory.write(TABLES, &tables)?;
    let global: [u64; 4] = [0, 0, 0x00af_9b00_0000_ffff, 0x00cf_9300_0000_ffff];
    let global: Vec<u8> = global.into_iter().flat_map(u64::to_le_bytes).collect();
    memory.write(GLOBAL, &global)?;
    Ok(Start {
        entry,
        parameters: PARAMETERS as u64,
        tables: TABLES as u64,
        global: GLOBAL as u64,
        global_size: global.len() as u16 - 1,
    })
}

/// Puts the parts of the kernel in their place, and says where it starts and where it ends.
fn kernel(memory: &Memory, file: &[u8]) -> Result<(u64, usize), Error> {
    const BAD: &str = "the kernel is not an ELF for x86-64";
    let part = |at: usize, size: usize| file.get(at..at.checked_add(size)?);
    let number = |at: usize, size: usize| {
        let mut all = [0; 8];
        all[..size].copy_from_slice(part(at, size)?);
        usize::try_from(u64::from_le_bytes(all)).ok()
    };
    if part(0, 6) != Some(b"\x7fELF\x02\x01") || number(18, 2) != Some(62) {
        return Err(BAD.into());
    }
    let (entry, first) = (number(24, 8).ok_or(BAD)?, number(32, 8).ok_or(BAD)?);
    let (size, count) = (number(54, 2).ok_or(BAD)?, number(56, 2).ok_or(BAD)?);
    let mut end = 0;
    for i in 0..count {
        let at = first.checked_add(i * size).ok_or(BAD)?;
        let of = |field: usize, size| number(at.checked_add(field)?, size).ok_or(BAD).ok();
        if of(0, 4) != Some(1) {
            continue;
        }
        let all = (of(8, 8), of(24, 8), of(32, 8), of(40, 8));
        let (Some(from), Some(to), Some(size), Some(whole)) = all else {
            return Err(BAD.into());
        };
        if (to as u64) < HIGH {
            return Err(BAD.into());
        }
        memory.write(to, part(from, size).ok_or(BAD)?)?;
        // What is after it is zero, as all new memory.
        end = end.max(to.checked_add(whole).ok_or(BAD)?);
    }
    Ok((entry as u64, end))
}

/// The tables that say how many processors there are, and that there is nothing of what old computers had.
fn acpi(memory: &Memory, processors: u32) -> Result<usize, Error> {
    let mut at = ACPI + 64;
    let mut put = |table: Vec<u8>| {
        let from = at;
        at = (at + table.len()).next_multiple_of(16);
        memory.write(from, &table).map(|()| from as u64)
    };
    // The place for devices, without any: Linux does not take one that is empty.
    let own = put(table(b"DSDT", 2, b"\x10\x06\\_SB_"))?;

    let mut fixed = vec![0; 276 - 36];
    let mut field =
        |at: usize, data: &[u8]| fixed[at - 36..at - 36 + data.len()].copy_from_slice(data);
    field(40, &(own as u32).to_le_bytes());
    // There is no screen of the old ones, nor its keyboard.
    field(109, &4_u16.to_le_bytes());
    // Nothing of the first ACPI, and it can be ended by writing in a port.
    field(112, &(1_u32 << 20 | 1 << 10).to_le_bytes());
    field(116, &[1, 8, 0, 1]);
    field(120, &u64::from(END).to_le_bytes());
    field(128, &[1]);
    field(140, &own.to_le_bytes());
    let fixed = put(table(b"FACP", 6, &fixed))?;

    let mut who = 0xfee0_0000_u32.to_le_bytes().to_vec();
    who.extend(0_u32.to_le_bytes());
    for i in 0..processors {
        let i = u8::try_from(i)?;
        who.extend([0, 8, i, i, 1, 0, 0, 0]);
    }
    let who = put(table(b"APIC", 5, &who))?;
    let all: Vec<u8> = [fixed, who]
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect();
    let all = put(table(b"XSDT", 1, &all))?;

    let mut root = b"RSD PTR \0SILOBX\x02".to_vec();
    root.extend([0; 4]);
    root.extend(36_u32.to_le_bytes());
    root.extend(all.to_le_bytes());
    root.extend([0; 4]);
    root[8] = rest(&root[..20]);
    root[32] = rest(&root);
    memory.write(ACPI, &root)?;
    Ok(ACPI)
}

fn table(name: &[u8; 4], revision: u8, body: &[u8]) -> Vec<u8> {
    let mut out = name.to_vec();
    out.extend((36 + body.len() as u32).to_le_bytes());
    out.extend([revision, 0]);
    out.extend(b"SILOBXSILOBOX ");
    out.extend(1_u32.to_le_bytes());
    out.extend(b"SLBX");
    out.extend(1_u32.to_le_bytes());
    out.extend(body);
    out[9] = rest(&out);
    out
}

/// What makes them all add up to zero.
fn rest(all: &[u8]) -> u8 {
    all.iter()
        .fold(0_u8, |sum, b| sum.wrapping_add(*b))
        .wrapping_neg()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_adds_up_to_zero() {
        let table = table(b"APIC", 5, &[1, 2, 3]);
        assert_eq!(table.len(), 39);
        assert_eq!(rest(&table), 0);
    }

    #[test]
    fn what_is_not_a_kernel_is_refused() {
        let memory = Memory::new(1 << 20).unwrap();
        for bad in [&b""[..], b"\x7fELF", &[0x7f; 200]] {
            assert!(kernel(&memory, bad).is_err());
        }
        // One whose parts are said to be out of it.
        let mut file = b"\x7fELF\x02\x01".to_vec();
        file.resize(64, 0xff);
        file[18..20].copy_from_slice(&62_u16.to_le_bytes());
        assert!(kernel(&memory, &file).is_err());
    }
}
