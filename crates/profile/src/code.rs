//! Writes instructions as people read them.

/// How many instructions there are before the one that matters, and how many after it.
const AROUND: (usize, usize) = (6, 2);

/// Where the call at the end of `bytes` goes, from the place after it, if it says so.
#[cfg(target_arch = "x86_64")]
pub fn target(bytes: &[u8], after: u64) -> Option<u64> {
    let (0xe8, far) = bytes.last_chunk::<5>()?.split_first()? else {
        return None;
    };
    let far = i32::from_le_bytes(*far.first_chunk()?);
    Some(after.wrapping_add_signed(far.into()))
}

/// See the other one.
#[cfg(target_arch = "aarch64")]
pub fn target(bytes: &[u8], after: u64) -> Option<u64> {
    let word = u32::from_le_bytes(*bytes.last_chunk()?);
    let far = i64::from((word << 6).cast_signed() >> 6) * 4;
    (word >> 26 == 0x25).then(|| after.wrapping_sub(4).wrapping_add_signed(far))
}

/// The place with the address of what the call at the end of `bytes` calls, if it says which place.
#[cfg(target_arch = "x86_64")]
pub fn through(bytes: &[u8], after: u64) -> Option<u64> {
    let [0xff, 0x15, far @ ..] = bytes.last_chunk::<6>()? else {
        return None;
    };
    let far = i32::from_le_bytes(*far.first_chunk()?);
    Some(after.wrapping_add_signed(far.into()))
}

/// None of these does.
#[cfg(target_arch = "aarch64")]
pub fn through(_bytes: &[u8], _after: u64) -> Option<u64> {
    None
}

/// The place that has the address where a link to another file at `at` goes.
#[cfg(target_arch = "x86_64")]
pub fn slot(code: &[u8], at: u64) -> Option<u64> {
    // It may begin with `endbr64`, and the jump may have a prefix.
    let skipped = if code.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa]) {
        4
    } else {
        0
    };
    let skipped = skipped + usize::from(code.get(skipped) == Some(&0xf2));
    let [0xff, 0x25, far @ ..] = code.get(skipped..skipped + 6)? else {
        return None;
    };
    let far = i32::from_le_bytes(*far.first_chunk()?);
    Some((at + skipped as u64 + 6).wrapping_add_signed(far.into()))
}

/// See the other one: `adrp` and `ldr`.
#[cfg(target_arch = "aarch64")]
pub fn slot(code: &[u8], at: u64) -> Option<u64> {
    let word = |i: usize| Some(u32::from_le_bytes(*code.get(i * 4..)?.first_chunk()?));
    let first = usize::from(word(0)? == 0xd503_245f);
    let (page, load) = (word(first)?, word(first + 1)?);
    if page & 0x9f00_0000 != 0x9000_0000 || load >> 22 != 0x3e5 {
        return None;
    }
    let far = i64::from(((page >> 5 & 0x7_ffff) << 13).cast_signed() >> 13) << 2
        | i64::from(page >> 29 & 3);
    let page = (at & !0xfff).wrapping_add_signed(far << 12);
    Some(page + u64::from(load >> 10 & 0xfff) * 8)
}

/// Whether the instruction before the end of `bytes` may be one that calls a function.
#[cfg(target_arch = "x86_64")]
pub fn ends_with_call(bytes: &[u8]) -> bool {
    let n = bytes.len();
    if n >= 5 && bytes[n - 5] == 0xe8 {
        return true;
    }
    // Through a register or memory: the byte after 0xff says how long the rest is.
    (2..=7).any(|size| {
        let Some([0xff, how, rest @ ..]) = n.checked_sub(size).map(|i| &bytes[i..]) else {
            return false;
        };
        let (kind, base) = (how >> 6, how & 7);
        let long = usize::from(kind != 3 && base == 4);
        let more = match kind {
            0 if base == 5 || long == 1 && rest.first().is_some_and(|s| s & 7 == 5) => 4,
            1 => 1,
            2 => 4,
            _ => 0,
        };
        how >> 3 & 7 == 2 && rest.len() == long + more
    })
}

/// See the other one: `bl` and `blr`.
#[cfg(target_arch = "aarch64")]
pub fn ends_with_call(bytes: &[u8]) -> bool {
    bytes.last_chunk().is_some_and(|word| {
        let word = u32::from_le_bytes(*word);
        word >> 26 == 0x25 || word & 0xffff_fc1f == 0xd63f_0000
    })
}

/// The instructions around the place `at` in `bytes`, whose first one is at `start`. The one that
/// matters is the last before that place, as it is where a call goes back to, and has a mark.
pub fn around(bytes: &[u8], start: u64, at: usize, is_narrow: bool) -> Vec<String> {
    let all = decode(bytes, start, at, is_narrow);
    let place = all.iter().position(|one| one.0 >= at).unwrap_or(all.len());
    let first = place.saturating_sub(AROUND.0 + 1);
    let last = (place + AROUND.1).min(all.len());
    let line = |(i, (offset, text)): (usize, &(usize, String))| {
        let mark = if i + 1 == place { ">" } else { " " };
        format!("{mark} {:x}  {text}", start.wrapping_add(*offset as u64))
    };
    let part = all.iter().enumerate().skip(first).take(last - first);
    part.map(line).collect()
}

/// Nobody tells where an instruction of these starts, so it looks for the first place from which one
/// ends where it has to.
#[cfg(target_arch = "x86_64")]
fn decode(bytes: &[u8], start: u64, at: usize, is_narrow: bool) -> Vec<(usize, String)> {
    use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};

    const BEFORE: usize = 64;
    let bits = if is_narrow { 32 } else { 64 };
    let from = |first: usize| {
        let ip = start.wrapping_add(first as u64);
        let mut decoder = Decoder::with_ip(bits, &bytes[first..], ip, DecoderOptions::NONE);
        let mut out = Vec::new();
        while decoder.can_decode() {
            let offset = first + decoder.position();
            if out.len() > BEFORE || offset > at + 32 {
                break;
            }
            let one = decoder.decode();
            if one.is_invalid() && offset < at {
                return None;
            }
            out.push((offset, one));
        }
        let is_right = out.iter().any(|one| one.0 == at)
            || out.last().is_some_and(|one| one.0 + one.1.len() == at);
        is_right.then_some(out)
    };
    let all = (at.saturating_sub(BEFORE)..at).find_map(from);
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    formatter.options_mut().set_uppercase_hex(false);
    formatter.options_mut().set_branch_leading_zeros(false);
    let text = |(offset, one): (usize, iced_x86::Instruction)| {
        let mut text = String::new();
        formatter.format(&one, &mut text);
        (offset, text)
    };
    all.unwrap_or_default().into_iter().map(text).collect()
}

#[cfg(target_arch = "aarch64")]
fn decode(bytes: &[u8], _start: u64, at: usize, is_narrow: bool) -> Vec<(usize, String)> {
    use yaxpeax_arch::{Decoder, U8Reader};
    use yaxpeax_arm::armv8::a64::InstDecoder;

    if is_narrow {
        return Vec::new();
    }
    let first = at.saturating_sub((AROUND.0 + 1) * 4);
    let one = |(i, word): (usize, &[u8; 4])| {
        let text = InstDecoder::default()
            .decode(&mut U8Reader::new(word))
            .map_or_else(
                |_| format!(".inst 0x{:08x}", u32::from_le_bytes(*word)),
                |one| one.to_string(),
            );
        (first + i * 4, text)
    };
    let part = bytes.get(first..).unwrap_or_default().as_chunks::<4>().0;
    part.iter()
        .enumerate()
        .take(AROUND.0 + AROUND.1 + 1)
        .map(one)
        .collect()
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;

    #[test]
    fn the_one_that_calls_has_a_mark() {
        // mov eax, 0x29; syscall; test eax, eax; ret
        let code = [0xb8, 0x29, 0, 0, 0, 0x0f, 0x05, 0x85, 0xc0, 0xc3];
        let lines = around(&code, 0x1000, 7, false);
        assert_eq!(lines[0], "  1000  mov eax,0x29");
        assert_eq!(lines[1], "> 1005  syscall");
        assert_eq!(lines.len(), 4);
        for call in [
            &[0xe8, 1, 2, 3, 4][..],
            &[0xff, 0xd0],
            &[0x41, 0xff, 0x54, 0x24, 8],
            &[0xff, 0x15, 1, 2, 3, 4],
        ] {
            assert!(ends_with_call(call), "{call:x?}");
        }
        assert!(!ends_with_call(&code) && !ends_with_call(&[]) && !ends_with_call(&[0xff, 0xe0]));
        // The end of what there is, and nothing at all.
        assert_eq!(around(&code[..7], 0, 7, false).len(), 2);
        assert!(around(&[], 0, 0, false).is_empty());
    }
}
