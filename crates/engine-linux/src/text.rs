//! Text of the programs, which for Linux is any bytes. Here it is a `String`, and the bytes that
//! are not UTF-8 go as characters that nobody uses.

use std::borrow::Cow;

/// The character of a byte is this one and the byte: the end of the last private area.
const FIRST: u32 = 0x10_f700;

/// The byte that a character stands for.
fn byte_of(character: char) -> Option<u8> {
    let number = character as u32;
    (FIRST + 0x80..=FIRST + 0xff)
        .contains(&number)
        .then_some(number as u8)
}

/// The text that some bytes are.
pub fn decode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let raw = |out: &mut String, bytes: &[u8]| {
        out.extend(
            bytes
                .iter()
                .filter_map(|&b| char::from_u32(FIRST + u32::from(b))),
        );
    };
    for part in bytes.utf8_chunks() {
        // The characters above, if they come, are four bytes as any other wrong ones.
        let mut rest = part.valid();
        while let Some((at, found)) = rest.char_indices().find(|c| byte_of(c.1).is_some()) {
            out.push_str(&rest[..at]);
            let end = at + found.len_utf8();
            raw(&mut out, &rest.as_bytes()[at..end]);
            rest = &rest[end..];
        }
        out.push_str(rest);
        raw(&mut out, part.invalid());
    }
    out
}

/// The bytes that a text was.
pub fn encode(text: &str) -> Cow<'_, [u8]> {
    if !text.chars().any(|c| byte_of(c).is_some()) {
        return Cow::Borrowed(text.as_bytes());
    }
    let mut out = Vec::with_capacity(text.len());
    for character in text.chars() {
        match byte_of(character) {
            Some(byte) => out.push(byte),
            None => out.extend(character.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_bytes_come_back() {
        let strange = "\u{10f7ff}".as_bytes();
        for bytes in [
            &b"plain"[..],
            "ni\u{f1}o".as_bytes(),
            b"a\xff\xe9b\xc3",
            strange,
        ] {
            assert_eq!(encode(&decode(bytes)), bytes);
        }
        assert_eq!(decode("ni\u{f1}o".as_bytes()), "ni\u{f1}o");
        assert_ne!(decode(b"\xff"), decode(b"\xfe"));
    }
}
