//! The protocol of the screens (RFB, RFC 6143): what a server says and what it is told. Nothing of
//! what it says is believed without looking.

use std::io::{self, Error, ErrorKind, Read, Write};

use flate2::Compression;
use flate2::read::{ZlibDecoder, ZlibEncoder};

/// The largest side of a screen.
const LARGEST: u16 = 8192;
/// The longest text that is taken.
const LONGEST: u32 = 16 << 20;

const RAW: i32 = 0;
const COPY: i32 = 1;
/// The screen has another size.
const SIZE: i32 = -223;
/// The same, and it takes sizes.
const SIZES: i32 = -308;
/// Text with any letter, and only when somebody wants it.
const ALL_LETTERS: i32 = 0xc0a1_e5ce_u32.cast_signed();

/// What messages of that text are for: the kinds of what is copied, of which this only knows text, and
/// what they do.
const TEXT: u32 = 1;
const TAKES: u32 = 1 << 24;
const ASKS: u32 = 1 << 25;
const LOOKS: u32 = 1 << 26;
const OFFERS: u32 = 1 << 27;
const GIVES: u32 = 1 << 28;

/// A part of the screen: its left, its top, its width and its height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    /// Its x, in points.
    pub x: usize,
    /// Its y, in points.
    pub y: usize,
    /// Its width, in points.
    pub width: usize,
    /// Its height, in points.
    pub height: usize,
}

impl Part {
    /// The smallest that has both.
    pub fn with(self, other: Self) -> Self {
        let (x, y) = (self.x.min(other.x), self.y.min(other.y));
        let right = (self.x + self.width).max(other.x + other.width);
        let bottom = (self.y + self.height).max(other.y + other.height);
        Self {
            x,
            y,
            width: right - x,
            height: bottom - y,
        }
    }
}

/// What the server says.
#[derive(Debug, PartialEq, Eq)]
pub enum News {
    /// The screen has this size now, and nothing in it.
    Size(usize, usize),
    /// These points, by rows, each with its red, its green, its blue and something else.
    Points(Part, Vec<u8>),
    /// What was in a place, from its left and its top, is also in another.
    Copy((usize, usize), Part),
    /// It takes sizes for its screen. The number is the one that it has for it.
    TakesSizes(u32),
    /// All that has changed is told.
    Whole,
    /// Text that a program has copied.
    Text(String),
    /// Text can have all letters, if it is offered first.
    TakesAllLetters,
    /// A program has copied text, that has to be asked for.
    OffersText,
    /// A program wants the text that was offered.
    AsksForText,
}

fn wrong(what: &str) -> Error {
    Error::new(ErrorKind::InvalidData, format!("the screen says {what}"))
}

/// What comes from the server.
pub struct Reader<R> {
    from: R,
    size: (u16, u16),
    /// Parts of the update that are to come.
    left: u16,
    is_update: bool,
}

/// Agrees with the server, and asks for the points as this wants them.
pub fn greet<R: Read>(mut from: R, to: &mut impl Write) -> io::Result<(Reader<R>, (u16, u16))> {
    let mut version = [0; 12];
    from.read_exact(&mut version)?;
    if &version != b"RFB 003.008\n" {
        return Err(wrong("a version that is not known"));
    }
    to.write_all(&version)?;
    to.flush()?;
    let mut reader = Reader {
        from,
        size: (0, 0),
        left: 0,
        is_update: false,
    };
    // How to know who asks. Only who can run commands in its container gets here: 1 is nothing.
    let mut ways = vec![0; reader.byte()?.into()];
    reader.from.read_exact(&mut ways)?;
    if !ways.contains(&1) {
        return Err(wrong("that it needs a password"));
    }
    to.write_all(&[1])?;
    to.flush()?;
    if reader.long()? != 0 {
        return Err(wrong("no"));
    }
    // Others may look too.
    to.write_all(&[1])?;
    to.flush()?;
    let size = (reader.short()?, reader.short()?);
    reader.set_size(size)?;
    reader.skip(16)?;
    let name = reader.long()?;
    reader.skip(name)?;
    let mut ask = vec![0, 0, 0, 0];
    // 32 bits for each point, 24 of them used, the first byte the lowest, and by its colors: red
    // first.
    ask.extend([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0]);
    let encodings = [COPY, RAW, SIZES, SIZE, ALL_LETTERS];
    ask.extend([2, 0, 0, encodings.len() as u8]);
    for encoding in encodings {
        ask.extend(encoding.to_be_bytes());
    }
    to.write_all(&ask)?;
    to.write_all(&ask_for(size, false))?;
    to.flush()?;
    Ok((reader, size))
}

impl<R: Read> Reader<R> {
    fn byte(&mut self) -> io::Result<u8> {
        let mut bytes = [0];
        self.from.read_exact(&mut bytes)?;
        Ok(bytes[0])
    }

    fn short(&mut self) -> io::Result<u16> {
        let mut bytes = [0; 2];
        self.from.read_exact(&mut bytes)?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn long(&mut self) -> io::Result<u32> {
        let mut bytes = [0; 4];
        self.from.read_exact(&mut bytes)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn skip(&mut self, count: u32) -> io::Result<()> {
        let skipped = io::copy(&mut self.from.by_ref().take(count.into()), &mut io::sink())?;
        if skipped < count.into() {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        Ok(())
    }

    fn set_size(&mut self, size: (u16, u16)) -> io::Result<News> {
        if !(1..=LARGEST).contains(&size.0) || !(1..=LARGEST).contains(&size.1) {
            return Err(wrong("a size that cannot be"));
        }
        self.size = size;
        Ok(News::Size(size.0.into(), size.1.into()))
    }

    /// The size of the screen.
    pub fn size(&self) -> (u16, u16) {
        self.size
    }

    /// Waits for the next thing.
    pub fn news(&mut self) -> io::Result<News> {
        loop {
            if self.is_update {
                if self.left == 0 {
                    self.is_update = false;
                    return Ok(News::Whole);
                }
                self.left -= 1;
                return self.part();
            }
            match self.byte()? {
                0 => {
                    self.skip(1)?;
                    self.left = self.short()?;
                    self.is_update = true;
                }
                // Colors by number, which are not asked for.
                1 => {
                    self.skip(3)?;
                    let count = self.short()?;
                    self.skip(u32::from(count) * 6)?;
                }
                // A bell.
                2 => {}
                3 => {
                    self.skip(3)?;
                    let length = self.long()?;
                    if length.cast_signed() < 0 {
                        let length = length.wrapping_neg();
                        if !(4..=LONGEST).contains(&length) {
                            return Err(wrong("a text that cannot be"));
                        }
                        if let Some(news) = self.any_text(length)? {
                            return Ok(news);
                        }
                        continue;
                    }
                    if length > LONGEST {
                        return Err(wrong("too much text"));
                    }
                    let mut text = vec![0; length as usize];
                    self.from.read_exact(&mut text)?;
                    // Each byte is a letter of the first 256.
                    return Ok(News::Text(text.into_iter().map(char::from).collect()));
                }
                _ => return Err(wrong("something that is not known")),
            }
        }
    }

    /// A message of text with all letters.
    fn any_text(&mut self, length: u32) -> io::Result<Option<News>> {
        let does = self.long()?;
        let mut rest = vec![0; length as usize - 4];
        self.from.read_exact(&mut rest)?;
        if does & TAKES != 0 {
            return Ok((does & OFFERS != 0).then_some(News::TakesAllLetters));
        }
        if does & TEXT == 0 {
            return Ok(None);
        }
        Ok(match does & (ASKS | LOOKS | OFFERS | GIVES) {
            ASKS => Some(News::AsksForText),
            OFFERS => Some(News::OffersText),
            GIVES => {
                let mut from = ZlibDecoder::new(&*rest);
                let mut size = [0; 4];
                from.read_exact(&mut size)?;
                let size = u32::from_be_bytes(size);
                if size > LONGEST {
                    return Err(wrong("too much text"));
                }
                let mut text = Vec::new();
                from.take(size.into()).read_to_end(&mut text)?;
                let end = text.iter().position(|b| *b == 0);
                text.truncate(end.unwrap_or(text.len()));
                let text = String::from_utf8_lossy(&text).replace("\r\n", "\n");
                Some(News::Text(text))
            }
            _ => None,
        })
    }

    /// A part of an update.
    fn part(&mut self) -> io::Result<News> {
        let [x, y, width, height] = [self.short()?, self.short()?, self.short()?, self.short()?];
        let encoding = self.long()?.cast_signed();
        match encoding {
            SIZE => return self.set_size((width, height)),
            SIZES => {
                let count = self.byte()?;
                self.skip(3)?;
                let mut first = 0;
                for i in 0..count {
                    let number = self.long()?;
                    self.skip(12)?;
                    if i == 0 {
                        first = number;
                    }
                }
                // It is also said when nothing has changed, or it has refused what was asked for.
                if (width, height) == self.size {
                    return Ok(News::TakesSizes(first));
                }
                return self.set_size((width, height));
            }
            _ => {}
        }
        let is_inside = |x: u16, y: u16| {
            u32::from(x) + u32::from(width) <= u32::from(self.size.0)
                && u32::from(y) + u32::from(height) <= u32::from(self.size.1)
        };
        if !is_inside(x, y) {
            return Err(wrong("something out of it"));
        }
        let part = Part {
            x: x.into(),
            y: y.into(),
            width: width.into(),
            height: height.into(),
        };
        match encoding {
            RAW => {
                let mut points = vec![0; part.width * part.height * 4];
                self.from.read_exact(&mut points)?;
                Ok(News::Points(part, points))
            }
            COPY => {
                let from = (self.short()?, self.short()?);
                let is_there = u32::from(from.0) + u32::from(width) <= u32::from(self.size.0)
                    && u32::from(from.1) + u32::from(height) <= u32::from(self.size.1);
                if !is_there {
                    return Err(wrong("something out of it"));
                }
                Ok(News::Copy((from.0.into(), from.1.into()), part))
            }
            _ => Err(wrong("points in a way that was not asked for")),
        }
    }
}

/// Asks for all of the screen, or only for what changes, when something does.
pub fn ask_for(size: (u16, u16), changes: bool) -> Vec<u8> {
    let mut out = vec![3, changes.into(), 0, 0, 0, 0];
    out.extend(size.0.to_be_bytes());
    out.extend(size.1.to_be_bytes());
    out
}

/// Asks for the screen to have another size.
pub fn resize(size: (u16, u16), number: u32) -> Vec<u8> {
    let size = [size.0, size.1].map(u16::to_be_bytes).concat();
    let mut out = vec![251, 0];
    out.extend(&size);
    // One screen, which is all of it.
    out.extend([1, 0]);
    out.extend(number.to_be_bytes());
    out.extend([0; 4]);
    out.extend(&size);
    out.extend([0; 4]);
    out
}

/// A key goes down or up, by its number in X.
pub fn key(number: u32, is_down: bool) -> Vec<u8> {
    let mut out = vec![4, is_down.into(), 0, 0];
    out.extend(number.to_be_bytes());
    out
}

/// Where the mouse is, and the buttons that are down: a bit for each.
pub fn mouse(place: (u16, u16), buttons: u8) -> Vec<u8> {
    let mut out = vec![5, buttons];
    out.extend(place.0.to_be_bytes());
    out.extend(place.1.to_be_bytes());
    out
}

fn about_text(does: u32, rest: &[u8]) -> Vec<u8> {
    let mut out = vec![6, 0, 0, 0];
    let length = 4 + rest.len() as i32;
    out.extend((-length).to_be_bytes());
    out.extend(does.to_be_bytes());
    out.extend(rest);
    out
}

/// Says what this does with text of all letters.
pub fn take_all_letters() -> Vec<u8> {
    let does = TAKES | ASKS | OFFERS | GIVES | TEXT;
    // None is taken without asking for it.
    about_text(does, &[0; 4])
}

/// Says that there is text to be pasted.
pub fn offer_text() -> Vec<u8> {
    about_text(OFFERS | TEXT, &[])
}

/// Asks for the one that a program has copied.
pub fn ask_for_text() -> Vec<u8> {
    about_text(ASKS | TEXT, &[])
}

/// Gives the one that was offered, with the ends of line and the end that it has to have.
pub fn give_text(text: &str) -> Vec<u8> {
    let text = text.replace("\r\n", "\n").replace('\n', "\r\n");
    let mut all = (text.len() as u32 + 1).to_be_bytes().to_vec();
    all.extend(text.as_bytes());
    all.push(0);
    let mut small = Vec::new();
    // Nothing fails when it is all in memory.
    let _ = ZlibEncoder::new(&*all, Compression::fast()).read_to_end(&mut small);
    about_text(GIVES | TEXT, &small)
}

/// Gives text to be pasted to a server that only knows this way. What is not in the first 256 letters is lost.
pub fn text(text: &str) -> Vec<u8> {
    let text: Vec<u8> = text
        .chars()
        .filter(|c| *c != '\r')
        .map(|c| u8::try_from(c).unwrap_or(b'?'))
        .collect();
    let mut out = vec![6, 0, 0, 0];
    out.extend((text.len() as u32).to_be_bytes());
    out.extend(text);
    out
}

/// Whether most keyboards of Europe and America have it as the third of a key.
pub fn is_third(letter: char) -> bool {
    "@#€[]{}|\\~¬".contains(letter)
}

/// The number that X has for a letter.
pub fn letter(c: char) -> u32 {
    match u32::from(c) {
        n @ (0x20..=0x7e | 0xa0..=0xff) => n,
        // The euro has one from before the rest, which is the one that keyboards have.
        n @ 0x20ac => n,
        n => 0x0100_0000 | n,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(width: u16, height: u16) -> Vec<u8> {
        let mut out = b"RFB 003.008\n\x02\x02\x01\0\0\0\0".to_vec();
        out.extend(width.to_be_bytes());
        out.extend(height.to_be_bytes());
        out.extend([0; 16]);
        out.extend([0, 0, 0, 1, b'x']);
        out
    }

    fn part(place: [u16; 4], encoding: i32) -> Vec<u8> {
        let mut out = place.map(u16::to_be_bytes).concat();
        out.extend(encoding.to_be_bytes());
        out
    }

    #[test]
    fn what_a_screen_says_is_understood() {
        let mut said = hello(4, 3);
        said.extend([0, 0, 0, 4]);
        said.extend(part([1, 1, 2, 1], RAW));
        said.extend([1, 2, 3, 0, 4, 5, 6, 0]);
        said.extend(part([0, 0, 2, 1], COPY));
        said.extend([0, 1, 0, 1]);
        said.extend(part([0, 0, 4, 3], SIZES));
        said.extend([1, 0, 0, 0, 0, 0, 0, 9]);
        said.extend([0; 12]);
        said.extend(part([0, 0, 5, 6], SIZE));
        said.extend([2, 3, 0, 0, 0, 0, 0, 0, 2, b'a', 0xf1]);
        let mut answer = Vec::new();
        let (mut reader, size) = greet(&*said, &mut answer).unwrap();
        assert_eq!(size, (4, 3));
        assert!(answer.starts_with(b"RFB 003.008\n\x01\x01\0"));
        let place = |x, y, width, height| Part {
            x,
            y,
            width,
            height,
        };
        let wanted = [
            News::Points(place(1, 1, 2, 1), vec![1, 2, 3, 0, 4, 5, 6, 0]),
            News::Copy((1, 1), place(0, 0, 2, 1)),
            News::TakesSizes(9),
            News::Size(5, 6),
            News::Whole,
            News::Text("añ".into()),
        ];
        for one in wanted {
            assert_eq!(reader.news().unwrap(), one);
        }
        assert_eq!(reader.news().unwrap_err().kind(), ErrorKind::UnexpectedEof);
    }

    #[test]
    fn what_cannot_be_is_refused() {
        for bad in [
            part([3, 0, 2, 1], RAW),
            part([0, 0, 0xffff, 0xffff], RAW),
            [part([0, 0, 2, 1], COPY), vec![0, 3, 0, 0]].concat(),
            part([0, 0, 0, 5], SIZE),
            part([0, 0, 9000, 5], SIZE),
            part([0, 0, 1, 1], 5),
        ] {
            let mut said = hello(4, 3);
            said.extend([0, 0, 0, 1]);
            said.extend(bad);
            let (mut reader, _) = greet(&*said, &mut Vec::new()).unwrap();
            assert_eq!(reader.news().unwrap_err().kind(), ErrorKind::InvalidData);
        }
        let mut said = hello(4, 3);
        said.extend([3, 0, 0, 0, 0x7f, 0, 0, 0]);
        let (mut reader, _) = greet(&*said, &mut Vec::new()).unwrap();
        assert_eq!(reader.news().unwrap_err().kind(), ErrorKind::InvalidData);
        assert!(greet(&b"RFB 003.003\n"[..], &mut Vec::new()).is_err());
        assert!(greet(&b"RFB 003.008\n\x01\x02"[..], &mut Vec::new()).is_err());
    }

    #[test]
    fn text_can_have_all_letters() {
        let mut said = hello(4, 3);
        // As the server says it, which starts with another number.
        let mut server = |mut message: Vec<u8>| {
            message[0] = 3;
            said.extend(message);
        };
        server(take_all_letters());
        server(offer_text());
        server(ask_for_text());
        server(about_text(LOOKS | TEXT, &[]));
        server(about_text(OFFERS, &[]));
        server(give_text("łódź\n漢字 😀\r\n"));
        server(give_text(""));
        let (mut reader, _) = greet(&*said, &mut Vec::new()).unwrap();
        for one in [
            News::TakesAllLetters,
            News::OffersText,
            News::AsksForText,
            News::Text("łódź\n漢字 😀\n".into()),
            News::Text(String::new()),
        ] {
            assert_eq!(reader.news().unwrap(), one);
        }
        assert_eq!(reader.news().unwrap_err().kind(), ErrorKind::UnexpectedEof);
        // Sizes that cannot be, and what is not as it says.
        for bad in [
            [3, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0],
            [3, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0],
        ] {
            let said = [hello(4, 3), bad.to_vec()].concat();
            let (mut reader, _) = greet(&*said, &mut Vec::new()).unwrap();
            assert_eq!(reader.news().unwrap_err().kind(), ErrorKind::InvalidData);
        }
        let mut message = about_text(GIVES | TEXT, b"no");
        message[0] = 3;
        let said = [hello(4, 3), message].concat();
        let (mut reader, _) = greet(&*said, &mut Vec::new()).unwrap();
        assert!(reader.news().is_err());
    }

    #[test]
    fn letters_have_the_numbers_of_x() {
        assert_eq!(letter('a'), 0x61);
        assert_eq!(letter('ñ'), 0xf1);
        assert_eq!(letter('€'), 0x20ac);
        assert_eq!(letter('ł'), 0x0100_0142);
        assert_eq!(text("a€\r\n"), [6, 0, 0, 0, 0, 0, 0, 3, b'a', b'?', b'\n']);
    }
}
