//! Reads compressed archives, of whichever of the usual kinds.

use std::io::{self, BufRead, BufReader, Read};

use bzip2::bufread::MultiBzDecoder;
use flate2::bufread::MultiGzDecoder;
use lzma_rust2::XzReader;
use ruzstd::decoding::StreamingDecoder;

const BUFFER: usize = 1 << 20;

/// What `from` has, without its compression if it has one.
pub fn open<'a>(from: impl Read + Send + 'a) -> io::Result<Box<dyn Read + Send + 'a>> {
    let mut from = BufReader::with_capacity(BUFFER, from);
    let start = from.fill_buf()?;
    Ok(match start {
        [0x1f, 0x8b, ..] => Box::new(MultiGzDecoder::new(from)),
        [b'B', b'Z', b'h', b'1'..=b'9', ..] => Box::new(MultiBzDecoder::new(from)),
        [0xfd, b'7', b'z', b'X', b'Z', 0, ..] => Box::new(XzReader::new(from, true)),
        _ if is_zstd(start) => Box::new(Zstd {
            from: Some(from),
            frame: None,
        }),
        _ => Box::new(from),
    })
}

fn is_zstd(start: &[u8]) -> bool {
    // A frame, or something to be skipped.
    matches!(
        start,
        [0x28, 0xb5, 0x2f, 0xfd, ..] | [0x50..=0x5f, 0x2a, 0x4d, 0x18, ..]
    )
}

/// All the frames of a file. The one that reads is between them, or in one.
struct Zstd<R: BufRead> {
    from: Option<R>,
    frame: Option<StreamingDecoder<R, ruzstd::decoding::FrameDecoder>>,
}

impl<R: BufRead> Read for Zstd<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(mut frame) = self.frame.take() {
                let size = frame.read(buffer)?;
                if size > 0 {
                    self.frame = Some(frame);
                    return Ok(size);
                }
                self.from = Some(frame.into_inner());
            }
            // Nothing is left there only after a mistake.
            let Some(mut from) = self.from.take() else {
                return Ok(0);
            };
            let start = from.fill_buf()?;
            if start.is_empty() {
                return Ok(0);
            }
            if start[0] & 0xf0 == 0x50 {
                let mut head = [0; 8];
                from.read_exact(&mut head)?;
                let size = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
                io::copy(&mut (&mut from).take(size.into()), &mut io::sink())?;
                self.from = Some(from);
                continue;
            }
            let frame = StreamingDecoder::new(from).map_err(io::Error::other)?;
            self.frame = Some(frame);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(bytes: &[u8]) -> String {
        io::read_to_string(open(bytes).unwrap()).unwrap()
    }

    #[test]
    fn every_kind_is_read() {
        assert_eq!(read(b"plain"), "plain");
        assert_eq!(read(b""), "");
        let bzip2 = [
            0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x4e, 0xec, 0xe8, 0x36,
            0x00, 0x00, 0x02, 0x51, 0x80, 0x00, 0x10, 0x40, 0x00, 0x06, 0x44, 0x90, 0x80, 0x20,
            0x00, 0x31, 0x06, 0x4c, 0x41, 0x01, 0xa7, 0xa9, 0xa5, 0x80, 0xbb, 0x94, 0x31, 0xf8,
            0xbb, 0x92, 0x29, 0xc2, 0x84, 0x82, 0x77, 0x67, 0x41, 0xb0,
        ];
        assert_eq!(read(&bzip2), "hello world\n");
        let xz = [
            0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x04, 0xe6, 0xd6, 0xb4, 0x46, 0x02, 0x00,
            0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3, 0x01, 0x00, 0x0b, 0x68,
            0x65, 0x6c, 0x6c, 0x6f, 0x20, 0x77, 0x6f, 0x72, 0x6c, 0x64, 0x0a, 0x00, 0xa1, 0xf2,
            0xff, 0xc4, 0x6a, 0x7f, 0xbf, 0xcf, 0x00, 0x01, 0x24, 0x0c, 0xa6, 0x18, 0xd8, 0xd8,
            0x1f, 0xb6, 0xf3, 0x7d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x59, 0x5a,
        ];
        assert_eq!(read(&xz), "hello world\n");
        // A frame without compression, something to be skipped, and another.
        let one = |text: &[u8]| {
            let mut out = vec![0x28, 0xb5, 0x2f, 0xfd, 0x20, text.len() as u8];
            out.extend(&((text.len() as u32) << 3 | 1).to_le_bytes()[..3]);
            out.extend(text);
            out
        };
        let skipped = [0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 1, 2, 3];
        let all = [&one(b"one ")[..], &skipped, &one(b"two")].concat();
        assert_eq!(read(&all), "one two");
    }
}
