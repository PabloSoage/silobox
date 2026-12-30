//! The serial port, for what is said before there is anything better.

pub const FIRST: u16 = 0x3f8;
pub const LAST: u16 = FIRST + 7;

/// A 16550 that has always sent all, and to which nobody writes.
pub struct Serial<W> {
    out: W,
    line: u8,
    scratch: u8,
    divisor: [u8; 2],
    enabled: u8,
}

const LINE: u16 = 3;
const DIVISOR: u8 = 0x80;

impl<W: std::io::Write> Serial<W> {
    pub fn new(out: W) -> Self {
        Self {
            out,
            line: 0,
            scratch: 0,
            divisor: [1, 0],
            enabled: 0,
        }
    }

    pub fn write(&mut self, at: u16, value: u8) {
        match at {
            0 | 1 if self.line & DIVISOR != 0 => self.divisor[usize::from(at)] = value,
            0 => {
                // A machine does not end because nobody listens to it.
                let _ = self.out.write_all(&[value]);
                if value == b'\n' {
                    let _ = self.out.flush();
                }
            }
            1 => self.enabled = value & 0xf,
            LINE => self.line = value,
            7 => self.scratch = value,
            _ => {}
        }
    }

    pub fn read(&self, at: u16) -> u8 {
        match at {
            0 | 1 if self.line & DIVISOR != 0 => self.divisor[usize::from(at)],
            1 => self.enabled,
            // It has nothing to tell.
            2 => 1,
            LINE => self.line,
            // All has been sent.
            5 => 0x60,
            // There is somebody at the other end.
            6 => 0xb0,
            7 => self.scratch,
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_goes_out_but_not_the_speed() {
        let mut said = Vec::new();
        let mut serial = Serial::new(&mut said);
        serial.write(LINE, DIVISOR | 3);
        serial.write(0, b'x');
        assert_eq!(serial.read(0), b'x');
        serial.write(LINE, 3);
        serial.write(0, b'a');
        assert_eq!(serial.read(5), 0x60);
        assert_eq!(said, b"a");
    }
}
