//! The terminal silobox runs in, handed over to a program in a container.

use std::io::{self, Read};
use std::ptr::null;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Console::{
    CONSOLE_SCREEN_BUFFER_INFO, DISABLE_NEWLINE_AUTO_RETURN, ENABLE_PROCESSED_OUTPUT,
    ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode,
    GetConsoleOutputCP, GetConsoleScreenBufferInfo, GetStdHandle, ReadConsoleW, STD_INPUT_HANDLE,
    STD_OUTPUT_HANDLE, SetConsoleMode, SetConsoleOutputCP,
};

use crate::types::Error;
use crate::win::last_error;

const UTF8: u32 = 65001;

/// The terminal, passing every key on and drawing what the program sends. Dropping it puts it
/// back as it was.
pub struct Terminal {
    input_mode: u32,
    output_mode: u32,
    code_page: u32,
}

fn standard(which: u32) -> HANDLE {
    // SAFETY: only looks up a handle; an invalid one makes the calls that use it fail.
    unsafe { GetStdHandle(which) }
}

fn mode(which: u32) -> Option<u32> {
    let mut mode = 0;
    // SAFETY: `mode` is writable.
    (unsafe { GetConsoleMode(standard(which), &mut mode) } != 0).then_some(mode)
}

fn set_mode(which: u32, mode: u32) -> Result<(), Error> {
    // SAFETY: takes a handle and a number.
    if unsafe { SetConsoleMode(standard(which), mode) } == 0 {
        return Err(last_error("SetConsoleMode"));
    }
    Ok(())
}

impl Terminal {
    /// Takes the terminal over. Fails if the input or the output is not one.
    pub fn take() -> Result<Self, Error> {
        let (Some(input_mode), Some(output_mode)) =
            (mode(STD_INPUT_HANDLE), mode(STD_OUTPUT_HANDLE))
        else {
            return Err(Error::Io(io::Error::other(
                "-t needs a terminal for input and output",
            )));
        };
        let terminal = Self {
            input_mode,
            output_mode,
            // SAFETY: takes no arguments.
            code_page: unsafe { GetConsoleOutputCP() },
        };
        set_mode(STD_INPUT_HANDLE, ENABLE_VIRTUAL_TERMINAL_INPUT)?;
        set_mode(
            STD_OUTPUT_HANDLE,
            ENABLE_PROCESSED_OUTPUT
                | ENABLE_VIRTUAL_TERMINAL_PROCESSING
                | DISABLE_NEWLINE_AUTO_RETURN,
        )?;
        // SAFETY: takes a number.
        unsafe { SetConsoleOutputCP(UTF8) };
        Ok(terminal)
    }

    /// Rows and columns that can be seen.
    pub fn size() -> Option<[u16; 2]> {
        let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
        // SAFETY: `info` is writable.
        if unsafe { GetConsoleScreenBufferInfo(standard(STD_OUTPUT_HANDLE), &mut info) } == 0 {
            return None;
        }
        let side = |first: i16, last: i16| u16::try_from(last - first + 1).ok();
        let window = info.srWindow;
        Some([
            side(window.Top, window.Bottom)?,
            side(window.Left, window.Right)?,
        ])
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = set_mode(STD_INPUT_HANDLE, self.input_mode);
        let _ = set_mode(STD_OUTPUT_HANDLE, self.output_mode);
        // SAFETY: takes a number.
        unsafe { SetConsoleOutputCP(self.code_page) };
    }
}

/// What is typed, as UTF-8, with no key treated as the end of it.
#[derive(Default)]
pub struct Keys {
    /// First half of a character that takes two units.
    half: Option<u16>,
    ready: Vec<u8>,
}

impl Keys {
    fn decode(&mut self, units: &[u16]) {
        let units = self.half.take().into_iter().chain(units.iter().copied());
        for unit in char::decode_utf16(units.collect::<Vec<_>>()) {
            match unit {
                Ok(c) => {
                    let mut buffer = [0; 4];
                    self.ready
                        .extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
                }
                // Its other half is still to come; a lost second half is dropped.
                Err(e) if (0xD800..0xDC00).contains(&e.unpaired_surrogate()) => {
                    self.half = Some(e.unpaired_surrogate());
                }
                Err(_) => {}
            }
        }
    }
}

impl Read for Keys {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        while self.ready.is_empty() {
            let mut units = [0u16; 1024];
            let mut count = 0;
            // SAFETY: the buffer has the length given and `count` is writable.
            let ok = unsafe {
                ReadConsoleW(
                    standard(STD_INPUT_HANDLE),
                    units.as_mut_ptr().cast(),
                    units.len() as u32,
                    &mut count,
                    null(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            self.decode(&units[..count as usize]);
        }
        let n = buffer.len().min(self.ready.len());
        buffer[..n].copy_from_slice(&self.ready[..n]);
        self.ready.drain(..n);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_character_may_come_in_two_halves() {
        let mut keys = Keys::default();
        let units: Vec<u16> = "ñ🦀".encode_utf16().collect();
        keys.decode(&units[..2]);
        assert_eq!(keys.ready, "ñ".as_bytes());
        keys.decode(&units[2..]);
        assert_eq!(keys.ready, "ñ🦀".as_bytes());
    }
}
