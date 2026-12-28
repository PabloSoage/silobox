//! Sound in Windows, by the oldest way: it takes any format, and follows the device that the user
//! has chosen.

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Media::Audio::{
    CALLBACK_EVENT, HWAVEOUT, WAVE_FORMAT_PCM, WAVE_MAPPER, WAVEFORMATEX, WAVEHDR, WHDR_DONE,
    waveOutClose, waveOutOpen, waveOutPrepareHeader, waveOutReset, waveOutUnprepareHeader,
    waveOutWrite,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use super::{CHANNELS, PIECE, RATE};

/// How many pieces the device has at once.
const COUNT: usize = 5;
/// Milliseconds for one to end. If none does, the device is not there any more.
const PATIENCE: u32 = 1000;
const SIZE: u32 = size_of::<WAVEHDR>() as u32;

/// The device, with what it plays.
pub struct Out {
    device: HWAVEOUT,
    /// Set each time that a piece ends.
    ended: HANDLE,
    /// Windows writes in them, so they do not move.
    pieces: Box<[(WAVEHDR, [u8; PIECE]); COUNT]>,
    next: usize,
}

impl Out {
    pub fn new() -> Option<Self> {
        let frame = CHANNELS * 2;
        let format = WAVEFORMATEX {
            wFormatTag: WAVE_FORMAT_PCM as u16,
            nChannels: CHANNELS,
            nSamplesPerSec: RATE,
            nAvgBytesPerSec: RATE * u32::from(frame),
            nBlockAlign: frame,
            wBitsPerSample: 16,
            cbSize: 0,
        };
        let mut out = Self {
            device: null_mut(),
            ended: null_mut(),
            pieces: Box::new([(WAVEHDR::default(), [0; PIECE]); COUNT]),
            next: 0,
        };
        // SAFETY: the pointers are of this function, and the event lasts more than the device.
        unsafe {
            out.ended = CreateEventW(null_mut(), 0, 0, null_mut());
            let event = out.ended as usize;
            let how = CALLBACK_EVENT;
            if waveOutOpen(&mut out.device, WAVE_MAPPER, &format, event, 0, how) != 0 {
                out.device = null_mut();
                return None;
            }
            for (head, bytes) in out.pieces.iter_mut() {
                head.lpData = bytes.as_mut_ptr();
                head.dwBufferLength = PIECE as u32;
                if waveOutPrepareHeader(out.device, head, SIZE) != 0 {
                    return None;
                }
                // It is as if it had ended.
                head.dwFlags |= WHDR_DONE;
            }
        }
        Some(out)
    }

    /// Plays a piece, after those that there are. Nothing if it cannot be.
    pub fn write(&mut self, piece: &[u8; PIECE]) -> Option<()> {
        let (head, bytes) = &mut self.pieces[self.next];
        let flags = &raw const head.dwFlags;
        // SAFETY: the flags are there, and Windows may change them. Once it says that it has ended, the
        // piece is not used by anybody else until it is given again.
        unsafe {
            while flags.read_volatile() & WHDR_DONE == 0 {
                if WaitForSingleObject(self.ended, PATIENCE) != 0 {
                    return None;
                }
            }
            bytes.copy_from_slice(piece);
            head.dwFlags &= !WHDR_DONE;
            if waveOutWrite(self.device, head, SIZE) != 0 {
                return None;
            }
        }
        self.next = (self.next + 1) % COUNT;
        Some(())
    }
}

impl Drop for Out {
    fn drop(&mut self) {
        // SAFETY: after `waveOutReset` the device has none of the pieces.
        unsafe {
            if !self.device.is_null() {
                waveOutReset(self.device);
                for (head, _) in self.pieces.iter_mut() {
                    waveOutUnprepareHeader(self.device, head, SIZE);
                }
                waveOutClose(self.device);
            }
            CloseHandle(self.ended);
        }
    }
}
