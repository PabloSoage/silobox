//! Sound in Android, by `AAudio`.

use std::ffi::c_void;
use std::ptr::null_mut;

use super::{CHANNELS, PIECE, RATE};

/// 16 bits, `AAUDIO_FORMAT_PCM_I16`.
const FORMAT: i32 = 1;
/// `AAUDIO_PERFORMANCE_MODE_LOW_LATENCY`.
const QUICK: i32 = 12;
/// Nanoseconds for a piece to have room.
const PATIENCE: i64 = 1_000_000_000;
const FRAMES: i32 = (PIECE / (CHANNELS as usize * 2)) as i32;

#[link(name = "aaudio")]
unsafe extern "C" {
    fn AAudio_createStreamBuilder(builder: *mut *mut c_void) -> i32;
    fn AAudioStreamBuilder_setFormat(builder: *mut c_void, format: i32);
    fn AAudioStreamBuilder_setChannelCount(builder: *mut c_void, count: i32);
    fn AAudioStreamBuilder_setSampleRate(builder: *mut c_void, rate: i32);
    fn AAudioStreamBuilder_setPerformanceMode(builder: *mut c_void, mode: i32);
    fn AAudioStreamBuilder_openStream(builder: *mut c_void, stream: *mut *mut c_void) -> i32;
    fn AAudioStreamBuilder_delete(builder: *mut c_void) -> i32;
    fn AAudioStream_setBufferSizeInFrames(stream: *mut c_void, frames: i32) -> i32;
    fn AAudioStream_requestStart(stream: *mut c_void) -> i32;
    fn AAudioStream_write(stream: *mut c_void, from: *const c_void, frames: i32, wait: i64) -> i32;
    fn AAudioStream_close(stream: *mut c_void) -> i32;
}

/// The device.
pub struct Out(*mut c_void);

impl Out {
    pub fn new() -> Option<Self> {
        let (mut builder, mut stream) = (null_mut(), null_mut());
        // SAFETY: the builder is good until it is deleted here, and the stream until it is closed.
        unsafe {
            if AAudio_createStreamBuilder(&mut builder) != 0 {
                return None;
            }
            AAudioStreamBuilder_setFormat(builder, FORMAT);
            AAudioStreamBuilder_setChannelCount(builder, CHANNELS.into());
            AAudioStreamBuilder_setSampleRate(builder, RATE.cast_signed());
            AAudioStreamBuilder_setPerformanceMode(builder, QUICK);
            let opened = AAudioStreamBuilder_openStream(builder, &mut stream);
            AAudioStreamBuilder_delete(builder);
            if opened != 0 {
                return None;
            }
            let out = Self(stream);
            AAudioStream_setBufferSizeInFrames(stream, FRAMES * 3);
            (AAudioStream_requestStart(stream) == 0).then_some(out)
        }
    }

    /// Plays a piece, after those that there are. Nothing if it cannot be, as when the headphones
    /// are taken away: there will be another device.
    pub fn write(&mut self, piece: &[u8; PIECE]) -> Option<()> {
        let mut left = &piece[..];
        while !left.is_empty() {
            let frame = usize::from(CHANNELS) * 2;
            let frames = (left.len() / frame) as i32;
            // SAFETY: there are that many frames.
            let done =
                unsafe { AAudioStream_write(self.0, left.as_ptr().cast(), frames, PATIENCE) };
            let done = usize::try_from(done).ok().filter(|&n| n > 0)?;
            left = &left[done * frame..];
        }
        Some(())
    }
}

impl Drop for Out {
    fn drop(&mut self) {
        // SAFETY: it is not used again.
        unsafe { AAudioStream_close(self.0) };
    }
}
