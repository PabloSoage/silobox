//! Sound in macOS, by an `AudioQueue`.

use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use super::{CHANNELS, PIECE, RATE};

/// How many pieces the device has at once.
const COUNT: usize = 3;
/// For one to end. If none does, the device is not there any more.
const PATIENCE: Duration = Duration::from_secs(1);
/// `lpcm`
const FORMAT: u32 = u32::from_be_bytes(*b"lpcm");
/// Whole numbers with a sign, one after the other.
const FLAGS: u32 = 4 | 8;

/// `AudioStreamBasicDescription`.
#[repr(C)]
struct Format {
    rate: f64,
    kind: u32,
    flags: u32,
    packet: u32,
    frames: u32,
    frame: u32,
    channels: u32,
    bits: u32,
    none: u32,
}

/// The beginning of `AudioQueueBuffer`.
#[repr(C)]
struct Buffer {
    room: u32,
    data: *mut c_void,
    size: u32,
}

type Ended = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut Buffer);

#[link(name = "AudioToolbox", kind = "framework")]
unsafe extern "C" {
    fn AudioQueueNewOutput(
        format: *const Format,
        ended: Ended,
        own: *mut c_void,
        thread: *const c_void,
        mode: *const c_void,
        flags: u32,
        queue: *mut *mut c_void,
    ) -> i32;
    fn AudioQueueAllocateBuffer(queue: *mut c_void, size: u32, buffer: *mut *mut Buffer) -> i32;
    fn AudioQueueEnqueueBuffer(
        queue: *mut c_void,
        buffer: *mut Buffer,
        count: u32,
        packets: *const c_void,
    ) -> i32;
    fn AudioQueueStart(queue: *mut c_void, when: *const c_void) -> i32;
    fn AudioQueueDispose(queue: *mut c_void, now: u8) -> i32;
}

/// A thread of the system says that a piece has been played.
unsafe extern "C" fn ended(own: *mut c_void, _queue: *mut c_void, buffer: *mut Buffer) {
    // SAFETY: it is what `Out` has given, which is there until there is no queue.
    let free = unsafe { &*own.cast::<Sender<usize>>() };
    let _ = free.send(buffer as usize);
}

/// The device.
pub struct Out {
    queue: *mut c_void,
    free: Receiver<usize>,
    /// Where the system says it. It does not move.
    say: *mut Sender<usize>,
    given: usize,
}

impl Out {
    pub fn new() -> Option<Self> {
        let frame = u32::from(CHANNELS) * 2;
        let format = Format {
            rate: RATE.into(),
            kind: FORMAT,
            flags: FLAGS,
            packet: frame,
            frames: 1,
            frame,
            channels: CHANNELS.into(),
            bits: 16,
            none: 0,
        };
        let (say, free) = channel();
        let mut out = Self {
            queue: null_mut(),
            free,
            say: Box::into_raw(Box::new(say)),
            given: 0,
        };
        // SAFETY: the pointers are of this function, or last as long as the queue.
        unsafe {
            let own = out.say.cast();
            if AudioQueueNewOutput(&format, ended, own, null(), null(), 0, &mut out.queue) != 0 {
                out.queue = null_mut();
                return None;
            }
            for _ in 0..COUNT {
                let mut buffer = null_mut();
                if AudioQueueAllocateBuffer(out.queue, PIECE as u32, &mut buffer) != 0 {
                    return None;
                }
                let _ = (*out.say).send(buffer as usize);
            }
        }
        Some(out)
    }

    /// Plays a piece, after those that there are. Nothing if it cannot be.
    pub fn write(&mut self, piece: &[u8; PIECE]) -> Option<()> {
        let buffer = self.free.recv_timeout(PATIENCE).ok()? as *mut Buffer;
        // SAFETY: the buffer is of the queue, has that room, and nobody else has it now.
        unsafe {
            piece.as_ptr().copy_to((*buffer).data.cast(), PIECE);
            (*buffer).size = PIECE as u32;
            if AudioQueueEnqueueBuffer(self.queue, buffer, 0, null()) != 0 {
                return None;
            }
            self.given += 1;
            // Not before there is something to play.
            if self.given == COUNT - 1 && AudioQueueStart(self.queue, null()) != 0 {
                return None;
            }
        }
        Some(())
    }
}

impl Drop for Out {
    fn drop(&mut self) {
        // SAFETY: without the queue, nobody says anything any more, and its buffers go with it.
        unsafe {
            if !self.queue.is_null() {
                AudioQueueDispose(self.queue, 1);
            }
            drop(Box::from_raw(self.say));
        }
    }
}
