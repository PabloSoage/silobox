//! Sound in Linux, by a program of the sound server. That way nobody needs a library that only this
//! uses.

use std::io::Write;
use std::process::{Child, Command, Stdio};

use super::PIECE;

/// The programs that may be there, of PulseAudio and of PipeWire.
const PROGRAMS: [&[&str]; 2] = [
    &[
        "pacat",
        "--playback",
        "--raw",
        "--rate=48000",
        "--channels=2",
        "--format=s16le",
        "--latency-msec=60",
        "--client-name=silobox",
    ],
    &[
        "pw-cat",
        "--playback",
        "--raw",
        "--rate=48000",
        "--channels=2",
        "--format=s16",
        "--latency=60ms",
        "-",
    ],
];

/// The program that plays it.
pub struct Out(Child);

impl Out {
    pub fn new() -> Option<Self> {
        PROGRAMS.iter().find_map(|words| {
            let mut command = Command::new(words[0]);
            command.args(&words[1..]).stdin(Stdio::piped());
            command.stdout(Stdio::null()).stderr(Stdio::null());
            command.spawn().ok().map(Self)
        })
    }

    /// Plays a piece, after those that there are. Nothing if it cannot be.
    pub fn write(&mut self, piece: &[u8; PIECE]) -> Option<()> {
        self.0.stdin.as_mut()?.write_all(piece).ok()
    }
}

impl Drop for Out {
    fn drop(&mut self) {
        // It ends what it has with its input, and here nobody waits for it.
        drop(self.0.stdin.take());
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
