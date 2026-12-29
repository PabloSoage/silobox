//! The sound of a container. The one that has the screen also has a sound server, and what it
//! would play comes through `silobox exec`, as the screen does. Nothing goes the other way:
//! programs cannot listen to the computer.

use std::collections::VecDeque;
use std::io::{self, Read};
use std::process::Stdio;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::client::{self, Owned};

#[cfg_attr(windows, path = "sound/windows.rs")]
#[cfg_attr(target_os = "android", path = "sound/android.rs")]
#[cfg_attr(target_os = "macos", path = "sound/mac.rs")]
#[cfg_attr(
    not(any(windows, target_os = "android", target_os = "macos")),
    path = "sound/linux.rs"
)]
mod out;

/// Two channels of 16 bits.
const CHANNELS: u16 = 2;
const RATE: u32 = 48_000;
/// The bytes of 20 ms, which is how sound goes from a place to another.
const PIECE: usize = RATE as usize / 50 * CHANNELS as usize * 2;
/// The pieces that wait before it begins, for one that comes late not to be heard.
const FIRST: usize = 2;
/// The most that wait. The clocks of the two ends are not the same, and with no limit what is heard
/// would be later and later.
const MOST: usize = 10;
/// How long after the computer has not given its sound it is asked again.
const LATER: Duration = Duration::from_secs(2);
/// How many pieces of silence before the computer is let go, for it to be able to sleep.
const SILENCE: u32 = 100;

type Piece = Box<[u8; PIECE]>;

/// What has come and has not been played.
#[derive(Default)]
struct Waiting {
    pieces: VecDeque<Piece>,
    is_over: bool,
}

#[derive(Default)]
struct Line {
    waiting: Mutex<Waiting>,
    news: Condvar,
}

impl Line {
    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn put(&self, piece: Piece) {
        let mut waiting = self.lock();
        waiting.pieces.push_back(piece);
        if waiting.pieces.len() > MOST {
            let extra = waiting.pieces.len() - FIRST;
            waiting.pieces.drain(..extra);
        }
        self.news.notify_one();
    }

    fn end(&self) {
        self.lock().is_over = true;
        self.news.notify_one();
    }

    /// Waits until there are this many, and takes the first. Nothing when there will be no more.
    fn take(&self, least: usize) -> Option<Piece> {
        let mut waiting = self.lock();
        while waiting.pieces.len() < least && !waiting.is_over {
            let next = self.news.wait(waiting);
            waiting = next.unwrap_or_else(PoisonError::into_inner);
        }
        waiting.pieces.pop_front()
    }
}

/// Brings the sound, but not the silence that nobody would hear.
fn bring(mut from: impl Read, line: &Line) -> io::Result<()> {
    let mut quiet = SILENCE;
    loop {
        let mut piece: Piece = Box::new([0; PIECE]);
        from.read_exact(&mut piece[..])?;
        let is_quiet = piece.iter().all(|&b| b == 0);
        quiet = if is_quiet { quiet.saturating_add(1) } else { 0 };
        if quiet <= SILENCE {
            line.put(piece);
        }
    }
}

/// Plays it. The computer is only asked for its sound while there is some.
fn play(line: &Line) {
    let mut out: Option<out::Out> = None;
    let mut quiet = 0;
    let mut refused: Option<Instant> = None;
    while let Some(piece) = line.take(if out.is_some() { 1 } else { FIRST }) {
        if out.is_none() && refused.is_none_or(|since| since.elapsed() > LATER) {
            out = out::Out::new();
            // Somebody may plug something in later.
            refused = out.is_none().then(Instant::now);
        }
        if let Some(to) = &mut out
            && to.write(&piece).is_none()
        {
            out = None;
        }
        let is_quiet = piece.iter().all(|&b| b == 0);
        quiet = if is_quiet { quiet + 1 } else { 0 };
        if quiet >= SILENCE {
            out = None;
        }
    }
}

/// The sound of a container, for as long as this is there.
pub struct Sound {
    _process: Owned,
}

impl Sound {
    /// The one of the container `name`.
    pub fn new(name: &str) -> io::Result<Self> {
        let mut child = client::silobox(&["screen", "--sound", name].map(String::from))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let from = child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        let line = Arc::new(Line::default());
        let for_it = line.clone();
        thread::spawn(move || play(&for_it));
        thread::spawn(move || {
            // It ends when the container does.
            let _ = bring(from, &line);
            line.end();
        });
        Ok(Self {
            _process: Owned::new(child),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pieces(line: &Line) -> Vec<u8> {
        line.lock().pieces.iter().map(|p| p[0]).collect()
    }

    #[test]
    fn what_comes_late_is_not_heard_later_and_later() {
        let line = Line::default();
        for i in 1..=MOST as u8 {
            line.put(Box::new([i; PIECE]));
        }
        assert_eq!(pieces(&line).len(), MOST);
        line.put(Box::new([99; PIECE]));
        assert_eq!(pieces(&line), [MOST as u8, 99]);
    }

    #[test]
    fn long_silences_are_not_brought() {
        let mut all = vec![1; PIECE];
        all.extend(vec![0; PIECE * (SILENCE as usize + 50)]);
        all.extend(vec![2; PIECE]);
        // One that is not whole.
        all.push(3);
        let line = Arc::new(Line::default());
        let for_it = line.clone();
        let other = thread::spawn(move || {
            let mut seen = Vec::new();
            while let Some(piece) = for_it.take(1) {
                seen.push(piece[0]);
            }
            seen
        });
        /// Gives each piece some time to be taken.
        struct Slow<'a>(&'a [u8]);
        impl Read for Slow<'_> {
            fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
                thread::sleep(Duration::from_micros(200));
                self.0.read(to)
            }
        }
        assert!(bring(Slow(&all), &line).is_err());
        line.end();
        let seen = other.join().unwrap();
        assert_eq!((seen[0], seen[seen.len() - 1]), (1, 2));
        assert!(seen.len() <= SILENCE as usize + 2, "{}", seen.len());
    }

    /// A sound that nobody can hear, for the computers that have where to play it.
    #[test]
    #[ignore = "it needs a sound card"]
    fn the_computer_takes_a_second_in_a_second() {
        let mut out = out::Out::new().unwrap();
        let piece: Piece = Box::new(std::array::from_fn(|i| u8::from(i % 192 == 0)));
        let mut write = |count| (0..count).for_each(|_| out.write(&piece).unwrap());
        // It takes a while to begin.
        write(20);
        let start = Instant::now();
        write(50);
        let time = start.elapsed().as_millis();
        assert!((900..1100).contains(&time), "{time} ms");
    }

    #[test]
    fn who_waits_knows_of_the_end() {
        let line = Line::default();
        line.put(Box::new([7; PIECE]));
        line.end();
        assert_eq!(line.take(FIRST).map(|p| p[0]), Some(7));
        assert!(line.take(FIRST).is_none());
    }
}
