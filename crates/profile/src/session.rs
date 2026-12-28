//! Who takes samples of a container, and who waits for them.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::{FASTEST, Profile};

/// What takes the samples: so many per second, for that time, until the session is over.
type Look = fn(u32, Option<Duration>, &Session) -> Result<Profile, String>;

/// Lets only one profile be taken at a time.
#[derive(Debug, Default)]
pub struct Session {
    over: AtomicBool,
    busy: AtomicBool,
    /// What is seen since the container started, until somebody asks for it.
    first: Mutex<Option<Receiver<Result<Profile, String>>>>,
}

impl Session {
    /// Without anybody yet.
    pub const fn new() -> Self {
        Self {
            over: AtomicBool::new(false),
            busy: AtomicBool::new(false),
            first: Mutex::new(None),
        }
    }

    fn begin(
        &'static self,
        rate: u32,
        time: Option<Duration>,
        look: Look,
    ) -> Option<Receiver<Result<Profile, String>>> {
        if self.busy.swap(true, Ordering::SeqCst) {
            return None;
        }
        self.over.store(false, Ordering::SeqCst);
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(look(rate.clamp(1, FASTEST), time, self));
        });
        Some(receiver)
    }

    /// Starts to look before there is any program.
    pub fn begin_first(&'static self, rate: u32, look: Look) {
        *self.first.lock().unwrap_or_else(PoisonError::into_inner) = self.begin(rate, None, look);
    }

    /// Gives to `to` what is seen in that time, or until somebody [says](Self::stop) that it is
    /// enough. Without a rate, what has been seen since the start.
    pub fn take(
        &'static self,
        rate: Option<u32>,
        time: Option<Duration>,
        look: Look,
        to: impl FnOnce(Result<Profile, String>),
    ) {
        let receiver = match rate {
            None => self
                .first
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
            Some(rate) => self.begin(rate, time, look),
        };
        let Some(receiver) = receiver else {
            let error = "somebody else is already taking samples of the container";
            return to(Err(error.into()));
        };
        to(receiver.recv().unwrap_or_else(|_| Err("it failed".into())));
        self.busy.store(false, Ordering::SeqCst);
    }

    /// Takes no more samples.
    pub fn stop(&self) {
        self.over.store(true, Ordering::SeqCst);
    }

    /// The same, and waits for whoever wanted them to have them, as the container has ended.
    pub fn finish(&self) {
        self.stop();
        let limit = Instant::now() + Duration::from_secs(20);
        while self.busy.load(Ordering::SeqCst) && Instant::now() < limit {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Whether to take no more.
    pub fn is_over(&self) -> bool {
        self.over.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_at_a_time() {
        static ONE: Session = Session::new();
        fn look(rate: u32, _: Option<Duration>, session: &Session) -> Result<Profile, String> {
            while !session.is_over() {
                std::thread::sleep(Duration::from_millis(1));
            }
            Ok(Profile {
                rate,
                ..Profile::default()
            })
        }
        ONE.begin_first(7, look);
        ONE.take(Some(9), None, look, |made| assert!(made.is_err()));
        let waits = std::thread::spawn(|| {
            ONE.take(None, None, look, |made| assert_eq!(made.unwrap().rate, 7));
        });
        std::thread::sleep(Duration::from_millis(20));
        ONE.finish();
        waits.join().unwrap();
        ONE.take(None, None, look, |made| assert!(made.is_err()));
    }
}
