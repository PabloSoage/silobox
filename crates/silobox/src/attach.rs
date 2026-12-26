//! Carries the input and output of a process in a container.

use std::fs::File;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::AsFd as _;
#[cfg(windows)]
use std::os::windows::io::AsHandle as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use silobox_engine_windows::{Exit, Keys, Process, Terminal};

use crate::Failure;
use crate::log::Log;

/// Where the output goes.
#[derive(Clone)]
pub enum Output {
    /// To silobox's own.
    Here,
    /// To a log.
    Log(Arc<Log>),
}

impl Output {
    /// Where to write its output, or its errors.
    pub fn writer(&self, errors: bool) -> io::Result<Box<dyn Write + Send>> {
        struct Entry(Arc<Log>, bool);
        impl Write for Entry {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                // A full disk must not stop the program.
                let _ = self.0.write(self.1, bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        Ok(match self {
            Self::Here => Box::new(raw(errors)?),
            Self::Log(log) => Box::new(Entry(log.clone(), errors)),
        })
    }
}

/// Our output or errors as a file. The ones of the standard library refuse, on a terminal,
/// text that is not UTF-8, and Windows programs write plenty of that.
pub fn raw(errors: bool) -> io::Result<File> {
    #[cfg(windows)]
    let handle = if errors {
        io::stderr().as_handle().try_clone_to_owned()?
    } else {
        io::stdout().as_handle().try_clone_to_owned()?
    };
    #[cfg(unix)]
    let handle = if errors {
        io::stderr().as_fd().try_clone_to_owned()?
    } else {
        io::stdout().as_fd().try_clone_to_owned()?
    };
    Ok(handle.into())
}

/// Attends `process` until it ends and its output has been copied. When `stopped` says so,
/// calls `stop`, which must end it, and carries on. Also tells whether
/// all its output came: something it started may keep it open.
pub fn attend(
    process: &mut Process,
    output: &Output,
    terminal: Option<&Terminal>,
    mut stopped: impl FnMut() -> bool,
    mut stop: impl FnMut(),
) -> Result<(Exit, bool), Failure> {
    if let Some(mut stdin) = process.console.stdin.take() {
        // Not waited for: it may be reading a terminal nobody writes to any more.
        let keys = terminal.is_some();
        let killer = process.killer();
        thread::spawn(move || {
            let steps = AtomicU64::new(0);
            if keys {
                forward(&mut Keys::default(), &mut stdin, &steps);
            } else {
                forward(&mut io::stdin(), &mut stdin, &steps);
            }
            drop(stdin);
            // It may have ended before, and then it does not matter.
            let _ = killer.close_input();
        });
    }
    let steps = Arc::new([AtomicU64::new(0), AtomicU64::new(0)]);
    let mut readers = Vec::new();
    for (i, pipe) in [process.console.stdout.take(), process.console.stderr.take()]
        .into_iter()
        .enumerate()
    {
        if let Some(mut pipe) = pipe {
            let mut to = output.writer(i == 1)?;
            let steps = steps.clone();
            // Not in a scope either, because something may keep the pipe open for ever.
            readers.push(thread::spawn(move || {
                forward(&mut pipe, &mut to, &steps[i]);
            }));
        }
    }

    let mut size = terminal.and_then(|_| Terminal::size());
    let mut asked = false;
    let exit = loop {
        match process.wait(Duration::from_millis(100)) {
            Ok(Some(exit)) => break exit,
            Ok(None) => {}
            // It went away with its container. This is what Windows gives after a Ctrl+C.
            Err(_) if asked => break Exit { code: 0xC000_013A },
            Err(e) => return Err(e.into()),
        }
        if !asked && stopped() {
            asked = true;
            stop();
        }
        if size.is_some() {
            let now = Terminal::size();
            if let Some(new) = now
                && now != size
            {
                size = now;
                // It may have just ended, and then its size does not matter.
                let _ = process.resize(new);
            }
        }
    };
    // The rest of the output is still on its way. If nothing comes for a while, it is a process
    // left behind that keeps the pipes open.
    let mut seen = [0, 0];
    let mut limit = Instant::now() + Duration::from_secs(2);
    while Instant::now() < limit && !stopped() && readers.iter().any(|r| !r.is_finished()) {
        let now = [0, 1].map(|i| steps[i].load(Ordering::Relaxed));
        if now != seen || now.iter().any(|n| n % 2 == 1) {
            seen = now;
            limit = Instant::now() + Duration::from_secs(2);
        }
        thread::sleep(Duration::from_millis(1));
    }
    Ok((exit, readers.iter().all(|r| r.is_finished())))
}

/// Copies until either end closes. Each piece is flushed, so that prompts show up. `steps`
/// counts reads and writes, so it is odd while there is something to write.
fn forward(from: &mut impl Read, to: &mut impl Write, steps: &AtomicU64) {
    let mut buffer = [0; 8192];
    while let Ok(n @ 1..) = from.read(&mut buffer) {
        steps.fetch_add(1, Ordering::Relaxed);
        let written = to.write_all(&buffer[..n]).and_then(|()| to.flush());
        steps.fetch_add(1, Ordering::Relaxed);
        if written.is_err() {
            break;
        }
    }
}
