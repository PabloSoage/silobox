//! A shorter way for the system calls that programs make most: to read, to write and to move in
//! what is open, when nobody has to wait.
//!
//! It only looks before whether it is one of those, and then does the same as [`Call`]
//! (crate::calls::Call). If not, nothing has changed, and they go the usual way.

use crate::Answer;
use crate::errno::Errno;
use crate::files::{LASTS, What};
use crate::processes;
use crate::shared::kernel;

const READ: u64 = 0;
const WRITE: u64 = 1;
const SEEK: u64 = 8;

/// Serves a call, if it is one of those.
pub fn serve(number: u64, a: [u64; 6]) -> Option<Answer> {
    if !matches!(number, READ | WRITE | SEEK) {
        return None;
    }
    kernel(|k| {
        // Without it, it is silobox who does things.
        k.tree.group?;
        let process = k.processes.get_mut(&processes::current())?;
        let files = &mut process.files;
        let size = a[2];
        {
            let open = files.open_file(a[0]).ok()?;
            let open = open.borrow();
            if open.flags & LASTS != 0 {
                return None;
            }
            match &open.what {
                What::Node(_) => {}
                What::Reader(pipe) if number == READ => {
                    let pipe = pipe.borrow();
                    if pipe.size() == 0 {
                        return None;
                    }
                }
                What::Writer(pipe) if number == WRITE => {
                    let pipe = pipe.borrow();
                    let left = pipe.limit().saturating_sub(pipe.size()) as u64;
                    if pipe.readers == 0 || size == 0 || size > left {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        let answer = match number {
            READ => {
                let buffer = process.memory.write(a[1], size);
                buffer.and_then(|buffer| files.read(&k.tree, a[0], buffer, None))
            }
            WRITE => {
                let bytes = process.memory.read(a[1], size);
                bytes.and_then(|bytes| files.write(&mut k.tree, a[0], bytes, None))
            }
            _ => files.seek(&k.tree, a[0], a[1].cast_signed(), a[2]),
        };
        if answer == Err(Errno::HOST) {
            // The usual way asks for it again, and waits.
            k.tree.asked.borrow_mut().take();
            return None;
        }
        let wakes = std::mem::take(&mut files.wakes);
        processes::looked(process);
        if !wakes.is_empty() || k.tree.watches.any_wakes() {
            k.wake(&wakes);
        }
        Some(answer)
    })
}
