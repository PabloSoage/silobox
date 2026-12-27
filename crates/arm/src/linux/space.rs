//! The memory of the program: the first 4 GB of the process, at the same addresses.
//!
//! The kernel does not know that the program cannot see the rest, so where things go is chosen here.

use core::cell::UnsafeCell;

use linux_raw_sys::errno::{EEXIST, EINVAL, ENOMEM};
use linux_raw_sys::general::*;

use crate::raw::{Lock, ask};
use crate::run::forget;

/// The size of a page: the one that programs of 32 bits expect.
pub const PAGE: u32 = 4096;
const PAGES: usize = 1 << 20;
/// Where things that have no place go from, downwards.
const TOP: u32 = 0xf700_0000;
/// The lowest one.
const BOTTOM: u32 = 0x1_0000;
/// Nothing goes from here on: there is what the kernel gives to programs.
pub const END: u32 = 0xffff_0000;

struct Space {
    /// Which pages are used.
    used: [u32; PAGES / 32],
    /// There is nothing free from this page to the top.
    high: u32,
    /// Where the heap starts and ends.
    heap: u32,
    heap_end: u32,
}

struct Shared(UnsafeCell<Space>);

// SAFETY: it is only used with the lock.
unsafe impl Sync for Shared {}

static LOCK: Lock = Lock::new();
static SPACE: Shared = Shared(UnsafeCell::new(Space {
    used: [0; PAGES / 32],
    high: TOP / PAGE,
    heap: 0,
    heap_end: 0,
}));

type Result = core::result::Result<u32, i32>;

/// Does something with the lock.
fn with<T>(what: impl FnOnce(&mut Space) -> T) -> T {
    let _lock = LOCK.take();
    // SAFETY: nobody else has the lock.
    what(unsafe { &mut *SPACE.0.get() })
}

/// While something is done that would copy the lock.
pub fn hold() -> crate::raw::Held<'static> {
    LOCK.take()
}

fn call(number: u32, a: [u64; 6]) -> core::result::Result<u64, i32> {
    // SAFETY: who calls this only gives memory of the program.
    let out = unsafe { ask(number, a) };
    if (-4095..0).contains(&out) {
        Err(-out as i32)
    } else {
        Ok(out.cast_unsigned())
    }
}

/// How many pages some bytes take, if they fit.
fn pages(size: u32) -> Option<u32> {
    (size > 0 && size <= END).then(|| size.div_ceil(PAGE))
}

impl Space {
    fn mark(&mut self, first: u32, count: u32, used: bool) {
        for page in first..first + count {
            let (word, bit) = (page as usize / 32, 1 << (page % 32));
            if used {
                self.used[word] |= bit;
            } else {
                self.used[word] &= !bit;
            }
        }
        if !used {
            self.high = self.high.max((first + count).min(TOP / PAGE));
        }
    }

    fn is_free(&self, first: u32, count: u32) -> bool {
        (first..first + count).all(|p| self.used[p as usize / 32] >> (p % 32) & 1 == 0)
    }

    /// The highest place where so many pages fit, below one.
    fn find(&mut self, count: u32, below: u32) -> Option<u32> {
        let mut end = self.high.min(below);
        let mut at = end;
        let mut is_first = below >= self.high;
        while end >= BOTTOM / PAGE + count {
            if at == end - count {
                return Some(at);
            }
            let page = at - 1;
            let word = self.used[page as usize / 32];
            if word == u32::MAX {
                at = page & !31;
                end = at;
            } else if word >> (page % 32) & 1 != 0 {
                at = page;
                end = page;
            } else {
                if is_first {
                    // The first free one from the top.
                    self.high = at;
                    is_first = false;
                }
                at = page;
            }
        }
        None
    }

    /// Puts something new in a place that is free, or in another one if somebody else has it.
    fn put(&mut self, count: u32, mut a: [u64; 6]) -> Result {
        let mut below = u32::MAX;
        loop {
            let first = self.find(count, below).ok_or(ENOMEM as i32)?;
            let at = u64::from(first * PAGE);
            a[0] = at;
            a[3] |= u64::from(MAP_FIXED_NOREPLACE);
            match call(__NR_mmap, a) {
                Ok(there) if there == at => {
                    self.mark(first, count, true);
                    return Ok(first * PAGE);
                }
                // A kernel that does not know about that takes it as a hint.
                Ok(other) => drop(call(__NR_munmap, [other, a[1], 0, 0, 0, 0])),
                Err(error) if error == EEXIST as i32 => {}
                Err(error) => return Err(error),
            }
            below = first + count - 1;
        }
    }
}

/// The program never runs its own code, so nothing needs to let it.
fn without_code(protection: u32) -> u64 {
    (protection & !PROT_EXEC).into()
}

/// New memory, or that of a file from a byte on.
pub fn map(at: u32, size: u32, protection: u32, flags: u32, file: u32, from: u64) -> Result {
    let count = pages(size).ok_or(if size == 0 { EINVAL } else { ENOMEM } as i32)?;
    let strange = MAP_GROWSDOWN | MAP_FIXED_NOREPLACE | MAP_FIXED;
    let file = u64::from(file.cast_signed().cast_unsigned());
    let mut a = [
        at.into(),
        (count * PAGE).into(),
        without_code(protection),
        (flags & !strange).into(),
        file,
        from,
    ];
    if flags & MAP_ANONYMOUS == 0 {
        // The end of a file has to be told.
        a[1] = size.into();
    }
    let first = at / PAGE;
    let fits = first >= 1
        && first
            .checked_add(count)
            .is_some_and(|end| end <= END / PAGE);
    if flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0 {
        if !at.is_multiple_of(PAGE) {
            return Err(EINVAL as i32);
        }
        if !fits {
            return Err(ENOMEM as i32);
        }
        return with(|space| {
            if flags & MAP_FIXED_NOREPLACE != 0 && !space.is_free(first, count) {
                return Err(EEXIST as i32);
            }
            let is_free = space.is_free(first, count);
            a[3] |= u64::from(if is_free {
                MAP_FIXED_NOREPLACE
            } else {
                MAP_FIXED
            });
            let there = call(__NR_mmap, a)?;
            if there != u64::from(at) {
                let _ = call(__NR_munmap, [there, a[1], 0, 0, 0, 0]);
                return Err(EEXIST as i32);
            }
            space.mark(first, count, true);
            forget(at, count * PAGE);
            Ok(at)
        });
    }
    with(|space| {
        if at != 0 && fits && space.is_free(first, count) {
            let mut near = a;
            near[0] = (first * PAGE).into();
            near[3] |= u64::from(MAP_FIXED_NOREPLACE);
            match call(__NR_mmap, near) {
                Ok(there) if there == near[0] => {
                    space.mark(first, count, true);
                    return Ok(first * PAGE);
                }
                Ok(there) => drop(call(__NR_munmap, [there, a[1], 0, 0, 0, 0])),
                Err(_) => {}
            }
        }
        space.put(count, a)
    })
}

/// Takes memory away.
pub fn unmap(at: u32, size: u32) -> Result {
    let count = pages(size).ok_or(EINVAL as i32)?;
    let first = at / PAGE;
    if !at.is_multiple_of(PAGE) || first + count > END / PAGE {
        return Err(EINVAL as i32);
    }
    with(|space| {
        // What is not of the program stays, as it does not know that it is there.
        let mut page = first;
        while page < first + count {
            let end = (page..first + count)
                .find(|&p| space.is_free(p, 1))
                .unwrap_or(first + count);
            if end > page {
                let size = u64::from((end - page) * PAGE);
                call(__NR_munmap, [(page * PAGE).into(), size, 0, 0, 0, 0])?;
                forget(page * PAGE, (end - page) * PAGE);
                space.mark(page, end - page, false);
            }
            page = end + 1;
        }
        Ok(0)
    })
}

/// Changes what can be done with memory.
pub fn protect(at: u32, size: u32, protection: u32) -> Result {
    let a = [at.into(), size.into(), without_code(protection), 0, 0, 0];
    call(__NR_mprotect, a).map(|_| 0)
}

/// Makes it larger or smaller, or moves it.
pub fn remap(at: u32, old: u32, new: u32, flags: u32, to: u32) -> Result {
    let count = pages(new).ok_or(EINVAL as i32)?;
    let old_count = old.div_ceil(PAGE);
    let first = at / PAGE;
    if !at.is_multiple_of(PAGE) || first + old_count.max(1) > END / PAGE {
        return Err(EINVAL as i32);
    }
    let size = u64::from(count * PAGE);
    let old_size = u64::from(old_count * PAGE);
    with(|space| {
        let moves = |space: &mut Space, to: u32, flags: u32| {
            let flags = flags | MREMAP_MAYMOVE | MREMAP_FIXED;
            let a = [at.into(), old_size, size, flags.into(), to.into(), 0];
            call(__NR_mremap, a)?;
            if flags & MREMAP_DONTUNMAP == 0 {
                space.mark(first, old_count, false);
            }
            space.mark(to / PAGE, count, true);
            forget(at, old_count * PAGE);
            forget(to, count * PAGE);
            Ok(to)
        };
        if flags & MREMAP_FIXED != 0 {
            if !to.is_multiple_of(PAGE) || to / PAGE + count > END / PAGE {
                return Err(EINVAL as i32);
            }
            return moves(space, to, flags);
        }
        let grows = count.saturating_sub(old_count);
        let stays = old_count > 0
            && flags & MREMAP_DONTUNMAP == 0
            && first + count <= END / PAGE
            && space.is_free(first + old_count, grows);
        if stays && call(__NR_mremap, [at.into(), old_size, size, 0, 0, 0]).is_ok() {
            if count < old_count {
                forget(at + count * PAGE, (old_count - count) * PAGE);
                space.mark(first + count, old_count - count, false);
            }
            space.mark(first, count, true);
            return Ok(at);
        }
        if flags & MREMAP_MAYMOVE == 0 {
            return Err(ENOMEM as i32);
        }
        // Its place is taken first, for nobody else to have it.
        let how = u64::from(MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE);
        let to = space.put(count, [0, size, 0, how, u64::MAX, 0])?;
        moves(space, to, flags).inspect_err(|_| {
            let _ = call(__NR_munmap, [to.into(), size, 0, 0, 0, 0]);
            space.mark(to / PAGE, count, false);
        })
    })
}

/// Says where the heap starts, which is where the program ends.
pub fn start_heap(at: u32) {
    with(|space| {
        space.heap = at.next_multiple_of(PAGE);
        space.heap_end = space.heap;
    });
}

/// Moves the end of the heap, if it can. Says where it is.
pub fn heap(to: u32) -> u32 {
    with(|space| {
        if to < space.heap {
            return space.heap_end;
        }
        let page = |at: u32| at.div_ceil(PAGE);
        let (old, new) = (page(space.heap_end), page(to));
        if new > old {
            if new > END / PAGE || !space.is_free(old, new - old) {
                return space.heap_end;
            }
            let size = u64::from((new - old) * PAGE);
            let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE;
            let how = u64::from(PROT_READ | PROT_WRITE);
            let at = u64::from(old * PAGE);
            match call(__NR_mmap, [at, size, how, flags.into(), u64::MAX, 0]) {
                Ok(there) if there == at => space.mark(old, new - old, true),
                Ok(there) => {
                    let _ = call(__NR_munmap, [there, size, 0, 0, 0, 0]);
                    return space.heap_end;
                }
                Err(_) => return space.heap_end,
            }
        } else if new < old {
            let size = u64::from((old - new) * PAGE);
            let _ = call(__NR_munmap, [(new * PAGE).into(), size, 0, 0, 0, 0]);
            forget(new * PAGE, (old - new) * PAGE);
            space.mark(new, old - new, false);
        }
        space.heap_end = to;
        to
    })
}

/// Shares memory of System V, that has so many bytes.
pub fn attach(id: u32, at: u32, size: u32, flags: u32) -> Result {
    let count = pages(size).ok_or(EINVAL as i32)?;
    with(|space| {
        let first = match at {
            0 => space.find(count, u32::MAX).ok_or(ENOMEM as i32)?,
            at => at / PAGE,
        };
        if first + count > END / PAGE {
            return Err(EINVAL as i32);
        }
        let place = first * PAGE;
        call(__NR_shmat, [id.into(), place.into(), flags.into(), 0, 0, 0])?;
        space.mark(first, count, true);
        forget(place, count * PAGE);
        Ok(place)
    })
}

/// The opposite.
pub fn detach(at: u32) -> Result {
    with(|space| {
        call(__NR_shmdt, [at.into(), 0, 0, 0, 0, 0])?;
        // How large it was is only known by the kernel: what is no longer there.
        let mut page = at / PAGE;
        while page < END / PAGE && !space.is_free(page, 1) {
            let mut seen = 0_u8;
            let place = u64::from(page * PAGE);
            let there = [place, PAGE.into(), (&raw mut seen) as u64, 0, 0, 0];
            if call(__NR_mincore, there).is_ok() {
                break;
            }
            forget(page * PAGE, PAGE);
            space.mark(page, 1, false);
            page += 1;
        }
        Ok(0)
    })
}
