//! Waits for several files at once, and tells each time that one of them changes.

use std::os::fd::RawFd;

/// What has changed.
pub struct Event {
    /// The number of the file for whoever asked.
    pub id: usize,
    pub reads: bool,
    pub writes: bool,
}

/// The most that are told at once.
const MOST: usize = 64;

/// What waits.
pub struct Queue(RawFd);

#[cfg(target_os = "macos")]
impl Queue {
    pub fn new() -> Self {
        // SAFETY: takes nothing.
        Self(unsafe { libc::kqueue() })
    }

    /// Tells what happens with a file from now on. `writes` if also when there is room.
    pub fn listen(&self, file: RawFd, writes: bool, id: usize) {
        let both = [libc::EVFILT_READ, libc::EVFILT_WRITE];
        for filter in both.into_iter().take(if writes { 2 } else { 1 }) {
            let change = libc::kevent {
                ident: file as usize,
                filter,
                flags: libc::EV_ADD | libc::EV_CLEAR,
                fflags: 0,
                data: 0,
                udata: id as *mut _,
            };
            let none = std::ptr::null_mut();
            // SAFETY: there is one change, and nothing to be told.
            unsafe { libc::kevent(self.0, &change, 1, none, 0, std::ptr::null()) };
        }
    }

    /// Waits for something to happen.
    pub fn wait(&self) -> Vec<Event> {
        // SAFETY: zeros are right for structures of numbers, and there is room for as many as it
        // says.
        let (events, found) = unsafe {
            let mut events: [libc::kevent; MOST] = std::mem::zeroed();
            let (none, to) = (std::ptr::null(), events.as_mut_ptr());
            let found = libc::kevent(self.0, none, 0, to, MOST as i32, std::ptr::null());
            (events, found)
        };
        let found = events[..usize::try_from(found).unwrap_or(0)].iter();
        found
            .map(|e| Event {
                id: e.udata as usize,
                // At the end both have something to say.
                reads: e.filter == libc::EVFILT_READ || e.flags & libc::EV_EOF != 0,
                writes: e.filter == libc::EVFILT_WRITE,
            })
            .collect()
    }
}

#[cfg(not(target_os = "macos"))]
impl Queue {
    pub fn new() -> Self {
        // SAFETY: takes no pointers.
        Self(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })
    }

    /// Tells what happens with a file from now on. `writes` if also when there is room.
    pub fn listen(&self, file: RawFd, writes: bool, id: usize) {
        let writes = if writes { libc::EPOLLOUT } else { 0 };
        let what = libc::EPOLLIN | libc::EPOLLRDHUP | libc::EPOLLET | writes;
        let mut event = libc::epoll_event {
            events: what.cast_unsigned(),
            u64: id as u64,
        };
        // SAFETY: Linux copies it.
        unsafe { libc::epoll_ctl(self.0, libc::EPOLL_CTL_ADD, file, &mut event) };
    }

    /// Waits for something to happen.
    pub fn wait(&self) -> Vec<Event> {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; MOST];
        // SAFETY: there is room for as many as it says.
        let found = unsafe { libc::epoll_wait(self.0, events.as_mut_ptr(), MOST as i32, -1) };
        let found = events[..usize::try_from(found).unwrap_or(0)].iter();
        found
            .map(|e| {
                let has = |what: i32| e.events.cast_signed() & what != 0;
                let ends = libc::EPOLLHUP | libc::EPOLLERR;
                Event {
                    id: e.u64 as usize,
                    reads: has(libc::EPOLLIN | libc::EPOLLRDHUP | ends),
                    writes: has(libc::EPOLLOUT | ends),
                }
            })
            .collect()
    }
}
