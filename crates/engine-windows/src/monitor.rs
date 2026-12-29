//! Reads the packets that go through the cards of the computer, with what Windows has for it (Packet
//! Monitor, since Windows Server 2022 and Windows 11).
//!
//! Unlike [`crate::Capture`], it is below the firewall: it sees what comes too. What does not leave
//! the computer goes through no card, and is not seen.

use std::ffi::{CStr, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Mutex, PoisonError};
use std::thread::JoinHandle;

use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};

use crate::types::Error;
use crate::win::{last_error, wide};

type Handle = *mut c_void;

/// How the packets are to be given.
#[repr(C)]
struct Asked {
    context: *const c_void,
    happens: Option<unsafe extern "system" fn(*mut c_void, *const c_void, i32)>,
    comes: Option<unsafe extern "system" fn(*mut c_void, *const Given)>,
    /// How many times 256 KiB there are for those that wait. At most 10.
    room: u16,
    /// The most bytes of each packet. At most 9000.
    most: u16,
}

/// A packet, with what is known of it.
#[repr(C)]
struct Given {
    data: *const u8,
    size: u32,
    about: u32,
    packet: u32,
    length: u32,
    not_written: u32,
    not_read: u32,
}

/// The start of what is known of a packet, which is all that is used.
#[repr(C)]
#[derive(Clone, Copy)]
struct About {
    group: u64,
    count: u16,
    appearance: u16,
    direction: u16,
    kind: u16,
}

/// The functions of the library, that older systems do not have.
struct Library {
    module: HMODULE,
    initialize: unsafe extern "system" fn(u32, *const c_void, *mut Handle) -> i32,
    uninitialize: unsafe extern "system" fn(Handle),
    sources: unsafe extern "system" fn(Handle, i32, u8, usize, *mut usize, *mut c_void) -> i32,
    session: unsafe extern "system" fn(Handle, *const u16, *mut Handle) -> i32,
    close_session: unsafe extern "system" fn(Handle),
    add: unsafe extern "system" fn(Handle, *const c_void) -> i32,
    stream: unsafe extern "system" fn(Handle, *const Asked, *mut Handle) -> i32,
    close_stream: unsafe extern "system" fn(Handle),
    attach: unsafe extern "system" fn(Handle, Handle) -> i32,
    activate: unsafe extern "system" fn(Handle, u8) -> i32,
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: loaded once in `load`, and nothing of it is used after this.
        unsafe { FreeLibrary(self.module) };
    }
}

impl Library {
    #[expect(
        clippy::missing_transmute_annotations,
        reason = "each field says what its function is"
    )]
    fn load() -> Result<Self, Error> {
        let name = wide("pktmonapi.dll");
        // SAFETY: the name ends in zero, and only the folder of the system is looked at.
        let module =
            unsafe { LoadLibraryExW(name.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(last_error("LoadLibraryExW(pktmonapi.dll)"));
        }
        let find = |name: &CStr| {
            // SAFETY: a library that is loaded, and a name that ends in zero.
            let found = unsafe { GetProcAddress(module, name.as_ptr().cast()) };
            found.ok_or_else(|| last_error(name.to_string_lossy()))
        };
        let all = || {
            // SAFETY: each one has the arguments that its documentation says.
            unsafe {
                Ok(Self {
                    module,
                    initialize: std::mem::transmute(find(c"PacketMonitorInitialize")?),
                    uninitialize: std::mem::transmute(find(c"PacketMonitorUninitialize")?),
                    sources: std::mem::transmute(find(c"PacketMonitorEnumDataSources")?),
                    session: std::mem::transmute(find(c"PacketMonitorCreateLiveSession")?),
                    close_session: std::mem::transmute(find(c"PacketMonitorCloseSessionHandle")?),
                    add: std::mem::transmute(find(c"PacketMonitorAddSingleDataSourceToSession")?),
                    stream: std::mem::transmute(find(c"PacketMonitorCreateRealtimeStream")?),
                    close_stream: std::mem::transmute(find(c"PacketMonitorCloseRealtimeStream")?),
                    attach: std::mem::transmute(find(c"PacketMonitorAttachOutputToSession")?),
                    activate: std::mem::transmute(find(c"PacketMonitorSetSessionActive")?),
                })
            }
        };
        let found: Result<Self, Error> = all();
        if found.is_err() {
            // SAFETY: loaded above, and nothing of it was kept.
            unsafe { FreeLibrary(module) };
        }
        found
    }
}

/// The most packets that wait for somebody to look at them.
const WAITING: usize = 100_000;

struct Reader {
    /// To the thread that looks at them: who gives them does not wait.
    told: Mutex<(SyncSender<Box<[u8]>>, Seen)>,
    lost: AtomicU32,
    /// Those for which there was no room here.
    late: AtomicU32,
}

/// The last packets. Each one is told by every card that it goes through.
struct Seen {
    all: [u64; 1024],
    next: usize,
}

impl Seen {
    fn is_new(&mut self, group: u64) -> bool {
        if self.all.contains(&group) {
            return false;
        }
        self.all[self.next] = group;
        self.next = (self.next + 1) % self.all.len();
        true
    }
}

/// Packets that are being listened to, until dropped.
pub struct Monitor {
    library: Library,
    handle: Handle,
    session: Handle,
    stream: Handle,
    /// Nothing once it is ending.
    reader: Option<Box<Reader>>,
    looks: Option<JoinHandle<()>>,
}

fn check(call: &str, code: i32) -> Result<(), Error> {
    if code >= 0 {
        return Ok(());
    }
    Err(Error::Windows {
        call: call.into(),
        source: std::io::Error::from_raw_os_error(code),
    })
}

impl Monitor {
    /// Starts to listen to all cards. `told` gets each packet from its IP header on, in another
    /// thread. Needs administrator rights.
    pub fn start(mut told: impl FnMut(&[u8]) + Send + 'static) -> Result<Self, Error> {
        let seen = Seen {
            all: [u64::MAX; 1024],
            next: 0,
        };
        let library = Library::load()?;
        let (to, from) = sync_channel::<Box<[u8]>>(WAITING);
        let looks = std::thread::Builder::new()
            .name("packets".into())
            .spawn(move || from.iter().for_each(|packet| told(&packet)))?;
        let mut all = Self {
            library,
            handle: null_mut(),
            session: null_mut(),
            stream: null_mut(),
            reader: Some(Box::new(Reader {
                told: Mutex::new((to, seen)),
                lost: AtomicU32::new(0),
                late: AtomicU32::new(0),
            })),
            looks: Some(looks),
        };
        const VERSION: u32 = 0x10000;
        // SAFETY: gets a handle.
        let code = unsafe { (all.library.initialize)(VERSION, null(), &mut all.handle) };
        check("PacketMonitorInitialize", code)?;
        let name = wide(format!("silobox-{}", std::process::id()));
        // SAFETY: a handle that is open, and a name that ends in zero.
        let code = unsafe { (all.library.session)(all.handle, name.as_ptr(), &mut all.session) };
        check("PacketMonitorCreateLiveSession", code)?;
        all.add_cards()?;
        let asked = Asked {
            context: all
                .reader
                .as_deref()
                .map_or(null(), |r| (&raw const *r).cast()),
            happens: Some(happens),
            comes: Some(comes),
            room: 10,
            most: 9000,
        };
        // SAFETY: what it is asked with lives for the call, and the reader for longer than the stream.
        let code = unsafe { (all.library.stream)(all.handle, &asked, &mut all.stream) };
        check("PacketMonitorCreateRealtimeStream", code)?;
        // SAFETY: both are open.
        let code = unsafe { (all.library.attach)(all.session, all.stream) };
        check("PacketMonitorAttachOutputToSession", code)?;
        // SAFETY: as above.
        let code = unsafe { (all.library.activate)(all.session, 1) };
        check("PacketMonitorSetSessionActive", code)?;
        Ok(all)
    }

    fn add_cards(&self) -> Result<(), Error> {
        const CARDS: i32 = 1;
        let mut room = vec![0_u64; 1 << 13];
        let mut size = 0;
        for _ in 0..4 {
            // SAFETY: there is so much room, and aligned.
            let code = unsafe {
                let to = room.as_mut_ptr().cast();
                (self.library.sources)(self.handle, CARDS, 0, room.len() * 8, &mut size, to)
            };
            if size <= room.len() * 8 {
                check("PacketMonitorEnumDataSources", code)?;
                break;
            }
            room = vec![0; size / 8 + 1024];
        }
        // How many there are, and where each one is, in the same room.
        let count = room[0] as u32 as usize;
        let mut added = Err(Error::Windows {
            call: "PacketMonitorEnumDataSources".into(),
            source: std::io::Error::other("there are no cards"),
        });
        for &card in room[1..].iter().take(count).filter(|card| **card != 0) {
            // SAFETY: a session that is open, and what Windows itself has said of a card.
            let code = unsafe { (self.library.add)(self.session, card as *const c_void) };
            let done = check("PacketMonitorAddSingleDataSourceToSession", code);
            // One that cannot be is not to leave the others out.
            if added.is_err() {
                added = done;
            }
        }
        added
    }

    /// Ends. Says how many packets were lost.
    pub fn finish(mut self) -> u32 {
        self.end()
    }

    fn end(&mut self) -> u32 {
        // SAFETY: each one was opened here, and the reader goes after them.
        unsafe {
            if !self.session.is_null() {
                (self.library.activate)(self.session, 0);
                (self.library.close_session)(self.session);
            }
            if !self.stream.is_null() {
                (self.library.close_stream)(self.stream);
            }
            if !self.handle.is_null() {
                (self.library.uninitialize)(self.handle);
            }
        }
        self.session = null_mut();
        self.stream = null_mut();
        self.handle = null_mut();
        // Nobody gives any more, so the other thread ends once it has looked at those that wait.
        let lost = self.reader.take().map_or(0, |reader| {
            let (lost, late) = (&reader.lost, &reader.late);
            lost.load(Ordering::Relaxed)
                .saturating_add(late.load(Ordering::Relaxed))
        });
        if let Some(looks) = self.looks.take() {
            let _ = looks.join();
        }
        lost
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.end();
    }
}

/// What happens to the stream itself. What is lost comes with the packets.
unsafe extern "system" fn happens(_: *mut c_void, _: *const c_void, _: i32) {}

unsafe extern "system" fn comes(context: *mut c_void, given: *const Given) {
    // SAFETY: Windows gives a whole packet, with what it was started with, which outlives the stream.
    let (reader, given) = unsafe { (&*context.cast::<Reader>(), &*given) };
    // SAFETY: there are so many bytes.
    let data = unsafe { std::slice::from_raw_parts(given.data, given.size as usize) };
    // Both count from the start.
    let lost = given.not_written.saturating_add(given.not_read);
    // Going through Windows is not possible.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        reader.lost.fetch_max(lost, Ordering::Relaxed);
        let Some(about) = data
            .get(given.about as usize..)
            .filter(|rest| rest.len() >= size_of::<About>())
        else {
            return;
        };
        // SAFETY: there are enough bytes, and any of them are good for plain numbers.
        let about = unsafe { about.as_ptr().cast::<About>().read_unaligned() };
        let from = given.packet as usize;
        let packet = from
            .checked_add(given.length as usize)
            .and_then(|end| data.get(from..end.min(data.len())));
        let Some(packet) = packet.and_then(|packet| of_internet(about.kind, packet)) else {
            return;
        };
        let mut told = reader.told.lock().unwrap_or_else(PoisonError::into_inner);
        if told.1.is_new(about.group) && told.0.try_send(packet.into()).is_err() {
            reader.late.fetch_add(1, Ordering::Relaxed);
        }
    }));
}

/// A packet from its IP header on, if it is one of those.
fn of_internet(kind: u16, packet: &[u8]) -> Option<&[u8]> {
    const ETHERNET: u16 = 1;
    const WIFI: u16 = 2;
    const PLAIN: u16 = 3;
    let mut at = match kind {
        ETHERNET => 12,
        WIFI => {
            let first = *packet.first()?;
            // Only those with data, and which are not empty.
            if first & 0x0c != 0x08 || first & 0x40 != 0 {
                return None;
            }
            let second = *packet.get(1)?;
            let mut long = 24;
            // From one station to another through two others.
            long += if second & 3 == 3 { 6 } else { 0 };
            long += if first & 0x80 != 0 { 2 } else { 0 };
            long += if first & 0x80 != 0 && second & 0x80 != 0 {
                4
            } else {
                0
            };
            // The six bytes that say that a type comes next.
            long + 6
        }
        PLAIN => return Some(packet),
        _ => return None,
    };
    let mut what = packet.get(at..at + 2)?;
    // Of virtual networks, maybe one within another.
    while matches!(what, [0x81, 0] | [0x88, 0xa8]) {
        at += 4;
        what = packet.get(at..at + 2)?;
    }
    matches!(what, [8, 0] | [0x86, 0xdd]).then(|| &packet[at + 2..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_goes_in_a_frame_is_found() {
        let mut frame = vec![0; 12];
        frame.extend([8, 0, 0x45, 1]);
        assert_eq!(of_internet(1, &frame), Some(&[0x45, 1][..]));
        // In a virtual network.
        frame.splice(12..12, [0x81, 0, 0, 5]);
        assert_eq!(of_internet(1, &frame), Some(&[0x45, 1][..]));
        // ARP, and one that is cut.
        frame[17] = 6;
        assert_eq!(of_internet(1, &frame), None);
        assert_eq!(of_internet(1, &frame[..13]), None);

        let mut radio = vec![0x88, 1];
        radio.resize(26, 0);
        radio.extend([0xaa, 0xaa, 3, 0, 0, 0, 0x86, 0xdd, 0x60]);
        assert_eq!(of_internet(2, &radio), Some(&[0x60][..]));
        assert_eq!(of_internet(9, &radio), None);
    }

    #[test]
    fn each_packet_is_told_once() {
        let mut seen = Seen {
            all: [u64::MAX; 1024],
            next: 0,
        };
        assert!(seen.is_new(1) && !seen.is_new(1) && seen.is_new(2));
        assert!((10..1034).all(|n| seen.is_new(n)) && seen.is_new(1));
    }
}
