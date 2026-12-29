//! The half of the supervisor that has the rights of the user. It starts the processes of the
//! container, opens for them the files of its folders, and takes its input and output where they
//! go.
//!
//! It never sees the memory of the container, where a program could have left anything. All that
//! comes from there are the questions of the [other half](crate::inner), and each is checked as
//! if a program had written it.

#![cfg_attr(
    unix,
    allow(clippy::unnecessary_cast, reason = "handles are pointers in Windows")
)]

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use silobox_common::{MORE, UsbWay};
use silobox_profile::Profile;

use crate::audit::Book;
use crate::codes::Spot;
use crate::disk::{self, SEPARATOR};
use crate::errno::Errno;
use crate::jail::{Cell, Jail, Prisoner};
use crate::net::to_windows;
use crate::outside::{Held, echo, hold_place, name_servers};
use crate::pack::{self, codes_of};
use crate::serial;
use crate::shared::{self, SLOTS};
use crate::wire::{
    self, Command, Echoed, HANDLE, Order, Raw, Reply, Save, Section, Start, Step, Want,
};
use crate::{
    Folder, Near, ProcessInfo, Program, Streams, Usage, UsbDevice, WORKER, again, gpu, limits,
    memory, thread,
};

fn hold<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Puts threads to carry them. Returns the ends that the other half has got, and the threads
/// that carry the output.
fn carry(streams: Streams, inner: &Prisoner) -> std::io::Result<([usize; 3], Vec<JoinHandle<()>>)> {
    let mut given = [0; 3];
    if let Some(mut from) = streams.input {
        let (end, mut to) = wire::pipe()?;
        given[0] = wire::give(inner.handle(), &end)?;
        // Not waited for: it may be reading for ever.
        std::thread::spawn(move || copy(&mut from, &mut to));
    }
    let mut threads = Vec::new();
    for (mut to, given) in [streams.output, streams.errors]
        .into_iter()
        .zip(&mut given[1..])
    {
        let (mut from, end) = wire::pipe()?;
        *given = wire::give(inner.handle(), &end)?;
        threads.push(std::thread::spawn(move || copy(&mut from, &mut to)));
    }
    Ok((given, threads))
}

/// What the other half answers to an order. The lists of programs may be long, but it is not to be
/// trusted with all the memory of the computer.
fn receive(from: &mut File) -> std::io::Result<Reply> {
    const LARGEST: usize = 64 << 20;
    wire::receive(from, LARGEST)
}

/// Copies until there is no more, or nobody wants it.
fn copy(from: &mut dyn Read, to: &mut dyn Write) {
    let mut buffer = vec![0; 256 << 10];
    while let Ok(size @ 1..) = from.read(&mut buffer) {
        if to
            .write_all(&buffer[..size])
            .and_then(|()| to.flush())
            .is_err()
        {
            return;
        }
    }
}

/// The files of a container, before it starts.
#[derive(Default)]
pub struct Setup {
    steps: Vec<Step>,
    layers: Vec<PathBuf>,
    /// Folders made only for this container.
    own: Vec<PathBuf>,
}

impl Setup {
    /// The files in a tar, over the ones there are.
    pub fn add_tar(&mut self, tar: impl Read) -> std::io::Result<()> {
        let folder = silobox_common::private_folder()?;
        let path = folder.join("files");
        self.own.push(folder);
        silobox_common::pack(tar, &path)?;
        self.add_changes(&path).map_err(std::io::Error::other)
    }

    /// The files in a pack, over the ones there are.
    pub fn add_layer(&mut self, path: &Path) -> Result<(), String> {
        // A damaged one is of no use, and that is all.
        let open = |known| {
            let all = codes_of(path, known).0.into_iter();
            all.filter_map(|c| pack::section(&c).ok()).collect()
        };
        let (codes, known) = (open(false), open(true));
        self.steps
            .push(Step::Layer(pack::section(path)?, codes, known));
        self.layers.push(path.to_owned());
        Ok(())
    }

    /// What this same container had changed when it ended, over all its layers.
    pub fn add_changes(&mut self, path: &Path) -> Result<(), String> {
        self.steps.push(Step::Changes(pack::section(path)?));
        Ok(())
    }

    /// What every container has: `/dev`, `/proc`, and who it is. `hosts` are more names, with
    /// their addresses.
    pub fn add_system(&mut self, name: &str, hosts: &[(String, String)]) -> Result<(), String> {
        self.steps.push(Step::System(
            name.to_owned(),
            hosts.to_vec(),
            name_servers(),
        ));
        Ok(())
    }

    fn sections(&self) -> impl Iterator<Item = HANDLE> {
        let all = self.steps.iter().flat_map(|step| match step {
            Step::Layer(layer, codes, known) => [&[*layer][..], codes, known].concat(),
            Step::Changes(layer) => vec![*layer],
            Step::System(..) => Vec::new(),
        });
        all.map(|(section, _): Section| section as HANDLE)
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        for path in &self.own {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

/// A folder or a file that the container may use.
struct Place {
    path: String,
    read_only: bool,
    is_file: bool,
}

/// Whether what follows the path of a folder stays in it, whatever Windows makes of it.
fn is_inside(rest: &str) -> bool {
    rest.split(SEPARATOR)
        .all(|part| !matches!(part, "" | "." | "..") && !part.contains(disk::NEVER))
}

struct Guard {
    /// The inner half.
    inner: Prisoner,
    jail: Jail,
    section: usize,
    children: Mutex<Vec<Option<Prisoner>>>,
    places: Vec<Place>,
    layers: Vec<PathBuf>,
    /// Where to leave the changes.
    save: Option<PathBuf>,
    /// Where to leave a copy of them.
    copy: Mutex<Option<PathBuf>>,
    /// The files with what is known of the code that are being written.
    known: Mutex<HashMap<usize, PathBuf>>,
    /// The layers whose code has been left for others.
    done: Mutex<HashSet<usize>>,
    /// Where other containers find this one. While it is held, they know that it is there.
    place: Option<(Ipv4Addr, Option<Held>)>,
    /// The devices of USB that it may use.
    usb: Mutex<Vec<UsbDevice>>,
    /// The serial ports, by their name in this computer.
    ports: Vec<String>,
    /// Whether the container has no network.
    alone: bool,
    /// Where to write what it does, if somebody wants it.
    book: Option<Arc<Book>>,
    /// No program has run yet. Until then the folders that are only to be read can be filled.
    fills: AtomicBool,
}

impl Guard {
    /// Whether the container may use this path. `inside` tells that it cannot be the folder.
    fn check(&self, path: &str, writes: bool, inside: bool) -> Result<(), Errno> {
        let mut error = Errno::ACCES;
        for place in &self.places {
            let is_it = match path.strip_prefix(&place.path) {
                Some("") => !inside,
                Some(rest) if !place.is_file => rest.strip_prefix(SEPARATOR).is_some_and(is_inside),
                _ => false,
            };
            if is_it && !(writes && place.read_only && !self.fills.load(Ordering::Relaxed)) {
                return Ok(());
            }
            if is_it {
                error = Errno::ROFS;
            }
        }
        Err(error)
    }

    fn give(&self, file: &impl Raw) -> Result<usize, Errno> {
        Ok(wire::give(self.inner.handle(), file)?)
    }

    /// Answers what comes through a line, until the other half ends.
    fn serve(self: &Arc<Self>, mut from: File, mut to: File) {
        let mut next = || {
            #[cfg(target_os = "linux")]
            wire::look(&from);
            wire::receive::<Want>(&mut from, wire::FROM_INNER)
        };
        while let Ok(want) = next() {
            macro_rules! answer {
                ($what:expr) => {
                    wire::send(&mut to, &$what)
                };
            }
            if let Some(book) = &self.book {
                book.wants(&want, |path, writes| {
                    self.check(path, writes, false).is_err()
                });
            }
            let sent = match want {
                Want::Line => answer!(self.line()),
                Want::Worker(slot) => answer!(self.start_worker(slot)),
                Want::Exceptions(slot) => {
                    let process = match hold(&self.children).get(slot) {
                        Some(Some(child)) => Ok(child.handle() as usize),
                        _ => Err(Errno::INVAL),
                    };
                    answer!(process.and_then(|p| crate::deep::watch(p as HANDLE)))
                }
                Want::List(path) => {
                    let list = self.check(&path, false, false);
                    answer!(list.and_then(|()| disk::list(&path)))
                }
                Want::Look(path) => {
                    let look = self.check(&path, false, false);
                    answer!(look.and_then(|()| disk::look(&path)))
                }
                Want::Make(path, what, owner) => {
                    let make = self.check(&path, true, true);
                    answer!(make.and_then(|()| disk::make(&path, &what, owner)))
                }
                Want::New(path, owner) => {
                    let make = self.check(&path, true, true);
                    let file = make.and_then(|()| disk::make_file(&path, owner));
                    answer!(file.and_then(|file| self.give(&file)))
                }
                Want::Remove(path, is_directory) => {
                    let remove = self.check(&path, true, true);
                    answer!(remove.and_then(|()| disk::remove(&path, is_directory)))
                }
                Want::Rename(old, new) => {
                    let both = self.check(&old, true, true);
                    let both = both.and_then(|()| self.check(&new, true, true));
                    answer!(both.and_then(|()| disk::rename(&old, &new)))
                }
                Want::Name(old, new) => {
                    let both = self.check(&old, true, true);
                    let both = both.and_then(|()| self.check(&new, true, true));
                    answer!(both.and_then(|()| disk::name(&old, &new)))
                }
                Want::Read(path) => answer!(self.open(&path, false, disk::to_read)),
                Want::Map(path) => answer!(self.open(&path, false, disk::to_run)),
                // Only files: with a directory it could be made to lead somewhere else.
                Want::Change(path) => answer!(self.open(&path, true, disk::to_change)),
                Want::ChangeOther(path, kind, owner, written) => {
                    let change = self.check(&path, true, false);
                    answer!(change.and_then(|()| disk::change_other(&path, kind, owner, written)))
                }
                Want::Note(path, extra) => {
                    let note = self.check(&path, true, false);
                    answer!(note.and_then(|()| disk::note(&path, &extra)))
                }
                Want::Watch(path) => return self.watch(&path, &mut to),
                #[cfg(target_os = "macos")]
                Want::Device(place, address) => answer!(self.device(&place, address)),
                #[cfg(windows)]
                Want::Usb(place, address, interface, which) => {
                    answer!(self.usb(&place, address, interface, which))
                }
                Want::Port(name) => answer!(self.port(&name)),
                Want::Echo(whom, hops, what) => answer!(self.echo(whom, hops, &what)),
                Want::Codes(layer, places, all) => answer!(self.codes(layer, places, all)),
                Want::Known(layer) => answer!(self.known(layer)),
                Want::KnownDone(layer, well) => {
                    self.known_done(layer, well);
                    answer!(Ok::<_, Errno>(()))
                }
                Want::Changes(what) => answer!(self.changes(what)),
                Want::ChangesDone(what) => answer!(self.changes_done(what)),
            };
            if sent.is_err() {
                return;
            }
        }
    }

    fn line(self: &Arc<Self>) -> Result<(usize, usize), Errno> {
        let (from, their_to) = wire::pipe()?;
        let (their_from, to) = wire::pipe()?;
        let ends = (self.give(&their_from)?, self.give(&their_to)?);
        let guard = self.clone();
        std::thread::spawn(move || guard.serve(from, to));
        Ok(ends)
    }

    fn start_worker(&self, slot: usize) -> Result<usize, Errno> {
        self.fills.store(false, Ordering::Relaxed);
        let mut all = hold(&self.children);
        let place = all.get_mut(slot).ok_or(Errno::INVAL)?;
        if place.as_ref().is_some_and(|c| c.status().is_none()) {
            return Err(Errno::BUSY);
        }
        let arguments = [WORKER, &self.section.to_string(), &slot.to_string()];
        let child = self.jail.start(&arguments).map_err(|error| {
            eprintln!("silobox: {error}");
            Errno::IO
        })?;
        let given = child.tell(|c| self.give(c))?;
        *place = Some(child);
        Ok(given)
    }

    fn open(
        &self,
        path: &str,
        writes: bool,
        open: fn(&str) -> Result<File, Errno>,
    ) -> Result<usize, Errno> {
        self.check(path, writes, false)?;
        self.give(&open(path)?)
    }

    /// Tells what changes under a folder, for as long as it is wanted.
    fn watch(&self, path: &str, to: &mut File) {
        // Of a file that is alone, the directory is not to be seen.
        let alone: Vec<_> = self.places.iter().filter(|p| p.is_file).collect();
        let alone: Vec<_> = alone
            .iter()
            .filter_map(|p| p.path.strip_prefix(path)?.strip_prefix(SEPARATOR))
            .collect();
        let whole = self.check(path, false, false).is_ok();
        if !whole && alone.is_empty() {
            return;
        }
        disk::watch(path, |mut paths| {
            let any = !paths.is_empty();
            if !whole {
                paths.retain(|p| alone.contains(&p.as_str()));
            }
            // If nobody is there any more, this process is about to end.
            if !any || !paths.is_empty() {
                let _ = wire::send(to, &paths);
            }
        });
    }

    /// Opens a serial port, if it is one of the container.
    fn port(&self, name: &str) -> Result<usize, Errno> {
        let is_usb = |d: &UsbDevice| {
            let mut ways = d.parts.iter().map(|p| &p.way);
            ways.any(|w| matches!(w, UsbWay::Serial(n) if n == name))
        };
        if !self.ports.iter().any(|p| p == name) && !hold(&self.usb).iter().any(is_usb) {
            return Err(Errno::ACCES);
        }
        self.give(&disk::open_port(name)?)
    }

    /// Has a device of USB used for the container, if it is one of its own.
    #[cfg(target_os = "macos")]
    fn device(&self, place: &str, address: u8) -> Result<(usize, usize), Errno> {
        let all = hold(&self.usb);
        let is_it = |d: &&UsbDevice| d.address == address && d.place() == place;
        let device = all.iter().find(is_it).ok_or(Errno::NODEV)?.clone();
        let (from, their_to) = wire::pipe()?;
        let (their_from, to) = wire::pipe()?;
        let ends = (self.give(&their_from)?, self.give(&their_to)?);
        std::thread::spawn(move || crate::devices::serve(device, from, to));
        Ok(ends)
    }

    /// Opens a device of USB, if it is one of the container.
    #[cfg(windows)]
    fn usb(&self, place: &str, address: u8, interface: u8, which: usize) -> Result<usize, Errno> {
        let path = {
            let all = hold(&self.usb);
            let device = all
                .iter()
                .find(|d| d.address == address && d.place() == place);
            let device = device.ok_or(Errno::NODEV)?;
            let part = device.part_of(interface).ok_or(Errno::NOENT)?;
            match &device.parts[part].way {
                UsbWay::Whole(path) => path.clone(),
                UsbWay::Reports(all) => all.get(which).ok_or(Errno::NOENT)?.path.clone(),
                _ => return Err(Errno::BUSY),
            }
        };
        self.give(&disk::open_device(&path)?)
    }

    fn echo(&self, to: Ipv4Addr, hops: u8, data: &[u8]) -> Result<Echoed, Errno> {
        /// IP_DEST_HOST_UNREACHABLE
        const NOBODY: u32 = 11_003;
        if self.alone {
            return Err(Errno::NETUNREACH);
        }
        if let Some((own, _)) = self.place
            && own.octets()[..3] == to.octets()[..3]
            && hold_place(to).is_some()
        {
            // Windows would answer for all of them. As in a wire, it takes a while to know.
            std::thread::sleep(Duration::from_secs(1));
            return Ok(Echoed {
                status: NOBODY,
                from: own.octets(),
                hops: 64,
            });
        }
        echo(to, hops, data)
    }

    fn codes(&self, layer: usize, places: Vec<Spot>, all: bool) -> Result<(), Errno> {
        // Once for each, when the container ends.
        if !hold(&self.done).insert(layer) {
            return Err(Errno::BUSY);
        }
        let path = self.layers.get(layer).ok_or(Errno::INVAL)?;
        let partial = pack::new_code(path, false);
        let done = again::make(path, places, &File::create(&partial)?);
        if let Err(error) = &done
            && std::env::var_os("SILOBOX_TIMINGS").is_some()
        {
            eprintln!("silobox: the changed code is not kept: {error}");
        }
        pack::keep_code(path, &partial, done.is_ok(), all);
        Ok(())
    }

    fn known(&self, layer: usize) -> Result<usize, Errno> {
        let path = self.layers.get(layer).ok_or(Errno::INVAL)?;
        let partial = pack::new_code(path, true);
        let given = self.give(&File::create(&partial)?)?;
        hold(&self.known).insert(layer, partial);
        Ok(given)
    }

    fn known_done(&self, layer: usize, well: bool) {
        if let Some(partial) = hold(&self.known).remove(&layer) {
            pack::keep_code(&self.layers[layer], &partial, well, true);
        }
    }

    /// Where to leave what is saved, and where to write it until it is whole.
    fn partial(&self, what: Save) -> Result<(PathBuf, PathBuf), Errno> {
        let path = match what {
            Save::Copy => hold(&self.copy).clone(),
            Save::All => self.save.clone(),
            Save::More => self.save.as_ref().map(|p| p.with_extension(MORE)),
        };
        let path = path.ok_or(Errno::INVAL)?;
        let mut partial = path.clone().into_os_string();
        partial.push(".new");
        Ok((path, partial.into()))
    }

    fn changes(&self, what: Save) -> Result<usize, Errno> {
        self.give(&File::create(self.partial(what)?.1)?)
    }

    fn changes_done(&self, what: Save) -> Result<(), Errno> {
        let (path, partial) = self.partial(what)?;
        if what != Save::Copy {
            // For what has a name to be whole even if the computer loses its power.
            File::options().write(true).open(&partial)?.sync_all()?;
        }
        if what == Save::All {
            // It was about the old one.
            let more = path.with_extension(MORE);
            if more.exists() {
                std::fs::remove_file(more)?;
            }
        }
        Ok(std::fs::rename(partial, path)?)
    }
}

/// The container that this process looks after.
struct Running {
    guard: Arc<Guard>,
    orders: Mutex<File>,
    job: usize,
    since: Instant,
}

static RUNNING: OnceLock<Running> = OnceLock::new();

fn running() -> Result<&'static Running, String> {
    RUNNING.get().ok_or("there is no container".into())
}

/// Gives an order. Returns where its answers come from.
fn order(order: Order) -> Result<File, String> {
    let running = running()?;
    let bad = |e: std::io::Error| format!("the container does not answer: {e}");
    let (from, to) = wire::pipe().map_err(bad)?;
    let answer = wire::give(running.guard.inner.handle(), &to).map_err(bad)?;
    let command = Command { order, answer };
    wire::send(&mut *hold(&running.orders), &command).map_err(bad)?;
    Ok(from)
}

/// The same, for what has no answer.
fn tell(order: Order) {
    if let Ok(running) = running() {
        let command = Command { order, answer: 0 };
        let _ = wire::send(&mut *hold(&running.orders), &command);
    }
}

/// Ends the container at once.
pub fn cut() {
    if let Ok(running) = running() {
        running.guard.inner.kill();
    }
}

/// A program that has been started in the container.
pub struct Started {
    /// Its number.
    pub number: u32,
    answers: Option<File>,
    /// Those that carry its output.
    carriers: Vec<JoinHandle<()>>,
}

impl Started {
    /// Waits for it to end and for all its output to be out.
    pub fn wait(mut self) -> i32 {
        let end = self.answers.as_mut().map(receive);
        for carrier in self.carriers {
            let _ = carrier.join();
        }
        match end {
            Some(Ok(Reply::Ended(code))) => code,
            _ => 128 + 9,
        }
    }

    /// What changes the size of its terminal, to be used from anywhere.
    pub fn resizer(&self) -> impl Fn((u16, u16)) + Send + use<> {
        let number = self.number;
        move |size| tell(Order::Resize(number, size))
    }
}

/// Starts another program in the container that this process runs.
pub fn exec(program: &Program, streams: Streams) -> Result<Started, String> {
    let bad = |e: std::io::Error| e.to_string();
    let read = |path: &PathBuf| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
    let tool = program.tool.as_ref().map(read).transpose()?;
    let (given, carriers) = carry(streams, &running()?.guard.inner).map_err(bad)?;
    let mut answers = order(Order::Exec(Box::new(program.clone()), given, tool))?;
    match receive(&mut answers) {
        Ok(Reply::Started(number)) => Ok(Started {
            number,
            answers: Some(answers),
            carriers,
        }),
        Ok(Reply::Failed(error)) => Err(error),
        _ => Err("the container has ended".into()),
    }
}

/// Asks the program of the container to end with a signal. Without a handler for it, Linux would
/// do nothing, and there would be nothing to wait for: it ends now.
pub fn stop(signal: u32) {
    tell(Order::Stop(signal));
}

/// Sends a signal to a program that was started from outside.
pub fn signal(number: u32, signal: u32) {
    tell(Order::Signal(number, signal));
}

/// Writes `/etc/hosts` again: the name of the container, and the ones that it has to know with
/// their addresses.
pub fn set_hosts(name: &str, more: &[(String, String)]) -> Result<(), String> {
    let mut answers = order(Order::Hosts(name.to_owned(), more.to_vec()))?;
    match receive(&mut answers) {
        Ok(Reply::Done) => Ok(()),
        Ok(Reply::Failed(error)) => Err(error),
        _ => Err("the container has ended".into()),
    }
}

/// The networks where the container is from now on, and the others that are in them.
pub fn set_networks(_: &[String], near: Option<&[Near]>) -> Result<(), String> {
    let mut answers = order(Order::Near(near.map(<[Near]>::to_vec)))?;
    match receive(&mut answers) {
        Ok(Reply::Done) => Ok(()),
        _ => Err("the container has ended".into()),
    }
}

/// The devices of USB that the container has from now on, and no others.
pub fn set_usb(all: Vec<UsbDevice>) -> Result<(), String> {
    hold(&running()?.guard.usb).clone_from(&all);
    tell(Order::Usb(all));
    Ok(())
}

/// Tells the container that another one is going to use its volumes. When this returns, all that
/// it has done is in the disk, and what it does from then on is there at once.
pub fn share_volumes() -> Result<(), String> {
    let mut answers = order(Order::Share)?;
    match receive(&mut answers) {
        Ok(Reply::Done) => Ok(()),
        _ => Err("the container has ended".into()),
    }
}

/// Stops all the programs of the container where they are, or lets them go on.
pub fn pause(paused: bool) -> Result<(), String> {
    let mut answers = order(Order::Pause(paused))?;
    match receive(&mut answers) {
        Ok(Reply::Done) => Ok(()),
        _ => Err("the container has ended".into()),
    }
}

/// Changes the size of the terminal of a program that was started from outside: its columns and
/// its rows.
pub fn resize(number: u32, size: (u16, u16)) {
    tell(Order::Resize(number, size));
}

/// The programs that run in the container.
pub fn processes() -> Result<Vec<ProcessInfo>, String> {
    let mut answers = order(Order::Processes)?;
    match receive(&mut answers) {
        Ok(Reply::Processes(all)) => Ok(all),
        _ => Err("the container has ended".into()),
    }
}

/// Writes a pack at `path` with what the container has changed until now in its files.
pub fn copy_changes(path: &Path) -> Result<(), String> {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _one = hold(&ONE_AT_A_TIME);
    *hold(&running()?.guard.copy) = Some(path.to_owned());
    let mut answers = order(Order::Copy)?;
    match receive(&mut answers) {
        Ok(Reply::Done) => Ok(()),
        Ok(Reply::Failed(error)) => Err(error),
        _ => Err("the container has ended".into()),
    }
}

/// Gives each packet that comes to the container or goes from it to `to`, from the header of the
/// network on and with its time, until it says that it is enough.
pub fn capture(mut to: impl FnMut(Duration, &[u8]) -> bool) {
    let Ok(from) = order(Order::Capture) else {
        return;
    };
    let mut from = std::io::BufReader::with_capacity(256 << 10, from);
    while let Ok(bytes) = wire::receive_bytes(&mut from, 1 << 20) {
        let Some((time, packet)) = bytes.split_first_chunk() else {
            return;
        };
        if !to(Duration::from_micros(u64::from_le_bytes(*time)), packet) {
            return;
        }
    }
}

/// Takes so many samples per second of what the programs of the container do, for that time, or until
/// somebody [says](end_profile) that it is enough, or it ends. Without a rate, tells what has been seen
/// since the start of one with [`Program::profile`].
pub fn profile(rate: Option<u32>, time: Option<Duration>) -> Result<Profile, String> {
    /// The most that is taken from the other half.
    const MOST: usize = 1 << 30;
    let lost = |_| "the container has ended".to_owned();
    let time = time.map(|t| t.as_micros() as u64);
    let mut from = order(Order::Profile(rate.unwrap_or(0), time))?;
    if let Reply::Failed(error) = receive(&mut from).map_err(lost)? {
        return Err(error);
    }
    let mut all = Vec::new();
    while all.len() < MOST {
        let piece = wire::receive_bytes(&mut from, 1 << 20).map_err(lost)?;
        if piece.is_empty() {
            break;
        }
        all.extend(piece);
    }
    Profile::read(&all)
}

/// Takes no more samples: [`profile`] tells what it has.
pub fn end_profile() {
    tell(Order::EndProfile);
}

/// What the container that this process runs has used.
pub fn usage() -> Usage {
    let Ok(running) = running() else {
        return Usage::default();
    };
    let mut usage = limits::used(running.job as HANDLE);
    usage.uptime = running.since.elapsed();
    let answer = order(Order::Used).map(|mut from| receive(&mut from));
    if let Ok(Ok(Reply::Used(size))) = answer {
        usage.memory += size;
    }
    usage
}

/// The folders of a program as Windows knows them.
fn places(folders: &mut [Folder]) -> Result<Vec<Place>, String> {
    let mut places = Vec::new();
    for folder in folders {
        let path = disk::real(&folder.path)?;
        let path = path.trim_end_matches(SEPARATOR).to_owned();
        folder.path = path.clone().into();
        // With another name that is the same for Windows, it would be known too late.
        folder.alone = folder.alone && disk::tells_case(&path);
        places.push(Place {
            is_file: std::fs::metadata(&folder.path).is_ok_and(|m| m.is_file()),
            read_only: folder.read_only,
            path,
        });
    }
    Ok(places)
}

/// Runs a program and the ones that it starts, and returns its exit code. `fill` puts the files.
/// `started` is called when it has started: from then on, [`exec`] and [`signal`] can be used.
/// Only once per process.
pub fn run(
    fill: impl FnOnce(&mut Setup) -> Result<(), String>,
    program: &Program,
    streams: Streams,
    started: impl FnOnce(&Started),
) -> Result<i32, String> {
    let bad = |e: std::io::Error| format!("the container cannot be started: {e}");
    thread::take_slots()?;
    if program.narrow {
        // The code of the layers is of another kind.
        memory::be_for_narrow();
    }
    let mut setup = Setup::default();
    fill(&mut setup)?;
    let handles = shared::Handles::new()?;
    let mut program = program.clone();
    if program.graphics {
        program.folders.extend(gpu::folders());
    }
    let places = places(&mut program.folders)?;
    disk::keep_to(places.iter().flat_map(|p| {
        // To know what changes in a file, the directory has to be looked at.
        let above = p.path.rsplit_once(SEPARATOR).filter(|_| p.is_file);
        [p.path.as_str()].into_iter().chain(above.map(|a| a.0))
    }))?;

    let mut all = handles.all();
    all.extend(setup.sections());
    let cell = Cell::new()?;
    let place = program.address.map(to_windows);
    let place = place.map(|a| (a, hold_place(a)));
    let job = limits::job(&program)?;
    let jail = cell.for_programs(job, all.clone(), program.graphics, program.narrow)?;

    // What the other half has from the start. The rest is given to it later.
    let (their_orders, mut orders) = wire::pipe().map_err(bad)?;
    let (from, their_to) = wire::pipe().map_err(bad)?;
    let (their_from, to) = wire::pipe().map_err(bad)?;
    let (mut errors, their_errors) = wire::pipe().map_err(bad)?;
    all.extend([&their_orders, &their_from, &their_to].map(Raw::raw));
    let own = cell.for_supervisor(limits::own_job()?, all, their_errors, program.alone)?;
    let number = (their_orders.raw() as usize).to_string();
    let inner = own.start(&[WORKER, crate::inner::NAME, &number])?;
    let line = (their_from.raw() as usize, their_to.raw() as usize);
    drop((own, their_orders));
    let errors = std::thread::spawn(move || copy(&mut errors, &mut std::io::stderr()));

    let (given, carriers) = carry(streams, &inner).map_err(bad)?;
    let (mut answers, their_answers) = wire::pipe().map_err(bad)?;
    let audit = program.extra.audit.as_deref();
    let book = audit.map(|path| Book::new(&program, path)).transpose()?;
    let book = book.map(Arc::new);
    let (told, their_told) = wire::pipe().map_err(bad)?;
    let audit = match &book {
        Some(_) => wire::give(inner.handle(), &their_told).map_err(bad)?,
        None => 0,
    };
    drop(their_told);
    let follower = book
        .clone()
        .map(|book| std::thread::spawn(move || book.follow(told)));
    let start = Start {
        audit,
        answer: wire::give(inner.handle(), &their_answers).map_err(bad)?,
        steps: std::mem::take(&mut setup.steps),
        streams: given,
        program: program.clone(),
        handles,
        line,
    };
    drop(their_answers);
    let guard = Arc::new(Guard {
        inner,
        jail,
        section: start.handles.section,
        children: Mutex::new((0..SLOTS).map(|_| None).collect()),
        places,
        layers: std::mem::take(&mut setup.layers),
        save: program.save.clone(),
        copy: Mutex::default(),
        known: Mutex::default(),
        done: Mutex::default(),
        place,
        usb: Mutex::new(program.usb.clone()),
        ports: serial::ports_of(&program).map(|(from, _)| from).collect(),
        alone: program.alone,
        book: book.clone(),
        fills: AtomicBool::new(true),
    });
    let sent = wire::send(&mut orders, &start);
    drop((their_from, their_to));
    let running = Running {
        guard: guard.clone(),
        orders: Mutex::new(orders),
        job: job as usize,
        since: Instant::now(),
    };
    RUNNING
        .set(running)
        .map_err(|_| "only once per process".to_owned())?;
    std::thread::spawn({
        let guard = guard.clone();
        move || guard.serve(from, to)
    });

    let mut started = Some(started);
    let mut first = Started {
        number: 1,
        answers: None,
        carriers,
    };
    let end = loop {
        if sent.is_err() {
            break Err("the container could not be started".to_owned());
        }
        match receive(&mut answers) {
            Ok(Reply::Started(number)) => {
                first.number = number;
                if let Some(started) = started.take() {
                    started(&first);
                }
            }
            Ok(Reply::Ended(code)) => break Ok(code),
            Ok(Reply::Failed(error)) => break Err(error),
            Ok(_) => {}
            Err(_) => break Err("the container ended in a wrong way".into()),
        }
    };
    if end.is_ok() {
        first.wait();
    }
    #[cfg(target_os = "linux")]
    limits::end();
    // It has nothing else to do, and this is faster than waiting for it.
    guard.inner.kill();
    // Nor may any of the others stay, not even one that was only starting.
    hold(&guard.children).clear();
    let _ = errors.join();
    if let (Some(book), Some(follower)) = (book, follower) {
        let _ = follower.join();
        book.finish(&match &end {
            Ok(code) => format!("It ended with code {code}"),
            Err(error) => format!("It could not go on: {error}"),
        });
    }
    end
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_leads_out_of_a_folder() {
        if cfg!(unix) {
            for good in ["a", "a/b.c", "a/..b", ".../x", " ", r"a\..\b", "a:b"] {
                assert!(is_inside(good), "{good}");
            }
            for bad in ["", "..", "a/../b", "a//b", "a/", ".", "a\0"] {
                assert!(!is_inside(bad), "{bad}");
            }
            return;
        }
        for good in ["a", r"a\b.c", r"a\..b", r"...\x", " "] {
            assert!(is_inside(good), "{good}");
        }
        for bad in [
            "", "..", r"a\..\b", r"a\\b", r"a\", "a:b", "a/../b", ".", "a\0",
        ] {
            assert!(!is_inside(bad), "{bad}");
        }
    }
}
