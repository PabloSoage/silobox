//! The half of the supervisor that has the rights of the user. It starts the processes of the
//! container, opens for them the files of its folders, and takes its input and output where they
//! go.
//!
//! It never sees the memory of the container, where a program could have left anything. All that
//! comes from there are the questions of the [other half](crate::inner), and each is checked as
//! if a program had written it.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, UdpSocket};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FIXED_INFO_W2KSP1, GetNetworkParams, ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle,
    IcmpCreateFile, IcmpSendEcho,
};

use crate::disk;
use crate::errno::Errno;
use crate::jail::{Cell, Jail, Prisoner};
use crate::net::to_windows;
use crate::pack::{self, codes_of};
use crate::shared::{self, SLOTS};
use crate::wire::{self, Command, Echoed, Order, Reply, Section, Start, Step, Want};
use crate::{Folder, ProcessInfo, Program, Usage, WORKER, gpu, limits, thread};

/// Milliseconds to wait for an echo.
const PATIENCE: u32 = 5000;

fn hold<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Where the input of a program comes from, and where its output goes.
pub struct Streams {
    /// Its input. Without one, it is empty.
    pub input: Option<Box<dyn Read + Send>>,
    /// Its output, and with a terminal also its errors.
    pub output: Box<dyn Write + Send>,
    /// Its errors.
    pub errors: Box<dyn Write + Send>,
}

impl Streams {
    /// The ones of this process.
    pub fn own() -> Self {
        Self {
            input: Some(Box::new(std::io::stdin())),
            output: Box::new(std::io::stdout()),
            errors: Box::new(std::io::stderr()),
        }
    }

    /// Puts threads to carry them. Returns the ends that the other half has got, and the threads
    /// that carry the output.
    fn carry(self, inner: &Prisoner) -> std::io::Result<([usize; 3], Vec<JoinHandle<()>>)> {
        let mut given = [0; 3];
        if let Some(mut from) = self.input {
            let (end, mut to) = wire::pipe()?;
            given[0] = wire::give(inner.handle(), &end)?;
            // Not waited for: it may be reading for ever.
            std::thread::spawn(move || copy(&mut from, &mut to));
        }
        let mut threads = Vec::new();
        for (mut to, given) in [self.output, self.errors].into_iter().zip(&mut given[1..]) {
            let (mut from, end) = wire::pipe()?;
            *given = wire::give(inner.handle(), &end)?;
            threads.push(std::thread::spawn(move || copy(&mut from, &mut to)));
        }
        Ok((given, threads))
    }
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
    /// Made only for this container.
    own: Vec<PathBuf>,
}

impl Setup {
    /// The files in a tar, over the ones there are.
    pub fn add_tar(&mut self, tar: impl Read) -> std::io::Result<()> {
        let name = format!("silobox-{}-{}", std::process::id(), self.own.len());
        let path = std::env::temp_dir().join(name);
        self.own.push(path.clone());
        pack::pack(tar, &path)?;
        self.add_changes(&path).map_err(std::io::Error::other)
    }

    /// The files in a pack, over the ones there are.
    pub fn add_layer(&mut self, path: &Path) -> Result<(), String> {
        // A damaged one is of no use, and that is all.
        let codes = codes_of(path).0;
        let codes = codes.iter().filter_map(|c| pack::section(c).ok()).collect();
        self.steps.push(Step::Layer(pack::section(path)?, codes));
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
            Step::Layer(layer, codes) => [&[*layer][..], codes].concat(),
            Step::Changes(layer) => vec![*layer],
            Step::System(..) => Vec::new(),
        });
        all.map(|(section, _): Section| section as HANDLE)
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        for path in &self.own {
            let _ = std::fs::remove_file(path);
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
    rest.split('\\')
        .all(|part| !matches!(part, "" | "." | "..") && !part.contains(['/', ':', '\0']))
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
    /// The files of code that are being written.
    codes: Mutex<HashMap<usize, PathBuf>>,
    /// Where other containers find this one. While it is held, they know that it is there.
    place: Option<(Ipv4Addr, Option<UdpSocket>)>,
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
                Some(rest) if !place.is_file => rest.strip_prefix('\\').is_some_and(is_inside),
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

    fn give(&self, file: &impl AsRawHandle) -> Result<usize, Errno> {
        Ok(wire::give(self.inner.handle(), file)?)
    }

    /// Answers what comes through a line, until the other half ends.
    fn serve(self: &Arc<Self>, mut from: File, mut to: File) {
        while let Ok(want) = wire::receive::<Want>(&mut from, wire::FROM_INNER) {
            macro_rules! answer {
                ($what:expr) => {
                    wire::send(&mut to, &$what)
                };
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
                Want::Watch(path) => return self.watch(&path, &mut to),
                Want::Echo(whom, hops, what) => answer!(self.echo(whom, hops, &what)),
                Want::Code(layer) => answer!(self.code(layer)),
                Want::CodeDone(layer, well) => {
                    self.code_done(layer, well);
                    answer!(Ok::<_, Errno>(()))
                }
                Want::Changes(copy) => answer!(self.changes(copy)),
                Want::ChangesDone(copy) => answer!(self.changes_done(copy)),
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
        let given = self.give(&child)?;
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
            .filter_map(|p| p.path.strip_prefix(path)?.strip_prefix('\\'))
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

    fn echo(&self, to: Ipv4Addr, hops: u8, data: &[u8]) -> Result<Echoed, Errno> {
        /// IP_DEST_HOST_UNREACHABLE
        const NOBODY: u32 = 11_003;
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

    fn code(&self, layer: usize) -> Result<usize, Errno> {
        let path = self.layers.get(layer).ok_or(Errno::INVAL)?;
        let partial = pack::new_code(path);
        let given = self.give(&File::create(&partial)?)?;
        hold(&self.codes).insert(layer, partial);
        Ok(given)
    }

    fn code_done(&self, layer: usize, well: bool) {
        if let Some(partial) = hold(&self.codes).remove(&layer) {
            pack::keep_code(&self.layers[layer], &partial, well);
        }
    }

    fn partial(&self, copy: bool) -> Result<(PathBuf, PathBuf), Errno> {
        let path = if copy {
            hold(&self.copy).clone()
        } else {
            self.save.clone()
        };
        let path = path.ok_or(Errno::INVAL)?;
        let partial = path.with_extension("new");
        Ok((path, partial))
    }

    fn changes(&self, copy: bool) -> Result<usize, Errno> {
        self.give(&File::create(self.partial(copy)?.1)?)
    }

    fn changes_done(&self, copy: bool) -> Result<(), Errno> {
        let (path, partial) = self.partial(copy)?;
        Ok(std::fs::rename(partial, path)?)
    }
}

/// Takes the place of a container in the network, unless there is one with it.
fn hold_place(address: Ipv4Addr) -> Option<UdpSocket> {
    /// Nothing uses it: it was for finding out what services a computer had.
    const PORT: u16 = 1;
    UdpSocket::bind((address, PORT)).ok()
}

/// The servers of names that this computer uses.
fn name_servers() -> Vec<String> {
    let mut size = 0;
    // SAFETY: the first call only tells the size, and the second has it. The list is inside.
    unsafe {
        GetNetworkParams(std::ptr::null_mut(), &mut size);
        let mut buffer = vec![0_u64; (size as usize).div_ceil(8).max(1)];
        let info = buffer.as_mut_ptr().cast::<FIXED_INFO_W2KSP1>();
        if GetNetworkParams(info, &mut size) != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut next = &raw const (*info).DnsServerList;
        while let Some(server) = next.as_ref() {
            let text = server.IpAddress.String.iter().take_while(|&&c| c != 0);
            let text: String = text.map(|&c| c as u8 as char).collect();
            if !text.is_empty() {
                out.push(text);
            }
            next = server.Next;
        }
        out
    }
}

/// Sends an echo and waits for the answer.
fn echo(to: Ipv4Addr, hops: u8, data: &[u8]) -> Result<Echoed, Errno> {
    // With room for the message of a mistake, as they ask for.
    let mut buffer = vec![0_u64; (size_of::<ICMP_ECHO_REPLY>() + data.len() + 64).div_ceil(8)];
    let options = IP_OPTION_INFORMATION {
        Ttl: hops,
        ..Default::default()
    };
    let size = u16::try_from(data.len()).map_err(|_| Errno::MSGSIZE)?;
    // SAFETY: the sizes are the ones of the buffers, and the handle is closed once.
    let reply = unsafe {
        let handle = IcmpCreateFile();
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(Errno::IO);
        }
        let count = IcmpSendEcho(
            handle,
            u32::from_ne_bytes(to.octets()),
            data.as_ptr().cast(),
            size,
            &options,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            PATIENCE,
        );
        IcmpCloseHandle(handle);
        if count == 0 {
            return Err(Errno::TIMEDOUT);
        }
        buffer.as_ptr().cast::<ICMP_ECHO_REPLY>().read()
    };
    Ok(Echoed {
        status: reply.Status,
        from: reply.Address.to_ne_bytes(),
        hops: reply.Options.Ttl,
    })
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
        let end = self.answers.as_mut().map(wire::receive_all::<Reply>);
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
    let (given, carriers) = streams.carry(&running()?.guard.inner).map_err(bad)?;
    let mut answers = order(Order::Exec(Box::new(program.clone()), given))?;
    match wire::receive_all(&mut answers) {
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
    match wire::receive_all(&mut answers) {
        Ok(Reply::Done) => Ok(()),
        Ok(Reply::Failed(error)) => Err(error),
        _ => Err("the container has ended".into()),
    }
}

/// Tells the container that another one is going to use its volumes. When this returns, all that
/// it has done is in the disk, and what it does from then on is there at once.
pub fn share_volumes() -> Result<(), String> {
    let mut answers = order(Order::Share)?;
    match wire::receive_all(&mut answers) {
        Ok(Reply::Done) => Ok(()),
        _ => Err("the container has ended".into()),
    }
}

/// Stops all the programs of the container where they are, or lets them go on.
pub fn pause(paused: bool) -> Result<(), String> {
    let mut answers = order(Order::Pause(paused))?;
    match wire::receive_all(&mut answers) {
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
    match wire::receive_all(&mut answers) {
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
    match wire::receive_all(&mut answers) {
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

/// What the container that this process runs has used.
pub fn usage() -> Usage {
    let Ok(running) = running() else {
        return Usage::default();
    };
    let mut usage = limits::used(running.job as HANDLE);
    usage.uptime = running.since.elapsed();
    let answer = order(Order::Used).map(|mut from| wire::receive_all(&mut from));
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
        let path = path.trim_end_matches('\\').to_owned();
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
    let mut setup = Setup::default();
    fill(&mut setup)?;
    let handles = shared::Handles::new()?;
    let mut program = program.clone();
    if program.graphics {
        program.folders.extend(gpu::folders()?);
    }
    let places = places(&mut program.folders)?;
    disk::keep_to(places.iter().flat_map(|p| {
        // To know what changes in a file, the directory has to be looked at.
        let above = p.path.rsplit_once('\\').filter(|_| p.is_file);
        [p.path.as_str()].into_iter().chain(above.map(|a| a.0))
    }))?;

    let mut all = handles.all();
    all.extend(setup.sections());
    let cell = Cell::new()?;
    let job = limits::job(&program)?;
    let jail = cell.for_programs(job, all.clone(), program.graphics)?;

    // What the other half has from the start. The rest is given to it later.
    let (their_orders, mut orders) = wire::pipe().map_err(bad)?;
    let (from, their_to) = wire::pipe().map_err(bad)?;
    let (their_from, to) = wire::pipe().map_err(bad)?;
    let (mut errors, their_errors) = wire::pipe().map_err(bad)?;
    all.extend([&their_orders, &their_from, &their_to].map(AsRawHandle::as_raw_handle));
    let own = cell.for_supervisor(limits::own_job()?, all, their_errors)?;
    let number = (their_orders.as_raw_handle() as usize).to_string();
    let inner = own.start(&[WORKER, crate::inner::NAME, &number])?;
    let line = (
        their_from.as_raw_handle() as usize,
        their_to.as_raw_handle() as usize,
    );
    drop((own, their_orders));
    let errors = std::thread::spawn(move || copy(&mut errors, &mut std::io::stderr()));

    let (given, carriers) = streams.carry(&inner).map_err(bad)?;
    let (mut answers, their_answers) = wire::pipe().map_err(bad)?;
    let start = Start {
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
        codes: Mutex::default(),
        place: program.address.map(to_windows).map(|a| (a, hold_place(a))),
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
        match wire::receive_all(&mut answers) {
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
    // It has nothing else to do, and this is faster than waiting for it.
    guard.inner.kill();
    let _ = errors.join();
    end
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_leads_out_of_a_folder() {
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
