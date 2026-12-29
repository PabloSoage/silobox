//! Containers whose programs do not reach the kernel of the computer: another engine, the one that runs
//! Linux programs where there is no Linux, serves their system calls. A fault of the kernel is then of no
//! use to them, but in the few calls that this engine makes itself.
//!
//! That engine has each layer in only one file, and here they are folders. So they are put
//! together the first time, and what the container changes goes back to a folder when it ends.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use engine::Streams;
use silobox_common::{Pack, Piece, Program, Usage, Writer, packed};

use crate::groups::Group;

pub use engine::worker;

/// Where a layer is in only one file.
const PACKED: &str = "flat";

/// Where the changes go until the container ends.
static CHANGES: OnceLock<PathBuf> = OnceLock::new();

/// Where its processes are limited.
static GROUP: OnceLock<Result<Group, String>> = OnceLock::new();

/// Whether the container of this process is one of these.
pub fn is_on() -> bool {
    CHANGES.get().is_some()
}

/// Puts what there is in a folder in one file.
fn pack(from: &Path, to: File) -> io::Result<()> {
    let (items, pack) = Pack::open(from)?;
    let mut writer = packed::Writer::new(to)?;
    for item in items {
        match item.what {
            Piece::File(at, size) => writer.put(item, &mut pack.part(at, size)?)?,
            _ => writer.put(item, &mut io::empty())?,
        };
    }
    writer.finish()
}

/// The opposite.
fn unpack(from: &Path, to: &Path) -> io::Result<()> {
    let (items, pack) = packed::Pack::open(from)?;
    let mut writer = Writer::create(to)?;
    for item in items {
        match item.what {
            Piece::File(at, size) => writer.put(item, &mut pack.part(at, size)?)?,
            _ => writer.put(item, &mut io::empty())?,
        };
    }
    writer.finish()
}

/// The file of a layer, which is made if it is not there.
fn packed_layer(layer: &Path) -> io::Result<PathBuf> {
    let path = layer.with_extension(PACKED);
    if path.exists() {
        return Ok(path);
    }
    // Two containers may be doing it at once: each its own, and both are the same.
    let partial = layer.with_extension(format!("{PACKED}{}", std::process::id()));
    let done = File::create(&partial).and_then(|to| pack(layer, to));
    if let Err(e) = done.and_then(|()| fs::rename(&partial, &path)) {
        let _ = fs::remove_file(&partial);
        return Err(e);
    }
    Ok(path)
}

/// What there is to put in the container.
pub struct Files<'a> {
    /// Its layers, from the one of the base on.
    pub layers: &'a [PathBuf],
    /// What it had changed.
    pub changes: Option<&'a Path>,
    /// Its name.
    pub name: &'a str,
    /// Other names, with their addresses.
    pub hosts: &'a [(String, String)],
}

/// The number that the sockets between the containers of this user have, which nobody else knows.
fn network() -> io::Result<String> {
    let folder = silobox_host::runtime()?;
    let path = folder.join("network");
    match fs::read_to_string(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        read => return read,
    }
    let mut bytes = [0_u8; 16];
    io::Read::read_exact(&mut File::open("/dev/urandom")?, &mut bytes)?;
    let text: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    // If another container does it at once, the first one is good for both.
    let partial = folder.join(format!("network-{}", std::process::id()));
    fs::write(&partial, text)?;
    let made = fs::hard_link(&partial, &path);
    let _ = fs::remove_file(&partial);
    match made {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
        _ => fs::read_to_string(&path),
    }
}

/// Has this process, and those that it makes from now on, use only some processors.
fn use_processors(which: &[u32]) -> io::Result<()> {
    if which.is_empty() {
        return Ok(());
    }
    // SAFETY: the set is right, and all the numbers fit in it.
    unsafe {
        let mut all: libc::cpu_set_t = std::mem::zeroed();
        for &one in which {
            libc::CPU_SET(one as usize, &mut all);
        }
        if libc::sched_setaffinity(0, size_of_val(&all), &all) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Runs a program and the ones that it starts, and returns its exit code. What it changes is left where
/// the program says.
pub fn run(
    files: &Files,
    program: &Program,
    streams: Streams,
    started: impl FnOnce(&engine::Started),
) -> Result<i32, String> {
    let bad = |e: io::Error| format!("the files of the container: {e}");
    let own = silobox_common::private_folder().map_err(bad)?;
    // If it is killed, what it was saving is found next to where it would have been.
    let after = match &program.save {
        Some(save) => save.with_extension(silobox_common::KEPT),
        None => own.join("after"),
    };
    let before = own.join("before");
    let _ = CHANGES.set(after.clone());
    let mut own_program = program.clone();
    let unit = format!("{}-{}", std::process::id(), files.name);
    let mut limits = program.clone();
    if let Some(most) = &mut limits.extra.processes {
        // The engine counts those of the container. These are the ones of the system, which are more.
        *most = most.saturating_mul(2).saturating_add(256);
    }
    if program.address.is_some() {
        engine::set_network(network().map_err(bad)?);
    }
    use_processors(&program.extra.processors).map_err(bad)?;
    let is_limited = program.memory.is_some()
        || program.processor.is_some()
        || program.extra.processes.is_some();
    engine::keep_with(move |process| {
        let process = process.cast_signed();
        let mut is_new = false;
        let group = GROUP.get_or_init(|| {
            is_new = true;
            Group::new(process, &unit, &limits)
        });
        match group {
            Ok(group) if !is_new => group.add(process).map_err(|e| e.to_string()),
            Err(why) if is_limited => Err(why.clone()),
            _ => Ok(()),
        }
    });
    engine::end_with(|| {
        if let Some(Ok(group)) = GROUP.get()
            && group.was_full()
        {
            eprintln!("silobox: the container used more memory than it could");
        }
    });
    own_program.save = program.save.as_ref().map(|_| after.clone());
    let code = (|| {
        let changes = files.changes.filter(|c| c.exists());
        if let Some(changes) = changes {
            File::create(&before)
                .and_then(|to| pack(changes, to))
                .map_err(bad)?;
        }
        let fill = |setup: &mut engine::Setup| {
            for layer in files.layers {
                setup.add_layer(&packed_layer(layer).map_err(bad)?)?;
            }
            if changes.is_some() {
                setup.add_changes(&before)?;
            }
            setup.add_system(files.name, files.hosts)
        };
        let code = engine::run(fill, &own_program, streams, started)?;
        if let Some(save) = &program.save
            && after.exists()
        {
            // Half of it is never to be taken for all.
            let partial = save.with_extension("partial");
            unpack(&after, &partial).map_err(bad)?;
            if save.exists() {
                silobox_common::discard(save).map_err(bad)?;
            }
            fs::rename(&partial, save).map_err(bad)?;
            fs::remove_file(&after).map_err(bad)?;
            if let Some(old) = changes.filter(|c| c != save) {
                silobox_common::discard(old).map_err(bad)?;
            }
        }
        Ok(code)
    })();
    let _ = fs::remove_dir_all(own);
    code
}

/// What the container has used.
pub fn usage() -> Usage {
    let mut usage = engine::usage();
    if let Some(Ok(group)) = GROUP.get()
        && let Ok(known) = group.usage()
    {
        (usage.processor, usage.memory) = known;
    }
    usage
}

/// Leaves at `path` what the container has changed until now.
pub fn copy_changes(path: &Path) -> Result<(), String> {
    let folder = silobox_common::private_folder().map_err(|e| e.to_string())?;
    let file = folder.join("changes");
    let done =
        engine::copy_changes(&file).and_then(|()| unpack(&file, path).map_err(|e| e.to_string()));
    let _ = fs::remove_dir_all(folder);
    done
}
