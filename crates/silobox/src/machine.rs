//! Containers of Linux images with a kernel of their own, in a small machine (`--isolation vm`), and what is asked of any
//! container of Linux that this process looks after, whichever of the two it is.

use std::path::{Path, PathBuf};

use silobox_engine_linux as engine;
use silobox_engine_linux::{ProcessInfo, Program, Streams, Usage};

/// What it needs beside silobox: its Linux, and the first program of it.
pub const FILES: [&str; 2] = ["silobox-kernel", "silobox-machine"];

/// What there is to put in a container.
pub struct Files<'a> {
    /// Its layers, from the one of the base on.
    pub layers: Vec<PathBuf>,
    /// What it had changed.
    pub changes: Option<&'a Path>,
    /// The folder of the container.
    #[cfg_attr(
        not(all(target_arch = "x86_64", any(windows, target_os = "linux"))),
        expect(dead_code)
    )]
    pub folder: &'a Path,
    /// Its name.
    pub name: &'a str,
    /// Other names, with their addresses.
    pub hosts: &'a [(String, String)],
}

#[cfg(all(target_arch = "x86_64", any(windows, target_os = "linux")))]
mod own {
    use std::net::{IpAddr, SocketAddr};

    use silobox_vm::container::{self, Files as All};

    use super::*;

    pub use silobox_vm::container::{
        Started, copy_changes, exec, is_on, pause, processes, resize, set_hosts, signal, stop,
        usage,
    };

    /// Who knows the names: those that it has been told, or those of this computer.
    fn names(program: &Program) -> Vec<SocketAddr> {
        let told = &program.extra.names;
        #[cfg(windows)]
        let own = engine::name_servers();
        #[cfg(not(windows))]
        let own: Vec<String> = std::fs::read_to_string("/etc/resolv.conf")
            .unwrap_or_default()
            .lines()
            .filter_map(|l| Some(l.strip_prefix("nameserver")?.trim().to_owned()))
            .collect();
        let all = if told.is_empty() { &own } else { told };
        let read = |s: &String| Some(SocketAddr::new(s.parse::<IpAddr>().ok()?, 53));
        all.iter().filter_map(read).collect()
    }

    pub fn run(
        files: &Files,
        program: &Program,
        streams: Streams,
        started: impl FnOnce(&Started),
    ) -> Result<i32, String> {
        let beside = |name: &str| {
            let path = std::env::current_exe().map(|own| own.with_file_name(name));
            let read = path.and_then(std::fs::read);
            read.map_err(|e| format!("--isolation vm needs {name} beside silobox: {e}"))
        };
        let mut own = program.clone();
        for folder in &mut own.folders {
            // Others can be told to see what it changes at once, and a machine cannot.
            folder.alone = false;
        }
        let (kernel, first) = (beside(FILES[0])?, beside(FILES[1])?);
        let names = names(program);
        let go = |layers: &[PathBuf], changes: Option<&Path>, own: &Program| {
            let all = All {
                kernel,
                first,
                layers: layers.to_vec(),
                changes,
                name: files.name,
                scratch: files.folder.to_path_buf(),
                hosts: files.hosts,
                names,
            };
            container::run(all, own, streams, started)
        };
        #[cfg(windows)]
        return go(&files.layers, files.changes, &own);
        // Here layers are folders, and a machine wants each one in a file.
        #[cfg(target_os = "linux")]
        engine::flat(
            &files.layers,
            files.changes,
            program.save.as_deref(),
            |layers, changes, save| {
                own.save = save.map(Path::to_path_buf);
                go(layers, changes, &own)
            },
        )
    }
}

#[cfg(not(all(target_arch = "x86_64", any(windows, target_os = "linux"))))]
mod own {
    //! Not yet.

    use super::*;

    const WHY: &str = "--isolation vm is only for Windows and Linux on x86-64 for now";

    pub enum Started {}

    impl Started {
        pub fn number(&self) -> u32 {
            match *self {}
        }

        pub fn wait(self) -> i32 {
            match self {}
        }

        pub fn resizer(&self) -> impl Fn((u16, u16)) + Send + use<> {
            |_| {}
        }
    }

    pub fn is_on() -> bool {
        false
    }

    pub fn run(
        _: &Files,
        _: &Program,
        _: Streams,
        _: impl FnOnce(&Started),
    ) -> Result<i32, String> {
        Err(WHY.into())
    }

    pub fn exec(_: &Program, _: Streams) -> Result<Started, String> {
        Err(WHY.into())
    }

    pub fn pause(_: bool) -> Result<(), String> {
        Err(WHY.into())
    }

    pub fn processes() -> Result<Vec<ProcessInfo>, String> {
        Err(WHY.into())
    }

    pub fn copy_changes(_: &Path) -> Result<(), String> {
        Err(WHY.into())
    }

    pub fn set_hosts(_: &str, _: &[(String, String)]) -> Result<(), String> {
        Err(WHY.into())
    }

    pub fn usage() -> Usage {
        Usage::default()
    }

    pub fn resize(_: u32, _: (u16, u16)) {}

    pub fn signal(_: u32, _: u32) {}

    pub fn stop(_: u32) {}
}

pub use own::is_on;

/// A program of the container.
pub enum Started {
    /// Without a machine.
    Usual(engine::Started),
    /// In one.
    InMachine(own::Started),
}

impl Started {
    /// Its number, to send it signals.
    pub fn number(&self) -> u32 {
        match self {
            Self::Usual(one) => one.number,
            Self::InMachine(one) => one.number(),
        }
    }

    /// Waits for it to end and for all its output to be out.
    pub fn wait(self) -> i32 {
        match self {
            Self::Usual(one) => one.wait(),
            Self::InMachine(one) => one.wait(),
        }
    }
}

/// Runs the first program of a container, and returns its exit code. When it has started, it gives what changes the size of
/// its terminal.
pub fn run(
    files: &Files,
    program: &Program,
    streams: Streams,
    started: impl FnOnce(Box<dyn Fn((u16, u16)) + Send>),
) -> Result<i32, String> {
    if program.extra.machine {
        return own::run(files, program, streams, |s| started(Box::new(s.resizer())));
    }
    let fill = |setup: &mut engine::Setup| {
        for layer in &files.layers {
            setup.add_layer(layer)?;
        }
        if let Some(changes) = files.changes {
            setup.add_changes(changes)?;
        }
        setup.add_system(files.name, files.hosts)
    };
    engine::run(fill, program, streams, |s| started(Box::new(s.resizer())))
}

/// Starts another program in the container.
pub fn exec(program: &Program, streams: Streams) -> Result<Started, String> {
    if is_on() {
        return own::exec(program, streams).map(Started::InMachine);
    }
    engine::exec(program, streams).map(Started::Usual)
}

/// Changes the columns and rows of the terminal of a program.
pub fn resize(number: u32, size: (u16, u16)) {
    if is_on() {
        own::resize(number, size);
    } else {
        engine::resize(number, size);
    }
}

/// Sends a signal to a program.
pub fn signal(number: u32, signal: u32) {
    if is_on() {
        own::signal(number, signal);
    } else {
        engine::signal(number, signal);
    }
}

/// Asks the first program to end.
pub fn stop(signal: u32) {
    if is_on() {
        own::stop(signal);
    } else {
        engine::stop(signal);
    }
}

/// Stops all the programs, or lets them go on.
pub fn pause(paused: bool) -> Result<(), String> {
    if is_on() {
        own::pause(paused)
    } else {
        engine::pause(paused)
    }
}

/// Changes the names that the container knows.
pub fn set_hosts(name: &str, hosts: &[(String, String)]) -> Result<(), String> {
    if is_on() {
        own::set_hosts(name, hosts)
    } else {
        engine::set_hosts(name, hosts)
    }
}

/// The programs that there are now.
pub fn processes() -> Result<Vec<ProcessInfo>, String> {
    if is_on() {
        own::processes()
    } else {
        engine::processes()
    }
}

/// What the container has used.
pub fn usage() -> Usage {
    if is_on() {
        own::usage()
    } else {
        engine::usage()
    }
}

/// Leaves at `path` what the container has changed until now.
pub fn copy_changes(path: &Path) -> Result<(), String> {
    if is_on() {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        return engine::unflat(path, own::copy_changes);
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        return own::copy_changes(path);
    }
    engine::copy_changes(path)
}

/// Has all that has been written in its volumes be there for others.
pub fn share_volumes() -> Result<(), String> {
    // A machine never keeps it for later.
    if is_on() {
        Ok(())
    } else {
        engine::share_volumes()
    }
}
