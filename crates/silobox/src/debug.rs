//! `silobox debug`: a debugger of this computer looks at a program of a container.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::thread;

use crate::Failure;
use crate::arguments::{Options, UsageError};
use crate::home::{Home, Os};
use crate::{control, linux};

/// What talks with the debugger, inside the container. It is for Linux in every system.
pub const PROGRAM: &str = "silobox-debug";

/// Reads what follows `debug`, and does it.
pub fn debug(rest: &[String]) -> Result<ExitCode, Failure> {
    let split = rest.iter().position(|a| a == "--").unwrap_or(rest.len());
    let (ours, program) = rest.split_at(split);
    let options = Options::parse(ours, &[], &["-p", "--port"])?;
    let words = options.names(1..=2)?;
    let program = match (program, words.get(1)) {
        ([], number) => {
            let number = number.map_or("1", |n| n);
            if !number.parse::<i32>().is_ok_and(|n| n > 0) {
                return Err(UsageError(format!("not the number of a program: {number}")).into());
            }
            vec![number.to_owned()]
        }
        ([_], _) => return Err(UsageError("-- needs a program after it".into()).into()),
        (_, Some(_)) => {
            return Err(UsageError("either a number or a program, not both".into()).into());
        }
        (program, None) => program.to_vec(),
    };
    if let Some(port) = options.value("-p").or(options.value("--port")) {
        let port = port.parse();
        let port = port.map_err(|_| UsageError("a port is a number up to 65535".into()))?;
        return listen(port, &words[0], &program);
    }
    let (home, record) = Home::having(&words[0])?;
    if home.os != Os::Linux {
        return Err("only for containers of Linux images".into());
    }
    if !home.is_running(&record) {
        return Err(format!("{} is not running", record.title()).into());
    }
    if cfg!(target_os = "macos") {
        return Err("not on macOS yet".into());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if silobox_engine_linux::is_plain() {
        let why = "without namespaces, silobox already holds each program as a debugger would";
        return Err(format!("{why}, and Linux only lets one do it").into());
    }
    let is_old = program[0] != "--";
    let mut arguments = vec![PROGRAM.to_owned()];
    arguments.extend(program);
    let mut command = linux::command(&record, arguments, std::iter::empty(), false, true);
    command.tool = Some(beside()?);
    if is_old {
        // Whoever can look at the programs of all. The container does not get this right.
        command.user = "0".into();
        command.extra.add.push("SYS_PTRACE".into());
    }
    Ok(ExitCode::from(control::exec(&record.id, command)? as u8))
}

fn beside() -> Result<PathBuf, Failure> {
    let path = std::env::current_exe()?.with_file_name(PROGRAM);
    match path.is_file() {
        true => Ok(path),
        false => Err(format!("{PROGRAM} is not beside silobox").into()),
    }
}

/// Waits for a debugger to come to a port of this computer, for those that cannot start a program to
/// talk with. Only from here: whoever comes can do anything in the container.
fn listen(port: u16, name: &str, program: &[String]) -> Result<ExitCode, Failure> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    eprintln!("waiting for a debugger in {}", listener.local_addr()?);
    let (mut line, _) = listener.accept()?;
    drop(listener);
    line.set_nodelay(true)?;
    let mut inside = Command::new(std::env::current_exe()?)
        .args(["debug", name])
        .args(program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let (Some(mut input), Some(mut output)) = (inside.stdin.take(), inside.stdout.take()) else {
        return Err("no way to talk with it".into());
    };
    let mut from = line.try_clone()?;
    // Not waited for: when the other ends, there is nobody to write to.
    thread::spawn(move || carry(&mut from, &mut input));
    carry(&mut output, &mut line);
    let _ = line.shutdown(Shutdown::Both);
    let code = inside.wait()?.code().unwrap_or(1);
    Ok(ExitCode::from(code as u8))
}

/// Each piece at once, as the other side waits for it.
fn carry(from: &mut impl Read, to: &mut impl Write) {
    let mut buffer = vec![0; 64 << 10];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => return,
            Ok(size) => {
                if to
                    .write_all(&buffer[..size])
                    .and_then(|()| to.flush())
                    .is_err()
                {
                    return;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}
