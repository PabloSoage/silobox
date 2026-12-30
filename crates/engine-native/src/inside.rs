//! What a process does to start a program in a container.
//!
//! It is another one because Linux only lets those with a single thread do it. It gets what to do
//! through its first file after the usual ones, makes the namespaces or goes in those of the
//! container, and leaves there a process that takes away from itself all the rights that a container
//! does not have, and becomes the program.

use std::ffi::{CStr, CString, c_int};
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use silobox_common::{Account, Program, UsbNews, account, encode};

use crate::files::{self, Root};
use crate::plain::View;
use crate::wire::{Order, Plug, Reply, Start, receive, send};
use crate::{seccomp, sys};

/// What these processes are called.
pub const NAME: &str = "inside";
/// Where they find the other end.
pub const LINE: c_int = 3;

type Failure = (String, Option<i32>);

/// What a failure is about.
fn about(what: impl std::fmt::Display) -> impl FnOnce(io::Error) -> Failure {
    move |e| (format!("{what}: {e}"), None)
}

/// Does what it is asked for. Only comes back if it could not.
pub fn run() -> Result<(), String> {
    // SAFETY: who starts this process leaves it there, for it alone.
    let line = unsafe { UnixStream::from_raw_fd(LINE) };
    // SAFETY: takes numbers.
    unsafe { libc::fcntl(LINE, libc::F_SETFD, libc::FD_CLOEXEC) };
    let order = receive::<Order>(&line).map_err(|e| e.to_string())?;
    let Some((order, translator)) = order else {
        return Ok(());
    };
    let done = match &order {
        Order::Start(start) => begin(&line, start, translator.as_ref()),
        Order::Join(first, program) => join(&line, *first, program, translator.as_ref()),
        Order::Plug(plug) => change(&line, plug),
        Order::Enter(start) => go_on(&line, 0).and_then(|()| {
            let mut view = View::new(start, false).map_err(about("the files of the container"))?;
            view.made.clear();
            enter(&line, &view, &start.program, Vec::new())
        }),
    };
    if let Err((why, code)) = done {
        let _ = send(&line, &Reply::Failed(why, code), None);
    }
    Ok(())
}

/// Leaves this process as it was, and goes on in a new one.
fn go_on(line: &UnixStream, namespaces: c_int) -> Result<(), Failure> {
    let process = sys::fork_beside(namespaces).map_err(about("a new process"))?;
    if let Some(process) = process {
        let _ = send(line, &Reply::Process(process), None);
        std::process::exit(0);
    }
    Ok(())
}

fn begin(line: &UnixStream, start: &Start, translator: Option<&OwnedFd>) -> Result<(), Failure> {
    if start.guest.is_some() {
        return begin_plain(line, start);
    }
    let program = &start.program;
    let extra = &program.extra;
    let mut namespaces =
        libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWUTS | libc::CLONE_NEWIPC;
    if !extra.same_network {
        namespaces |= libc::CLONE_NEWNET;
    }
    if start.bare {
        sys::be_root_alone().map_err(about("its own users"))?;
    }
    go_on(line, namespaces)?;
    if start.bare && program.alone {
        sys::start_loopback().map_err(about("its network"))?;
    }
    // Its number out of here, which can only be seen in the files of the computer.
    let number = extra.mine.as_ref().and_then(|_| {
        let link = fs::read_link("/proc/self").ok()?;
        link.to_str()?.parse::<i32>().ok()
    });
    // What is mounted here from now on is only for here. What the computer mounts can still come.
    sys::mount(None, c"/", None, libc::MS_REC | libc::MS_SLAVE, None)
        .map_err(about("the files"))?;
    // SAFETY: takes a number.
    unsafe { libc::umask(0) };
    let mut root = Root::new(start).map_err(about("the files of the image"))?;
    root.add_system(program)?;
    for (from, to) in start.own.iter().chain(&start.graphics) {
        root.bind(from, to, false).map_err(about(to))?;
    }
    for (from, to) in &extra.devices {
        root.bind_devices(from, to).map_err(about(from.display()))?;
    }
    for knob in &extra.knobs {
        // Its usual name is a link to it.
        let real = knob.canonicalize().map_err(about(knob.display()))?;
        root.bind(&real, &real.to_string_lossy(), false)
            .map_err(about(knob.display()))?;
    }
    for node in program.usb.iter().flat_map(|d| &d.nodes) {
        root.bind(Path::new(node), node, false)
            .map_err(about(node))?;
    }
    for path in &program.empty {
        root.add_empty(path).map_err(about(path))?;
    }
    for folder in &program.folders {
        root.add_folder(folder)
            .map_err(about(folder.path.display()))?;
    }
    let made = std::mem::take(&mut root.made);
    let covered = std::mem::take(&mut root.covered);
    root.enter().map_err(about("the files of the container"))?;
    if !extra.same_network {
        files::set_network();
    }
    for (name, value) in &extra.settings {
        let path = format!("/proc/sys/{}", name.replace('.', "/"));
        fs::write(path, value).map_err(about(name))?;
    }
    if let Some(number) = number {
        // The program, which is the next one, gets the same number. Those of MPI that share memory know with
        // it who has made it, and otherwise all of them would be the first process. An old Linux may refuse.
        let _ = fs::write("/proc/sys/kernel/ns_last_pid", (number - 1).to_string());
    }
    let name = &start.name;
    // SAFETY: the name has the length that is said.
    sys::check(unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) })
        .map_err(about("its name"))?;
    let terminal = program
        .terminal
        .map(|size| open_terminal(size, true))
        .transpose()
        .map_err(about("its terminal"))?;
    if !extra.privileged {
        files::hide().map_err(about("what is not for it"))?;
    }
    if !program.directory.is_empty() {
        let _ = fs::create_dir_all(&program.directory);
    }
    if extra.read_only {
        files::close_root(&covered).map_err(about("its files"))?;
    }
    let master = terminal.as_ref().map(|t| &t.0);
    send(line, &Reply::Ready(made), master).map_err(about("what looks after it"))?;
    wait_for_the_word(line);
    // Now that it is in its group.
    files::see_groups(!extra.privileged);
    become_program(line, program, terminal, true, translator)
}

/// Puts and takes away files of `/dev` in a container that runs, and tells its programs.
fn change(line: &UnixStream, plug: &Plug) -> Result<(), Failure> {
    let gone = |_| ("the container has ended".to_owned(), None);
    // Only who has its own place for the files can copy what is mounted.
    sys::unshare(libc::CLONE_NEWNS).map_err(about("the files"))?;
    // The files of the computer cannot be found once in the container.
    let files = plug.put.iter().map(|node| {
        let file = files::open(Path::new(node)).map_err(about(node))?;
        Ok::<_, Failure>((node, file))
    });
    let files = files.collect::<Result<Vec<_>, _>>()?;
    let trees = files.iter().map(|(node, file)| {
        let tree = sys::copy_tree(file, false, 0).map_err(about(node))?;
        Ok::<_, Failure>((node, tree))
    });
    let trees = trees.collect::<Result<Vec<_>, _>>()?;
    let container = sys::open_process(plug.first).map_err(gone)?;
    let network = |process: &str| fs::read_link(format!("/proc/{process}/ns/net"));
    let is_apart =
        network(&plug.first.to_string()).map_err(gone)? != network("self").map_err(gone)?;
    let _ = sys::process_control(libc::PR_SET_DUMPABLE, 0);
    // SAFETY: takes a number.
    unsafe { libc::umask(0) };
    let net = if is_apart { libc::CLONE_NEWNET } else { 0 };
    sys::setns(&container, libc::CLONE_NEWNS | net).map_err(gone)?;
    let mut root = Root::here().map_err(about("the files of the container"))?;
    for node in &plug.take {
        // A program may have taken it away before.
        let _ = root.take(node);
    }
    for (node, tree) in trees {
        root.put(&tree, node).map_err(about(node))?;
    }
    if is_apart {
        // Where the network is the one of the computer, Linux itself tells them.
        for (comes, news) in &plug.news {
            let _ = tell(*comes, news);
        }
    }
    send(line, &Reply::Process(0), None).map_err(about("what looks after it"))?;
    send(line, &Reply::Ready(Vec::new()), None).map_err(about("what looks after it"))
}

/// Has Linux tell the programs of this network of a device, as it does with those of the computer.
fn tell(comes: bool, news: &UsbNews) -> io::Result<()> {
    let action = if comes { "add" } else { "remove" };
    let path = &news.path;
    let mut body = format!(
        "{action}@{path}\0ACTION={action}\0DEVPATH={path}\0SUBSYSTEM={}\0",
        news.kind
    );
    for line in news.text.lines() {
        body.push_str(line);
        body.push('\0');
    }
    let mut message = Vec::new();
    message.extend((16 + body.len() as u32).to_ne_bytes());
    // The first kind that is free, and that it is a request.
    message.extend(16_u16.to_ne_bytes());
    message.extend(1_u16.to_ne_bytes());
    message.extend([0; 8]);
    message.extend(body.into_bytes());
    // SAFETY: the address is a structure of the size that is said, for which zero is good, and the
    // message has its length. Nobody else has the socket.
    unsafe {
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
        let socket = libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_KOBJECT_UEVENT);
        sys::check(socket)?;
        let socket = OwnedFd::from_raw_fd(socket);
        let mut to: libc::sockaddr_nl = std::mem::zeroed();
        to.nl_family = libc::AF_NETLINK as _;
        sys::check(libc::sendto(
            socket.as_raw_fd(),
            message.as_ptr().cast(),
            message.len(),
            0,
            (&raw const to).cast(),
            size_of_val(&to) as _,
        ) as i64)?;
    }
    Ok(())
}

/// The same without namespaces.
fn begin_plain(line: &UnixStream, start: &Start) -> Result<(), Failure> {
    go_on(line, 0)?;
    let program = &start.program;
    let mut view = View::new(start, true).map_err(about("the files of the container"))?;
    let made = std::mem::take(&mut view.made);
    enter(line, &view, program, made)
}

/// Becomes a program that sees the files of a container without namespaces.
fn enter(
    line: &UnixStream,
    view: &View,
    program: &Program,
    made: Vec<String>,
) -> Result<(), Failure> {
    let terminal = program.terminal.map(|size| open_terminal(size, false));
    let terminal = terminal.transpose().map_err(about("its terminal"))?;
    let master = terminal.as_ref().map(|t| &t.0);
    send(line, &Reply::Ready(made), master).map_err(about("what looks after it"))?;
    wait_for_the_word(line);
    take_terminal(terminal)?;
    for &(what, soft, hard) in &program.extra.limits {
        sys::limit(what, soft, hard).map_err(about("a limit larger than the one of silobox"))?;
    }
    sys::process_control(libc::PR_SET_PDEATHSIG, libc::SIGKILL as _).map_err(about("its end"))?;
    view.enter(line, program).map_err(|why| (why, None))
}

fn join(
    line: &UnixStream,
    first: i32,
    program: &Program,
    translator: Option<&OwnedFd>,
) -> Result<(), Failure> {
    let gone = |_| ("the container has ended".to_owned(), None);
    let container = sys::open_process(first).map_err(gone)?;
    let mut all = libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWCGROUP;
    // It may have the network of the computer, and Linux does not let this process in where it is.
    let network = |process: &str| fs::read_link(format!("/proc/{process}/ns/net"));
    if network(&first.to_string()).map_err(gone)? != network("self").map_err(gone)? {
        all |= libc::CLONE_NEWNET;
    }
    // From here on its programs see this process. Until it is one of them, none can look inside it.
    let _ = sys::process_control(libc::PR_SET_DUMPABLE, 0);
    if crate::is_plain() {
        sys::enter_all(first, all).map_err(gone)?;
    } else {
        sys::setns(&container, all).map_err(gone)?;
    }
    go_on(line, 0)?;
    let terminal = program
        .terminal
        .map(|size| open_terminal(size, false))
        .transpose()
        .map_err(about("its terminal"))?;
    let master = terminal.as_ref().map(|t| &t.0);
    send(line, &Reply::Ready(Vec::new()), master).map_err(about("what looks after it"))?;
    wait_for_the_word(line);
    become_program(line, program, terminal, false, translator)
}

/// Waits until all that others do for this process is done. If they have gone, it goes too.
fn wait_for_the_word(line: &UnixStream) {
    if !matches!(receive::<()>(line), Ok(Some(_))) {
        std::process::exit(1);
    }
}

/// Makes a terminal of the container: the end for the one that looks after it, and the one for the
/// program.
fn open_terminal(size: (u16, u16), is_first: bool) -> io::Result<(OwnedFd, OwnedFd)> {
    let how = libc::O_RDWR | libc::O_NOCTTY;
    let master = sys::open_at(libc::AT_FDCWD, c"/dev/ptmx", how, 0)?;
    let size = libc::winsize {
        ws_row: size.1,
        ws_col: size.0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let unlock: c_int = 0;
    // SAFETY: each call takes what is given, which lives until it ends.
    let slave = unsafe {
        sys::check(libc::ioctl(
            master.as_raw_fd(),
            crate::bionic::TIOCSPTLCK,
            &unlock,
        ))?;
        sys::check(libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size))?;
        sys::check(libc::ioctl(
            master.as_raw_fd(),
            crate::bionic::TIOCGPTPEER,
            how | libc::O_CLOEXEC,
        ))?
    };
    // SAFETY: just made for this process.
    let slave = unsafe { OwnedFd::from_raw_fd(slave as i32) };
    if is_first {
        files::put_console(&slave)?;
    }
    Ok((master, slave))
}

fn read(path: &str) -> String {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = File::options();
    // It could be anything.
    let file = options.read(true).custom_flags(libc::O_NONBLOCK).open(path);
    let file = file
        .ok()
        .filter(|f| f.metadata().is_ok_and(|m| m.is_file()));
    let text = file.and_then(|f| {
        let mut bytes = Vec::new();
        let mut f = io::Read::take(f, silobox_common::MOST);
        io::Read::read_to_end(&mut f, &mut bytes).ok()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    });
    text.unwrap_or_default()
}

fn text(text: &str) -> Result<CString, Failure> {
    sys::text(&*encode(text)).map_err(about("a text with a NUL"))
}

/// Becomes the first of its session, with its terminal if it has one.
fn take_terminal(terminal: Option<(OwnedFd, OwnedFd)>) -> Result<(), Failure> {
    // SAFETY: takes no arguments. If it already is the first of its session, nothing changes.
    unsafe { libc::setsid() };
    if let Some((master, slave)) = terminal {
        drop(master);
        // SAFETY: take numbers.
        unsafe {
            sys::check(libc::ioctl(slave.as_raw_fd(), libc::TIOCSCTTY, 0))
                .map_err(about("its terminal"))?;
            for number in 0..3 {
                libc::dup2(slave.as_raw_fd(), number);
            }
        }
    }
    Ok(())
}

fn become_program(
    line: &UnixStream,
    program: &Program,
    terminal: Option<(OwnedFd, OwnedFd)>,
    is_first: bool,
    translator: Option<&OwnedFd>,
) -> Result<(), Failure> {
    let who = account(&read("/etc/passwd"), &read("/etc/group"), &program.user);
    let Account {
        mut user,
        mut groups,
        home,
    } = who.map_err(|e| (e, None))?;
    let mine = program.extra.mine.as_ref();
    let mut environment = program.environment.clone();
    if !environment.iter().any(|v| v.starts_with("HOME=")) {
        environment.push(format!("HOME={home}"));
    }
    take_terminal(terminal)?;
    for number in 0..3 {
        // Whoever it becomes can open again what it has, as `/dev/stdout`.
        // SAFETY: takes numbers. It does not matter for what has no owner.
        unsafe { libc::fchown(number, user.0, u32::MAX) };
    }

    let directory = match program.directory.as_str() {
        "" => "/",
        directory => directory,
    };
    let extra = &program.extra;
    if !extra.processors.is_empty() {
        sys::use_processors(&extra.processors).map_err(about("its processors"))?;
    }
    for &(what, soft, hard) in &extra.limits {
        sys::limit(what, soft, hard).map_err(about("a limit larger than the one of silobox"))?;
    }

    let rights = extra.rights();
    // Not even root can get others back.
    for right in 0..64_u32 {
        if rights >> right & 1 == 0
            && sys::process_control(libc::PR_CAPBSET_READ, right.into()).is_ok_and(|v| v == 1)
        {
            sys::process_control(libc::PR_CAPBSET_DROP, right.into()).map_err(about("rights"))?;
        }
    }
    for name in &extra.groups {
        // As a group of somebody, that is where it is found by its name.
        let found = account("", &read("/etc/group"), &format!("0:{name}"));
        groups.push(found.map_err(|e| (e, None))?.user.1);
    }
    let map = fs::read_to_string("/proc/self/uid_map").unwrap_or_default();
    // The files of devices are often of a group, as `gpio`, that who runs silobox is in. Without being
    // root it is not known here, and once left there is no way back to it: it stays instead of those
    // of the image.
    let is_real = map.is_empty() || map.split_whitespace().eq(["0", "0", "4294967295"]);
    let keeps = mine.is_some() || !extra.devices.is_empty() && extra.groups.is_empty() && !is_real;
    let set = if keeps {
        Ok(())
    } else {
        sys::set_groups(&groups)
    };
    match set {
        // Where root is the only user, Linux does not let them be changed, and there are no others
        // to be in. Images such as Alpine have root in several. Those asked for do count.
        Err(e) if extra.groups.is_empty() && e.raw_os_error() == Some(libc::EPERM) => {}
        other => other.map_err(about("its groups"))?,
    }
    // The root of here is who runs it, but where that is the one of the computer, so another name is enough.
    let mine = mine.filter(|m| m.user != 0);
    if let Some(mine) = mine {
        sys::be_somebody(mine.user, mine.group).map_err(about("your user"))?;
        user = (mine.user, mine.group);
    }
    if extra.settled {
        sys::process_control(libc::PR_SET_NO_NEW_PRIVS, 1).map_err(about("rights"))?;
    }
    if !extra.privileged && !extra.unfiltered {
        // It has to be now, while it still can. What is left to do is allowed.
        let asks = seccomp::apply(rights, extra.sandbox).map_err(about("what it can ask for"))?;
        if asks.is_some() {
            send(line, &Reply::Sockets(extra.sandbox), asks.as_ref())
                .map_err(about("its sockets"))?;
        }
    }
    sys::become_user(user.0, user.1).map_err(about(format!("user {}:{}", user.0, user.1)))?;
    if user.0 == 0 || mine.is_some() {
        let rights = if mine.is_some() { 0 } else { rights };
        sys::keep_rights(rights).map_err(about("rights"))?;
    }
    if is_first {
        // If the one that looks after it is killed, it goes too, and all the others with it.
        sys::process_control(libc::PR_SET_PDEATHSIG, libc::SIGKILL as _)
            .map_err(about("its end"))?;
    }

    if is_first && extra.first {
        sys::go_first(LINE).map_err(about("the first program"))?;
    }

    // As its user, for what only others can see not to be a way in.
    std::env::set_current_dir(directory).map_err(about(directory))?;
    // What this process still has open could lead out through `/proc`.
    if !std::env::current_dir().is_ok_and(|d| d.starts_with("/")) {
        return Err((format!("{directory}: it is not in the container"), None));
    }
    // SAFETY: takes a number.
    unsafe { libc::umask(0o022) };
    if let (Some(_), Some(tool)) = (&program.tool, translator) {
        return execute_tool(&program.arguments, &environment, tool);
    }
    execute(program, &environment, translator)
}

/// Becomes a program that is not of the image.
fn execute_tool(
    arguments: &[String],
    environment: &[String],
    tool: &OwnedFd,
) -> Result<(), Failure> {
    let texts = |all: &[String]| all.iter().map(|a| text(a)).collect::<Result<Vec<_>, _>>();
    let (arguments, environment) = (texts(arguments)?, texts(environment)?);
    let pointers = |all: &[CString]| -> Vec<_> {
        let all = all.iter().map(|a| a.as_ptr());
        all.chain([std::ptr::null()]).collect()
    };
    let (arguments, environment) = (pointers(&arguments), pointers(&environment));
    sys::reset_signals();
    sys::close_at_exec(LINE);
    // SAFETY: the texts end in NUL and the lists in null, and all outlive the call.
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            tool.as_raw_fd(),
            c"".as_ptr(),
            arguments.as_ptr(),
            environment.as_ptr(),
            libc::AT_EMPTY_PATH,
        )
    };
    let error = io::Error::last_os_error();
    Err((format!("it cannot be run: {error}"), Some(126)))
}

/// Opens a program for the translator of x86, and says how to tell it. Nothing for scripts, that it
/// has to find by their name.
fn opened_program(path: &CStr) -> Option<[CString; 2]> {
    use std::io::Read;
    // SAFETY: the text ends in NUL. It stays open for the translator, which closes it.
    let file = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
    if file < 0 {
        return None;
    }
    // SAFETY: it has just been opened, and nobody else has it.
    let mut file = unsafe { std::fs::File::from_raw_fd(file) };
    let mut head = [0; 4];
    file.read_exact(&mut head).ok()?;
    if head != *b"\x7fELF" {
        return None;
    }
    let told = CString::new(format!("FEX_EXECVEFD={}", file.into_raw_fd())).ok()?;
    Some([told, c"FEX_EXECVEFD_PATH=1".to_owned()])
}

/// Becomes the program, or a translator that runs it.
fn execute(
    program: &Program,
    environment: &[String],
    translator: Option<&OwnedFd>,
) -> Result<(), Failure> {
    let texts = |all: &[String]| all.iter().map(|a| text(a)).collect::<Result<Vec<_>, _>>();
    let pointers = |all: &[CString]| -> Vec<_> {
        let all = all.iter().map(|a| a.as_ptr());
        all.chain([std::ptr::null()]).collect()
    };
    let (arguments, narrow) = (&program.arguments, program.narrow);
    let name = arguments
        .first()
        .ok_or(("nothing to run".to_owned(), None))?;
    let path = environment.iter().find_map(|v| v.strip_prefix("PATH="));
    let paths: Vec<String> = if name.contains('/') {
        vec![name.clone()]
    } else {
        let folders = path.unwrap_or("/bin:/usr/bin").split(':');
        let folders = folders.map(|f| if f.is_empty() { "." } else { f });
        folders.map(|f| format!("{f}/{name}")).collect()
    };
    let (arguments, environment) = (texts(arguments)?, texts(environment)?);
    let (arguments, environment) = (pointers(&arguments), pointers(&environment));
    if narrow && translator.is_none() {
        // For `uname` to say what their programs expect. It does not matter if it cannot.
        let _ = sys::be_narrow();
    }
    sys::reset_signals();
    // What this process still has open goes away with it.
    sys::close_at_exec(LINE);
    let mut error = io::Error::from_raw_os_error(libc::ENOENT);
    for path in paths {
        let path = text(&path)?;
        // SAFETY: the texts end in NUL and the lists in a null, and they live until the end.
        unsafe {
            match translator {
                None => {
                    libc::execve(path.as_ptr(), arguments.as_ptr(), environment.as_ptr());
                }
                // Whether it can be run, which the translator would not tell so well.
                Some(_) if libc::access(path.as_ptr(), libc::X_OK) != 0 => {}
                Some(translator) => {
                    let opened = program.intel.then(|| opened_program(&path)).flatten();
                    let mut environment = environment.clone();
                    if let Some(told) = &opened {
                        environment.pop();
                        environment.extend(told.iter().map(|t| t.as_ptr()));
                        environment.push(std::ptr::null());
                    }
                    let mut all = if program.intel {
                        let mut all = vec![c"silobox-x86".as_ptr(), path.as_ptr()];
                        // Only with it does it take how it is called.
                        all.extend(opened.is_some().then_some(arguments[0]));
                        all
                    } else {
                        // It takes the program after how it is called.
                        let first = [c"silobox-arm", c"--named"].map(CStr::as_ptr);
                        vec![first[0], first[1], arguments[0], path.as_ptr()]
                    };
                    all.extend(&arguments[1..]);
                    libc::syscall(
                        libc::SYS_execveat,
                        translator.as_raw_fd(),
                        c"".as_ptr(),
                        all.as_ptr(),
                        environment.as_ptr(),
                        libc::AT_EMPTY_PATH,
                    );
                }
            }
        }
        let found = io::Error::last_os_error();
        if !matches!(found.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) {
            error = found;
            if error.raw_os_error() != Some(libc::EACCES) {
                break;
            }
        }
    }
    let (code, why) = match error.raw_os_error() {
        Some(libc::ENOENT) => (127, "not found".to_owned()),
        Some(libc::EACCES) => (126, "it cannot be run".to_owned()),
        _ => (126, error.to_string()),
    };
    Err((format!("{name}: {why}"), Some(code)))
}
