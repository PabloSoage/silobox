//! Command line of silobox.

// In Linux it is its kernel who runs them, and this offers the same.
#[cfg(any(target_os = "linux", target_os = "android"))]
extern crate silobox_engine_native as silobox_engine_linux;

mod app;
mod archive;
mod arguments;
mod attach;
mod audit;
mod build_linux;
mod builder;
mod cards;
mod closed;
mod compose;
mod container;
mod context;
mod control;
mod copy;
mod debug;
mod describe;
mod distro;
mod dockerfile;
mod events;
mod git;
mod given;
mod gzip;
mod hardware;
mod home;
mod lan;
mod lead;
mod linux;
mod log;
mod machine;
mod made_of;
mod manage;
mod mine;
mod more;
mod networks;
mod pcap;
mod ports;
mod profile;
mod quote;
mod recipe;
mod record;
mod resources;
mod rpm;
mod scan;
mod screen;
mod sif;
mod squash;
mod startup;
mod template;
mod trust;
mod ui;
mod unzip;
mod update;
mod usb;
mod view;
mod volumes;
mod watch;

use std::process::ExitCode;

use silobox_engine_windows::{catch_interrupts, interrupted};
use silobox_host::{Credentials, Host, Verdict, ask, checks};
use silobox_oci::Registry;

use crate::arguments::{
    Options, UsageError, parse_build, parse_exec, parse_moment, parse_os, parse_platform,
    parse_run, parse_seconds,
};
use crate::home::{Home, Os, lock_container};
use crate::manage::{Attach, print_line, size};

type Failure = Box<dyn std::error::Error>;

const USAGE: &str = "\
Containers without a virtual machine

Usage: silobox <command>

Containers:
  run      Run a command in a new container
  app      Run a program of another system: a .exe on Linux, one of Linux on Windows
  linux    Run a command of Linux in the current folder, or a shell, in a system
           that stays
  create   Make a container without starting it, with the options of run
  ps       List running containers; -a, all; -q, only identifiers; --filter
           name=TEXT, only those whose name has it, status=running or
           label=NAME[=VALUE];
           --format '{{.Names}}: {{.Status}}', only that, or json
  logs     Print what a container has written; -f, go on; -t, with times;
           --tail N, only the last lines; --since 10m, only the last minutes
  attach   See what a container writes, and write to it if it was made with -i;
           --no-stdin, only see. Ctrl+P Ctrl+Q leaves it if it has a terminal
  exec     Run one more command in a container
  screen   See the screen of a container of `run --screen`, in a window, in a browser, in
           the terminal or from another computer. See help screen
  stop     End containers; -t SECONDS, how long to wait before forcing (10)
  kill     End containers at once; -s SIGNAL, send that one instead (Linux)
  start    Start containers that have ended; -a, and see what one writes; -i, and
           write to it
  pause    Stop containers where they are, without ending them (Linux)
  unpause  Let them go on
  restart  Stop and start containers
  startup  on, off: whether the containers with --restart always start with the
           computer; now, start them; with nothing, tell. In Windows, those of
           Linux images do when you sign in; for the others, --platform windows
  wait     Wait for a container to end and print its exit code
  rm       Delete containers; -f, even if they are running; -v, also their
           volumes without a name
  rename   Give a container another name: rename NAME NEW
  cp       Copy files: cp NAME:PATH HERE, or cp HERE NAME:PATH; - is a tar.
           Those of Windows images have to be running
  inspect  Print everything about containers or images, as the JSON of Docker;
           -f '{{.State.Status}}', only that
  top      List the programs that run in a container
  diff     List the files that a container has changed. One of a Windows image
            has to end first, and for commit too
  export   Write all the files of a container as a tar; -o FILE (Linux)
  commit   Make an image from a container: commit NAME IMAGE; -m TEXT; -a AUTHOR;
           --change 'USER www', as in a Dockerfile
  stats    Print the processor and memory that containers use, once
  port     Tell where the ports of a container are published: port NAME [PORT]
  capture  Save the packets of a container for Wireshark: capture -w FILE NAME;
           also those of this computer, with one of its addresses as NAME
  profile  Tell where the programs of a container spend their time (Linux):
           profile [-t SECONDS] [-o FILE] NAME. See help profile
  audit    Tell what a container of `run --audit FILE` (Linux), or a program of this
           computer (Windows), did with the network, the devices and the files:
           audit FILE. See help audit
  debug    Let gdb or lldb look at a program of a container, instruction by
           instruction (Linux): debug NAME [NUMBER]. See help debug

Images and volumes:
  pull     Download an image; --platform, of this kind, as for run
  build    Build an image from a Dockerfile
  push     Send images to their registry
  tag      Give an image one more name: tag IMAGE NAME
  save     Write images to a file: save -o FILE IMAGE... If it ends with .sif, as Apptainer
           has them, and with --encrypt, only for who has the key: a password in
           APPTAINER_ENCRYPTION_PASSPHRASE, or the public key of RSA in the file of
           APPTAINER_ENCRYPTION_PEM_PATH
  load     Bring the images in a file written by save, or by Docker 25 or later
  import   Make an image from a tar with all its files, such as those of export:
           import FILE IMAGE; -m and --change, as in commit (Linux)
  login    Sign in to a registry: login [-u USER] [REGISTRY]; it asks for the
           password, or reads it from its input
  logout   Forget the password of a registry
  trust    Only take images that somebody has signed with cosign: add PREFIX --key FILE, ls,
           or rm PREFIX. The prefix is a registry, a folder of it or an image, such as
           ghcr.io/me, and the file, a public key. With .sif it is for the files of
           Apptainer, and the key can be of OpenPGP
  sign     Sign a file .sif: sign --key FILE IMAGE.sif, with a private key in PEM
  verify   Tell whether an image is signed, and its digest: verify [--key FILE] IMAGE,
           or a file .sif
  images   List images; -q, only names; --format '{{.Repository}}', only that
  history  Print how an image was made; --no-trunc, with whole lines
  scan     Look for known flaws (CVE) in the packages of an image; it tells osv.dev their names
           and versions. --fixed, only those that a newer version does not have; --severity high,
           only those as bad as that; --fail-on high, ends with 1 if there is one; --packages,
           only what there is, asking nobody; --json
  rmi      Delete images; their files go with the next prune
  volume   ls, create [NAME], inspect NAME..., rm NAME..., or prune: those without
           a name that no container has; with -a, also those with one. create takes
           --label NAME=VALUE, and -o type=none -o o=bind -o device=FOLDER for its
           files to be there; ls, --filter name=PART or label=NAME[=VALUE]
  network  ls, create [--internal] NAME, inspect NAME..., rm NAME..., prune, or
           connect or disconnect NAME CONTAINER: those of --network NAME. For root in
           Linux, create -d macvlan, or ipvlan, -o parent=CARD[.VLAN] --subnet A/BITS
           [--gateway A] [--ip-range A/BITS] NAME is the network of a card
  prune    Delete the files that no image or container uses, and the network if
           there are no containers. First, with --containers, those that have
           ended; with --volumes, the same as volume prune; with -a, the images
           that no container has

Several containers at once, from a compose.yaml:
  compose  up, down, ps, logs, exec, build, stop, start, restart

Other:
  ui       See and manage everything in the terminal, in the manner of lazydocker
  watch    Print how everything is, a line of JSON each second; --once, only one
  events   Tell what happens to containers, images and volumes; --since, --until,
           --filter event=start, --format
  hardware List what else containers can be given: cards with an FPGA, pins...
  usb      List the devices of USB, for the --usb of run, and what containers get
           of each; -q; --format json. usb take DEVICE has the drivers of Windows
           or macOS leave one, for containers to have all of it; give, the opposite
  info     Print how many images, containers and volumes there are, and where
  doctor   Check whether this computer can run containers; changes nothing
  version  Print the version
  update   Put the newest version of silobox in the place of this one; --check,
           only tell which it is and what it brings; --pre, also those to try
  help     Print this, or the options of `run`, `exec`, `build`
           or `compose`

Containers and images of Windows need Windows and administrator rights. Those of
Linux do not.";

const RUN_USAGE: &str = "\
Usage: silobox run [OPTIONS] IMAGE [COMMAND [ARGUMENT...]]

Without -d, the container is deleted when its command ends, and silobox ends
with the same exit code.

  -d                   Leave it running and print its identifier
  --rm                 With -d, delete it when it ends
  -i                   Pass input on
  -t                   Give it a terminal
  --name NAME          Name for the other commands
  -e NAME=VALUE        Set a variable; without =VALUE, copy it from here
  --env-file FILE      Set the variables in a file, one per line
  -u USER              Run as this user, such as ContainerAdministrator
  -w PATH              Directory to start in
  --mine               As one more program of yours: with your user, your folder, the
                       one where you are and, in Linux, the network of this computer.
                       As Apptainer does; it is not for what you do not trust
  --entrypoint PROGRAM Replace the program of the image
  -h, --hostname NAME  Name of the computer inside
  --add-host NAME:IP   Add a name to its hosts file
  --platform SYSTEM    The kind of image: linux or windows. Without it, linux if
                       the image has both. linux/386, for programs of 32 bits,
                       or linux/arm/v7 in processors of ARM, and there also
                       linux/amd64, that is translated
  -v FOLDER:PATH[:ro]  Share a folder, seen as PATH inside; :ro, only to read
  -v NAME:PATH[:ro]    The same with a volume kept by silobox
  -v PATH              The same with one only for this container (Linux)
  -p HOST:CONTAINER    Publish a port on every address of this computer; add
                       /udp for UDP
  -p ADDRESS:HOST:CONTAINER
                       The same only on that address, such as 127.0.0.1 (Linux)
  -p CONTAINER         Publish it on any free port; `silobox port` tells which.
                       Ports can also be ranges: 8000-8009:80-89
  -P                   The same for all those that the image names
  --tmpfs PATH         An empty directory each time it starts (Linux)
  --mount type=bind|volume|tmpfs,source=...,target=...[,readonly]
                       The same as -v and --tmpfs, in more words
  --network nat|none   Connect it through this computer (default) or not at all;
                       in Linux also host: with the network of this computer
  --no-host            Do not let it reach, as host.docker.internal, what only
                       listens inside this computer (Linux images)
  --dns-rule NAME=ADDRESS|none
                       What a name is for it, whatever its servers say; *.NAME is for
                       all that end so, and none that it does not exist
  --proxy URL|@FILE    All its connections go by http://[USER:PASSWORD@]HOST:PORT or
                       socks5://..., without its programs knowing it. The proxy looks
                       for the names, and nothing goes out in another way
  --no-proxy LIST      Names, addresses and networks that do not go by it
  --sandbox            For what you do not trust (Linux images): a root without
                       rights, files that cannot change but in /tmp and volumes,
                       no network but internal ones, 512 processes and, in Linux,
                       fewer calls to its kernel. Say how much memory with -m
  --isolation vm       It has a Linux of its own, in a small machine on the hypervisor of
                       the system
  --isolation kernel   Its programs do not reach the kernel of this computer: silobox
                       serves their system calls. Slower. In Windows and macOS it
                       is always so (Linux images)
  --init               Its first program ends with the signals that end any other,
                       and what others leave is taken care of (Linux images)
  --read-only          Nobody can change its files, but for volumes and --tmpfs
  --pids-limit N       The most processes it may have, counting their threads
  --security-opt no-new-privileges
                       No program has more rights than who starts it
  --network NAME       The same as nat, but only with those of the same NAME, that
                       find each other by theirs; --network-alias adds one more.
                       It can be given several times. One made with `silobox
                       network create --internal` has no way out at all
  --ip ADDRESS         Always this one, from 172.30.0.3 to 172.30.0.254 (Linux)
  -l, --label NAME=VALUE
                       Something to find it by, with `ps --filter`
  --pull always        Look for a newer image first
  -m, --memory SIZE    The most memory it may use, such as 512m or 2g
  --cpus NUMBER        The most processors it may use, such as 1.5
  --gpus all           Share the graphics cards; or only some, as device=0
  --usb DEVICE         Give it a device of USB: all of them, a kind (0403:6001, and
                       :SERIAL for only one) or what is in a place (1-4), as
                       `silobox usb` tells. It can be plugged in later
  --usb-only-read      Those devices can only be asked and read: what would change
                       them, or is not known, does not reach them (Linux images,
                       in Windows and macOS)
  --restart POLICY     When its program ends: no (default), always, on-failure,
                       or on-failure:TIMES
  --stop-signal NAME   The signal that asks its program to end (Linux)
  --profile FILE       When it ends, write there where its time went; see
                       help profile (Linux)
  --screen             Give it a screen that is there also when nobody looks, for its programs
                       with windows; `silobox screen` opens it (Linux)
  --audit FILE         Write there all that it does with the network, the devices
                       and the files of this computer; see help audit (Linux)
  --stop-timeout N     Seconds that it has then, instead of 10
  --health-cmd LINE    Check that it is well with this command
  --health-interval, --health-timeout, --health-start-period TIME
                       Such as 30s or 1m
  --health-retries N   Failures in a row that mean it is not well
  --no-healthcheck     Do not check it, even if the image says how

Only when silobox runs in Linux:
  --cap-add, --cap-drop RIGHT
                       Give its root one more right, such as NET_ADMIN, or take
                       it away; ALL, every one
  --privileged         All the rights, and nothing hidden. Even so, its root is
                       not the one of this computer, if you are not
  --security-opt mitigations=off
                       With --isolation vm: its Linux does not protect some programs of the
                       container from others against the faults of processors; it calls faster
  --security-opt seccomp=unconfined
                       Let it ask its kernel for anything
  --device PATH[:PATH] Give it a device of this computer, or a folder of them
  --hardware KIND[=NAME,...]
                       Give it all that there is of a kind, or only some: fpga,
                       uio (what is in the AXI bus of the processor), gpio, i2c,
                       spi, serial, jtag, iio, pwm or vfio. `silobox hardware`
                       lists them. Those of USB, with --usb
  --shm-size SIZE      The most that /dev/shm holds (64m)
  --memory-swap SIZE   The most memory together with that in the disk
  --cpuset-cpus LIST   The processors it uses, such as 0-3,8
  --ulimit NAME=N[:N]  A limit for each process, such as nofile=1024:4096
  --sysctl NAME=VALUE  A setting of Linux only for it, such as net.core.somaxconn
  --group-add GROUP    One more group for its user
  --dns ADDRESS        Who to ask for names
  --dns-search NAME    Where to look for names that are not whole; . for nowhere
  --dns-option OPTION  How to look for them, such as ndots:2";

const PROFILE_USAGE: &str = "\
Usage: silobox profile [OPTIONS] CONTAINER
       silobox profile --read FILE [OPTIONS]
       silobox profile --compare BEFORE AFTER

Looks many times per second at where each thread that is running is, and tells
which functions take the time. Programs run as always meanwhile, and nothing has
to be changed or installed in them. To see one from its start to its end, use
the --profile FILE of run.

  -t SECONDS       For how long (10); Ctrl+C ends before
  -r RATE          Samples per second of each thread (997)
  -n LINES         How many functions to print (25)
  -o FILE          Write it to a file, and only a few lines here
  --format FORMAT  How, if the name of the file does not say it:
                   svg     a flame graph, for any browser
                   json    all of it, for --read and --compare
                   text    all the functions
                   folded  stacks for other tools, such as speedscope
                   perf    as perf script
                   chrome  what each thread did at each moment, for Perfetto
  --read FILE      One that was written as json, to print it or write it again
  --compare        Tell what has changed between two of them";

const DEBUG_USAGE: &str = "\
Usage: silobox debug [OPTIONS] CONTAINER [NUMBER]
       silobox debug [OPTIONS] CONTAINER -- PROGRAM [ARGUMENT...]

Lets a debugger of this computer look at one of the programs of a container, or
at a new one from its first instruction: stop it, see and change its registers
and its memory, and go on one instruction at a time. Nothing has to be in the
image. NUMBER is the one that it has inside; without it, the first program.

It talks as gdbserver does, over its input and output. In gdb:

  target remote | silobox debug CONTAINER

  -p PORT  Wait in this port of this computer instead, for one debugger.
           In lldb, then: gdb-remote PORT";

const EXEC_USAGE: &str = "\
Usage: silobox exec [OPTIONS] CONTAINER COMMAND [ARGUMENT...]

  -d             Do not wait for it (Linux)
  -i             Pass input on
  -t             Give it a terminal
  -e NAME=VALUE  Set a variable
  -u USER        Run as this user
  -w PATH        Directory to start in";

const BUILD_USAGE: &str = "\
Usage: silobox build -t NAME [OPTIONS] FOLDER
       silobox build -t NAME [OPTIONS] - < DOCKERFILE_OR_ARCHIVE

  -t NAME                 Name of the image
  -f FILE                 The Dockerfile, if it is not FOLDER\\Dockerfile, or
                          - to read it from the input
  -q                      Print only the name of the image, unless it fails
  --build-arg NAME=VALUE  Set a variable declared with ARG; may be repeated
  --target STAGE          Build only up to this stage
  --no-cache              Do again even what was done before
  --network nat|none      Network for the RUN steps (nat)
  --platform SYSTEM       linux, linux/386, linux/arm/v7 or windows, if what it
                          starts from has several
  --secret id=NAME,src=FILE
                          A file for RUN --mount=type=secret

Only with Linux images: RUN --mount, here-documents, and ADD with addresses or
archives.";

const COMPOSE_USAGE: &str = "\
Usage: silobox compose [-f FILE] [-p PROJECT] COMMAND

  up [-d] [--build] [SERVICE...]      Start services, and first those they need.
                                      Without -d, print what they write and stop
                                      them with Ctrl+C
  down [-v] [-t SECONDS]              Stop and delete the containers; -v, also the
                                      volumes
  ps                                  List the containers
  logs [-f] [SERVICE...]              Print what they have written
  exec [OPTIONS] SERVICE COMMAND...   Run one more command
  build [SERVICE...]                  Build the images
  stop, restart [-t SECONDS] [SERVICE...]
  start, pause, unpause [SERVICE...]
  config [SERVICE...]                 Print how silobox understands the file

Services find each other by name. What the file asks for and silobox cannot do is
refused, or reported and left out.";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    // The programs that `audit` looks at are not in containers, and with those would not get their rights.
    // And ssh has to be of the user, to find their keys.
    let is_alone = arguments.first().is_some_and(|command| {
        let is_far = || arguments.iter().any(|a| a.starts_with("ssh://"));
        command == "audit" || command == "screen" && is_far()
    });
    if !is_alone
        && let Err(error) = silobox_engine_linux::prepare(lan::is_used() || volumes::are_mounted())
    {
        eprintln!("silobox: {error}");
        return ExitCode::from(125);
    }
    let result = match arguments.split_first() {
        Some((command, rest)) => dispatch(command, rest),
        None => {
            print_line(USAGE);
            Ok(ExitCode::SUCCESS)
        }
    };
    result.unwrap_or_else(|error| {
        eprintln!("silobox: {error}");
        if error.is::<UsageError>() {
            eprintln!("Try: silobox help");
            return ExitCode::from(2);
        }
        // Failures of silobox itself, as in Docker, to tell them from the program's.
        ExitCode::from(125)
    })
}

/// What `run` and `create` are asked for, with what has to be looked for in this computer.
fn whole_run(rest: &[String]) -> Result<arguments::Run, Failure> {
    let mut run = parse_run(rest)?;
    if run.mine {
        mine::apply(&mut run.request)?;
    }
    if let Some(name) = sif::as_image(&run.request.image)? {
        run.request.image = name;
    }
    Ok(run)
}

fn dispatch(command: &str, rest: &[String]) -> Result<ExitCode, Failure> {
    match command {
        // As Docker calls them too.
        "container" | "image" | "system" => {
            let Some((what, rest)) = rest.split_first() else {
                return Err(UsageError(format!("{command} needs a command")).into());
            };
            let what = match (command, what.as_str()) {
                ("container", "ls" | "list") => "ps",
                ("image", "ls" | "list") => "images",
                ("image", "rm") => "rmi",
                ("image", "prune") => "prune",
                ("system", "info" | "df") => "info",
                ("system", "events") => "events",
                ("container", "prune") => {
                    Options::parse(rest, &["-f", "--force"], &[])?.names(0..=0)?;
                    for home in Home::all()? {
                        home.remove_ended()?;
                    }
                    return Ok(ExitCode::SUCCESS);
                }
                ("system", "prune") => {
                    return dispatch("prune", &[&["--containers".into()], rest].concat());
                }
                ("container", "run" | "exec" | "logs" | "stop" | "restart" | "start" | "wait")
                | ("container", "rm" | "inspect" | "port" | "stats" | "kill" | "rename" | "cp")
                | ("container", "create" | "top" | "diff" | "export" | "commit")
                | ("container", "attach" | "pause" | "unpause")
                | ("image", "import")
                | ("image", "pull" | "push" | "tag" | "save" | "load" | "build")
                | ("image", "inspect" | "history" | "scan") => what,
                _ => return Err(UsageError(format!("unknown command: {command} {what}")).into()),
            };
            return dispatch(what, rest);
        }
        "create" => {
            let run = whole_run(rest)?;
            if run.behind {
                return Err(UsageError("create has no -d".into()).into());
            }
            let home = Home::for_image(&run.request.image.parse()?, run.platform)?;
            print_line(&home.create(&run.request)?);
        }
        "run" => {
            let run = whole_run(rest)?;
            let reference = run.request.image.parse()?;
            let home = Home::for_image(&reference, run.platform)?;
            if run.request.settings.screen {
                app::make(&screen::image(), screen::HOW, app::OWN, None)?;
            }
            if !run.behind {
                if run.request.settings.restart != record::Restart::No {
                    return Err(UsageError("--restart needs -d".into()).into());
                }
                return home.run(&run.request);
            }
            print_line(&home.run_behind(&run.request)?);
        }
        "app" => {
            return match app::app(rest)? {
                // Its screen stays until then.
                Some(run) => {
                    let done = dispatch("run", &run.arguments);
                    drop(run.screen);
                    done
                }
                None => Ok(ExitCode::SUCCESS),
            };
        }
        "linux" => return distro::linux(rest),
        "screen" => return view::screen(rest),
        "exec" => {
            let exec = parse_exec(rest)?;
            return Home::having(&exec.container)?.0.exec(&exec);
        }
        "ps" => {
            let options = Options::parse(rest, &["-a", "-q"], &["--filter", "--format"])?;
            options.names(0..=0)?;
            let filter = options.value("--filter").map(parse_filter).transpose()?;
            // Those that have ended are looked for among all.
            let all = options.has("-a") || matches!(filter, Some(("status", _)));
            Home::list(
                &Home::all()?,
                all,
                options.has("-q"),
                options.value("--format"),
                |record, status| match filter {
                    Some(("label", text)) => {
                        let (name, value) = text.split_once('=').unwrap_or((text, ""));
                        let label = record.settings.labels.get(name);
                        label.is_some_and(|l| !text.contains('=') || l == value)
                    }
                    Some(("name", text)) => record.name.as_ref().is_some_and(|n| n.contains(text)),
                    Some((_, text)) => status == text,
                    None => true,
                },
            )?;
        }
        "logs" => {
            let options = Options::parse(rest, &["-f", "-t"], &["--tail", "-n", "--since"])?;
            let last = options.value("--tail").or(options.value("-n"));
            let last = last.filter(|&text| text != "all").map(|text| {
                let bad = |_| UsageError(format!("not a number of lines: {text}"));
                text.parse::<usize>().map_err(bad)
            });
            let since = options.value("--since").map(parse_moment).transpose()?;
            let part = log::Part {
                last: last.transpose()?,
                since: since.unwrap_or(0),
            };
            let names = options.names(1..=1)?;
            let (home, record) = Home::having(&names[0])?;
            home.logs(&record.id, part, options.has("-f"), options.has("-t"))?;
        }
        "stop" | "restart" => {
            let options = Options::parse(rest, &[], &["-t"])?;
            let names = options.names(1..=usize::MAX)?;
            let seconds = options.value("-t").map(parse_seconds).transpose()?;
            each(names, |name| {
                let (home, record) = Home::having(name)?;
                home.stop(&record, seconds)?;
                if command == "restart" {
                    home.start(&record)?;
                }
                Ok(())
            })?;
        }
        "start" => {
            let flags = ["-a", "--attach", "-i", "--interactive"];
            let options = Options::parse(rest, &flags, &[])?;
            let input = options.has("-i") || options.has("--interactive");
            if input || options.has("-a") || options.has("--attach") {
                let (home, record) = Home::having(&options.names(1..=1)?[0])?;
                let since = log::milliseconds();
                home.start(&record)?;
                let how = Attach {
                    since: Some(since),
                    input,
                    signals: true,
                };
                return home.attach(&home.find(&record.id)?, &how);
            }
            let names = options.names(1..=usize::MAX)?;
            each(names, |name| {
                let (home, record) = Home::having(name)?;
                home.start(&record)
            })?;
        }
        "attach" => {
            let options = Options::parse(rest, &["--no-stdin"], &["--sig-proxy"])?;
            let (home, record) = Home::having(&options.names(1..=1)?[0])?;
            let how = Attach {
                since: None,
                input: !options.has("--no-stdin"),
                signals: options.value("--sig-proxy") != Some("false"),
            };
            return home.attach(&record, &how);
        }
        "pause" | "unpause" => {
            let options = Options::parse(rest, &[], &[])?;
            each(options.names(1..=usize::MAX)?, |name| {
                let (home, record) = Home::having(name)?;
                home.pause(&record, command == "pause")
            })?;
        }
        "startup" => {
            let options = Options::parse(rest, &[], &["--platform"])?;
            let os = options.value("--platform").map(parse_os).transpose()?;
            let os = os.unwrap_or(Os::Linux);
            match options.names(0..=1)?.first().map(String::as_str) {
                None => print_line(if startup::is_on(os)? { "on" } else { "off" }),
                Some("on") => startup::turn_on(os)?,
                Some("off") => startup::turn_off(os)?,
                Some("now") => Home::of(os)?.start_all()?,
                Some(other) => return Err(UsageError(format!("not expected: {other}")).into()),
            }
        }
        "kill" => {
            let options = Options::parse(rest, &[], &["-s", "--signal"])?;
            let signal = options.value("-s").or(options.value("--signal"));
            each(options.names(1..=usize::MAX)?, |name| {
                let (home, record) = Home::having(name)?;
                home.kill(&record, signal.unwrap_or("KILL"))
            })?;
        }
        "rename" => {
            let options = Options::parse(rest, &[], &[])?;
            let names = options.names(2..=2)?;
            let (home, record) = Home::having(&names[0])?;
            home.rename(&record, &names[1])?;
        }
        "cp" => {
            // A `-` alone is a file here, and not an option.
            let [from, to] = rest else {
                return Err(UsageError("cp needs two paths".into()).into());
            };
            copy::copy(from, to)?;
        }
        "wait" => {
            let options = Options::parse(rest, &[], &[])?;
            let names = options.names(1..=1)?;
            let (home, record) = Home::having(&names[0])?;
            print_line(&home.wait(&record.id)?.to_string());
        }
        "rm" => {
            let options = Options::parse(rest, &["-f", "-v"], &[])?;
            let names = options.names(1..=usize::MAX)?;
            each(names, |name| {
                let (home, record) = Home::having(name)?;
                home.remove(&record, options.has("-f"))?;
                if options.has("-v") {
                    home.discard_volumes(&record)?;
                }
                Ok(())
            })?;
        }
        "inspect" => resources::inspect(rest, |name| match Home::having(name) {
            Ok((home, record)) => Ok(describe::container(&home, &record)),
            // Containers go first, as in Docker.
            Err(error) => match name.parse().map(|r| Home::having_image(&r)) {
                Ok(Ok(home)) => describe::image(&home, name),
                _ => match resources::volume_or_network(name)? {
                    Some(value) => Ok(value),
                    None => Err(error),
                },
            },
        })?,
        "top" | "diff" => {
            let options = Options::parse(rest, &[], &[])?;
            let (home, record) = Home::having(&options.names(1..=1)?[0])?;
            if command == "top" {
                home.top(&record)?;
            } else {
                home.diff(&record)?;
            }
        }
        "export" => {
            let options = Options::parse(rest, &[], &["-o"])?;
            let (home, record) = Home::having(&options.names(1..=1)?[0])?;
            home.export(&record, options.value("-o"))?;
        }
        "commit" => {
            let named = ["-m", "--message", "-a", "--author", "-c", "--change"];
            let options = Options::parse(rest, &[], &named)?;
            let names = options.names(2..=2)?;
            let (home, record) = Home::having(&names[0])?;
            let note = options.value("-m").or(options.value("--message"));
            let note = note.unwrap_or("silobox commit");
            let author = options.value("-a").or(options.value("--author"));
            let changes = changes_of(&options);
            print_line(&home.commit(&record, &names[1], note, author, &changes)?);
        }
        "import" => {
            let named = ["-m", "--message", "-c", "--change"];
            let options = Options::parse(rest, &[], &named)?;
            let names = options.names(2..=2)?;
            let note = options.value("-m").or(options.value("--message"));
            let note = note.unwrap_or("silobox import");
            print_line(&Home::import(
                &names[0],
                &names[1],
                note,
                &changes_of(&options),
            )?);
        }
        "history" => {
            let options = Options::parse(rest, &["--no-trunc"], &[])?;
            let name = &options.names(1..=1)?[0];
            let home = Home::having_image(&name.parse()?)?;
            more::history(&home, name, options.has("--no-trunc"))?;
        }
        "scan" => {
            if scan::scan(rest)? {
                return Ok(ExitCode::from(1));
            }
        }
        "update" => update::update(rest)?,
        "usb" => usb::usb(rest)?,
        "hardware" => hardware::hardware(rest)?,
        "info" => {
            Options::parse(rest, &[], &[])?.names(0..=0)?;
            more::info()?;
        }
        "port" => {
            let options = Options::parse(rest, &[], &[])?;
            let names = options.names(1..=2)?;
            let (_, record) = Home::having(&names[0])?;
            for line in ports::tell(&record.settings.ports, names.get(1).map(String::as_str))? {
                print_line(&line);
            }
        }
        "stats" => {
            // It is always so, but those who come from Docker write it.
            let options = Options::parse(rest, &["--no-stream"], &[])?;
            let names = options.names(0..=usize::MAX)?;
            names.iter().try_for_each(|n| Home::having(n).map(drop))?;
            Home::stats(&Home::all()?, names)?;
        }
        "capture" => {
            let options = Options::parse(rest, &[], &["-w"])?;
            let names = options.names(1..=1)?;
            pcap::capture(&names[0], options.value("-w").unwrap_or("-"))?;
        }
        "profile" => profile::profile(rest)?,
        "audit" => return audit::audit(rest),
        "debug" => return debug::debug(rest),
        "pull" => {
            let options = Options::parse(rest, &[], &["--platform"])?;
            let names = options.names(1..=1)?;
            let reference = names[0].parse()?;
            let home = Home::for_image(
                &reference,
                options
                    .value("--platform")
                    .map(parse_platform)
                    .transpose()?,
            )?;
            let _using = home.using()?;
            home.pull(&reference)?;
            print_line(&reference.to_string());
        }
        "push" => {
            let options = Options::parse(rest, &[], &[])?;
            let names = options.names(1..=usize::MAX)?;
            each(names, |name| Home::having_image(&name.parse()?)?.push(name))?;
        }
        "tag" => {
            let options = Options::parse(rest, &[], &[])?;
            let names = options.names(2..=2)?;
            Home::having_image(&names[0].parse()?)?.tag(&names[0], &names[1])?;
        }
        "save" => {
            let options = Options::parse(rest, &["--encrypt"], &["-o"])?;
            let encrypt = options.has("--encrypt");
            let file = options
                .value("-o")
                .ok_or_else(|| UsageError("save needs a file: -o FILE".into()))?;
            let names = options.names(1..=usize::MAX)?;
            let home = Home::having_image(&names[0].parse()?)?;
            if file.ends_with(".sif") {
                let [name] = names else {
                    return Err(UsageError("a .sif has only one image".into()).into());
                };
                home.save_sif(name, file.as_ref(), encrypt)?;
            } else if encrypt {
                return Err(UsageError("--encrypt is only for files .sif".into()).into());
            } else {
                home.save(names, file.as_ref())?;
            }
        }
        "load" => {
            // -i, as in Docker, or the file alone.
            let options = Options::parse(rest, &["-q", "--quiet"], &["-i", "--input"])?;
            let names = options.names(0..=1)?;
            let file = options
                .value("-i")
                .or(options.value("--input"))
                .or(names.first().map(String::as_str))
                .ok_or_else(|| UsageError("load needs a file".into()))?;
            if sif::is_sif(file.as_ref()) {
                print_line(&sif::load_file(file.as_ref())?);
                return Ok(ExitCode::SUCCESS);
            }
            for name in Home::load(file.as_ref())? {
                print_line(&name);
            }
        }
        "login" => {
            let options = Options::parse(rest, &["--password-stdin"], &["-u"])?;
            let names = options.names(0..=1)?;
            let registry = names.first().map_or("docker.io", String::as_str);
            let user = match options.value("-u") {
                Some(user) => user.to_owned(),
                None => ask("User", false)?,
            };
            let password = ask("Password", true)?;
            let known = Credentials { user, password };
            let pair = (known.user.clone(), known.password.clone());
            Registry::new(move |_| Some(pair.clone())).check(registry)?;
            known.save(registry)?;
            print_line(&format!("signed in to {registry}"));
        }
        "logout" => {
            let options = Options::parse(rest, &[], &[])?;
            let names = options.names(0..=1)?;
            let registry = names.first().map_or("docker.io", String::as_str);
            if !Credentials::forget(registry)? {
                return Err(format!("not signed in to {registry}").into());
            }
        }
        "build" => {
            let mut build = parse_build(rest)?;
            let name = if build.quiet {
                build_quietly(rest)?
            } else {
                let _given = given::Given::take(&mut build, std::io::stdin())?;
                Home::build_image(&build)?
            };
            print_line(&name);
        }
        "compose" => return compose::compose(rest),
        "images" => {
            let options = Options::parse(rest, &["-q"], &["--format"])?;
            options.names(0..=0)?;
            Home::list_images(&Home::all()?, options.has("-q"), options.value("--format"))?;
        }
        "rmi" => {
            // Images are never kept because of a container, so all that -f does is to let them be missing.
            let options = Options::parse(rest, &["-f", "--force"], &[])?;
            let is_forced = options.has("-f") || options.has("--force");
            let names = options.names(1..=usize::MAX)?;
            each(names, |name| match Home::having_image(&name.parse()?) {
                Err(_) if is_forced => Ok(()),
                home => home?.remove_image(name),
            })?;
        }
        "trust" => trust::trust(rest)?,
        "sign" => trust::sign(rest)?,
        "verify" => trust::verify(rest)?,
        "volume" => resources::volume(rest)?,
        "network" => resources::network(rest)?,
        "events" => {
            let named = ["--since", "--until", "--filter", "--format"];
            let options = Options::parse(rest, &[], &named)?;
            options.names(0..=0)?;
            let moment = |name| options.value(name).map(parse_moment).transpose();
            let mut wanted = events::Wanted {
                since: moment("--since")?,
                until: moment("--until")?,
                format: options.value("--format"),
                ..events::Wanted::default()
            };
            for filter in options.all("--filter") {
                wanted.filter(filter)?;
            }
            events::show(&Home::all()?, wanted)?;
        }
        "ui" => {
            Options::parse(rest, &[], &[])?.names(0..=0)?;
            ui::run()?;
        }
        "watch" => {
            let options = Options::parse(rest, &["--once"], &[])?;
            options.names(0..=0)?;
            catch_interrupts()?;
            watch::watch(options.has("--once"))?;
        }
        "prune" => {
            // It never asks.
            let flags = ["--containers", "--volumes", "-a", "--all", "-f", "--force"];
            let options = Options::parse(rest, &flags, &[])?;
            options.names(0..=0)?;
            let mut freed = 0;
            for home in Home::all()? {
                if options.has("--containers") {
                    home.remove_ended()?;
                }
                if options.has("--volumes") {
                    home.prune_volumes(false)?
                        .iter()
                        .for_each(|n| print_line(n));
                }
                if options.has("-a") || options.has("--all") {
                    home.remove_unused_images()?
                        .iter()
                        .for_each(|n| print_line(n));
                }
                freed += home.prune()?;
            }
            print_line(&format!(
                "{} of downloads deleted, and the layers unpacked from them",
                size(freed)
            ));
        }
        "doctor" => {
            Options::parse(rest, &[], &[])?.names(0..=0)?;
            return Ok(doctor());
        }
        "version" | "--version" | "-V" => {
            print_line(&format!("silobox {}", env!("CARGO_PKG_VERSION")));
        }
        "help" | "--help" | "-h" => print_line(match rest.first().map(String::as_str) {
            Some("run") => RUN_USAGE,
            Some("app") => app::USAGE,
            Some("linux") => distro::USAGE,
            Some("screen") => view::USAGE,
            Some("exec") => EXEC_USAGE,
            Some("profile") => PROFILE_USAGE,
            Some("audit") => audit::USAGE,
            Some("debug") => DEBUG_USAGE,
            Some("build") => BUILD_USAGE,
            Some("compose") => COMPOSE_USAGE,
            _ => USAGE,
        }),
        // Not for people: it starts the programs of containers that see only some cards.
        cards::COMMAND => return Ok(ExitCode::from(cards::run()? as u8)),
        // Nor these: they are for the containers of Windows images with `--sandbox`.
        closed::COMMAND => return Ok(ExitCode::from(closed::run()? as u8)),
        closed::OPEN => closed::open(rest)?,
        lead::COMMAND => lead::run(rest)?,
        // Not for people: it runs inside the containers of `build`.
        "place" => {
            let [plan] = rest else {
                return Err(UsageError("place needs a plan".into()).into());
            };
            context::place(std::path::Path::new(plan))?;
        }
        // Nor this: it does a `RUN` of Linux.
        "step" => {
            let [file] = rest else {
                return Err(UsageError("step needs a file".into()).into());
            };
            return build_linux::run(std::path::Path::new(file));
        }
        // These two are not for people either: `run` uses them.
        "discard" | "supervise" => {
            let [os, id, again @ ..] = rest else {
                return Err(UsageError(format!("{command} needs a container")).into());
            };
            let home = Home::of(parse_os(os)?)?;
            if command == "supervise" {
                home.supervise(id, !again.is_empty())?;
            } else {
                discard(&home, id)?;
            }
        }
        // Each of the processes that run the programs of a Linux container.
        silobox_engine_linux::WORKER => silobox_engine_linux::worker(rest)?,
        _ => return Err(UsageError(format!("unknown command: {command}")).into()),
    }
    Ok(ExitCode::SUCCESS)
}

/// Which containers to list: `name=TEXT` or `status=TEXT`.
fn parse_filter(text: &str) -> Result<(&str, &str), UsageError> {
    text.split_once('=')
        .filter(|(what, _)| matches!(*what, "name" | "status" | "label"))
        .ok_or_else(|| UsageError(format!("not a filter such as name=web: {text}")))
}

/// Does the same for each name and prints those that went well. One that fails does not stop
/// the others.
fn each(names: &[String], f: impl Fn(&str) -> Result<(), Failure>) -> Result<(), Failure> {
    let mut failed = None;
    for name in names {
        match f(name) {
            Ok(()) => print_line(name),
            Err(error) => {
                if let Some(earlier) = failed.replace(error) {
                    eprintln!("silobox: {earlier}");
                }
            }
        }
    }
    failed.map_or(Ok(()), Err)
}

/// The lines of a Dockerfile given with `--change`.
fn changes_of(options: &Options) -> Vec<&str> {
    let all = options.all("-c").iter().chain(options.all("--change"));
    all.map(String::as_str).collect()
}

/// Builds an image without a word, unless it fails: then it tells all. It takes another process,
/// as what the steps run writes straight to the output.
fn build_quietly(rest: &[String]) -> Result<String, Failure> {
    let rest = rest
        .iter()
        .filter(|word| *word != "-q" && *word != "--quiet");
    let mut child = std::process::Command::new(std::env::current_exe()?);
    let done = child
        .arg("build")
        .args(rest)
        .stdin(std::process::Stdio::inherit())
        .output()?;
    if !done.status.success() {
        use std::io::Write as _;
        std::io::stderr().write_all(&done.stdout)?;
        std::io::stderr().write_all(&done.stderr)?;
        return Err("the image could not be built".into());
    }
    let text = String::from_utf8_lossy(&done.stdout);
    Ok(text.lines().last().unwrap_or_default().to_owned())
}

/// Deletes a container once its silobox lets go of it.
fn discard(home: &Home, id: &str) -> Result<(), Failure> {
    if id.len() != 32 {
        return Err("not a container".into());
    }
    home::number(id)?;
    let path = home.container(id);
    let mut tries = 0;
    let _lock = loop {
        match lock_container(&path) {
            Err(_) if tries < 1000 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            lock => break lock?,
        }
    };
    home.discard(id)
}

fn doctor() -> ExitCode {
    let checks = checks(&Host::probe());
    for check in &checks {
        let mark = match check.verdict {
            Verdict::Ok => "ok",
            Verdict::Warn => "warn",
            Verdict::Fail => "FAIL",
        };
        print_line(&format!("{mark:<5} {:<19} {}", check.name, check.detail));
    }
    if checks.iter().any(|c| c.verdict == Verdict::Fail) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
