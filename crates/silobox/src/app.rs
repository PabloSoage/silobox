//! `silobox app`: a program of another system, in a container made for it.
//!
//! It only puts together what to say to `run`: an image that can start it, its folder, those of
//! the files that it is given, and the screen.

use std::fs::File;
use std::io::{self, IsTerminal, Read, Seek, SeekFrom};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::Failure;
use crate::arguments::{Options, UsageError};
use crate::screen::{self, Screen};

/// How it is used.
pub const USAGE: &str = "\
Run a program of another system, with its folder, the current one, and those of the
files that it is given

Usage: silobox app [OPTION...] FILE [ARGUMENT...]

Those of Windows (.exe, .msi, .bat) run with Wine, on Linux and Android. The first time it is
put in an image. Those of Linux run in Debian, or in the image that you say. Applications of
Android (.apk) run with Android Translation Layer, which has only a part of what Android has:
some work, and many do not yet. Those of macOS without windows run with Darling, on Linux and
Windows, if they are for Intel. All have to be for the processor of this computer; also those of 32 bits,
but for Windows on ARM.

What programs install and their settings stay in the volumes app-windows, app-linux, app-macos
and app-android: delete them to start again. Windows are shown in the X server or the Wayland of the
computer, or, if it has none, in a window of silobox.

      --image IMAGE    Use this one
      --screen         Show its windows in one of silobox in any case. It cannot see the others
                       of the computer, nor what is written in them
  -e, -v, -p, --gpus, --network
                       As in run
      --dry-run        Only print what it would run";

/// The image with Wine.
const WINE: &str = "silobox-wine";
/// How it is made. Its folder is made there, for Wine not to stop to ask if it has to bring what
/// programs of .NET and web pages need.
const WITH_WINE: &str = "FROM alpine:edge
RUN apk add -q --no-cache -X https://dl-cdn.alpinelinux.org/alpine/edge/community \\
    wine gnutls font-dejavu mesa-gl mesa-vulkan-swrast vulkan-loader libxcursor libxrandr libxi
ENV WINEDEBUG=-all WINEPREFIX=/root/.wine
RUN WINEDLLOVERRIDES='mscoree,mshtml=' wineboot -i >/dev/null 2>&1 && wineserver -w
";

/// Tells Wine how many points there are in an inch, or nothing for what it had. It has no other
/// place for it, and what somebody has chosen stays.
const TELL_WINE: &str = r#"r=$WINEPREFIX/user.reg m=$WINEPREFIX/silobox-dots
s='/^\[Control Panel\\\\Desktop\]/,/^$/'
if [ -e "$m" ] || ! sed -n "$s p" "$r" | grep -q '^"LogPixels"='; then
    sed -i "$s"'{/^"LogPixels"=/d;}' "$r"
    rm -f "$m"
    if [ -n "$1" ]; then
        sed -i "$s"'{s/^#time=.*/&\n"LogPixels"=dword:'"$(printf %08x "$1")/;}" "$r"
        touch "$m"
    fi
fi
shift
exec "$@""#;

/// The image for the applications of Android, with its virtual machine for Java and what it has in
/// place of its libraries.
const ANDROID: &str = "silobox-android";
/// The same for those that only have libraries of 32 bits.
const NARROW_ANDROID: &str = "silobox-android-32";
const WITH_ANDROID: &str = "FROM alpine:edge
RUN apk add -q --no-cache -X https://dl-cdn.alpinelinux.org/alpine/edge/community \\
    -X https://dl-cdn.alpinelinux.org/alpine/edge/testing \\
    android-translation-layer dbus font-dejavu mesa-dri-gallium mesa-egl mesa-gles libpulse
";

/// The image for the programs of macOS: Darling, with the libraries that it has written again. It is
/// brought from where its authors publish it.
const MAC: &str = "silobox-macos";
const WITH_MAC: &str = "FROM ubuntu:24.04
ADD https://github.com/darlinghq/darling/releases/download/v0.1.20260608/debs_20260608.zip /tmp/d.zip
RUN echo '27469ef3932da2e91dd7fb34b70e3628a3e54b7af9fb5480051f44af35eca1fd  /tmp/d.zip' | sha256sum -c \\
    && cd /tmp && apt-get update -qq && apt-get install -yqq unzip >/dev/null 2>&1 && unzip -q d.zip && cd debs_* \\
    && apt-get install -yqq --no-install-recommends ./darling-core_*.deb ./darling-system_*.deb ./darling-cli_*.deb \\
        ./darling-cli-gui-common_*.deb ./darling-cli-python2-common_*.deb >/dev/null 2>&1 \\
    && rm -rf /tmp/d* /var/lib/apt/lists/*
";
/// Where its programs see the files of the container.
const FROM_MAC: &str = "/Volumes/SystemRoot";
/// Starts it before, as then it complains of limits that nobody can change here.
/// The first one starts all the rest, and only looks once each second whether it is there.
const START_MAC: &str = "s=/root/.darling/var/run/shellspawn.sock
rm -f $s
darling shell true >/dev/null 2>&1 &
while [ ! -S $s ] && kill -0 $! 2>/dev/null; do sleep 0.01; done
sleep 0.01
exec darling shell \"$@\"";

/// The system and the processor that a program is for. The number is the one that its files have for
/// the processor, or 0 if any is right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Windows(u16),
    Linux(u16),
    /// The number is the one that Linux has for the processor.
    Mac(u16),
    Android(u16),
}

/// The processor that an application of Android has libraries for: the one of this computer if it
/// is one of them, and 0 if it has none.
fn libraries(file: &mut File) -> io::Result<u16> {
    // What it has is told at the end, before a note that can take this.
    let size = file.seek(SeekFrom::End(0))?;
    file.seek(SeekFrom::Start(size.saturating_sub(22 + 0xffff)))?;
    let mut end = Vec::new();
    file.read_to_end(&mut end)?;
    let Some(at) = end.windows(4).rposition(|w| w == b"PK\x05\x06") else {
        return Ok(0);
    };
    let number = |bytes: &[u8], at: usize| {
        let bytes = bytes.get(at..at + 4).and_then(|b| b.try_into().ok());
        u32::from_le_bytes(bytes.unwrap_or_default())
    };
    file.seek(SeekFrom::Start(number(&end, at + 16).into()))?;
    let mut list = Vec::new();
    let most = u64::from(number(&end, at + 12)).min(64 << 20);
    file.take(most).read_to_end(&mut list)?;
    let mut left = &*list;
    let mut found = Vec::new();
    while left.starts_with(b"PK\x01\x02") && left.len() >= 46 {
        let length = |at| usize::from(u16::from_le_bytes([left[at], left[at + 1]]));
        let name = left.get(46..46 + length(28)).unwrap_or_default();
        found.extend(match name.strip_prefix(b"lib/") {
            Some(rest) if rest.starts_with(b"x86_64/") => Some(62),
            Some(rest) if rest.starts_with(b"arm64-v8a/") => Some(183),
            Some(rest) if rest.starts_with(b"x86/") => Some(3),
            Some(rest) if rest.starts_with(b"armeabi") => Some(40),
            _ => None,
        });
        let next = 46 + length(28) + length(30) + length(32);
        left = left.get(next..).unwrap_or_default();
    }
    let own = if cfg!(target_arch = "aarch64") {
        183
    } else {
        62
    };
    let one = found.iter().find(|m| **m == own).or(found.first());
    Ok(one.copied().unwrap_or(0))
}

/// The number that Linux has for a processor of macOS, or 1, which nobody has.
fn of_mac(processor: u32) -> u16 {
    match processor {
        0x0100_0007 => 62,
        0x0100_000c => 183,
        _ => 1,
    }
}

/// Tells what a file is.
fn kind(path: &Path) -> io::Result<Option<Kind>> {
    let mut file = File::open(path)?;
    let mut start = Vec::new();
    file.by_ref().take(64).read_to_end(&mut start)?;
    let extension = path.extension().unwrap_or_default().to_ascii_lowercase();
    Ok(Some(match (&*start, &*extension.to_string_lossy()) {
        ([b'M', b'Z', ..], _) => {
            let mut machine = 0;
            if let [.., a, b, c, d] = *start
                && start.len() == 64
            {
                // The older ones have no more than this.
                let mut more = Vec::new();
                file.seek(SeekFrom::Start(u32::from_le_bytes([a, b, c, d]).into()))?;
                file.take(6).read_to_end(&mut more)?;
                if let [b'P', b'E', 0, 0, a, b] = *more {
                    machine = u16::from_le_bytes([a, b]);
                }
            }
            Kind::Windows(machine)
        }
        ([0x7f, b'E', b'L', b'F', ..], _) => match start.get(18..20) {
            Some(&[a, b]) => Kind::Linux(u16::from_le_bytes([a, b])),
            _ => return Ok(None),
        },
        ([0xcf, 0xfa, 0xed, 0xfe, a, b, c, d, ..], _) => {
            Kind::Mac(of_mac(u32::from_le_bytes([*a, *b, *c, *d])))
        }
        // Several in one. One of Java starts in the same way, with a larger number.
        ([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, count @ 0..20, all @ ..], _) => {
            let (all, _) = all.as_chunks::<20>();
            let all = all.iter().take(usize::from(*count));
            let all: Vec<_> = all
                .map(|one| of_mac(u32::from_be_bytes([one[0], one[1], one[2], one[3]])))
                .collect();
            let own = if cfg!(target_arch = "aarch64") {
                183
            } else {
                62
            };
            let one = all.iter().find(|m| **m == own).or(all.first());
            Kind::Mac(one.copied().unwrap_or(1))
        }
        ([b'P', b'K', ..], "apk") => Kind::Android(libraries(&mut file)?),
        (_, "msi" | "bat" | "cmd") => Kind::Windows(0),
        ([b'#', b'!', ..], _) | (_, "sh") => Kind::Linux(0),
        _ => return Ok(None),
    }))
}

/// The images that programs of 32 bits need, if this computer runs them, as `--platform` says them.
fn narrow(kind: Kind) -> Option<&'static str> {
    match (kind, crate::home::narrow()?) {
        (Kind::Linux(3) | Kind::Android(3), "386") => Some("linux/386"),
        (Kind::Linux(40) | Kind::Android(40), "arm") => Some("linux/arm/v7"),
        _ => None,
    }
}

/// Fails if this computer cannot run what is for the processor `machine`.
fn fits(kind: Kind) -> Result<(), String> {
    let (machine, own): (u16, &[u16]) = match kind {
        Kind::Windows(machine) if cfg!(target_arch = "aarch64") => (machine, &[0xaa64]),
        Kind::Windows(machine) => (machine, &[0x8664, 0x14c]),
        Kind::Linux(machine) | Kind::Android(machine) if narrow(kind).is_some() => {
            (machine, &[3, 40])
        }
        Kind::Linux(machine) | Kind::Android(machine) if cfg!(target_arch = "aarch64") => {
            (machine, &[183])
        }
        Kind::Linux(machine) | Kind::Android(machine) => (machine, &[62]),
        Kind::Mac(_) if cfg!(not(any(target_os = "linux", windows))) => {
            return Err("programs of macOS can only be run on Linux and Windows for now".into());
        }
        Kind::Mac(_) if cfg!(not(target_arch = "x86_64")) => {
            return Err("programs of macOS can only be run on x86-64 for now".into());
        }
        Kind::Mac(machine) => (machine, &[62]),
    };
    if machine == 0 || own.contains(&machine) {
        return Ok(());
    }
    let name = match machine {
        0x8664 | 62 => "x86-64",
        0x14c | 3 => "x86 of 32 bits",
        0xaa64 | 183 => "arm64",
        40 => "arm of 32 bits",
        _ => "another processor",
    };
    Err(format!(
        "it is for {name} and this computer is {}: silobox does not translate programs",
        std::env::consts::ARCH
    ))
}

/// The folders of the computer that the program sees, and where.
struct Folders(Vec<PathBuf>, &'static str);

impl Folders {
    /// Where the container has a folder.
    fn add(&mut self, folder: &Path) -> String {
        let root = self.1;
        // One inside of another is already there.
        for (i, known) in self.0.iter().enumerate() {
            if let Ok(rest) = folder.strip_prefix(known) {
                let rest = rest.components().map(|c| c.as_os_str().to_string_lossy());
                let parts = [format!("{root}/{i}")].into_iter();
                let parts = parts.chain(rest.map(|r| r.into_owned()));
                return parts.collect::<Vec<_>>().join("/");
            }
        }
        self.0.push(folder.to_owned());
        format!("{root}/{}", self.0.len() - 1)
    }

    /// Where the container has a file.
    fn file(&mut self, path: &Path) -> Option<String> {
        let name = path.file_name()?.to_string_lossy().into_owned();
        Some(format!("{}/{name}", self.add(path.parent()?)))
    }
}

/// The whole path of something that is there.
fn whole(path: &str) -> Option<PathBuf> {
    let path = Path::new(path).canonicalize().ok()?;
    // Windows puts this before, and not all take it.
    let text = path.to_str()?;
    let short = text.strip_prefix(r"\\?\").filter(|t| !t.starts_with("UNC"));
    Some(short.map_or(path.clone(), PathBuf::from))
}

/// What `run` needs for the program to have the screen of the computer, and its sound.
fn known_screen() -> Vec<String> {
    let mut out = Vec::new();
    if cfg!(not(target_os = "linux")) {
        // An X server of Windows or macOS listens here, if it is told to.
        let at = SocketAddr::from((Ipv4Addr::LOCALHOST, 6000));
        if TcpStream::connect_timeout(&at, Duration::from_millis(200)).is_ok() {
            out.extend(["-e", "DISPLAY=host.docker.internal:0"].map(String::from));
        }
        return out;
    }
    let mut host = None;
    let variable = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
    let mut bring = |from: PathBuf, to: &str, variable: String| {
        if from.exists() {
            out.extend(["-v".into(), format!("{}:{to}", from.display())]);
            out.extend(["-e".into(), variable]);
        }
    };
    if let Some(display) = variable("DISPLAY") {
        // The keys are for a computer with this name.
        let name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        host = (!name.trim().is_empty()).then(|| name.trim().to_owned());
        bring(
            "/tmp/.X11-unix".into(),
            "/tmp/.X11-unix",
            format!("DISPLAY={display}"),
        );
        if let Some(keys) = variable("XAUTHORITY") {
            bring(
                keys.into(),
                "/run/xauthority",
                "XAUTHORITY=/run/xauthority".into(),
            );
        }
    }
    if let Some(folder) = variable("XDG_RUNTIME_DIR").map(PathBuf::from) {
        if let Some(name) = variable("WAYLAND_DISPLAY") {
            let to = "WAYLAND_DISPLAY=/run/wayland".into();
            bring(folder.join(name), "/run/wayland", to);
        }
        let to = "PULSE_SERVER=unix:/run/pulse".into();
        bring(folder.join("pulse/native"), "/run/pulse", to);
    }
    if let Some(host) = host {
        out.extend(["--hostname".into(), host]);
    }
    out
}

/// The name of an image of here with a tag that tells how it is made, for another version of
/// silobox not to use one that is not as it wants.
pub fn tagged(name: &str, how: &str) -> String {
    // FNV-1a, which is the same everywhere.
    let mix = |hash: u32, byte: &u8| (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193);
    format!(
        "{name}:{:08x}",
        how.as_bytes().iter().fold(0x811c_9dc5, mix)
    )
}

/// Forgets the images with that name that were made in other ways.
fn forget_others(image: &str) {
    let Ok(own) = std::env::current_exe() else {
        return;
    };
    let run = |words: &[&str]| {
        let mut command = Command::new(&own);
        command.args(words).stderr(Stdio::null()).output()
    };
    let format = "{{.Repository}}:{{.Tag}}";
    let Ok(all) = run(&["images", "--format", format]) else {
        return;
    };
    let name = image.split_once(':').map_or(image, |i| i.0);
    for other in String::from_utf8_lossy(&all.stdout).lines() {
        // Not one that somebody has with the same name in a registry.
        let short = other.strip_prefix("docker.io/library/").unwrap_or(other);
        if short != image && short.split_once(':').is_some_and(|o| o.0 == name) {
            // One that is in use stays.
            let _ = run(&["rmi", other]);
        }
    }
}

/// Makes one of the images of here, if it is not there.
fn make(image: &str, how: &str, platform: &str) -> Result<(), Failure> {
    let own = std::env::current_exe()?;
    let mut look = Command::new(&own);
    look.args(["inspect", image]);
    look.stdout(Stdio::null()).stderr(Stdio::null());
    if look.status()?.success() {
        return Ok(());
    }
    eprintln!("silobox: making the image {image}, only this time");
    let folder = silobox_engine_linux::private_folder()?;
    std::fs::write(folder.join("Dockerfile"), how)?;
    let mut build = Command::new(&own);
    let built = build
        .args(["build", "-q", "--platform", platform, "-t", image])
        .arg(&folder)
        .stdout(Stdio::null())
        .status();
    let _ = std::fs::remove_dir_all(&folder);
    if built?.success() {
        forget_others(image);
        Ok(())
    } else {
        Err(format!("the image {image} could not be made").into())
    }
}

/// Whether a program of Windows is one with windows, by what it says of itself.
fn has_windows(path: &Path) -> bool {
    let extension = path.extension().unwrap_or_default();
    if extension.eq_ignore_ascii_case("msi") {
        return true;
    }
    let word = |file: &mut File, at: u64, bytes: &mut [u8]| {
        file.seek(SeekFrom::Start(at))?;
        file.read_exact(bytes)
    };
    let look = || -> io::Result<bool> {
        let mut file = File::open(path)?;
        let (mut start, mut at, mut system) = ([0; 2], [0; 4], [0; 2]);
        word(&mut file, 0, &mut start)?;
        word(&mut file, 60, &mut at)?;
        word(
            &mut file,
            u64::from(u32::from_le_bytes(at)) + 92,
            &mut system,
        )?;
        Ok(&start == b"MZ" && u16::from_le_bytes(system) == 2)
    };
    look().unwrap_or(false)
}

/// What has to run here.
pub struct Run {
    /// What to say to `run`.
    pub arguments: Vec<String>,
    /// What has to be there until it ends.
    pub screen: Option<Screen>,
}

/// Puts it together, if anything has to run here.
pub fn app(arguments: &[String]) -> Result<Option<Run>, Failure> {
    const VALUES: [&str; 6] = ["--image", "-e", "-v", "-p", "--gpus", "--network"];
    // What goes after the file is of the program.
    let mut at = 0;
    while let Some(option) = arguments.get(at).filter(|a| a.starts_with('-')) {
        at += if VALUES.contains(&option.as_str()) {
            2
        } else {
            1
        };
    }
    let (options, rest) = arguments.split_at(at.min(arguments.len()));
    let options = Options::parse(options, &["--dry-run", "--screen"], &VALUES)?;
    options.names(0..=0)?;
    let Some((file, given)) = rest.split_first() else {
        return Err(UsageError("app needs a file".into()).into());
    };
    let path = whole(file).ok_or_else(|| format!("{file}: it is not there"))?;
    let kind = kind(&path)?.ok_or_else(|| format!("{file}: it is not a program"))?;
    if matches!(kind, Kind::Windows(_)) && cfg!(windows) {
        return Err(format!("{file} is of this system: run it by itself").into());
    }
    if matches!(kind, Kind::Mac(_)) && cfg!(target_os = "macos") {
        return Err(format!("{file} is of this system: run it by itself").into());
    }
    fits(kind).map_err(|why| format!("{file}: {why}"))?;
    let is_wine = matches!(kind, Kind::Windows(_));
    let is_android = matches!(kind, Kind::Android(_));
    let is_mac = matches!(kind, Kind::Mac(_));

    // Android Translation Layer fails with paths of fewer than 17 letters.
    let root = if is_android {
        "/files/android"
    } else {
        "/files"
    };
    let mut folders = Folders(Vec::new(), root);
    let program = folders.file(&path).ok_or("it is not a file")?;
    let here = whole(".").ok_or("the current folder is not there")?;
    let here = folders.add(&here);
    // The whole disk of Wine is the container.
    let named = |path: String| {
        if is_wine {
            format!("Z:{}", path.replace('/', r"\"))
        } else if is_mac {
            format!("{FROM_MAC}{path}")
        } else {
            path
        }
    };
    let extension = path.extension().unwrap_or_default().to_ascii_lowercase();
    let mut command: Vec<String> = match &*extension.to_string_lossy() {
        "msi" if is_wine => ["wine", "msiexec", "/i"].map(String::from).into(),
        "bat" | "cmd" if is_wine => ["wine", "cmd", "/c"].map(String::from).into(),
        _ if is_wine => vec!["wine".into()],
        _ if is_android => ["dbus-run-session", "android-translation-layer"]
            .map(String::from)
            .into(),
        _ if is_mac => ["sh", "-c", START_MAC, "sh"].map(String::from).into(),
        "sh" if matches!(kind, Kind::Linux(0)) => vec!["sh".into()],
        _ => Vec::new(),
    };
    command.push(named(program));
    for argument in given {
        let is_path = argument.contains(['/', '\\', '.']) && !argument.starts_with('-');
        let known = whole(argument).filter(|p| is_path && p.is_file());
        let inside = known.and_then(|p| folders.file(&p));
        command.push(inside.map_or_else(|| argument.clone(), named));
    }

    let terminal = io::stdin().is_terminal() && io::stdout().is_terminal();
    let mut run = vec![
        "--rm".to_owned(),
        if terminal { "-it" } else { "-i" }.into(),
    ];
    let platform = narrow(kind).unwrap_or("linux");
    run.extend(["--platform", platform, "-w"].map(String::from));
    run.push(here);
    let (home, usual, how) = match kind {
        Kind::Windows(_) => ("app-windows", WINE, WITH_WINE),
        Kind::Android(_) if platform != "linux" => ("app-android-32", NARROW_ANDROID, WITH_ANDROID),
        Kind::Android(_) => ("app-android", ANDROID, WITH_ANDROID),
        Kind::Mac(_) => ("app-macos", MAC, WITH_MAC),
        _ => ("app-linux", "debian:stable-slim", ""),
    };
    run.extend(["-v".into(), format!("{home}:/root")]);
    for (i, folder) in folders.0.iter().enumerate() {
        run.extend(["-v".into(), format!("{}:{root}/{i}", folder.display())]);
    }
    if is_android {
        // The folder that it would use is in one that is not there, and it does not make it.
        let folder = "ANDROID_APP_DATA_DIR=/root".into();
        run.extend(["-e".into(), folder]);
    } else if is_mac {
        // It puts its folders over those of the container, in there.
        run.extend(["--cap-add", "SYS_ADMIN"].map(String::from));
    } else if !is_wine {
        // They would need to mount themselves.
        run.extend(["-e", "APPIMAGE_EXTRACT_AND_RUN=1"].map(String::from));
    }
    if let Some(language) = silobox_host::language()
        && (is_wine || is_android)
    {
        // For their texts, and for Wine to know the keyboard.
        let language = format!("LANG={}.UTF-8", language.replace('-', "_"));
        run.extend(["-e".into(), language]);
    }
    let has_display = options.all("-e").iter().any(|v| v.starts_with("DISPLAY="));
    let is_dry = options.has("--dry-run");
    let mut own = None;
    let known = known_screen();
    let needs_one = is_android || is_wine && has_windows(&path);
    // In a Linux without a screen this could not show it either.
    let can_show = cfg!(not(target_os = "linux")) || !known.is_empty();
    if options.has("--screen") || needs_one && known.is_empty() && !has_display {
        if !can_show {
            let why = "there is no screen: neither DISPLAY nor WAYLAND_DISPLAY say where";
            return Err(why.into());
        }
        if !is_dry {
            make(&screen::image(), screen::HOW, "linux")?;
        }
        own = Some(path.file_stem().unwrap_or_default().to_string_lossy());
    } else {
        run.extend(known);
    }
    for option in &VALUES[1..] {
        for value in options.all(option) {
            run.extend([option.to_string(), value.clone()]);
        }
    }
    let scale = own.as_ref().map(|_| silobox_host::scale());
    let image = options.value("--image");
    if is_wine && image.is_none() {
        // If it is shown as usual, it says nothing.
        let dots = scale.filter(|s| *s > 1.0).map(screen::dots);
        let dots = dots.map(|d| d.to_string()).unwrap_or_default();
        let words = ["sh", "-c", TELL_WINE, "sh"].map(String::from);
        command.splice(0..0, words.into_iter().chain([dots]));
    }
    // Applications of Android are drawn by GTK, which makes all larger by whole numbers, or only its
    // letters by any. They are made for fingers, so more is better than less.
    let whole = scale.filter(|s| is_android && *s >= 1.5).map(f32::round);
    if let Some(whole) = whole {
        run.extend(["-e".into(), format!("GDK_SCALE={whole}")]);
    }
    let usual = match how {
        "" => usual.into(),
        how => tagged(usual, how),
    };
    run.push(image.unwrap_or(&usual).into());
    run.extend(command);
    if is_dry {
        crate::print_line(&format!("silobox run {}", run.join(" ")));
        return Ok(None);
    }
    if image.is_none() && !how.is_empty() {
        make(&usual, how, platform)?;
    }
    let mut own = match own {
        Some(title) => {
            let scale = scale.unwrap_or(1.0);
            let dots = if whole.is_some() {
                96
            } else {
                screen::dots(scale)
            };
            Some(Screen::start(&title, scale, dots)?)
        }
        None => None,
    };
    if let Some(own) = &mut own {
        run.splice(0..0, own.options.drain(..));
        // There is no card in it. Without one, GTK leaves empty what a window grows if it draws with
        // OpenGL.
        let how = ["-e", "LIBGL_ALWAYS_SOFTWARE=1", "-e", "GSK_RENDERER=cairo"];
        run.splice(0..0, how.map(String::from));
    }
    Ok(Some(Run {
        arguments: run,
        screen: own,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_say_what_they_are() {
        let folder = std::env::temp_dir().join(format!("silobox-app-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let mut windows = vec![0; 70];
        windows[..2].copy_from_slice(b"MZ");
        windows[60] = 64;
        windows[64..70].copy_from_slice(&[b'P', b'E', 0, 0, 0x64, 0x86]);
        let mut linux = b"\x7fELF".to_vec();
        linux.resize(64, 0);
        linux[18] = 183;
        for (name, bytes, wanted) in [
            ("a.exe", &*windows, Some(Kind::Windows(0x8664))),
            ("old.exe", b"MZ", Some(Kind::Windows(0))),
            ("a", &linux, Some(Kind::Linux(183))),
            ("b", b"\x7fELF", None),
            ("c", b"#!/bin/sh\n", Some(Kind::Linux(0))),
            ("d.apk", b"PK\x03\x04", Some(Kind::Android(0))),
            ("d.zip", b"PK\x03\x04", None),
            ("e", b"\xcf\xfa\xed\xfe\x07\0\0\x01", Some(Kind::Mac(62))),
            (
                "both",
                b"\xca\xfe\xba\xbe\0\0\0\x01\x01\0\0\x0c\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
                Some(Kind::Mac(183)),
            ),
            // One of Java starts in the same way.
            ("e.class", b"\xca\xfe\xba\xbe\0\0\0\x34", None),
            ("f.bat", b"echo hello", Some(Kind::Windows(0))),
        ] {
            let path = folder.join(name);
            std::fs::write(&path, bytes).unwrap();
            assert_eq!(kind(&path).unwrap(), wanted, "{name}");
        }
        // One with a library: what it is told at the end is enough.
        let name = b"lib/armeabi-v7a/a.so";
        let mut list = b"PK\x01\x02".to_vec();
        list.resize(46, 0);
        list[28] = name.len() as u8;
        list.extend(name);
        let mut bytes = b"PK\x03\x04".to_vec();
        let (at, size) = (bytes.len() as u32, list.len() as u32);
        bytes.extend(list);
        bytes.extend(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        bytes.extend(size.to_le_bytes());
        bytes.extend(at.to_le_bytes());
        bytes.extend([0, 0]);
        let path = folder.join("g.apk");
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(kind(&path).unwrap(), Some(Kind::Android(40)));
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(fits(Kind::Linux(8)).is_err());
        assert!(fits(Kind::Linux(0)).is_ok());
    }

    #[test]
    fn a_folder_is_there_once() {
        let mut folders = Folders(Vec::new(), "/files");
        assert_eq!(folders.file(Path::new("/a/b/c")).unwrap(), "/files/0/c");
        assert_eq!(folders.add(Path::new("/a/b/d/e")), "/files/0/d/e");
        assert_eq!(folders.add(Path::new("/a")), "/files/1");
        assert_eq!(folders.0.len(), 2);
    }
}
