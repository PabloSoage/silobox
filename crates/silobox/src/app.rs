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
       silobox app --installed

Those of Windows (.exe, .msi, .bat) run with Wine, on Linux and Android. The first time it is
put in an image. Those of Linux run in Debian, or in the image that you say; a package
(.deb, .rpm, .AppImage) is installed in an image of its own the first time. Applications of
Android (.apk) run with Android Translation Layer, which has only a part of what Android has:
some work, and many do not yet. Those of macOS (also .app, .dmg and .zip) run with Darling, on Linux
and Windows, if they are for Intel. SILOBOX_DARLING=FILE says another version of it: a .zip with its packages, or
a .tar.zst with its files. All have to be for the processor of this computer; also those of 32 bits,
and those of Windows for Intel on ARM64, which FEX translates.

What programs install and their settings stay in the volumes app-windows, app-linux, app-macos
and app-android: delete them to start again. Windows are shown in the X server or the Wayland of the
computer, or, if it has none, in a window of silobox.

      --installed      List what programs of Windows have put in their menu. Each one can be
                       started with what is printed, as `silobox app 'C:\\...'`
      --image IMAGE    Use this one
  -d                   Leave it running, with a screen that `silobox screen` opens
      --screen         Show its windows in one of silobox in any case. It cannot see the others
                       of the computer, nor what is written in them
  -e, -v, -p, --gpus, --network, --name
                       As in run
      --dry-run        Only print what it would run";

/// The image with Wine.
const WINE: &str = "silobox-wine";
/// How it is made. Its folder is made there, for Wine not to stop to ask if it has to bring what
/// programs of .NET and web pages need.
/// It is the one of Debian, as with that of Alpine programs in Java crash, and it takes longer to start. It
/// comes with what is only for debugging, which is two thirds of it.
/// Without the libraries of X it says nothing, and does without: no OpenGL inside of a window, no cursors.
#[cfg(not(target_arch = "aarch64"))]
const WITH_WINE: &str = "FROM debian:testing-slim
RUN apt-get update -qq && apt-get install -yqq --no-install-recommends wine wine64 llvm ca-certificates \\
        fonts-dejavu-core libgl1 libgl1-mesa-dri libegl1 mesa-vulkan-drivers libvulkan1 libasound2-plugins \\
        libxcomposite1 libxcursor1 libxi6 libxinerama1 libxrandr2 libxxf86vm1 >/dev/null 2>&1 \\
    && { find /usr/lib/*/wine -path '*-windows/*' -type f | xargs -n 40 llvm-strip --strip-debug 2>/dev/null; true; } \\
    && apt-get purge -yqq --auto-remove llvm >/dev/null 2>&1 \\
    && rm -rf /var/lib/apt/lists/* /usr/share/doc /usr/share/man
ENV WINEDEBUG=-all WINEPREFIX=/root/.wine
RUN WINEDLLOVERRIDES='mscoree,mshtml=' wineboot -i >/dev/null 2>&1 && wineserver -w
";

/// For ARM64 it is the Wine of Hangover: programs for Intel are translated by FEX, that is a library of Windows there,
/// and Wine itself, with all that is of Linux, is for this processor. So only the program is translated.
/// FEX is ours, from `crates/arm/fex`, and goes faster when Windows calls the program.
/// The one for this Ubuntu knows `ntsync`, and that of Debian 13 does not. Old mathematics of 32 bits have 64 bits, as nearly all
/// programs ask for, and not 80: with those they take 30 times longer.
#[cfg(target_arch = "aarch64")]
const WITH_WINE: &str = "FROM ubuntu:26.04
RUN apt-get update -qq && apt-get install -yqq --no-install-recommends wget ca-certificates llvm >/dev/null 2>&1 \\
    && mkdir /tmp/h && cd /tmp/h \\
    && wget -q https://github.com/AndreRH/hangover/releases/download/hangover-11.16/hangover_11.16_ubuntu2604_resolute_arm64.tar \\
    && echo 'bdf7d91d67367a3dc6e856be3c6ab16e8d3b9049e7cd197844df20a7e4b45c52 *hangover_11.16_ubuntu2604_resolute_arm64.tar' | sha256sum -c >/dev/null \\
    && tar xf *.tar \\
    && apt-get install -yqq --no-install-recommends ./*.deb \\
        fonts-dejavu-core libgl1 libgl1-mesa-dri libegl1 mesa-vulkan-drivers libvulkan1 libasound2-plugins \\
        libxcomposite1 libxcursor1 libxi6 libxinerama1 libxrandr2 libxxf86vm1 >/dev/null 2>&1 \\
    && wget -q https://github.com/PabloSoage/silobox/releases/download/fex-2612.1-1/fex.tar.gz \\
    && echo '4a0edfe56e2f59f78b36f8b61dc21abc69f4036d8633ca7ebb77d42941a7f16e *fex.tar.gz' | sha256sum -c >/dev/null \\
    && tar xzf fex.tar.gz -C /usr/lib/wine/aarch64-windows --no-same-owner \\
    && { find /usr/lib/wine /usr/lib/*/wine /opt -path '*-windows/*' -type f 2>/dev/null | xargs -n 40 llvm-strip --strip-debug 2>/dev/null; true; } \\
    && apt-get purge -yqq --auto-remove llvm wget >/dev/null 2>&1 \\
    && cd / && rm -r /tmp/h
ENV WINEDEBUG=-all WINEPREFIX=/root/.wine HODLL=libwow64fex.dll FEX_X87REDUCEDPRECISION=1
RUN WINEDLLOVERRIDES='mscoree,mshtml=' wineboot -i >/dev/null 2>&1 && wineserver -w
";

/// Where any Java looks for more options.
const JAVA: &str = "JAVA_TOOL_OPTIONS=";

/// Tells Wine how many points there are in an inch, or nothing for what it had. It has no other
/// place for it, and what somebody has chosen stays.
///
/// And to draw OpenGL by GLX: by EGL, which is what it does by itself, the windows of some programs stay black.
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
if ! grep -q '^"UseEGL"=' "$r"; then
    printf '%s\n' '' '[Software\\Wine\\X11 Driver]' '"UseEGL"="N"' '' >> "$r"
fi
shift
exec "$@""#;

/// How the image of a package is made: what is common, and what is of each kind. Many count on what a computer
/// with a screen has, and do not say it.
const COMMON: &str = r#"
COPY <<'END' /bin/silobox-find
#!/bin/sh
# Reads the files of a package, and leaves how its program is started.
list=$(cat)
for file in $(echo "$list" | grep '\.desktop$'); do
    [ -f "$file" ] || continue
    entry=$(sed -n '/^\[Desktop Entry\]/,/^\[Desktop Action/p' "$file")
    ! echo "$entry" | grep -qi '^NoDisplay=true' || continue
    how=$(echo "$entry" | sed -n 's/^Exec=//p' | head -n 1 | sed 's/ *%[a-zA-Z]//g; s/ @@u*//g')
    [ -n "$how" ] || continue
    echo "$entry" | grep -qi '^Terminal=true' || touch /etc/silobox-windows
    break
done
if [ -z "$how" ]; then
    how=$(echo "$list" | grep -E '^(/usr(/local)?)?/s?bin/[^/]+$|^/usr/games/[^/]+$' | head -n 1)
fi
[ -n "$how" ] || { echo "there is no program in this package" >&2; exit 1; }
# Those made with Electron do not start as root with a sandbox of their own. They are already in one.
eval "set -- $how"
real=$(readlink -f "$(command -v "$1")")
if [ -e "$(dirname "$real")/chrome-sandbox" ] || [ -e /opt/package/chrome-sandbox ]; then how="$how --no-sandbox"; fi
printf '#!/bin/sh\nexec %s "$@"\n' "$how" > /bin/silobox-start
chmod 755 /bin/silobox-start
END
RUN mkdir -p /usr/share/desktop-directories /usr/share/applications /etc/xdg/menus/applications-merged \
    && chmod 755 /bin/silobox-find && od -An -N16 -tx1 /dev/urandom | tr -d ' \n' > /etc/machine-id
"#;
const WITH_DEBIAN: &str = "RUN apt-get update -qq && apt-get install -yqq --no-install-recommends ca-certificates \\
    fonts-dejavu-core libgl1-mesa-dri libgl1 libegl1 libgtk-3-0 libnss3 libxtst6 libxss1 libxkbcommon-x11-0 \\
    libxcb-cursor0 libxcb-icccm4 libxcb-keysyms1 libxcb-shape0 libxcb-xinerama0 libasound2-plugins xdg-utils \\
    >/dev/null 2>&1
";
/// For files of Debian.
const DEB: &str = "COPY package /tmp/package.deb
RUN apt-get install -yqq --no-install-recommends /tmp/package.deb >/tmp/log 2>&1 || { tail -n 20 /tmp/log >&2; exit 1; }
RUN dpkg -L \"$(dpkg-deb -f /tmp/package.deb Package)\" | silobox-find && rm -rf /tmp/* /var/lib/apt/lists/*
";
/// For those that have all in one. They would unpack themselves each time.
const APP_IMAGE: &str = "COPY package /tmp/package
RUN cd /opt && chmod 755 /tmp/package && /tmp/package --appimage-extract >/dev/null && mv squashfs-root package \\
    && chmod -R a+rX package && sed -i 's/^Exec=[^ ]*/Exec=\\/opt\\/package\\/AppRun/' package/*.desktop \\
    && ls /opt/package/*.desktop | silobox-find && rm -rf /tmp/*
";
/// For those of Fedora, and others of its family.
const WITH_FEDORA: &str = "RUN dnf install -yq ca-certificates dejavu-sans-fonts mesa-dri-drivers mesa-libGL mesa-libEGL \\
    gtk3 nss libXtst alsa-plugins-pulseaudio xdg-utils >/dev/null 2>&1
";
const RPM: &str = "COPY package /tmp/package.rpm
RUN dnf install -yq /tmp/package.rpm >/tmp/log 2>&1 || { tail -n 20 /tmp/log >&2; exit 1; }
RUN rpm -qlp /tmp/package.rpm 2>/dev/null | silobox-find && rm -rf /tmp/* && dnf clean -q all
";

/// The image for the applications of Android, with its virtual machine for Java and what it has in
/// place of its libraries.
const ANDROID: &str = "silobox-android";
/// The same for those that only have libraries of 32 bits.
const NARROW_ANDROID: &str = "silobox-android-32";
const WITH_ANDROID: &str = r#"FROM alpine:edge AS made
RUN apk add -q --no-cache gcc musl-dev
COPY <<'END' /more.c
/* What libraries of Android ask for of their C library, and nothing here has. */
#include <pthread.h>
int bionic_mallopt(int what, int value) { return 1; }
int bionic___register_atfork(void (*before)(void), void (*parent)(void), void (*child)(void), void *whose)
{
    return pthread_atfork(before, parent, child);
}
END
RUN cc -shared -fPIC -O2 -s -o /libmore.so /more.c
FROM alpine:edge
RUN apk add -q --no-cache -X https://dl-cdn.alpinelinux.org/alpine/edge/community \
    -X https://dl-cdn.alpinelinux.org/alpine/edge/testing \
    android-translation-layer dbus font-dejavu mesa-dri-gallium mesa-egl mesa-gles libpulse
COPY --from=made /libmore.so /usr/lib/
ENV LD_PRELOAD=/usr/lib/libmore.so
"#;

/// The image for the programs of macOS: Darling, with the libraries that it has written again.
const MAC: &str = "silobox-macos";
/// The same with another version of it.
const OWN_MAC: &str = "silobox-macos-own";
const MAC_NEEDS: &str = r"FROM ubuntu:24.04 AS plain
RUN apt-get update -qq && { apt-get install -yqq --no-install-recommends zstd fuse libfuse2t64 libcap2-bin libudev1 libc6-i386 libcairo2 librsvg2-2 \
        libgl1 libgl1-mesa-dri libtiff6 libfreetype6 libelf1t64 libxml2 libegl1 libglu1-mesa libfontconfig1 libwayland-client0 \
        libwayland-egl1 libwayland-cursor0 libxkbcommon0 libbsd0 libxrandr2 libxi6 libxcursor1 libgif7 libavcodec60 libavformat60 \
        libswresample4 libswscale7 libpulse0 libpipewire-0.3-0t64 libdbus-1-3 libxkbfile1 libssl3t64 libedit2 libcurl4t64 \
        libvulkan1 mesa-vulkan-drivers libgbm1 fonts-dejavu-core fonts-liberation xz-utils ca-certificates >/tmp/log 2>&1 \
        || { tail -n 20 /tmp/log >&2; exit 1; }; } && rm -rf /tmp/* /var/lib/apt/lists/*
";
/// The last version that its authors have published shows windows empty, so this one is made from its source by
/// `.github/workflows/darling.yml`, which leaves the source beside. To be changed for the next one of theirs.
const MAC_BROUGHT: &str = r"ADD https://github.com/PabloSoage/silobox/releases/download/darling-20261230/darling-x86_64.tar.zst /tmp/d
RUN echo 'd7b7d729414ed2fe44752159d0303abd1fa7b6390e539941134c37918511bb86  /tmp/d' | sha256sum -c && tar --zstd -xf /tmp/d -C / && rm /tmp/d
";
/// The same from a file, that [`OTHER_MAC`] says.
const MAC_FILE: &str = r"COPY package /tmp/d
RUN tar --zstd -xf /tmp/d -C / && rm /tmp/d
";
/// The file is a `.zip` with packages, as those that its authors make each day.
const MAC_PACKAGES: &str = r"FROM ubuntu:26.04 AS plain
COPY package /tmp/d.zip
RUN cd /tmp && apt-get update -qq && apt-get install -yqq unzip >/dev/null 2>&1 && mkdir d && unzip -qj d.zip -d d && cd d \
    && rm -f darling_* darling-extra* darling-cli-extra* darling-cli-devenv_* darling-perl* darling-ruby* darling-pyobjc* \
    && { apt-get install -yqq --no-install-recommends ./darling-*.deb libllvm21 mesa-vulkan-drivers libgl1-mesa-dri >/tmp/log 2>&1 || { tail -n 20 /tmp/log >&2; exit 1; }; } \
    && rm -rf /tmp/* /var/lib/apt/lists/*
";
/// Says the file with another version of Darling.
const OTHER_MAC: &str = "SILOBOX_DARLING";
const WITH_MAC: &str = concat!(
    r"FROM plain AS made
RUN apt-get update -qq && apt-get install -yqq --no-install-recommends clang lld libc6-dev patchelf >/dev/null 2>&1 \
    && ln -sf $(ls /usr/lib/llvm-*/bin/ld64.lld) /usr/bin/
COPY <<'END' /instead.c
",
    include_str!("darling/instead.c"),
    "END\nCOPY <<'END' /newer.c\n",
    include_str!("darling/newer.c"),
    "END\nCOPY <<'END' /egl.c\n",
    include_str!("darling/egl.c"),
    "END\nCOPY <<'END' /make.sh\n",
    include_str!("darling/make.sh"),
    "END
RUN sh /make.sh
FROM plain
COPY --from=made /made/ /usr/libexec/darling/
COPY --from=made /egl/ /usr/local/lib/x86_64-linux-gnu/
RUN ldconfig
ENV DYLD_INSERT_LIBRARIES=/usr/lib/libmore.dylib
",
);
/// Where its programs see the files of the container.
const FROM_MAC: &str = "/Volumes/SystemRoot";
/// Starts it before, as then it complains of limits that nobody can change here.
/// The first one starts all the rest, and only looks once each second whether it is there.
const START_MAC: &str = "ulimit -s 16384 2>/dev/null
s=/root/.darling/var/run/shellspawn.sock
rm -f $s
[ -L /usr/libexec/darling/private/etc/resolv.conf ] || cat /etc/resolv.conf > /usr/libexec/darling/private/etc/resolv.conf
darling shell true >/dev/null 2>&1 &
while [ ! -S $s ] && kill -0 $! 2>/dev/null; do sleep 0.01; done
sleep 0.01
exec darling shell \"$@\"";

/// For what comes in a disk or an archive of macOS. The program is the one that it says, or that has its name.
const DISK: &str = r#"RUN apt-get update -qq && apt-get install -yqq --no-install-recommends 7zip >/dev/null 2>&1; rm -rf /var/lib/apt/lists/*
COPY package /tmp/package
RUN mkdir -p /tmp/all /opt/package && cd /tmp/all && 7z x -y -bso0 -bsp0 /tmp/package >/tmp/log 2>&1; \
    app=$(find . -maxdepth 4 -name '*.app' -type d -prune | head -n 1) \
    && { [ -n "$app" ] || { echo "it has no application" >&2; exit 1; }; } \
    && name=$(tr -d '\n\t' < "$app/Contents/Info.plist" | sed -n 's:.*<key>CFBundleExecutable</key> *<string>\([^<]*\)</string>.*:\1:p') \
    && base=$(basename "$app" .app) && name=${name:-$base} \
    && { [ -f "$app/Contents/MacOS/$name" ] || name=$(ls "$app/Contents/MacOS" | head -n 1); } \
    && chmod -R a+rX "$app" && chmod 755 "$app/Contents/MacOS/"* && mv "$app" /opt/package/ \
    && echo "/Volumes/SystemRoot/opt/package/$base.app/Contents/MacOS/$name" > /etc/silobox-program \
    && touch /etc/silobox-windows && rm -rf /tmp/*
COPY <<'END' /bin/silobox-start
#!/bin/sh
set -- "$(cat /etc/silobox-program)" "$@"
"#;

/// The system and the processor that a program is for. The number is the one that its files have for
/// the processor, or 0 if any is right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Windows(u16),
    Linux(u16),
    /// The number is the one that Linux has for the processor.
    Mac(u16),
    Android(u16),
    /// One that has to be installed. If it is for another processor, who installs it says it.
    Package(Package),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Package {
    Debian,
    Fedora,
    AppImage(u16),
    /// A disk or an archive with an application.
    Mac,
}

impl Package {
    /// How its image is made.
    fn how(self, base: Option<&str>) -> String {
        let (usual, with, last) = match self {
            Self::Debian => ("debian:stable-slim", WITH_DEBIAN, DEB),
            Self::AppImage(_) => ("debian:stable-slim", WITH_DEBIAN, APP_IMAGE),
            Self::Fedora => ("fedora:latest", WITH_FEDORA, RPM),
            Self::Mac => {
                let base = base.map_or_else(|| mac().0, String::from);
                return format!(
                    "FROM {base}\n{DISK}{START_MAC}\nEND\nRUN chmod 755 /bin/silobox-start\n"
                );
            }
        };
        let base = base.unwrap_or(usual);
        format!("FROM {base}\n{with}{COMMON}{last}")
    }
}

/// The image for programs of macOS, how it is made, and the packages that it is made of, if they are given.
fn mac() -> (String, String, Option<PathBuf>) {
    let given = std::env::var_os(OTHER_MAC).filter(|f| !f.is_empty());
    let Some(given) = given.map(PathBuf::from) else {
        let how = format!("{MAC_NEEDS}{MAC_BROUGHT}{WITH_MAC}");
        return (tagged(MAC, &how), how, None);
    };
    let how = if given
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
    {
        format!("{MAC_PACKAGES}{WITH_MAC}")
    } else {
        format!("{MAC_NEEDS}{MAC_FILE}{WITH_MAC}")
    };
    let mark = mark(&given);
    (tagged(OWN_MAC, &format!("{how}{mark}")), how, Some(given))
}

/// Changes with a file: one with the same name can be another.
fn mark(path: &Path) -> String {
    let about = path.metadata().ok();
    let changed = about.as_ref().and_then(|a| a.modified().ok());
    format!("{:?} {changed:?}", about.map(|a| a.len()))
}

/// The program of a folder that is an application of macOS.
fn program_of(folder: &Path) -> Option<PathBuf> {
    let programs = folder.join("Contents/MacOS");
    let about = std::fs::read_to_string(folder.join("Contents/Info.plist")).unwrap_or_default();
    let said = about.split_once("<key>CFBundleExecutable</key>");
    let said = said.and_then(|(_, rest)| rest.trim_start().strip_prefix("<string>"));
    let said = said.and_then(|rest| rest.split_once("</string>"));
    // Nothing of what it says can take it out of there.
    let said = said.map(|(name, _)| Path::new(name).file_name().unwrap_or_default());
    let names = [said, folder.file_stem()];
    let mut known = names.into_iter().flatten().map(|n| programs.join(n));
    known.find(|p| p.is_file()).or_else(|| {
        let mut files = std::fs::read_dir(&programs).ok()?.flatten();
        files.find(|f| f.path().is_file()).map(|f| f.path())
    })
}

/// The name for the image of a package: its own up to its version, for a new one to take the place of the old one.
fn image_of(path: &Path) -> String {
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let words = stem.split(['-', '_', ' ', '.']);
    let words = words.take_while(|w| !w.starts_with(|c: char| c.is_ascii_digit()));
    let words = words.map(|w| w.to_ascii_lowercase());
    let words = words.map(|w| w.replace(|c: char| !c.is_ascii_alphanumeric(), ""));
    let kind = path.extension().unwrap_or_default().to_string_lossy();
    let words = words.filter(|w| !w.is_empty());
    let words = ["silobox-app".to_owned()].into_iter().chain(words);
    let words = words.chain([kind.to_ascii_lowercase()]);
    words.collect::<Vec<_>>().join("-")
}

/// The names of what an archive has.
fn names_in(file: &mut File) -> io::Result<Vec<Vec<u8>>> {
    // What it has is told at the end, before a note that can take this.
    let size = file.seek(SeekFrom::End(0))?;
    file.seek(SeekFrom::Start(size.saturating_sub(22 + 0xffff)))?;
    let mut end = Vec::new();
    file.read_to_end(&mut end)?;
    let Some(at) = end.windows(4).rposition(|w| w == b"PK\x05\x06") else {
        return Ok(Vec::new());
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
        found.push(left.get(46..46 + length(28)).unwrap_or_default().to_vec());
        let next = 46 + length(28) + length(30) + length(32);
        left = left.get(next..).unwrap_or_default();
    }
    Ok(found)
}

/// Whether an archive has an application of macOS.
fn has_mac(file: &mut File) -> io::Result<bool> {
    let names = names_in(file)?;
    Ok(names
        .iter()
        .any(|name| name.ends_with(b".app/Contents/Info.plist")))
}

/// The processor that an application of Android has libraries for: the one of this computer if it
/// is one of them, and 0 if it has none.
fn libraries(file: &mut File) -> io::Result<u16> {
    let names = names_in(file)?;
    let found = names
        .iter()
        .filter_map(|name| match name.strip_prefix(b"lib/")? {
            rest if rest.starts_with(b"x86_64/") => Some(62),
            rest if rest.starts_with(b"arm64-v8a/") => Some(183),
            rest if rest.starts_with(b"x86/") => Some(3),
            rest if rest.starts_with(b"armeabi") => Some(40),
            _ => None,
        });
    let found: Vec<u16> = found.collect();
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
            Some(&[a, b]) if start.get(8..11) == Some(b"AI\x02") => {
                Kind::Package(Package::AppImage(u16::from_le_bytes([a, b])))
            }
            // What the memory of one that crashed had is not a program.
            Some(&[a, b]) if start.get(16) != Some(&4) => Kind::Linux(u16::from_le_bytes([a, b])),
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
        ([b'P', b'K', ..], "zip") if has_mac(&mut file)? => Kind::Package(Package::Mac),
        // What a disk is says it at its end, and what an application is, its name.
        (_, "dmg") => Kind::Package(Package::Mac),
        ([b'P', b'K', ..], "apk") => Kind::Android(libraries(&mut file)?),
        ([0xed, 0xab, 0xee, 0xdb, ..], _) => Kind::Package(Package::Fedora),
        (start, _) if start.starts_with(b"!<arch>\ndebian-binary") => {
            Kind::Package(Package::Debian)
        }
        (_, "msi" | "bat" | "cmd") => Kind::Windows(0),
        ([b'#', b'!', ..], _) | (_, "sh") => path
            .parent()
            .and_then(beside)
            .filter(|kind| matches!(kind, Kind::Mac(_)))
            .unwrap_or(Kind::Linux(0)),
        _ => return Ok(None),
    }))
}

/// How many files are looked at to know what a script starts.
const MOST_BESIDE: u32 = 1000;

/// What the first program or library near a script is for, as it does not say it.
fn beside(folder: &Path) -> Option<Kind> {
    let mut looked = 0;
    let mut folders = vec![folder.to_owned()];
    // The nearest first.
    for _ in 0..4 {
        let mut deeper = Vec::new();
        for entry in folders.iter().filter_map(|f| std::fs::read_dir(f).ok()) {
            for entry in entry.flatten() {
                looked += 1;
                if looked > MOST_BESIDE {
                    return None;
                }
                let path = entry.path();
                let what = entry.file_type().ok()?;
                if what.is_dir() {
                    deeper.push(path);
                    continue;
                }
                let mut start = [0; 4];
                let is_read = what.is_file()
                    && File::open(&path).is_ok_and(|mut f| f.read_exact(&mut start).is_ok());
                // Only these: another script would look here again.
                let is_one = matches!(
                    start,
                    [0x7f, b'E', b'L', b'F'] | [0xcf, 0xfa, 0xed, 0xfe] | [0xca, 0xfe, 0xba, 0xbe]
                );
                if is_read
                    && is_one
                    && let Ok(Some(kind)) = kind(&path)
                {
                    return Some(kind);
                }
            }
        }
        folders = deeper;
    }
    None
}

/// The images for the processor of this computer. Somebody may have one with the same name for another.
pub const OWN: &str = if cfg!(target_arch = "aarch64") {
    "linux/arm64"
} else {
    "linux/amd64"
};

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
    let kind = match kind {
        Kind::Package(Package::AppImage(machine)) => Kind::Linux(machine),
        Kind::Package(Package::Mac) => Kind::Mac(0),
        Kind::Package(_) => Kind::Linux(0),
        kind => kind,
    };
    let (machine, own): (u16, &[u16]) = match kind {
        Kind::Package(_) => return Ok(()),
        Kind::Windows(machine) if cfg!(target_arch = "aarch64") => {
            (machine, &[0xaa64, 0x8664, 0x14c])
        }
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

    /// Puts where a program is installed, if it is in the `bin` of a folder that has a `lib` too: it looks
    /// for what it needs there.
    fn home_of(&mut self, path: &Path) {
        let bin = path.parent().filter(|f| f.ends_with("bin"));
        let home = bin.and_then(Path::parent);
        if let Some(home) = home.filter(|h| h.join("lib").is_dir() && h.parent().is_some()) {
            self.add(home);
        }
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
pub fn make(image: &str, how: &str, platform: &str, package: Option<&Path>) -> Result<(), Failure> {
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
    if let Some(package) = package {
        let to = folder.join("package");
        std::fs::hard_link(package, &to).or_else(|_| std::fs::copy(package, &to).map(|_| ()))?;
    }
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

/// The same for one of macOS: what it needs is told at its beginning.
fn mac_has_windows(path: &Path) -> bool {
    let mut start = Vec::new();
    let file = File::open(path);
    let read = file.and_then(|f| f.take(1 << 20).read_to_end(&mut start));
    let name = b"/AppKit.framework/";
    read.is_ok() && start.windows(name.len()).any(|w| w == name)
}

/// Whether the program of a package has windows, as was seen when it was installed.
fn says_windows(image: &str, platform: &str) -> bool {
    let Ok(own) = std::env::current_exe() else {
        return false;
    };
    let mut look = Command::new(own);
    look.args([
        "run",
        "--rm",
        "--network",
        "none",
        "--platform",
        platform,
        image,
    ]);
    look.args(["test", "-e", "/etc/silobox-windows"]);
    look.stdin(Stdio::null()).stdout(Stdio::null());
    look.stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// What has to run here.
pub struct Run {
    /// What to say to `run`.
    pub arguments: Vec<String>,
    /// What has to be there until it ends.
    pub screen: Option<Screen>,
}

/// How the controls of Java look, if nobody says it.
const PLAIN_JAVA: &str = "-Dswing.systemlaf=javax.swing.plaf.metal.MetalLookAndFeel";

/// Says how Compose draws in programs of Java.
const COMPOSE: &str = "SKIKO_RENDER_API=";

/// What newer versions of Linux have for Wine.
const NTSYNC: &str = "/dev/ntsync";

/// Prints what is in the menu of Windows, as Windows calls it.
const LIST_WINE: &str = r#"cd "$WINEPREFIX/drive_c" && find . -iname '*.lnk' -path '*Start Menu*' | sort | sed 's/^\./C:/; s:/:\\:g'"#;

const OPEN_LINK: &str = r#"wine cmd /c "$@"; wineserver -w"#;

/// Whether it is something that has been installed in the disk of Wine.
fn is_installed(file: &str) -> bool {
    let start = file.get(..3).map(str::to_ascii_lowercase);
    cfg!(not(windows)) && start.is_some_and(|s| s == r"c:\" || s == "c:/")
}

/// Puts it together, if anything has to run here.
pub fn app(arguments: &[String]) -> Result<Option<Run>, Failure> {
    const VALUES: [&str; 7] = ["--image", "-e", "-v", "-p", "--gpus", "--network", "--name"];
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
    let options = Options::parse(
        options,
        &["--dry-run", "--screen", "-d", "--installed"],
        &VALUES,
    )?;
    options.names(0..=0)?;
    if options.has("--installed") {
        if cfg!(windows) {
            return Err("--installed is for what Wine has, and here it is not used".into());
        }
        let image = tagged(WINE, WITH_WINE);
        let platform = narrow(Kind::Windows(0)).unwrap_or(OWN);
        make(&image, WITH_WINE, platform, None)?;
        let words = ["--rm", "--platform", platform, "--network", "none"];
        let what = ["-v", "app-windows:/root", &image, "sh", "-c", LIST_WINE];
        return Ok(Some(Run {
            arguments: words.into_iter().chain(what).map(String::from).collect(),
            screen: None,
        }));
    }
    let Some((file, given)) = rest.split_first() else {
        return Err(UsageError("app needs a file".into()).into());
    };
    let is_installed = is_installed(file);
    let mut bundle = None;
    let (path, kind) = if is_installed {
        (PathBuf::from(file.replace('\\', "/")), Kind::Windows(0))
    } else {
        let path = whole(file).ok_or_else(|| format!("{file}: it is not there"))?;
        let is_bundle = path.is_dir();
        let program = is_bundle.then(|| program_of(&path)).flatten();
        bundle = program.is_some().then(|| path.clone());
        let path = program.unwrap_or(path);
        let kind = kind(&path)?.ok_or_else(|| format!("{file}: it is not a program"))?;
        (path, kind)
    };
    if matches!(kind, Kind::Windows(_)) && cfg!(windows) {
        return Err(format!("{file} is of this system: run it by itself").into());
    }
    let is_mac = matches!(kind, Kind::Mac(_) | Kind::Package(Package::Mac));
    if is_mac && cfg!(target_os = "macos") {
        return Err(format!("{file} is of this system: run it by itself").into());
    }
    fits(kind).map_err(|why| format!("{file}: {why}"))?;
    let is_wine = matches!(kind, Kind::Windows(_));
    let is_android = matches!(kind, Kind::Android(_));
    let package = match kind {
        Kind::Package(package) => Some(package),
        _ => None,
    };

    // Android Translation Layer fails with paths of fewer than 17 letters.
    let root = if is_android {
        "/files/android"
    } else {
        "/files"
    };
    let mut folders = Folders(Vec::new(), root);
    let here = whole(".").ok_or("the current folder is not there")?;
    if path.starts_with(&here) {
        // It is seen anyway, and so the program finds what is not below its own folder.
        folders.add(&here);
    } else if let Some(bundle) = &bundle {
        folders.add(bundle);
    } else if !is_installed {
        folders.home_of(&path);
    }
    let program = match is_installed {
        true => String::new(),
        false => folders.file(&path).ok_or("it is not a file")?,
    };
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
        // What is in a menu tells the program, with its folder and what it is given. Wine does not wait for
        // it, and its `start` does not know them.
        "lnk" if is_wine => ["sh", "-c", OPEN_LINK, "sh"].map(String::from).into(),
        _ if is_wine => vec!["wine".into()],
        _ if is_android => ["dbus-run-session", "android-translation-layer"]
            .map(String::from)
            .into(),
        _ if is_mac && package.is_none() => ["sh", "-c", START_MAC, "sh"].map(String::from).into(),
        "sh" if matches!(kind, Kind::Linux(0)) => vec!["sh".into()],
        _ => Vec::new(),
    };
    if package.is_some() {
        command.push("silobox-start".into());
    } else if is_installed {
        command.push(file.replace('/', r"\"));
    } else {
        command.push(named(program));
    }
    for argument in given {
        let is_path = argument.contains(['/', '\\', '.']) && !argument.starts_with('-');
        let known = whole(argument).filter(|p| is_path && p.is_file());
        let inside = known.and_then(|p| folders.file(&p));
        command.push(inside.map_or_else(|| argument.clone(), named));
    }

    let terminal = io::stdin().is_terminal() && io::stdout().is_terminal();
    let is_behind = options.has("-d");
    let how = match is_behind {
        true => &["-d", "--rm", "--screen"][..],
        false if terminal => &["--rm", "-it"],
        false => &["--rm", "-i"],
    };
    let mut run: Vec<String> = how.iter().map(|w| w.to_string()).collect();
    let platform = narrow(kind).unwrap_or(OWN);
    run.extend(["--platform", platform, "-w"].map(String::from));
    run.push(here);
    let image = options.value("--image");
    // One that is another file with the same name is not the same.
    let own_image = package.map(|package| {
        let how = package.how(image);
        (
            tagged(&image_of(&path), &format!("{how}{}", mark(&path))),
            how,
        )
    });
    let is_dry = options.has("--dry-run");
    let mac = is_mac.then(mac);
    if let Some((name, how, given)) = &mac
        && image.is_none()
        && !is_dry
    {
        make(name, how, platform, given.as_deref())?;
    }
    if let Some((name, how)) = &own_image
        && !is_dry
    {
        make(name, how, platform, Some(&path))?;
    }
    let (home, usual, how) = match kind {
        Kind::Windows(_) => ("app-windows", WINE, WITH_WINE),
        Kind::Android(_) if platform != OWN => ("app-android-32", NARROW_ANDROID, WITH_ANDROID),
        Kind::Android(_) => ("app-android", ANDROID, WITH_ANDROID),
        // What a version writes there may not be right for another.
        _ if is_mac && std::env::var_os(OTHER_MAC).is_some() => ("app-macos-own", MAC, ""),
        _ if is_mac => ("app-macos", MAC, ""),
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
    if is_wine && cfg!(target_os = "linux") && File::open(NTSYNC).is_ok() {
        // With it threads of Windows wait for each other in the kernel, and not by asking another program.
        run.extend(["--device", NTSYNC].map(String::from));
    }
    if is_wine && !options.all("-e").iter().any(|v| v.starts_with(JAVA)) {
        // Java keeps its classes in a file for the next time, that in Wine takes minutes to be made.
        run.extend(["-e".into(), format!("{JAVA}-Xshare:off")]);
    }
    if is_mac && !options.all("-e").iter().any(|v| v.starts_with(JAVA)) {
        // Java asks macOS to draw what looks as in macOS, and Darling does not do it.
        run.extend(["-e".into(), format!("{JAVA}{PLAIN_JAVA}")]);
    }
    if is_mac && !options.all("-e").iter().any(|v| v.starts_with(COMPOSE)) {
        // The Metal of Darling cannot do what this one asks it for yet.
        run.extend(["-e".into(), format!("{COMPOSE}SOFTWARE")]);
    }
    if let Some(language) = silobox_host::language()
        && (is_wine || is_android)
    {
        // For their texts, and for Wine to know the keyboard.
        let language = format!("LANG={}.UTF-8", language.replace('-', "_"));
        run.extend(["-e".into(), language]);
    }
    let has_display = options.all("-e").iter().any(|v| v.starts_with("DISPLAY="));
    let mut own = None;
    let known = known_screen();
    let needs_one = || match &own_image {
        // It takes a while, so only if there is nowhere else to show them.
        Some((name, _)) => !is_dry && says_windows(name, platform),
        None if is_mac => bundle.is_some() || mac_has_windows(&path),
        None => is_android || is_wine && (is_installed || has_windows(&path)),
    };
    // In a Linux without a screen this could not show it either.
    let can_show = cfg!(not(target_os = "linux")) || !known.is_empty();
    if is_behind {
        // `run` gives it one.
    } else if options.has("--screen") || known.is_empty() && !has_display && needs_one() {
        if !can_show {
            let why = "there is no screen: neither DISPLAY nor WAYLAND_DISPLAY say where";
            return Err(why.into());
        }
        if !is_dry {
            make(&screen::image(), screen::HOW, OWN, None)?;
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
    let scale = (own.is_some() || is_behind).then(silobox_host::scale);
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
    let usual = match (&mac, how) {
        (Some((name, ..)), _) => name.clone(),
        (_, "") => usual.into(),
        (_, how) => tagged(usual, how),
    };
    let chosen = own_image.as_ref().map(|(name, _)| name.as_str()).or(image);
    run.push(chosen.unwrap_or(&usual).into());
    run.extend(command);
    if is_dry {
        crate::print_line(&format!("silobox run {}", run.join(" ")));
        return Ok(None);
    }
    if chosen.is_none() && !how.is_empty() {
        make(&usual, how, platform, None)?;
    }
    let own = match own {
        Some(title) => {
            let scale = scale.unwrap_or(1.0);
            let dots = if whole.is_some() {
                96
            } else {
                screen::dots(scale)
            };
            Some(Screen::start(
                &title,
                scale,
                dots,
                options.value("--gpus").is_some(),
            )?)
        }
        None => None,
    };
    if let Some(own) = &own {
        run.splice(0..0, own.0.options());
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
            (
                "g.deb",
                b"!<arch>\ndebian-binary   ",
                Some(Kind::Package(Package::Debian)),
            ),
            ("h.a", b"!<arch>\nother", None),
            (
                "i.rpm",
                b"\xed\xab\xee\xdb\x03\0",
                Some(Kind::Package(Package::Fedora)),
            ),
        ] {
            let path = folder.join(name);
            std::fs::write(&path, bytes).unwrap();
            assert_eq!(kind(&path).unwrap(), wanted, "{name}");
        }
        // A script is for the system of what it starts.
        let deep = folder.join("tool/runtime/bin");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("java"), b"\xcf\xfa\xed\xfe\x07\0\0\x01").unwrap();
        let path = folder.join("tool/start");
        std::fs::write(&path, b"#!/bin/sh\n").unwrap();
        linux[16] = 4;
        std::fs::write(folder.join("tool/core.1"), &linux).unwrap();
        assert_eq!(kind(&path).unwrap(), Some(Kind::Mac(62)));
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
        // An application of macOS says which of its programs it is, and that cannot be one of outside.
        let bundle = folder.join("Some.app");
        let programs = bundle.join("Contents/MacOS");
        std::fs::create_dir_all(&programs).unwrap();
        for name in ["Some", "other"] {
            std::fs::write(programs.join(name), b"").unwrap();
        }
        assert_eq!(program_of(&bundle), Some(programs.join("Some")));
        for said in ["other", "../../../other"] {
            let about = format!("<key>CFBundleExecutable</key>\n\t<string>{said}</string>");
            std::fs::write(bundle.join("Contents/Info.plist"), about).unwrap();
            assert_eq!(program_of(&bundle), Some(programs.join("other")));
        }
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(fits(Kind::Linux(8)).is_err());
        assert!(fits(Kind::Linux(0)).is_ok());
    }

    #[test]
    fn a_package_has_the_name_of_what_it_brings() {
        for (file, wanted) in [
            (
                "rustify-6.2.0-beta-linux-x86_64.deb",
                "silobox-app-rustify-deb",
            ),
            ("Some App_1.2.AppImage", "silobox-app-some-app-appimage"),
            ("7zip.rpm", "silobox-app-rpm"),
        ] {
            assert_eq!(image_of(Path::new(file)), wanted);
        }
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
