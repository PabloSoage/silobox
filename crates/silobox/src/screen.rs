//! A screen for the programs of `silobox app`, where the computer has none that they know: a
//! server of X in a container of its own, and the window of `silobox-gui` that shows it.

use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use crate::Failure;

/// The image with the servers.
pub fn image() -> String {
    crate::app::tagged("silobox-screen", HOW)
}

/// How it is made: the server of X of Alpine does not know OpenGL. The servers of windows and of
/// sound know the programs by keys made each time, which they are given in files: other containers
/// can get to them, but not in.
///
/// It says where it is and its keys, and ends when nobody has the other end of its input, which is
/// also what happens when `silobox app` is killed.
pub const HOW: &str = concat!(
    r#"FROM debian:testing-slim AS made
RUN --mount=type=tmpfs,target=/var/lib/apt/lists apt-get update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    gcc libc6-dev libglvnd-dev >/var/lib/apt/lists/said 2>&1 || { tail -40 /var/lib/apt/lists/said; exit 1; }
COPY <<'END' /egl.c
"#,
    include_str!("screen/egl.c"),
    r#"END
RUN gcc -shared -fPIC -O2 -s -nostdlib -fvisibility=hidden -Wl,-soname,silobox-egl.so -o /egl.so /egl.c
FROM debian:testing-slim
COPY --from=made /egl.so /usr/share/silobox-egl.so
RUN --mount=type=tmpfs,target=/var/lib/apt/lists apt-get update -qq && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    tigervnc-standalone-server libgl1-mesa-dri openbox x11-xkb-utils x11-xserver-utils fonts-dejavu-core \
    pulseaudio pulseaudio-utils netcat-openbsd >/var/lib/apt/lists/said 2>&1 \
    || { tail -40 /var/lib/apt/lists/said; exit 1; }
COPY <<'END' /bin/screen
#!/bin/sh
umask 077
{ printf '\377\377\000\000\000\000\000\022MIT-MAGIC-COOKIE-1\000\020'; head -c 16 /dev/urandom; } > /run/key
export DISPLAY=:0 XAUTHORITY=/run/key
Xvnc :0 -auth /run/key -listen tcp -extension MIT-SHM -geometry 1000x700 -depth 24 -dpi "${2:-96}" \
    -SecurityTypes None -rfbport -1 -rfbunixpath /run/screen >/dev/null 2>&1 &
server=$!
head -c 256 /dev/urandom > /run/sound-key
pulseaudio -n --daemonize=no --exit-idle-time=-1 --use-pid-file=no --disable-shm=yes \
    -L 'module-null-sink sink_name=out rate=48000 channels=2 format=s16le' \
    -L 'module-native-protocol-unix socket=/run/sound auth-anonymous=1' \
    -L 'module-native-protocol-tcp port=4713 auth-cookie=/run/sound-key' >/dev/null 2>&1 &
until [ -S /tmp/.X11-unix/X0 ] && [ -S /run/screen ]; do
    kill -0 $server || exit 1
    sleep 0.05
done
setxkbmap "${1:-us}" 2>/dev/null
echo "Xft.dpi: ${2:-96}" | xrdb -merge
xsetroot -solid '#2e3440'
openbox --config-file /etc/screen.xml --startup 'touch /run/managed' >/dev/null 2>&1 &
manager=$!
# A window that is made while it starts could be never shown.
until [ -e /run/managed ]; do
    kill -0 $manager || exit 1
    sleep 0.01
done
key() { od -An -v -tx1 "$1" | tr -d ' \n'; }
echo "$(hostname -i | cut -d ' ' -f 1) $(key /run/key) $(key /run/sound-key) $(key /usr/share/silobox-egl.so)"
exec cat >/dev/null
END
COPY <<'END' /bin/sound
#!/bin/sh
until [ -S /run/sound ]; do sleep 0.1; done
exec parec -s unix:/run/sound -d out.monitor --raw --format=s16le --rate=48000 --channels=2 \
    --latency-msec=20
END
COPY <<'END' /etc/screen.xml
<openbox_config xmlns="http://openbox.org/3.4/rc">
  <focus><focusNew>yes</focusNew></focus>
  <placement><policy>Smart</policy><center>yes</center></placement>
  <theme><titleLayout>LMC</titleLayout></theme>
  <desktops><number>1</number></desktops>
  <keyboard><keybind key="A-F4"><action name="Close"/></keybind></keyboard>
  <mouse>
    <context name="Client">
      <mousebind button="Left" action="Press"><action name="Focus"/><action name="Raise"/></mousebind>
      <mousebind button="Right" action="Press"><action name="Focus"/><action name="Raise"/></mousebind>
    </context>
    <context name="Titlebar">
      <mousebind button="Left" action="Press"><action name="Focus"/><action name="Raise"/></mousebind>
      <mousebind button="Left" action="Drag"><action name="Move"/></mousebind>
      <mousebind button="Left" action="DoubleClick"><action name="ToggleMaximize"/></mousebind>
    </context>
    <context name="Left Right Top Bottom TLCorner TRCorner BLCorner BRCorner">
      <mousebind button="Left" action="Drag"><action name="Resize"/></mousebind>
    </context>
    <context name="Maximize">
      <mousebind button="Left" action="Click"><action name="ToggleMaximize"/></mousebind>
    </context>
    <context name="Close">
      <mousebind button="Left" action="Click"><action name="Close"/></mousebind>
    </context>
  </mouse>
  <applications>
    <application type="normal"><decor>no</decor><maximized>yes</maximized></application>
    <!-- Those of Windows decide their size, and count on a frame. -->
    <application class="*.exe" type="normal"><decor>yes</decor><maximized>no</maximized></application>
  </applications>
</openbox_config>
END
RUN chmod 755 /bin/screen /bin/sound
"#
);

/// Where the library for the programs that draw with EGL is for them.
const EGL: &str = "/run/silobox-egl.so";
/// The same as `libglvnd` wants to be told of it.
const EGL_NOTE: &str = "/run/silobox-egl.json";

/// The server of a screen, which is there until this is dropped, also if nobody looks at it.
pub struct Server {
    /// What a program needs in its environment to be shown in it.
    pub environment: Vec<String>,
    /// The files with its keys and its library, and where they have to be. Only the key of the sound
    /// can be written.
    pub files: Vec<(PathBuf, String)>,
    child: Child,
    folder: PathBuf,
}

impl Server {
    /// Starts one in a container with this name, in this network if it is not the usual one.
    ///
    /// Its programs draw without a card, but if they have been given one.
    pub fn start(
        name: &str,
        network: Option<&str>,
        dots: u32,
        has_card: bool,
    ) -> Result<Self, Failure> {
        let mut child = Command::new(std::env::current_exe()?);
        child.args(["run", "--rm", "-i", "--platform", "linux", "--name", name]);
        if let Some(network) = network {
            child.args(["--network", network]);
        }
        let child = child
            .args([&image(), "screen", &keyboard()])
            .arg(dots.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        // From here on it ends by itself.
        let mut server = Self {
            environment: Vec::new(),
            files: Vec::new(),
            child,
            folder: silobox_engine_linux::private_folder()?,
        };
        let mut line = String::new();
        if let Some(out) = server.child.stdout.take() {
            BufReader::new(out.take(1 << 20)).read_line(&mut line)?;
        }
        let (address, keys) = parse(&line).ok_or("the screen for its windows did not start")?;
        for (key, (file, to, name)) in keys.iter().zip([
            ("key", "/run/xauthority", "XAUTHORITY"),
            ("sound", "/run/sound-key", "PULSE_COOKIE"),
        ]) {
            // Nobody else gets into the folder, but the user of the container may be any.
            let file = server.folder.join(file);
            std::fs::write(&file, key)?;
            #[cfg(unix)]
            std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
            server.files.push((file, to.into()));
            server.environment.push(format!("{name}={to}"));
        }
        if !has_card {
            let note = format!(
                r#"{{"file_format_version": "1.0.0", "ICD": {{"library_path": "{EGL}"}}}}"#
            );
            for (name, to, what) in [
                ("egl.so", EGL, &keys[2][..]),
                ("egl.json", EGL_NOTE, note.as_bytes()),
            ] {
                let file = server.folder.join(name);
                std::fs::write(&file, what)?;
                #[cfg(unix)]
                std::fs::set_permissions(
                    &file,
                    std::os::unix::fs::PermissionsExt::from_mode(0o644),
                )?;
                server.files.push((file, to.into()));
            }
            // If it cannot be used there, the usual one is.
            let usual = "/usr/share/glvnd/egl_vendor.d/50_mesa.json";
            let all = format!("__EGL_VENDOR_LIBRARY_FILENAMES={EGL_NOTE}:{usual}");
            server.environment.push(all);
        }
        server.environment.push(format!("DISPLAY={address}:0"));
        let sound = format!("PULSE_SERVER=tcp:{address}:4713");
        server.environment.push(sound);
        if !has_card {
            // Without one, GTK leaves empty what a window grows if it draws with OpenGL.
            let how = ["LIBGL_ALWAYS_SOFTWARE=1", "GSK_RENDERER=cairo"];
            server.environment.extend(how.map(String::from));
        }
        Ok(server)
    }

    /// The same as options of `run`.
    pub fn options(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (file, to) in &self.files {
            // The library of PulseAudio does not take a key in a place that is only for reading.
            let how = if to.ends_with("sound-key") { "" } else { ":ro" };
            out.extend(["-v".into(), format!("{}:{to}{how}", file.display())]);
        }
        for one in &self.environment {
            out.extend(["-e".into(), one.clone()]);
        }
        out
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // It waits for this.
        drop(self.child.stdin.take());
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// One with its window, for the time that a program runs.
pub struct Screen(pub Server);

impl Screen {
    /// Starts one, and its window with that title. The window is told how large its programs show
    /// things, and they, how many points there are in an inch.
    pub fn start(title: &str, scale: f32, dots: u32, has_card: bool) -> Result<Self, Failure> {
        // The window of Android knows them by their name.
        let name = format!("silobox-screen-{}", std::process::id());
        let screen = Self(Server::start(&name, None, dots, has_card)?);
        // The one of Android is already there, and looks for it.
        if cfg!(not(target_os = "android")) {
            window(&["--screen", &name, title], scale)?;
        }
        Ok(screen)
    }
}

/// Opens the program with windows of silobox.
pub fn window(arguments: &[&str], scale: f32) -> Result<(), Failure> {
    let program = format!("silobox-gui{}", std::env::consts::EXE_SUFFIX);
    let program = std::env::current_exe()?.with_file_name(program);
    let window = Command::new(&program)
        .args(arguments)
        .env(silobox_host::SCALE, scale.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    window.map_err(|e| format!("{}, which shows its windows: {e}", program.display()))?;
    Ok(())
}

/// How many points there are in an inch, as programs count them.
pub fn dots(scale: f32) -> u32 {
    (scale * 96.0) as u32
}

/// The keyboard of the computer, by its name in X. Some programs, as Wine, only know the letters
/// that are in the one of their screen.
fn keyboard() -> String {
    let language = silobox_host::language().unwrap_or_default();
    layout(&language).unwrap_or("us".into())
}

/// The usual keyboard where that is spoken. Almost all are named as the country.
fn layout(language: &str) -> Option<String> {
    let (language, country) = language.split_once('-')?;
    Some(match (language, country) {
        ("es", "ES") => "es".into(),
        ("es", _) => "latam".into(),
        ("en", "GB" | "IE") => "gb".into(),
        ("en" | "zh", _) => "us".into(),
        ("fr", "CA") => "ca".into(),
        ("ar", _) => "ara".into(),
        _ => country.to_ascii_lowercase(),
    })
}

/// Where the screen is, the keys of its windows and of its sound, and its library.
fn parse(line: &str) -> Option<(&str, [Vec<u8>; 3])> {
    let mut words = line.trim().split(' ');
    let address = words.next()?;
    address.parse::<std::net::IpAddr>().ok()?;
    let mut key = || {
        let (pairs, []) = words.next()?.as_bytes().as_chunks::<2>() else {
            return None;
        };
        let byte = |pair: &[u8; 2]| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok();
        let key: Vec<u8> = pairs.iter().map(byte).collect::<Option<_>>()?;
        (!key.is_empty()).then_some(key)
    };
    let keys = [key()?, key()?, key()?];
    words.next().is_none().then_some((address, keys))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyboards_are_those_of_the_country() {
        for (language, keyboard) in [
            ("gl-ES", "es"),
            ("es-MX", "latam"),
            ("en-US", "us"),
            ("pt-BR", "br"),
        ] {
            assert_eq!(layout(language).as_deref(), Some(keyboard));
        }
        assert_eq!(layout(""), None);
    }

    #[test]
    fn what_a_screen_says_of_itself_is_looked_at() {
        assert_eq!(
            parse("172.30.0.2 00ff10 0a 7f45\n"),
            Some(("172.30.0.2", [vec![0, 255, 16], vec![10], vec![0x7f, 0x45]]))
        );
        for bad in [
            "",
            "172.30.0.2",
            "172.30.0.2   ",
            "x 00 00 00",
            "172.30.0.2 00 00",
            "172.30.0.2 0 00 00",
            "172.30.0.2 zz 00 00",
            "172.30.0.2 00 00 00 00",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}
