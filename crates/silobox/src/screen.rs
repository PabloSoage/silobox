//! A screen for the programs of `silobox app`, where the computer has none that they know: a
//! server of X in a container of its own, and the window of `silobox-gui` that shows it.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use crate::Failure;

/// The image with the servers.
pub fn image() -> String {
    crate::app::tagged("silobox-screen", HOW)
}
/// How it is made. The servers of windows and of sound know the programs by keys made each time, which
/// they are given in files: other containers can get to them, but not in.
///
/// It says where it is and its keys, and ends when nobody has the other end of its input, which is
/// also what happens when `silobox app` is killed.
pub const HOW: &str = r#"FROM alpine:edge
RUN apk add -q --no-cache -X https://dl-cdn.alpinelinux.org/alpine/edge/community \
    tigervnc openbox setxkbmap xrdb xsetroot font-dejavu pulseaudio pulseaudio-utils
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
openbox --config-file /etc/screen.xml >/dev/null 2>&1 &
key() { od -An -v -tx1 "$1" | tr -d ' \n'; }
echo "$(hostname -i | cut -d ' ' -f 1) $(key /run/key) $(key /run/sound-key)"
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
"#;

/// One that is there until it is dropped.
pub struct Screen {
    /// What `run` needs for a program to be shown in it.
    pub options: Vec<String>,
    server: Child,
    keys: [PathBuf; 2],
}

impl Screen {
    /// Starts one, and its window with that title. The window is told how large its programs show
    /// things, and they, how many points there are in an inch.
    pub fn start(title: &str, scale: f32, dots: u32) -> Result<Self, Failure> {
        let own = std::env::current_exe()?;
        let number = std::process::id();
        // The window of Android knows them by their name.
        let name = format!("silobox-screen-{number}");
        let mut server = Command::new(&own)
            .args(["run", "--rm", "-i", "--platform", "linux", "--name", &name])
            .args([&image(), "screen", &keyboard()])
            .arg(dots.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut line = String::new();
        if let Some(out) = server.stdout.take() {
            BufReader::new(out.take(4096)).read_line(&mut line)?;
        }
        let folder = std::env::temp_dir();
        let keys = ["", "sound-"].map(|kind| folder.join(format!("silobox-key-{kind}{number}")));
        // From here on it ends by itself.
        let mut screen = Self {
            options: Vec::new(),
            server,
            keys,
        };
        let (address, keys) = parse(&line).ok_or("the screen for its windows did not start")?;
        // The library of PulseAudio does not take a key in a place that is only for reading.
        let places = [
            ("/run/xauthority", "XAUTHORITY", ":ro"),
            ("/run/sound-key", "PULSE_COOKIE", ""),
        ];
        for ((file, key), (to, name, how)) in screen.keys.iter().zip(keys).zip(places) {
            private(file)?.write_all(&key)?;
            screen.options.extend([
                "-v".into(),
                format!("{}:{to}{how}", file.display()),
                "-e".into(),
                format!("{name}={to}"),
            ]);
        }
        for place in [
            format!("DISPLAY={address}:0"),
            format!("PULSE_SERVER=tcp:{address}:4713"),
        ] {
            screen.options.extend(["-e".into(), place]);
        }
        // The one of Android is already there, and looks for it.
        if cfg!(not(target_os = "android")) {
            let program = format!("silobox-gui{}", std::env::consts::EXE_SUFFIX);
            let program = own.with_file_name(program);
            let window = Command::new(&program)
                .args(["--screen", &name, title])
                .env(silobox_host::SCALE, scale.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            window.map_err(|e| format!("{}, which shows its windows: {e}", program.display()))?;
        }
        Ok(screen)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        // It waits for this.
        drop(self.server.stdin.take());
        let _ = self.server.wait();
        for key in &self.keys {
            let _ = std::fs::remove_file(key);
        }
    }
}

/// How many points there are in an inch, as programs count them.
pub fn dots(scale: f32) -> u32 {
    (scale * 96.0) as u32
}

/// A new file that others cannot read.
fn private(path: &PathBuf) -> io::Result<File> {
    let mut how = File::options();
    how.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut how, 0o600);
    // One that was left by another with the same number.
    let _ = std::fs::remove_file(path);
    how.open(path)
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

/// Where the screen is, and the keys of its windows and of its sound.
fn parse(line: &str) -> Option<(&str, [Vec<u8>; 2])> {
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
    let keys = [key()?, key()?];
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
            parse("172.30.0.2 00ff10 0a\n"),
            Some(("172.30.0.2", [vec![0, 255, 16], vec![10]]))
        );
        for bad in [
            "",
            "172.30.0.2",
            "172.30.0.2  ",
            "x 00 00",
            "172.30.0.2 00",
            "172.30.0.2 0 00",
            "172.30.0.2 zz 00",
            "172.30.0.2 00 00 00",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}
