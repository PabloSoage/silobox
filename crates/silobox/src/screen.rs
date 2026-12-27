//! A screen for the programs of `silobox app`, where the computer has none that they know: a
//! server of X in a container of its own, and the window of `silobox-gui` that shows it.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use crate::Failure;

/// The image with the server.
pub const IMAGE: &str = "silobox-screen";
/// How it is made. The server knows the programs by a key made each time, which they are given in a
/// file: other containers can get to it, but not in.
///
/// It says where it is and its key, and ends when nobody has the other end of its input, which is
/// also what happens when `silobox app` is killed.
pub const HOW: &str = r#"FROM alpine:edge
RUN apk add -q --no-cache -X https://dl-cdn.alpinelinux.org/alpine/edge/community \
    tigervnc openbox setxkbmap xsetroot font-dejavu
COPY <<'END' /bin/screen
#!/bin/sh
umask 077
{ printf '\377\377\000\000\000\000\000\022MIT-MAGIC-COOKIE-1\000\020'; head -c 16 /dev/urandom; } > /run/key
export DISPLAY=:0 XAUTHORITY=/run/key
Xvnc :0 -auth /run/key -listen tcp -extension MIT-SHM -geometry 1000x700 -depth 24 \
    -SecurityTypes None -rfbport -1 -rfbunixpath /run/screen >/dev/null 2>&1 &
until [ -S /tmp/.X11-unix/X0 ] && [ -S /run/screen ]; do
    kill -0 $! || exit 1
    sleep 0.05
done
setxkbmap "${1:-us}" 2>/dev/null
xsetroot -solid '#2e3440'
openbox --config-file /etc/screen.xml >/dev/null 2>&1 &
echo "$(hostname -i | cut -d ' ' -f 1) $(od -An -v -tx1 /run/key | tr -d ' \n')"
exec cat >/dev/null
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
RUN chmod 755 /bin/screen
"#;

/// One that is there until it is dropped.
pub struct Screen {
    /// What `run` needs for a program to be shown in it.
    pub options: Vec<String>,
    server: Child,
    key: PathBuf,
}

impl Screen {
    /// Starts one, and its window with that title.
    pub fn start(title: &str) -> Result<Self, Failure> {
        let own = std::env::current_exe()?;
        let number = std::process::id();
        // The window of Android knows them by their name.
        let name = format!("silobox-screen-{number}");
        let mut server = Command::new(&own)
            .args(["run", "--rm", "-i", "--platform", "linux", "--name", &name])
            .args([IMAGE, "screen", &keyboard()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut line = String::new();
        if let Some(out) = server.stdout.take() {
            BufReader::new(out.take(4096)).read_line(&mut line)?;
        }
        let key = std::env::temp_dir().join(format!("silobox-key-{number}"));
        // From here on it ends by itself.
        let mut screen = Self {
            options: Vec::new(),
            server,
            key,
        };
        let (address, bytes) = parse(&line).ok_or("the screen for its windows did not start")?;
        private(&screen.key)?.write_all(&bytes)?;
        let to = "/run/xauthority";
        screen.options = vec![
            "-v".into(),
            format!("{}:{to}:ro", screen.key.display()),
            "-e".into(),
            format!("XAUTHORITY={to}"),
            "-e".into(),
            format!("DISPLAY={address}:0"),
        ];
        // The one of Android is already there, and looks for it.
        if cfg!(not(target_os = "android")) {
            let program = format!("silobox-gui{}", std::env::consts::EXE_SUFFIX);
            let program = own.with_file_name(program);
            let window = Command::new(&program)
                .args(["--screen", &name, title])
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
        let _ = std::fs::remove_file(&self.key);
    }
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

/// Where the screen is, and its key.
fn parse(line: &str) -> Option<(&str, Vec<u8>)> {
    let (address, key) = line.trim().split_once(' ')?;
    address.parse::<std::net::IpAddr>().ok()?;
    let (pairs, []) = key.as_bytes().as_chunks::<2>() else {
        return None;
    };
    let byte = |pair: &[u8; 2]| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok();
    let key: Vec<u8> = pairs.iter().map(byte).collect::<Option<_>>()?;
    (!key.is_empty()).then_some((address, key))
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
            parse("172.30.0.2 00ff10\n"),
            Some(("172.30.0.2", vec![0, 255, 16]))
        );
        for bad in [
            "",
            "172.30.0.2",
            "172.30.0.2 ",
            "x 00",
            "172.30.0.2 0",
            "172.30.0.2 zz",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}
