//! `silobox screen`: sees the screen that a container has, which goes on when nobody looks: in a window,
//! in a browser, in the terminal, or as a picture. The container may be in another computer.
//!
//! What the server of X says goes through `exec`, and through `ssh` if it is far: no port is opened for
//! it.

mod terminal;
mod web;

use std::io::{self, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitCode, Stdio};

use flate2::write::ZlibEncoder;
use flate2::{Compression, Crc};
use silobox_panel::rfb::{self, News, Part, Reader};

use crate::Failure;
use crate::arguments::{Options, UsageError, parse_exec};
use crate::home::Home;
use crate::screen;

/// How it is used.
pub const USAGE: &str = "\
See the screen of a container made with `run --screen`, or `app -d`. Its programs go on when
it is closed, and it can be opened again

Usage: silobox screen [OPTION...] CONTAINER
       silobox screen [OPTION...] ssh://USER@COMPUTER[:PORT]/CONTAINER

Without options, in a window. The second one is for a container of another computer that has
silobox and a server of ssh.

      --web            In a browser: prints the address to open. It is only for this computer,
                       and the first browser that opens it is the only one that can
      --port PORT      With --web, on this port and not on any free one
      --term           In the terminal. Ctrl+] leaves it
      --draw HOW       With --term: kitty, sixel or blocks, instead of what the terminal
                       seems to know
      --shot FILE      Save what it shows now as a PNG picture; - for the output";

/// The name of the container with the screen of another.
pub fn screen_of(id: &str) -> String {
    format!("screen-of-{}", id.get(..12).unwrap_or(id))
}

/// Goes to where the server of X listens for who looks, in its container, once it does.
const LOOK: &str = "until [ -S /run/screen ]; do sleep 0.05; done; exec nc local:/run/screen";

pub fn screen(arguments: &[String]) -> Result<ExitCode, Failure> {
    let options = Options::parse(
        arguments,
        &["--web", "--term", "--raw", "--sound"],
        &["--port", "--shot", "--draw"],
    )?;
    let [target] = options.names(1..=1)? else {
        return Err(UsageError("screen needs a container".into()).into());
    };
    let ways = ["--web", "--term", "--raw", "--sound"];
    let count = ways.iter().filter(|w| options.has(w)).count();
    if count + usize::from(options.value("--shot").is_some()) > 1 {
        return Err(UsageError("screen shows it in one way each time".into()).into());
    }
    if options.has("--raw") || options.has("--sound") {
        return raw(target, options.has("--sound"));
    }
    if let Some(file) = options.value("--shot") {
        shot(target, Path::new(file))?;
    } else if options.has("--web") {
        let port = options.value("--port").map(|text| {
            let bad = |_| UsageError(format!("not a port: {text}"));
            text.parse::<u16>().map_err(bad)
        });
        web::serve(target, port.transpose()?.unwrap_or(0))?;
    } else if options.has("--term") {
        terminal::show(target, options.value("--draw"))?;
    } else {
        if Far::of(target)?.is_none() {
            // Why it cannot be seen is better told here.
            container(target)?;
        }
        screen::window(&["--look", target], silobox_host::scale())?;
    }
    Ok(ExitCode::SUCCESS)
}

/// A container of another computer.
struct Far<'a> {
    computer: &'a str,
    name: &'a str,
}

impl<'a> Far<'a> {
    /// Nothing if it is of this one.
    fn of(target: &'a str) -> Result<Option<Self>, UsageError> {
        let Some(rest) = target.strip_prefix("ssh://") else {
            return Ok(None);
        };
        let bad = || {
            UsageError(format!(
                "{target}: it has to be ssh://USER@COMPUTER/CONTAINER"
            ))
        };
        let (computer, name) = rest.split_once('/').ok_or_else(bad)?;
        // A shell reads the name there, and ssh would take what begins with a dash for an option.
        let is_plain = |text: &str, more: &str| {
            let is_right = |c: char| c.is_ascii_alphanumeric() || more.contains(c);
            text.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '[' || c == '_')
                && text.chars().all(is_right)
        };
        if !is_plain(computer, "@.-_:[]") || !is_plain(name, ".-_") {
            return Err(bad());
        }
        Ok(Some(Self { computer, name }))
    }
}

/// The container with the screen of the one with this name.
fn container(name: &str) -> Result<String, Failure> {
    // Those of `app` are known by their own.
    if name.starts_with("silobox-screen-") {
        return Ok(name.into());
    }
    let (home, record) = Home::having(name)?;
    if !record.settings.screen {
        return Err(format!("{name} has no screen: it has to be made with `run --screen`").into());
    }
    if !home.is_running(&record) {
        return Err(format!("{name} is not running").into());
    }
    Ok(screen_of(&record.id))
}

/// Takes to the input and the output what the server of the screen says, or that of the sound.
fn raw(target: &str, is_sound: bool) -> Result<ExitCode, Failure> {
    if let Some(far) = Far::of(target)? {
        let what = if is_sound { "--sound" } else { "--raw" };
        let mut there = Command::new("ssh");
        there.args(["-T", "-C", "--", &format!("ssh://{}", far.computer)]);
        there.args(["silobox", "screen", what, far.name]);
        let status = there.status().map_err(|e| format!("ssh: {e}"))?;
        return match status.success() {
            true => Ok(ExitCode::SUCCESS),
            false => Err(format!("{} did not let its screen be seen", far.computer).into()),
        };
    }
    let name = container(target)?;
    let words: &[&str] = match is_sound {
        true => &[&name, "sound"],
        false => &["-i", &name, "sh", "-c", LOOK],
    };
    let exec = parse_exec(&words.iter().map(|w| w.to_string()).collect::<Vec<_>>())?;
    Home::having(&name)?.0.exec(&exec)
}

/// Who looks at a screen.
struct Line {
    reader: Reader<BufReader<ChildStdout>>,
    size: (u16, u16),
    child: Hearing,
}

/// The program that brings what is said. It ends when this is dropped.
struct Hearing(Child);

impl Drop for Hearing {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Line {
    /// The second one is for what it is told.
    fn new(target: &str) -> Result<(Self, ChildStdin), Failure> {
        let mut child = Command::new(std::env::current_exe()?)
            .args(["screen", "--raw", target])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map(Hearing)?;
        let ends = (child.0.stdout.take(), child.0.stdin.take());
        let (Some(from), Some(mut to)) = ends else {
            return Err("there is no line to the screen".into());
        };
        // Points come by megabytes.
        let from = BufReader::with_capacity(256 << 10, from);
        let (reader, size) = match rfb::greet(from, &mut to) {
            Ok(done) => done,
            Err(e) => {
                // It has said why.
                let _ = child.0.wait();
                return Err(format!("the screen of {target} cannot be seen: {e}").into());
            }
        };
        let line = Self {
            reader,
            size,
            child,
        };
        Ok((line, to))
    }
}

/// What a screen shows: red, green and blue for each point.
#[derive(Debug, Default, Clone, PartialEq)]
struct Picture {
    width: usize,
    height: usize,
    points: Vec<u8>,
}

impl Picture {
    fn new(size: (u16, u16)) -> Self {
        let mut it = Self::default();
        it.hear(&News::Size(size.0.into(), size.1.into()));
        it
    }

    /// The reader has seen that all is inside.
    fn hear(&mut self, news: &News) {
        match news {
            News::Size(width, height) => {
                (self.width, self.height) = (*width, *height);
                self.points = vec![0; width * height * 3];
            }
            News::Points(part, points) => {
                let rows = points.chunks_exact(part.width.max(1) * 4);
                for (y, row) in rows.enumerate() {
                    let at = self.at(part.x, part.y + y);
                    let to = &mut self.points[at..at + part.width * 3];
                    for (to, from) in to
                        .as_chunks_mut::<3>()
                        .0
                        .iter_mut()
                        .zip(row.as_chunks::<4>().0)
                    {
                        to.copy_from_slice(&from[..3]);
                    }
                }
            }
            News::Copy(from, part) => self.copy(*from, *part),
            _ => {}
        }
    }

    fn at(&self, x: usize, y: usize) -> usize {
        (y * self.width + x) * 3
    }

    fn copy(&mut self, (x, y): (usize, usize), part: Part) {
        // From the end that is not written before it is read.
        for i in 0..part.height {
            let i = if part.y > y { part.height - 1 - i } else { i };
            let from = self.at(x, y + i);
            let to = self.at(part.x, part.y + i);
            self.points.copy_within(from..from + part.width * 3, to);
        }
    }

    /// As a file of PNG.
    fn png(&self) -> io::Result<Vec<u8>> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut part = |name: &[u8; 4], bytes: &[u8]| {
            out.extend((bytes.len() as u32).to_be_bytes());
            out.extend(name);
            out.extend(bytes);
            let mut sum = Crc::new();
            sum.update(name);
            sum.update(bytes);
            out.extend(sum.sum().to_be_bytes());
        };
        let mut head = (self.width as u32).to_be_bytes().to_vec();
        head.extend((self.height as u32).to_be_bytes());
        // 8 bits for each color, without how much is seen through.
        head.extend([8, 2, 0, 0, 0]);
        part(b"IHDR", &head);
        let mut small = ZlibEncoder::new(Vec::new(), Compression::default());
        for row in self.points.chunks_exact(self.width.max(1) * 3) {
            // As it is, and not as what is different from the one above.
            small.write_all(&[0])?;
            small.write_all(row)?;
        }
        part(b"IDAT", &small.finish()?);
        part(b"IEND", &[]);
        Ok(out)
    }
}

/// Saves what it shows now.
fn shot(target: &str, file: &Path) -> Result<(), Failure> {
    let (mut line, mut to) = Line::new(target)?;
    let mut picture = Picture::new(line.size);
    let mut has_points = false;
    loop {
        match line.reader.news()? {
            News::Whole if has_points => break,
            // When all is asked for, first it tells only its size, and the points with what is asked next.
            News::Whole => {
                to.write_all(&rfb::ask_for(line.reader.size(), true))?;
                to.flush()?;
            }
            news => {
                has_points |= matches!(news, News::Points(..));
                picture.hear(&news);
            }
        }
    }
    let bytes = picture.png()?;
    if file == Path::new("-") {
        io::stdout().write_all(&bytes)?;
    } else {
        std::fs::write(file, bytes).map_err(|e| format!("{}: {e}", file.display()))?;
    }
    drop(line.child);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_told_is_in_the_picture() {
        let mut picture = Picture::new((3, 2));
        let part = |x, y, width, height| Part {
            x,
            y,
            width,
            height,
        };
        let points = [1, 2, 3, 0, 4, 5, 6, 0].into();
        picture.hear(&News::Points(part(1, 0, 2, 1), points));
        picture.hear(&News::Copy((1, 0), part(0, 1, 2, 1)));
        assert_eq!(
            picture.points,
            [0, 0, 0, 1, 2, 3, 4, 5, 6, 1, 2, 3, 4, 5, 6, 0, 0, 0]
        );
        // Over itself, one down.
        let mut picture = Picture {
            width: 1,
            height: 3,
            points: vec![1, 1, 1, 2, 2, 2, 3, 3, 3],
        };
        picture.hear(&News::Copy((0, 0), part(0, 1, 1, 2)));
        assert_eq!(picture.points, [1, 1, 1, 1, 1, 1, 2, 2, 2]);
        let png = picture.png().unwrap();
        assert_eq!(&png[12..24], b"IHDR\0\0\0\x01\0\0\0\x03");
        // The sum of the last part, that is always the same.
        assert!(png.ends_with(b"IEND\xae\x42\x60\x82"));
    }

    #[test]
    fn nothing_strange_is_told_to_another_computer() {
        let far = Far::of("ssh://me@host.example:22/web_1").unwrap().unwrap();
        assert_eq!((far.computer, far.name), ("me@host.example:22", "web_1"));
        assert!(Far::of("web").unwrap().is_none());
        for bad in [
            "ssh://host",
            "ssh://-oProxyCommand=x/a",
            "ssh://host/a;b",
            "ssh://host/$(a)",
            "ssh://host/-a",
            "ssh://host/a/b",
            "ssh:///a",
        ] {
            assert!(Far::of(bad).is_err(), "{bad}");
        }
    }
}
