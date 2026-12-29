//! A screen in the terminal: with its points in those that know pictures, and otherwise two of them in
//! each letter.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, IsTerminal, Write};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::ZlibEncoder;
use ratatui::crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode, size,
    window_size,
};
use ratatui::crossterm::{cursor, execute};
use silobox_panel::rfb::{self, News};

use super::{Line, Picture};
use crate::Failure;
use crate::arguments::UsageError;

/// How long there is at least from a picture to the next one, for the terminal to follow.
const PACE: Duration = Duration::from_millis(33);

/// How points are drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum How {
    /// The way of kitty, that others as Ghostty and WezTerm also know.
    Kitty,
    /// The one of the terminals of DEC, that Windows Terminal and xterm know.
    Sixel,
    /// Halves of letters, with their colors.
    Blocks,
}

impl How {
    /// The best one that the terminal says that it knows.
    fn known() -> Self {
        let is = |name: &str, words: &[&str]| {
            std::env::var(name).is_ok_and(|v| words.iter().any(|w| v.contains(w)))
        };
        if is("TERM", &["kitty", "ghostty"]) || is("TERM_PROGRAM", &["WezTerm", "ghostty"]) {
            Self::Kitty
        } else if std::env::var_os("WT_SESSION").is_some() || is("TERM", &["foot", "mlterm"]) {
            Self::Sixel
        } else {
            Self::Blocks
        }
    }

    fn named(name: &str) -> Result<Self, UsageError> {
        Ok(match name {
            "kitty" => Self::Kitty,
            "sixel" => Self::Sixel,
            "blocks" => Self::Blocks,
            other => return Err(UsageError(format!("--draw {other}: not supported"))),
        })
    }
}

/// What happens.
enum Happens {
    News(News),
    Event(Event),
    Ended(String),
}

/// The terminal as it was, when it is dropped.
struct Taken;

impl Taken {
    fn new() -> io::Result<Self> {
        enable_raw_mode()?;
        let taken = Self;
        execute!(
            io::stdout(),
            EnterAlternateScreen,
            EnableMouseCapture,
            cursor::Hide
        )?;
        Ok(taken)
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        let _ = execute!(
            io::stdout(),
            cursor::Show,
            DisableMouseCapture,
            LeaveAlternateScreen
        );
        let _ = disable_raw_mode();
    }
}

/// The letters that there are, and the points of each one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Room {
    columns: u16,
    rows: u16,
    letter: (u16, u16),
}

impl Room {
    fn now(how: How) -> io::Result<Self> {
        let (columns, rows) = size()?;
        let (columns, rows) = (columns.max(1), rows.max(1));
        // Not all terminals tell it. Sixels of Windows Terminal are for letters of this size, whatever they
        // are.
        let letter = match (how, window_size()) {
            (How::Kitty | How::Sixel, Ok(s)) if s.width >= columns && s.height >= rows => {
                (s.width / columns, s.height / rows)
            }
            (How::Kitty | How::Sixel, _) => (10, 20),
            (How::Blocks, _) => (8, 16),
        };
        Ok(Self {
            columns,
            rows,
            letter,
        })
    }

    /// The size for the screen. Programs with windows do not count on less than something.
    fn points(self) -> (u16, u16) {
        let side =
            |count: u16, each: u16, least: u16| count.saturating_mul(each).clamp(least, 4096);
        (
            side(self.columns, self.letter.0, 640),
            side(self.rows, self.letter.1, 400),
        )
    }
}

/// Shows it until somebody leaves, or it ends.
pub fn show(target: &str, how: Option<&str>) -> Result<(), Failure> {
    let how = how.map(How::named).transpose()?.unwrap_or_else(How::known);
    if !io::stdout().is_terminal() || !io::stdin().is_terminal() {
        return Err("--term needs a terminal".into());
    }
    let (mut line, mut to) = Line::new(target)?;
    let mut picture = Picture::new(line.size);
    let taken = Taken::new()?;
    let (happens, all) = mpsc::channel();
    let reader = happens.clone();
    thread::spawn(move || {
        loop {
            let news = line.reader.news();
            let is_over = news.is_err();
            let _ = reader.send(match news {
                Ok(news) => Happens::News(news),
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    Happens::Ended("the screen has ended".into())
                }
                Err(e) => Happens::Ended(e.to_string()),
            });
            if is_over {
                return;
            }
        }
    });
    thread::spawn(move || {
        while let Ok(event) = event::read() {
            if happens.send(Happens::Event(event)).is_err() {
                return;
            }
        }
    });
    let mut screen = Drawn::default();
    let mut room = Room::now(how)?;
    let mut number = None;
    let mut mouse = Mouse::default();
    // When it can be drawn again, and whether the server waits to be asked for more.
    let (mut next, mut is_waiting) = (Instant::now(), false);
    let ended = loop {
        let wait = match is_waiting {
            true => next.saturating_duration_since(Instant::now()),
            false => Duration::from_secs(3600),
        };
        let mut out = Vec::new();
        match all.recv_timeout(wait) {
            Err(RecvTimeoutError::Timeout) if is_waiting => {
                screen.draw(how, room, &picture)?;
                next = Instant::now() + PACE;
                is_waiting = false;
                out = rfb::ask_for((picture.width as u16, picture.height as u16), true);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break String::new(),
            Ok(Happens::Ended(why)) => break why,
            Ok(Happens::News(News::Whole)) => is_waiting = true,
            Ok(Happens::News(News::TakesSizes(n))) => {
                if number.replace(n).is_none() {
                    out = rfb::resize(room.points(), n);
                }
            }
            Ok(Happens::News(news)) => picture.hear(&news),
            Ok(Happens::Event(Event::Key(key))) if is_way_out(key) => break String::new(),
            Ok(Happens::Event(Event::Key(key))) if key.kind != KeyEventKind::Release => {
                out = tap(key);
            }
            Ok(Happens::Event(Event::Mouse(event))) => {
                out = mouse.hear(event, room, (picture.width, picture.height));
            }
            Ok(Happens::Event(Event::Paste(text))) => {
                out = text
                    .chars()
                    .flat_map(|c| pressed(&[], rfb::letter(c)))
                    .collect();
            }
            Ok(Happens::Event(Event::Resize(..))) => {
                room = Room::now(how)?;
                screen = Drawn::default();
                // What was drawn may not be where it was.
                execute!(
                    io::stdout(),
                    ratatui::crossterm::terminal::Clear(
                        ratatui::crossterm::terminal::ClearType::All
                    )
                )?;
                match number {
                    Some(n) => out = rfb::resize(room.points(), n),
                    None => screen.draw(how, room, &picture)?,
                }
            }
            Ok(Happens::Event(_)) => {}
        }
        if !out.is_empty() && to.write_all(&out).and_then(|()| to.flush()).is_err() {
            break "the screen has ended".into();
        }
    };
    drop(taken);
    if !ended.is_empty() {
        eprintln!("silobox: {ended}");
    }
    Ok(())
}

/// Ctrl+], as in telnet. Some terminals say it as Ctrl+5, which is the same for them.
fn is_way_out(key: KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char(']' | '5'))
}

/// A key with others down.
fn pressed(others: &[u32], number: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for &one in others.iter().chain([&number]) {
        out.extend(rfb::key(one, true));
    }
    for &one in [&number].into_iter().chain(others.iter().rev()) {
        out.extend(rfb::key(one, false));
    }
    out
}

/// A terminal only tells that a key has been pressed.
fn tap(key: KeyEvent) -> Vec<u8> {
    const THIRD: u32 = 0xfe03;
    let number = match key.code {
        KeyCode::Char(c) => rfb::letter(c),
        KeyCode::Enter => 0xff0d,
        KeyCode::Backspace => 0xff08,
        KeyCode::Tab | KeyCode::BackTab => 0xff09,
        KeyCode::Esc => 0xff1b,
        KeyCode::Delete => 0xffff,
        KeyCode::Insert => 0xff63,
        KeyCode::Home => 0xff50,
        KeyCode::Left => 0xff51,
        KeyCode::Up => 0xff52,
        KeyCode::Right => 0xff53,
        KeyCode::Down => 0xff54,
        KeyCode::PageUp => 0xff55,
        KeyCode::PageDown => 0xff56,
        KeyCode::End => 0xff57,
        KeyCode::F(n @ 1..=24) => 0xffbd + u32::from(n),
        _ => return Vec::new(),
    };
    let has = |one| key.modifiers.contains(one);
    let is_letter = matches!(key.code, KeyCode::Char(_));
    let mut others = Vec::new();
    if let KeyCode::Char(c) = key.code
        && rfb::is_third(c)
    {
        // Windows tells the other two for it.
        others.push(THIRD);
    } else {
        for (is_down, number) in [
            (has(KeyModifiers::CONTROL), 0xffe3),
            (has(KeyModifiers::ALT), 0xffe9),
            // Letters already come as they are with it.
            (has(KeyModifiers::SHIFT) && !is_letter, 0xffe1),
        ] {
            if is_down {
                others.push(number);
            }
        }
    }
    pressed(&others, number)
}

/// The buttons that are down.
#[derive(Default)]
struct Mouse(u8);

impl Mouse {
    fn hear(&mut self, event: MouseEvent, room: Room, size: (usize, usize)) -> Vec<u8> {
        // The middle of the letter.
        let at = |place: u16, count: u16, size: usize| {
            let far = (usize::from(place) * 2 + 1) * size / (usize::from(count) * 2);
            far.min(size.saturating_sub(1)) as u16
        };
        let place = (
            at(event.column, room.columns, size.0),
            at(event.row, room.rows, size.1),
        );
        let bit = |button| match button {
            MouseButton::Left => 1,
            MouseButton::Middle => 2,
            MouseButton::Right => 4,
        };
        let turn = |bit: u8| {
            let mut out = rfb::mouse(place, self.0 | bit);
            out.extend(rfb::mouse(place, self.0));
            out
        };
        match event.kind {
            MouseEventKind::ScrollUp => return turn(8),
            MouseEventKind::ScrollDown => return turn(16),
            MouseEventKind::ScrollLeft => return turn(32),
            MouseEventKind::ScrollRight => return turn(64),
            MouseEventKind::Down(button) => self.0 |= bit(button),
            MouseEventKind::Up(button) => self.0 &= !bit(button),
            MouseEventKind::Moved | MouseEventKind::Drag(_) => {}
        }
        rfb::mouse(place, self.0)
    }
}

type Color = [u8; 3];

/// What the terminal shows.
#[derive(Default)]
struct Drawn {
    /// The colors of the two halves of each letter.
    halves: Vec<[Color; 2]>,
    last: Picture,
}

impl Drawn {
    fn draw(&mut self, how: How, room: Room, picture: &Picture) -> io::Result<()> {
        if self.last == *picture {
            return Ok(());
        }
        let out = match how {
            How::Blocks => self.blocks(room, picture),
            // The picture takes all the letters, whatever its size.
            How::Kitty => format!("\x1b[H{}", kitty(picture, room)?),
            How::Sixel => format!("\x1b[H{}", sixel(picture)),
        };
        self.last.clone_from(picture);
        let mut to = io::stdout().lock();
        // All at once, in the terminals that know how.
        to.write_all(b"\x1b[?2026h")?;
        to.write_all(out.as_bytes())?;
        to.write_all(b"\x1b[?2026l")?;
        to.flush()
    }

    /// Only the letters that are different.
    fn blocks(&mut self, room: Room, picture: &Picture) -> String {
        let (columns, rows) = (usize::from(room.columns), usize::from(room.rows));
        let small = shrunk(picture, columns, rows * 2);
        let is_new = self.halves.len() != columns * rows;
        if is_new {
            self.halves = vec![[[0; 3]; 2]; columns * rows];
        }
        let mut out = String::new();
        // Where the terminal would write, and with which colors.
        let (mut place, mut colors) = (usize::MAX, None);
        for (i, half) in self.halves.iter_mut().enumerate() {
            let (x, y) = (i % columns, i / columns);
            let now = [small[y * 2 * columns + x], small[(y * 2 + 1) * columns + x]];
            if !is_new && *half == now {
                continue;
            }
            *half = now;
            if place != i || x == 0 {
                let _ = write!(out, "\x1b[{};{}H", y + 1, x + 1);
            }
            if colors != Some(now) {
                let [[r, g, b], [r2, g2, b2]] = now;
                let _ = write!(out, "\x1b[38;2;{r};{g};{b};48;2;{r2};{g2};{b2}m");
                colors = Some(now);
            }
            out.push('▀');
            place = i + 1;
        }
        if !out.is_empty() {
            out.push_str("\x1b[0m");
        }
        out
    }
}

/// The picture with this size: each point is what there was in its place, all together.
fn shrunk(picture: &Picture, width: usize, height: usize) -> Vec<Color> {
    let span = |i: usize, count: usize, size: usize| {
        let start = i * size / count;
        start..((i + 1) * size / count).max(start + 1).min(size)
    };
    let mut out = Vec::with_capacity(width * height);
    for y in 0..height {
        for x in 0..width {
            let mut sum = [0_u32; 3];
            let mut count = 0;
            for row in span(y, height, picture.height) {
                for column in span(x, width, picture.width) {
                    let at = picture.at(column, row);
                    for (sum, one) in sum.iter_mut().zip(&picture.points[at..at + 3]) {
                        *sum += u32::from(*one);
                    }
                    count += 1;
                }
            }
            out.push(sum.map(|s| (s / count.max(1)) as u8));
        }
    }
    out
}

fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for part in bytes.chunks(3) {
        let all = [
            part[0],
            *part.get(1).unwrap_or(&0),
            *part.get(2).unwrap_or(&0),
        ];
        let all = u32::from_be_bytes([0, all[0], all[1], all[2]]);
        for i in 0..4 {
            out.push(match i <= part.len() {
                true => char::from(LETTERS[(all >> (18 - 6 * i) & 63) as usize]),
                false => '=',
            });
        }
    }
    out
}

/// In the place of the last one, which had the same number.
fn kitty(picture: &Picture, room: Room) -> io::Result<String> {
    let mut small = ZlibEncoder::new(Vec::new(), Compression::fast());
    small.write_all(&picture.points)?;
    let text = base64(&small.finish()?);
    let mut out = String::with_capacity(text.len() + 256);
    let mut parts = text.as_bytes().chunks(4096).peekable();
    let mut is_first = true;
    while let Some(part) = parts.next() {
        out.push_str("\x1b_G");
        if std::mem::take(&mut is_first) {
            let _ = write!(
                out,
                "a=T,f=24,o=z,s={},v={},c={},r={},i=1,p=1,q=2,C=1,",
                picture.width, picture.height, room.columns, room.rows
            );
        }
        let _ = write!(out, "m={};", u8::from(parts.peek().is_some()));
        out.extend(part.iter().map(|b| char::from(*b)));
        out.push_str("\x1b\\");
    }
    Ok(out)
}

/// With 216 colors: six of red, of green and of blue. What does not fit in the terminal is not drawn.
fn sixel(picture: &Picture) -> String {
    let level = |one: u8| (u32::from(one) * 5 + 127) / 255;
    let mut out = format!("\x1bP0;1q\"1;1;{};{}", picture.width, picture.height);
    for color in 0..216 {
        let [r, g, b] = [color / 36, color / 6 % 6, color % 6].map(|n| n * 20);
        let _ = write!(out, "#{color};2;{r};{g};{b}");
    }
    let row = picture.width.max(1) * 3;
    for band in picture.points.chunks(row * 6) {
        // The points of each color, a bit for each one of the six rows.
        let mut colors: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        for (y, points) in band.chunks_exact(row).enumerate() {
            for (x, p) in points.as_chunks::<3>().0.iter().enumerate() {
                let color = level(p[0]) * 36 + level(p[1]) * 6 + level(p[2]);
                let bits = colors
                    .entry(color)
                    .or_insert_with(|| vec![0; picture.width]);
                bits[x] |= 1 << y;
            }
        }
        for (color, bits) in colors {
            let _ = write!(out, "#{color}");
            for same in bits.chunk_by(|a, b| a == b) {
                let letter = char::from(63 + same[0]);
                if same.len() > 3 {
                    let _ = write!(out, "!{}{letter}", same.len());
                } else {
                    out.extend(std::iter::repeat_n(letter, same.len()));
                }
            }
            // To the start of the same rows.
            out.push('$');
        }
        out.push('-');
    }
    out.push_str("\x1b\\");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picture() -> Picture {
        // Red over blue, twice as wide as it is needed.
        Picture {
            width: 4,
            height: 2,
            points: [[255, 0, 0]; 4]
                .into_iter()
                .chain([[0, 0, 255]; 4])
                .flatten()
                .collect(),
        }
    }

    const ROOM: Room = Room {
        columns: 2,
        rows: 1,
        letter: (8, 16),
    };

    #[test]
    fn letters_have_two_points() {
        let mut drawn = Drawn::default();
        let one = "\x1b[1;1H\x1b[38;2;255;0;0;48;2;0;0;255m▀▀\x1b[0m";
        assert_eq!(drawn.blocks(ROOM, &picture()), one);
        assert_eq!(drawn.blocks(ROOM, &picture()), "");
        let mut other = picture();
        other.points[6..12].fill(255);
        let changed = "\x1b[1;2H\x1b[38;2;255;255;255;48;2;0;0;255m▀\x1b[0m";
        assert_eq!(drawn.blocks(ROOM, &other), changed);
    }

    #[test]
    fn pictures_are_said_as_terminals_want() {
        let said = kitty(&picture(), ROOM).unwrap();
        assert!(said.starts_with("\x1b_Ga=T,f=24,o=z,s=4,v=2,c=2,r=1,"));
        assert!(said.ends_with("\x1b\\") && said.contains("m=0;"));
        let said = sixel(&picture());
        assert!(said.ends_with("#5!4A$#180!4@$-\x1b\\"), "{said:?}");
        assert_eq!(base64(b"hello"), "aGVsbG8=");
        assert_eq!(base64(b"abc"), "YWJj");
        assert_eq!(base64(b"a"), "YQ==");
    }

    #[test]
    fn the_mouse_is_where_it_is_seen() {
        let mut mouse = Mouse::default();
        let event = |kind, column, row| MouseEvent {
            kind,
            column,
            row,
            modifiers: KeyModifiers::NONE,
        };
        let room = Room {
            columns: 100,
            rows: 50,
            letter: (8, 16),
        };
        let down = event(MouseEventKind::Down(MouseButton::Left), 0, 49);
        assert_eq!(mouse.hear(down, room, (1000, 500)), rfb::mouse((5, 495), 1));
        let up = event(MouseEventKind::Up(MouseButton::Left), 99, 0);
        assert_eq!(mouse.hear(up, room, (1000, 500)), rfb::mouse((995, 5), 0));
    }

    #[test]
    fn keys_come_with_the_others() {
        let key = |code, modifiers| tap(KeyEvent::new(code, modifiers));
        let control = key(KeyCode::Char('s'), KeyModifiers::CONTROL);
        assert_eq!(control, pressed(&[0xffe3], 0x73));
        let at = key(
            KeyCode::Char('@'),
            KeyModifiers::CONTROL | KeyModifiers::ALT,
        );
        assert_eq!(at, pressed(&[0xfe03], 0x40));
        assert_eq!(
            key(KeyCode::Char('A'), KeyModifiers::SHIFT),
            pressed(&[], 0x41)
        );
        assert!(is_way_out(KeyEvent::new(
            KeyCode::Char('5'),
            KeyModifiers::CONTROL
        )));
    }
}
