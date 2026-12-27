//! A terminal in the window, for the commands that need one.

use std::fs::File;
use std::io::{self, Read, Write};
use std::num::NonZeroU16;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use eframe::egui::text::LayoutJob;
use eframe::egui::{
    self, Color32, Context, Event, EventFilter, FontId, Key, Modifiers, RichText, Sense,
    TextFormat, Ui,
};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{Winsize, tcsetwinsize};

use crate::client::Owned;

/// How many lines that have gone up are kept.
const KEPT: usize = 5000;
const BACK: Color32 = Color32::from_rgb(13, 17, 23);
const FRONT: Color32 = Color32::from_rgb(201, 209, 217);

pub struct Terminal {
    /// What it is about.
    pub name: String,
    master: File,
    screen: Arc<Mutex<Screen>>,
    size: (u16, u16),
    /// Whether the next key goes with Ctrl, for those without that key.
    has_control: bool,
    _process: Owned,
}

struct Screen {
    parser: vt100::Parser,
    has_ended: bool,
}

impl Terminal {
    pub fn new(name: String, mut command: Command, context: &Context) -> io::Result<Self> {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)?;
        // macOS cannot be asked for it when it is opened.
        rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC)?;
        grantpt(&master)?;
        unlockpt(&master)?;
        let size = (24, 80);
        set_size(&master, size)?;
        let path = ptsname(&master, Vec::new())?;
        let how =
            rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY | rustix::fs::OFlags::CLOEXEC;
        let slave: OwnedFd = rustix::fs::open(path, how, rustix::fs::Mode::empty())?;
        command
            .env("TERM", "xterm-256color")
            .stdin(slave.try_clone()?)
            .stdout(slave.try_clone()?)
            .stderr(slave);
        // SAFETY: only two calls of the kernel, that take numbers.
        unsafe {
            command.pre_exec(|| {
                rustix::process::setsid()?;
                Ok(rustix::process::ioctl_tiocsctty(rustix::stdio::stdin())?)
            });
        }
        let process = Owned::new(command.spawn()?);
        let master = File::from(master);
        let screen = Arc::new(Mutex::new(Screen {
            parser: {
                let (rows, columns) = whole(size);
                vt100::Parser::new(rows, columns, KEPT)
            },
            has_ended: false,
        }));
        let (mut from, to, context) = (master.try_clone()?, screen.clone(), context.clone());
        thread::spawn(move || {
            let mut buffer = vec![0; 64 << 10];
            // It fails when nobody has the other end.
            while let Ok(count @ 1..) = from.read(&mut buffer) {
                lock(&to).parser.process(&buffer[..count]);
                context.request_repaint();
            }
            lock(&to).has_ended = true;
            context.request_repaint();
        });
        Ok(Self {
            name,
            master,
            screen,
            size,
            has_control: false,
            _process: process,
        })
    }

    pub fn has_ended(&self) -> bool {
        lock(&self.screen).has_ended
    }

    fn send(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            lock(&self.screen).parser.screen_mut().set_scrollback(0);
            // If nobody is there it is seen as its end.
            let _ = self.master.write_all(bytes);
        }
    }

    /// The keys that a telephone does not have.
    pub fn show_keys(&mut self, ui: &mut Ui) {
        ui.toggle_value(&mut self.has_control, "Ctrl");
        for (name, key) in [
            ("Esc", Key::Escape),
            ("Tab", Key::Tab),
            ("←", Key::ArrowLeft),
            ("↑", Key::ArrowUp),
            ("↓", Key::ArrowDown),
            ("→", Key::ArrowRight),
        ] {
            if ui.button(RichText::new(name).monospace()).clicked() {
                let is_program = lock(&self.screen).parser.screen().application_cursor();
                self.send(&bytes_of(key, Modifiers::NONE, is_program));
            }
        }
    }

    pub fn show(&mut self, ui: &mut Ui) {
        let font = FontId::monospace(13.0);
        let (width, height) = ui.fonts_mut(|f| (f.glyph_width(&font, 'M'), f.row_height(&font)));
        let room = ui.available_size();
        let size = (
            ((room.y / height) as u16).max(2),
            ((room.x / width) as u16).max(10),
        );
        if size != self.size {
            self.size = size;
            let (rows, columns) = whole(size);
            lock(&self.screen).parser.set_size(rows, columns);
            let _ = set_size(&self.master, size);
        }
        let (rect, response) = ui.allocate_exact_size(room, Sense::click_and_drag());
        ui.painter().rect_filled(rect, 0.0, BACK);
        if response.clicked() || ui.memory(|m| m.focused().is_none()) {
            response.request_focus();
        }
        if response.has_focus() {
            let filter = EventFilter {
                tab: true,
                horizontal_arrows: true,
                vertical_arrows: true,
                escape: true,
            };
            ui.memory_mut(|m| m.set_focus_lock_filter(response.id, filter));
            self.hear(ui);
        }
        let moved = if response.hovered() {
            ui.input(|i| i.smooth_scroll_delta.y)
        } else {
            0.0
        } + response.drag_delta().y;
        let mut screen = lock(&self.screen);
        if moved != 0.0 {
            let lines = (moved / height).abs().ceil() as usize;
            let now = screen.parser.screen().scrollback();
            let new = if moved > 0.0 {
                now + lines
            } else {
                now.saturating_sub(lines)
            };
            screen.parser.screen_mut().set_scrollback(new);
        }
        let screen = screen.parser.screen();
        for row in 0..size.0 {
            let line = line(screen, row, size.1, &font);
            let at = rect.min + egui::vec2(0.0, f32::from(row) * height);
            let galley = ui.fonts_mut(|f| f.layout_job(line));
            ui.painter().galley(at, galley, FRONT);
        }
        let (row, column) = screen.cursor_position();
        let at = rect.min + egui::vec2(f32::from(column) * width, f32::from(row) * height);
        let cursor = egui::Rect::from_min_size(at, egui::vec2(width, height));
        if !screen.hide_cursor() && screen.scrollback() == 0 {
            ui.painter()
                .rect_filled(cursor, 0.0, FRONT.gamma_multiply(0.5));
        }
        if response.has_focus() {
            // So the keyboard of a telephone comes out.
            ui.output_mut(|o| {
                o.ime = Some(egui::output::IMEOutput {
                    rect,
                    cursor_rect: cursor,
                    should_interrupt_composition: false,
                    purpose: egui::IMEPurpose::Terminal,
                });
            });
        }
    }

    fn hear(&mut self, ui: &Ui) {
        let (is_program, is_bracketed) = {
            let screen = lock(&self.screen);
            let screen = screen.parser.screen();
            (screen.application_cursor(), screen.bracketed_paste())
        };
        let events = ui.input(|i| i.events.clone());
        let mut out = Vec::new();
        for event in events {
            match event {
                Event::Text(text) | Event::Ime(egui::ImeEvent::Commit(text)) => {
                    match (self.has_control, text.as_bytes()) {
                        (true, [letter]) => {
                            out.push(letter.to_ascii_uppercase() & 0x1f);
                            self.has_control = false;
                        }
                        (_, text) => out.extend(text),
                    }
                }
                Event::Paste(text) if is_bracketed => {
                    // What ends it cannot come from inside.
                    let text = text.replace('\x1b', "");
                    out.extend(format!("\x1b[200~{text}\x1b[201~").bytes());
                }
                Event::Paste(text) => out.extend(text.replace('\n', "\r").bytes()),
                // The window takes these for itself.
                Event::Copy => out.push(3),
                Event::Cut => out.push(24),
                Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => out.extend(bytes_of(key, modifiers, is_program)),
                _ => {}
            }
        }
        self.send(&out);
    }
}

fn lock<T>(what: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A size, for the screen: there is always something of it.
fn whole(size: (u16, u16)) -> (NonZeroU16, NonZeroU16) {
    let whole = |n| NonZeroU16::new(n).unwrap_or(NonZeroU16::MIN);
    (whole(size.0), whole(size.1))
}

fn set_size(master: &impl AsFd, size: (u16, u16)) -> io::Result<()> {
    let size = Winsize {
        ws_row: size.0,
        ws_col: size.1,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    Ok(tcsetwinsize(master, size)?)
}

/// What a key sends. Those that write something come as text.
fn bytes_of(key: Key, modifiers: Modifiers, is_program: bool) -> Vec<u8> {
    let arrow = |letter: char| {
        if is_program {
            format!("\x1bO{letter}")
        } else {
            format!("\x1b[{letter}")
        }
    };
    let text = match key {
        Key::Enter => "\r".to_owned(),
        Key::Backspace => "\x7f".to_owned(),
        Key::Tab if modifiers.shift => "\x1b[Z".to_owned(),
        Key::Tab => "\t".to_owned(),
        Key::Escape => "\x1b".to_owned(),
        Key::ArrowUp => arrow('A'),
        Key::ArrowDown => arrow('B'),
        Key::ArrowRight => arrow('C'),
        Key::ArrowLeft => arrow('D'),
        Key::Home => arrow('H'),
        Key::End => arrow('F'),
        Key::Insert => "\x1b[2~".to_owned(),
        Key::Delete => "\x1b[3~".to_owned(),
        Key::PageUp => "\x1b[5~".to_owned(),
        Key::PageDown => "\x1b[6~".to_owned(),
        _ if modifiers.ctrl => match key.symbol_or_name().as_bytes() {
            [letter @ (b'A'..=b'Z' | b'[' | b'\\' | b']')] => return vec![letter & 0x1f],
            _ => return Vec::new(),
        },
        _ => return Vec::new(),
    };
    text.into_bytes()
}

/// A line of the screen, with its colors.
fn line(screen: &vt100::Screen, row: u16, columns: u16, font: &FontId) -> LayoutJob {
    let mut job = LayoutJob::default();
    job.wrap.max_width = f32::INFINITY;
    let mut last = TextFormat::default();
    let mut text = String::new();
    let mut end = |text: &mut String, format: &TextFormat| {
        if !text.is_empty() {
            job.append(text, 0.0, format.clone());
            text.clear();
        }
    };
    for column in 0..columns {
        let Some(cell) = screen.cell(row, column) else {
            break;
        };
        if cell.is_wide_continuation() {
            continue;
        }
        let bold = if cell.bold() { 8 } else { 0 };
        let (mut front, mut back) = (
            color(cell.fgcolor(), FRONT, bold),
            color(cell.bgcolor(), BACK, 0),
        );
        if cell.inverse() {
            (front, back) = (back, front);
        }
        let mut format = TextFormat::simple(font.clone(), front);
        format.background = if back == BACK {
            Color32::TRANSPARENT
        } else {
            back
        };
        if cell.underline() {
            format.underline = egui::Stroke::new(1.0, front);
        }
        if format != last {
            end(&mut text, &last);
            last = format;
        }
        text += if cell.has_contents() {
            cell.contents()
        } else {
            " "
        };
    }
    end(&mut text, &last);
    job
}

/// `brighter` is what is added to the first eight.
fn color(color: vt100::Color, usual: Color32, brighter: u8) -> Color32 {
    const FIRST: [u32; 16] = [
        0x48_4f58, 0xff_7b72, 0x3f_b950, 0xd2_9922, 0x58_a6ff, 0xbc_8cff, 0x39_c5cf, 0xb1_bac4,
        0x6e_7681, 0xff_a198, 0x56_d364, 0xe3_b341, 0x79_c0ff, 0xd2_a8ff, 0x56_d4dd, 0xff_ffff,
    ];
    match color {
        vt100::Color::Default => usual,
        vt100::Color::Rgb(r, g, b) => Color32::from_rgb(r, g, b),
        vt100::Color::Idx(i @ 0..16) => {
            let i = if i < 8 { i + brighter } else { i };
            let [_, r, g, b] = FIRST[usize::from(i)].to_be_bytes();
            Color32::from_rgb(r, g, b)
        }
        vt100::Color::Idx(i @ 16..232) => {
            let level = |n: u8| if n == 0 { 0 } else { 55 + n * 40 };
            let i = i - 16;
            Color32::from_rgb(level(i / 36), level(i / 6 % 6), level(i % 6))
        }
        vt100::Color::Idx(i) => Color32::from_gray(8 + (i - 232) * 10),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_has_its_terminal() {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "tty >/dev/null && read a && printf \"got \\033[31m$a\"",
        ]);
        let context = Context::default();
        let mut terminal = Terminal::new("x".into(), command, &context).unwrap();
        terminal.send(b"word\r");
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !terminal.has_ended() && std::time::Instant::now() < until {
            thread::sleep(std::time::Duration::from_millis(5));
        }
        let screen = lock(&terminal.screen);
        let screen = screen.parser.screen();
        assert!(
            screen.contents().contains("got word"),
            "{}",
            screen.contents()
        );
        let cell = screen.cell(1, 4).unwrap();
        assert_eq!(cell.fgcolor(), vt100::Color::Idx(1));
    }

    #[test]
    fn keys_are_what_programs_expect() {
        assert_eq!(bytes_of(Key::C, Modifiers::CTRL, false), [3]);
        assert_eq!(bytes_of(Key::ArrowUp, Modifiers::NONE, true), b"\x1bOA");
        assert!(bytes_of(Key::C, Modifiers::NONE, false).is_empty());
    }
}
