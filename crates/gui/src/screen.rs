//! The screen of a container in the window: where the programs of `silobox app` show their windows
//! if the computer has no place for them.
//!
//! The server of X in the container tells what it has in a socket of its own. What is said goes
//! through `silobox exec`, so there is no port to open, nor anything that others can listen to.

use std::collections::HashMap;
use std::io::{self, BufReader, BufWriter, Write};
use std::process::Stdio;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::emath::GuiRounding as _;
use eframe::egui::{
    self, Color32, ColorImage, Context, CornerRadius, Event, EventFilter, Key, Modifiers,
    MouseWheelUnit, PointerButton, Pos2, Rect, Sense, TextureHandle, TextureOptions, Ui,
};

use crate::client::{self, Owned};
use crate::sound::Sound;
use silobox_panel::rfb::{self, News, Part};

/// How long a size has to last for it to be asked for, so as not to do it all the time while
/// somebody drags a side of the window.
const CALM: Duration = Duration::from_millis(150);

const CONTROL: u32 = 0xffe3;
const SHIFT: u32 = 0xffe1;
const ALT: u32 = 0xffe9;
/// The key that gives the third letter of the others, in the keyboards that have it.
const THIRD: u32 = 0xfe03;
const F4: u32 = 0xffc1;

/// What the container shows.
#[derive(Default)]
struct Picture {
    size: [usize; 2],
    points: Vec<Color32>,
    /// What has changed since it was drawn.
    changed: Option<Part>,
    /// The number of its screen, if it takes sizes.
    number: Option<u32>,
    /// Text that a program has copied.
    copied: Option<String>,
    /// Why there is no more. Nothing, if it has only ended.
    ended: Option<Option<String>>,
}

impl Picture {
    fn hear(&mut self, news: News) {
        match news {
            News::Size(width, height) => {
                self.size = [width, height];
                self.points = vec![Color32::BLACK; width * height];
                self.change(Part {
                    x: 0,
                    y: 0,
                    width,
                    height,
                });
            }
            News::Points(part, points) => {
                let rows = points.chunks_exact((part.width * 4).max(1));
                for (row, from) in rows.enumerate() {
                    let start = (part.y + row) * self.size[0] + part.x;
                    let to = &mut self.points[start..start + part.width];
                    for (to, [r, g, b, _]) in to.iter_mut().zip(from.as_chunks().0) {
                        *to = Color32::from_rgb(*r, *g, *b);
                    }
                }
                self.change(part);
            }
            News::Copy((x, y), part) => {
                let copy = |points: &mut Vec<Color32>, row| {
                    let from = (y + row) * self.size[0] + x;
                    let to = (part.y + row) * self.size[0] + part.x;
                    points.copy_within(from..from + part.width, to);
                };
                // One place may be over the other.
                if y < part.y {
                    (0..part.height)
                        .rev()
                        .for_each(|r| copy(&mut self.points, r));
                } else {
                    (0..part.height).for_each(|r| copy(&mut self.points, r));
                }
                self.change(part);
            }
            News::TakesSizes(number) => self.number = Some(number),
            News::Text(text) => self.copied = Some(text),
            News::Whole | News::TakesAllLetters | News::OffersText | News::AsksForText => {}
        }
    }

    fn change(&mut self, part: Part) {
        if part.width > 0 && part.height > 0 {
            self.changed = Some(self.changed.map_or(part, |c| c.with(part)));
        }
    }

    /// The points of a part.
    fn image(&self, part: Part) -> ColorImage {
        let rows = (part.y..part.y + part.height).flat_map(|y| {
            let start = y * self.size[0] + part.x;
            &self.points[start..start + part.width]
        });
        ColorImage::new([part.width, part.height], rows.copied().collect())
    }
}

/// The text that the programs may paste. They only get what somebody has pasted there, not all that is
/// copied in the computer.
#[derive(Default)]
struct Pasted {
    /// Whether the server asks for it, and takes all letters.
    is_asked: bool,
    text: String,
}

/// The screen of a container.
pub struct Screen {
    /// The name of its container.
    pub name: String,
    /// Whether to ask the system for its keyboard, or for its way to write with others.
    pub has_keyboard: bool,
    /// How large its programs believe that it is.
    scale: f32,
    picture: Arc<Mutex<Picture>>,
    say: Sender<Vec<u8>>,
    texture: Option<TextureHandle>,
    /// The size of the window, since when, and whether it has been asked for.
    wanted: ((u16, u16), Instant, bool),
    keys: Keys,
    /// A bit for each button of the mouse that is down.
    buttons: u8,
    place: (u16, u16),
    /// What the wheel has turned that has not been told: to the right, and up.
    turned: egui::Vec2,
    _process: Owned,
    /// Without it the programs can still be seen.
    _sound: Option<Sound>,
}

/// The keys that the container believes that are down.
#[derive(Default)]
struct Keys {
    modifiers: Modifiers,
    held: HashMap<Key, u32>,
    /// The one that is with [`THIRD`] down.
    third: Option<Key>,
    pasted: Arc<Mutex<Pasted>>,
    /// Since when some text has been offered that is to be pasted, and what has happened later.
    offered: Option<Instant>,
    later: Vec<Event>,
    /// Since when it is down for a letter that came without a key, as those of a telephone.
    alone: Option<Instant>,
}

/// How long [`THIRD`] is down for one of those.
const MOMENT: Duration = Duration::from_millis(60);
/// How long programs have to know that there is text before they are told to paste it. Those of Wine
/// know it by another one.
const NOTICE: Duration = Duration::from_millis(200);

impl Keys {
    /// Has only these ones of Ctrl, Shift and Alt down.
    fn set(&mut self, now: Modifiers, out: &mut Vec<u8>) {
        let last = std::mem::replace(&mut self.modifiers, now);
        for (number, was, is) in [
            (CONTROL, last.ctrl || last.command, now.ctrl || now.command),
            (SHIFT, last.shift, now.shift),
            (ALT, last.alt, now.alt),
        ] {
            if was != is {
                out.extend(rfb::key(number, is));
            }
        }
    }

    fn tap(number: u32, out: &mut Vec<u8>) {
        out.extend(rfb::key(number, true));
        out.extend(rfb::key(number, false));
    }

    /// Text that is written. Ctrl and Alt have done their part already, if they were for it.
    fn write(&mut self, key: Option<Key>, text: &str, out: &mut Vec<u8>) {
        let shift = Modifiers {
            shift: self.modifiers.shift,
            ..Modifiers::NONE
        };
        self.set(shift, out);
        let mut letters = text.chars();
        if let (Some(key), Some(letter), None) = (key, letters.next(), letters.next()) {
            // It stays down until it is let go: for a game it is not the same.
            let number = rfb::letter(letter);
            if let Some(other) = self.held.insert(key, number)
                && other != number
            {
                out.extend(rfb::key(other, false));
            }
            // The server would press it by itself, but only for a moment, and Wine looks later. If
            // the keyboard does not need it for this one, the server knows.
            self.settle(Duration::ZERO, out);
            if rfb::is_third(letter) && self.third.is_none() {
                self.third = Some(key);
                out.extend(rfb::key(THIRD, true));
            }
            out.extend(rfb::key(number, true));
            return;
        }
        for letter in text.chars().filter(|c| !c.is_control()) {
            let is_down = self.third.is_some() || self.alone.is_some();
            if rfb::is_third(letter) {
                self.alone = Some(Instant::now());
                if !is_down {
                    out.extend(rfb::key(THIRD, true));
                }
            } else {
                self.settle(Duration::ZERO, out);
            }
            Self::tap(rfb::letter(letter), out);
        }
    }

    /// Lets [`THIRD`] go if it has been down for that long. Returns whether it still is.
    fn settle(&mut self, long: Duration, out: &mut Vec<u8>) -> bool {
        if self.alone.is_some_and(|since| since.elapsed() >= long) {
            self.alone = None;
            if self.third.is_none() {
                out.extend(rfb::key(THIRD, false));
            }
        }
        self.alone.is_some()
    }

    /// What all that has happened with the keys is for X.
    fn hear(&mut self, events: &[Event], out: &mut Vec<u8>) {
        self.later.extend_from_slice(events);
        if let Some(since) = self.offered {
            if since.elapsed() < NOTICE {
                return;
            }
            self.offered = None;
            self.with_control('v', out);
        }
        let events = std::mem::take(&mut self.later);
        let mut events = events.iter().peekable();
        while let Some(event) = events.next() {
            match event {
                Event::ModifiersChanged(now) => self.set(*now, out),
                Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => {
                    if let Some(Event::Text(text)) = events.peek() {
                        self.write(Some(*key), text, out);
                        events.next();
                    } else if let Some(number) = number(*key) {
                        self.set(*modifiers, out);
                        self.held.insert(*key, number);
                        out.extend(rfb::key(number, true));
                    }
                }
                Event::Key {
                    key,
                    pressed: false,
                    ..
                } => {
                    if let Some(number) = self.held.remove(key) {
                        out.extend(rfb::key(number, false));
                    }
                    if self.third == Some(*key) {
                        self.third = None;
                        out.extend(rfb::key(THIRD, false));
                    }
                }
                Event::Text(text) | Event::Ime(egui::ImeEvent::Commit(text)) => {
                    self.write(None, text, out);
                }
                // The window takes these for itself.
                Event::Copy => self.with_control('c', out),
                Event::Cut => self.with_control('x', out),
                Event::Paste(text) => {
                    // The programs know of what the computer has copied only now.
                    let mut pasted = lock(&self.pasted);
                    if pasted.is_asked {
                        pasted.text.clone_from(text);
                        out.extend(rfb::offer_text());
                        self.offered = Some(Instant::now());
                        self.later = events.cloned().collect();
                        return;
                    }
                    drop(pasted);
                    out.extend(rfb::text(text));
                    self.with_control('v', out);
                }
                _ => {}
            }
        }
    }

    fn with_control(&mut self, letter: char, out: &mut Vec<u8>) {
        let last = self.modifiers;
        self.set(Modifiers::CTRL, out);
        Self::tap(rfb::letter(letter), out);
        self.set(last, out);
    }

    /// None is down any more.
    fn let_go(&mut self, out: &mut Vec<u8>) {
        self.offered = None;
        self.later.clear();
        self.settle(Duration::ZERO, out);
        for (_, number) in self.held.drain() {
            out.extend(rfb::key(number, false));
        }
        if self.third.take().is_some() {
            out.extend(rfb::key(THIRD, false));
        }
        self.set(Modifiers::NONE, out);
    }
}

/// The number that X has for a key.
fn number(key: Key) -> Option<u32> {
    Some(match key {
        Key::Enter => 0xff0d,
        Key::Backspace => 0xff08,
        Key::Tab => 0xff09,
        Key::Escape => 0xff1b,
        Key::Delete => 0xffff,
        Key::Home => 0xff50,
        Key::ArrowLeft => 0xff51,
        Key::ArrowUp => 0xff52,
        Key::ArrowRight => 0xff53,
        Key::ArrowDown => 0xff54,
        Key::PageUp => 0xff55,
        Key::PageDown => 0xff56,
        Key::End => 0xff57,
        Key::Insert => 0xff63,
        Key::Space => 0x20,
        key if (Key::F1..=Key::F24).contains(&key) => 0xffbe + key as u32 - Key::F1 as u32,
        key => {
            let mut letters = key.symbol_or_name().chars();
            let (Some(letter), None) = (letters.next(), letters.next()) else {
                return None;
            };
            rfb::letter(letter.to_ascii_lowercase())
        }
    })
}

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Brings what the container shows, until it ends.
fn follow(
    from: impl io::Read,
    mut to: impl Write + Send + 'static,
    (picture, pasted): (&Mutex<Picture>, &Mutex<Pasted>),
    said: Receiver<Vec<u8>>,
    say: &Sender<Vec<u8>>,
    context: &Context,
) -> io::Result<()> {
    // Points come by megabytes.
    let (mut reader, size) = rfb::greet(BufReader::with_capacity(256 << 10, from), &mut to)?;
    lock(picture).hear(News::Size(size.0.into(), size.1.into()));
    // Another writes, so that nobody waits for a container that does not read.
    thread::spawn(move || {
        while let Ok(bytes) = said.recv() {
            if to.write_all(&bytes).and_then(|()| to.flush()).is_err() {
                return;
            }
        }
    });
    loop {
        let news = reader.news()?;
        match news {
            News::Whole => {
                context.request_repaint();
                let _ = say.send(rfb::ask_for(reader.size(), true));
            }
            News::TakesAllLetters => {
                lock(pasted).is_asked = true;
                let _ = say.send(rfb::take_all_letters());
            }
            News::OffersText => {
                let _ = say.send(rfb::ask_for_text());
            }
            News::AsksForText => {
                let _ = say.send(rfb::give_text(&lock(pasted).text));
            }
            News::Text(_) => {
                lock(picture).hear(news);
                context.request_repaint();
            }
            _ => lock(picture).hear(news),
        }
    }
}

impl Screen {
    /// The one of the container `name`.
    pub fn new(name: String, context: &Context) -> io::Result<Self> {
        let words = ["screen", "--raw", &name].map(String::from);
        let mut child = client::silobox(&words)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let (Some(from), Some(to)) = (child.stdout.take(), child.stdin.take()) else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        let sound = Sound::new(&name).ok();
        let (say, said) = mpsc::channel();
        let picture = Arc::new(Mutex::new(Picture::default()));
        let keys = Keys::default();
        let pasted = keys.pasted.clone();
        let (for_it, answer, context) = (picture.clone(), say.clone(), context.clone());
        thread::spawn(move || {
            let result = follow(
                from,
                BufWriter::new(to),
                (&for_it, &pasted),
                said,
                &answer,
                &context,
            );
            let is_start = lock(&for_it).size == [0, 0];
            let why = result.err().and_then(|e| match e.kind() {
                // The end of the container is not a mistake.
                io::ErrorKind::UnexpectedEof if is_start => {
                    Some("the program has ended before it had a screen".to_owned())
                }
                io::ErrorKind::UnexpectedEof => None,
                _ => Some(e.to_string()),
            });
            lock(&for_it).ended = Some(why);
            context.request_repaint();
        });
        Ok(Self {
            name,
            has_keyboard: cfg!(not(target_os = "android")),
            scale: client::scale(),
            picture,
            say,
            texture: None,
            wanted: ((0, 0), Instant::now(), true),
            keys,
            buttons: 0,
            place: (0, 0),
            turned: egui::Vec2::ZERO,
            _process: Owned::new(child),
            _sound: sound,
        })
    }

    /// Whether there is no more, and why if it is for a mistake.
    pub fn ended(&self) -> Option<Option<String>> {
        lock(&self.picture).ended.clone()
    }

    /// Leaves no key down.
    fn let_go(&mut self) {
        let mut out = Vec::new();
        self.keys.let_go(&mut out);
        let _ = self.say.send(out);
    }

    /// Asks the program in front to close.
    pub fn ask_to_close(&mut self) {
        let mut out = Vec::new();
        self.keys.let_go(&mut out);
        out.extend(rfb::key(ALT, true));
        Keys::tap(F4, &mut out);
        out.extend(rfb::key(ALT, false));
        let _ = self.say.send(out);
    }

    /// Brings what has changed to the card.
    fn draw(&mut self, context: &Context) {
        let mut picture = lock(&self.picture);
        if let Some(text) = picture.copied.take() {
            client::copy(context, text);
        }
        let Some(part) = picture.changed.take() else {
            return;
        };
        let image = picture.image(part);
        let options = TextureOptions::LINEAR;
        match &mut self.texture {
            Some(texture) if texture.resolution() == picture.size => {
                texture.set_partial([part.x, part.y], image, options);
            }
            // With another size all has changed.
            texture => *texture = Some(context.load_texture("screen", image, options)),
        }
    }

    /// How many of its points there are for one of the window. As many as the computer has, for
    /// letters to be sharp, but no more than what programs know: they would be too small.
    fn fine(&self, context: &Context) -> f32 {
        context.pixels_per_point().min(self.scale)
    }

    /// Asks for the size that there is room for, once it stays.
    fn fit(&mut self, room: egui::Vec2, context: &Context) {
        // Programs with windows do not count on less than this. Where there is less room, as in a
        // telephone, it is seen smaller.
        const LEAST: f32 = 720.0;
        let room = room * self.fine(context);
        let room = room * (LEAST * self.scale / room.x.max(1.0)).max(1.0);
        // A point that is only there in part is not one.
        let size = (room.x.max(64.0) + 0.01, room.y.max(64.0) + 0.01);
        let size = (size.0 as u16, size.1 as u16);
        if size != self.wanted.0 {
            self.wanted = (size, Instant::now(), false);
        }
        if self.wanted.2 {
            return;
        }
        let picture = lock(&self.picture);
        let left = CALM.saturating_sub(self.wanted.1.elapsed());
        match picture.number {
            Some(number) if left.is_zero() => {
                self.wanted.2 = true;
                if picture.size != [size.0, size.1].map(usize::from) {
                    let _ = self.say.send(rfb::resize(size, number));
                }
            }
            // It says that it takes them with the first update.
            _ => context.request_repaint_after(left.max(Duration::from_millis(20))),
        }
    }

    pub fn show(&mut self, ui: &mut Ui) {
        self.draw(ui.ctx());
        let room = ui.available_size();
        self.fit(room, ui.ctx());
        let (rect, response) = ui.allocate_exact_size(room, Sense::click_and_drag());
        ui.painter()
            .rect_filled(rect, CornerRadius::ZERO, Color32::BLACK);
        let Some(texture) = &self.texture else {
            ui.put(rect, egui::Spinner::new());
            return;
        };
        // As large as it is, or less if it has not the size of the window yet.
        let size = texture.resolution_vec2();
        let most = 1.0 / self.fine(ui.ctx());
        let scale = (room.x / size.x).min(room.y / size.y).min(most);
        // Each of its points over one of the computer.
        let start = rect.min.round_to_pixels(ui.ctx().pixels_per_point());
        let shown = Rect::from_min_size(start, size * scale);
        let whole = Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0));
        ui.painter()
            .image(texture.id(), shown, whole, Color32::WHITE);
        let size = texture.resolution();
        let to_place = |at: Pos2| {
            let at = (at - shown.min) / scale;
            let inside = |n: f32, most: usize| n.clamp(0.0, most as f32 - 1.0) as u16;
            (inside(at.x, size[0]), inside(at.y, size[1]))
        };

        if response.clicked() || ui.memory(|m| m.focused().is_none()) {
            response.request_focus();
        }
        let mut out = Vec::new();
        let events = ui.input(|i| i.events.clone());
        let is_over = response.contains_pointer() || self.buttons != 0;
        if response.has_focus() && ui.input(|i| i.focused) {
            let filter = EventFilter {
                tab: true,
                horizontal_arrows: true,
                vertical_arrows: true,
                escape: true,
            };
            ui.memory_mut(|m| m.set_focus_lock_filter(response.id, filter));
            self.keys.hear(&events, &mut out);
            if self.keys.settle(MOMENT, &mut out) {
                ui.request_repaint_after(MOMENT);
            }
            if self.keys.offered.is_some() {
                ui.request_repaint_after(NOTICE);
            }
            if self.has_keyboard {
                // So the one of a telephone comes out.
                ui.output_mut(|o| {
                    o.ime = Some(egui::output::IMEOutput {
                        rect,
                        cursor_rect: Rect::from_min_size(rect.min, egui::vec2(1.0, 1.0)),
                        should_interrupt_composition: false,
                        purpose: egui::IMEPurpose::Terminal,
                    });
                });
            }
        } else {
            self.keys.let_go(&mut out);
        }
        if is_over {
            self.hear_mouse(&events, to_place, &mut out);
        }
        if !out.is_empty() {
            let _ = self.say.send(out);
        }
    }

    fn hear_mouse(
        &mut self,
        events: &[Event],
        to_place: impl Fn(Pos2) -> (u16, u16),
        out: &mut Vec<u8>,
    ) {
        for event in events {
            match event {
                Event::PointerMoved(at) => {
                    let place = to_place(*at);
                    if place != self.place {
                        self.place = place;
                        out.extend(rfb::mouse(place, self.buttons));
                    }
                }
                Event::PointerButton {
                    pos,
                    button,
                    pressed,
                    ..
                } => {
                    let bit = match button {
                        PointerButton::Primary => 1,
                        PointerButton::Middle => 2,
                        PointerButton::Secondary => 4,
                        PointerButton::Extra1 | PointerButton::Extra2 => continue,
                    };
                    if *pressed {
                        self.buttons |= bit;
                    } else {
                        self.buttons &= !bit;
                    }
                    self.place = to_place(*pos);
                    out.extend(rfb::mouse(self.place, self.buttons));
                }
                Event::MouseWheel { unit, delta, .. } => {
                    self.turned += match unit {
                        // What programs move with a step of the wheel, more or less.
                        MouseWheelUnit::Point => *delta / 40.0,
                        MouseWheelUnit::Line => *delta,
                        MouseWheelUnit::Page => *delta * 5.0,
                    };
                    // Each step is a button that goes down and up.
                    for (turned, more, less) in
                        [(&mut self.turned.y, 8, 16), (&mut self.turned.x, 32, 64)]
                    {
                        let steps = turned.trunc();
                        *turned -= steps;
                        let bit = if steps > 0.0 { more } else { less };
                        for _ in 0..(steps.abs() as usize).min(50) {
                            out.extend(rfb::mouse(self.place, self.buttons | bit));
                            out.extend(rfb::mouse(self.place, self.buttons));
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// A window that is only the screen of a container, and ends with it.
pub struct Alone {
    screen: Screen,
    /// When somebody asked for it to be closed.
    asked: Option<Instant>,
    /// Whether the program goes on without this window.
    only_looks: bool,
}

impl Alone {
    pub fn new(screen: Screen, only_looks: bool) -> Self {
        Self {
            screen,
            asked: None,
            only_looks,
        }
    }
}

impl eframe::App for Alone {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        const NOTE: Duration = Duration::from_secs(5);
        let is_closing = ui.input(|i| i.viewport().close_requested());
        match self.screen.ended() {
            Some(None) => {
                ui.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
            Some(Some(why)) => {
                ui.centered_and_justified(|ui| ui.label(why));
                return;
            }
            None => {}
        }
        if is_closing && self.only_looks {
            self.screen.let_go();
        } else if is_closing {
            if self.asked.is_some_and(|at| at.elapsed() < NOTE) {
                // Without its screen the program ends too.
                client::forget(&["rm", "-f", &self.screen.name].map(String::from));
                return;
            }
            // The program may have something to ask before.
            self.screen.ask_to_close();
            self.asked = Some(Instant::now());
            ui.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }
        self.screen.show(ui);
        if let Some(at) = self.asked
            && let since = at.elapsed()
            && since < NOTE
        {
            // One that closes at once does not need it.
            if since > Duration::from_secs(1) {
                let place = ui.max_rect().center_bottom() - egui::vec2(0.0, 24.0);
                let text = "Close it again to end the program without waiting for it";
                egui::Area::new(egui::Id::unique("closing"))
                    .fixed_pos(place)
                    .pivot(egui::Align2::CENTER_BOTTOM)
                    .show(ui.ctx(), |ui| {
                        egui::Frame::popup(ui.style()).show(ui, |ui| ui.label(text));
                    });
            }
            ui.request_repaint_after(Duration::from_millis(500));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(key: Key, pressed: bool, modifiers: Modifiers) -> Event {
        Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers,
        }
    }

    /// The numbers of the keys, with a minus for those that go up.
    fn said(out: &[u8]) -> Vec<i64> {
        let one = |k: &[u8; 8]| {
            assert_eq!(k[0], 4);
            let number = i64::from(u32::from_be_bytes([k[4], k[5], k[6], k[7]]));
            if k[1] == 1 { number } else { -number }
        };
        out.as_chunks().0.iter().map(one).collect()
    }

    #[test]
    fn keys_are_those_of_x() {
        let mut keys = Keys::default();
        let mut hear = |events: &[Event]| {
            let mut out = Vec::new();
            keys.hear(events, &mut out);
            said(&out)
        };
        // A letter is down until it is let go.
        let down = key(Key::A, true, Modifiers::SHIFT);
        assert_eq!(hear(&[down, Event::Text("A".into())]), [0x41]);
        assert_eq!(hear(&[key(Key::A, false, Modifiers::NONE)]), [-0x41]);
        // One with Ctrl.
        let control = i64::from(CONTROL);
        assert_eq!(hear(&[key(Key::S, true, Modifiers::CTRL)]), [control, 0x73]);
        // Ctrl and Alt are for what is written, as in the keyboards of Europe.
        let both = Modifiers::CTRL | Modifiers::ALT;
        let at = key(Key::Num2, true, both);
        let events = [
            key(Key::S, false, Modifiers::CTRL),
            Event::ModifiersChanged(both),
            at,
            Event::Text("@".into()),
        ];
        let (alt, third) = (i64::from(ALT), i64::from(THIRD));
        assert_eq!(hear(&events), [-0x73, alt, -control, -alt, third, 0x40]);
        // Without a key.
        assert_eq!(
            hear(&[Event::Text("ñł".into())]),
            [0xf1, -0xf1, 0x0100_0142, -0x0100_0142]
        );
        assert_eq!(
            hear(&[Event::Text("#".into()), Event::Text("a".into())]),
            [0x23, -0x23, 0x61, -0x61]
        );
        assert_eq!(hear(&[Event::Copy]), [control, 0x63, -0x63, -control]);
        assert_eq!(number(Key::F12), Some(0xffc9));
        let mut out = Vec::new();
        keys.let_go(&mut out);
        assert_eq!(said(&out), [-0x40, -third]);
    }

    #[test]
    fn what_is_told_is_drawn() {
        let mut picture = Picture::default();
        let part = |x, y, width, height| Part {
            x,
            y,
            width,
            height,
        };
        picture.hear(News::Size(3, 3));
        picture.changed = None;
        let points = [10, 0, 0, 0, 20, 0, 0, 0].into();
        picture.hear(News::Points(part(0, 0, 2, 1), points));
        // Over itself, one down.
        picture.hear(News::Copy((0, 0), part(1, 1, 2, 2)));
        let red: Vec<u8> = picture.points.iter().map(Color32::r).collect();
        assert_eq!(red, [10, 20, 0, 0, 10, 20, 0, 0, 0]);
        assert_eq!(picture.changed, Some(part(0, 0, 3, 3)));
        assert_eq!(picture.image(part(1, 1, 2, 1)).resolution(), [2, 1]);
    }
}
