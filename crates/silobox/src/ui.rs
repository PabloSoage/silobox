//! `silobox ui`: everything at a glance in the terminal, in the manner of lazydocker. What there
//! is comes from a [`Watcher`] in another thread, and what is asked for is done by other
//! processes of silobox, so nothing here waits for anything.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use ratatui::Frame;
use ratatui::crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::crossterm::execute;
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::symbols::Marker;
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Axis, Block, BorderType, Chart, Clear, Dataset, GraphType, List, ListState, Paragraph, Wrap,
};
use silobox_panel::{Action, Container, Item, Model, Snapshot, cleaning, short, size};

use crate::Failure;
use crate::home::{Home, Os, is_attended};
use crate::log::{self, Part};
use crate::manage::span;
use crate::record::now;
use crate::watch::{EACH, Watcher};

const ACCENT: Color = Color::Cyan;
const QUIET: Color = Color::DarkGray;

/// The lists on the left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Panel {
    Projects,
    Containers,
    Images,
    Volumes,
    Networks,
}

const PANELS: [Panel; 5] = [
    Panel::Projects,
    Panel::Containers,
    Panel::Images,
    Panel::Volumes,
    Panel::Networks,
];

impl Panel {
    fn title(self) -> &'static str {
        match self {
            Self::Projects => "Projects",
            Self::Containers => "Containers",
            Self::Images => "Images",
            Self::Volumes => "Volumes",
            Self::Networks => "Networks",
        }
    }

    fn tabs(self) -> &'static [Tab] {
        match self {
            Self::Projects => &[Tab::Logs, Tab::Services],
            Self::Containers => &[
                Tab::Logs,
                Tab::Stats,
                Tab::Environment,
                Tab::Config,
                Tab::Programs,
            ],
            Self::Images => &[Tab::About, Tab::Layers],
            Self::Volumes | Self::Networks => &[Tab::About],
        }
    }
}

/// What can be seen on the right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Logs,
    Stats,
    Services,
    Environment,
    Config,
    Programs,
    About,
    Layers,
}

impl Tab {
    fn title(self) -> &'static str {
        match self {
            Self::Logs => "Logs",
            Self::Stats => "Stats",
            Self::Services => "Services",
            Self::Environment => "Environment",
            Self::Config => "Config",
            Self::Programs => "Programs",
            Self::About => "About",
            Self::Layers => "Layers",
        }
    }
}

/// What other threads tell.
enum Message {
    Snapshot(Box<Snapshot>),
    /// Something could not be looked at.
    Trouble(String),
    /// Lines of a log, for the one that asked with that number.
    Log(u64, Vec<Line<'static>>),
    /// The answer of a command, for the one that asked with that number.
    Text(u64, String),
    /// Something that was asked for is done, or why not.
    Done(String, Result<(), String>),
}

/// The main pane when it shows text.
#[derive(Default)]
struct Text {
    /// Which one it is, so that old answers are not taken for new ones.
    number: u64,
    /// What it is about.
    of: String,
    lines: VecDeque<Line<'static>>,
    /// The first line to see, or the end if it is not set.
    from: Option<usize>,
    /// Ends the thread that brings it.
    over: Arc<AtomicBool>,
    /// When it was asked for.
    asked: Option<Instant>,
}

/// A window over the rest.
enum Over {
    Menu {
        title: String,
        actions: Vec<Action>,
        at: usize,
    },
    Question(Action),
    /// What went wrong, whole.
    Mistake(String),
    Help,
}

struct App {
    model: Model,
    /// Whether anything has come yet.
    is_ready: bool,
    panel: Panel,
    /// The name of what is chosen in each panel.
    chosen: [String; PANELS.len()],
    states: [ListState; PANELS.len()],
    tab: usize,
    /// Whether the keys are for the main pane, and whether it has all the room.
    in_main: bool,
    is_large: bool,
    text: Text,
    filter: String,
    is_filtering: bool,
    over: Option<Over>,
    /// What is being done.
    doing: Vec<String>,
    note: Option<(Instant, String)>,
    /// Where each panel and tab is, for the mouse.
    places: Vec<(Panel, Rect)>,
    tabs: Vec<(usize, Rect)>,
    main: Rect,
    send: Sender<Message>,
    /// Asks the watcher to look now.
    hurry: Arc<AtomicBool>,
    is_over: bool,
}

/// Runs until it is told to end.
pub fn run() -> Result<(), Failure> {
    let (send, receive) = mpsc::channel();
    let hurry = Arc::new(AtomicBool::new(false));
    watch(send.clone(), Arc::clone(&hurry));
    let mut app = App::new(send, hurry);
    let mut terminal = ratatui::init();
    let _ = execute!(io::stdout(), EnableMouseCapture);
    let result = go(&mut terminal, &mut app, &receive);
    let _ = execute!(io::stdout(), DisableMouseCapture);
    ratatui::restore();
    result
}

/// Looks at everything each second.
fn watch(send: Sender<Message>, hurry: Arc<AtomicBool>) {
    thread::spawn(move || {
        let mut watcher = Watcher::new();
        loop {
            let start = Instant::now();
            let message = match watcher.look() {
                Ok(snapshot) => Message::Snapshot(Box::new(snapshot)),
                Err(error) => Message::Trouble(error.to_string()),
            };
            if send.send(message).is_err() {
                return;
            }
            while start.elapsed() < EACH {
                if hurry.swap(false, Ordering::Relaxed) {
                    watcher.hurry();
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    });
}

fn go(
    terminal: &mut ratatui::DefaultTerminal,
    app: &mut App,
    receive: &Receiver<Message>,
) -> Result<(), Failure> {
    let mut is_old = true;
    while !app.is_over {
        while let Ok(message) = receive.try_recv() {
            app.hear(message);
            is_old = true;
        }
        if is_old {
            app.look_for_text();
            terminal.draw(|frame| app.draw(frame))?;
            is_old = false;
        }
        if !event::poll(Duration::from_millis(30))? {
            continue;
        }
        is_old = true;
        // All that has come at once, such as a turn of the wheel, is drawn once.
        loop {
            let wanted = match event::read()? {
                Event::Key(key) if key.kind != KeyEventKind::Release => app.press(key),
                Event::Mouse(mouse) => app.point(mouse),
                _ => None,
            };
            if let Some(action) = wanted {
                app.act(action, |arguments| {
                    let _ = execute!(io::stdout(), DisableMouseCapture);
                    ratatui::restore();
                    let result = lend(arguments);
                    *terminal = ratatui::init();
                    let _ = execute!(io::stdout(), EnableMouseCapture);
                    result
                });
            }
            if app.is_over || !event::poll(Duration::ZERO)? {
                break;
            }
        }
    }
    Ok(())
}

/// Runs a command of silobox with the terminal for itself.
fn lend(arguments: &[String]) -> io::Result<()> {
    println!("silobox {}\n", arguments.join(" "));
    let status = Command::new(std::env::current_exe()?)
        .args(arguments)
        .status()?;
    if !status.success() {
        println!(
            "\nIt ended with code {}. Press Enter.",
            status.code().unwrap_or(-1)
        );
        io::stdin().read_line(&mut String::new())?;
    }
    Ok(())
}

/// Runs a command of silobox, and returns what it has written.
fn ask(arguments: &[String]) -> Result<String, String> {
    let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    let done = command.args(arguments).stdin(Stdio::null()).output();
    let done = done.map_err(|e| e.to_string())?;
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim_end().to_owned();
    if done.status.success() {
        Ok(text(&done.stdout))
    } else {
        let why = text(&done.stderr);
        Err(why.strip_prefix("silobox: ").unwrap_or(&why).to_owned())
    }
}

/// Opens an address with what the user has for it.
fn browse(address: &str) -> io::Result<()> {
    #[cfg(windows)]
    let mut command = {
        let mut command = Command::new("rundll32");
        command.arg("url.dll,FileProtocolHandler");
        command
    };
    #[cfg(not(windows))]
    let mut command = Command::new(if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    });
    command
        .arg(address)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(drop)
}

impl App {
    fn new(send: Sender<Message>, hurry: Arc<AtomicBool>) -> Self {
        Self {
            model: Model::default(),
            is_ready: false,
            panel: Panel::Containers,
            chosen: Default::default(),
            states: Default::default(),
            tab: 0,
            in_main: false,
            is_large: false,
            text: Text::default(),
            filter: String::new(),
            is_filtering: false,
            over: None,
            doing: Vec::new(),
            note: None,
            places: Vec::new(),
            tabs: Vec::new(),
            main: Rect::default(),
            send,
            hurry,
            is_over: false,
        }
    }

    fn hear(&mut self, message: Message) {
        match message {
            Message::Snapshot(snapshot) => {
                self.model.update(*snapshot);
                self.is_ready = true;
            }
            Message::Trouble(text) => self.note = Some((Instant::now(), text)),
            Message::Log(number, lines) if number == self.text.number => {
                /// As many lines as anybody would go back.
                const MOST: usize = 10_000;
                self.text.lines.extend(lines);
                while self.text.lines.len() > MOST {
                    self.text.lines.pop_front();
                    if let Some(from) = &mut self.text.from {
                        *from = from.saturating_sub(1);
                    }
                }
            }
            Message::Text(number, text) if number == self.text.number => {
                self.text.lines = text.lines().map(|l| painted(l.as_bytes())).collect();
            }
            Message::Log(..) | Message::Text(..) => {}
            Message::Done(name, result) => {
                if let Some(at) = self.doing.iter().position(|d| *d == name) {
                    self.doing.remove(at);
                }
                match result {
                    Ok(()) => self.note = Some((Instant::now(), format!("{name}: done"))),
                    Err(why) => self.over = Some(Over::Mistake(format!("{name}\n\n{why}"))),
                }
                self.hurry.store(true, Ordering::Relaxed);
            }
        }
    }

    /// The names in a panel that go with the filter.
    fn names(&self, panel: Panel) -> Vec<String> {
        let now = &self.model.now;
        let names: Vec<String> = match panel {
            Panel::Projects => self
                .model
                .projects()
                .into_keys()
                .map(String::from)
                .collect(),
            Panel::Containers => now.containers.iter().map(|c| c.id.clone()).collect(),
            Panel::Images => now
                .images
                .iter()
                .map(|i| format!("{} {}", i.name, i.system))
                .collect(),
            Panel::Volumes => now
                .volumes
                .iter()
                .map(|v| format!("{} {}", v.name, v.system))
                .collect(),
            Panel::Networks => now.networks.iter().map(|n| n.name.clone()).collect(),
        };
        if self.filter.is_empty() || panel != self.panel {
            return names;
        }
        let wanted = self.filter.to_lowercase();
        let fits = |name: &String| {
            let text = match now.containers.iter().find(|c| c.id == *name) {
                Some(c) if panel == Panel::Containers => format!("{} {}", c.name, c.image),
                _ => name.clone(),
            };
            text.to_lowercase().contains(&wanted)
        };
        names.into_iter().filter(fits).collect()
    }

    /// Where the chosen one of a panel is. If it is gone, the one that took its place.
    fn at(&mut self, panel: Panel) -> Option<usize> {
        let names = self.names(panel);
        let chosen = &mut self.chosen[panel as usize];
        let state = &mut self.states[panel as usize];
        let at = names.iter().position(|n| n == chosen);
        let at = at.unwrap_or_else(|| state.selected().unwrap_or(0).min(names.len().max(1) - 1));
        let Some(name) = names.get(at) else {
            chosen.clear();
            state.select(None);
            return None;
        };
        chosen.clone_from(name);
        state.select(Some(at));
        Some(at)
    }

    /// Does something with what is chosen.
    fn with_chosen<T>(&self, f: impl FnOnce(Item) -> T) -> Option<T> {
        let now = &self.model.now;
        let name = &self.chosen[self.panel as usize];
        match self.panel {
            Panel::Projects => {
                let projects = self.model.projects();
                let (name, all) = projects.get_key_value(name.as_str())?;
                Some(f(Item::Project(name, all)))
            }
            Panel::Containers => now
                .containers
                .iter()
                .find(|c| c.id == *name)
                .map(|c| f(Item::Container(c))),
            Panel::Images => {
                let (name, system) = name.rsplit_once(' ')?;
                let found = now
                    .images
                    .iter()
                    .find(|i| i.name == name && i.system == system);
                found.map(|i| f(Item::Image(i)))
            }
            Panel::Volumes => {
                let (name, system) = name.rsplit_once(' ')?;
                let found = now
                    .volumes
                    .iter()
                    .find(|v| v.name == name && v.system == system);
                found.map(|v| f(Item::Volume(v)))
            }
            Panel::Networks => now
                .networks
                .iter()
                .find(|n| n.name == *name)
                .map(|n| f(Item::Network(n))),
        }
    }

    fn tab(&self) -> Tab {
        let tabs = self.panel.tabs();
        tabs[self.tab.min(tabs.len() - 1)]
    }

    /// Asks for the text of the main pane, if it is of something else or it is time again.
    fn look_for_text(&mut self) {
        for panel in PANELS {
            self.at(panel);
        }
        let tab = self.tab();
        // One that starts again has a new log.
        let run = |c: &Container| format!("{}{}", c.id, if c.is_up() { "+" } else { "" });
        let of = self.with_chosen(|item| match item {
            Item::Container(c) => run(c),
            Item::Project(_, all) => all.iter().map(|c| run(c)).collect(),
            Item::Image(i) => format!("{} {}", i.name, i.id),
            Item::Volume(v) => v.path.clone(),
            Item::Network(n) => n.name.clone(),
        });
        let of = format!("{tab:?} {}", of.unwrap_or_default());
        let is_same = of == self.text.of;
        let is_time = tab == Tab::Programs
            && self
                .text
                .asked
                .is_none_or(|a| a.elapsed() > Duration::from_secs(2));
        if is_same && !is_time {
            return;
        }
        if !is_same {
            self.text.over.store(true, Ordering::Relaxed);
            let number = self.text.number + 1;
            self.text = Text {
                number,
                of,
                // Only a log is seen from its end.
                from: (tab != Tab::Logs).then_some(0),
                ..Text::default()
            };
        }
        self.text.asked = Some(Instant::now());
        let logs = self.with_chosen(|item| match item {
            Item::Container(c) => vec![(c.id.clone(), c.system.clone(), String::new())],
            Item::Project(_, all) => {
                let service =
                    |c: &Container| c.project.as_ref().map_or(String::new(), |p| p.1.clone());
                let one = |c: &&Container| (c.id.clone(), c.system.clone(), service(c));
                all.iter().map(one).collect()
            }
            _ => Vec::new(),
        });
        let arguments = self.with_chosen(|item| {
            let words: &[&str] = match (tab, item) {
                (Tab::Config, Item::Container(c)) => &["inspect", &c.id],
                (Tab::Programs, Item::Container(c)) if c.is_up() => &["top", &c.id],
                (Tab::Layers, Item::Image(i)) => &["history", &i.name],
                _ => return None,
            };
            Some(words.iter().map(|&w| w.to_owned()).collect::<Vec<_>>())
        });
        let (send, number) = (self.send.clone(), self.text.number);
        if tab == Tab::Logs {
            for (at, one) in logs.unwrap_or_default().into_iter().enumerate() {
                let (send, over) = (send.clone(), Arc::clone(&self.text.over));
                thread::spawn(move || follow(&one, at, &over, number, &send));
            }
        } else if let Some(arguments) = arguments.flatten() {
            thread::spawn(move || {
                let text = ask(&arguments).unwrap_or_else(|why| why);
                let _ = send.send(Message::Text(number, text));
            });
        }
    }

    /// Does what was asked for. `lend` runs what needs the terminal.
    fn act(&mut self, action: Action, lend: impl FnOnce(&[String]) -> io::Result<()>) {
        if action.is_terminal {
            if let Err(error) = lend(&action.arguments) {
                self.over = Some(Over::Mistake(error.to_string()));
            }
            self.hurry.store(true, Ordering::Relaxed);
            return;
        }
        let name = match self.with_chosen(|item| match item {
            Item::Container(c) => c.name.clone(),
            Item::Project(name, _) => name.to_owned(),
            Item::Image(i) => short(&i.name).to_owned(),
            Item::Volume(v) => v.name.clone(),
            Item::Network(n) => n.name.clone(),
        }) {
            Some(of) if !matches!(action.arguments[0].as_str(), "prune") => {
                format!("{} {of}", action.name)
            }
            _ => format!("delete {}", action.name),
        };
        self.doing.push(name.clone());
        let send = self.send.clone();
        thread::spawn(move || {
            let result = ask(&action.arguments).map(drop);
            let _ = send.send(Message::Done(name, result));
        });
    }

    /// Asks before what loses something.
    fn wish(&mut self, action: Action) -> Option<Action> {
        if action.question.is_some() {
            self.over = Some(Over::Question(action));
            return None;
        }
        Some(action)
    }

    /// Attends a key. Returns what is to be done, if it is something of silobox.
    fn press(&mut self, key: KeyEvent) -> Option<Action> {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.is_over = true;
            return None;
        }
        match self.over.take() {
            Some(Over::Question(mut action)) => {
                return match key.code {
                    KeyCode::Char('y' | 'Y') | KeyCode::Enter => {
                        action.question = None;
                        Some(action)
                    }
                    KeyCode::Char('n' | 'N' | 'q') | KeyCode::Esc => None,
                    _ => {
                        self.over = Some(Over::Question(action));
                        None
                    }
                };
            }
            Some(Over::Menu { title, actions, at }) => {
                let last = actions.len() - 1;
                let at = match key.code {
                    KeyCode::Esc | KeyCode::Char('q' | 'x') => return None,
                    KeyCode::Up => at.checked_sub(1).unwrap_or(last),
                    KeyCode::Down => (at + 1) % (last + 1),
                    KeyCode::Enter => return self.wish(actions[at].clone()),
                    KeyCode::Char(c) => match actions.iter().find(|a| a.key == c) {
                        Some(action) => return self.wish(action.clone()),
                        None => at,
                    },
                    _ => at,
                };
                self.over = Some(Over::Menu { title, actions, at });
                return None;
            }
            Some(Over::Mistake(_) | Over::Help) => return None,
            None => {}
        }
        if self.is_filtering {
            match key.code {
                KeyCode::Enter => self.is_filtering = false,
                KeyCode::Esc => {
                    self.is_filtering = false;
                    self.filter.clear();
                }
                KeyCode::Backspace => drop(self.filter.pop()),
                KeyCode::Char(c) => self.filter.push(c),
                _ => {}
            }
            return None;
        }
        let page = i64::from(self.main.height.saturating_sub(4)).max(1);
        match key.code {
            KeyCode::Char('q') => self.is_over = true,
            KeyCode::Esc if self.in_main || self.is_large => {
                (self.in_main, self.is_large) = (false, false);
            }
            KeyCode::Esc => self.filter.clear(),
            KeyCode::Enter => self.in_main = true,
            KeyCode::Char('+') => self.is_large = !self.is_large,
            KeyCode::Char('?') => self.over = Some(Over::Help),
            KeyCode::Char('/') => (self.is_filtering, self.in_main) = (true, false),
            KeyCode::PageUp => self.scroll(-page),
            KeyCode::PageDown => self.scroll(page),
            KeyCode::Home => self.text.from = Some(0),
            KeyCode::End => self.text.from = None,
            KeyCode::Up | KeyCode::Char('k') if self.in_main => self.scroll(-1),
            KeyCode::Down | KeyCode::Char('j') if self.in_main => self.scroll(1),
            KeyCode::Up | KeyCode::Char('k') => self.step(-1),
            KeyCode::Down | KeyCode::Char('j') => self.step(1),
            KeyCode::Char('[') => self.turn(-1),
            KeyCode::Char(']') => self.turn(1),
            KeyCode::Left | KeyCode::Char('h') if self.in_main => self.turn(-1),
            KeyCode::Right | KeyCode::Char('l') if self.in_main => self.turn(1),
            KeyCode::Left | KeyCode::Char('h') | KeyCode::BackTab => self.go_to(-1),
            KeyCode::Right | KeyCode::Char('l') | KeyCode::Tab => self.go_to(1),
            KeyCode::Char(c @ '1'..='5') => {
                self.show(PANELS[c as usize - '1' as usize]);
            }
            KeyCode::Char('b') => {
                self.over = Some(Over::Menu {
                    title: "Delete to free space".into(),
                    actions: cleaning(),
                    at: 0,
                });
            }
            KeyCode::Char('w') => {
                let pages = self.with_chosen(|item| match item {
                    Item::Container(c) => c.pages(),
                    Item::Project(_, all) => all.iter().flat_map(|c| c.pages()).collect(),
                    _ => Vec::new(),
                });
                let note = match pages.unwrap_or_default().first() {
                    Some(page) => match browse(page) {
                        Ok(()) => format!("{page} is in the browser"),
                        Err(error) => error.to_string(),
                    },
                    None => "it has no published port".into(),
                };
                self.note = Some((Instant::now(), note));
            }
            KeyCode::Char('x') => {
                let actions = self.with_chosen(|item| item.actions()).unwrap_or_default();
                if !actions.is_empty() {
                    self.over = Some(Over::Menu {
                        title: "What to do".into(),
                        actions,
                        at: 0,
                    });
                }
            }
            KeyCode::Char(c) => {
                let actions = self.with_chosen(|item| item.actions()).unwrap_or_default();
                if let Some(action) = actions.into_iter().find(|a| a.key == c) {
                    return self.wish(action);
                }
            }
            _ => {}
        }
        None
    }

    fn point(&mut self, mouse: MouseEvent) -> Option<Action> {
        let place = Position::new(mouse.column, mouse.row);
        if self.over.is_some() {
            return None;
        }
        let panel = self.places.iter().find(|p| p.1.contains(place)).copied();
        let wheel = match mouse.kind {
            MouseEventKind::ScrollUp => -1,
            MouseEventKind::ScrollDown => 1,
            MouseEventKind::Down(MouseButton::Left) => 0,
            _ => return None,
        };
        match panel {
            Some((panel, _)) if wheel != 0 => {
                self.show(panel);
                self.step(wheel);
            }
            Some((panel, area)) => {
                self.show(panel);
                let row = usize::from(mouse.row.saturating_sub(area.y + 1));
                let at = self.states[panel as usize].offset() + row;
                if let Some(name) = self.names(panel).get(at) {
                    self.chosen[panel as usize].clone_from(name);
                }
            }
            None if wheel != 0 => self.scroll(3 * wheel),
            None => {
                if let Some((tab, _)) = self.tabs.iter().find(|t| t.1.contains(place)) {
                    self.tab = *tab;
                } else {
                    self.in_main = self.main.contains(place);
                }
            }
        }
        None
    }

    fn show(&mut self, panel: Panel) {
        if panel != self.panel {
            self.panel = panel;
            self.tab = 0;
            self.filter.clear();
        }
        self.in_main = false;
    }

    /// Goes to the next panel that has something, or the one before.
    fn go_to(&mut self, step: i64) {
        let count = PANELS.len() as i64;
        let mut at = self.panel as i64;
        for _ in 0..count {
            at = (at + step).rem_euclid(count);
            let panel = PANELS[at as usize];
            if panel != Panel::Projects || !self.model.projects().is_empty() {
                return self.show(panel);
            }
        }
    }

    fn turn(&mut self, step: i64) {
        let count = self.panel.tabs().len() as i64;
        self.tab = (self.tab as i64 + step).rem_euclid(count) as usize;
    }

    fn step(&mut self, step: i64) {
        let names = self.names(self.panel);
        let Some(at) = self.at(self.panel) else {
            return;
        };
        let at = (at as i64 + step).clamp(0, names.len() as i64 - 1) as usize;
        self.chosen[self.panel as usize].clone_from(&names[at]);
    }

    fn scroll(&mut self, by: i64) {
        let room = usize::from(self.main.height.saturating_sub(3));
        let end = self.text.lines.len().saturating_sub(room);
        let from = self.text.from.unwrap_or(end) as i64 + by;
        // At the end of a log, it goes on with it.
        let is_end = from >= end as i64 && self.tab() == Tab::Logs;
        self.text.from = (!is_end).then_some(from.clamp(0, end as i64) as usize);
    }
}

/// Sends the log of a container, and what it goes on writing.
fn follow(
    (id, system, service): &(String, String, String),
    at: usize,
    over: &AtomicBool,
    number: u64,
    send: &Sender<Message>,
) {
    const LAST: usize = 1000;
    const COLORS: [Color; 6] = [
        Color::Green,
        Color::Yellow,
        Color::Blue,
        Color::Magenta,
        Color::Cyan,
        Color::Red,
    ];
    let Some(home) = Os::parse(system).and_then(|os| Home::of(os).ok()) else {
        return;
    };
    let path: PathBuf = home.container(id);
    let sender = |is_wrong| Lines {
        left: Vec::new(),
        before: (!service.is_empty())
            .then(|| Span::styled(format!("{service} | "), COLORS[at % COLORS.len()])),
        is_wrong,
        number,
        send: send.clone(),
    };
    let part = Part {
        last: Some(LAST),
        since: 0,
    };
    let goes_on = || !over.load(Ordering::Relaxed) && is_attended(&path);
    let log = path.with_extension("log");
    let _ = log::print(
        &log,
        part,
        false,
        &mut sender(false),
        &mut sender(true),
        goes_on,
    );
}

/// Sends what is written to it, line by line.
struct Lines {
    left: Vec<u8>,
    before: Option<Span<'static>>,
    is_wrong: bool,
    number: u64,
    send: Sender<Message>,
}

impl Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.left.extend(bytes);
        let Some(end) = self.left.iter().rposition(|&b| b == b'\n') else {
            return Ok(bytes.len());
        };
        let rest = self.left.split_off(end + 1);
        let whole = std::mem::replace(&mut self.left, rest);
        let lines = whole[..end].split(|&b| b == b'\n').map(|line| {
            let mut line = painted(line);
            if self.is_wrong && line.spans.iter().all(|s| s.style.fg.is_none()) {
                line = line.fg(Color::LightRed);
            }
            if let Some(before) = &self.before {
                line.spans.insert(0, before.clone());
            }
            line
        });
        let message = Message::Log(self.number, lines.collect());
        let gone = |_| io::Error::from(io::ErrorKind::BrokenPipe);
        self.send.send(message).map_err(gone)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A line with the colors that its escape sequences ask for, and without the rest of them. What a
/// program writes cannot do anything else to the terminal.
fn painted(bytes: &[u8]) -> Line<'static> {
    let text = String::from_utf8_lossy(bytes);
    // Only what stays after going back to the start, as in a bar that grows.
    let text = text.trim_end_matches('\r');
    let text = text.rsplit('\r').next().unwrap_or(text);
    let mut spans = Vec::new();
    let mut style = Style::new();
    let mut plain = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => {
                let kind = chars.next();
                let mut codes = String::new();
                match kind {
                    Some('[') => {
                        for c in chars.by_ref() {
                            if ('@'..='~').contains(&c) {
                                if c == 'm' {
                                    if !plain.is_empty() {
                                        spans.push(Span::styled(std::mem::take(&mut plain), style));
                                    }
                                    style = colored(style, &codes);
                                }
                                break;
                            }
                            codes.push(c);
                        }
                    }
                    // A title or a link, up to its end.
                    Some(']') => {
                        while let Some(c) = chars.next() {
                            if c == '\x07' || c == '\x1b' && chars.next_if_eq(&'\\').is_some() {
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            }
            '\t' => plain.push_str("    "),
            c if c.is_control() => {}
            c => plain.push(c),
        }
    }
    if !plain.is_empty() {
        spans.push(Span::styled(plain, style));
    }
    Line::from(spans)
}

/// What a style becomes with the numbers of an escape sequence.
fn colored(mut style: Style, codes: &str) -> Style {
    const BASIC: [Color; 16] = [
        Color::Black,
        Color::Red,
        Color::Green,
        Color::Yellow,
        Color::Blue,
        Color::Magenta,
        Color::Cyan,
        Color::Gray,
        Color::DarkGray,
        Color::LightRed,
        Color::LightGreen,
        Color::LightYellow,
        Color::LightBlue,
        Color::LightMagenta,
        Color::LightCyan,
        Color::White,
    ];
    let mut numbers = codes
        .split([';', ':'])
        .map(|n| n.parse::<u8>().unwrap_or(0));
    while let Some(number) = numbers.next() {
        style = match number {
            0 => Style::new(),
            1 => style.add_modifier(Modifier::BOLD),
            2 => style.add_modifier(Modifier::DIM),
            3 => style.add_modifier(Modifier::ITALIC),
            4 => style.add_modifier(Modifier::UNDERLINED),
            7 => style.add_modifier(Modifier::REVERSED),
            22 => style.remove_modifier(Modifier::BOLD | Modifier::DIM),
            30..=37 => style.fg(BASIC[usize::from(number - 30)]),
            90..=97 => style.fg(BASIC[usize::from(number - 82)]),
            40..=47 => style.bg(BASIC[usize::from(number - 40)]),
            39 => Style { fg: None, ..style },
            49 => Style { bg: None, ..style },
            38 | 48 => {
                let color = match numbers.next() {
                    Some(5) => numbers.next().map(Color::Indexed),
                    Some(2) => (|| {
                        Some(Color::Rgb(
                            numbers.next()?,
                            numbers.next()?,
                            numbers.next()?,
                        ))
                    })(),
                    _ => None,
                };
                match color {
                    Some(color) if number == 38 => style.fg(color),
                    Some(color) => style.bg(color),
                    None => style,
                }
            }
            _ => style,
        };
    }
    style
}

/// The color for how a container is.
fn color(c: &Container) -> Color {
    match c.state.as_str() {
        _ if c.is_wrong() => Color::Red,
        "running" if c.health.as_deref() == Some("starting") => Color::Yellow,
        "running" => Color::Green,
        "paused" | "restarting" => Color::Yellow,
        _ => QUIET,
    }
}

/// Text cut to a width, or filled up to it.
fn fit(text: &str, width: usize) -> String {
    let count = text.chars().count();
    if count <= width {
        return format!("{text:width$}");
    }
    let cut: String = text.chars().take(width.saturating_sub(1)).collect();
    format!("{cut}…")
}

impl App {
    fn draw(&mut self, frame: &mut Frame) {
        let [all, foot] =
            Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).areas(frame.area());
        let width = match all.width {
            _ if self.is_large => 0,
            0..=79 => all.width * 2 / 5,
            80..=149 => all.width / 3,
            _ => 54,
        };
        let [left, main] =
            Layout::horizontal([Constraint::Length(width), Constraint::Min(1)]).areas(all);
        self.places.clear();
        if !self.is_large {
            self.draw_lists(frame, left);
        }
        self.draw_main(frame, main);
        self.draw_foot(frame, foot);
        self.draw_over(frame);
    }

    fn draw_lists(&mut self, frame: &mut Frame, area: Rect) {
        let mut panels = PANELS.to_vec();
        if self.model.projects().is_empty() {
            panels.remove(0);
        }
        // Each has what it needs, and the one in use has the rest.
        let tight = usize::from(area.height) < 8 * panels.len();
        let rooms = panels.iter().map(|&panel| {
            let count = self.names(panel).len().max(1) as u16 + 2;
            if panel == self.panel {
                Constraint::Min(count.min(12))
            } else if tight {
                Constraint::Length(3)
            } else {
                Constraint::Max(count.min(area.height / panels.len() as u16))
            }
        });
        let areas = Layout::vertical(rooms.collect::<Vec<_>>()).split(area);
        for (&panel, &area) in panels.iter().zip(areas.iter()) {
            self.places.push((panel, area));
            let names = self.names(panel);
            let is_here = panel == self.panel;
            let width = usize::from(area.width.saturating_sub(2));
            let rows: Vec<Line> = names.iter().map(|n| self.row(panel, n, width)).collect();
            let at = self.at(panel).map_or(0, |a| a + 1);
            let mut block = framed(is_here && !self.in_main).title(format!(
                " {} {} ",
                panel as usize + 1,
                panel.title()
            ));
            if !names.is_empty() {
                let count = Line::from(format!(" {at} of {} ", names.len()));
                block = block.title_bottom(count.right_aligned());
            }
            if is_here && (self.is_filtering || !self.filter.is_empty()) {
                let end = if self.is_filtering { "_" } else { "" };
                let text = format!(" /{}{end} ", self.filter);
                block = block.title_bottom(Line::from(text).fg(Color::Yellow));
            }
            let chosen = if is_here {
                Style::new().bg(Color::Blue).fg(Color::White).bold()
            } else {
                Style::new().bold()
            };
            let list = List::new(rows).block(block).highlight_style(chosen);
            frame.render_stateful_widget(list, area, &mut self.states[panel as usize]);
        }
    }

    /// A line of a list.
    fn row(&self, panel: Panel, name: &str, width: usize) -> Line<'static> {
        let now = &self.model.now;
        let two = |left: &str, right: String, style: Style| {
            let room = width.saturating_sub(right.chars().count() + 1);
            Line::from(vec![
                Span::raw(fit(left, room)),
                Span::raw(" "),
                Span::styled(right, style),
            ])
        };
        match panel {
            Panel::Projects => {
                let projects = self.model.projects();
                let all = projects.get(name).map_or(&[][..], |a| a);
                let up = all.iter().filter(|c| c.is_up()).count();
                let color = match up {
                    _ if all.iter().any(|c| c.is_wrong()) => Color::Red,
                    0 => QUIET,
                    _ if up < all.len() => Color::Yellow,
                    _ => Color::Green,
                };
                two(name, format!("{up}/{} up", all.len()), color.into())
            }
            Panel::Containers => {
                let Some(c) = now.containers.iter().find(|c| c.id == name) else {
                    return Line::default();
                };
                let state = match (&c.health, c.exit_code) {
                    (Some(health), _) if c.state == "running" => health.clone(),
                    (_, Some(code)) if c.state == "exited" => format!("exited {code}"),
                    _ => c.state.clone(),
                };
                let used = self.model.last(c);
                let used = used.map_or(String::new(), |u| format!("{:.1}%", u.processor));
                let mut line = vec![Span::styled(fit(&state, 10), color(c)), Span::raw(" ")];
                let room = width.saturating_sub(11 + 8);
                line.push(Span::raw(fit(&c.name, room)));
                line.push(Span::styled(format!("{used:>8}"), Color::Magenta));
                Line::from(line)
            }
            Panel::Images => {
                let (name, system) = name.rsplit_once(' ').unwrap_or((name, ""));
                let found = now
                    .images
                    .iter()
                    .find(|i| i.name == name && i.system == system);
                let is_used = found.is_some_and(|i| !i.used_by.is_empty());
                let style = Style::new().fg(if is_used { Color::Green } else { QUIET });
                two(
                    short(name),
                    found.map_or(String::new(), |i| size(i.size)),
                    style,
                )
            }
            Panel::Volumes => {
                let (name, system) = name.rsplit_once(' ').unwrap_or((name, ""));
                let found = now
                    .volumes
                    .iter()
                    .find(|v| v.name == name && v.system == system);
                let count = found.map_or(0, |v| v.used_by.len());
                let text = if count == 0 {
                    String::new()
                } else {
                    format!("{count} in use")
                };
                two(name, text, Color::Green.into())
            }
            Panel::Networks => {
                let found = now.networks.iter().find(|n| n.name == name);
                let count = found.map_or(0, |n| n.containers.len());
                two(name, format!("{count}"), QUIET.into())
            }
        }
    }

    fn draw_main(&mut self, frame: &mut Frame, area: Rect) {
        self.main = area;
        let tabs = self.panel.tabs();
        let here = self.tab();
        let mut titles = vec![Span::raw(" ")];
        self.tabs.clear();
        let mut x = area.x + 2;
        for (i, tab) in tabs.iter().enumerate() {
            let title = tab.title();
            let style = if *tab == here {
                Style::new().fg(ACCENT).bold().underlined()
            } else {
                Style::new().fg(QUIET)
            };
            let width = title.len() as u16;
            self.tabs.push((i, Rect::new(x, area.y, width, 1)));
            x += width + 3;
            titles.push(Span::styled(title, style));
            titles.push(Span::raw(if i + 1 < tabs.len() { " - " } else { " " }));
        }
        let mut block = framed(self.in_main).title(Line::from(titles));
        if self.text.from.is_some() && here == Tab::Logs {
            let note = " End: go on with the log ";
            block = block.title_bottom(Line::from(note).fg(Color::Yellow).right_aligned());
        }
        let inside = block.inner(area);
        frame.render_widget(block, area);
        if !self.is_ready {
            return frame.render_widget("Looking...", inside);
        }
        if self.chosen[self.panel as usize].is_empty() {
            let text = match self.panel {
                Panel::Containers if self.filter.is_empty() => {
                    "There are no containers. Try, in another terminal:\n\n  silobox run -d --name web -p 8080:80 nginx"
                }
                _ => "There are none.",
            };
            return frame.render_widget(Paragraph::new(text).fg(QUIET), inside);
        }
        match here {
            Tab::Stats => self.draw_stats(frame, inside),
            Tab::Services => {
                let lines = self.with_chosen(|item| match item {
                    Item::Project(_, all) => self.services(all, usize::from(inside.width)),
                    _ => Vec::new(),
                });
                frame.render_widget(Paragraph::new(lines.unwrap_or_default()), inside);
            }
            Tab::Environment | Tab::About => {
                let lines = self
                    .with_chosen(|item| about(item, here))
                    .unwrap_or_default();
                self.text.lines = lines.into();
                self.draw_text(frame, inside);
            }
            Tab::Programs
                if self.with_chosen(|i| matches!(i, Item::Container(c) if !c.is_up()))
                    == Some(true) =>
            {
                frame.render_widget(Paragraph::new("It is not running.").fg(QUIET), inside);
            }
            _ => self.draw_text(frame, inside),
        }
    }

    /// Writes the part of the text that is seen, with long lines in as many rows as they need.
    fn draw_text(&self, frame: &mut Frame, area: Rect) {
        let (width, height) = (usize::from(area.width).max(1), usize::from(area.height));
        let lines = &self.text.lines;
        if lines.is_empty() && self.tab() == Tab::Logs {
            let text = "It has written nothing, or it writes to the terminal where it was started.";
            return frame.render_widget(Paragraph::new(text).fg(QUIET), area);
        }
        let mut rows: VecDeque<Line> = VecDeque::new();
        match self.text.from {
            Some(from) => {
                for line in lines.iter().skip(from) {
                    rows.extend(split(line, width));
                    if rows.len() >= height {
                        break;
                    }
                }
            }
            None => {
                for line in lines.iter().rev() {
                    for row in split(line, width).into_iter().rev() {
                        rows.push_front(row);
                    }
                    if rows.len() >= height {
                        break;
                    }
                }
                while rows.len() > height {
                    rows.pop_front();
                }
            }
        }
        frame.render_widget(Paragraph::new(Vec::from(rows)), area);
    }

    fn services(&self, all: &[&Container], width: usize) -> Vec<Line<'static>> {
        let mut lines = vec![
            Line::from(format!(
                "{:16}{:24}{:>9}{:>10}  PORTS",
                "SERVICE", "STATUS", "CPU", "MEMORY"
            ))
            .fg(QUIET),
        ];
        for c in all {
            let service = c.project.as_ref().map_or("", |p| &p.1);
            let used = self.model.last(c);
            let cpu = used.map_or(String::new(), |u| format!("{:.1}%", u.processor));
            let memory = used.map_or(String::new(), |u| size(u.memory));
            let ports = fit(&c.ports.join(", "), width.saturating_sub(61));
            lines.push(Line::from(vec![
                Span::raw(fit(service, 15) + " "),
                Span::styled(fit(&c.status, 23) + " ", color(c)),
                Span::raw(format!("{cpu:>9}{memory:>10}  {ports}")),
            ]));
        }
        lines
    }

    fn draw_stats(&self, frame: &mut Frame, area: Rect) {
        let Some((id, facts)) = self.with_chosen(|item| match item {
            Item::Container(c) => (c.id.clone(), facts(c)),
            _ => (String::new(), Vec::new()),
        }) else {
            return;
        };
        let rows = facts.len() as u16 + 1;
        let [top, cpu, memory] = Layout::vertical([
            Constraint::Length(rows.min(area.height / 2)),
            Constraint::Fill(1),
            Constraint::Fill(1),
        ])
        .areas(area);
        frame.render_widget(Paragraph::new(facts), top);
        let Some(points) = self.model.history.get(&id).filter(|p| !p.is_empty()) else {
            let text = "There is nothing to draw while it is not running, or in its first second.";
            return frame.render_widget(Paragraph::new(text).fg(QUIET), cpu);
        };
        // One point each second, and two in each column.
        let count = usize::from(area.width).saturating_sub(12) * 2;
        let end = points.back().map_or(0, |p| p.time) as f64 / 1000.0;
        let seen = points.iter().rev().take(count);
        let line = |value: &dyn Fn(&silobox_panel::Point) -> f64| -> Vec<(f64, f64)> {
            seen.clone()
                .map(|p| (p.time as f64 / 1000.0 - end, value(p)))
                .collect()
        };
        let last = points.back().copied().unwrap_or_default();
        let title = format!(" CPU {:.1}% ", last.processor);
        draw_line(
            frame,
            cpu,
            title,
            Color::Magenta,
            &line(&|p| p.processor),
            10.0,
            &|v| format!("{v:.0}%"),
        );
        let title = format!(" Memory {} ", size(last.memory));
        draw_line(
            frame,
            memory,
            title,
            Color::Green,
            &line(&|p| p.memory as f64),
            1e7,
            &|v| size(v as u64),
        );
    }

    fn draw_foot(&self, frame: &mut Frame, area: Rect) {
        const NOTE: Duration = Duration::from_secs(4);
        let total = self.model.total();
        let up = self
            .model
            .now
            .containers
            .iter()
            .filter(|c| c.is_up())
            .count();
        let right = format!(
            " {up} up  CPU {:.1}%  {} ",
            total.processor,
            size(total.memory)
        );
        let [left, end] = Layout::horizontal([
            Constraint::Min(10),
            Constraint::Length(right.chars().count() as u16),
        ])
        .areas(area);
        frame.render_widget(Line::from(right).fg(ACCENT), end);
        let line = if let Some(first) = self.doing.first() {
            let more = self.doing.len() - 1;
            let more = if more > 0 {
                format!(", and {more} more")
            } else {
                String::new()
            };
            Line::from(format!(" {first}...{more}")).fg(Color::Yellow)
        } else if let Some((_, note)) = self.note.as_ref().filter(|n| n.0.elapsed() < NOTE) {
            Line::from(format!(" {note}")).fg(Color::Green)
        } else {
            let mut keys = Vec::new();
            for action in self
                .with_chosen(|item| item.actions())
                .unwrap_or_default()
                .iter()
                .take(5)
            {
                keys.push((action.key.to_string(), action.name));
            }
            let more = [
                ("x", "menu"),
                ("b", "free space"),
                ("[ ]", "tabs"),
                ("/", "filter"),
                ("?", "help"),
                ("q", "quit"),
            ];
            keys.extend(more.map(|(key, name)| (key.to_owned(), name)));
            let spans = keys.into_iter().flat_map(|(key, name)| {
                [
                    Span::styled(format!(" {key}"), Style::new().fg(ACCENT).bold()),
                    Span::raw(format!(" {name} ")),
                ]
            });
            spans.collect()
        };
        frame.render_widget(line, left);
    }

    fn draw_over(&self, frame: &mut Frame) {
        let (title, lines, color) = match &self.over {
            None => return,
            Some(Over::Menu { title, actions, at }) => {
                let lines = actions.iter().enumerate().map(|(i, action)| {
                    let line = Line::from(vec![
                        Span::styled(format!(" {}  ", action.key), Style::new().fg(ACCENT).bold()),
                        Span::raw(format!("{:40}", action.name)),
                    ]);
                    if i == *at { line.bg(Color::Blue) } else { line }
                });
                (title.clone(), lines.collect::<Vec<_>>(), ACCENT)
            }
            Some(Over::Question(action)) => {
                let question = action.question.clone().unwrap_or_default();
                let lines = vec![
                    Line::from(question),
                    Line::default(),
                    Line::from("y  yes      n  no").fg(ACCENT),
                ];
                (action.name.to_owned(), lines, Color::Yellow)
            }
            Some(Over::Mistake(text)) => {
                let lines = text.lines().map(|l| Line::from(l.to_owned())).collect();
                ("It could not be done".to_owned(), lines, Color::Red)
            }
            Some(Over::Help) => {
                const KEYS: [(&str, &str); 15] = [
                    ("up down", "another one of the list"),
                    ("left right, 1-5", "another list"),
                    ("[ ]", "another tab"),
                    ("Enter, Esc", "to the text on the right, and back"),
                    ("PgUp PgDn, wheel", "move through the text"),
                    ("End", "to the end of a log, and go on with it"),
                    ("+", "the text in the whole terminal"),
                    ("/", "only those with some text"),
                    ("x", "all that can be done with it"),
                    ("s r p", "stop, start or restart, pause"),
                    ("E a", "open a shell inside, or attach to it"),
                    ("d D", "delete, or delete with its volumes"),
                    ("w", "open its port in the browser"),
                    ("b", "free space"),
                    ("q", "quit; the containers go on"),
                ];
                let line = |(key, what): (&str, &'static str)| {
                    Line::from(vec![
                        Span::styled(format!("{key:18}"), ACCENT),
                        Span::raw(what),
                    ])
                };
                ("Keys".to_owned(), KEYS.map(line).into(), ACCENT)
            }
        };
        let all = frame.area();
        let widest = lines.iter().map(Line::width).max().unwrap_or(0) as u16;
        let width = (widest + 4).clamp(30, 90).min(all.width);
        let inside = usize::from(width.saturating_sub(4)).max(1);
        let rows: usize = lines
            .iter()
            .map(|l| l.width().div_ceil(inside).max(1) + usize::from(l.width() > inside))
            .sum();
        let height = (rows as u16 + 2).min(all.height);
        let area = Rect::new(
            (all.width - width) / 2,
            (all.height - height) / 2,
            width,
            height,
        );
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(color)
            .padding(ratatui::widgets::Padding::horizontal(1))
            .title(format!(" {title} "));
        frame.render_widget(Clear, area);
        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(block),
            area,
        );
    }
}

fn framed(is_here: bool) -> Block<'static> {
    let style = if is_here {
        Style::new().fg(ACCENT)
    } else {
        Style::new().fg(QUIET)
    };
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(style)
}

/// A line in rows of a width.
fn split(line: &Line<'static>, width: usize) -> Vec<Line<'static>> {
    if line.width() <= width {
        return vec![line.clone()];
    }
    let mut rows = Vec::new();
    let mut row = Line::default().style(line.style);
    let mut used = 0;
    for span in &line.spans {
        let mut text = String::new();
        for c in span.content.chars() {
            let size = Span::raw(c.to_string()).width();
            if used + size > width {
                row.spans
                    .push(Span::styled(std::mem::take(&mut text), span.style));
                rows.push(std::mem::replace(
                    &mut row,
                    Line::default().style(line.style),
                ));
                used = 0;
            }
            text.push(c);
            used += size;
        }
        row.spans.push(Span::styled(text, span.style));
    }
    rows.push(row);
    rows
}

fn fact(name: &str, value: impl Into<String>) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{name:10}"), QUIET),
        Span::raw(value.into()),
    ])
}

fn facts(c: &Container) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(vec![
            Span::styled(format!("{:10}", "Status"), QUIET),
            Span::styled(c.status.clone(), color(c)),
        ]),
        fact("Image", format!("{} ({})", short(&c.image), c.system)),
        fact("Command", c.command.clone()),
        fact("Id", c.id.clone()),
    ];
    let address = c
        .address
        .as_ref()
        .map_or(String::new(), |a| format!(", {a}"));
    lines.push(fact("Network", format!("{}{address}", c.network)));
    if !c.ports.is_empty() {
        lines.push(fact("Ports", c.ports.join(", ")));
    }
    lines.extend(c.folders.iter().map(|f| fact("Folder", f.clone())));
    lines
}

/// What there is to tell of something, without asking for it.
fn about(item: Item, tab: Tab) -> Vec<Line<'static>> {
    let used = |names: &[String]| {
        let names = if names.is_empty() {
            "nothing".into()
        } else {
            names.join(", ")
        };
        fact("Used by", names)
    };
    match item {
        Item::Container(c) if tab == Tab::Environment => {
            let line = |v: &String| {
                let (name, value) = v.split_once('=').unwrap_or((v, ""));
                Line::from(vec![
                    Span::styled(format!("{name}="), ACCENT),
                    Span::raw(value.to_owned()),
                ])
            };
            c.environment.iter().map(line).collect()
        }
        Item::Container(c) => facts(c),
        Item::Image(i) => vec![
            fact("Name", i.name.clone()),
            fact("Id", i.id.clone()),
            fact("System", i.system.clone()),
            fact("Size", format!("{} to download", size(i.size))),
            fact(
                "Since",
                format!("{} ago", span(now().saturating_sub(i.since))),
            ),
            used(&i.used_by),
        ],
        Item::Volume(v) => vec![
            fact("Name", v.name.clone()),
            fact("System", v.system.clone()),
            fact("Folder", v.path.clone()),
            used(&v.used_by),
        ],
        Item::Network(n) => {
            let mut lines = vec![fact("Name", n.name.clone()), Line::default()];
            for (name, address) in &n.containers {
                lines.push(Line::from(format!(
                    "{name:30} {}",
                    address.as_deref().unwrap_or("not running")
                )));
            }
            lines
        }
        Item::Project(..) => Vec::new(),
    }
}

/// Draws how something has been changing, with `least` as the lowest top of the scale.
fn draw_line(
    frame: &mut Frame,
    area: Rect,
    title: String,
    color: Color,
    points: &[(f64, f64)],
    least: f64,
    name: &dyn Fn(f64) -> String,
) {
    let most = points.iter().map(|p| p.1).fold(least, f64::max) * 1.1;
    let first = points.iter().map(|p| p.0).fold(-30.0, f64::min);
    let line = Dataset::default()
        .marker(Marker::Braille)
        .graph_type(GraphType::Line)
        .style(color)
        .data(points);
    let x = Axis::default()
        .bounds([first, 0.0])
        .style(QUIET)
        .labels([span((-first) as u64) + " ago", "now".into()]);
    let y = Axis::default().bounds([0.0, most]).style(QUIET).labels([
        name(0.0),
        name(most / 2.0),
        name(most),
    ]);
    let block = framed(false).title(Line::from(title).fg(color));
    frame.render_widget(
        Chart::new(vec![line]).block(block).x_axis(x).y_axis(y),
        area,
    );
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use silobox_panel::{Image, Usage, Volume};

    use super::*;

    fn snapshot(second: u64) -> Snapshot {
        let container = |id: &str, name: &str, state: &str| Container {
            id: id.repeat(32),
            name: name.into(),
            image: "docker.io/library/nginx:1".into(),
            system: "linux".into(),
            state: state.into(),
            status: format!("{state} 5 minutes"),
            project: (id != "c").then(|| ("shop".into(), name.into())),
            ports: vec!["8080:80/tcp".into()],
            environment: vec!["A=1".into()],
            exit_code: (state == "exited").then_some(1),
            usage: (state == "running").then_some(Usage {
                uptime: second * 1_000_000_000,
                processor: second * second * 10_000_000,
                memory: 50_000_000 * second,
            }),
            ..Container::default()
        };
        Snapshot {
            time: second * 1000,
            containers: vec![
                container("a", "web", "running"),
                container("b", "db", "running"),
                container("c", "old", "exited"),
            ],
            images: vec![Image {
                name: "docker.io/library/nginx:1".into(),
                system: "linux".into(),
                size: 50_000_000,
                ..Image::default()
            }],
            volumes: vec![Volume {
                name: "data".into(),
                system: "linux".into(),
                ..Volume::default()
            }],
            ..Snapshot::default()
        }
    }

    fn app() -> (App, Receiver<Message>) {
        let (send, receive) = mpsc::channel();
        let mut app = App::new(send, Arc::default());
        for second in 1..60 {
            app.hear(Message::Snapshot(Box::new(snapshot(second))));
        }
        (app, receive)
    }

    fn seen(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        for panel in PANELS {
            app.at(panel);
        }
        terminal.draw(|frame| app.draw(frame)).unwrap();
        terminal.backend().to_string()
    }

    fn press(app: &mut App, keys: &str) -> Option<Action> {
        let mut last = None;
        for c in keys.chars() {
            let code = match c {
                '\n' => KeyCode::Enter,
                '\x1b' => KeyCode::Esc,
                '>' => KeyCode::Right,
                'v' => KeyCode::Down,
                c => KeyCode::Char(c),
            };
            last = app.press(KeyEvent::new(code, KeyModifiers::NONE));
        }
        last
    }

    #[test]
    fn everything_is_drawn_at_any_size() {
        let (mut app, _receive) = app();
        for (width, height) in [(200, 60), (100, 30), (40, 12), (10, 4), (1, 1)] {
            for panel in PANELS {
                app.show(panel);
                for tab in 0..panel.tabs().len() {
                    app.tab = tab;
                    seen(&mut app, width, height);
                }
            }
            for keys in ["?", "x", "b"] {
                app.show(Panel::Containers);
                press(&mut app, keys);
                seen(&mut app, width, height);
                press(&mut app, "\x1b");
            }
        }
    }

    #[test]
    fn it_shows_how_containers_are() {
        let (mut app, _receive) = app();
        app.tab = 1;
        let text = seen(&mut app, 120, 40);
        for part in [
            "shop",
            "2/2 up",
            "web",
            "exited 1",
            "nginx:1",
            "50 MB",
            "CPU 117.0%",
            "8080:80/tcp",
        ] {
            assert!(text.contains(part), "{part} is not in\n{text}");
        }
        if std::env::var_os("SILOBOX_SHOW").is_some() {
            println!("{text}");
        }
    }

    #[test]
    fn keys_do_what_they_say() {
        let (mut app, _receive) = app();
        seen(&mut app, 100, 40);
        let id = "a".repeat(32);
        assert_eq!(press(&mut app, "s").unwrap().arguments, ["stop", &id]);
        // What loses something asks first.
        assert!(press(&mut app, "d").is_none());
        assert!(press(&mut app, "n").is_none());
        assert_eq!(press(&mut app, "dy").unwrap().arguments, ["rm", "-f", &id]);
        assert_eq!(press(&mut app, "xvv\n").unwrap().arguments, ["pause", &id]);
        press(&mut app, "/OLD\n");
        app.at(Panel::Containers);
        assert_eq!(app.chosen[Panel::Containers as usize], "c".repeat(32));
        press(&mut app, "\x1b>");
        assert!(app.panel == Panel::Images);
        press(&mut app, "q");
        assert!(app.is_over);
    }

    #[test]
    fn a_log_keeps_its_colors_and_nothing_else() {
        let line = painted(b"10%\r\x1b[31mbad\x1b[0m \x1b[2J\x1b]0;title\x07ok\x1b[38;5;200m!\r");
        let texts: Vec<_> = line.spans.iter().map(|s| &*s.content).collect();
        assert_eq!(texts, ["bad", " ok", "!"]);
        assert_eq!(line.spans[0].style.fg, Some(Color::Red));
        assert_eq!(line.spans[2].style.fg, Some(Color::Indexed(200)));
        let rows = split(&Line::from("abcdefgh"), 3);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[2].width(), 2);
    }
}
