//! What the window shows.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::mpsc::{self, Receiver};

use eframe::egui::{
    self, Align, Button, CentralPanel, Color32, Context, Key, Layout, Panel, RichText, ScrollArea,
    TextStyle, TextWrapMode, Ui,
};
use egui_plot::{Line, Plot, PlotPoints};
use silobox_panel::{Action, Container, Item, Model, cleaning, short, size};

use crate::client::{self, Message, News, Owned, Teller};
use crate::new::New;
use crate::screen::Screen;
#[cfg(unix)]
use crate::terminal::Terminal;

/// What the change of version is called while it goes on.
const UPDATE: &str = "Update silobox";

const GOOD: Color32 = Color32::from_rgb(63, 185, 80);
const FAIR: Color32 = Color32::from_rgb(210, 153, 34);
const BAD: Color32 = Color32::from_rgb(248, 81, 73);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    Containers,
    Images,
    Volumes,
    Networks,
}

const PAGES: [(Page, &str); 4] = [
    (Page::Containers, "Containers"),
    (Page::Images, "Images"),
    (Page::Volumes, "Volumes"),
    (Page::Networks, "Networks"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Logs,
    Stats,
    Settings,
    Everything,
}

const TABS: [(Tab, &str); 4] = [
    (Tab::Logs, "Logs"),
    (Tab::Stats, "Stats"),
    (Tab::Settings, "Settings"),
    (Tab::Everything, "Inspect"),
];

/// The text of the container that is open.
#[derive(Default)]
struct Text {
    number: u64,
    of: String,
    lines: VecDeque<String>,
    /// Who brings it.
    _from: Option<Owned>,
}

/// The window.
pub struct App {
    model: Model,
    is_ready: bool,
    trouble: Option<String>,
    page: Page,
    /// The container that is open.
    open: Option<String>,
    tab: Tab,
    text: Text,
    filter: String,
    /// What waits for an answer.
    question: Option<(String, Action)>,
    doing: Vec<String>,
    mistake: Option<String>,
    /// A newer version, and whether what it brings is being shown.
    news: Option<(News, bool)>,
    /// What is being written for a new container.
    new: Option<New>,
    #[cfg(unix)]
    terminal: Option<Terminal>,
    /// The screen of what `silobox app` runs, where there is nowhere else to show it.
    screen: Option<Screen>,
    /// The last one that there was, for it not to come back while it ends.
    last_screen: String,
    teller: Teller,
    receive: Receiver<Message>,
}

impl App {
    /// One that is told how everything is until it is dropped.
    pub fn new(context: &Context) -> Self {
        let mut app = Self::without_silobox(context);
        app.trouble = None;
        client::watch(app.teller.clone());
        client::look_for_news(false, &app.teller);
        app
    }

    fn without_silobox(context: &Context) -> Self {
        let (send, receive) = mpsc::channel();
        Self {
            model: Model::default(),
            is_ready: false,
            trouble: None,
            page: Page::Containers,
            open: None,
            tab: Tab::Logs,
            text: Text::default(),
            filter: String::new(),
            question: None,
            doing: Vec::new(),
            mistake: None,
            news: None,
            new: None,
            #[cfg(unix)]
            terminal: None,
            screen: None,
            last_screen: String::new(),
            teller: Teller {
                send,
                context: context.clone(),
            },
            receive,
        }
    }

    fn hear(&mut self, message: Message) {
        match message {
            Message::Snapshot(snapshot) => {
                self.model.update(*snapshot);
                self.is_ready = true;
                self.trouble = None;
                if cfg!(target_os = "android") {
                    self.look_for_screen();
                }
            }
            Message::Trouble(why) => self.trouble = Some(why),
            Message::Log(number, lines) if number == self.text.number => {
                const MOST: usize = 10_000;
                self.text.lines.extend(lines);
                let extra = self.text.lines.len().saturating_sub(MOST);
                self.text.lines.drain(..extra);
            }
            Message::Text(number, text) if number == self.text.number => {
                self.text.lines = text.lines().map(str::to_owned).collect();
            }
            Message::Log(..) | Message::Text(..) => {}
            Message::News(news, is_asked) => match news {
                Ok(news) if news.latest.is_some() || is_asked => {
                    self.news = Some((news, is_asked));
                }
                Err(why) if is_asked => self.mistake = Some(format!("updates: {why}")),
                _ => {}
            },
            Message::Done(name, result) => {
                if let Some(at) = self.doing.iter().position(|d| *d == name) {
                    self.doing.remove(at);
                }
                if name == UPDATE && result.is_ok() {
                    // This window goes on being the old one.
                    let notes = "It is in its place. Close this window and open it again.";
                    let news = News {
                        notes: notes.into(),
                        ..News::default()
                    };
                    self.news = Some((news, true));
                }
                if let Err(why) = result {
                    self.mistake = Some(format!("{name}: {why}"));
                }
            }
        }
    }

    /// Asks whether to run a program of another system.
    fn propose(&mut self, path: &Path) {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        // What it can do where nothing closes it has to be known before.
        let risk = if cfg!(target_os = "android") {
            "Android does not let containers be closed: it can do all that this application can, \
             also with the files of the other containers. Do not run what you would not install."
        } else {
            "It sees the folder that it is in and what it has kept other times, and has network."
        };
        let question = format!(
            "{name} will run in a container. {risk} The first time, what it needs is downloaded."
        );
        let action = Action {
            key: 'r',
            name: "Run",
            arguments: vec!["app".into(), path.to_string_lossy().into_owned()],
            question: Some(question),
            is_terminal: true,
        };
        self.question = Some((name.into_owned(), action));
    }

    /// Does something, after asking if it loses anything.
    fn wish(&mut self, of: &str, action: Action) {
        if action.question.is_some() {
            self.question = Some((of.to_owned(), action));
        } else {
            self.act(of, action);
        }
    }

    fn act(&mut self, of: &str, action: Action) {
        if action.is_terminal {
            self.open_terminal(of, &action.arguments);
            return;
        }
        let name = format!("{} {of}", action.name).trim_end().to_owned();
        self.doing.push(name.clone());
        client::act(name, action.arguments, &self.teller);
    }

    #[cfg(windows)]
    fn open_terminal(&mut self, _of: &str, arguments: &[String]) {
        if let Err(error) = client::open_terminal(arguments) {
            self.mistake = Some(format!("no terminal could be opened: {error}"));
        }
    }

    #[cfg(unix)]
    fn open_terminal(&mut self, of: &str, arguments: &[String]) {
        let command = client::for_terminal(arguments);
        match Terminal::new(of.to_owned(), command, &self.teller.context) {
            Ok(terminal) => self.terminal = Some(terminal),
            Err(error) => self.mistake = Some(format!("no terminal could be opened: {error}")),
        }
    }

    /// The terminal takes all the window.
    #[cfg(unix)]
    fn show_terminal(&mut self, ui: &mut Ui) {
        let Some(terminal) = &mut self.terminal else {
            return;
        };
        let mut is_closed = false;
        Panel::top("terminal").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                is_closed = ui.button("Close").clicked();
                ui.strong(&terminal.name);
                if terminal.has_ended() {
                    ui.weak("It has ended.");
                } else {
                    terminal.show_keys(ui);
                }
            });
            ui.add_space(4.0);
        });
        CentralPanel::default().show(ui, |ui| terminal.show(ui));
        if is_closed {
            self.terminal = None;
        }
    }

    /// Shows the screen of a program that has just started.
    fn look_for_screen(&mut self) {
        let mut all = self.model.now.containers.iter();
        let new = all.find(|c| {
            c.name.starts_with("silobox-screen-") && c.is_up() && c.name != self.last_screen
        });
        let Some(new) = new.filter(|_| self.screen.is_none()) else {
            return;
        };
        self.last_screen.clone_from(&new.name);
        match Screen::new(new.name.clone(), &self.teller.context) {
            Ok(screen) => self.screen = Some(screen),
            Err(error) => self.mistake = Some(format!("the screen of a program: {error}")),
        }
    }

    /// It takes all the window. Returns whether there is one.
    fn show_screen(&mut self, ui: &mut Ui) -> bool {
        let Some(screen) = &mut self.screen else {
            return false;
        };
        if let Some(why) = screen.ended() {
            self.mistake = why;
            self.screen = None;
            return false;
        }
        let mut is_over = false;
        Panel::top("screen").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.button("Close").clicked() {
                    screen.ask_to_close();
                }
                ui.toggle_value(&mut screen.has_keyboard, "Keyboard");
                // Without its screen the program ends.
                is_over = ui.button("End").clicked();
            });
            ui.add_space(4.0);
        });
        if is_over {
            client::forget(&["rm", "-f", &screen.name].map(String::from));
            self.screen = None;
            return false;
        }
        let all = egui::Frame::NONE;
        CentralPanel::default()
            .frame(all)
            .show(ui, |ui| screen.show(ui));
        true
    }

    /// Asks for the text of what is open, if it is of something else.
    fn look_for_text(&mut self) {
        let open = self
            .model
            .now
            .containers
            .iter()
            .find(|c| Some(&c.id) == self.open.as_ref());
        let Some(c) = open else {
            self.open = None;
            self.text = Text {
                number: self.text.number + 1,
                ..Text::default()
            };
            return;
        };
        // One that starts again has a new log.
        let of = format!("{:?} {} {}", self.tab, c.id, c.is_up());
        if of == self.text.of {
            return;
        }
        let number = self.text.number + 1;
        let mut from = None;
        match self.tab {
            Tab::Logs => match client::follow(&c.id, number, &self.teller) {
                Ok(owned) => from = Some(owned),
                Err(error) => self.mistake = Some(error.to_string()),
            },
            Tab::Everything => {
                let words = ["inspect".to_owned(), c.id.clone()];
                client::read(words.into(), number, &self.teller);
            }
            Tab::Stats | Tab::Settings => {}
        }
        self.text = Text {
            number,
            of,
            lines: VecDeque::new(),
            _from: from,
        };
    }

    fn show(&mut self, ui: &mut Ui) {
        if self.show_screen(ui) {
            return;
        }
        self.look_for_text();
        #[cfg(unix)]
        if self.terminal.is_some() {
            self.show_terminal(ui);
            self.show_windows(ui.ctx());
            return;
        }
        Panel::top("top").show(ui, |ui| self.show_top(ui));
        if self.page == Page::Containers && self.open.is_some() {
            let half = ui.available_height() / 2.0;
            Panel::bottom("open")
                .resizable(true)
                .default_size(half)
                .min_size(140.0)
                .show(ui, |ui| self.show_open(ui));
        }
        CentralPanel::default().show(ui, |ui| {
            if let Some(why) = &self.trouble {
                ui.colored_label(BAD, why);
            }
            if !self.is_ready {
                ui.spinner();
                return;
            }
            ScrollArea::both()
                .auto_shrink(false)
                .show(ui, |ui| match self.page {
                    Page::Containers => self.show_containers(ui),
                    Page::Images => self.show_images(ui),
                    Page::Volumes => self.show_volumes(ui),
                    Page::Networks => self.show_networks(ui),
                });
        });
        self.show_windows(ui.ctx());
    }

    fn show_top(&mut self, ui: &mut Ui) {
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            let now = &self.model.now;
            let counts = [
                now.containers.len(),
                now.images.len(),
                now.volumes.len(),
                now.networks.len(),
            ];
            for ((page, name), count) in PAGES.into_iter().zip(counts) {
                let text = RichText::new(format!("{name} {count}")).size(15.0);
                ui.selectable_value(&mut self.page, page, text);
            }
            ui.separator();
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("Filter")
                    .desired_width(140.0),
            );
            if ui.button("New").clicked() {
                self.new = Some(New::default());
            }
            if let Some(choose) = client::chooser()
                && ui
                    .button("Open")
                    .on_hover_text("Run a program of another system")
                    .clicked()
            {
                choose();
            }
            ui.menu_button("Free space", |ui| {
                for action in cleaning() {
                    if ui.button(format!("Delete {}", action.name)).clicked() {
                        self.wish("", action);
                    }
                }
            });
            match &mut self.news {
                Some((
                    News {
                        latest: Some(latest),
                        ..
                    },
                    is_open,
                )) => {
                    let text = RichText::new(format!("silobox {latest}")).color(GOOD);
                    let button = ui.button(text);
                    if button.on_hover_text("There is a newer version").clicked() {
                        *is_open = true;
                    }
                }
                _ => {
                    let button = ui.button("Updates");
                    if button.on_hover_text("Look for a newer version").clicked() {
                        client::look_for_news(true, &self.teller);
                    }
                }
            }
            let total = self.model.total();
            let used = format!("CPU {:.1}%  Memory {}", total.processor, size(total.memory));
            let show = |ui: &mut Ui| {
                ui.label(used);
                if let Some(first) = self.doing.first() {
                    ui.spinner();
                    ui.label(first);
                }
            };
            // At the other end, if there is room for it.
            if ui.available_size_before_wrap().x > 320.0 {
                ui.with_layout(Layout::right_to_left(Align::Center), show);
            } else {
                show(ui);
            }
        });
        ui.add_space(4.0);
    }

    fn fits(&self, text: &str) -> bool {
        text.to_lowercase().contains(&self.filter.to_lowercase())
    }

    fn show_containers(&mut self, ui: &mut Ui) {
        if self.model.now.containers.is_empty() {
            ui.label("There are no containers. Make one with New, or in a terminal:");
            ui.monospace("silobox run -d --name web -p 8080:80 nginx");
            return;
        }
        let mut wanted = Vec::new();
        let mut open = None;
        // First the projects, each with its own.
        let mut rows = Vec::new();
        for (project, all) in self.model.projects() {
            let fit = all
                .iter()
                .filter(|c| self.fits(&format!("{} {} {project}", c.name, c.image)));
            let fit: Vec<_> = fit.map(|c| Row::Container(c)).collect();
            if !fit.is_empty() {
                rows.push(Row::Project(project, all));
                rows.extend(fit);
            }
        }
        let alone = self
            .model
            .now
            .containers
            .iter()
            .filter(|c| c.project.is_none());
        let alone: Vec<_> = alone
            .filter(|c| self.fits(&format!("{} {}", c.name, c.image)))
            .collect();
        if !rows.is_empty() && !alone.is_empty() {
            rows.push(Row::Alone);
        }
        rows.extend(alone.into_iter().map(Row::Container));
        let heads = ["Name", "Image", "Status", "CPU", "Memory", "Ports", ""];
        table(ui, "containers", &heads, rows.len(), |ui, row| {
            let c = match &rows[row] {
                Row::Alone => {
                    ui.strong("Without a project");
                    return;
                }
                Row::Project(name, all) => {
                    ui.strong(*name);
                    let up = all.iter().filter(|c| c.is_up()).count();
                    ui.label("");
                    ui.label(format!("{up} of {} up", all.len()));
                    for _ in 0..3 {
                        ui.label("");
                    }
                    menu(ui, name, Item::Project(name, all), &mut wanted);
                    return;
                }
                Row::Container(c) => *c,
            };
            let is_open = self.open.as_ref() == Some(&c.id);
            ui.horizontal(|ui| {
                dot(ui, color(c));
                if ui.selectable_label(is_open, &c.name).clicked() {
                    open = Some((!is_open).then(|| c.id.clone()));
                }
            });
            ui.label(short(&c.image));
            ui.colored_label(color(c), &c.status);
            let used = self.model.last(c);
            ui.label(used.map_or(String::new(), |u| format!("{:.1}%", u.processor)));
            ui.label(used.map_or(String::new(), |u| size(u.memory)));
            ui.horizontal(|ui| {
                let pages = c.pages();
                for port in &c.ports {
                    let number = port.rsplit(':').nth(1).unwrap_or_default();
                    match pages.iter().find(|p| p.ends_with(&format!(":{number}"))) {
                        Some(page) if c.is_up() => _ = ui.hyperlink_to(port, page),
                        _ => _ = ui.label(port),
                    }
                }
            });
            menu(ui, &c.name, Item::Container(c), &mut wanted);
        });
        if let Some(open) = open {
            self.open = open;
        }
        for (of, action) in wanted {
            self.wish(&of, action);
        }
    }

    fn show_images(&mut self, ui: &mut Ui) {
        let mut wanted = Vec::new();
        let all = self.model.now.images.iter();
        let all: Vec<_> = all.filter(|i| self.fits(&i.name)).collect();
        table(
            ui,
            "images",
            &["Name", "System", "Size", "Used by", ""],
            all.len(),
            |ui, row| {
                let image = all[row];
                ui.label(short(&image.name)).on_hover_text(&image.id);
                ui.label(&image.system);
                ui.label(size(image.size));
                ui.label(image.used_by.join(", "));
                buttons(ui, short(&image.name), Item::Image(image), &mut wanted);
            },
        );
        for (of, action) in wanted {
            self.wish(&of, action);
        }
    }

    fn show_volumes(&mut self, ui: &mut Ui) {
        let mut wanted = Vec::new();
        let all = self.model.now.volumes.iter();
        let all: Vec<_> = all.filter(|v| self.fits(&v.name)).collect();
        table(
            ui,
            "volumes",
            &["Name", "System", "Used by", "Folder", ""],
            all.len(),
            |ui, row| {
                let volume = all[row];
                ui.label(&volume.name);
                ui.label(&volume.system);
                ui.label(volume.used_by.join(", "));
                ui.monospace(&volume.path);
                buttons(ui, &volume.name, Item::Volume(volume), &mut wanted);
            },
        );
        for (of, action) in wanted {
            self.wish(&of, action);
        }
    }

    fn show_networks(&self, ui: &mut Ui) {
        let all = self.model.now.networks.iter();
        for network in all.filter(|n| self.fits(&n.name)) {
            ui.strong(&network.name);
            table(
                ui,
                &network.name,
                &["Container", "Address"],
                network.containers.len(),
                |ui, row| {
                    let (name, address) = &network.containers[row];
                    ui.label(name);
                    ui.monospace(address.as_deref().unwrap_or("not running"));
                },
            );
            ui.add_space(8.0);
        }
    }

    /// The container that is open.
    fn show_open(&mut self, ui: &mut Ui) {
        let all = &self.model.now.containers;
        let Some(c) = all
            .iter()
            .find(|c| Some(&c.id) == self.open.as_ref())
            .cloned()
        else {
            return;
        };
        let mut wanted = Vec::new();
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            dot(ui, color(&c));
            ui.strong(&c.name);
            for (tab, name) in TABS {
                ui.selectable_value(&mut self.tab, tab, name);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    self.open = None;
                }
                let mut actions = Item::Container(&c).actions();
                actions.reverse();
                for action in actions {
                    if ui.small_button(action.name).clicked() {
                        wanted.push((c.name.clone(), action));
                    }
                }
            });
        });
        ui.separator();
        match self.tab {
            Tab::Logs | Tab::Everything => {
                let height = ui.text_style_height(&TextStyle::Monospace);
                let lines = &self.text.lines;
                if lines.is_empty() && self.tab == Tab::Logs {
                    ui.weak("It has written nothing yet.");
                }
                ScrollArea::both()
                    .id_salt(self.text.number)
                    .auto_shrink(false)
                    .stick_to_bottom(self.tab == Tab::Logs)
                    .show_rows(ui, height, lines.len(), |ui, rows| {
                        ui.style_mut().wrap_mode = Some(TextWrapMode::Extend);
                        for line in lines.range(rows) {
                            ui.monospace(line);
                        }
                    });
            }
            Tab::Stats => self.show_stats(ui, &c.id),
            Tab::Settings => {
                ScrollArea::both()
                    .auto_shrink(false)
                    .show(ui, |ui| show_settings(ui, &c));
            }
        }
        for (of, action) in wanted {
            self.wish(&of, action);
        }
    }

    fn show_stats(&self, ui: &mut Ui, id: &str) {
        let Some(points) = self.model.history.get(id).filter(|p| !p.is_empty()) else {
            ui.weak("There is nothing to draw while it is not running, or in its first second.");
            return;
        };
        let end = points.back().map_or(0, |p| p.time) as f64;
        let last = points.back().copied().unwrap_or_default();
        let height = (ui.available_height() / 2.0 - 26.0).max(60.0);
        let draw = |ui: &mut Ui,
                    title: String,
                    color,
                    least: f64,
                    values: Vec<[f64; 2]>,
                    name: fn(f64) -> String| {
            ui.label(RichText::new(title.clone()).color(color));
            Plot::new(title.split(' ').next().unwrap_or_default().to_owned())
                .height(height)
                .allow_drag(false)
                .allow_zoom(false)
                .allow_scroll(false)
                .allow_boxed_zoom(false)
                .include_y(0.0)
                .include_y(least)
                .include_x(-60.0)
                .include_x(0.0)
                .x_axis_formatter(|mark, _| format!("{:.0} s", mark.value))
                .y_axis_formatter(move |mark, _| name(mark.value))
                .show(ui, |plot| {
                    plot.line(
                        Line::new("", PlotPoints::from(values))
                            .color(color)
                            .fill(0.0),
                    );
                });
        };
        let at = |p: &silobox_panel::Point| (p.time as f64 - end) / 1000.0;
        let title = format!("CPU {:.1}%", last.processor);
        let values = points.iter().map(|p| [at(p), p.processor]).collect();
        draw(
            ui,
            title,
            Color32::from_rgb(188, 140, 255),
            10.0,
            values,
            |v| format!("{v:.0}%"),
        );
        let title = format!("Memory {}", size(last.memory));
        let values = points.iter().map(|p| [at(p), p.memory as f64]).collect();
        draw(ui, title, GOOD, 1e7, values, |v| size(v.max(0.0) as u64));
    }

    /// What to write for a new container.
    fn show_new(&mut self, context: &Context) {
        let Some(mut new) = self.new.take() else {
            return;
        };
        let mut answer = None;
        egui::Modal::new(egui::Id::unique("new")).show(context, |ui| {
            ui.set_max_width(fitting(ui, 420.0));
            ui.heading("New container");
            egui::Grid::new("new").num_columns(2).show(ui, |ui| {
                for (name, value, hint) in [
                    ("Image", &mut new.image, "nginx"),
                    ("Command", &mut new.command, "the one of the image"),
                    ("Name", &mut new.name, "any"),
                    ("Ports", &mut new.ports, "8080:80"),
                    ("Folders", &mut new.folders, "volume:/data"),
                    ("Options", &mut new.options, "-e COLOR=blue"),
                ] {
                    let label = ui.label(name);
                    ui.add(egui::TextEdit::singleline(value).hint_text(hint))
                        .labelled_by(label.id);
                    ui.end_row();
                }
            });
            ui.checkbox(&mut new.is_terminal, "In a terminal");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Start").clicked() {
                    answer = Some(true);
                }
                if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(Key::Escape)) {
                    answer = Some(false);
                }
            });
        });
        match answer {
            Some(true) => match new.arguments() {
                Ok(arguments) if new.is_terminal => self.open_terminal(&new.image, &arguments),
                Ok(arguments) => {
                    let name = format!("start {}", new.image.trim());
                    self.doing.push(name.clone());
                    client::act(name, arguments, &self.teller);
                }
                Err(why) => {
                    self.mistake = Some(why);
                    self.new = Some(new);
                }
            },
            Some(false) => {}
            None => self.new = Some(new),
        }
    }

    /// The windows over the rest.
    /// What a newer version brings.
    fn show_news(&mut self, context: &Context) {
        let Some((news, is_open)) = &mut self.news else {
            return;
        };
        if !*is_open {
            return;
        }
        let mut installs = false;
        egui::Modal::new(egui::Id::unique("news")).show(context, |ui| {
            ui.set_max_width(fitting(ui, 560.0));
            match &news.latest {
                Some(latest) => ui.heading(format!("silobox {latest} is out")),
                None if news.notes.is_empty() => ui.label("This is the newest version."),
                None => ui.heading("silobox has been updated"),
            };
            if !news.notes.is_empty() {
                let most = (ui.ctx().content_rect().height() - 160.0).max(80.0);
                ScrollArea::vertical().max_height(most).show(ui, |ui| {
                    ui.label(&news.notes);
                });
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if news.can_install && ui.button("Update").clicked() {
                    installs = true;
                }
                if !news.page.is_empty() {
                    ui.hyperlink_to("See its page", &news.page);
                }
                if ui.button("Close").clicked() || ui.input(|i| i.key_pressed(Key::Escape)) {
                    *is_open = false;
                }
            });
        });
        if installs {
            *is_open = false;
            let action = Action {
                key: 'u',
                name: "Update",
                arguments: vec!["update".into()],
                question: None,
                is_terminal: false,
            };
            self.act("silobox", action);
        }
    }

    fn show_windows(&mut self, context: &Context) {
        self.show_new(context);
        self.show_news(context);
        if let Some((of, mut action)) = self.question.take() {
            let mut answer = None;
            egui::Modal::new(egui::Id::unique("question")).show(context, |ui| {
                ui.set_max_width(fitting(ui, 420.0));
                ui.heading(action.name);
                ui.label(action.question.as_deref().unwrap_or_default());
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(Button::new("Yes").fill(BAD.gamma_multiply(0.6)))
                        .clicked()
                    {
                        answer = Some(true);
                    }
                    if ui.button("No").clicked() || ui.input(|i| i.key_pressed(Key::Escape)) {
                        answer = Some(false);
                    }
                });
            });
            match answer {
                Some(true) => {
                    action.question = None;
                    self.act(&of, action);
                }
                Some(false) => {}
                None => self.question = Some((of, action)),
            }
        }
        if let Some(why) = self.mistake.take() {
            let mut is_seen = false;
            egui::Modal::new(egui::Id::unique("mistake")).show(context, |ui| {
                ui.set_max_width(fitting(ui, 560.0));
                ui.heading("It could not be done");
                ui.label(&why);
                ui.add_space(8.0);
                is_seen = ui.button("Close").clicked() || ui.input(|i| i.key_pressed(Key::Escape));
            });
            if !is_seen {
                self.mistake = Some(why);
            }
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        while let Ok(message) = self.receive.try_recv() {
            self.hear(message);
        }
        let dropped = ui.input(|i| i.raw.dropped_files.first().map(|f| f.path().to_owned()));
        if self.question.is_none()
            && let Some(path) = dropped.or_else(client::offered)
        {
            self.propose(&path);
        }
        self.show(ui);
    }
}

/// A width for something over the rest, for it not to be wider than the window of a telephone.
fn fitting(ui: &Ui, width: f32) -> f32 {
    width.min(ui.ctx().content_rect().width() - 32.0)
}

fn color(c: &Container) -> Color32 {
    match c.state.as_str() {
        _ if c.is_wrong() => BAD,
        "running" if c.health.as_deref() == Some("starting") => FAIR,
        "running" => GOOD,
        "paused" | "restarting" => FAIR,
        _ => Color32::GRAY,
    }
}

/// A table with these heads, that asks `row` to fill each row.
fn table(
    ui: &mut Ui,
    name: &str,
    heads: &[&str],
    count: usize,
    mut row: impl FnMut(&mut Ui, usize),
) {
    egui::Grid::new(name)
        .striped(true)
        .num_columns(heads.len())
        .spacing([18.0, 6.0])
        .show(ui, |ui| {
            for head in heads {
                ui.weak(*head);
            }
            ui.end_row();
            for i in 0..count {
                row(ui, i);
                ui.end_row();
            }
        });
}

/// A row of the list of containers.
enum Row<'a> {
    Project(&'a str, Vec<&'a Container>),
    /// The start of those of no project.
    Alone,
    Container(&'a Container),
}

/// A small light.
fn dot(ui: &mut Ui, color: Color32) {
    let (place, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
    ui.painter().circle_filled(place.center(), 4.0, color);
}

fn menu(ui: &mut Ui, of: &str, item: Item, wanted: &mut Vec<(String, Action)>) {
    ui.menu_button("Actions", |ui| {
        for action in item.actions() {
            if ui.button(action.name).clicked() {
                wanted.push((of.to_owned(), action));
            }
        }
    });
}

fn buttons(ui: &mut Ui, of: &str, item: Item, wanted: &mut Vec<(String, Action)>) {
    ui.horizontal(|ui| {
        for action in item.actions() {
            if ui.small_button(action.name).clicked() {
                wanted.push((of.to_owned(), action));
            }
        }
    });
}

fn show_settings(ui: &mut Ui, c: &Container) {
    let address = c
        .address
        .as_ref()
        .map_or(String::new(), |a| format!(", {a}"));
    let mut facts = vec![
        ("Status", c.status.clone()),
        ("Image", format!("{} ({})", c.image, c.system)),
        ("Command", c.command.clone()),
        ("Id", c.id.clone()),
        ("Network", format!("{}{address}", c.network)),
    ];
    facts.extend(c.ports.iter().map(|p| ("Port", p.clone())));
    facts.extend(c.folders.iter().map(|f| ("Folder", f.clone())));
    facts.extend(c.environment.iter().map(|v| ("Variable", v.clone())));
    egui::Grid::new("settings")
        .num_columns(2)
        .spacing([18.0, 4.0])
        .show(ui, |ui| {
            for (name, value) in facts {
                ui.weak(name);
                ui.add(egui::Label::new(RichText::new(value).monospace()).selectable(true));
                ui.end_row();
            }
        });
}

#[cfg(test)]
mod tests {
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;
    use silobox_panel::{Image, Network, Snapshot, Usage, Volume};

    use super::*;

    fn snapshot(second: u64) -> Snapshot {
        let container = |id: &str, project: bool| Container {
            id: id.into(),
            name: format!("name-{id}"),
            state: "running".into(),
            system: "linux".into(),
            ports: vec!["8080:80/tcp".into()],
            environment: vec!["COLOR=blue".into()],
            project: project.then(|| ("shop".into(), id.into())),
            usage: Some(Usage {
                uptime: second * 1_000_000_000,
                processor: second * 10_000_000,
                memory: 1 << 20,
            }),
            ..Container::default()
        };
        Snapshot {
            time: second * 1000,
            containers: vec![container("a", true), container("b", false)],
            images: vec![Image {
                name: "docker.io/library/nginx:1".into(),
                ..Image::default()
            }],
            volumes: vec![Volume {
                name: "data".into(),
                ..Volume::default()
            }],
            networks: vec![Network {
                name: "nat".into(),
                ..Network::default()
            }],
            ..Snapshot::default()
        }
    }

    fn harness() -> Harness<'static, App> {
        let context = Context::default();
        let mut app = App::without_silobox(&context);
        for second in 1..5 {
            app.hear(Message::Snapshot(Box::new(snapshot(second))));
        }
        app.tab = Tab::Stats;
        Harness::builder()
            .with_size([1100.0, 700.0])
            .build_ui_state(|ui, app: &mut App| app.show(ui), app)
    }

    #[test]
    fn programs_are_not_run_without_asking() {
        let mut window = harness();
        window
            .state_mut()
            .propose(Path::new("/some/where/tool.apk"));
        window.run_steps(3);
        assert!(
            window
                .query_by_label_contains("tool.apk will run")
                .is_some()
        );
        window.get_by_label("No").click();
        window.run_steps(3);
        assert!(window.state().question.is_none() && window.state().doing.is_empty());
        assert!(window.query_by_label_contains("tool.apk").is_none());
    }

    #[test]
    fn the_mouse_goes_everywhere() {
        let mut window = harness();
        window.run_steps(3);
        window.get_by_label("shop");
        window.get_by_label("name-b").click();
        window.run_steps(3);
        assert_eq!(window.state().open.as_deref(), Some("b"));
        window.get_by_label("CPU 1.0%");
        window.get_by_label("Settings").click();
        window.run_steps(3);
        window.get_by_label("COLOR=blue");
        window.get_by_label("Close").click();
        window.run_steps(3);
        assert_eq!(window.state().open, None);
        for (page, text) in [
            ("Images 1", "nginx:1"),
            ("Volumes 1", "data"),
            ("Networks 1", "nat"),
        ] {
            window.get_by_label(page).click();
            window.run_steps(3);
            window.get_by_label(text);
        }
    }

    #[test]
    fn a_newer_version_is_told() {
        let mut window = harness();
        let news = News {
            latest: Some("9.0.0".into()),
            notes: "What it brings".into(),
            page: "https://example.com".into(),
            can_install: true,
        };
        window.state_mut().hear(Message::News(Ok(news), false));
        window.run_steps(3);
        assert!(window.query_by_label("What it brings").is_none());
        window.get_by_label("silobox 9.0.0").click();
        window.run_steps(3);
        window.get_by_label("What it brings");
        window.get_by_label("Update");
        window.get_by_label("Close").click();
        window.run_steps(3);
        assert!(window.query_by_label("What it brings").is_none());
        window
            .state_mut()
            .hear(Message::Done(UPDATE.into(), Ok(())));
        window.run_steps(3);
        window.get_by_label("silobox has been updated");
        // Without network it only says so if somebody has asked.
        window
            .state_mut()
            .hear(Message::News(Err("no".into()), false));
        assert!(window.state().mistake.is_none());
    }

    #[test]
    fn a_new_one_needs_an_image() {
        let mut window = harness();
        window.get_by_label("New").click();
        window.run_steps(3);
        window.get_by_label("Start").click();
        window.run_steps(3);
        assert!(window.state().mistake.is_some());
        assert!(window.state().doing.is_empty());
        assert!(window.state().new.is_some());
    }

    #[test]
    fn what_loses_something_asks_first() {
        let mut window = harness();
        window.get_by_label("Volumes 1").click();
        window.run_steps(3);
        window.get_by_label("delete").click();
        window.run_steps(3);
        assert!(window.state().question.is_some());
        window.get_by_label("No").click();
        window.run_steps(3);
        assert!(window.state().question.is_none());
        assert!(window.state().doing.is_empty());
        window
            .state_mut()
            .hear(Message::Done("x".into(), Err("no".into())));
        window.run_steps(3);
        window.get_by_label("x: no");
    }
}
