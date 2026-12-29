//! What the interfaces for people show, the one of the terminal and the one with windows, and
//! what can be done from them. It knows nothing of how silobox works: what there is comes in a
//! [`Snapshot`], and what is to be done goes out as the arguments of a `silobox` command.

pub mod rfb;

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

/// How everything is at a moment.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    /// In milliseconds since 1970.
    pub time: u64,
    /// The processors of the computer.
    pub processors: u32,
    /// Its memory, in bytes.
    pub memory: u64,
    /// Also those that have ended.
    pub containers: Vec<Container>,
    /// The images that there are.
    pub images: Vec<Image>,
    /// The volumes that there are.
    pub volumes: Vec<Volume>,
    /// The networks that there are.
    pub networks: Vec<Network>,
}

/// A container.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Container {
    /// Its whole identifier.
    pub id: String,
    /// Its name, or the start of its identifier.
    pub name: String,
    /// The image it was made from.
    pub image: String,
    /// What it runs.
    pub command: String,
    /// `linux` or `windows`.
    pub system: String,
    /// `running`, `paused`, `restarting`, `created` or `exited`.
    pub state: String,
    /// The same for people, with since when.
    pub status: String,
    /// What its health checks say, if it has them.
    pub health: Option<String>,
    /// How its program ended.
    pub exit_code: Option<u32>,
    /// The project it is of, if it is of one, and its service there.
    pub project: Option<(String, String)>,
    /// Its published ports.
    pub ports: Vec<String>,
    /// The network it is in.
    pub network: String,
    /// Its address there.
    pub address: Option<String>,
    /// The folders and volumes that it has, as `WHERE: WHAT`.
    pub folders: Vec<String>,
    /// Its variables, as `NAME=VALUE`.
    pub environment: Vec<String>,
    /// When it was made, in seconds since 1970.
    pub created: u64,
    /// What it uses, if it is running.
    pub usage: Option<Usage>,
    /// Whether it has a screen of its own.
    pub screen: bool,
}

/// What a container uses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Usage {
    /// Nanoseconds that it has been running.
    pub uptime: u64,
    /// Nanoseconds of all the processors that it has used.
    pub processor: u64,
    /// Bytes of memory.
    pub memory: u64,
}

/// An image.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Image {
    /// Its whole name.
    pub name: String,
    /// The start of its identifier.
    pub id: String,
    /// `linux` or `windows`.
    pub system: String,
    /// Bytes to download.
    pub size: u64,
    /// Since when it is here, in seconds since 1970.
    pub since: u64,
    /// The containers made from it.
    pub used_by: Vec<String>,
}

/// A volume.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Volume {
    /// Its name.
    pub name: String,
    /// `linux` or `windows`.
    pub system: String,
    /// Where it is in this computer.
    pub path: String,
    /// The containers that have it.
    pub used_by: Vec<String>,
}

/// A network.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Network {
    /// Its name.
    pub name: String,
    /// The containers in it, with their address if they are running.
    pub containers: Vec<(String, Option<String>)>,
}

impl Container {
    /// Whether its programs are there, even if they are stopped where they were.
    pub fn is_up(&self) -> bool {
        matches!(self.state.as_str(), "running" | "paused" | "restarting")
    }

    /// Whether something about it asks for attention.
    pub fn is_wrong(&self) -> bool {
        self.health.as_deref() == Some("unhealthy")
            || self.state == "exited" && self.exit_code.is_some_and(|c| c != 0)
    }

    /// The addresses of this computer that a browser can open.
    pub fn pages(&self) -> Vec<String> {
        let mut pages = Vec::new();
        for port in &self.ports {
            // `127.0.0.1:8080:80/tcp`, as `ps` prints them.
            let Some((outside, inside)) = port.rsplit_once(':') else {
                continue;
            };
            if inside.ends_with("/udp") {
                continue;
            }
            let number = outside.rsplit(':').next().unwrap_or(outside);
            let inside = inside.trim_end_matches("/tcp");
            let kind = if inside == "443" { "https" } else { "http" };
            pages.push(format!("{kind}://localhost:{number}"));
        }
        pages
    }
}

/// What a container used at a moment.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Point {
    /// In milliseconds since 1970.
    pub time: u64,
    /// Percent of one processor, so it can be more than 100.
    pub processor: f64,
    /// Bytes.
    pub memory: u64,
}

/// What there is now, and what each container has been using.
#[derive(Debug, Default)]
pub struct Model {
    /// The last that was told.
    pub now: Snapshot,
    /// By identifier, the oldest first.
    pub history: BTreeMap<String, VecDeque<Point>>,
}

impl Model {
    /// How many points are kept of each container: ten minutes, with one each second.
    pub const MOST: usize = 600;

    /// Takes what there is now.
    pub fn update(&mut self, new: Snapshot) {
        for container in &new.containers {
            let before = self.now.containers.iter().find(|c| c.id == container.id);
            let Some(usage) = container.usage else {
                continue;
            };
            let past = before.and_then(|b| b.usage);
            // One that has started again counts from nothing.
            let past = past.filter(|p| p.uptime < usage.uptime && p.processor <= usage.processor);
            let Some(past) = past else {
                continue;
            };
            let used = (usage.processor - past.processor) as f64;
            let points = self.history.entry(container.id.clone()).or_default();
            points.push_back(Point {
                time: new.time,
                processor: 100.0 * used / (usage.uptime - past.uptime) as f64,
                memory: usage.memory,
            });
            if points.len() > Self::MOST {
                points.pop_front();
            }
        }
        self.history
            .retain(|id, _| new.containers.iter().any(|c| c.id == *id));
        self.now = new;
    }

    /// What a container used last, if it is running.
    pub fn last(&self, container: &Container) -> Option<Point> {
        container.usage?;
        self.history.get(&container.id)?.back().copied()
    }

    /// What all of them use together.
    pub fn total(&self) -> Point {
        let last = self.now.containers.iter().filter_map(|c| self.last(c));
        last.fold(Point::default(), |all, p| Point {
            time: self.now.time,
            processor: all.processor + p.processor,
            memory: all.memory + p.memory,
        })
    }

    /// The projects, with their containers.
    pub fn projects(&self) -> BTreeMap<&str, Vec<&Container>> {
        let mut all: BTreeMap<&str, Vec<&Container>> = BTreeMap::new();
        for container in &self.now.containers {
            if let Some((project, _)) = &container.project {
                all.entry(project).or_default().push(container);
            }
        }
        all
    }
}

/// What something in a list is, for what can be done with it.
#[derive(Debug, Clone, Copy)]
pub enum Item<'a> {
    /// All the containers of a project.
    Project(&'a str, &'a [&'a Container]),
    /// A container.
    Container(&'a Container),
    /// An image.
    Image(&'a Image),
    /// A volume.
    Volume(&'a Volume),
    /// A network.
    Network(&'a Network),
}

/// Something that can be done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    /// The key for it in a terminal.
    pub key: char,
    /// What it is, for people.
    pub name: &'static str,
    /// The arguments of `silobox` that do it.
    pub arguments: Vec<String>,
    /// What to ask before, if it loses something.
    pub question: Option<String>,
    /// Whether it needs the terminal for itself.
    pub is_terminal: bool,
}

fn action(key: char, name: &'static str, arguments: &[&str]) -> Action {
    Action {
        key,
        name,
        arguments: arguments.iter().map(|&a| a.to_owned()).collect(),
        question: None,
        is_terminal: false,
    }
}

impl Action {
    fn asks(mut self, question: String) -> Self {
        self.question = Some(question);
        self
    }

    fn in_terminal(mut self) -> Self {
        self.is_terminal = true;
        self
    }
}

impl Item<'_> {
    /// What can be done with it as it is now.
    pub fn actions(self) -> Vec<Action> {
        match self {
            Item::Container(c) => of_container(c),
            Item::Project(name, all) => of_project(name, all),
            Item::Image(image) => {
                let name = image.name.as_str();
                let mut all = vec![
                    action(
                        'u',
                        "download again",
                        &["pull", "--platform", &image.system, name],
                    ),
                    action('d', "delete", &["rmi", name]).asks(format!("Delete the image {name}?")),
                ];
                if !image.used_by.is_empty() {
                    all.pop();
                }
                all
            }
            Item::Volume(volume) if volume.used_by.is_empty() => {
                let name = volume.name.as_str();
                let question = format!("Delete the volume {name} and everything in it?");
                vec![action('d', "delete", &["volume", "rm", name]).asks(question)]
            }
            // They are there while some container has them.
            Item::Volume(_) | Item::Network(_) => Vec::new(),
        }
    }
}

fn of_container(c: &Container) -> Vec<Action> {
    /// The best shell that there is.
    const SHELL: &str = "command -v bash >/dev/null && exec bash || exec sh";
    let id = c.id.as_str();
    let is_linux = c.system == "linux";
    let mut all = Vec::new();
    if c.is_up() {
        all.push(action('s', "stop", &["stop", id]));
        all.push(action('r', "restart", &["restart", id]));
        if is_linux && c.state == "paused" {
            all.push(action('p', "go on", &["unpause", id]));
        } else if is_linux {
            all.push(action('p', "pause", &["pause", id]));
        }
        let shell: &[&str] = if is_linux {
            &["exec", "-it", id, "sh", "-c", SHELL]
        } else {
            &["exec", "-it", id, "cmd"]
        };
        all.push(action('E', "open a shell", shell).in_terminal());
        all.push(action('a', "attach", &["attach", id]).in_terminal());
        if c.screen {
            all.push(action('v', "open its screen", &["screen", id]));
        }
        let question = format!("End {} at once, without letting it finish?", c.name);
        all.push(action('K', "kill", &["kill", id]).asks(question));
        let question = format!("{} is running. End it and delete it?", c.name);
        all.push(action('d', "delete", &["rm", "-f", id]).asks(question));
    } else {
        all.push(action('r', "start", &["start", id]));
        all.push(action('d', "delete", &["rm", id]).asks(format!("Delete {}?", c.name)));
    }
    let question = format!("Delete {} and its volumes without a name?", c.name);
    let with_volumes = action('D', "delete with its volumes", &["rm", "-f", "-v", id]);
    all.push(with_volumes.asks(question));
    all
}

fn of_project(name: &str, containers: &[&Container]) -> Vec<Action> {
    let on = |key, what, command: &[&str], wanted: &dyn Fn(&Container) -> bool| {
        let mut one = action(key, what, command);
        let wanted = containers.iter().filter(|c| wanted(c));
        one.arguments.extend(wanted.map(|c| c.id.clone()));
        one
    };
    let is_up = |c: &Container| c.is_up();
    let mut all = Vec::new();
    if containers.iter().any(|c| c.is_up()) {
        all.push(on('s', "stop them all", &["stop"], &is_up));
        all.push(on('r', "restart them all", &["restart"], &is_up));
    }
    if containers.iter().any(|c| !c.is_up()) {
        all.push(on('S', "start the rest", &["start"], &|c| !c.is_up()));
    }
    let question = format!("Delete all the containers of {name}? Its volumes stay.");
    all.push(on('d', "delete them all", &["rm", "-f"], &|_| true).asks(question));
    all
}

/// What frees space, for everything at once.
pub fn cleaning() -> Vec<Action> {
    let ask = |a: Action, question: &str| a.asks(question.to_owned());
    vec![
        action('f', "files that nothing uses", &["prune"]),
        ask(
            action(
                'c',
                "containers that have ended",
                &["prune", "--containers"],
            ),
            "Delete all the containers that have ended?",
        ),
        ask(
            action(
                'v',
                "volumes without a name that nothing has",
                &["volume", "prune"],
            ),
            "Delete the volumes without a name that no container has?",
        ),
        ask(
            action('i', "images that no container has", &["prune", "-a"]),
            "Delete all the images that no container has? They have to be downloaded again.",
        ),
    ]
}

/// An amount of bytes for people.
pub fn size(bytes: u64) -> String {
    let mut amount = bytes as f64;
    for unit in ["B", "kB", "MB", "GB"] {
        if amount < 999.5 {
            let decimals = usize::from(amount < 9.95 && unit != "B");
            return format!("{amount:.decimals$} {unit}");
        }
        amount /= 1000.0;
    }
    format!("{amount:.1} TB")
}

/// A line of a program without its colors nor anything else meant for a terminal.
pub fn plain(line: &[u8]) -> String {
    let text = String::from_utf8_lossy(line);
    // Only what stays after going back to the start, as in a bar that grows.
    let text = text.trim_end_matches('\r');
    let text = text.rsplit('\r').next().unwrap_or(text);
    let mut plain = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.next() {
                Some('[') => drop(chars.find(|c| ('@'..='~').contains(c))),
                Some(']') => {
                    let end = chars.find(|c| matches!(c, '\x07' | '\x1b'));
                    if end == Some('\x1b') {
                        chars.next();
                    }
                }
                _ => {}
            },
            '\t' => plain.push_str("    "),
            c if c.is_control() => {}
            c => plain.push(c),
        }
    }
    plain
}

/// The name of an image without what goes without saying.
pub fn short(image: &str) -> &str {
    let short = image.strip_prefix("docker.io/library/");
    short.or(image.strip_prefix("docker.io/")).unwrap_or(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn container(uptime: u64, processor: u64) -> Container {
        Container {
            id: "a".into(),
            name: "web".into(),
            system: "linux".into(),
            state: "running".into(),
            ports: vec![
                "8080:80/tcp".into(),
                "127.0.0.1:4430:443/tcp".into(),
                "53:53/udp".into(),
            ],
            usage: Some(Usage {
                uptime,
                processor,
                memory: 5,
            }),
            project: Some(("shop".into(), "web".into())),
            ..Container::default()
        }
    }

    fn with(container: Container) -> Snapshot {
        Snapshot {
            containers: vec![container],
            ..Snapshot::default()
        }
    }

    #[test]
    fn use_is_measured_between_two_moments() {
        let mut model = Model::default();
        model.update(with(container(1000, 500)));
        assert!(model.history.is_empty());
        model.update(with(container(2000, 2500)));
        assert_eq!(model.total().processor, 200.0);
        // It has started again.
        model.update(with(container(100, 50)));
        assert_eq!(model.history["a"].len(), 1);
        model.update(Snapshot::default());
        assert!(model.history.is_empty());
    }

    #[test]
    fn actions_depend_on_how_it_is() {
        let mut c = container(1, 1);
        let keys = |c: &Container| -> String {
            let all = Item::Container(c).actions();
            all.iter().map(|a| a.key).collect()
        };
        assert_eq!(keys(&c), "srpEaKdD");
        c.state = "exited".into();
        assert_eq!(keys(&c), "rdD");
        let all = [&c];
        let actions = Item::Project("shop", &all).actions();
        assert_eq!(actions[0].arguments, ["start", "a"]);
        assert!(actions[1].question.is_some());
    }

    #[test]
    fn pages_are_only_of_tcp() {
        let pages = container(1, 1).pages();
        assert_eq!(pages, ["http://localhost:8080", "https://localhost:4430"]);
    }

    #[test]
    fn a_line_is_only_its_text() {
        let line = b"10%\r\x1b[31mbad\x1b[0m\t\x1b]0;title\x07ok\x1b]8;;x\x1b\\!\r";
        assert_eq!(plain(line), "bad    ok!");
    }

    #[test]
    fn amounts_are_short() {
        assert_eq!(
            [size(5), size(1500), size(20_400_000)],
            ["5 B", "1.5 kB", "20 MB"]
        );
        assert_eq!(size(4_200_000_000_000), "4.2 TB");
        assert_eq!(short("docker.io/library/redis:7"), "redis:7");
    }
}
