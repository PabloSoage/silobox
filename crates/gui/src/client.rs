//! The `silobox` program, as seen from the window.

use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Sender;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::Duration;

use eframe::egui::Context;
use silobox_panel::Snapshot;

/// What the threads tell the window.
pub enum Message {
    Snapshot(Box<Snapshot>),
    /// `silobox watch` does not work, and why.
    Trouble(String),
    /// Lines of a log, for the one that asked with that number.
    Log(u64, Vec<String>),
    /// What a command wrote, for the one that asked with that number.
    Text(u64, String),
    /// What `silobox update` says that there is, and whether it was asked for with the mouse.
    News(Result<News, String>, bool),
    /// What was asked for is done, or why not.
    Done(String, Result<(), String>),
}

/// A newer version of silobox.
#[derive(Debug, Clone, Default)]
pub struct News {
    /// Its number, or nothing if this is the newest one.
    pub latest: Option<String>,
    /// What it brings.
    pub notes: String,
    pub page: String,
    /// Whether silobox can put it in the place of this one.
    pub can_install: bool,
}

/// Tells the window, and wakes it up. Fails when it is no longer there.
#[derive(Clone)]
pub struct Teller {
    pub send: Sender<Message>,
    pub context: Context,
}

impl Teller {
    fn tell(&self, message: Message) -> bool {
        let sent = self.send.send(message).is_ok();
        self.context.request_repaint();
        sent
    }
}

/// Where the program is, and what it has to find in its environment, where it is not beside this.
pub struct Place {
    /// The `silobox` program.
    pub program: PathBuf,
    /// Variables for it.
    pub environment: Vec<(&'static str, PathBuf)>,
    /// Asks for a file of the system, that comes with [`offer`].
    pub choose: Option<Box<dyn Fn() + Send + Sync>>,
    /// Gives some text to the other programs of the system, where the window cannot.
    pub copy: Option<Copier>,
}

/// What takes some text.
pub type Copier = Box<dyn Fn(&str) + Send + Sync>;

static PLACE: OnceLock<Place> = OnceLock::new();

/// Says it. Only the first time counts.
pub fn set_place(place: Place) {
    let _ = PLACE.set(place);
}

/// How large the programs of a screen have been told that it is.
pub fn scale() -> f32 {
    let name = silobox_host::SCALE;
    let place = PLACE.get().and_then(|p| {
        let one = p.environment.iter().find(|v| v.0 == name)?;
        one.1.to_str()?.parse().ok()
    });
    let said = place.or_else(|| std::env::var(name).ok()?.parse().ok());
    said.unwrap_or(1.0)
}

/// How to ask for a file, where there is a way.
pub fn chooser() -> Option<&'static (dyn Fn() + Send + Sync)> {
    PLACE.get()?.choose.as_deref()
}

/// Gives some text to the other programs of the computer.
pub fn copy(context: &eframe::egui::Context, text: String) {
    match PLACE.get().and_then(|p| p.copy.as_deref()) {
        Some(copy) => copy(&text),
        None => context.copy_text(text),
    }
}

static OFFERED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Gives the window a program of another system, for it to ask whether to run it.
pub fn offer(path: PathBuf) {
    let mut all = OFFERED.lock().unwrap_or_else(PoisonError::into_inner);
    all.push(path);
}

/// The next one that has been offered.
pub fn offered() -> Option<PathBuf> {
    OFFERED.lock().unwrap_or_else(PoisonError::into_inner).pop()
}

/// The program: the one that has been said, the one beside this, or else the one of the path.
fn program() -> PathBuf {
    if let Some(place) = PLACE.get() {
        return place.program.clone();
    }
    let name = format!("silobox{}", std::env::consts::EXE_SUFFIX);
    let beside = std::env::current_exe().map(|own| own.with_file_name(&name));
    beside.ok().filter(|p| p.is_file()).unwrap_or(name.into())
}

fn command(arguments: &[String]) -> Command {
    let mut command = Command::new(program());
    command.args(arguments);
    if let Some(place) = PLACE.get() {
        command.envs(place.environment.iter().map(|(name, value)| (name, value)));
    }
    // A program sees the current folder, and the one where this has started may be any.
    if let [first, path, ..] = arguments
        && first == "app"
        && let Some(folder) = Path::new(path).parent()
    {
        command.current_dir(folder);
    }
    command
}

/// A command of silobox, without a console of its own.
pub fn silobox(arguments: &[String]) -> Command {
    let mut command = command(arguments);
    command.stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(NO_WINDOW);
    }
    command
}

/// Runs a command and returns what it has written, or why it failed.
fn ask(arguments: &[String]) -> Result<String, String> {
    let done = silobox(arguments).output().map_err(|e| missing(&e))?;
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim_end().to_owned();
    if done.status.success() {
        return Ok(text(&done.stdout));
    }
    let why = text(&done.stderr);
    Err(why.strip_prefix("silobox: ").unwrap_or(&why).to_owned())
}

/// Does something without waiting for it, even if the window closes.
pub fn forget(arguments: &[String]) {
    let mut command = silobox(arguments);
    let _ = command.stdout(Stdio::null()).stderr(Stdio::null()).spawn();
}

fn missing(error: &io::Error) -> String {
    format!("{} could not be run: {error}", program().display())
}

/// Keeps telling how everything is, for as long as there is a window.
pub fn watch(teller: Teller) {
    thread::spawn(move || {
        loop {
            let why = match watch_once(&teller) {
                Ok(why) => why,
                Err(error) => missing(&error),
            };
            if !teller.tell(Message::Trouble(why)) {
                return;
            }
            thread::sleep(Duration::from_secs(2));
        }
    });
}

/// Until it ends. Returns what it said of why.
fn watch_once(teller: &Teller) -> io::Result<String> {
    let mut command = silobox(&["watch".to_owned()]);
    let mut child = Owned(
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let Some(out) = child.0.stdout.take() else {
        return Ok(String::new());
    };
    for line in BufReader::new(out).lines() {
        match serde_json::from_str(&line?) {
            Ok(snapshot) => {
                if !teller.tell(Message::Snapshot(snapshot)) {
                    return Ok(String::new());
                }
            }
            Err(error) => return Ok(format!("silobox watch says something else: {error}")),
        }
    }
    let mut why = String::new();
    if let Some(errors) = child.0.stderr.take() {
        errors.take(4096).read_to_string(&mut why)?;
    }
    Ok(why)
}

/// A process that ends when nobody needs it.
pub struct Owned(Child);

impl Owned {
    pub fn new(child: Child) -> Self {
        Self(child)
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Follows the log of a container, until what it returns is dropped.
pub fn follow(id: &str, number: u64, teller: &Teller) -> io::Result<Owned> {
    let words = ["logs", "-f", "--tail", "1000", id].map(String::from);
    let mut child = silobox(&words)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let streams: [Option<Box<dyn Read + Send>>; 2] = [
        child.stdout.take().map(|s| Box::new(s) as _),
        child.stderr.take().map(|s| Box::new(s) as _),
    ];
    for stream in streams.into_iter().flatten() {
        let teller = teller.clone();
        thread::spawn(move || lines(stream, number, &teller));
    }
    Ok(Owned(child))
}

/// Tells the lines of `stream`, all that there are at a time.
fn lines(mut stream: impl Read, number: u64, teller: &Teller) {
    let mut left = Vec::new();
    let mut buffer = vec![0; 64 << 10];
    while let Ok(count @ 1..) = stream.read(&mut buffer) {
        left.extend(&buffer[..count]);
        let Some(end) = left.iter().rposition(|&b| b == b'\n') else {
            continue;
        };
        let whole = left[..end].split(|&b| b == b'\n');
        let whole = whole.map(silobox_panel::plain).collect();
        left.drain(..=end);
        if !teller.tell(Message::Log(number, whole)) {
            return;
        }
    }
    if !left.is_empty() {
        teller.tell(Message::Log(number, vec![silobox_panel::plain(&left)]));
    }
}

/// Runs a command, and tells what it wrote.
pub fn read(arguments: Vec<String>, number: u64, teller: &Teller) {
    let teller = teller.clone();
    thread::spawn(move || {
        let text = ask(&arguments).unwrap_or_else(|why| why);
        teller.tell(Message::Text(number, text));
    });
}

/// Looks for a newer version. If nobody has asked for it, at most once each day.
pub fn look_for_news(is_asked: bool, teller: &Teller) {
    let teller = teller.clone();
    thread::spawn(move || {
        let how: &[&str] = match is_asked {
            true => &["update", "--check", "--format", "json"],
            false => &["update", "--daily"],
        };
        let how: Vec<_> = how.iter().map(|w| (*w).to_owned()).collect();
        let news = ask(&how).and_then(|text| {
            let all: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            let text = |name: &str| all[name].as_str().map(str::to_owned);
            Ok(News {
                latest: text("latest"),
                notes: text("notes").unwrap_or_default(),
                page: text("page").unwrap_or_default(),
                can_install: all["can_install"] == true,
            })
        });
        teller.tell(Message::News(news, is_asked));
    });
}

/// Does something, and tells how it went.
pub fn act(name: String, arguments: Vec<String>, teller: &Teller) {
    let teller = teller.clone();
    thread::spawn(move || {
        let result = ask(&arguments).map(drop);
        teller.tell(Message::Done(name, result));
    });
}

/// Runs a command in a terminal of its own.
#[cfg(windows)]
pub fn open_terminal(arguments: &[String]) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    const NEW_CONSOLE: u32 = 0x10;
    let mut command = command(arguments);
    command.creation_flags(NEW_CONSOLE).spawn().map(drop)
}

/// A command, for the terminal of the window.
#[cfg(unix)]
pub fn for_terminal(arguments: &[String]) -> Command {
    command(arguments)
}
