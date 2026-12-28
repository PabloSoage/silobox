//! Terminals: what is between who writes on a keyboard and the programs that read it.
//!
//! Each one has two ends. The programs have one; the other is of who has made it: a program, or
//! the supervisor, for the terminal of the container.

use std::collections::VecDeque;
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::Answer;
use crate::calls::{Call, Structure};
use crate::errno::Errno;
use crate::files::{CLOSE_ON_EXEC, Files, NO_WAIT, READ_WRITE, What};
use crate::kernel::Key;
use crate::pipe::{Common, common, key};
use crate::poll::{CLOSED, IN, OUT, Ready};
use crate::processes;
use crate::serial::Way;
use crate::signals::{
    HANG_UP, INTERRUPT, QUIT, RESIZED, Signals, TERMINAL_IN, TERMINAL_OUT, TERMINAL_STOP,
};
use crate::tree::{Device, Id, Kind, Node, Tree};

/// Columns and rows.
pub type Size = (u16, u16);

/// With this much to be shown, whoever writes waits.
const MOST_OUTPUT: usize = 64 << 10;
/// The longest line, and the most to be read.
const MOST_INPUT: usize = 4096;

// What to do with what comes from the keyboard.
const STRIP: u32 = 0x20;
const NEW_LINE_TO_RETURN: u32 = 0x40;
const IGNORE_RETURN: u32 = 0x80;
const RETURN_TO_NEW_LINE: u32 = 0x100;
const FLOW: u32 = 0x400;
const ANY_STARTS: u32 = 0x800;
// With what programs write.
const PROCESS: u32 = 1;
const ADD_RETURN: u32 = 4;
const NO_RETURN: u32 = 8;
// With both.
const SIGNALS: u32 = 1;
const LINES: u32 = 2;
const ECHO: u32 = 8;
const ECHO_ERASE: u32 = 0x10;
const ECHO_KILL: u32 = 0x20;
const ECHO_NEW_LINE: u32 = 0x40;
const KEEP: u32 = 0x80;
const STOP_OUTPUT: u32 = 0x100;
const ECHO_CONTROL: u32 = 0x200;
const EXTENDED: u32 = 0x8000;

// Places in the list of special keys.
const KEY_INTERRUPT: usize = 0;
const KEY_QUIT: usize = 1;
const KEY_ERASE: usize = 2;
const KEY_KILL: usize = 3;
const KEY_END: usize = 4;
const TIME: usize = 5;
const LEAST: usize = 6;
const KEY_START: usize = 8;
const KEY_STOP: usize = 9;
const KEY_SUSPEND: usize = 10;
const KEY_LINE: usize = 11;
const KEY_WORD: usize = 14;
const KEY_NEXT: usize = 15;
const KEY_LINE_2: usize = 16;

/// How a terminal behaves: `termios`.
#[derive(Debug, Clone)]
struct Settings {
    input: u32,
    output: u32,
    control: u32,
    local: u32,
    line: u8,
    keys: [u8; 19],
    speeds: [u32; 2],
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            input: RETURN_TO_NEW_LINE | FLOW,
            output: PROCESS | ADD_RETURN,
            control: 0xbf,
            local: 0x8a3b,
            line: 0,
            keys: [
                3, 0x1c, 0x7f, 0x15, 4, 0, 1, 0, 0x11, 0x13, 0x1a, 0, 0x12, 0xf, 0x17, 0x16, 0, 0,
                0,
            ],
            speeds: [38_400; 2],
        }
    }
}

/// The speed that `c_cflag` says. Nothing if it is written apart.
fn speed_of(control: u32) -> Option<u32> {
    const SLOW: [u32; 16] = [
        0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19_200, 38_400,
    ];
    const FAST: [u32; 15] = [
        57_600, 115_200, 230_400, 460_800, 500_000, 576_000, 921_600, 1_000_000, 1_152_000,
        1_500_000, 2_000_000, 2_500_000, 3_000_000, 3_500_000, 4_000_000,
    ];
    let number = control as usize & 0xf;
    match control & 0x1000 != 0 {
        false => Some(SLOW[number]),
        true => number.checked_sub(1).map(|n| FAST[n]),
    }
}

/// A terminal.
#[derive(Debug, Default)]
pub struct Terminal {
    /// Its name in `/dev/pts`.
    pub number: u32,
    node: Id,
    settings: Settings,
    size: [u16; 4],
    /// What can be read, and, if it goes by lines, the size of each. 0 is the end.
    input: VecDeque<u8>,
    lines: VecDeque<usize>,
    /// The line that is being written.
    line: Vec<u8>,
    /// The next key is only a letter.
    literal: bool,
    output: VecDeque<u8>,
    /// Somebody has pressed Ctrl+S.
    stopped: bool,
    /// The process group that has it, and the session that it controls.
    group: u32,
    /// The session.
    pub session: u32,
    /// How many times each end is open.
    pub masters: usize,
    /// The one of the programs.
    pub users: usize,
    /// Whether a program has had it.
    used: bool,
    locked: bool,
    /// Whether what is read from the master goes after a byte that tells what it is.
    packets: bool,
    /// When whoever reads began to wait.
    since: Option<Instant>,
    changes: u64,
    /// The serial port that is at the other end, if any.
    pub port: Option<Device>,
}

impl Terminal {
    /// One with a serial port at the other end.
    pub fn of_port(device: Device, node: Id) -> Self {
        let settings = Settings {
            // 9600, with 8 bits.
            control: 0xcbd,
            speeds: [9600; 2],
            ..Settings::default()
        };
        Self {
            node,
            settings,
            masters: 1,
            port: Some(device),
            ..Self::default()
        }
    }

    /// The port at the other end is not there any more.
    pub fn hang_up(&mut self) {
        self.masters = 0;
        self.changes += 1;
    }

    /// Whether all that programs have written has gone.
    pub fn has_sent(&self) -> bool {
        self.output.is_empty() || self.masters == 0
    }

    /// How much more fits of what comes.
    pub fn room(&self) -> usize {
        if self.has(LINES) {
            return if self.can_press() { MOST_INPUT } else { 0 };
        }
        MOST_INPUT.saturating_sub(self.input.len())
    }

    /// Takes what there is to be sent. Returns how much.
    pub fn watch_port(&mut self, buffer: &mut [u8]) -> usize {
        if self.output.is_empty() || self.stopped {
            return 0;
        }
        self.watch(buffer).unwrap_or(0) as usize
    }

    /// How the bytes of a port go, from `c_cflag`.
    pub fn way(&self) -> Way {
        let control = self.settings.control;
        // CMSPAR changes what the other two mean.
        let parity = match (
            control & 0x100 != 0,
            control & 0x4000_0000 != 0,
            control & 0x200 != 0,
        ) {
            (false, ..) => 0,
            (true, false, true) => 1,
            (true, false, false) => 2,
            (true, true, true) => 3,
            (true, true, false) => 4,
        };
        Way {
            speed: self.settings.speeds[1],
            bits: 5 + (control >> 4 & 3) as u8,
            parity,
            two_stops: control & 0x40 != 0,
            by_wires: control >> 31 != 0,
        }
    }

    fn has(&self, flag: u32) -> bool {
        self.settings.local & flag != 0
    }

    fn is_key(&self, place: usize, byte: u8) -> bool {
        byte != 0 && self.settings.keys[place] == byte
    }

    /// Gives it to a session that starts with it.
    pub fn own(&mut self, group: u32, session: u32) {
        (self.group, self.session) = (group, session);
        (self.users, self.used) = (self.users + 1, true);
    }

    /// Notes that a program does not have it any more.
    pub fn close(&mut self) {
        self.users -= 1;
        self.changes += 1;
    }

    /// Leaves it without a session. Returns the group that had it.
    pub fn leave(&mut self) -> u32 {
        self.session = 0;
        std::mem::take(&mut self.group)
    }

    /// The group that has it.
    pub fn group(&self) -> u32 {
        self.group
    }

    /// Shows what programs write.
    fn show(&mut self, bytes: &[u8]) {
        if self.settings.output & PROCESS == 0 {
            self.output.extend(bytes);
            return;
        }
        for &byte in bytes {
            match byte {
                b'\n' if self.settings.output & ADD_RETURN != 0 => self.output.extend(b"\r\n"),
                b'\r' if self.settings.output & NO_RETURN != 0 => self.output.push_back(b'\n'),
                _ => self.output.push_back(byte),
            }
        }
    }

    fn echo(&mut self, byte: u8) {
        if !self.has(ECHO) {
            if byte == b'\n' && self.has(ECHO_NEW_LINE) && self.has(LINES) {
                self.show(b"\n");
            }
            return;
        }
        if self.has(ECHO_CONTROL) && (byte < 0x20 || byte == 0x7f) && !matches!(byte, b'\n' | b'\t')
        {
            self.show(&[b'^', byte ^ 0x40]);
        } else {
            self.show(&[byte]);
        }
    }

    /// Takes the last letter of the line, and from the screen.
    fn erase(&mut self) -> Option<u8> {
        let mut last = self.line.pop()?;
        // All the bytes of the letter.
        while last & 0xc0 == 0x80 && !self.line.is_empty() {
            last = self.line.pop()?;
        }
        if self.has(ECHO) && self.has(ECHO_ERASE) {
            let twice = self.has(ECHO_CONTROL) && last < 0x20 && last != b'\t';
            for _ in 0..=u8::from(twice) {
                self.show(b"\x08 \x08");
            }
        }
        Some(last)
    }

    fn end_line(&mut self) {
        self.lines.push_back(self.line.len());
        self.input.extend(self.line.drain(..));
    }

    /// Takes what comes from the keyboard. Returns the signals that it means for the group.
    pub fn press(&mut self, bytes: &[u8]) -> Vec<u32> {
        let mut signals = Vec::new();
        self.changes += 1;
        for &byte in bytes {
            let mut byte = byte;
            if self.settings.input & STRIP != 0 {
                byte &= 0x7f;
            }
            if self.literal {
                self.literal = false;
                self.keep(byte);
                self.echo(byte);
                continue;
            }
            match byte {
                b'\r' if self.settings.input & IGNORE_RETURN != 0 => continue,
                b'\r' if self.settings.input & RETURN_TO_NEW_LINE != 0 => byte = b'\n',
                b'\n' if self.settings.input & NEW_LINE_TO_RETURN != 0 => byte = b'\r',
                _ => {}
            }
            if self.has(SIGNALS) {
                let signal = [
                    (KEY_INTERRUPT, INTERRUPT),
                    (KEY_QUIT, QUIT),
                    (KEY_SUSPEND, TERMINAL_STOP),
                ]
                .into_iter()
                .find(|&(place, _)| self.is_key(place, byte));
                if let Some((_, signal)) = signal {
                    if !self.has(KEEP) {
                        self.forget_input();
                        self.output.clear();
                    }
                    self.stopped = false;
                    self.echo(byte);
                    signals.push(signal);
                    continue;
                }
            }
            if self.settings.input & FLOW != 0 {
                if self.is_key(KEY_STOP, byte) {
                    self.stopped = true;
                    continue;
                }
                if self.is_key(KEY_START, byte) {
                    self.stopped = false;
                    continue;
                }
                if self.stopped && self.settings.input & ANY_STARTS != 0 {
                    self.stopped = false;
                }
            }
            if !self.has(LINES) {
                self.keep(byte);
                self.echo(byte);
            } else if self.is_key(KEY_ERASE, byte) {
                self.erase();
            } else if self.is_key(KEY_WORD, byte) && self.has(EXTENDED) {
                while self.line.last().is_some_and(|b| !b.is_ascii_alphanumeric()) {
                    self.erase();
                }
                while self
                    .line
                    .last()
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b > 0x7f)
                {
                    self.erase();
                }
            } else if self.is_key(KEY_KILL, byte) {
                if self.has(ECHO_ERASE) {
                    while self.erase().is_some() {}
                } else {
                    self.line.clear();
                    self.echo(byte);
                    if self.has(ECHO_KILL) {
                        self.echo(b'\n');
                    }
                }
            } else if self.is_key(KEY_NEXT, byte) && self.has(EXTENDED) {
                self.literal = true;
            } else if self.is_key(KEY_END, byte) {
                self.end_line();
            } else {
                self.keep(byte);
                self.echo(byte);
                if byte == b'\n' || self.is_key(KEY_LINE, byte) || self.is_key(KEY_LINE_2, byte) {
                    self.end_line();
                }
            }
        }
        signals
    }

    fn keep(&mut self, byte: u8) {
        if self.has(LINES) {
            // There is always room for the end of the line.
            if self.line.len() < MOST_INPUT - 1 || byte == b'\n' {
                self.line.push(byte);
            }
        } else if self.input.len() < MOST_INPUT {
            self.input.push_back(byte);
        }
    }

    fn forget_input(&mut self) {
        self.input.clear();
        self.lines.clear();
        self.line.clear();
    }

    /// Whether there is room for more keys.
    pub fn can_press(&self) -> bool {
        self.input.len() < MOST_INPUT || self.has(LINES) && self.lines.is_empty()
    }

    /// Whether a program would find something.
    fn can_read(&self) -> bool {
        if self.masters == 0 {
            true
        } else if self.has(LINES) {
            !self.lines.is_empty()
        } else {
            !self.input.is_empty()
        }
    }

    /// Reads as a program.
    fn read(&mut self, buffer: &mut [u8], until: &mut Option<Instant>) -> Answer {
        if self.has(LINES) {
            let Some(line) = self.lines.front_mut() else {
                return if self.masters == 0 {
                    Ok(0)
                } else {
                    Err(Errno::WAIT)
                };
            };
            let size = (*line).min(buffer.len());
            *line -= size;
            if *line == 0 {
                self.lines.pop_front();
            }
            self.take_input(&mut buffer[..size]);
            return Ok(size as u64);
        }
        let least = usize::from(self.settings.keys[LEAST]);
        let time = Duration::from_millis(100 * u64::from(self.settings.keys[TIME]));
        let size = self.input.len().min(buffer.len());
        let enough = size >= least.min(buffer.len()) && size > 0;
        if !enough && self.masters > 0 {
            // Between letters if a number of them is wanted, and from the start otherwise.
            let waits = if time.is_zero() {
                least > 0
            } else {
                least > 0 && size == 0
            };
            if waits {
                self.since = None;
                return Err(Errno::WAIT);
            }
            if !time.is_zero() {
                let end = *self.since.get_or_insert_with(Instant::now) + time;
                if Instant::now() < end {
                    *until = Some(end);
                    return Err(Errno::WAIT);
                }
            }
        }
        self.since = None;
        self.take_input(&mut buffer[..size]);
        Ok(size as u64)
    }

    fn take_input(&mut self, to: &mut [u8]) {
        let size = to.len();
        for (to, from) in to.iter_mut().zip(self.input.drain(..size)) {
            *to = from;
        }
        self.changes += 1;
    }

    /// Writes as a program.
    fn write(&mut self, bytes: &[u8]) -> Answer {
        if self.masters == 0 {
            return Err(Errno::IO);
        }
        if self.stopped || self.output.len() >= MOST_OUTPUT {
            return Err(Errno::WAIT);
        }
        // Not all at once if it is much, for who writes not to take all the memory.
        let bytes = &bytes[..bytes.len().min(MOST_OUTPUT)];
        self.show(bytes);
        self.changes += 1;
        Ok(bytes.len() as u64)
    }

    /// What there is to be shown. `Ok(0)` when no program has it any more.
    pub fn watch(&mut self, buffer: &mut [u8]) -> Answer {
        if self.output.is_empty() || self.stopped {
            let over = self.used && self.users == 0;
            return if over { Ok(0) } else { Err(Errno::WAIT) };
        }
        let size = self.output.len().min(buffer.len());
        for (to, from) in buffer.iter_mut().zip(self.output.drain(..size)) {
            *to = from;
        }
        self.changes += 1;
        Ok(size as u64)
    }

    /// Changes its size. Tells whether it was another one.
    pub fn resize(&mut self, (columns, rows): Size) -> bool {
        let new = [rows, columns, 0, 0];
        std::mem::replace(&mut self.size, new) != new
    }

    /// How the end of the programs is.
    pub fn ready(&self) -> Ready {
        let mut events = 0;
        if self.can_read() {
            events |= IN;
        }
        if self.output.len() < MOST_OUTPUT && !self.stopped {
            events |= OUT;
        }
        if self.masters == 0 {
            events |= CLOSED;
        }
        Ready {
            events,
            changes: self.changes,
        }
    }

    /// How the other end is.
    pub fn ready_master(&self) -> Ready {
        let mut events = if self.can_press() { OUT } else { 0 };
        if !self.output.is_empty() && !self.stopped {
            events |= IN;
        }
        if self.used && self.users == 0 {
            events |= CLOSED;
        }
        Ready {
            events,
            changes: self.changes,
        }
    }

    /// Bytes to read at once.
    pub fn next_size(&self) -> usize {
        if self.has(LINES) {
            self.lines.front().copied().unwrap_or(0)
        } else {
            self.input.len()
        }
    }
}

impl Tree {
    /// Makes a terminal, with its other end open once.
    pub fn add_terminal(&mut self, locked: bool) -> Result<Common<Terminal>, Errno> {
        let free = self.terminals.iter().position(Option::is_none);
        let number = free.unwrap_or(self.terminals.len()) as u32;
        let node = Node::new(Kind::Device(Device::Terminal(number)), 0o620);
        let directory = self.pts.ok_or(Errno::NOENT)?;
        // Anybody can make one, but nobody can write there.
        let user = self.user.take();
        let id = self.add(directory, &number.to_string(), node);
        self.user = user;
        let id = id?;
        if let Some(user) = &self.user {
            let owner = user.effective.0;
            self.node_mut(id).user = owner;
        }
        let terminal = common(Terminal {
            number,
            node: id,
            masters: 1,
            locked,
            ..Terminal::default()
        });
        match free {
            Some(place) => self.terminals[place] = Some(terminal.clone()),
            None => self.terminals.push(Some(terminal.clone())),
        }
        Ok(terminal)
    }

    /// The terminal that a session has.
    pub fn terminal_of(&self, session: u32) -> Option<Common<Terminal>> {
        let mut all = self.terminals.iter().flatten();
        all.find(|t| session != 0 && t.borrow().session == session)
            .cloned()
    }

    /// Closes the end of who has made a terminal. Returns the group to tell.
    pub fn close_terminal(&mut self, terminal: &Common<Terminal>) -> Option<u32> {
        let mut t = terminal.borrow_mut();
        t.masters -= 1;
        t.changes += 1;
        if t.masters > 0 {
            return None;
        }
        if let Some(directory) = self.pts {
            let user = self.user.take();
            let _ = self.remove(directory, &t.number.to_string(), false);
            self.user = user;
        }
        self.terminals[t.number as usize] = None;
        t.session = 0;
        (t.group != 0).then_some(t.group)
    }
}

impl Files {
    /// Opens one of the devices that lead to a terminal.
    pub fn open_terminal(
        &mut self,
        tree: &mut Tree,
        device: Device,
        flags: u32,
    ) -> Result<u64, Errno> {
        const NOT_MINE: u32 = 0o400;
        let how = flags & (3 | NO_WAIT);
        let terminal = match device {
            Device::Multiplexer => {
                let terminal = tree.add_terminal(true)?;
                return self.add(What::Master(terminal), how, flags);
            }
            Device::Terminal(number) => {
                let place = tree.terminals.get(number as usize);
                place.cloned().flatten().ok_or(Errno::NXIO)?
            }
            _ => tree.terminal_of(self.place.1).ok_or(Errno::NXIO)?,
        };
        if terminal.borrow().locked {
            return Err(Errno::IO);
        }
        self.use_terminal(&terminal, tree, flags & NOT_MINE == 0);
        self.add(What::Terminal(terminal), how, flags)
    }

    /// Notes that a program has a terminal, and gives it to its session if it has none.
    pub fn use_terminal(&mut self, terminal: &Common<Terminal>, tree: &Tree, take: bool) {
        let (group, session) = self.place;
        let free = tree.terminal_of(session).is_none();
        let mut t = terminal.borrow_mut();
        (t.users, t.used) = (t.users + 1, true);
        t.changes += 1;
        if take && free && t.session == 0 && session == processes::current() && session != 0 {
            (t.session, t.group) = (session, group);
        }
    }

    /// Reads from one of the ends of a terminal.
    pub fn read_terminal(&mut self, what: &What, buffer: &mut [u8]) -> Answer {
        let (terminal, answer) = match what {
            What::Terminal(t) => {
                let answer = t.borrow_mut().read(buffer, &mut self.waits.until);
                (t, answer)
            }
            What::Master(t) => {
                let mut master = t.borrow_mut();
                // 0 is what programs have written. The keys that stop it are not told.
                let start = usize::from(master.packets).min(buffer.len());
                buffer[..start].fill(0);
                let answer = match master.watch(&mut buffer[start..]) {
                    Ok(0) => Err(Errno::IO),
                    other => other.map(|size| size + start as u64),
                };
                drop(master);
                (t, answer)
            }
            _ => return Err(Errno::BADF),
        };
        self.after(terminal, answer)
    }

    /// Writes on one of the ends of a terminal.
    pub fn write_terminal(&mut self, what: &What, bytes: &[u8]) -> Answer {
        let (terminal, answer) = match what {
            What::Terminal(t) => (t, t.borrow_mut().write(bytes)),
            What::Master(t) => {
                let mut terminal = t.borrow_mut();
                let answer = if terminal.can_press() {
                    let bytes = &bytes[..bytes.len().min(MOST_INPUT)];
                    let group = terminal.group;
                    let signals = terminal.press(bytes);
                    self.signals.extend(signals.into_iter().map(|s| (group, s)));
                    Ok(bytes.len() as u64)
                } else {
                    Err(Errno::WAIT)
                };
                (t, answer)
            }
            _ => return Err(Errno::BADF),
        };
        self.after(terminal, answer)
    }

    fn after(&mut self, terminal: &Common<Terminal>, answer: Answer) -> Answer {
        match answer {
            Ok(_) => self.wakes.push(key(terminal)),
            Err(Errno::WAIT) => self.waits.keys.push(key(terminal)),
            Err(_) => {}
        }
        answer
    }
}

impl Call<'_> {
    /// Stops the group of this process if it does something with a terminal that another one has.
    fn in_front(&mut self, terminal: &Common<Terminal>, signal: u32) -> Result<(), Errno> {
        let (group, session) = self.files.place;
        let t = terminal.borrow();
        if t.session != session || t.group == group || t.group == 0 {
            return Ok(());
        }
        if !Signals::takes(self.mask, signal) || self.signals.is_ignored(signal) {
            let writes = signal == TERMINAL_OUT;
            return if writes { Ok(()) } else { Err(Errno::IO) };
        }
        self.files.signals.push((group, signal));
        self.files.waits.keys.push(Key::Signal);
        Err(Errno::WAIT)
    }

    /// What has to be seen before reading from a descriptor.
    pub fn before_reading(&mut self, what: &What) -> Result<(), Errno> {
        match what {
            What::Terminal(terminal) => self.in_front(terminal, TERMINAL_IN),
            _ => Ok(()),
        }
    }

    /// The same before writing.
    pub fn before_writing(&mut self, what: &What) -> Result<(), Errno> {
        match what {
            What::Terminal(terminal) if terminal.borrow().has(STOP_OUTPUT) => {
                self.in_front(terminal, TERMINAL_OUT)
            }
            What::Terminal(terminal) => self.before_sending(terminal),
            _ => Ok(()),
        }
    }

    /// `ioctl` on a terminal.
    #[allow(clippy::too_many_lines, reason = "one request after another")]
    pub fn control_terminal(&mut self, what: &What, request: u32, to: u64) -> Answer {
        let (What::Terminal(terminal) | What::Master(terminal)) = what else {
            return Err(Errno::NOTTY);
        };
        let port = terminal.borrow().port;
        if let Some(port) = port
            && let Some(answer) = self.control_port(terminal, port, request, to)
        {
            return answer;
        }
        let is_master = matches!(what, What::Master(_));
        let (group, session) = self.files.place;
        match request {
            // TCGETS, TCGETS2
            0x5401 | 0x802c_542a => {
                let s = terminal.borrow().settings.clone();
                let mut out = Structure::default()
                    .u32(s.input)
                    .u32(s.output)
                    .u32(s.control)
                    .u32(s.local);
                out.0.push(s.line);
                out.0.extend(s.keys);
                if request != 0x5401 {
                    out = out.u32(s.speeds[0]).u32(s.speeds[1]);
                }
                self.put(to, &out.0)
            }
            // TCSETS, TCSETSW, TCSETSF, and the same of the second kind
            0x5402..=0x5404 | 0x402c_542b..=0x402c_542d => {
                self.in_front(terminal, TERMINAL_OUT)?;
                let second = request > 0x5404;
                let size = if second { 44 } else { 36 };
                let bytes = self.memory.read(to, size)?.to_vec();
                let word = |i: usize| {
                    let part = bytes.get(i..i + 4).and_then(|b| b.first_chunk());
                    part.map_or(0, |b| u32::from_le_bytes(*b))
                };
                let mut keys = [0; 19];
                keys.copy_from_slice(&bytes[17..36]);
                let mut t = terminal.borrow_mut();
                if matches!(request, 0x5404 | 0x402c_542d) {
                    t.forget_input();
                }
                let by_lines = t.has(LINES);
                t.settings = Settings {
                    input: word(0),
                    output: word(4),
                    control: word(8),
                    local: word(12),
                    line: bytes[16],
                    keys,
                    speeds: match speed_of(word(8)) {
                        Some(speed) if port.is_some() => [speed; 2],
                        _ if second => [word(36), word(40)],
                        _ => t.settings.speeds,
                    },
                };
                match (by_lines, t.has(LINES)) {
                    // What was half written can be read now.
                    (true, false) => {
                        let line = std::mem::take(&mut t.line);
                        t.input.extend(line);
                        t.lines.clear();
                    }
                    (false, true) if !t.input.is_empty() => {
                        let size = t.input.len();
                        t.lines.push_back(size);
                    }
                    _ => {}
                }
                t.changes += 1;
                let way = t.way();
                drop(t);
                self.files.wakes.push(key(terminal));
                if let Some(port) = port {
                    self.set_way(port, way);
                }
                Ok(0)
            }
            // TCSBRK, TCSBRKP, TIOCEXCL, TIOCNXCL
            0x5409 | 0x5425 | 0x540c | 0x540d => Ok(0),
            // TIOCPKT
            0x5420 => {
                let What::Master(terminal) = what else {
                    return Err(Errno::NOTTY);
                };
                terminal.borrow_mut().packets = self.memory.read(to, 4)?.iter().any(|&b| b != 0);
                Ok(0)
            }
            // TCXONC
            0x540a => {
                match to {
                    // What the other end writes never stops.
                    0 | 1 if is_master => {}
                    0 | 1 => terminal.borrow_mut().stopped = to == 0,
                    2 | 3 => {}
                    _ => return Err(Errno::INVAL),
                }
                self.files.wakes.push(key(terminal));
                Ok(0)
            }
            // TCFLSH
            0x540b => {
                if to > 2 {
                    return Err(Errno::INVAL);
                }
                let mut t = terminal.borrow_mut();
                // What one end reads is what the other one has written.
                let (input, output) = (u64::from(is_master), u64::from(!is_master));
                if to != output {
                    t.forget_input();
                }
                if to != input {
                    t.output.clear();
                }
                self.files.wakes.push(key(terminal));
                Ok(0)
            }
            // TIOCSCTTY
            0x540e => {
                let other = self.tree.terminal_of(session);
                if other.is_some_and(|o| Rc::ptr_eq(&o, terminal)) {
                    return Ok(0);
                }
                let mut t = terminal.borrow_mut();
                let taken = t.session != 0 && to != 1;
                if session != processes::current() || taken {
                    return Err(Errno::PERM);
                }
                (t.session, t.group) = (session, group);
                Ok(0)
            }
            // TIOCNOTTY
            0x5422 => {
                let mut t = terminal.borrow_mut();
                if t.session != session {
                    return Err(Errno::NOTTY);
                }
                if session == processes::current() {
                    (t.session, t.group) = (0, 0);
                }
                Ok(0)
            }
            // TIOCGPGRP, TIOCGSID
            0x540f | 0x5429 => {
                let t = terminal.borrow();
                if !is_master && t.session != session {
                    return Err(Errno::NOTTY);
                }
                let value = if request == 0x540f {
                    t.group
                } else {
                    t.session
                };
                self.put(to, &value.to_le_bytes())
            }
            // TIOCSPGRP
            0x5410 => {
                self.in_front(terminal, TERMINAL_OUT)?;
                let bytes = self.memory.read(to, 4)?;
                let new = u32::from_le_bytes(*bytes.first_chunk().ok_or(Errno::FAULT)?);
                let mut t = terminal.borrow_mut();
                if t.session != session {
                    return Err(Errno::NOTTY);
                }
                t.group = new;
                Ok(0)
            }
            // TIOCOUTQ
            0x5411 => {
                let size = terminal.borrow().output.len() as u32;
                self.put(to, &size.to_le_bytes())
            }
            // TIOCGWINSZ, TIOCSWINSZ
            0x5413 => {
                let size = terminal.borrow().size;
                self.put(to, &size.map(u16::to_le_bytes).concat())
            }
            0x5414 => {
                let bytes = self.memory.read(to, 8)?;
                let word = |i: usize| u16::from_le_bytes([bytes[i], bytes[i + 1]]);
                let mut t = terminal.borrow_mut();
                let (columns, rows) = (word(2), word(0));
                if t.resize((columns, rows)) && t.group != 0 {
                    self.files.signals.push((t.group, RESIZED));
                }
                Ok(0)
            }
            // FIONREAD
            0x541b => {
                let t = terminal.borrow();
                let size = if is_master {
                    t.output.len()
                } else {
                    t.next_size()
                };
                self.put(to, &(size as u32).to_le_bytes())
            }
            // TIOCGPTN, TIOCSPTLCK, TIOCGPTLCK
            0x8004_5430 if is_master => {
                let number = terminal.borrow().number;
                self.put(to, &number.to_le_bytes())
            }
            0x4004_5431 if is_master => {
                let locked = self.memory.read(to, 4)?.iter().any(|&b| b != 0);
                terminal.borrow_mut().locked = locked;
                Ok(0)
            }
            0x8004_5439 if is_master => {
                let locked = u32::from(terminal.borrow().locked);
                self.put(to, &locked.to_le_bytes())
            }
            // TIOCGPTPEER
            0x5441 if is_master => {
                let flags = to as u32 & (READ_WRITE | 1 | NO_WAIT | CLOSE_ON_EXEC | 0o400);
                let device = Device::Terminal(terminal.borrow().number);
                let locked = std::mem::take(&mut terminal.borrow_mut().locked);
                let answer = self.files.open_terminal(self.tree, device, flags);
                terminal.borrow_mut().locked = locked;
                answer
            }
            _ => Err(Errno::NOTTY),
        }
    }
}

/// The node of a terminal, for `fstat`.
pub fn node(terminal: &Common<Terminal>) -> Id {
    terminal.borrow().node
}

/// What a group gets when its terminal goes away.
pub const GONE: u32 = HANG_UP;

#[cfg(test)]
mod tests {
    use super::*;

    fn read(t: &mut Terminal) -> Result<String, Errno> {
        let mut buffer = [0; 100];
        let size = t.read(&mut buffer, &mut None)?;
        Ok(String::from_utf8_lossy(&buffer[..size as usize]).into_owned())
    }

    fn shown(t: &mut Terminal) -> String {
        let mut buffer = [0; 100];
        let size = t.watch(&mut buffer).unwrap_or(0);
        String::from_utf8_lossy(&buffer[..size as usize]).into_owned()
    }

    #[test]
    fn a_line_can_be_corrected() {
        let mut t = Terminal {
            masters: 1,
            ..Terminal::default()
        };
        assert!(t.press("holá\x7fa bad\x17y\r".as_bytes()).is_empty());
        assert_eq!(
            shown(&mut t),
            "holá\x08 \x08a bad\x08 \x08\x08 \x08\x08 \x08y\r\n"
        );
        assert_eq!(read(&mut t).unwrap(), "hola y\n");
        assert_eq!(read(&mut t), Err(Errno::WAIT));
        t.press(b"end\x04\x04");
        assert_eq!(read(&mut t).unwrap(), "end");
        assert_eq!(read(&mut t).unwrap(), "");
    }

    #[test]
    fn some_keys_are_signals() {
        let mut t = Terminal {
            masters: 1,
            ..Terminal::default()
        };
        assert_eq!(t.press(b"abc\x03"), [INTERRUPT]);
        assert_eq!(shown(&mut t), "^C");
        t.settings.local = 0;
        assert!(t.press(b"\x03").is_empty());
        assert_eq!(read(&mut t).unwrap(), "\x03");
    }
}
