//! What a debugger asks for, and what it is answered.

use std::io;

use crate::files::Files;
use crate::packets::{Coming, LARGEST, Link, hex, number, pair, unhex};
use crate::target::{self, Event, Target, Way, Why};

/// The signals of Linux that the protocol calls in another way: first as in Linux.
const SIGNALS: [(i32, u8); 17] = [
    (7, 10),
    (10, 30),
    (12, 31),
    (17, 20),
    (18, 19),
    (19, 17),
    (20, 18),
    (23, 16),
    (24, 24),
    (25, 25),
    (26, 26),
    (27, 27),
    (28, 28),
    (29, 23),
    (30, 32),
    (31, 12),
    (32, 77),
];
/// One that the protocol has no name for.
const UNKNOWN: u8 = 143;

fn to_told(signal: i32) -> u8 {
    match signal {
        33..=63 => (signal + 12) as u8,
        64 => 78,
        16 => UNKNOWN,
        _ => {
            let other = SIGNALS.iter().find(|s| s.0 == signal);
            other.map_or(signal as u8, |s| s.1)
        }
    }
}

fn from_told(signal: u8) -> i32 {
    (0..=64).find(|&s| to_told(s) == signal).unwrap_or(0)
}

struct Session {
    link: Link,
    target: Target,
    files: Files,
    /// The thread that is asked about.
    looked: i32,
    /// How it is, if it does not run: what is answered to `?`.
    last: Option<Event>,
    /// What of the program comes out, and what of that could not be told yet.
    output: i32,
    held: Vec<u8>,
    /// What the debugger knows.
    knows_breaks: bool,
    knows_execs: bool,
}

/// What to do after a packet.
enum Then {
    Answer(Vec<u8>),
    /// It runs: the answer is what stops it.
    Runs,
    /// With the last answer, if there is one.
    Leaves(Option<&'static str>),
}

/// Looks at a new program.
pub fn with_new(words: &[String]) -> io::Result<()> {
    let changes = target::changes()?;
    let [output, to] = target::pipe()?;
    let target = Target::start(words, to)?;
    // SAFETY: only the program has the other end from now on.
    unsafe { libc::close(to) };
    talk(target, changes, output)
}

/// Looks at one that runs.
pub fn with_old(process: i32) -> io::Result<()> {
    let changes = target::changes()?;
    talk(Target::attach(process)?, changes, -1)
}

fn talk(target: Target, changes: i32, output: i32) -> io::Result<()> {
    let mut session = Session {
        looked: target.process,
        link: Link::new(),
        target,
        files: Files::default(),
        last: None,
        output,
        held: Vec::new(),
        knows_breaks: false,
        knows_execs: false,
    };
    session.last = session.target.look();
    let done = session.serve(changes);
    if session.target.threads().next().is_some() {
        // Whoever was looking has gone.
        if session.target.is_own {
            session.target.kill();
        } else {
            session.target.leave();
        }
    }
    done
}

impl Session {
    fn serve(&mut self, changes: i32) -> io::Result<()> {
        loop {
            while let Some(coming) = self.link.next()? {
                let packet = match coming {
                    Coming::Interrupt => {
                        if self.last.is_none() {
                            self.target.interrupt();
                            self.stops()?;
                        }
                        continue;
                    }
                    Coming::Packet(packet) => packet,
                };
                if self.last.is_none() {
                    // Nothing else can be asked while it runs.
                    continue;
                }
                match self.answer(&packet) {
                    Then::Answer(answer) => {
                        self.link.send(&answer)?;
                        if packet == b"QStartNoAckMode" {
                            self.link.acknowledges = false;
                        }
                    }
                    Then::Runs => {
                        self.last = None;
                        self.write()?;
                        self.stops()?;
                    }
                    Then::Leaves(answer) => {
                        return answer.map_or(Ok(()), |a| self.link.send(a.as_bytes()));
                    }
                }
            }
            let [asked, writes, changed] = target::wait_for([0, self.output, changes])?;
            if asked && !self.link.fill()? {
                return Ok(());
            }
            if writes {
                let new = target::drain(self.output);
                if new.is_empty() {
                    // Nobody has the other end any more.
                    self.output = -1;
                }
                self.held.extend(new);
                self.write()?;
            }
            if changed {
                target::drain(changes);
                if self.last.is_none() {
                    self.stops()?;
                }
            }
        }
    }

    /// Tells what the program has written, which can only be done while it runs.
    fn write(&mut self) -> io::Result<()> {
        if self.last.is_none() {
            for piece in std::mem::take(&mut self.held).chunks(LARGEST / 2 - 8) {
                self.link.send(format!("O{}", hex(piece)).as_bytes())?;
            }
        }
        Ok(())
    }

    /// If something has stopped the program, tells it.
    fn stops(&mut self) -> io::Result<()> {
        let Some(event) = self.target.look() else {
            return Ok(());
        };
        if self.output >= 0 {
            // What it wrote before.
            self.held.extend(target::drain(self.output));
            self.write()?;
        }
        if let Event::Stopped(thread, _) = event {
            self.looked = thread;
        }
        self.last = Some(event);
        self.link.send(self.tell(event).as_bytes())
    }

    fn tell(&self, event: Event) -> String {
        let (thread, why) = match event {
            Event::Exited(code) => return format!("W{code:02x}"),
            Event::Killed(signal) => return format!("X{:02x}", to_told(signal)),
            Event::Stopped(thread, why) => (thread, why),
        };
        let signal = match why {
            Why::Signal(signal) => to_told(signal),
            _ => 5,
        };
        let more = match why {
            Why::Break if self.knows_breaks => "swbreak:;".to_owned(),
            Why::Watch('1', _) if self.knows_breaks => "hwbreak:;".to_owned(),
            Why::Watch('2', at) => format!("watch:{at:x};"),
            Why::Watch('3', at) => format!("rwatch:{at:x};"),
            Why::Watch('4', at) => format!("awatch:{at:x};"),
            Why::Exec if self.knows_execs => format!("exec:{};", hex(&self.program())),
            _ => String::new(),
        };
        format!("T{signal:02x}thread:{thread:x};{more}")
    }

    /// The path of the program.
    fn program(&self) -> Vec<u8> {
        use std::os::unix::ffi::OsStringExt;
        let link = format!("/proc/{}/exe", self.target.process);
        let path = std::fs::read_link(link).unwrap_or_default();
        path.into_os_string().into_vec()
    }

    /// The thread that a packet names. All of them, or any, is nothing.
    fn thread(text: &str) -> Option<Option<i32>> {
        let text = match text.strip_prefix('p') {
            Some(both) => both.split_once('.').map_or("-1", |(_, thread)| thread),
            None => text,
        };
        match text {
            "-1" | "0" => Some(None),
            _ => Some(Some(number(text)? as i32)),
        }
    }

    fn answer(&mut self, packet: &[u8]) -> Then {
        // Those that are not text have it at the start.
        let text = match packet.iter().position(|&b| b == b':') {
            Some(end) if packet[0] == b'X' => &packet[..end],
            _ => packet,
        };
        let text = String::from_utf8_lossy(text).into_owned();
        let empty = || Then::Answer(Vec::new());
        let good = |done: Option<io::Result<()>>| {
            Then::Answer(match done {
                Some(Ok(())) => b"OK".to_vec(),
                _ => b"E01".to_vec(),
            })
        };
        let with = |answer: Option<String>| {
            Then::Answer(answer.unwrap_or_else(|| "E01".into()).into_bytes())
        };
        let Some(first) = text.chars().next() else {
            return empty();
        };
        let rest = &text[first.len_utf8()..];
        match first {
            '?' => with(self.last.map(|event| self.tell(event))),
            'g' => with(self.registers()),
            'G' => good(self.set_registers(rest)),
            'p' => with(self.register(rest)),
            'P' => good(self.set_register(rest)),
            'm' => with(pair(rest).and_then(|(at, size)| {
                let size = (size as usize).min(LARGEST / 2);
                Some(hex(&self.target.read(at, size).ok()?))
            })),
            'M' => good(self.write_memory(rest)),
            'X' => good(pair(rest).map(|(at, _)| {
                let new = packet.get(text.len() + 1..).unwrap_or_default();
                self.target.write(at, new)
            })),
            'Z' | 'z' => match self.change_stop(first == 'Z', rest) {
                Some(Some(done)) => good(Some(done)),
                Some(None) => empty(),
                None => good(None),
            },
            'H' => {
                if let Some(Some(Some(thread))) = rest.get(1..).map(Self::thread) {
                    if !self.target.has(thread) {
                        return good(None);
                    }
                    self.looked = thread;
                }
                good(Some(Ok(())))
            }
            'T' => {
                let thread = Self::thread(rest).flatten();
                good(thread.filter(|&t| self.target.has(t)).map(|_| Ok(())))
            }
            'c' | 's' => self.go(&format!("{first}:{:x};c", self.looked)),
            'D' => {
                self.target.leave();
                Then::Leaves(Some("OK"))
            }
            'k' => {
                self.target.kill();
                Then::Leaves(None)
            }
            'v' => match rest.split_once([';', ':']) {
                _ if rest == "Cont?" => with(Some("vCont;c;C;s;S".into())),
                Some(("Cont", all)) => self.go(all),
                Some(("Kill", _)) => {
                    self.target.kill();
                    Then::Leaves(Some("OK"))
                }
                Some(("File", what)) => Then::Answer(self.files.serve(what).unwrap_or_default()),
                _ => empty(),
            },
            'q' | 'Q' => Then::Answer(self.query(&text).unwrap_or_default()),
            _ => empty(),
        }
    }

    /// `vCont`: how each thread goes on. For each, the first that is for it counts.
    fn go(&mut self, all: &str) -> Then {
        if matches!(self.last, Some(Event::Exited(_) | Event::Killed(_))) {
            return Then::Answer(b"E01".to_vec());
        }
        let mut ways = Vec::new();
        for one in all.split(';') {
            let (what, thread) = match one.split_once(':') {
                Some((what, thread)) => (what, Self::thread(thread).flatten()),
                None => (one, None),
            };
            let signal = what
                .get(1..)
                .and_then(number)
                .map_or(0, |s| from_told(s as u8));
            let way = match what.chars().next() {
                Some('c' | 'C') => Way::Go(signal),
                Some('s' | 'S') => Way::Step(signal),
                _ => return Then::Answer(b"E01".to_vec()),
            };
            ways.push((thread, way));
        }
        let way = |thread: i32| {
            let mut all = ways.iter();
            all.find(|w| w.0.is_none_or(|t| t == thread))
                .map_or(Way::Stay, |w| w.1)
        };
        match self.target.resume(way) {
            Ok(()) => Then::Runs,
            Err(_) => Then::Answer(b"E01".to_vec()),
        }
    }

    fn registers(&self) -> Option<String> {
        let mut values = self.target.values(self.looked).ok()?;
        let all = self.target.registers.iter();
        let told = all.map(|r| match values.get(r) {
            Some(value) => hex(&value),
            None => "xx".repeat(r.size),
        });
        Some(told.collect())
    }

    fn set_registers(&self, text: &str) -> Option<io::Result<()>> {
        let mut values = self.target.values(self.looked).ok()?;
        let mut rest = text;
        for register in &self.target.registers {
            let Some((new, after)) = rest.split_at_checked(register.size * 2) else {
                break;
            };
            if let Some(new) = unhex(new.as_bytes()) {
                values.put(register, &new);
            }
            rest = after;
        }
        Some(self.target.set_values(self.looked, &mut values))
    }

    fn register(&self, text: &str) -> Option<String> {
        let register = self.target.registers.get(number(text)? as usize)?;
        let mut values = self.target.values(self.looked).ok()?;
        Some(match values.get(register) {
            Some(value) => hex(&value),
            None => "xx".repeat(register.size),
        })
    }

    fn set_register(&self, text: &str) -> Option<io::Result<()>> {
        let (which, new) = text.split_once('=')?;
        let register = self.target.registers.get(number(which)? as usize)?;
        let mut values = self.target.values(self.looked).ok()?;
        values.put(register, &unhex(new.as_bytes())?)?;
        Some(self.target.set_values(self.looked, &mut values))
    }

    fn write_memory(&mut self, text: &str) -> Option<io::Result<()>> {
        let (place, new) = text.split_once(':')?;
        Some(self.target.write(pair(place)?.0, &unhex(new.as_bytes())?))
    }

    /// Adds or removes something to stop at. `Some(None)` if it cannot be done here.
    fn change_stop(&mut self, adds: bool, text: &str) -> Option<Option<io::Result<()>>> {
        let kind = text.chars().next()?;
        let (at, size) = pair(text.get(2..)?.split(';').next()?)?;
        Some(match (kind, adds) {
            ('0', true) => Some(self.target.add_break(at)),
            ('0', false) => Some(self.target.remove_break(at)),
            // The processor cannot tell when it is only read.
            ('1' | '2' | '4', true) => self.target.add_watch(kind, at, size),
            ('1' | '2' | '4', false) => Some(self.target.remove_watch(kind, at, size)),
            _ => None,
        })
    }

    fn query(&mut self, text: &str) -> Option<Vec<u8>> {
        let (what, rest) = text.split_once([':', ';']).unwrap_or((text, ""));
        let answer = match what {
            "qSupported" => {
                self.knows_breaks = rest.contains("swbreak+");
                self.knows_execs = rest.contains("exec-events+");
                format!(
                    "PacketSize={LARGEST:x};QStartNoAckMode+;vContSupported+;swbreak+;hwbreak+;\
                     exec-events+;QPassSignals+;qXfer:features:read+;qXfer:auxv:read+;\
                     qXfer:exec-file:read+;qXfer:siginfo:read+;qXfer:threads:read+"
                )
            }
            "QStartNoAckMode" => "OK".into(),
            "QNonStop" if rest == "0" => "OK".into(),
            "QPassSignals" => {
                let all = rest.split(';').filter_map(number);
                self.target.passes = all.map(|s| from_told(s as u8)).collect();
                "OK".into()
            }
            "qC" => format!("QC{:x}", self.looked),
            "qAttached" => if self.target.is_own { "0" } else { "1" }.into(),
            "qSymbol" => "OK".into(),
            "qfThreadInfo" => {
                let all: Vec<_> = self.target.threads().map(|t| format!("{t:x}")).collect();
                format!("m{}", all.join(","))
            }
            "qsThreadInfo" => "l".into(),
            "qThreadExtraInfo" => return None,
            "qXfer" => return self.transfer(rest),
            _ => return None,
        };
        Some(answer.into_bytes())
    }

    /// Gives a piece of something that is long.
    fn transfer(&self, text: &str) -> Option<Vec<u8>> {
        let mut parts = text.split(':');
        let (what, "read") = (parts.next()?, parts.next()?) else {
            return None;
        };
        let (_which, (at, size)) = (parts.next()?, pair(parts.next()?)?);
        let process = self.target.process;
        let whole = match what {
            "features" => self.target.kind.description().into_bytes(),
            "auxv" => std::fs::read(format!("/proc/{process}/auxv")).ok()?,
            "exec-file" => self.program(),
            "siginfo" => self.target.info(self.looked).ok()?.to_vec(),
            "threads" => {
                let name = |t: i32| {
                    let text = std::fs::read_to_string(format!("/proc/{process}/task/{t}/comm"));
                    let text = text.unwrap_or_default();
                    // Only what needs no care in this language.
                    let is_good = |c: &char| c.is_ascii_alphanumeric() || "-_./: ".contains(*c);
                    text.trim_end().chars().filter(is_good).collect::<String>()
                };
                let all = self.target.threads();
                let all = all.map(|t| format!("<thread id=\"{t:x}\" name=\"{}\"/>", name(t)));
                let all: String = all.collect();
                format!("<?xml version=\"1.0\"?><threads>{all}</threads>").into_bytes()
            }
            _ => return None,
        };
        let left = whole.get(at as usize..).unwrap_or_default();
        let size = (size as usize).min(LARGEST / 2 - 8).min(left.len());
        let mut out = vec![if size < left.len() { b'm' } else { b'l' }];
        out.extend(&left[..size]);
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signals_go_and_come_back() {
        for signal in (1..=15).chain(17..=64) {
            assert_eq!(from_told(to_told(signal)), signal);
        }
        assert_eq!((to_told(10), to_told(17), to_told(11)), (30, 20, 11));
        assert_eq!((to_told(33), to_told(63), to_told(64)), (45, 75, 78));
    }
}
