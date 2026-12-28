//! Tells a profile to people and to other tools.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write;

use crate::{Counter, Profile};

/// How a profile is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Lines for people.
    Text,
    /// The whole of it, to be read again.
    Json,
    /// A line for each stack, and how many times it was seen: what the tools of flame graphs read.
    Folded,
    /// What `perf script` writes.
    Perf,
    /// What Perfetto and the browsers show: what each thread was doing at each moment.
    Chrome,
    /// A picture with the stacks: the wider, the more time.
    Svg,
}

impl Format {
    /// By its name.
    pub fn of(name: &str) -> Option<Self> {
        Some(match name {
            "text" => Self::Text,
            "json" => Self::Json,
            "folded" => Self::Folded,
            "perf" => Self::Perf,
            "chrome" => Self::Chrome,
            "svg" => Self::Svg,
            _ => return None,
        })
    }

    /// The one that the name of a file asks for.
    pub fn for_file(name: &str) -> Option<Self> {
        let end = name.rsplit_once('.')?.1;
        Self::of(if end == "txt" { "text" } else { end })
    }
}

/// Writes it.
pub fn write(profile: &Profile, format: Format) -> Vec<u8> {
    match format {
        Format::Text => summary(profile, usize::MAX).into_bytes(),
        Format::Json => profile.bytes(),
        Format::Folded => folded(profile).into_bytes(),
        Format::Perf => perf(profile).into_bytes(),
        Format::Chrome => chrome(profile),
        Format::Svg => svg(profile).into_bytes(),
    }
}

/// How many samples each function has by itself, and with those that it calls.
fn shares(profile: &Profile) -> HashMap<u32, (u64, u64)> {
    let mut all: HashMap<u32, (u64, u64)> = HashMap::new();
    for &(_, stack, count) in &profile.counts {
        let stack = &profile.stacks[stack as usize];
        if let Some(last) = stack.last() {
            all.entry(*last).or_default().0 += count;
        }
        // Once, though it calls itself.
        for one in stack.iter().collect::<HashSet<_>>() {
            all.entry(*one).or_default().1 += count;
        }
    }
    all
}

fn part(some: u64, all: u64) -> f64 {
    some as f64 * 100.0 / all.max(1) as f64
}

fn seconds(micros: u64) -> f64 {
    micros as f64 / 1e6
}

fn short(name: &str, most: usize) -> String {
    if name.chars().count() <= most {
        return name.into();
    }
    name.chars().take(most - 3).chain("...".chars()).collect()
}

/// Tells in some lines where the time went, with the first `most` functions.
pub fn summary(profile: &Profile, most: usize) -> String {
    let mut out = String::new();
    let all = profile.count();
    let used: u64 = profile.threads.iter().map(|t| t.used).sum();
    let processes: HashSet<u32> = profile.threads.iter().map(|t| t.process).collect();
    let busy = used as f64 / profile.time.max(1) as f64;
    let _ = writeln!(
        out,
        "{:.1} s, {} samples; {} threads of {} processes used {:.2} s of processor: {busy:.1} of {}",
        seconds(profile.time),
        all,
        profile.threads.len(),
        processes.len(),
        seconds(used),
        profile.processors
    );
    if all == 0 {
        let _ = writeln!(out, "nothing was running: it waited all the time");
        return notes(out, profile);
    }
    let outside =
        |f: u32| profile.files[profile.functions[f as usize].1 as usize].starts_with("[silobox");
    let calls = profile.counts.iter().filter(|c| {
        profile.stacks[c.1 as usize]
            .last()
            .is_some_and(|&f| outside(f))
    });
    let calls = part(calls.map(|c| c.2).sum(), all);
    let verdict = if busy < 0.1 {
        "it waits almost all the time: look at what it waits for, and not at the processor"
    } else if calls > 50.0 {
        "most of it goes in system calls: make fewer, or larger ones"
    } else if calls > 20.0 {
        "much of it goes in system calls"
    } else {
        "it calculates"
    };
    let _ = writeln!(out, "{calls:.1} % in system calls: {verdict}");
    counters(&mut out, profile);
    threads(&mut out, profile);

    let mut functions: Vec<_> = shares(profile).into_iter().collect();
    functions.sort_by_key(|&(f, (own, total))| (std::cmp::Reverse((own, total)), f));
    let _ = writeln!(out, "\n   own   total  function");
    for &(function, (own, total)) in functions.iter().take(most) {
        let (name, file) = &profile.functions[function as usize];
        let file = &profile.files[*file as usize];
        let _ = writeln!(
            out,
            "{:5.1} % {:5.1} %  {}  ({})",
            part(own, all),
            part(total, all),
            short(name, 90),
            short(file, 60)
        );
    }
    if functions.len() > most {
        let _ = writeln!(out, "and {} functions more", functions.len() - most);
    }
    notes(out, profile)
}

/// What the processor says of how well it was used, if it could be asked.
fn counters(out: &mut String, profile: &Profile) {
    use Counter::{BranchMisses, Branches, CacheMisses, CacheUses, Cycles, Instructions};
    let of = |a: Counter, b: Counter| {
        let (a, b) = (profile.counter(a)?, profile.counter(b)?);
        (b > 0).then_some(a as f64 / b as f64)
    };
    let mut told = Vec::new();
    let each = of(Instructions, Cycles);
    if let Some(each) = each {
        told.push(format!("{each:.2} instructions per cycle"));
    }
    if let Some(missed) = of(BranchMisses, Branches) {
        told.push(format!("{:.1} % of the jumps not guessed", missed * 100.0));
    }
    let missed = of(CacheMisses, Instructions).map(|m| m * 1000.0);
    if let (Some(missed), Some(part)) = (missed, of(CacheMisses, CacheUses)) {
        told.push(format!(
            "{missed:.1} misses of the cache per 1000 instructions ({:.0} % of its uses)",
            part * 100.0
        ));
    }
    if told.is_empty() {
        return;
    }
    let _ = writeln!(out, "{}", told.join(", "));
    // Rules of thumb: a processor of today can do 4 or more per cycle.
    if each.is_some_and(|e| e < 1.0) {
        if missed.is_some_and(|m| m > 5.0) {
            let _ = writeln!(
                out,
                "it seems to wait for the memory: use less of it, or in order"
            );
        } else if of(BranchMisses, Instructions).is_some_and(|m| m > 0.01) {
            let _ = writeln!(out, "it seems to lose its time in jumps that go either way");
        }
    }
}

/// Whether the threads share the work well, if there are several.
fn threads(out: &mut String, profile: &Profile) {
    const SOME: usize = 8;
    let mut all: Vec<_> = profile.threads.iter().filter(|t| t.used > 0).collect();
    if all.len() < 2 {
        return;
    }
    all.sort_by_key(|t| std::cmp::Reverse(t.used));
    let _ = writeln!(out, "\n  busy  thread");
    for thread in all.iter().take(SOME) {
        let busy = part(thread.used, profile.time);
        let _ = writeln!(
            out,
            "{busy:5.1} %  {}/{} {}",
            thread.process,
            thread.number,
            short(&thread.name, 60)
        );
    }
    if let Some(rest) = all.get(SOME..).filter(|r| !r.is_empty()) {
        let sum: u64 = rest.iter().map(|t| t.used).sum();
        let _ = writeln!(
            out,
            "{:5.1} %  each of {} more",
            part(sum, profile.time) / rest.len() as f64,
            rest.len()
        );
    }
}

fn notes(mut out: String, profile: &Profile) -> String {
    for note in &profile.notes {
        let _ = writeln!(out, "note: {note}");
    }
    out
}

/// Tells what has changed from one to another, with the first `most` functions.
pub fn compare(before: &Profile, after: &Profile, most: usize) -> String {
    let named = |profile: &Profile| {
        let all = profile.count();
        let mut out: BTreeMap<(String, String), f64> = BTreeMap::new();
        for (function, (own, _)) in shares(profile) {
            let (name, file) = &profile.functions[function as usize];
            let file = &profile.files[*file as usize];
            *out.entry((name.clone(), file.clone())).or_default() += part(own, all);
        }
        out
    };
    let (old, mut new) = (named(before), named(after));
    let mut rows: Vec<_> = old
        .into_iter()
        .map(|(key, was)| {
            let is = new.remove(&key).unwrap_or(0.0);
            (key, was, is)
        })
        .collect();
    rows.extend(new.into_iter().map(|(key, is)| (key, 0.0, is)));
    rows.sort_by(|a, b| (b.2 - b.1).abs().total_cmp(&(a.2 - a.1).abs()));
    let used = |p: &Profile| seconds(p.threads.iter().map(|t| t.used).sum());
    let mut out = String::new();
    let _ = writeln!(
        out,
        "time: {:.2} s, now {:.2} s; processor: {:.2} s, now {:.2} s",
        seconds(before.time),
        seconds(after.time),
        used(before),
        used(after)
    );
    let _ = writeln!(out, "\nbefore     now  change  function");
    for ((name, file), was, is) in rows.iter().filter(|r| r.1 != r.2).take(most) {
        let _ = writeln!(
            out,
            "{was:4.1} %  {is:4.1} %  {:+6.1}  {}  ({})",
            is - was,
            short(name, 90),
            short(file, 60)
        );
    }
    out
}

/// Without what tells things apart in a line of a folded stack.
fn single(name: &str) -> String {
    name.replace(';', ":")
}

/// The name of the program of a thread, that goes below its functions.
fn folded(profile: &Profile) -> String {
    let mut all: BTreeMap<String, u64> = BTreeMap::new();
    for &(thread, stack, count) in &profile.counts {
        let mut line = single(&profile.threads[thread as usize].name);
        for &function in &profile.stacks[stack as usize] {
            line.push(';');
            line.push_str(&single(&profile.functions[function as usize].0));
        }
        *all.entry(line).or_default() += count;
    }
    all.iter().fold(String::new(), |mut out, (line, count)| {
        let _ = writeln!(out, "{line} {count}");
        out
    })
}

fn perf(profile: &Profile) -> String {
    let mut out = String::new();
    for &(moment, thread, stack) in &profile.samples {
        let thread = &profile.threads[thread as usize];
        let _ = writeln!(
            out,
            "{} {}/{} {:.6}: {} cpu-clock:",
            short(&thread.name, 40).replace(char::is_whitespace, "_"),
            thread.process,
            thread.number,
            seconds(moment),
            1_000_000 / u64::from(profile.rate.max(1)),
        );
        for &function in profile.stacks[stack as usize].iter().rev() {
            let (name, file) = &profile.functions[function as usize];
            // Those that read this want an address, which only has to tell functions apart.
            let _ = writeln!(
                out,
                "\t{:16x} {name} ({})",
                function + 1,
                profile.files[*file as usize]
            );
        }
        out.push('\n');
    }
    out
}

fn chrome(profile: &Profile) -> Vec<u8> {
    let step = 1_000_000 / u64::from(profile.rate.max(1));
    let mut events = Vec::new();
    let mut by_thread: BTreeMap<u32, Vec<(u64, u32)>> = BTreeMap::new();
    for &(moment, thread, stack) in &profile.samples {
        by_thread.entry(thread).or_default().push((moment, stack));
    }
    for (thread, samples) in by_thread {
        let thread = &profile.threads[thread as usize];
        let (process, number) = (thread.process, thread.number);
        events.push(serde_json::json!({
            "ph": "M", "name": "thread_name", "pid": process, "tid": number, "args": {"name": thread.name}
        }));
        // What it was in, and since when.
        let mut open: Vec<(u32, u64)> = Vec::new();
        let mut last = 0;
        let mut close = |open: &mut Vec<(u32, u64)>, keep: usize, end: u64| {
            for (function, start) in open.drain(keep..).rev() {
                events.push(serde_json::json!({
                    "ph": "X", "name": profile.functions[function as usize].0, "pid": process, "tid": number,
                    "ts": start, "dur": end.saturating_sub(start)
                }));
            }
        };
        for (moment, stack) in samples {
            if moment.saturating_sub(last) > step * 4 {
                close(&mut open, 0, last + step);
            }
            let stack = &profile.stacks[stack as usize];
            let same = open
                .iter()
                .zip(stack)
                .take_while(|(a, b)| a.0 == **b)
                .count();
            close(&mut open, same, moment);
            open.extend(stack[same..].iter().map(|&f| (f, moment)));
            last = moment;
        }
        close(&mut open, 0, last + step);
    }
    serde_json::to_vec(&serde_json::json!({ "traceEvents": events })).unwrap_or_default()
}

/// A function in a stack, with those that it calls.
#[derive(Default)]
struct Node {
    count: u64,
    calls: BTreeMap<String, Node>,
}

const ROW: usize = 18;
const TOP: usize = 24;
const WIDTH: f64 = 1200.0;

/// What makes a box take all the width when it is clicked, and all go back with the first one.
const SCRIPT: &str = r#"
var all=[].slice.call(document.querySelectorAll("g"));
function look(x,w,y){all.forEach(function(g){
var a=+g.dataset.x,b=+g.dataset.w,r=g.children[1],t=g.children[2],s=1200/w,below=+g.dataset.y<=y;
var from=below?0:(a-x)*s,wide=below&&a<=x+.001&&a+b>=x+w-.001?1200:below?0:b*s;
g.style.display=wide<.3||from+wide<=0||from>=1200?"none":"";
r.setAttribute("x",from);r.setAttribute("width",Math.max(wide-.5,.1));
t.setAttribute("x",from+3);var n=Math.floor((wide-6)/6.6),f=g.dataset.n;
t.textContent=n<3?"":f.length>n?f.slice(0,n-2)+"..":f;})}
all.forEach(function(g){g.onclick=function(){look(+g.dataset.x,+g.dataset.w,+g.dataset.y)}});
"#;

fn svg(profile: &Profile) -> String {
    let mut root = Node::default();
    for &(thread, stack, count) in &profile.counts {
        root.count += count;
        let mut here = &mut root;
        let thread = profile.threads[thread as usize].name.clone();
        let stack = &profile.stacks[stack as usize];
        let names = stack
            .iter()
            .map(|&f| profile.functions[f as usize].0.clone());
        for name in std::iter::once(thread).chain(names) {
            here = here.calls.entry(name).or_default();
            here.count += count;
        }
    }
    let mut boxes = Vec::new();
    let mut deepest = 0;
    let mut rest = vec![("all", &root, 0.0, 0)];
    while let Some((name, node, x, depth)) = rest.pop() {
        let width = node.count as f64 * WIDTH / root.count.max(1) as f64;
        // What nobody would see.
        if width < 0.3 {
            continue;
        }
        deepest = deepest.max(depth);
        boxes.push((name, node.count, x, width, depth));
        let mut x = x;
        for (name, call) in &node.calls {
            rest.push((name, call, x, depth + 1));
            x += call.count as f64 * WIDTH / root.count.max(1) as f64;
        }
    }
    let height = TOP + (deepest + 1) * ROW;
    let mut out = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{WIDTH}\" height=\"{height}\" \
         font-family=\"monospace\" font-size=\"11\">\n\
         <rect width=\"100%\" height=\"100%\" fill=\"#fff\"/>\n\
         <text x=\"3\" y=\"15\" fill=\"#222\">{:.1} s, {} samples. Click a box to make it wider, and the first one to go back.</text>\n",
        seconds(profile.time),
        root.count
    );
    for (name, count, x, width, depth) in boxes {
        let y = TOP + depth * ROW;
        // The same function has the same colour in all pictures.
        let hash = name
            .bytes()
            .fold(5381_u32, |h, b| h.wrapping_mul(33) ^ u32::from(b));
        let colour = if name.starts_with("[0x") || name == "[unknown]" {
            format!("hsl(40 8% {}%)", 80 + hash % 8)
        } else if name.starts_with('[') {
            format!("hsl(210 {}% 78%)", 35 + hash % 20)
        } else {
            format!("hsl({} 85% {}%)", 20 + hash % 32, 64 + hash / 32 % 10)
        };
        let letters = ((width - 6.0) / 6.6).max(0.0) as usize;
        let label = if letters < 3 {
            String::new()
        } else {
            cut(name, letters)
        };
        let name = escaped(name);
        let _ = writeln!(
            out,
            "<g data-x=\"{x:.3}\" data-w=\"{width:.3}\" data-y=\"{y}\" data-n=\"{name}\"><title>{name}: {count} samples, {:.1} %</title>\
             <rect x=\"{x:.1}\" y=\"{y}\" width=\"{:.1}\" height=\"{}\" rx=\"1\" fill=\"{colour}\"/>\
             <text x=\"{:.1}\" y=\"{}\" fill=\"#111\" pointer-events=\"none\">{}</text></g>",
            part(count, root.count),
            (width - 0.5).max(0.1),
            ROW - 1,
            x + 3.0,
            y + 13,
            escaped(&label)
        );
    }
    let _ = write!(out, "<script><![CDATA[{SCRIPT}]]></script>\n</svg>\n");
    out
}

fn cut(name: &str, letters: usize) -> String {
    if name.chars().count() <= letters {
        return name.into();
    }
    name.chars().take(letters - 2).chain("..".chars()).collect()
}

fn escaped(name: &str) -> String {
    name.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Thread;

    fn one() -> Profile {
        let thread = |number, used| Thread {
            process: 1,
            number,
            name: "app".into(),
            used,
        };
        Profile {
            rate: 100,
            time: 1_000_000,
            processors: 4,
            files: vec!["app".into(), "[silobox]".into()],
            functions: vec![
                ("main".into(), 0),
                ("a<b>;c".into(), 0),
                ("[system call]".into(), 1),
            ],
            stacks: vec![vec![0, 1], vec![0], vec![0, 1, 1], vec![0, 2]],
            threads: vec![thread(1, 900_000), thread(2, 100_000)],
            counts: vec![(0, 0, 50), (0, 1, 20), (1, 2, 20), (0, 3, 10)],
            samples: vec![(0, 0, 0), (10_000, 0, 0), (20_000, 0, 1), (900_000, 0, 3)],
            counters: vec![
                (Counter::Cycles, 200),
                (Counter::Instructions, 100),
                (Counter::CacheMisses, 1),
                (Counter::CacheUses, 4),
            ],
            notes: vec!["something".into()],
        }
    }

    #[test]
    fn a_summary_adds_up() {
        let text = summary(&one(), 10);
        assert!(
            text.contains("0.50 instructions per cycle, 10.0 misses"),
            "{text}"
        );
        assert!(text.contains("wait for the memory"), "{text}");
        assert!(
            text.contains("100 samples; 2 threads of 1 processes used 1.00 s"),
            "{text}"
        );
        assert!(text.contains(" 70.0 %  70.0 %  a<b>;c  (app)"), "{text}");
        assert!(text.contains(" 20.0 % 100.0 %  main"), "{text}");
        assert!(
            text.contains("10.0 % in system calls: it calculates"),
            "{text}"
        );
        assert!(text.contains(" 90.0 %  1/1 app"), "{text}");
        assert!(text.ends_with("note: something\n"));
        assert!(summary(&one(), 1).contains("and 2 functions more"));
        assert!(summary(&Profile::default(), 5).contains("nothing was running"));
    }

    #[test]
    fn what_other_tools_read() {
        let one = one();
        let text = |format| String::from_utf8(write(&one, format)).unwrap();
        assert!(text(Format::Folded).contains("app;main;a<b>:c 50\n"));
        assert!(text(Format::Perf).contains("app 1/1 0.010000: 10000 cpu-clock:\n"));
        let svg = text(Format::Svg);
        assert!(svg.contains("a&lt;b&gt;;c: 70 samples") && !svg.contains("a<b>"));
        let trace: serde_json::Value =
            serde_json::from_slice(&write(&one, Format::Chrome)).unwrap();
        let events = trace["traceEvents"].as_array().unwrap();
        // The first two samples are the same call, and the last one is another main.
        let mains: Vec<_> = events.iter().filter(|e| e["name"] == "main").collect();
        assert_eq!(mains.len(), 2);
        assert_eq!(mains[0]["dur"], 30_000);
        assert_eq!(Profile::read(text(Format::Json).as_bytes()).unwrap(), one);
    }

    #[test]
    fn what_has_changed() {
        let (old, mut new) = (one(), one());
        new.counts[0].2 = 0;
        let text = compare(&old, &new, 9);
        assert!(text.contains("70.0 %  40.0 %   -30.0  a<b>;c"), "{text}");
        assert_eq!(compare(&old, &old, 9).lines().count(), 3);
    }

    #[test]
    fn formats_by_the_name() {
        assert_eq!(Format::for_file("a.b.svg"), Some(Format::Svg));
        assert_eq!(Format::for_file("a.txt"), Some(Format::Text));
        assert_eq!(Format::for_file("svg"), None);
    }
}
