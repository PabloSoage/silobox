//! The first program of the small machine where a container can be. It mounts the image, that the computer lends, and runs
//! the container with the engine that silobox has for Linux: the orders come from the silobox of outside.

#![cfg(target_os = "linux")]

mod mounts;
mod wire;

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use silobox_common::machine::{CHANGES, News, ORDERS, Order, Start, port};
use silobox_common::{Program, Streams};
use silobox_engine_native as engine;

/// Where what the container changes is.
const CHANGED: &str = "/box/changes";

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.first().is_some_and(|a| a == engine::WORKER) {
        if let Err(why) = engine::worker(&arguments[1..]) {
            eprintln!("silobox: {why}");
            std::process::exit(125);
        }
        return;
    }
    if let Err(why) = live() {
        mounts::complain(&why.to_string());
    }
    mounts::end();
}

type Failure = Box<dyn std::error::Error>;

/// To tell the outside, from any thread.
#[derive(Clone)]
struct Teller(Arc<Mutex<wire::Socket>>);

impl Teller {
    fn tell(&self, news: &News) {
        let mut line = serde_json::to_vec(news).unwrap_or_default();
        line.push(b'\n');
        let mut to = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = to.write_all(&line);
    }
}

/// The numbers that the programs have in here, by those that they have outside.
type Numbers = Arc<Mutex<HashMap<u32, u32>>>;

fn live() -> Result<(), Failure> {
    mounts::first()?;
    let orders = wire::connect(ORDERS)?;
    let teller = Teller(Arc::new(Mutex::new(orders.try_clone()?)));
    let mut orders = BufReader::new(orders);
    let mut line = String::new();
    orders.read_line(&mut line)?;
    let Order::Start(start) = serde_json::from_str(&line)? else {
        return Err("it was not told what to run".into());
    };
    let numbers = Numbers::default();
    let own = (teller.clone(), numbers.clone());
    // Orders come while it runs, and go on after it has ended.
    let runner = std::thread::spawn(move || run(*start, &own.0, &own.1));
    for line in orders.lines() {
        match serde_json::from_str(&line?)? {
            Order::End => break,
            order => follow(order, &teller, &numbers),
        }
    }
    drop(runner);
    Ok(())
}

fn streams(number: u32, program: &Program) -> Result<Streams, String> {
    let open = |which| wire::connect(port(number, which)).map_err(|e| e.to_string());
    Ok(Streams {
        input: Some(Box::new(open(0)?)),
        output: Box::new(open(1)?),
        // With a terminal all is one.
        errors: match program.terminal {
            Some(_) => Box::new(std::io::sink()),
            None => Box::new(open(2)?),
        },
    })
}

fn run(start: Start, teller: &Teller, numbers: &Numbers) {
    let mut program = start.program;
    program.save = Some(CHANGED.into());
    let done = (|| {
        mounts::scratch().map_err(|e| format!("the disk: {e}"))?;
        mounts::image().map_err(|e| format!("the image: {e}"))?;
        if !program.folders.is_empty() {
            mounts::folders().map_err(|e| format!("the folders: {e}"))?;
            for (i, folder) in program.folders.iter_mut().enumerate() {
                folder.path = Path::new(mounts::FOLDERS).join(i.to_string());
            }
        }
        if let Some(own) = program.address {
            mounts::network(own, start.gate).map_err(|e| format!("the network: {e}"))?;
        }
        if start.goes_on {
            let from = wire::connect(port(0, 0)).map_err(|e| e.to_string())?;
            let file = wire::keep(from).map_err(|e| format!("what it had changed: {e}"))?;
            wire::unpack(&file, Path::new(CHANGED))?;
        }
        let fill = |setup: &mut engine::Setup| {
            setup.add_layer(Path::new(mounts::IMAGE))?;
            if start.goes_on {
                setup.add_changes(Path::new(CHANGED))?;
            }
            setup.add_system(&start.name, &start.hosts)
        };
        engine::run(fill, &program, streams(1, &program)?, |started| {
            let mut numbers = numbers.lock().unwrap_or_else(PoisonError::into_inner);
            numbers.insert(1, started.number);
            teller.tell(&News::Started(1, Ok(())));
        })
    })();
    teller.tell(&match done {
        Ok(code) => News::Ended(1, code),
        Err(why) => News::Started(1, Err(why)),
    });
}

/// Does one thing. What takes time does not make the others wait.
fn follow(order: Order, teller: &Teller, numbers: &Numbers) {
    let number_of = |outside: u32| {
        let numbers = numbers.lock().unwrap_or_else(PoisonError::into_inner);
        numbers.get(&outside).copied()
    };
    match order {
        // Only once.
        Order::Start(_) | Order::End => {}
        Order::Signal(number, signal) => {
            if let Some(number) = number_of(number) {
                engine::signal(number, signal);
            }
        }
        Order::Stop(signal) => engine::stop(signal),
        Order::Resize(number, size) => {
            if let Some(number) = number_of(number) {
                engine::resize(number, size);
            }
        }
        Order::Pause(paused) => {
            if let Err(why) = engine::pause(paused) {
                mounts::complain(&why);
            }
        }
        Order::Hosts(name, hosts) => {
            if let Err(why) = engine::set_hosts(&name, &hosts) {
                mounts::complain(&why);
            }
        }
        Order::Processes(question) => {
            teller.tell(&News::Processes(question, engine::processes()));
        }
        Order::Usage(question) => {
            let usage = engine::usage();
            let [up, processor] = [usage.uptime, usage.processor].map(|t| t.as_micros() as u64);
            teller.tell(&News::Usage(question, up, processor, usage.memory));
        }
        Order::Changes(question) => {
            let teller = teller.clone();
            std::thread::spawn(move || {
                let done = send_changes(question).map_err(|e| e.to_string());
                teller.tell(&News::Done(question, done));
            });
        }
        Order::Exec(outside, program) => {
            let (teller, numbers) = (teller.clone(), numbers.clone());
            std::thread::spawn(move || {
                let started = streams(outside, &program).and_then(|s| engine::exec(&program, s));
                let started = match started {
                    Ok(started) => started,
                    Err(why) => return teller.tell(&News::Started(outside, Err(why))),
                };
                let number = started.number;
                let lock = || numbers.lock().unwrap_or_else(PoisonError::into_inner);
                lock().insert(outside, number);
                teller.tell(&News::Started(outside, Ok(())));
                let code = started.wait();
                lock().remove(&outside);
                teller.tell(&News::Ended(outside, code));
            });
        }
    }
}

/// Sends what the container has changed, as one file.
fn send_changes(question: u32) -> Result<(), Failure> {
    let file = Path::new("/box").join(format!("pack-{question}"));
    let packed = wire::pack(Path::new(CHANGED), &file);
    let done = packed.map_err(Failure::from).and_then(|()| {
        let mut to = wire::connect(CHANGES)?;
        to.write_all(&question.to_le_bytes())?;
        std::io::copy(&mut std::fs::File::open(&file)?, &mut to)?;
        // It is all there once the other side says so.
        to.end_writing()?;
        to.read_to_end(&mut Vec::new())?;
        Ok(())
    });
    let _ = std::fs::remove_file(&file);
    done
}
