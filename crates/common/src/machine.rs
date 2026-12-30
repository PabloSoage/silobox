//! What is said between silobox and the small machine where a container is, if it is asked to have one: a line of JSON for
//! each thing. The input and output of its programs go apart.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::{ProcessInfo, Program};

/// Where the machine goes when it is ready, for the orders and what it tells.
pub const ORDERS: u32 = 1;
/// Where it goes with what the container has changed: the number of the order, and then a pack.
pub const CHANGES: u32 = 2;
/// How the image is called for who mounts it.
pub const IMAGE: &str = "layers";

/// The same for the folders of the computer that the container has. Each one is there by its place in the program.
pub const FOLDERS: &str = "folders";

/// Where the machine goes for the input (0), output (1) or errors (2) of a program.
pub fn port(number: u32, which: u32) -> u32 {
    0x1_0000 + number * 4 + which
}

/// What a machine has to run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Start {
    /// The first program, and what the container has.
    pub program: Program,
    /// Its name.
    pub name: String,
    /// Other names, with their addresses.
    pub hosts: Vec<(String, String)>,
    /// Whether it goes on from what it had changed, that is asked for as an input of the program 0.
    pub goes_on: bool,
    /// Who takes it out of its network, and knows the names.
    pub gate: Ipv4Addr,
}

/// What it is told to do. Programs are told apart by a number that is given here, and the first one has the 1.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Order {
    /// Always the first thing.
    Start(Box<Start>),
    /// Another program in the container.
    Exec(u32, Box<Program>),
    /// To one of them.
    Signal(u32, u32),
    /// To the first one, that may have to be ended.
    Stop(u32),
    /// The columns and rows of its terminal.
    Resize(u32, (u16, u16)),
    /// Stops all of them, or lets them go on.
    Pause(bool),
    /// Other names for the others.
    Hosts(String, Vec<(String, String)>),
    /// Asks for its programs, with the number of the question.
    Processes(u32),
    /// The same for what it has used.
    Usage(u32),
    /// The same for what it has changed, that goes apart.
    Changes(u32),
    /// There is no more to ask, and it can end.
    End,
}

/// What it tells.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum News {
    /// A program is running, or why it is not.
    Started(u32, Result<(), String>),
    /// It has ended with this code, and all its output is out.
    Ended(u32, i32),
    /// An answer.
    Processes(u32, Result<Vec<ProcessInfo>, String>),
    /// The time since it started, that of its processors, both in microseconds, and its memory.
    Usage(u32, u64, u64, u64),
    /// Whether it went well.
    Done(u32, Result<(), String>),
}
