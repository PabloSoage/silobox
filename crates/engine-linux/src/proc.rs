//! `/proc`: files that tell about the processes and the system.
//!
//! What it has changes all the time, so nothing is there until a program looks. Then the call
//! stops with `REFRESH`, the directory or the file is made as it is at that moment, and the call
//! starts again.

use std::fmt::Write;
use std::rc::Rc;

use crate::calls::clock_time;
use crate::errno::Errno;
use crate::facts::{self, physical_memory, times};
use crate::files::What;
use crate::kernel::{Kernel, Key, Process};
use crate::net::Passed;
use crate::pipe::key;
use crate::processes;
use crate::tree::{Id, Kind, Node, ROOT, Tree, now};
use crate::usage::Spent;

/// What makes a node of the tree live.
#[derive(Debug, Clone)]
pub enum Live {
    /// `/proc`.
    Root,
    /// The directory of a process.
    Process(u32),
    /// Its open files.
    Descriptors(u32),
    /// The same, with their position and flags.
    DescriptorInfos(u32),
    /// Its threads.
    Threads(u32),
    /// One of them.
    Thread,
    /// The spaces of names that it is in.
    Spaces(u32),
    /// A file about a process and one of its threads.
    About(Topic, u32, u32),
    /// A file about the system.
    System(Subject),
    /// A link that does not need its name to be right.
    To(Id),
    /// The same, for what is not in the tree.
    Open(What),
}

/// Files about a process.
#[derive(Debug, Clone, Copy)]
pub enum Topic {
    Arguments,
    Environment,
    Name,
    Stat,
    MemoryStat,
    /// `smaps`, and with `true` only the sums.
    Pages(bool),
    Status,
    Maps,
    Limits,
    Mounts,
    MountInfo,
    Groups,
    Io,
    /// All that it has in memory, as a file.
    Memory,
    /// What it was told when it started.
    Facts,
    /// The position and flags of an open file, whose number is in the place of the thread.
    Descriptor,
}

/// Files about the system.
#[derive(Debug, Clone, Copy)]
pub enum Subject {
    Processors,
    Memory,
    Stat,
    Uptime,
    Load,
    Uuid,
    HostName,
    GroupMemory,
    GroupTime,
    Tcp(bool),
    Udp(bool),
    Unix,
    Interfaces,
    Sockets,
    /// What programs share by number: messages, counters or memory.
    Numbered(u8),
    /// One of the counts of the interface: whether of what comes, and whether in bytes.
    Passed(bool, bool),
}

/// The names in `/proc/PID/ns`.
const SPACES: [&str; 8] = ["ipc", "uts", "pid", "user", "cgroup", "mnt", "net", "time"];
/// Where that of users is.
pub const OF_USERS: usize = 3;
/// Where that of mounts is.
pub const OF_MOUNTS: usize = 5;

/// What a process says about its program.
#[derive(Debug, Clone, Default)]

pub struct Info {
    /// Path of the program.
    pub path: String,
    /// Whether it still is the one of its parent.
    pub is_copy: bool,
    /// Its arguments.
    pub arguments: Vec<String>,
    /// Its environment.
    pub environment: Vec<String>,
    /// What it was told of itself and of the system.
    pub facts: Vec<u8>,
    /// When the process started, in hundredths of a second.
    pub started: u64,
}

impl Info {
    fn name(&self) -> &str {
        let name = self.path.rsplit('/').next().unwrap_or_default();
        let end = (0..=name.len().min(15)).rev();
        let end = end.into_iter().find(|&i| name.is_char_boundary(i));
        &name[..end.unwrap_or(0)]
    }
}

/// Hundredths of a second since the system started.
pub fn ticks() -> u64 {
    let (seconds, nanoseconds) = clock_time(1).unwrap_or_default();
    seconds.cast_unsigned() * 100 + u64::from(nanoseconds) / 10_000_000
}

const ABOUT: &[(&str, Topic, u32)] = &[
    ("cmdline", Topic::Arguments, 0o444),
    ("environ", Topic::Environment, 0o400),
    ("comm", Topic::Name, 0o644),
    ("stat", Topic::Stat, 0o444),
    ("statm", Topic::MemoryStat, 0o444),
    ("status", Topic::Status, 0o444),
    ("maps", Topic::Maps, 0o444),
    ("smaps", Topic::Pages(false), 0o444),
    ("smaps_rollup", Topic::Pages(true), 0o444),
    ("limits", Topic::Limits, 0o444),
    ("mounts", Topic::Mounts, 0o444),
    ("mountinfo", Topic::MountInfo, 0o444),
    ("cgroup", Topic::Groups, 0o444),
    ("io", Topic::Io, 0o400),
    ("mem", Topic::Memory, 0o600),
    ("auxv", Topic::Facts, 0o400),
];

const SYSTEM: &[(&str, Subject)] = &[
    ("cpuinfo", Subject::Processors),
    ("meminfo", Subject::Memory),
    ("stat", Subject::Stat),
    ("uptime", Subject::Uptime),
    ("loadavg", Subject::Load),
    ("net/tcp", Subject::Tcp(false)),
    ("net/tcp6", Subject::Tcp(true)),
    ("net/udp", Subject::Udp(false)),
    ("net/udp6", Subject::Udp(true)),
    ("net/unix", Subject::Unix),
    ("sysvipc/msg", Subject::Numbered(0)),
    ("sysvipc/sem", Subject::Numbered(1)),
    ("sysvipc/shm", Subject::Numbered(2)),
    ("net/dev", Subject::Interfaces),
    ("net/sockstat", Subject::Sockets),
    ("sys/kernel/random/uuid", Subject::Uuid),
    ("sys/kernel/hostname", Subject::HostName),
];

/// Files that always say the same.
const FIXED: &[(&str, &str)] = &[
    ("version", "Linux version 6.6.0 (silobox) #1 SMP silobox\n"),
    ("cmdline", "\n"),
    (
        "filesystems",
        "nodev\tproc\nnodev\ttmpfs\nnodev\tcgroup2\nnodev\toverlay\n\text4\n",
    ),
    ("swaps", "Filename\tType\t\tSize\tUsed\tPriority\n"),
    (
        "devices",
        "Character devices:\n  1 mem\n  5 /dev/tty\n136 pts\n",
    ),
    ("partitions", "major minor  #blocks  name\n\n"),
    ("modules", ""),
    // Java does not believe in the limits of a container without this one.
    (
        "cgroups",
        "#subsys_name\thierarchy\tnum_cgroups\tenabled\n\
         cpuset\t0\t1\t1\ncpu\t0\t1\t1\ncpuacct\t0\t1\t1\nmemory\t0\t1\t1\npids\t0\t1\t1\n",
    ),
    (
        "net/route",
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
         eth0\t00000000\t01001EAC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
         eth0\t00001EAC\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n",
    ),
    (
        "net/if_inet6",
        "00000000000000000000000000000001 01 80 10 80       lo\n",
    ),
    ("sys/kernel/ostype", "Linux\n"),
    ("sys/kernel/osrelease", "6.6.0\n"),
    ("sys/kernel/version", "#1 SMP silobox\n"),
    ("sys/kernel/panic", "0\n"),
    ("keys", ""),
    ("sysrq-trigger", ""),
    ("sys/kernel/pid_max", "4194304\n"),
    ("sys/kernel/threads-max", "4096\n"),
    ("sys/kernel/ngroups_max", "65536\n"),
    ("sys/kernel/cap_last_cap", "40\n"),
    ("sys/kernel/shmmax", "18446744073692774399\n"),
    ("sys/kernel/shmall", "18446744073692774399\n"),
    ("sys/kernel/shmmni", "4096\n"),
    ("sys/kernel/sem", "32000\t1024000000\t500\t32000\n"),
    ("sys/kernel/core_pattern", "core\n"),
    ("sys/kernel/randomize_va_space", "2\n"),
    ("sys/kernel/perf_event_paranoid", "4\n"),
    ("sys/kernel/yama/ptrace_scope", "0\n"),
    (
        "sys/kernel/random/boot_id",
        "6f0c5b1e-5d0f-4b0e-9d3b-73696c6f626f\n",
    ),
    ("sys/kernel/random/entropy_avail", "256\n"),
    ("sys/kernel/tainted", "0\n"),
    ("sys/kernel/domainname", "(none)\n"),
    ("sys/kernel/msgmax", "8192\n"),
    ("sys/kernel/msgmnb", "16384\n"),
    ("sys/kernel/msgmni", "32000\n"),
    ("sys/kernel/sched_rr_timeslice_ms", "100\n"),
    ("sys/kernel/keys/maxkeys", "200\n"),
    ("sys/kernel/keys/maxbytes", "20000\n"),
    ("sys/kernel/keys/root_maxkeys", "1000000\n"),
    ("sys/kernel/keys/root_maxbytes", "25000000\n"),
    ("sys/kernel/keys/gc_delay", "300\n"),
    ("sys/vm/overcommit_memory", "1\n"),
    ("sys/vm/overcommit_ratio", "50\n"),
    ("sys/vm/max_map_count", "1048576\n"),
    ("sys/vm/swappiness", "60\n"),
    ("sys/vm/min_free_kbytes", "67584\n"),
    ("sys/vm/mmap_min_addr", "65536\n"),
    ("sys/vm/nr_hugepages", "0\n"),
    ("sys/fs/file-max", "1048576\n"),
    ("sys/fs/nr_open", "1048576\n"),
    ("sys/fs/pipe-max-size", "1048576\n"),
    ("sys/fs/pipe-user-pages-soft", "16384\n"),
    ("sys/fs/pipe-user-pages-hard", "0\n"),
    ("sys/fs/lease-break-time", "45\n"),
    ("sys/fs/leases-enable", "1\n"),
    ("sys/fs/protected_symlinks", "0\n"),
    ("sys/fs/protected_hardlinks", "0\n"),
    ("sys/fs/aio-max-nr", "65536\n"),
    ("sys/fs/aio-nr", "0\n"),
    ("sys/fs/epoll/max_user_watches", "14626611\n"),
    ("sys/fs/mqueue/msg_max", "10\n"),
    ("sys/fs/mqueue/msgsize_max", "8192\n"),
    ("sys/fs/mqueue/queues_max", "256\n"),
    ("sys/fs/inotify/max_queued_events", "16384\n"),
    ("sys/fs/inotify/max_user_watches", "524288\n"),
    ("sys/fs/inotify/max_user_instances", "1024\n"),
    ("sys/net/core/somaxconn", "4096\n"),
    ("sys/net/core/rmem_max", "212992\n"),
    ("sys/net/core/wmem_max", "212992\n"),
    ("sys/net/ipv4/ip_local_port_range", "32768\t60999\n"),
    ("sys/net/ipv4/ip_unprivileged_port_start", "0\n"),
    ("sys/net/ipv4/ping_group_range", "0\t2147483647\n"),
    ("sys/net/ipv4/tcp_max_syn_backlog", "4096\n"),
    ("sys/net/ipv4/tcp_keepalive_time", "7200\n"),
    ("sys/net/ipv4/tcp_rmem", "4096\t131072\t6291456\n"),
    ("sys/net/ipv4/tcp_wmem", "4096\t16384\t4194304\n"),
    ("sys/net/ipv6/conf/all/disable_ipv6", "0\n"),
];

fn file(live: Live, mode: u32) -> Node {
    Node {
        live: Some(live),
        ..Node::new(Kind::File(Vec::new().into()), mode)
    }
}

fn directory(live: Live) -> Node {
    Node {
        live: Some(live),
        ..Node::new(
            Kind::Directory(std::collections::BTreeMap::new(), ROOT),
            0o555,
        )
    }
}

fn link(target: String, live: Option<Live>) -> Node {
    Node {
        live,
        ..Node::new(Kind::Link(target), 0o777)
    }
}

impl Tree {
    /// Makes what the names of the first spaces lead to, if it is not there.
    pub fn first_spaces(&mut self) {
        while self.spaces.len() < SPACES.len() {
            self.new_space();
        }
    }

    /// Makes what the name of one more leads to.
    pub fn new_space(&mut self) -> Id {
        let node = Node::new(Kind::File(Vec::new().into()), 0o444);
        let id = self.add_unnamed(node);
        self.hold(id);
        self.spaces.push(id);
        id
    }

    /// Makes the name of the space of mounts, in the folder of those of a process, lead to the one that it is in.
    fn refresh_space(&mut self, spaces: Id, space: Id) {
        let first = 4_026_531_835 + OF_MOUNTS;
        let (space, name) = match self.spaces.iter().position(|s| *s == space) {
            Some(at) => (space, 4_026_532_000 + at),
            None => (self.spaces[OF_MOUNTS], first),
        };
        let target = format!("mnt:[{name}]");
        let node = link(target, Some(Live::To(space)));
        let _ = self.add_live(spaces, SPACES[OF_MOUNTS], node);
    }

    /// Adds a file and the directories that it needs.
    pub fn put_at(&mut self, from: Id, path: &str, node: Node) -> Result<Id, Errno> {
        let mut at = from;
        let mut left = path.split('/').peekable();
        while let Some(part) = left.next() {
            if left.peek().is_none() {
                return self.add(at, part, node);
            }
            let found = self.entries(at)?.get(part).copied();
            at = match found {
                Some(id) => id,
                None => self.add(at, part, Node::new(self.directory(at), 0o755))?,
            };
        }
        Err(Errno::INVAL)
    }

    /// Has one of the settings of `/proc/sys` say something else, or be there.
    pub fn put_setting(&mut self, name: &str, value: &str) -> Result<(), Errno> {
        let path = format!("proc/sys/{}", name.replace('.', "/"));
        let text = format!("{value}\n");
        let kind = Kind::File(text.into_bytes().into());
        let mut at = ROOT;
        let mut left = path.split('/').peekable();
        while let Some(part) = left.next() {
            // Nobody has asked for them yet, so what is live is as it was made.
            let found = self.entries_as_they_are(at).and_then(|e| e.get(part));
            at = match found {
                Some(&id) => id,
                None if left.peek().is_none() => {
                    return self.add(at, part, Node::new(kind, 0o444)).map(drop);
                }
                None => self.add(at, part, Node::new(self.directory(at), 0o755))?,
            };
        }
        let node = self.node_mut(at);
        (node.kind, node.live) = (kind, None);
        Ok(())
    }

    /// Adds `/proc`, and the little of `/sys` that programs ask for.
    pub fn add_proc(&mut self) -> Result<(), String> {
        let bad = |e: Errno| format!("/proc cannot be made: {e:?}");
        let mut add = || -> Result<(), Errno> {
            let root = self.put_at(ROOT, "proc", Node::new(self.directory(ROOT), 0o555))?;
            for (path, text) in FIXED {
                let node = Node::new(Kind::File(text.as_bytes().to_vec().into()), 0o444);
                self.put_at(root, path, node)?;
            }
            for &(path, subject) in SYSTEM {
                self.put_at(root, path, file(Live::System(subject), 0o444))?;
            }
            for (path, subject) in [
                ("sys/fs/cgroup/memory.current", Subject::GroupMemory),
                ("sys/fs/cgroup/cpu.stat", Subject::GroupTime),
                (
                    "sys/class/net/eth0/statistics/rx_bytes",
                    Subject::Passed(true, true),
                ),
                (
                    "sys/class/net/eth0/statistics/rx_packets",
                    Subject::Passed(true, false),
                ),
                (
                    "sys/class/net/eth0/statistics/tx_bytes",
                    Subject::Passed(false, true),
                ),
                (
                    "sys/class/net/eth0/statistics/tx_packets",
                    Subject::Passed(false, false),
                ),
            ] {
                self.put_at(ROOT, path, file(Live::System(subject), 0o444))?;
            }
            self.add(root, "mounts", link("self/mounts".into(), None))?;
            self.node_mut(root).live = Some(Live::Root);
            let last = processors() - 1;
            for path in ["online", "possible", "present"] {
                let text = if last == 0 {
                    "0\n".to_owned()
                } else {
                    format!("0-{last}\n")
                };
                let node = Node::new(Kind::File(text.into_bytes().into()), 0o444);
                self.put_at(ROOT, &format!("sys/devices/system/cpu/{path}"), node)?;
            }
            for (path, text) in [
                (
                    "sys/kernel/mm/transparent_hugepage/enabled",
                    "always madvise [never]\n",
                ),
                (
                    "sys/kernel/mm/transparent_hugepage/hpage_pmd_size",
                    "2097152\n",
                ),
                ("sys/class/net/lo/mtu", "65536\n"),
                ("sys/class/net/eth0/mtu", "1500\n"),
                ("sys/class/net/eth0/operstate", "up\n"),
            ] {
                let node = Node::new(Kind::File(text.as_bytes().to_vec().into()), 0o444);
                self.put_at(ROOT, path, node)?;
            }
            Ok(())
        };
        add().map_err(bad)
    }

    /// The path of anything, for people to read.
    pub fn path_of(&self, id: Id) -> String {
        let node = self.node(id);
        if matches!(node.kind, Kind::Directory(..)) {
            return self.path(id);
        }
        let above = self.path(node.above);
        let above = above.trim_end_matches('/');
        let name = self
            .entries_as_they_are(node.above)
            .and_then(|all| all.iter().find(|(_, other)| **other == id));
        match name {
            Some((name, _)) => format!("{above}/{name}"),
            None => format!("{above}/{id} (deleted)"),
        }
    }
}

impl Kernel {
    /// Tries something again after making what it needs of `/proc`.
    pub fn retry<T>(
        &mut self,
        mut f: impl FnMut(&mut Self) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        loop {
            match f(self) {
                Err(Errno::REFRESH) => {}
                other => {
                    if !self.tree.fresh.is_empty() {
                        self.tree.fresh.clear();
                    }
                    return other;
                }
            }
            let Some(id) = self.tree.wanted.take() else {
                return Err(Errno::IO);
            };
            if self.tree.below.contains_key(&id) {
                self.tree.lay_over(id)?;
                continue;
            }
            self.refresh(id);
            self.tree.fresh.push(id);
        }
    }

    /// Makes a directory or a file of `/proc` be as things are now.
    fn refresh(&mut self, id: Id) {
        let Some(live) = self.tree.node(id).live.clone() else {
            return;
        };
        match live {
            Live::Root => self.refresh_root(id),
            Live::Process(number) => self.refresh_process(id, number),
            Live::Spaces(number) => {
                if let Some(process) = self.processes.get(&number) {
                    self.tree.refresh_space(id, process.files.space);
                }
            }
            Live::Descriptors(number) => self.refresh_descriptors(id, number, false),
            Live::DescriptorInfos(number) => self.refresh_descriptors(id, number, true),
            Live::Threads(number) => {
                let threads: Vec<_> = match self.processes.get(&number) {
                    Some(process) => process.threads.keys().copied().collect(),
                    None => Vec::new(),
                };
                let old: Vec<_> = self.tree.live_names(id);
                for name in old {
                    if name.parse().is_ok_and(|n| !threads.contains(&n)) {
                        self.tree.take_live(id, &name);
                    }
                }
                for thread in threads {
                    if self.tree.has_live(id, &thread.to_string()) {
                        continue;
                    }
                    let new = directory(Live::Thread);
                    if let Ok(new) = self.tree.add_live(id, &thread.to_string(), new) {
                        for &(name, topic, mode) in ABOUT {
                            let node = file(Live::About(topic, number, thread), mode);
                            let _ = self.tree.add_live(new, name, node);
                        }
                    }
                }
            }
            Live::About(topic, number, thread) => {
                let text = self
                    .processes
                    .get(&number)
                    .map(|p| self.about(p, topic, number, thread));
                self.tree.set_text(id, text.unwrap_or_default());
            }
            Live::System(subject) => {
                let text = self.system(subject);
                self.tree
                    .set_text(id, silobox_common::encode(&text).into_owned());
            }
            Live::Thread | Live::To(_) | Live::Open(_) => {}
        }
    }

    fn refresh_root(&mut self, id: Id) {
        for name in self.tree.live_names(id) {
            if name
                .parse()
                .is_ok_and(|n: u32| !self.processes.contains_key(&n))
            {
                self.tree.take_live(id, &name);
            }
        }
        let mine = processes::current();
        let thread = processes::thread();
        let links = [
            ("self", mine.to_string()),
            ("thread-self", format!("{mine}/task/{thread}")),
        ];
        for (name, target) in links {
            let _ = self.tree.add_live(id, name, link(target, None));
        }
        for &number in self.processes.keys() {
            let name = number.to_string();
            if self.tree.has_live(id, &name) {
                continue;
            }
            let Ok(new) = self
                .tree
                .add_live(id, &name, directory(Live::Process(number)))
            else {
                return;
            };
            for &(name, topic, mode) in ABOUT {
                let node = file(Live::About(topic, number, number), mode);
                let _ = self.tree.add_live(new, name, node);
            }
            for (name, live) in [
                ("fd", Live::Descriptors(number)),
                ("fdinfo", Live::DescriptorInfos(number)),
                ("task", Live::Threads(number)),
            ] {
                let _ = self.tree.add_live(new, name, directory(live));
            }
            for (name, text) in [
                ("oom_score_adj", "0\n"),
                ("oom_score", "0\n"),
                // What would go to a copy of a program that fails, which is never made.
                ("coredump_filter", "00000033\n"),
                ("loginuid", "4294967295"),
                ("setgroups", "allow\n"),
                ("uid_map", "         0          0 4294967295\n"),
                ("gid_map", "         0          0 4294967295\n"),
            ] {
                let node = Node::new(Kind::File(text.as_bytes().to_vec().into()), 0o644);
                let _ = self.tree.add_live(new, name, node);
            }
            let spaces = self
                .tree
                .add_live(new, "ns", directory(Live::Spaces(number)));
            self.tree.first_spaces();
            for (i, name) in SPACES.iter().enumerate() {
                // They have the number that Linux gives to the first ones, or one near.
                let target = format!("{name}:[{}]", 4_026_531_835 + i);
                let to = self.tree.spaces[i];
                if let Ok(spaces) = spaces {
                    let _ = self
                        .tree
                        .add_live(spaces, name, link(target, Some(Live::To(to))));
                }
            }
            let net = link("../net".into(), None);
            let _ = self.tree.add_live(new, "net", net);
        }
    }

    fn refresh_process(&mut self, id: Id, number: u32) {
        let Some(process) = self.processes.get(&number) else {
            return;
        };
        if process.ended.is_some() {
            return;
        }
        let (current, root) = (process.files.current, process.files.root);
        self.tree.give_live(id, process.user.effective);
        let path = process.info.path.clone();
        let program = self.tree.find(ROOT, &path, true).ok();
        let here = self.tree.path_under(current, root);
        for (name, target, to) in [
            ("exe", path, program),
            ("cwd", here, Some(current)),
            ("root", self.tree.path_under(root, ROOT), Some(root)),
        ] {
            let node = link(target, to.map(Live::To));
            let _ = self.tree.add_live(id, name, node);
        }
    }

    fn refresh_descriptors(&mut self, id: Id, number: u32, infos: bool) {
        for name in self.tree.live_names(id) {
            self.tree.take_live(id, &name);
        }
        let Some(process) = self.processes.get(&number) else {
            return;
        };
        for (number_of_file, what) in process.files.all() {
            let node = if infos {
                let topic = Topic::Descriptor;
                file(Live::About(topic, number, number_of_file as u32), 0o444)
            } else {
                let (target, live) = match what {
                    What::Node(id) | What::Text(id, _) => (self.tree.path_of(id), Live::To(id)),
                    other => (name_of(&other), Live::Open(other)),
                };
                link(target, Some(live))
            };
            let _ = self.tree.add_live(id, &number_of_file.to_string(), node);
        }
    }

    #[allow(clippy::too_many_lines, reason = "one format after another")]
    fn about(&self, process: &Process, topic: Topic, number: u32, thread: u32) -> Vec<u8> {
        let info = &process.info;
        let ended = process.ended.is_some();
        let named = process.threads.get(&thread).and_then(|t| t.name.as_deref());
        let name = named.unwrap_or_else(|| info.name());
        let waits = |t: &crate::kernel::Thread| {
            crate::shared::asleep(t.event).load(std::sync::atomic::Ordering::Relaxed)
        };
        let waits = process.threads.get(&thread).is_none_or(waits);
        let traced = process.threads.get(&thread).and_then(|t| t.traced.as_ref());
        let state = match (ended, waits) {
            (true, _) => 'Z',
            _ if traced.is_some_and(|t| t.stop.is_some()) => 't',
            _ if process.stopped.is_some() => 'T',
            (false, true) => 'S',
            (false, false) => 'R',
        };
        let all = process.memory.size().0;
        // Asking Windows takes time.
        let asks = matches!(
            topic,
            Topic::Stat | Topic::MemoryStat | Topic::Status | Topic::Pages(_)
        );
        let resident = if asks { process.resident() } else { 0 };
        let (terminal, front) = match self.tree.terminal_of(process.session) {
            Some(t) => (136 << 8 | t.borrow().number, i64::from(t.borrow().group())),
            None => (0, -1),
        };
        if matches!(topic, Topic::Facts) {
            return info.facts.clone();
        }
        let mut out = String::new();
        // Writing in a string does not fail.
        let _ = match topic {
            Topic::Arguments | Topic::Environment => {
                let list = if matches!(topic, Topic::Arguments) {
                    &info.arguments
                } else {
                    &info.environment
                };
                for text in list.iter().filter(|_| !ended) {
                    out.push_str(text);
                    out.push('\0');
                }
                Ok(())
            }
            Topic::Name => writeln!(out, "{name}"),
            Topic::Memory | Topic::Facts => Ok(()),
            Topic::Stat => {
                let count = process.threads.len();
                let (parent, group, session) = (process.parent, process.group, process.session);
                let started = info.started;
                let pages = resident >> 12;
                let [user, system] = process.usage.spent().ticks();
                let [user_below, system_below] = process.usage.children.ticks();
                writeln!(
                    out,
                    "{thread} ({name}) {state} {parent} {group} {session} {terminal} {front} 4194304 0 0 0 0 \
                     {user} {system} {user_below} {system_below} 20 0 {count} 0 {started} {all} {pages} 18446744073709551615 1 1 0 0 0 0 0 0 0 \
                     0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0"
                )
            }
            Topic::MemoryStat => {
                let (all, resident) = (all >> 12, resident >> 12);
                writeln!(out, "{all} {resident} 0 0 0 {resident} 0")
            }
            Topic::Status => {
                let user = &process.user;
                let groups: Vec<_> = user.groups.iter().map(u32::to_string).collect();
                let mask = process.threads.get(&thread).map(|t| &t.mask);
                let blocked = mask.map_or(0, |m| m.blocked);
                let rules = process.threads.get(&thread).map(|t| &t.rules);
                let more_rights = rules.is_some_and(|r| r.no_more_rights);
                let (way, filters) = rules.map_or((0, 0), |r| r.kind());
                let (own, shared) = process.signals.waiting(mask);
                let (ignored, caught) = process.signals.sets();
                let state_name = match state {
                    'Z' => "zombie",
                    'T' => "stopped",
                    't' => "tracing stop",
                    'S' => "sleeping",
                    _ => "running",
                };
                let allowed = process.threads.get(&thread).and_then(|t| t.processors);
                let allowed = allowed.unwrap_or(u64::MAX >> (64 - processors().clamp(1, 64)));
                let (rights, permitted, bound) = (user.rights, user.allowed, user.most);
                let (u, g) = (&user.real.0, &user.real.1);
                let (eu, eg) = (&user.effective.0, &user.effective.1);
                let (su, sg) = (&user.saved.0, &user.saved.1);
                writeln!(
                    out,
                    "Name:\t{name}\nUmask:\t{:04o}\nState:\t{state} ({state_name})\n\
                     Tgid:\t{number}\nNgid:\t0\nPid:\t{thread}\nPPid:\t{}\nTracerPid:\t{}\n\
                     Uid:\t{u}\t{eu}\t{su}\t{eu}\nGid:\t{g}\t{eg}\t{sg}\t{eg}\nFDSize:\t64\n\
                     Groups:\t{}\nVmPeak:\t{:8} kB\nVmSize:\t{:8} kB\nVmLck:\t       0 kB\n\
                     VmHWM:\t{:8} kB\nVmRSS:\t{:8} kB\nVmData:\t{:8} kB\nVmStk:\t    8192 kB\n\
                     VmSwap:\t       0 kB\nThreads:\t{}\nSigQ:\t0/4096\n\
                     SigPnd:\t{own:016x}\nShdPnd:\t{shared:016x}\n\
                     SigBlk:\t{blocked:016x}\nSigIgn:\t{ignored:016x}\nSigCgt:\t{caught:016x}\n\
                     CapInh:\t0000000000000000\nCapPrm:\t{permitted:016x}\nCapEff:\t{rights:016x}\n\
                     CapBnd:\t{bound:016x}\nCapAmb:\t0000000000000000\nNoNewPrivs:\t{}\n\
                     Seccomp:\t{}\nSeccomp_filters:\t{}\nCpus_allowed_list:\t{}\nvoluntary_ctxt_switches:\t0\n\
                     nonvoluntary_ctxt_switches:\t0",
                    process.files.mask,
                    process.parent,
                    traced.map_or(0, |t| t.by),
                    groups.join(" "),
                    all >> 10,
                    all >> 10,
                    resident >> 10,
                    resident >> 10,
                    resident >> 10,
                    process.threads.len(),
                    u32::from(more_rights),
                    way,
                    filters,
                    list(allowed),
                )
            }
            Topic::Maps | Topic::Pages(_) => {
                let used = process.memory.size().1.max(1);
                let each = matches!(topic, Topic::Maps | Topic::Pages(false));
                let mut sums = [0; 2];
                for (range, rights, note) in process.memory.regions() {
                    let may = |bit: u32, letter| if rights & bit != 0 { letter } else { '-' };
                    let file = process.memory.files_in(&range).next();
                    let file = file.filter(|(part, f)| {
                        part.start == range.start && self.tree.node(f.id).number == f.number
                    });
                    let (offset, number) =
                        file.as_ref().map_or((0, 0), |f| (f.1.offset, f.1.number));
                    let device = if file.is_some() { "00:01" } else { "00:00" };
                    let line = format!(
                        "{:08x}-{:08x} {}{}{}{} {offset:08x} {device} {number} ",
                        range.start,
                        range.end,
                        may(1, 'r'),
                        may(2, 'w'),
                        may(4, 'x'),
                        if note == "shared" { 's' } else { 'p' }
                    );
                    let place = file.and_then(|f| self.tree.place_of(f.1.id));
                    if !each {
                    } else if let Some((directory, name)) = place {
                        let above = self.tree.path(directory);
                        let above = above.trim_end_matches('/');
                        let _ = writeln!(out, "{line:<73}{above}/{name}");
                    } else if note.starts_with('[') {
                        let _ = writeln!(out, "{line:<73}{note}");
                    } else {
                        let _ = writeln!(out, "{line}");
                    }
                    if matches!(topic, Topic::Pages(_)) {
                        // Windows does not tell how much of each is in memory: a part of the
                        // whole.
                        let size = range.end - range.start;
                        let here = if rights == 0 { 0 } else { size };
                        let part = u128::from(here) * u128::from(resident) / u128::from(used);
                        // At least a page of what it can use, as some look for one of theirs.
                        let least = (here >> 10).min(4);
                        let here = ((part as u64) >> 12 << 2).max(least);
                        // A child has the pages of its parent, until one of them changes them.
                        let is_shared = note == "shared" || process.info.is_copy;
                        if each {
                            pages(&mut out, size >> 10, here, is_shared);
                        }
                        sums[usize::from(is_shared)] += here;
                    }
                }
                #[cfg(windows)]
                if matches!(topic, Topic::Maps) && !process.signals.is_narrow {
                    // It is not of the program, but debuggers look for it here.
                    let clock = crate::vdso::wide().as_ptr_range();
                    let (start, end) = (
                        clock.start as u64,
                        (clock.end as u64).next_multiple_of(4096),
                    );
                    let line = format!("{start:08x}-{end:08x} r-xp 00000000 00:00 0 ");
                    let _ = writeln!(out, "{line:<73}[vdso]");
                }
                if !each {
                    let _ = writeln!(
                        out,
                        "{:08x}-{:08x} ---p 00000000 00:00 0 {:24}[rollup]",
                        0, 0, ""
                    );
                    let [own, shared] = sums;
                    part(&mut out, own, shared);
                }
                Ok(())
            }
            Topic::Limits => {
                let _ = writeln!(
                    out,
                    "Limit                     Soft Limit           Hard Limit           Units     "
                );
                for ((name, unit), limits) in [
                    ("Max cpu time", "seconds"),
                    ("Max file size", "bytes"),
                    ("Max data size", "bytes"),
                    ("Max stack size", "bytes"),
                    ("Max core file size", "bytes"),
                    ("Max resident set", "bytes"),
                    ("Max processes", "processes"),
                    ("Max open files", "files"),
                    ("Max locked memory", "bytes"),
                    ("Max address space", "bytes"),
                    ("Max file locks", "locks"),
                    ("Max pending signals", "signals"),
                    ("Max msgqueue size", "bytes"),
                    ("Max nice priority", ""),
                    ("Max realtime priority", ""),
                    ("Max realtime timeout", "us"),
                ]
                .iter()
                .zip(process.files.limits)
                {
                    let [now, most] = limits.map(|l| match l {
                        u64::MAX => "unlimited".to_owned(),
                        l => l.to_string(),
                    });
                    let _ = writeln!(out, "{name:<26}{now:<21}{most:<21}{unit:<10}");
                }
                Ok(())
            }
            Topic::Mounts => {
                for (kind, at, options) in MOUNTS {
                    let _ = writeln!(out, "{kind} {at} {kind} {options} 0 0");
                }
                for at in &self.tree.empties {
                    let _ = writeln!(out, "tmpfs {at} tmpfs rw,relatime 0 0");
                }
                for (at, writes) in self.tree.folders.all() {
                    let how = if writes { "rw" } else { "ro" };
                    let _ = writeln!(out, "windows {at} ntfs3 {how},relatime 0 0");
                }
                for m in &self.tree.mounted {
                    let _ = writeln!(out, "{} {} {} rw,relatime 0 0", m.what, m.at, m.kind);
                }
                Ok(())
            }
            Topic::MountInfo => {
                for (i, (kind, at, options)) in MOUNTS.iter().enumerate() {
                    let parent = if i == 0 { 1 } else { 100 };
                    let number = 100 + i;
                    let _ = writeln!(
                        out,
                        "{number} {parent} 0:{number} / {at} {options} - {kind} {kind} {options}"
                    );
                }
                for (i, (at, writes)) in self.tree.folders.all().enumerate() {
                    let how = if writes { "rw" } else { "ro" };
                    let number = 200 + i;
                    let _ = writeln!(
                        out,
                        "{number} 100 0:{number} / {at} {how},relatime - ntfs3 windows {how}"
                    );
                }
                for (i, m) in self.tree.mounted.iter().enumerate() {
                    let number = 300 + i;
                    let (what, at, kind) = (&m.what, &m.at, &m.kind);
                    let _ = writeln!(
                        out,
                        "{number} 100 0:{number} / {at} rw,relatime - {kind} {what} rw"
                    );
                }
                Ok(())
            }
            Topic::Groups => writeln!(out, "0::/"),
            Topic::Io => writeln!(
                out,
                "rchar: 0\nwchar: 0\nsyscr: 0\nsyscw: 0\nread_bytes: 0\nwrite_bytes: 0\n\
                 cancelled_write_bytes: 0"
            ),
            Topic::Descriptor => {
                let (offset, flags) = process.files.position(u64::from(thread));
                writeln!(out, "pos:\t{offset}\nflags:\t0{flags:o}\nmnt_id:\t100")
            }
        };
        silobox_common::encode(&out).into_owned()
    }

    fn system(&self, subject: Subject) -> String {
        let mut out = String::new();
        let _ = match subject {
            Subject::GroupMemory => {
                let used = self.processes.values().map(|p| p.memory.size().1);
                writeln!(out, "{}", used.sum::<u64>())
            }
            Subject::GroupTime => {
                let all = self.processes.values().map(|p| &p.usage);
                let all = all.fold(Spent::default(), |sum, u| {
                    sum.and(u.spent()).and(u.children)
                });
                writeln!(
                    out,
                    "usage_usec {}\nuser_usec {}\nsystem_usec {}\n\
                     nr_periods 0\nnr_throttled 0\nthrottled_usec 0",
                    all.all().as_micros(),
                    all.user.as_micros(),
                    all.system.as_micros()
                )
            }
            Subject::Processors => {
                out = facts::describe(processors());
                Ok(())
            }
            Subject::Memory => {
                let (total, free) = physical_memory();
                let (total, free) = (total >> 10, free >> 10);
                writeln!(
                    out,
                    "MemTotal:       {total:8} kB\nMemFree:        {free:8} kB\n\
                     MemAvailable:   {free:8} kB\nBuffers:               0 kB\n\
                     Cached:                0 kB\nSwapCached:            0 kB\n\
                     Active:                0 kB\nInactive:              0 kB\n\
                     SwapTotal:             0 kB\nSwapFree:              0 kB\n\
                     Dirty:                 0 kB\nShmem:                 0 kB\n\
                     Slab:                  0 kB\nCommitLimit:    {total:8} kB\n\
                     Committed_AS:          0 kB\nHugePages_Total:       0\n\
                     HugePages_Free:        0\nHugepagesize:       2048 kB"
                )
            }
            Subject::Stat => {
                let (idle, kernel, user) = times();
                let count = processors() as u64;
                let _ = writeln!(out, "cpu  {user} 0 {kernel} {idle} 0 0 0 0 0 0");
                for i in 0..count {
                    let (u, k, n) = (user / count, kernel / count, idle / count);
                    let _ = writeln!(out, "cpu{i} {u} 0 {k} {n} 0 0 0 0 0 0");
                }
                let started = now().0 - (ticks() / 100).cast_signed();
                let total = self.last;
                writeln!(
                    out,
                    "intr 0\nctxt 0\nbtime {started}\nprocesses {total}\nprocs_running 1\n\
                     procs_blocked 0"
                )
            }
            Subject::Uptime => {
                let up = ticks();
                let idle = times().0;
                writeln!(
                    out,
                    "{}.{:02} {}.{:02}",
                    up / 100,
                    up % 100,
                    idle / 100,
                    idle % 100
                )
            }
            Subject::Load => {
                let count = self.processes.len();
                writeln!(out, "0.00 0.00 0.00 1/{count} {}", self.last)
            }
            Subject::Uuid => {
                let mut b = [0_u8; 16];
                let _ = crate::files::random(&mut b);
                b[6] = b[6] & 15 | 0x40;
                b[8] = b[8] & 0x3f | 0x80;
                for (i, byte) in b.iter().enumerate() {
                    if matches!(i, 4 | 6 | 8 | 10) {
                        out.push('-');
                    }
                    let _ = write!(out, "{byte:02x}");
                }
                writeln!(out)
            }
            Subject::Tcp(six) => {
                out = self.net.table(true, six);
                Ok(())
            }
            Subject::Udp(six) => {
                out = self.net.table(false, six);
                Ok(())
            }
            Subject::HostName => {
                out = format!("{}\n", self.net.name);
                Ok(())
            }
            Subject::Interfaces => {
                let Passed { received, sent } = self.net.passed.get();
                out += "Inter-|   Receive                                                \
                        |  Transmit\n face |bytes    packets errs drop fifo frame compressed \
                        multicast|bytes    packets errs drop fifo colls carrier compressed\n";
                let mut one = |name: &str, r: [u64; 2], s: [u64; 2]| {
                    writeln!(
                        out,
                        "{name:>6}: {:7} {:7}    0    0    0     0          0         0 {:8} {:7}    \
                         0    0    0     0       0          0",
                        r[0], r[1], s[0], s[1]
                    )
                };
                let _ = one("lo", [0; 2], [0; 2]);
                if self.net.alone {
                    Ok(())
                } else {
                    one("eth0", received, sent)
                }
            }
            Subject::Sockets => {
                out = self.net.socket_counts();
                Ok(())
            }
            Subject::Passed(comes, bytes) => {
                let Passed { received, sent } = self.net.passed.get();
                let way = if comes { received } else { sent };
                writeln!(out, "{}", way[usize::from(!bytes)])
            }
            Subject::Numbered(which) => {
                out = match which {
                    0 => self.counters.rows_table(),
                    1 => self.counters.sets_table(),
                    _ => self.segments.table(),
                };
                Ok(())
            }
            Subject::Unix => {
                out = self.net.names_table();
                Ok(())
            }
        };
        out
    }
}

/// What `smaps` tells of one place, in units of 1024 bytes.
fn pages(out: &mut String, size: u64, here: u64, is_shared: bool) {
    let _ = writeln!(
        out,
        "Size:           {size:8} kB\nKernelPageSize:        4 kB\nMMUPageSize:           4 kB"
    );
    let (own, shared) = if is_shared { (0, here) } else { (here, 0) };
    part(out, own, shared);
    let _ = writeln!(out, "THPeligible:           0\nVmFlags: rd mr mw me");
}

/// How much is in memory: of its own, and shared with others.
fn part(out: &mut String, own: u64, shared: u64) {
    let all = own + shared;
    let _ = writeln!(
        out,
        "Rss:            {all:8} kB\nPss:            {all:8} kB\nPss_Dirty:      {all:8} kB\n\
         Shared_Clean:          0 kB\nShared_Dirty:   {shared:8} kB\n\
         Private_Clean:         0 kB\nPrivate_Dirty:  {own:8} kB\n\
         Referenced:     {all:8} kB\nAnonymous:      {own:8} kB\nKSM:                   0 kB\n\
         LazyFree:              0 kB\nAnonHugePages:         0 kB\nShmemPmdMapped:        0 kB\n\
         FilePmdMapped:         0 kB\nShared_Hugetlb:        0 kB\nPrivate_Hugetlb:       0 kB\n\
         Swap:                  0 kB\nSwapPss:               0 kB\nLocked:                0 kB"
    );
}

/// What seems to be mounted: kind, place and options.
const MOUNTS: &[(&str, &str, &str)] = &[
    ("overlay", "/", "rw,relatime"),
    ("proc", "/proc", "rw,nosuid,nodev,noexec,relatime"),
    ("tmpfs", "/dev", "rw,nosuid,mode=755"),
    ("devpts", "/dev/pts", "rw,nosuid,noexec,relatime,mode=620"),
    ("sysfs", "/sys", "ro,nosuid,nodev,noexec,relatime"),
    ("tmpfs", "/dev/shm", "rw,nosuid,nodev,noexec,relatime"),
    (
        "cgroup2",
        "/sys/fs/cgroup",
        "ro,nosuid,nodev,noexec,relatime",
    ),
];

/// The directory where something is, but for the first one.
fn above_of(tree: &Tree, id: Id) -> Option<Id> {
    let above = match tree.node(id).kind {
        Kind::Directory(..) => tree.parent(id),
        _ => tree.node(id).above,
    };
    (above != id).then_some(above)
}

/// The number of what something is mounted in, as `mountinfo` has it, and whether it is mounted there.
pub fn top(tree: &Tree, id: Id) -> (u64, bool) {
    if let folder @ 1.. = tree.mount_of(id) {
        let above = above_of(tree, id).is_some_and(|a| tree.mount_of(a) == folder);
        return (199 + u64::from(folder), !above);
    }
    // They are at most three directories down.
    let (mut at, mut above) = ([ROOT; 4], Some(id));
    for i in 0.. {
        let Some(id) = above.filter(|&id| id != ROOT) else {
            break;
        };
        at[i % 4] = id;
        above = above_of(tree, id);
    }
    for (i, (_, path, _)) in MOUNTS.iter().enumerate().skip(1).rev() {
        if let Ok(found) = tree.find(ROOT, path, false)
            && at.contains(&found)
        {
            return (100 + i as u64, found == id);
        }
    }
    (100, id == tree.root)
}

/// Whether something seems to be mounted at a path.
pub fn is_mounted(at: &str) -> bool {
    MOUNTS.iter().any(|m| m.1 == at)
}

/// The number of a pipe or of a socket, which no other has at the same time.
pub fn number(of: Key) -> usize {
    match of {
        Key::Pipe(address) => address >> 4 & 0xffff_ffff,
        _ => 0,
    }
}

fn name_of(what: &What) -> String {
    match what {
        What::Reader(pipe) | What::Writer(pipe) | What::Both(pipe) => {
            format!("pipe:[{}]", number(key(pipe)))
        }
        What::Socket(socket) => format!("socket:[{}]", number(key(socket))),
        What::Terminal(terminal) => format!("/dev/pts/{}", terminal.borrow().number),
        What::Master(_) => "/dev/ptmx".into(),
        What::Counter(_) => "anon_inode:[eventfd]".into(),
        What::Timer(_) => "anon_inode:[timerfd]".into(),
        What::Signals(_) => "anon_inode:[signalfd]".into(),
        What::List(_) => "anon_inode:[eventpoll]".into(),
        What::Notifier(_) => "anon_inode:inotify".into(),
        What::Queue(_) => "/dev/mqueue".into(),
        What::Process(_) => "anon_inode:[pidfd]".into(),
        What::Memory(process) => format!("/proc/{process}/mem"),
        What::Usb(_) => "/dev/bus/usb".into(),
        What::Reports(_) => "/dev/hidraw".into(),
        What::Lent(_) => "anon_inode:dxgresource".into(),
        What::Node(_) | What::Text(..) => String::new(),
    }
}

/// How many processors there are.
pub fn processors() -> usize {
    // Linux would take the limit of the container from it.
    #[cfg(target_os = "linux")]
    return crate::facts::processors();
    #[cfg(not(target_os = "linux"))]
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

/// The text of a live file.
pub type Text = Rc<Vec<u8>>;

/// The numbers of the bits that are set, as Linux writes them: `0-3,8`.
fn list(bits: u64) -> String {
    let has = |n: u32| n < 64 && bits >> n & 1 != 0;
    let mut out = Vec::new();
    for first in (0..64).filter(|&n| has(n) && (n == 0 || !has(n - 1))) {
        let last = (first..64).find(|&n| !has(n + 1)).unwrap_or(first);
        out.push(match last == first {
            true => first.to_string(),
            false => format!("{first}-{last}"),
        });
    }
    out.join(",")
}
