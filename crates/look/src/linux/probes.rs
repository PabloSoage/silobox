//! The probes: which functions of the kernel to look at, and what of what they are given.
//!
//! They are the ones that the rules of security of the kernel are asked at, as nothing gets to a file or
//! a device without going through them, whichever way a program chooses.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use super::btf::Types;
use super::perf::{Shape, Wanted};

/// How many names of a path the kernel tells, at most.
pub const PARTS: usize = 10;
/// The longest thing that it can be asked for.
const LONGEST: usize = 63;
/// How many words of a command.
pub const WORDS: usize = 24;
/// What the names of the probes of silobox start with.
const GROUP: &str = "sys_";

/// Where `ftrace` is.
fn folder() -> Option<&'static Path> {
    const ALL: [&str; 2] = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"];
    let mut all = ALL.iter().map(Path::new);
    all.find(|at| at.join("kprobe_events").exists())
}

/// The probes, that go away with this.
pub struct Probes {
    at: &'static Path,
    group: String,
    made: Vec<&'static str>,
    /// What cannot be seen in this kernel.
    pub missing: Vec<&'static str>,
}

/// Where things are in the kernel.
struct Writer<'a> {
    types: &'a Types,
}

/// Something in the memory of the kernel: how to get to it, and what it is.
#[derive(Clone)]
struct At {
    text: String,
    of: &'static str,
}

/// So many words of the memory of the program. They cannot be asked for at once.
fn of_program(start: &str, at: &str, count: usize) -> String {
    let one = |i| format!(" {start}{i}=+u{}({at}):x64", i * 8);
    (0..count).map(one).collect()
}

impl Writer<'_> {
    /// The argument with this name, that leads to such a structure.
    fn argument(&self, function: &str, name: &str, of: &'static str) -> Option<At> {
        let text = format!("$arg{}", self.types.argument(function, name)?);
        Some(At { text, of })
    }

    /// What there is in a member.
    fn get(&self, at: &At, path: &str) -> Option<String> {
        let place = self.types.place(at.of, path)?;
        Some(format!("+{place}({})", at.text))
    }

    fn follow(&self, at: &At, path: &str, of: &'static str) -> Option<At> {
        let text = self.get(at, path)?;
        Some(At { text, of })
    }

    /// The names that lead to an entry of a folder, from the last one.
    fn names(&self, start: &str, entry: &At, count: usize) -> Option<String> {
        let mut out = String::new();
        let mut entry = entry.clone();
        for i in 0..count {
            let name = self.get(&entry, "d_name.name")?;
            let name = format!("+0({name}):string");
            if name.len() > LONGEST {
                break;
            }
            out += &format!(" {start}{i}={name}");
            entry = self.follow(&entry, "d_parent", "dentry")?;
        }
        Some(out)
    }

    /// Of which drive it is.
    fn drive(&self, entry: &At) -> Option<String> {
        let whole = self.follow(entry, "d_sb", "super_block")?;
        Some(format!(" drive={}:u32", self.get(&whole, "s_dev")?))
    }

    /// What a file is: its kind, and which device if it is one.
    fn kind(&self, file: &At) -> Option<String> {
        let inode = self.follow(file, "f_inode", "inode")?;
        let (mode, device) = (self.get(&inode, "i_mode")?, self.get(&inode, "i_rdev")?);
        Some(format!(" kind={mode}:u16 device={device}:u32"))
    }

    /// Of a socket of the internet: its port, and the other end.
    fn ends(&self, socket: &At) -> Option<String> {
        let one = |name: &str| self.get(socket, &format!("__sk_common.{name}"));
        Some(format!(
            " family={}:u16 own={}:u16 port={}:u16 to={}:u32 to6={}:x64[2]",
            one("skc_family")?,
            one("skc_num")?,
            one("skc_dport")?,
            one("skc_daddr")?,
            one("skc_v6_daddr")?,
        ))
    }

    /// What opens files by their name, for whoever asks: it has had two names. The one of the system
    /// calls is no good, as compilers put it inside of them.
    fn opener(&self) -> Option<&'static str> {
        let all = ["do_filp_open", "do_file_open"];
        all.into_iter()
            .find(|f| self.types.argument(f, "dfd").is_some())
    }

    /// What to write for a probe: the function and its arguments.
    fn probe(&self, name: &str) -> Option<(String, String)> {
        let arg = |function: &str, name: &str| self.types.argument(function, name);
        let entry = |function: &str, name: &str| self.argument(function, name, "dentry");
        let on = |function: &str, rest: String| Some((format!("p {function}"), rest));
        match name {
            "runs" => {
                let one = self.argument("finalize_exec", "bprm", "linux_binprm")?;
                let (path, stack) = (self.get(&one, "filename")?, self.get(&one, "p")?);
                let mut out = format!(" path=+0({path}):string count=+u0({stack}):u64");
                for i in 0..WORDS {
                    out += &format!(" w{i}=+u0(+u{}({stack})):string", 8 * (i + 1));
                }
                on("finalize_exec", out)
            }
            "opens" => {
                let file = self.argument("security_file_open", "file", "file")?;
                let entry = self.follow(&file, "f_path.dentry", "dentry")?;
                let mount = self.get(&file, "f_path.mnt")?;
                let far =
                    self.types.place("mount", "mnt_id")? - self.types.place("mount", "mnt")?;
                let out = format!(
                    "{}{}{} file={}:u64 mount=+{far}({mount}):s32 mode={}:u32 flags={}:u32",
                    self.names("n", &entry, PARTS)?,
                    self.drive(&entry)?,
                    self.kind(&file)?,
                    file.text,
                    self.get(&file, "f_mode")?,
                    self.get(&file, "f_flags")?,
                );
                on("security_file_open", out)
            }
            // What is asked for, that may not be let or not be there.
            "asks" => {
                let function = self.opener()?;
                let from = arg(function, "dfd")?;
                let path = self.argument(function, "pathname", "filename")?;
                let how = self.argument(function, "op", "open_flags")?;
                let (path, flags) = (self.get(&path, "name")?, self.get(&how, "open_flag")?);
                on(
                    function,
                    format!(" from=$arg{from}:s32 path=+0({path}):string flags={flags}:u32"),
                )
            }
            "asked" => Some((
                format!("r {}", self.opener()?),
                " result=$retval:s64".into(),
            )),
            "fills" | "writes" => {
                let file = self.argument("vfs_write", "file", "file")?;
                let (from, count) = (arg("vfs_write", "buf")?, arg("vfs_write", "count")?);
                let mut out = format!(
                    " file={}:u64 count=$arg{count}:u64{}",
                    file.text,
                    self.kind(&file)?
                );
                if name == "writes" {
                    out += &of_program("data", &format!("$arg{from}"), 64);
                }
                on("vfs_write", out)
            }
            "goes" => {
                let place = self.argument("set_fs_pwd", "path", "path")?;
                let entry = self.follow(&place, "dentry", "dentry")?;
                let mount = self.get(&place, "mnt")?;
                let far =
                    self.types.place("mount", "mnt_id")? - self.types.place("mount", "mnt")?;
                let out = self.names("n", &entry, PARTS)? + &self.drive(&entry)?;
                on("set_fs_pwd", format!("{out} mount=+{far}({mount}):s32"))
            }
            "deletes" => {
                let entry = entry("vfs_unlink", "dentry")?;
                on(
                    "vfs_unlink",
                    self.names("n", &entry, PARTS)? + &self.drive(&entry)?,
                )
            }
            "empties" => {
                let entry = entry("vfs_rmdir", "dentry")?;
                on(
                    "vfs_rmdir",
                    self.names("n", &entry, PARTS)? + &self.drive(&entry)?,
                )
            }
            "cuts" => {
                let entry = entry("do_truncate", "dentry")?;
                let size = arg("do_truncate", "length")?;
                let out = self.names("n", &entry, PARTS)? + &self.drive(&entry)?;
                on("do_truncate", format!("{out} size=$arg{size}:s64"))
            }
            "renames" => {
                let whole = self
                    .argument("vfs_rename", "rd", "renamedata")
                    .and_then(|rd| {
                        let one = |name| self.follow(&rd, name, "dentry");
                        Some((one("old_dentry")?, one("new_dentry")?))
                    });
                let apart = || {
                    let one = |name| entry("vfs_rename", name);
                    Some((one("old_dentry")?, one("new_dentry")?))
                };
                let (from, to) = whole.or_else(apart)?;
                let out = self.names("n", &from, PARTS)? + &self.names("t", &to, PARTS)?;
                on("vfs_rename", out + &self.drive(&from)?)
            }
            "links" => {
                let entry = entry("vfs_link", "new_dentry")?;
                on(
                    "vfs_link",
                    self.names("n", &entry, PARTS)? + &self.drive(&entry)?,
                )
            }
            "points" => {
                let entry = entry("vfs_symlink", "dentry")?;
                let to = arg("vfs_symlink", "oldname")?;
                let out = self.names("n", &entry, PARTS)? + &self.drive(&entry)?;
                on("vfs_symlink", format!("{out} to=+0($arg{to}):string"))
            }
            "changes" => {
                let entry = entry("notify_change", "dentry")?;
                let new = self.argument("notify_change", "attr", "iattr")?;
                let (which, mode) = (self.get(&new, "ia_valid")?, self.get(&new, "ia_mode")?);
                let out = self.names("n", &entry, PARTS)? + &self.drive(&entry)?;
                on(
                    "notify_change",
                    format!("{out} which={which}:u32 new={mode}:u16"),
                )
            }
            "orders" => {
                let file = self.argument("security_file_ioctl", "file", "file")?;
                let code = arg("security_file_ioctl", "cmd")?;
                let with = arg("security_file_ioctl", "arg")?;
                let mut out = format!(
                    " file={}:u64{} code=$arg{code}:u32",
                    file.text,
                    self.kind(&file)?
                );
                out += &of_program("data", &format!("$arg{with}"), 9);
                out += &of_program("in", &format!("+u24($arg{with})"), 2);
                out += &of_program("new", &format!("+u16($arg{with})"), 2);
                on("security_file_ioctl", out)
            }
            "connects" => {
                let socket = self.argument("tcp_connect", "sk", "sock")?;
                on("tcp_connect", self.ends(&socket)?)
            }
            "listens" => {
                let socket = self.argument("inet_csk_listen_start", "sk", "sock")?;
                on("inet_csk_listen_start", self.ends(&socket)?)
            }
            "accepts" => {
                let socket = At {
                    text: "$retval".into(),
                    of: "sock",
                };
                Some(("r inet_csk_accept".into(), self.ends(&socket)?))
            }
            "sends" | "sends6" => {
                let function = if name == "sends" {
                    "udp_sendmsg"
                } else {
                    "udpv6_sendmsg"
                };
                let socket = self.argument(function, "sk", "sock")?;
                let message = self.argument(function, "msg", "msghdr")?;
                let whom = self.get(&message, "msg_name")?;
                on(
                    function,
                    self.ends(&socket)? + &format!(" whom=+0({whom}):x64[4]"),
                )
            }
            "pings" | "pings6" => {
                let function = match name {
                    "pings" => "ping_v4_sendmsg",
                    _ => "ping_v6_sendmsg",
                };
                let socket = self.argument(function, "sk", "sock")?;
                on(function, self.ends(&socket)?)
            }
            "crafts" => on("raw_sendmsg", String::new()),
            "crafts6" => on("rawv6_sendmsg", String::new()),
            "frames" => on("packet_sendmsg", String::new()),
            "sniffs" => on("packet_create", String::new()),
            "speaks" => {
                let whom = arg("unix_stream_connect", "uaddr")?;
                let out = format!(" path=+2($arg{whom}):string hidden=+3($arg{whom}):string");
                on("unix_stream_connect", out)
            }
            "enters" => {
                let whom = self.argument("security_ptrace_access_check", "child", "task_struct")?;
                let how = arg("security_ptrace_access_check", "mode")?;
                let (id, name) = (self.get(&whom, "tgid")?, self.get(&whom, "comm")?);
                on(
                    "security_ptrace_access_check",
                    format!(" whom={id}:u32 name={name}:string how=$arg{how}:u32"),
                )
            }
            "kills" => {
                let whom = self.argument("security_task_kill", "p", "task_struct")?;
                let how = arg("security_task_kill", "sig")?;
                let (id, name) = (self.get(&whom, "tgid")?, self.get(&whom, "comm")?);
                on(
                    "security_task_kill",
                    format!(" whom={id}:u32 name={name}:string how=$arg{how}:u32"),
                )
            }
            "codes" => {
                let what = self.argument("security_file_mprotect", "vma", "vm_area_struct")?;
                let how = arg("security_file_mprotect", "prot")?;
                let one = |name| self.get(&what, name);
                on(
                    "security_file_mprotect",
                    format!(
                        " start={}:u64 end={}:u64 file={}:u64 how=$arg{how}:u32",
                        one("vm_start")?,
                        one("vm_end")?,
                        one("vm_file")?
                    ),
                )
            }
            "makes" => {
                let (file, how) = (
                    arg("security_mmap_file", "file")?,
                    arg("security_mmap_file", "prot")?,
                );
                on(
                    "security_mmap_file",
                    format!(" file=$arg{file}:u64 how=$arg{how}:u32"),
                )
            }
            "loads" => {
                let what = self.argument("do_init_module", "mod", "module")?;
                on(
                    "do_init_module",
                    format!(" name={}:string", self.get(&what, "name")?),
                )
            }
            "programs" => {
                let which = arg("security_bpf", "cmd")?;
                on("security_bpf", format!(" which=$arg{which}:u32"))
            }
            "mounts" => {
                let (what, kind) = (
                    arg("security_sb_mount", "dev_name")?,
                    arg("security_sb_mount", "type")?,
                );
                on(
                    "security_sb_mount",
                    format!(" what=+0($arg{what}):string type=+0($arg{kind}):string"),
                )
            }
            _ => None,
        }
    }
}

/// Each one: its name, which of them matter, whether to know where the program was, and what is not seen
/// without it. Nothing if other kernels do not have it.
const ALL: [(&str, Option<&str>, bool, &str); 35] = [
    ("runs", None, false, "the programs that it runs"),
    ("opens", None, false, "the files that it opens"),
    ("asks", None, false, ""),
    (
        "asked",
        Some("result == -1 || result == -13 || result == -30"),
        false,
        "",
    ),
    // Of those of `stat`, a file. What is little says nothing.
    (
        "fills",
        Some("(kind & 0x8000) && count >= 512"),
        false,
        "how much it writes in each file",
    ),
    ("writes", Some(WRITES), false, "what it writes in devices"),
    ("goes", None, false, ""),
    ("deletes", None, true, "the files that it deletes"),
    ("empties", None, false, "the folders that it deletes"),
    ("cuts", None, false, ""),
    ("renames", None, false, "the files whose name it changes"),
    ("links", None, false, ""),
    ("points", None, false, ""),
    // ATTR_MODE.
    ("changes", Some("which & 1"), false, ""),
    ("orders", Some(ORDERS), true, "the orders for devices"),
    ("connects", None, true, "with whom it connects"),
    ("listens", None, true, ""),
    ("accepts", None, false, "who connects with it"),
    ("sends", None, false, "whom it sends packets to"),
    ("sends6", None, false, ""),
    ("pings", None, false, ""),
    ("pings6", None, false, ""),
    ("crafts", None, true, ""),
    ("crafts6", None, true, ""),
    ("frames", None, true, ""),
    ("sniffs", None, true, ""),
    (
        "speaks",
        None,
        true,
        "with which programs of the computer it talks",
    ),
    ("enters", None, true, "whether it gets into other programs"),
    ("kills", Some("how != 0"), true, ""),
    // PROT_EXEC, of what is in no file.
    ("codes", Some("(how & 4) && file == 0"), true, ""),
    // The same with PROT_WRITE, from the start.
    (
        "makes",
        Some("(how & 4) && (how & 2) && file == 0"),
        true,
        "",
    ),
    ("loads", None, true, "what it puts in the kernel"),
    // BPF_PROG_LOAD.
    ("programs", Some("which == 5"), true, ""),
    ("mounts", None, true, ""),
    (
        "refused",
        Some("ret == -1 || ret == -13 || ret == -30"),
        false,
        "",
    ),
];
/// What is not of terminals (4, 5 and 136 to 143) nor of those like `/dev/null` (1).
const WRITES: &str = "!(kind & 0x8000) && kind & 0x2000 && \
                      device >= 0x200000 && !(device >= 0x400000 && device < 0x600000 && \
                      !(device & 0xc0)) && !(device >= 0x8800000 && device < 0x9000000)";
const ORDERS: &str = "!(kind & 0x8000) && kind & 0x2000 && device >= 0x200000 && \
                      !(device >= 0x400000 && device < 0x600000 && code != 0x5412)";

impl Probes {
    /// Puts them all. Nothing listens to them yet.
    pub fn put() -> Result<(Self, Vec<Wanted>), String> {
        let at = folder().ok_or("this Linux does not have kprobes, that are how to look at it")?;
        let types = Types::read()?;
        let mut it = Self {
            at,
            group: format!("{GROUP}{}", std::process::id()),
            made: Vec::new(),
            missing: Vec::new(),
        };
        it.clean();
        let writer = Writer { types: &types };
        let mut wanted = Vec::new();
        for (name, filter, with_place, what) in ALL {
            let shape = if name == "refused" {
                it.shape("raw_syscalls/sys_exit")
            } else {
                it.one(&writer, name)
            };
            match shape {
                Some(shape) => wanted.push(Wanted {
                    name,
                    shape,
                    filter: filter.map(Into::into),
                    with_place,
                }),
                None if what.is_empty() => {}
                None => it.missing.push(what),
            }
        }
        if it.missing.len() > 5 {
            return Err(format!(
                "this Linux does not let it be seen: {}",
                it.missing.join(", ")
            ));
        }
        Ok((it, wanted))
    }

    fn one(&mut self, writer: &Writer, name: &'static str) -> Option<Shape> {
        let (what, rest) = writer.probe(name)?;
        let (kind, function) = what.split_once(' ')?;
        let line = format!("{kind}:{}/{name} {function}{rest}\n", self.group);
        self.tell(&line).ok()?;
        self.made.push(name);
        self.shape(&format!("{}/{name}", self.group))
    }

    fn shape(&self, name: &str) -> Option<Shape> {
        let path = self.at.join("events").join(name).join("format");
        Shape::read(&fs::read_to_string(path).ok()?)
    }

    fn tell(&self, line: &str) -> io::Result<()> {
        let file = fs::OpenOptions::new()
            .append(true)
            .open(self.at.join("kprobe_events"));
        file?.write_all(line.as_bytes())
    }

    /// Takes away those of one that was killed.
    fn clean(&self) {
        let text = fs::read_to_string(self.at.join("kprobe_events")).unwrap_or_default();
        for line in text.lines() {
            let name = line.split_once(':').map_or("", |l| l.1);
            let name = name.split(' ').next().unwrap_or_default();
            let whose = name.strip_prefix(GROUP).and_then(|n| n.split_once('/'));
            if let Some((id, _)) = whose
                && id.parse::<u32>().is_ok()
                && !PathBuf::from(format!("/proc/{id}")).exists()
            {
                let _ = self.tell(&format!("-:{name}\n"));
            }
        }
    }
}

impl Drop for Probes {
    fn drop(&mut self) {
        for name in &self.made {
            let _ = self.tell(&format!("-:{}/{name}\n", self.group));
        }
    }
}
