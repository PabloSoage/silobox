//! Runs programs of Alpine Linux. Needs its root file system: `SILOBOX_ALPINE` tells where the
//! `.tar.gz` is, and without it nothing is checked.

use std::fs::File;
use std::process::{Command, ExitCode};

use silobox_engine_linux::{Program, Setup, Streams, WORKER, pack, run, worker};

/// Each container needs a process of its own: this same one, started again.
fn guest(path: &str, arguments: Vec<String>) -> Result<i32, String> {
    let program = Program {
        arguments,
        environment: vec!["PATH=/bin:/usr/bin:/sbin:/usr/sbin".into()],
        user: std::env::var("SILOBOX_USER").unwrap_or_default(),
        directory: String::new(),
        ports: std::env::var("SILOBOX_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .map(|p| (([127, 0, 0, 1], p).into(), p))
            .into_iter()
            .collect(),
        terminal: std::env::var_os("SILOBOX_TERMINAL").map(|_| (80, 24)),
        save: std::env::var_os("SILOBOX_SAVE").map(Into::into),
        ..Program::default()
    };
    let fill = |tree: &mut Setup| {
        if path.ends_with(".pack") {
            tree.add_layer(path.as_ref())?;
        } else {
            let file = File::open(path).map_err(|e| e.to_string())?;
            tree.add_tar(flate2::read::GzDecoder::new(file))
                .map_err(|e| e.to_string())?;
        }
        // What another one has saved.
        if let Ok(changes) = std::env::var("SILOBOX_CHANGES") {
            tree.add_changes(changes.as_ref())?;
        }
        tree.add_system("silobox", &[])?;
        // To try other programs by hand: a tar with more files.
        if let Ok(more) = std::env::var("SILOBOX_MORE") {
            let file = File::open(more).map_err(|e| e.to_string())?;
            tree.add_tar(file).map_err(|e| e.to_string())?;
        }
        Ok(())
    };
    run(fill, &program, Streams::own(), |_| ())
}

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let first = arguments.next();
    if first.as_deref() == Some(WORKER) {
        let arguments: Vec<_> = arguments.collect();
        if let Err(error) = worker(&arguments) {
            eprintln!("silobox: {error}");
        }
        return ExitCode::FAILURE;
    }
    if first.as_deref() == Some("pack") {
        let paths: Vec<_> = arguments.collect();
        let file = File::open(&paths[0]).expect("the tar");
        let tar = flate2::read::GzDecoder::new(file);
        pack(tar, paths[1].as_ref()).expect("a pack");
        return ExitCode::SUCCESS;
    }
    if first.as_deref() == Some("guest") {
        let path = arguments.next().unwrap_or_default();
        return match guest(&path, arguments.collect()) {
            Ok(code) => ExitCode::from(code as u8),
            Err(error) => {
                eprintln!("silobox: {error}");
                ExitCode::from(125)
            }
        };
    }
    let Ok(alpine) = std::env::var("SILOBOX_ALPINE") else {
        println!("skipped: SILOBOX_ALPINE is not set");
        return ExitCode::SUCCESS;
    };
    let checks: &[(&[&str], i32, &str)] = &[
        (&["/bin/busybox", "uname", "-s"], 0, "Linux\n"),
        (&["/bin/busybox", "false"], 1, ""),
        (&["/bin/cat", "/etc/alpine-release"], 0, "3.22.0\n"),
        (&["/bin/ls", "/media"], 0, "cdrom\nfloppy\nusb\n"),
        (&["/usr/bin/readlink", "/bin/sh"], 0, "/bin/busybox\n"),
        (&["/bin/sh", "-c", "echo $((6*7)); exit 3"], 3, "42\n"),
        (
            &[
                "/bin/sh",
                "-c",
                "cd /tmp; echo one > f; echo two >> f; while read x; do echo \"<$x>\"; done < f; pwd",
            ],
            0,
            "<one>\n<two>\n/tmp\n",
        ),
        (
            &[
                "/bin/sh",
                "-c",
                "i=0; while [ $i -lt 20000 ]; do i=$((i+1)); done; echo $i",
            ],
            0,
            "20000\n",
        ),
        (
            &[
                "/bin/sh",
                "-c",
                "/bin/true; echo $?; ls /nothing 2>/dev/null; echo $?",
            ],
            0,
            "0\n1\n",
        ),
        (
            &[
                "/bin/sh",
                "-c",
                "echo c b a | tr ' ' '\\n' | sort | head -2",
            ],
            0,
            "a\nb\n",
        ),
        (
            &[
                "/bin/sh",
                "-c",
                "x=$(echo $(uname) $(cat /etc/alpine-release)); echo \"[$x]\"",
            ],
            0,
            "[Linux 3.22.0]\n",
        ),
        (
            &["/bin/sh", "-c", "(sleep 0.2; exit 5) & wait $!; echo $?"],
            0,
            "5\n",
        ),
        (
            &["/bin/sh", "-c", "sleep 100 & kill $!; wait $!; echo $?"],
            0,
            "143\n",
        ),
        (
            &[
                "/bin/sh",
                "-c",
                "(while :; do :; done) & kill -9 $!; wait $!; echo $?",
            ],
            0,
            "137\n",
        ),
        (
            &[
                "/bin/sh",
                "-c",
                "trap 'echo got it' USR1; kill -USR1 $$; echo after",
            ],
            0,
            "got it\nafter\n",
        ),
        (
            &["/bin/sh", "-c", "yes | head -1; seq 100000 | wc -l"],
            0,
            "y\n100000\n",
        ),
        (
            &[
                "/bin/sh",
                "-c",
                "printf '#!/bin/sh\\necho script $1\\n' > /tmp/s; chmod +x /tmp/s; /tmp/s one",
            ],
            0,
            "script one\n",
        ),
        (
            &[
                "/bin/sh",
                "-c",
                "for i in $(seq 200); do /bin/true || echo bad; done; echo done",
            ],
            0,
            "done\n",
        ),
        (
            &[
                "/bin/sh",
                "-c",
                "(echo hello | nc -l -p 5000) & sleep 0.3; nc localhost 5000 </dev/null; cat /etc/hostname",
            ],
            0,
            "hello\nsilobox\n",
        ),
        (&["/nothing"], 127, ""),
    ];
    let me = std::env::current_exe().unwrap_or_default();
    let mut failures = 0;
    for (arguments, code, wanted) in checks {
        let output = Command::new(&me)
            .args(["guest", &alpine])
            .args(*arguments)
            .output();
        let good = output.as_ref().is_ok_and(|o| {
            o.status.code() == Some(*code) && String::from_utf8_lossy(&o.stdout) == *wanted
        });
        println!("{} {arguments:?}", if good { "ok  " } else { "FAIL" });
        if !good {
            println!("{output:?}");
            failures += 1;
        }
    }
    ExitCode::from(u8::from(failures > 0))
}
