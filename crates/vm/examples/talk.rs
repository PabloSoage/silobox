//! `talk KERNEL FILES [PROCESSORS [ARGUMENTS]]`: a machine that gives back all that it is told, with `tests/talk.c` as its first
//! program.
#[cfg(all(target_arch = "x86_64", any(target_os = "linux", windows)))]
fn main() -> Result<(), silobox_vm::Error> {
    use std::io::{Read, Write};
    use std::time::Instant;
    let given: Vec<String> = std::env::args().skip(1).collect();
    let sockets = silobox_vm::Sockets::default();
    let plan = silobox_vm::Plan {
        kernel: std::fs::read(&given[0])?,
        first_files: std::fs::read(&given[1])?,
        arguments: given.get(3).cloned().unwrap_or_default(),
        memory: 512 << 20,
        disks: Vec::new(),
        layers: Vec::new(),
        scratch: None,
        folders: Vec::new(),
        network: None,
        sockets: sockets.clone(),
        processors: given.get(2).map_or(Ok(1), |n| n.parse())?,
    };
    sockets.open(1);
    let start = Instant::now();
    let machine = std::thread::spawn(move || silobox_vm::run(plan, std::io::stderr()));
    let mut hello = sockets.accept(1)?;
    let mut said = String::new();
    hello.read_to_string(&mut said)?;
    println!(
        "{said:?} after {:.1} ms",
        start.elapsed().as_secs_f64() * 1e3
    );
    println!(
        "nobody there: {:?}",
        sockets.connect(99).err().map(|e| e.kind())
    );
    let mut socket = sockets.connect(7)?;
    let mut one = [0];
    let start = Instant::now();
    for i in 0..2000 {
        socket.write_all(&[i as u8])?;
        socket.read_exact(&mut one)?;
        assert_eq!(one[0], i as u8);
    }
    println!(
        "there and back: {:.1} us",
        start.elapsed().as_secs_f64() * 1e6 / 2000.0
    );
    drop(socket);
    let all: Vec<u8> = (0..256_usize << 20)
        .map(|i| (i ^ (i >> 11)) as u8)
        .collect();
    // Several at once, each one with all its data.
    for many in [1, 4] {
        let start = Instant::now();
        std::thread::scope(|threads| -> Result<(), silobox_vm::Error> {
            let each: Vec<_> = (0..many)
                .map(|_| {
                    let (socket, all) = (sockets.connect(7)?, &all);
                    Ok(threads.spawn(move || -> std::io::Result<bool> {
                        std::thread::scope(|threads| {
                            threads.spawn(|| {
                                (&socket).write_all(all)?;
                                socket.end_writing();
                                Ok::<_, std::io::Error>(())
                            });
                            let mut back = Vec::with_capacity(all.len());
                            (&socket).read_to_end(&mut back)?;
                            Ok(back == *all)
                        })
                    }))
                })
                .collect::<Result<_, silobox_vm::Error>>()?;
            for one in each {
                println!(
                    "  right: {:?}",
                    one.join().map_err(|_| "a thread was lost")??
                );
            }
            Ok(())
        })?;
        let time = start.elapsed().as_secs_f64();
        println!(
            "{many} at once: {:.0} MB/s each way",
            (many * all.len()) as f64 / 1e6 / time
        );
    }
    drop(sockets.connect(8)?);
    machine.join().map_err(|_| "the machine was lost")??;
    println!("over");
    Ok(())
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "linux", windows))))]
fn main() {}
