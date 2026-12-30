//! `boot KERNEL FILES [PROCESSORS [ARGUMENTS [DISK...]]]`
#[cfg(all(target_arch = "x86_64", any(target_os = "linux", windows)))]
fn main() -> Result<(), silobox_vm::Error> {
    let given: Vec<String> = std::env::args().skip(1).collect();
    let plan = silobox_vm::Plan {
        kernel: std::fs::read(&given[0])?,
        first_files: std::fs::read(&given[1])?,
        arguments: given.get(3).cloned().unwrap_or_default(),
        memory: 512 << 20,
        layers: Vec::new(),
        scratch: None,
        folders: Vec::new(),
        network: None,
        sockets: silobox_vm::Sockets::default(),
        disks: given
            .iter()
            .skip(4)
            .map(|disk| {
                Ok((
                    std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(disk)?,
                    false,
                ))
            })
            .collect::<Result<_, std::io::Error>>()?,
        processors: given.get(2).map_or(Ok(1), |n| n.parse())?,
    };
    let start = std::time::Instant::now();
    silobox_vm::run(plan, std::io::stdout())?;
    eprintln!("all: {:.1} ms", start.elapsed().as_secs_f64() * 1000.0);
    Ok(())
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "linux", windows))))]
fn main() {}
