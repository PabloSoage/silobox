//! `container KERNEL FIRST LAYER... -- PROGRAM ARGUMENT...`
#[cfg(all(target_arch = "x86_64", any(target_os = "linux", windows)))]
fn main() -> Result<(), silobox_vm::Error> {
    use silobox_common::{Program, Streams};
    use silobox_vm::container::{Files, run};
    let given: Vec<String> = std::env::args().skip(1).collect();
    let middle = given.iter().position(|a| a == "--").ok_or("no program")?;
    let files = Files {
        kernel: std::fs::read(&given[0])?,
        first: std::fs::read(&given[1])?,
        layers: given[2..middle].iter().map(Into::into).collect(),
        changes: None,
        name: "box",
        scratch: std::env::temp_dir(),
        hosts: &[],
        names: vec![
            std::env::var("NAMES")
                .unwrap_or("1.1.1.1:53".into())
                .parse()?,
        ],
    };
    let mut program = Program {
        arguments: given[middle + 1..].to_vec(),
        environment: vec!["PATH=/usr/sbin:/usr/bin:/sbin:/bin".into()],
        ports: std::env::var("PORT")
            .iter()
            .filter_map(|p| p.parse().ok())
            .map(|p| (([127, 0, 0, 1], p).into(), p))
            .collect(),
        ..Program::default()
    };
    // `V=PATH:TARGET[:ro]`, and `ALONE` if nobody else uses it.
    for one in std::env::var("V").iter().flat_map(|v| v.split(',')) {
        let (one, read_only) = one.strip_suffix(":ro").map_or((one, false), |o| (o, true));
        let (path, target) = one.rsplit_once(':').ok_or("no target")?;
        program.folders.push(silobox_common::Folder {
            path: path.into(),
            target: target.into(),
            read_only,
            fill: false,
            alone: std::env::var_os("ALONE").is_some(),
        });
    }
    let count = std::env::var("PROCESSORS")
        .ok()
        .and_then(|n| n.parse().ok());
    program.packets.clone_from(&program.ports);
    program.extra.processors = (0..count.unwrap_or(1)).collect();
    let start = std::time::Instant::now();
    let code = run(files, &program, Streams::own(), |_| {
        eprintln!("started: {:.1} ms", start.elapsed().as_secs_f64() * 1e3);
    })?;
    eprintln!(
        "ended with {code}: {:.1} ms",
        start.elapsed().as_secs_f64() * 1e3
    );
    std::process::exit(code);
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "linux", windows))))]
fn main() {}
