//! The devices of USB of this computer: `silobox usb`.

use silobox_engine_linux::Extra;
use silobox_host::usb::{UsbDevice, UsbWanted, UsbWay};

use crate::Failure;
use crate::arguments::{Options, UsageError};
use crate::manage::table;
use crate::print_line;

/// What a container can do with a device, in words.
fn how(device: &UsbDevice) -> String {
    let mut all = Vec::new();
    for part in &device.parts {
        let what = match &part.way {
            UsbWay::Whole(file) if !can_open(file) => "nothing without being root".to_owned(),
            UsbWay::Whole(_) => "all".to_owned(),
            UsbWay::Reports(all) if all.iter().any(|r| r.is_free) => "reports".to_owned(),
            UsbWay::Reports(_) => "taken by Windows".to_owned(),
            UsbWay::Serial(port) => format!("serial ({port})"),
            UsbWay::Taken if part.driver.is_empty() => "no driver".to_owned(),
            UsbWay::Taken => format!("taken by {}", part.driver),
        };
        if !all.contains(&what) {
            all.push(what);
        }
    }
    all.join(", ")
}

/// In Linux, whether its file lets this user in. There is a rule of udev for those that do not.
fn can_open(file: &str) -> bool {
    !cfg!(target_os = "linux") || std::fs::File::options().write(true).open(file).is_ok()
}

/// Does what follows `usb`.
pub fn usb(arguments: &[String]) -> Result<(), Failure> {
    let Some((what, rest)) = arguments.split_first() else {
        return list(&[]);
    };
    match what.as_str() {
        "ls" => list(rest),
        "-q" | "--format" => list(arguments),
        "take" | "give" => change(rest, what == "take"),
        other => Err(UsageError(format!(
            "usb {other}: not known; there are ls, take and give"
        ))
        .into()),
    }
}

/// The classes of Windows of the devices that a container asks for. Containers of Windows images
/// get all that there is of a class, and only what is there when they start.
pub fn classes(extra: &Extra) -> Result<Vec<String>, Failure> {
    /// What all the serial ports are.
    const PORTS: &str = "86e0d1e0-8089-11d0-9ce4-08003e301f73";
    let wanted = extra.usb.iter().map(|w| w.parse()).collect();
    let wanted: Vec<UsbWanted> = Result::map_err(wanted, UsageError)?;
    let all = match wanted.is_empty() {
        true => Vec::new(),
        false => silobox_host::usb::list(),
    };
    let mut paths = Vec::new();
    let mut classes = Vec::new();
    for wanted in &wanted {
        let found: Vec<_> = all.iter().filter(|d| wanted.takes(d)).collect();
        if found.is_empty() {
            return Err(format!("no USB device is {wanted} now").into());
        }
        for part in found.iter().flat_map(|d| &d.parts) {
            match &part.way {
                UsbWay::Whole(path) => paths.push(path.as_str()),
                UsbWay::Reports(all) => paths.extend(all.iter().map(|r| r.path.as_str())),
                UsbWay::Serial(_) => classes.push(PORTS.to_owned()),
                UsbWay::Taken => {}
            }
        }
    }
    if !extra.devices.is_empty() {
        classes.push(PORTS.to_owned());
    }
    // Each path ends with the class that it is of.
    let class = |path: &&str| Some(path.rsplit_once('{')?.1.split_once('}')?.0.to_owned());
    classes.extend(paths.iter().filter_map(class));
    classes.sort_unstable();
    classes.dedup();
    if classes.is_empty() && !wanted.is_empty() {
        return Err("no program can use that USB device; see silobox usb".into());
    }
    Ok(classes)
}

/// Takes devices from the drivers of the computer for the containers to have all of them, or gives them
/// back.
#[cfg(any(windows, target_os = "macos"))]
fn change(arguments: &[String], take: bool) -> Result<(), Failure> {
    let options = Options::parse(arguments, &[], &[])?;
    let wanted = options.names(1..=usize::MAX)?.iter().map(|n| n.parse());
    let wanted = wanted.collect::<Result<Vec<UsbWanted>, _>>();
    let wanted = wanted.map_err(UsageError)?;
    let all = silobox_host::usb::list();
    for wanted in wanted {
        if matches!(wanted, UsbWanted::All) {
            // The keyboard would go too.
            return Err(UsageError("say which devices, one by one".into()).into());
        }
        let mut found = all.iter().filter(|d| wanted.takes(d)).peekable();
        if found.peek().is_none() {
            return Err(format!("no USB device is {wanted}").into());
        }
        for device in found {
            let name = format!("{} ({})", device.title(), device.place());
            let done = silobox_host::usb::change(device, take);
            let again = done.map_err(|e| match e.kind() {
                std::io::ErrorKind::PermissionDenied => {
                    format!("{name}: only an administrator can change its driver")
                }
                _ => format!("{name}: {e}"),
            })?;
            print_line(&name);
            if cfg!(target_os = "macos") && take {
                eprintln!("silobox: macOS only lets the containers of `sudo silobox` use {name}");
            }
            if again {
                eprintln!("silobox: the computer has to start again for {name} to change");
            }
        }
    }
    Ok(())
}

#[cfg(not(any(windows, target_os = "macos")))]
fn change(_: &[String], _: bool) -> Result<(), Failure> {
    let why = "here programs take the devices by themselves when they use them";
    Err(UsageError(why.into()).into())
}

fn list(arguments: &[String]) -> Result<(), Failure> {
    let options = Options::parse(arguments, &["-q"], &["--format"])?;
    options.names(0..=0)?;
    let all = silobox_host::usb::list();
    if options.value("--format").is_some_and(|f| f == "json") {
        print_line(&serde_json::to_string(&all)?);
        return Ok(());
    }
    let kind = |d: &UsbDevice| format!("{:04x}:{:04x}", d.vendor(), d.product());
    if options.has("-q") {
        all.iter().for_each(|d| print_line(&kind(d)));
        return Ok(());
    }
    let mut rows = vec![["PLACE", "KIND", "NAME", "SERIAL", "CONTAINERS GET"].map(String::from)];
    rows.extend(all.iter().map(|device| {
        let serial = device.texts[2].clone().unwrap_or_default();
        [
            device.place(),
            kind(device),
            device.title(),
            serial,
            how(device),
        ]
    }));
    print_line(table(&rows).trim_end());
    Ok(())
}
