//! The devices of USB of this computer: `silobox usb`.

use silobox_host::usb::{UsbDevice, UsbWay};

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
        other => Err(UsageError(format!("usb {other}: not known; there is ls")).into()),
    }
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
