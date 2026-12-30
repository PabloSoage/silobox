//! Folders of other computers, and those in memory, put in a folder of this one.

#[cfg(unix)]
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

/// What has to be put in a folder, as `mount` takes it.
#[derive(Debug, Clone, Copy)]
pub struct Mount<'a> {
    /// As `nfs`, `cifs` or `tmpfs`.
    pub kind: &'a str,
    /// Separated by commas.
    pub options: &'a str,
    /// The folder of the other computer.
    pub device: &'a str,
}

/// The value of an option.
fn value<'a>(options: &'a str, name: &str) -> Option<&'a str> {
    let mut pairs = options.split(',').filter_map(|o| o.split_once('='));
    pairs.find(|(n, _)| *n == name).map(|(_, v)| v)
}

#[cfg(any(unix, test))]
/// The options without some of them.
fn without(options: &str, names: &[&str]) -> String {
    let is_other = |o: &&str| !names.contains(&o.split('=').next().unwrap_or_default());
    let left = options.split(',').filter(|o| !o.is_empty());
    left.filter(is_other).collect::<Vec<_>>().join(",")
}

/// Whether `kind` is a folder that Windows computers, or those that do as they, share.
fn is_shared(kind: &str) -> bool {
    matches!(kind, "cifs" | "smb3" | "smbfs")
}

impl Mount<'_> {
    #[cfg(any(unix, test))]
    /// The folder of the other computer, with its name before it, which can come as `addr`.
    fn whole(&self) -> String {
        match (self.device.strip_prefix(':'), value(self.options, "addr")) {
            (Some(folder), Some(at)) if at.contains(':') => format!("[{at}]:{folder}"),
            (Some(folder), Some(at)) => format!("{at}:{folder}"),
            _ => self.device.into(),
        }
    }

    /// Where Windows has it, which needs no folder for it.
    pub fn place(&self) -> Option<PathBuf> {
        if cfg!(not(windows)) || !is_shared(self.kind) {
            return None;
        }
        Some(self.device.replace('/', r"\").into())
    }
}

/// Whether an option only says how it is mounted, and not something else to do.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn is_harmless(option: &str) -> bool {
    let name = option.split('=').next().unwrap_or_default();
    let is_other = [
        "bind",
        "rbind",
        "move",
        "remount",
        "loop",
        "helper",
        "uhelper",
        "users",
        "user",
        "owner",
        "group",
        "credentials",
        "cred",
    ];
    // `user` alone is another thing than `user=NAME`.
    let is_named = name == "user" && option.contains('=');
    is_named || !is_other.contains(&name) && !name.to_ascii_lowercase().starts_with("x-")
}

/// Runs a program of the system, and tells what it says if it fails.
#[cfg(unix)]
fn run(program: &str, arguments: &[&OsStr], secret: Option<&str>) -> io::Result<()> {
    let mut command = std::process::Command::new(program);
    // What it says is looked at.
    command.args(arguments).env("LC_ALL", "C");
    command.stdin(std::process::Stdio::null());
    if let Some(secret) = secret {
        // Not in its arguments, which all the users see.
        command.env("PASSWD", secret);
    }
    let failed = |why: String| Err(io::Error::other(why));
    match command.output() {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => failed(String::from_utf8_lossy(&out.stderr).trim().into()),
        Err(e) => failed(format!("{program}: {e}")),
    }
}

/// Whether something is mounted in that folder.
#[cfg(unix)]
pub fn is_mounted(folder: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let of = |path: &Path| path.symlink_metadata().map(|m| m.dev());
    let above = folder.parent().map(of);
    match (of(folder), above) {
        (Ok(own), Some(Ok(above))) => own != above,
        // One of a computer that does not answer.
        (Err(e), _) => e.kind() != io::ErrorKind::NotFound,
        _ => false,
    }
}

/// Whether something is mounted in that folder. Here nothing is.
#[cfg(windows)]
pub fn is_mounted(_: &Path) -> bool {
    false
}

/// Puts it in a folder, which is there.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn mount(what: Mount, folder: &Path) -> io::Result<()> {
    if !crate::is_root() {
        let why = "only root can do it: mount it in this computer, and give its folder";
        return Err(io::Error::other(why));
    }
    // Others would give the container what is of this computer, or start programs of it.
    if !is_shared(what.kind) && !matches!(what.kind, "tmpfs" | "nfs" | "nfs4") {
        let why = "silobox does not mount that: mount it in this computer, and give its folder";
        return Err(io::Error::other(why));
    }
    if let Some(bad) = what.options.split(',').find(|o| !is_harmless(o)) {
        return Err(io::Error::other(format!("a volume has no option {bad}")));
    }
    let whole = what.whole();
    let secret = value(what.options, "password").or(value(what.options, "pass"));
    let secret = secret.filter(|_| is_shared(what.kind));
    let options = match secret {
        Some(_) => without(what.options, &["password", "pass"]),
        None => what.options.into(),
    };
    // The last ones are those that count.
    let options = format!("{options},nosuid,nodev");
    let options = options.trim_start_matches(',');
    let mut arguments = vec!["-t".as_ref(), what.kind.as_ref()];
    arguments.extend::<[&OsStr; 2]>(["-o".as_ref(), options.as_ref()]);
    arguments.extend::<[&OsStr; 3]>(["--".as_ref(), whole.as_ref(), folder.as_ref()]);
    run("mount", &arguments, secret).map_err(|e| {
        let helper = match what.kind {
            "nfs" | "nfs4" => " (it needs nfs-common, or nfs-utils)",
            kind if is_shared(kind) => " (it needs cifs-utils)",
            _ => "",
        };
        let is_missing = !["/sbin", "/usr/sbin"]
            .iter()
            .any(|at| Path::new(at).join(format!("mount.{}", what.kind)).exists());
        io::Error::other(format!("{e}{}", if is_missing { helper } else { "" }))
    })
}

/// Puts it in a folder, which is there.
#[cfg(target_os = "macos")]
pub fn mount(what: Mount, folder: &Path) -> io::Result<()> {
    let failed = |why: &str| Err(io::Error::other(why));
    let whole = what.whole();
    // What Linux calls so has no other name here.
    let options = without(
        what.options,
        &["addr", "username", "user", "password", "pass", "vers"],
    );
    let (program, whole) = match what.kind {
        "nfs" | "nfs4" => ("/sbin/mount_nfs", whole),
        kind if is_shared(kind) => {
            if value(what.options, "password").is_some() || value(what.options, "pass").is_some() {
                // The program for it would show it to all the users.
                return failed(
                    "macOS takes no password here: connect to it with the Finder, and give its folder",
                );
            }
            let user = value(what.options, "username").or(value(what.options, "user"));
            let rest = whole.trim_start_matches('/');
            (
                "/sbin/mount_smbfs",
                format!("//{}@{rest}", user.unwrap_or("guest")),
            )
        }
        _ => return failed("macOS does not know that kind"),
    };
    let mut arguments: Vec<&OsStr> = Vec::new();
    if what.kind != "nfs" && what.kind != "nfs4" {
        // It does not ask.
        arguments.push("-N".as_ref());
    }
    if !options.is_empty() {
        arguments.extend::<[&OsStr; 2]>(["-o".as_ref(), options.as_ref()]);
    }
    arguments.extend::<[&OsStr; 3]>(["--".as_ref(), whole.as_ref(), folder.as_ref()]);
    run(program, &arguments, None)
}

/// Makes the folder that another computer shares be there, saying who asks for it.
#[cfg(windows)]
pub fn mount(what: Mount, _: &Path) -> io::Result<()> {
    use windows_sys::Win32::NetworkManagement::WNet::{
        CONNECT_TEMPORARY, NETRESOURCEW, RESOURCETYPE_DISK, WNetAddConnection2W,
    };
    let Some(place) = what.place() else {
        return Err(io::Error::other(
            "Windows only knows those that other computers share as cifs",
        ));
    };
    let user = value(what.options, "username").or(value(what.options, "user"));
    let secret = value(what.options, "password").or(value(what.options, "pass"));
    if place.is_dir() {
        return Ok(());
    }
    let user = match (user, value(what.options, "domain")) {
        (Some(user), Some(domain)) => Some(format!(r"{domain}\{user}")),
        (user, _) => user.map(String::from),
    };
    let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain([0]).collect() };
    // Of the share, and not of a folder in it.
    let text = place.to_string_lossy();
    let mut parts = text.trim_start_matches('\\').split('\\');
    let (server, share) = (parts.next(), parts.next());
    let (Some(server), Some(share)) = (server, share) else {
        return Err(io::Error::other("it has to be as //COMPUTER/SHARE"));
    };
    let mut name = wide(&format!(r"\\{server}\{share}"));
    let (user, secret) = (user.as_deref().map(wide), secret.map(wide));
    let asked = NETRESOURCEW {
        dwType: RESOURCETYPE_DISK,
        lpRemoteName: name.as_mut_ptr(),
        ..Default::default()
    };
    let pointer = |text: &Option<Vec<u16>>| text.as_ref().map_or(std::ptr::null(), |t| t.as_ptr());
    // SAFETY: the texts end in 0 and live until it returns.
    let status =
        unsafe { WNetAddConnection2W(&asked, pointer(&secret), pointer(&user), CONNECT_TEMPORARY) };
    if status != 0 && !place.is_dir() {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

/// Takes away what is in a folder, also if somebody still uses it: they keep it until they end.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn unmount(folder: &Path) -> io::Result<()> {
    run("umount", &["-l".as_ref(), folder.as_ref()], None)
}

/// Takes away what is in a folder.
#[cfg(target_os = "macos")]
pub fn unmount(folder: &Path) -> io::Result<()> {
    run("/sbin/umount", &["-f".as_ref(), folder.as_ref()], None)
}

/// Takes away what is in a folder. Windows forgets it by itself.
#[cfg(windows)]
pub fn unmount(_: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_are_taken_apart() {
        let all = "addr=10.0.0.2,password=a=b,rw,,nolock";
        assert_eq!(value(all, "password"), Some("a=b"));
        assert_eq!(value(all, "rw"), None);
        assert_eq!(without(all, &["password"]), "addr=10.0.0.2,rw,nolock");
        let of = |device, options| {
            Mount {
                kind: "nfs",
                options,
                device,
            }
            .whole()
        };
        assert_eq!(of(":/data", all), "10.0.0.2:/data");
        assert_eq!(of(":/data", "addr=fe80::1"), "[fe80::1]:/data");
        assert_eq!(of("nas:/data", all), "nas:/data");
        assert!(all.split(',').all(is_harmless));
        assert!(is_harmless("user=me"));
        for bad in [
            "bind",
            "user",
            "X-mount.mkdir",
            "helper=x",
            "credentials=/etc/shadow",
        ] {
            assert!(!is_harmless(bad), "{bad}");
        }
    }
}
