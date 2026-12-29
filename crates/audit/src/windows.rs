//! What things mean in Windows: keys of the registry, files and orders for devices.

use crate::Level::{self, Care, Danger, Note};
use crate::is_scrambled;

/// Where Windows looks for what it has to run by itself, or what decides whether it is safe. All in
/// small letters: a part of the path, and what changing it does.
const KEYS: [(&str, Level, &str); 26] = [
    (
        r"\currentversion\run",
        Care,
        "it will run each time that the user comes in",
    ),
    (
        r"\currentversion\policies\explorer\run",
        Care,
        "it will run each time that the user comes in",
    ),
    (
        r"\currentversion\winlogon",
        Danger,
        "it changes what runs when somebody comes in",
    ),
    (
        r"\image file execution options\",
        Danger,
        "it puts itself in the place of another program",
    ),
    (
        r"\silentprocessexit\",
        Danger,
        "it will run when another program ends",
    ),
    (
        r"\currentversion\windows\appinit_dlls",
        Danger,
        "it will be loaded in all programs",
    ),
    (
        r"\session manager\appcertdlls",
        Danger,
        "it will be loaded in all programs",
    ),
    (
        r"\session manager\bootexecute",
        Danger,
        "it will run before Windows",
    ),
    (
        r"\session manager\knowndlls",
        Danger,
        "it changes the libraries of Windows",
    ),
    (
        r"\session manager\pendingfilerenameoperations",
        Care,
        "files will change when Windows starts",
    ),
    (
        r"\control\lsa",
        Danger,
        "it changes how Windows checks who somebody is",
    ),
    (
        r"\control\securityproviders",
        Danger,
        "it changes how Windows checks who somebody is",
    ),
    (
        r"\control\safeboot",
        Danger,
        "it changes the safe mode of Windows",
    ),
    (
        r"\active setup\installed components",
        Care,
        "it will run when a user comes in",
    ),
    (
        r"\shell\open\command",
        Care,
        "it will run in place of another program",
    ),
    (
        r"\ms-settings\",
        Danger,
        "it is a known way to get the rights of an administrator",
    ),
    (
        r"\inprocserver32",
        Care,
        "it will be loaded by the programs that use that component",
    ),
    (
        r"\localserver32",
        Care,
        "it will be run by the programs that use that component",
    ),
    (r"\windows defender\", Danger, "it changes the antivirus"),
    (
        r"\microsoft\amsi\",
        Danger,
        "it changes what looks at scripts",
    ),
    (
        r"\policies\system\enablelua",
        Danger,
        "it changes whether Windows asks before giving rights",
    ),
    (
        r"\policies\system\consentprompt",
        Danger,
        "it changes whether Windows asks before giving rights",
    ),
    (r"\firewallpolicy\", Danger, "it changes the firewall"),
    // What is over this one is opened as if to change it by all that use the web.
    (
        r"\systemcertificates\root\certificates\",
        Danger,
        "it changes whom Windows trusts",
    ),
    (
        r"\internet settings\proxy",
        Care,
        "it changes where the network goes through",
    ),
    (r"\services\", Care, "it changes a service or a driver"),
];

/// What changing something of the registry means, if it is known.
pub fn setting(path: &str) -> (Level, &'static str) {
    let path = format!("{}\\", path.to_lowercase());
    // Where only the list of what was used is, or the names of things.
    let found = KEYS.iter().find(|(part, ..)| {
        let at = path.find(part);
        at.is_some_and(|at| part.ends_with('\\') || ends_there(&path[at + part.len()..]))
    });
    found.map_or((Note, ""), |(_, level, what)| (*level, what))
}

/// Whether a word ends where the rest begins, or goes on in a way that is of the same kind.
fn ends_there(rest: &str) -> bool {
    [
        "\\", "once", "services", "server", "enable", "override", "behavior",
    ]
    .iter()
    .any(|end| rest.starts_with(end))
}

/// Files with what should not be told to anybody, as a part of their path in small letters.
const SECRETS: [(&str, &str); 24] = [
    (r"\login data", "the passwords that a browser keeps"),
    (r"\logins.json", "the passwords that a browser keeps"),
    (r"\key4.db", "the key of the passwords of a browser"),
    (r"\network\cookies", "the sessions that a browser has open"),
    (r"\cookies.sqlite", "the sessions that a browser has open"),
    (r"\web data", "the cards and forms that a browser keeps"),
    (r"\user data\local state", "the key of what a browser keeps"),
    (r"\.ssh\", "the keys of SSH"),
    (r"\.aws\", "the keys of a cloud"),
    (r"\.azure\", "the keys of a cloud"),
    (r"\gcloud\", "the keys of a cloud"),
    (r"\.kube\config", "the keys of a cluster"),
    (r"\.docker\config.json", "the keys of registries of images"),
    (r"\.git-credentials", "the passwords of Git"),
    (r"\.gnupg\", "the keys of GnuPG"),
    (
        r"\microsoft\credentials\",
        "the passwords that Windows keeps",
    ),
    (r"\microsoft\vault\", "the passwords that Windows keeps"),
    (
        r"\microsoft\protect\",
        "the keys of what Windows keeps closed",
    ),
    (r"\config\sam", "the passwords of the users of Windows"),
    (r"\config\security", "the secrets of Windows"),
    (r"\ntds.dit", "the passwords of a domain"),
    (r"\wallet", "a wallet"),
    (r".kdbx", "the passwords of KeePass"),
    (r"\telegram desktop\tdata", "the session of Telegram"),
];

/// What reading a file means, if it is one that few programs have to read.
pub fn secret(path: &str) -> Option<&'static str> {
    let path = path.to_lowercase();
    SECRETS
        .iter()
        .find(|(part, _)| path.contains(part))
        .map(|(_, what)| *what)
}

/// What changing a file means, if it is one that matters.
pub fn placed(path: &str) -> Option<(Level, &'static str)> {
    let path = path.to_lowercase();
    let has = |part: &str| path.contains(part);
    Some(match () {
        () if has(r"\start menu\programs\startup\") => {
            (Care, "it will run each time that the user comes in")
        }
        () if has(r"\drivers\etc\hosts") => (Danger, "it changes where names lead to"),
        () if has(r"\system32\tasks\") => (Care, "Windows will run it at some time"),
        () if has(r"\system32\drivers\") => (Danger, "it changes the drivers"),
        () if has(r"\efi\") || has(r"\bootmgr") || has(r"\boot\bcd") => {
            (Danger, "it changes how the computer starts")
        }
        () if has(r"\windows\system32\") || has(r"\windows\syswow64\") => {
            (Care, "it changes Windows")
        }
        () => return None,
    })
}

/// What only the machines of those who look at programs have, as a part of a path in small letters.
const WATCHERS: [&str; 16] = [
    r"\vmware, inc.\vmware tools",
    r"\virtualbox guest additions",
    r"\services\vbox",
    r"\acpi\dsdt\vbox__",
    r"\virtual machine\guest\parameters",
    r"\services\vmtools",
    r"\services\qemu-ga",
    r"\services\procmon",
    r"\services\npcap",
    r"\drivers\vmmouse.sys",
    r"\drivers\vmhgfs.sys",
    r"\drivers\vboxguest.sys",
    r"\drivers\vboxmouse.sys",
    r"\software\wine",
    r"\sbiedll.dll",
    r"\cuckoo",
];

/// What looking at a file or at a key says, if it is to know whether somebody looks at the program.
pub fn watching(path: &str) -> Option<&'static str> {
    let path = path.to_lowercase();
    let found = WATCHERS.iter().find(|part| path.contains(*part))?;
    Some(match () {
        () if found.contains("procmon") || found.contains("npcap") => "looks for who may watch it",
        () => "looks at whether it is in a machine for tests",
    })
}

/// Whether nearly all programs open this device, by its name in small letters.
pub fn is_usual(device: &str) -> bool {
    const ALL: [&str; 22] = [
        "afd",
        "namedpipe",
        "mailslot",
        "condrv",
        "ksecdd",
        "cng",
        "null",
        "nsi",
        "deviceapi",
        "mountpointmanager",
        "netbt_",
        "tcp",
        "udp",
        "rawip",
        "mup",
        "lanmanredirector",
        "keyboardclass",
        "pointerclass",
        "harddiskvolumeshadowcopy",
        "vrdvolume",
        "sysmain",
        "fsfilter",
    ];
    let name = device.strip_prefix(r"\device\").unwrap_or(device);
    ALL.iter().any(|one| name.starts_with(one)) || !device.starts_with(r"\device\")
}

/// What a control code asks to a device, if it is not one of those that only ask.
pub fn control(code: u32) -> Option<(Level, &'static str)> {
    Some(match code {
        // IOCTL_SCSI_PASS_THROUGH and those like it, that Windows does not look into.
        0x0004_d004 | 0x0004_d014 | 0x0004_d044 | 0x0004_d048 => {
            (Care, "sends it orders by hand (SCSI)")
        }
        0x0004_d02c | 0x0004_d030 => (Care, "sends it orders by hand (ATA)"),
        // IOCTL_SCSI_MINIPORT and IOCTL_ATA_MINIPORT.
        0x0004_d008 | 0x0004_d034 => (Care, "sends an order to its controller"),
        // IOCTL_STORAGE_PROTOCOL_COMMAND.
        0x002d_d3c0 => (Care, "sends it orders by hand (NVMe)"),
        // IOCTL_STORAGE_FIRMWARE_DOWNLOAD and _ACTIVATE.
        0x002d_dc04 => (Danger, "sends it another firmware"),
        0x002d_dc08 => (Danger, "makes it use another firmware"),
        // IOCTL_STORAGE_REINITIALIZE_MEDIA.
        0x002d_9640 => (Danger, "erases all of it"),
        // IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES.
        0x002d_9404 => (
            Care,
            "tells it to forget blocks, or to do something with them",
        ),
        // IOCTL_STORAGE_SET_PROPERTY.
        0x002d_93fc => (Care, "changes how it works"),
        // IOCTL_DISK_SET_PARTITION_INFO, _SET_DRIVE_LAYOUT, _CREATE_DISK and _DELETE_DRIVE_LAYOUT.
        0x0007_c008 | 0x0007_c010 | 0x0007_c04c | 0x0007_c054 | 0x0007_c058 | 0x0007_c100 => {
            (Danger, "changes its table of partitions")
        }
        // IOCTL_DISK_FORMAT_TRACKS.
        0x0007_c018 | 0x0007_c02c => (Danger, "formats it"),
        // IOCTL_DISK_REASSIGN_BLOCKS.
        0x0007_c01c | 0x0007_c0a4 => (Danger, "takes blocks for broken"),
        // IOCTL_DISK_SET_DISK_ATTRIBUTES.
        0x0007_c0f4 => (Care, "changes whether it can be used or written"),
        // IOCTL_STORAGE_EJECT_MEDIA and IOCTL_DISK_EJECT_MEDIA.
        0x002d_4808 | 0x0007_4808 => (Note, "makes it go out"),
        _ => return None,
    })
}

/// What an order for a disk means when only its first byte is known.
pub fn order(first: u8) -> Option<(Level, &'static str)> {
    Some(match first {
        0x04 => (Danger, "formats it"),
        0x3b => (Danger, "sends it another firmware, or fills its memory"),
        0x48 => (Danger, "erases all of it"),
        0x42 => (Care, "tells it to forget blocks"),
        0x41 | 0x93 => (Danger, "fills blocks with the same"),
        0x15 | 0x55 => (Care, "changes how it works"),
        0xa2 | 0xb5 => (Care, "speaks with its security"),
        0x85 | 0xa1 => (Care, "sends it orders by hand (ATA)"),
        _ => return None,
    })
}

/// What the files of some kinds have to start with. What starts with anything has nothing.
const STARTS: [(&[&str], &[&[u8]]); 9] = [
    (&["pdf"], &[b"%PDF"]),
    (
        &[
            "docx", "xlsx", "pptx", "odt", "ods", "odp", "zip", "jar", "apk", "epub",
        ],
        &[b"PK"],
    ),
    (&["doc", "xls", "ppt", "msg"], &[b"\xd0\xcf\x11\xe0"]),
    (&["jpg", "jpeg"], &[b"\xff\xd8\xff"]),
    (&["png"], &[b"\x89PNG"]),
    (&["gif"], &[b"GIF8"]),
    (&["7z"], &[b"7z\xbc\xaf"]),
    (&["rar"], &[b"Rar!"]),
    (
        &[
            "txt", "md", "csv", "html", "htm", "xml", "json", "ini", "log", "c", "h", "cpp", "rs",
            "py", "js", "ts", "java", "cs", "sql", "bat", "cmd", "ps1", "svg", "tex", "yml",
            "yaml",
        ],
        &[],
    ),
];

/// Whether it is known how the files with this name start.
pub fn is_known(path: &str) -> bool {
    starts(path).is_some()
}

fn starts(path: &str) -> Option<&'static [&'static [u8]]> {
    let name = path.rsplit(['\\', '/']).next()?;
    let end = name.rsplit_once('.')?.1.to_lowercase();
    let kind = STARTS
        .iter()
        .find(|(ends, _)| ends.contains(&end.as_str()))?;
    Some(kind.1)
}

/// Whether what a file has looks encrypted, and not as its name says that it should.
pub fn is_spoiled(path: &str, head: &[u8]) -> bool {
    let is_right = starts(path).is_some_and(|all| all.iter().any(|start| head.starts_with(start)));
    !is_right && is_scrambled(head)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::noise;

    #[test]
    fn keys_that_matter_are_known() {
        let user = r"HKEY_USERS\S-1-5-21\Software\Microsoft\Windows\CurrentVersion";
        assert_eq!(setting(&format!(r"{user}\Run\word")).0, Care);
        assert_eq!(setting(&format!(r"{user}\RunOnce")).0, Care);
        assert_eq!(setting(&format!(r"{user}\RunMRU\a")).0, Note);
        let system = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages";
        assert_eq!(setting(system).0, Danger);
        assert_eq!(
            setting(r"HKEY_CURRENT_USER\Software\Game\Volume"),
            (Note, "")
        );
    }

    #[test]
    fn files_that_matter_are_known() {
        let browser = r"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data";
        assert!(secret(browser).is_some());
        assert!(secret(r"C:\Users\a\Documents\letter.docx").is_none());
        assert_eq!(
            placed(r"C:\Windows\System32\drivers\etc\hosts").map(|p| p.0),
            Some(Danger)
        );
        assert!(placed(r"C:\Users\a\Desktop\a.txt").is_none());
    }

    #[test]
    fn who_looks_for_watchers_is_known() {
        assert!(
            watching(r"HKEY_LOCAL_MACHINE\SOFTWARE\Oracle\VirtualBox Guest Additions").is_some()
        );
        assert!(watching(r"C:\Windows\System32\drivers\VBoxGuest.sys").is_some());
        assert!(watching(r"C:\Windows\System32\drivers\etc\hosts").is_none());
        assert!(is_usual(r"\device\afd\endpoint") && !is_usual(r"\device\harddisk2\dr2"));
    }

    #[test]
    fn what_is_encrypted_does_not_look_as_its_name_says() {
        let noise = noise(4096);
        let picture = [b"\xff\xd8\xff", &noise[..]].concat();
        assert!(!is_spoiled(r"C:\a.jpg", &picture) && is_spoiled(r"C:\a.jpg", &noise));
        assert!(is_spoiled(r"C:\a.TXT", &noise) && is_spoiled(r"C:\a.txt.locked", &noise));
        assert!(!is_spoiled(r"C:\a.txt", b"hello") && is_known("a.txt") && !is_known("a.locked"));
    }
}
