//! What things mean in Linux: files, and orders for devices.

use crate::Level::{self, Care, Danger, Note};
use crate::orders::{self, Order};

/// Files with what should not be told to anybody, as a part of their path in small letters.
const SECRETS: [(&str, &str); 26] = [
    ("/login data", "the passwords that a browser keeps"),
    ("/logins.json", "the passwords that a browser keeps"),
    ("/key4.db", "the key of the passwords of a browser"),
    ("/cookies.sqlite", "the sessions that a browser has open"),
    ("/network/cookies", "the sessions that a browser has open"),
    ("/default/cookies", "the sessions that a browser has open"),
    ("/web data", "the cards and forms that a browser keeps"),
    ("/.ssh/", "the keys of SSH"),
    ("/etc/ssh/ssh_host_", "the keys of SSH of the computer"),
    ("/.aws/", "the keys of a cloud"),
    ("/.azure/", "the keys of a cloud"),
    ("/gcloud/", "the keys of a cloud"),
    ("/.kube/config", "the keys of a cluster"),
    ("/.docker/config.json", "the keys of registries of images"),
    ("/.git-credentials", "the passwords of Git"),
    ("/.netrc", "the passwords of servers"),
    ("/.gnupg/", "the keys of GnuPG"),
    ("/keyrings/", "the passwords that the desktop keeps"),
    ("/kwalletd/", "the passwords that the desktop keeps"),
    ("/etc/shadow", "the passwords of the users of the computer"),
    (
        "/etc/gshadow",
        "the passwords of the groups of the computer",
    ),
    ("_history", "what the user has written in the terminal"),
    ("/system-connections/", "the passwords of the networks"),
    ("/wallet", "a wallet"),
    (".kdbx", "the passwords of KeePass"),
    ("/telegramdesktop/tdata", "the session of Telegram"),
];

/// What reading a file means, if it is one that few programs have to read.
pub fn secret(path: &str) -> Option<&'static str> {
    // What says with whom to talk by SSH, and not with which key.
    const KNOWN: [&str; 4] = [
        "/.ssh/config",
        "/.ssh/known_hosts",
        "/.ssh/authorized_keys",
        ".pub",
    ];
    let path = path.to_lowercase();
    if KNOWN.iter().any(|end| path.ends_with(end)) || path.ends_with("/.ssh/") {
        return None;
    }
    let found = SECRETS.iter().find(|(part, _)| path.contains(part));
    found.map(|(_, what)| *what)
}

/// What changing a file means, if it is one that matters.
pub fn placed(path: &str) -> Option<(Level, &'static str)> {
    let has = |part: &str| path.contains(part);
    let starts = |all: &[&str]| all.iter().any(|s| path.starts_with(s));
    let ends = |all: &[&str]| all.iter().any(|s| path.ends_with(s));
    Some(match () {
        () if starts(&["/etc/ld.so."]) => (Danger, "it will be loaded in all programs"),
        () if starts(&["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers"])
            || starts(&["/etc/pam.d/", "/etc/security/", "/etc/polkit-1/"]) =>
        {
            (Danger, "it changes who can come in, and what they can do")
        }
        () if ends(&["/.ssh/authorized_keys", "/.ssh/rc"]) || starts(&["/etc/ssh/"]) => {
            (Danger, "it lets somebody come in from another computer")
        }
        () if starts(&["/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf"]) => {
            (Danger, "it changes where names lead to")
        }
        () if starts(&["/boot/", "/efi/", "/etc/default/grub", "/sys/firmware/efi/"]) => {
            (Danger, "it changes how the computer starts")
        }
        () if starts(&["/lib/modules/", "/usr/lib/modules/", "/etc/modprobe.d/"])
            || starts(&["/etc/modules"]) =>
        {
            (Danger, "it changes the drivers")
        }
        () if starts(&["/etc/ssl/certs/", "/etc/pki/", "/etc/ca-certificates"])
            || starts(&["/usr/local/share/ca-certificates/"]) =>
        {
            (Danger, "it changes whom the computer trusts")
        }
        () if starts(&["/etc/cron", "/var/spool/cron/", "/var/spool/at"]) => {
            (Care, "it will run at some time")
        }
        () if (has("/systemd/system/") || has("/systemd/user/")) && !starts(&["/sys/"]) => {
            (Care, "it is a service, that can run by itself")
        }
        () if starts(&["/etc/init.d/", "/etc/rc", "/etc/udev/", "/usr/lib/udev/"]) => {
            (Care, "it will run by itself")
        }
        () if has("/autostart/") || starts(&["/etc/profile", "/etc/bash.bashrc"]) => {
            (Care, "it will run each time that the user comes in")
        }
        () if ends(&[
            "/.bashrc",
            "/.bash_profile",
            "/.bash_login",
            "/.profile",
            "/.zshrc",
            "/.zshenv",
            "/.zprofile",
            "/.xprofile",
            "/.xsessionrc",
            "/fish/config.fish",
        ]) =>
        {
            (Care, "it will run each time that the user opens a terminal")
        }
        () if has("/.git/hooks/") => (Care, "Git will run it"),
        () if starts(&[
            "/bin/",
            "/sbin/",
            "/lib",
            "/usr/bin/",
            "/usr/sbin/",
            "/usr/lib",
        ]) =>
        {
            (Care, "it changes the programs of the computer")
        }
        () => return None,
    })
}

/// What a program wants to know when it looks at some files.
pub fn watching(path: &str) -> Option<&'static str> {
    let starts = |all: &[&str]| all.iter().any(|s| path.starts_with(s));
    if starts(&[
        "/.dockerenv",
        "/run/.containerenv",
        "/proc/1/",
        "/run/systemd/container",
    ]) {
        return Some("looks whether it is in a container");
    }
    if starts(&[
        "/sys/class/dmi/",
        "/sys/devices/virtual/dmi/",
        "/sys/hypervisor",
        "/proc/xen",
        "/sys/firmware/dmi",
    ]) {
        return Some("looks whether it is in a virtual machine");
    }
    starts(&[
        "/proc/sys/kernel/yama",
        "/proc/kallsyms",
        "/sys/kernel/debug",
        "/sys/kernel/tracing",
    ])
    .then_some("looks whether somebody traces it")
}

/// What talking with a program of the computer means, by the path of its socket.
pub fn spoken(path: &str) -> (Level, &'static str) {
    let has = |all: &[&str]| all.iter().any(|s| path.contains(s));
    match () {
        () if has(&["docker.sock", "podman.sock", "containerd.sock", "crio.sock"]) => (
            Danger,
            "talks with the service of containers, that can do anything as root",
        ),
        () if has(&["/run/systemd/private", "/lxd/", "/incus/", "/snapd.socket"]) => {
            (Care, "talks with a service that can do much as root")
        }
        () if has(&["ssh-", "/ssh_auth_sock", "S.gpg-agent", "keyring/"]) => {
            (Care, "talks with the one that keeps the keys of the user")
        }
        () if has(&["/bus", "system_bus_socket", "/dbus-"]) => (
            Note,
            "talks with the bus of services: what they do for it is only seen by what is left",
        ),
        () if has(&[".X11-unix", "/wayland-"]) => (Note, "opens windows in the screen"),
        () => (Note, "talks with another program"),
    }
}

/// What opening a device means, if few programs do it.
pub fn device(path: &str) -> Option<(Level, &'static str)> {
    let name = path.strip_prefix("/dev/")?;
    let is = |all: &[&str]| all.iter().any(|s| name.starts_with(s));
    Some(match () {
        () if is(&["mem", "kmem", "port"]) => (Danger, "opens the memory of the whole computer"),
        () if is(&["vfio/", "uio"]) => (Care, "opens a card of the computer with all its memory"),
        () if is(&["nvme", "sd", "mmcblk", "vd", "hd", "sg", "bsg/", "disk/"]) => {
            // Asking how big it is needs it open too, so by itself it says little.
            (Note, "opens the whole disk, and not only its files")
        }
        () if is(&["mapper/", "dm-", "md"]) => {
            (Note, "opens the whole drive, and not only its files")
        }
        () if is(&["input/", "hidraw"]) => {
            (Care, "opens it: a keyboard would tell all that is typed")
        }
        () if is(&["uinput"]) => (Danger, "can type and move the mouse as if it were the user"),
        () if is(&["video"]) => (Care, "opens the camera"),
        () if is(&["snd/pcm"]) => (Note, "opens the sound"),
        () if is(&["tpm"]) => (Care, "opens the chip with the keys of the computer"),
        () if is(&["bus/usb/", "tty", "i2c", "spidev", "gpio", "ppp", "net/tun"])
            || is(&["rfkill", "watchdog", "mei", "ipmi", "kvm", "fuse", "loop"]) =>
        {
            (Note, "opens it")
        }
        () => return None,
    })
}

/// The bytes that go with an order for a device: those at its argument, and the order for the disk that
/// they lead to, if it has one.
pub struct With<'a> {
    /// The first ones.
    pub data: &'a [u8],
    /// See above.
    pub inside: &'a [u8],
}

/// What an order for a device does, if it is not one of those that only ask.
pub fn control(code: u32, with: &With) -> Option<Order> {
    let (level, what) = match code {
        // NVME_IOCTL_ADMIN_CMD and _ADMIN64_CMD. The first of its own numbers is in the place 40.
        0xc048_4e41 | 0xc050_4e47 => {
            let first = with.data.get(40..).and_then(|d| d.first_chunk());
            let first = first.map_or(0, |d| u32::from_ne_bytes(*d));
            let (level, what) = orders::nvme(*with.data.first()?, first);
            return Some((level, format!("{what}, by hand")));
        }
        // NVME_IOCTL_IO_CMD, _IO64_CMD and _SUBMIT_IO.
        0xc048_4e43 | 0xc050_4e48 | 0xc050_4e49 | 0x4030_4e42 => match *with.data.first()? {
            0x00 => (Note, "asks it to finish writing (NVMe), by hand"),
            0x02 | 0x05 => (Note, "reads blocks (NVMe), by hand"),
            0x01 | 0x04 | 0x08 => (Danger, "writes blocks of the disk itself (NVMe), by hand"),
            0x09 => (Danger, "tells it to forget blocks (NVMe), by hand"),
            0x0d | 0x0e | 0x11 | 0x15 => (Care, "takes it only for itself (NVMe)"),
            _ => (Care, "sends an order that silobox does not know (NVMe)"),
        },
        0x4e44 | 0x4e45 => (Care, "starts its controller again (NVMe)"),
        // SG_IO, in each of its two forms, and SCSI_IOCTL_SEND_COMMAND.
        0x2285 if !with.inside.is_empty() => {
            let (level, what) = orders::scsi(with.inside);
            return Some((level, format!("{what}, by hand")));
        }
        1 => (Care, "sends it orders by hand (SCSI)"),
        // HDIO_DRIVE_CMD, _DRIVE_TASK and _DRIVE_TASKFILE.
        0x031f => {
            let (level, what) = orders::ata(*with.data.first()?, *with.data.get(2)?);
            return Some((level, format!("{what}, by hand")));
        }
        0x031d | 0x031e => (Care, "sends it orders by hand (ATA)"),
        0x1277 => (Danger, "tells it to forget blocks (BLKDISCARD)"),
        0x127d => (
            Danger,
            "erases blocks so that nobody reads them (BLKSECDISCARD)",
        ),
        0x127f => (Danger, "fills blocks with zeros (BLKZEROOUT)"),
        0x125d => (Care, "changes whether it can be written (BLKROSET)"),
        0x1269 => (Care, "changes which partitions the computer sees (BLKPG)"),
        // MMC_IOC_CMD and _MULTI_CMD.
        0xc048_b300 | 0xc008_b301 => (Care, "sends orders to the card by hand (MMC)"),
        // FIFREEZE, FITRIM.
        0xc004_5877 => (Care, "stops the writing in a whole drive"),
        // TIOCSTI.
        0x5412 => (
            Danger,
            "writes in a terminal as if somebody typed it (TIOCSTI)",
        ),
        // I2C_RDWR, I2C_SMBUS, SPI_IOC_MESSAGE.
        0x0707 | 0x0720 => (Care, "talks with a chip (I2C)"),
        c if c & 0xc000_ffff == 0x4000_6b00 => (Care, "talks with a chip (SPI)"),
        // HIDIOCSFEATURE, HIDIOCSOUTPUT.
        c if c & 0xff00 == 0x4800 && matches!(c & 0xff, 0x06 | 0x0b) && c >> 30 == 3 => {
            (Care, "sends it a report (HID)")
        }
        _ => return None,
    };
    Some((level, what.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_that_matter_are_known() {
        assert!(secret("/home/a/.ssh/id_ed25519").is_some());
        assert!(secret("/home/a/.ssh/id_ed25519.pub").is_none());
        assert!(secret("/home/a/.config/google-chrome/Default/Login Data").is_some());
        assert!(secret("/home/a/letter.odt").is_none());
        let level = |path: &str| placed(path).map(|p| p.0);
        assert_eq!(level("/etc/ld.so.preload"), Some(Danger));
        assert_eq!(level("/home/a/.bashrc"), Some(Care));
        assert_eq!(level("/home/a/.config/systemd/user/x.service"), Some(Care));
        assert_eq!(level("/home/a/x.txt"), None);
        assert_eq!(spoken("/var/run/docker.sock").0, Danger);
        assert_eq!(device("/dev/null"), None);
        assert_eq!(device("/dev/mem").map(|d| d.0), Some(Danger));
    }

    #[test]
    fn orders_by_hand_are_understood() {
        let level = |code, data: &[u8], inside: &[u8]| {
            control(code, &With { data, inside }).map(|(level, _)| level)
        };
        assert_eq!(level(0xc048_4e41, &[0x11; 72], &[]), Some(Danger));
        assert_eq!(level(0xc048_4e41, &[0x06; 72], &[]), Some(Note));
        assert_eq!(level(0xc048_4e43, &[0x01; 72], &[]), Some(Danger));
        assert_eq!(level(0x2285, &[], &[0x04, 0, 0]), Some(Danger));
        assert_eq!(level(0x2285, &[], &[0x12, 0, 0]), Some(Note));
        assert_eq!(level(0x1277, &[], &[]), Some(Danger));
        assert_eq!(level(0x5401, &[], &[]), None);
    }
}
