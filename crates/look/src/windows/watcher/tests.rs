use super::*;
use silobox_engine_windows::Value::{self, Number, Text};

const OWN: u32 = 100;

fn text(text: &str) -> Value {
    Text(text.into())
}

struct Look(Watcher);

impl Look {
    fn new() -> Self {
        let mut all = Watcher::new(Names::read(), [(9, r"…\lsass.exe".to_owned())].into());
        all.follow(OWN);
        Self(all)
    }

    fn tell(&mut self, source: u128, id: u16, process: u32, fields: &[(&str, Value)]) -> String {
        self.0.take(&Event::made(source, id, process, fields));
        self.said()
    }

    fn said(&mut self) -> String {
        let all = self.0.said();
        all.iter()
            .map(|(_, record, _)| format!("{record:?}\n"))
            .collect()
    }

    /// `how` as the kernel says it: 1 if it was there, 2 if not, 3 if it was emptied.
    fn open(&mut self, object: u64, path: &str, how: u64) -> String {
        let fields = [
            ("FileObject", Number(object)),
            ("Irp", Number(1)),
            ("CreateOptions", Number(0)),
            ("FileName", text(path)),
        ];
        let first = self.tell(of::FILE, 12, OWN, &fields);
        // This one comes too when it was there and is emptied.
        let more = if how == 1 {
            String::new()
        } else {
            self.tell(of::FILE, 30, OWN, &fields)
        };
        let done = [
            ("Irp", Number(1)),
            ("Status", Number(0)),
            ("ExtraInformation", Number(how)),
        ];
        let more = more + &self.tell(of::FILE, 24, OWN, &done);
        first + &more
    }

    fn file(&mut self, id: u16, object: u64, path: &str) -> String {
        let fields = [
            ("FileObject", Number(object)),
            ("FileKey", Number(object + 1000)),
            ("IOSize", Number(4096)),
            ("FilePath", text(path)),
        ];
        self.tell(of::FILE, id, OWN, &fields)
    }
}

#[test]
fn files_are_followed_until_they_are_spoiled() {
    let mut look = Look::new();
    assert_eq!(look.open(1, r"\??\C:\d\a.txt", 1), "");
    let reads = look.file(15, 1, "");
    assert!(
        reads.contains("File(Read") && reads.contains("Readable"),
        "{reads}"
    );
    assert_eq!(look.file(15, 1, ""), "");
    let writes = look.file(16, 1, "");
    assert!(
        writes.contains("Wrote") && writes.contains("4096, false"),
        "{writes}"
    );
    assert!(
        look.file(27, 1, r"\??\C:\d\a.txt.locked")
            .contains("Renamed")
    );
    let noise: Vec<u8> = (0..4096_u32)
        .map(|n| (n.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    look.0.finish(5, |path| {
        assert_eq!(path, r"C:\d\a.txt.locked");
        noise.clone()
    });
    assert!(look.said().contains("locked\", 0, true"));
}

#[test]
fn what_it_makes_is_its_own() {
    let mut look = Look::new();
    assert!(look.open(1, r"\??\C:\d\new.txt", 2).contains("File(Make"));
    assert!(!look.file(16, 1, "").contains("Readable"));
    let gone = look.file(26, 1, r"\??\C:\d\new.txt");
    assert!(
        gone.contains("what it had made") && !gone.contains("Remove"),
        "{gone}"
    );
    let emptied = look.open(3, r"\??\C:\d\doc.txt", 3);
    assert!(
        emptied.contains("Readable") && emptied.contains("takes away") && !emptied.contains("Make"),
        "{emptied}"
    );
    look.open(2, r"\??\C:\d\old.txt", 1);
    let gone = look.file(26, 2, r"\??\C:\d\old.txt");
    assert!(
        gone.contains("Readable") && gone.contains("File(Remove"),
        "{gone}"
    );
}

#[test]
fn a_disk_is_not_a_file() {
    let mut look = Look::new();
    look.open(1, r"\Device\Harddisk93\DR93", 1);
    assert!(look.file(16, 1, "").contains("Told(Danger, Device"));
    let fields = [("FileObject", Number(1001))];
    assert!(
        look.tell(of::DISK, 11, OWN, &fields)
            .contains("Told(Danger, Device")
    );
    // What goes to a file is not.
    look.open(2, r"\??\C:\d\a.txt", 1);
    assert_eq!(
        look.tell(of::DISK, 11, OWN, &[("FileObject", Number(2))]),
        ""
    );
    let fields = [
        ("MajorFunction", Number(0xe)),
        ("Parameter", Number(0x002d_dc04)),
    ];
    let told = look.tell(of::STORPORT, 212, OWN, &fields);
    assert!(
        told.contains("Danger") && told.contains("firmware"),
        "{told}"
    );
}

#[test]
fn other_programs_and_the_registry_are_told() {
    let mut look = Look::new();
    let fields = [
        ("TargetProcessId", Number(9)),
        ("DesiredAccess", Number(0x10)),
    ];
    assert!(look.tell(of::CALLS, 5, OWN, &fields).contains("passwords"));
    let key = |id, base: u64, path: &str| {
        [
            ("KeyObject", Number(id)),
            ("BaseObject", Number(base)),
            ("RelativeName", text(path)),
        ]
    };
    look.tell(
        of::REGISTRY,
        2,
        OWN,
        &key(1, 0, r"\REGISTRY\MACHINE\SOFTWARE\Microsoft"),
    );
    look.tell(
        of::REGISTRY,
        2,
        OWN,
        &key(2, 1, r"Windows\CurrentVersion\Run"),
    );
    let fields = [("KeyObject", Number(2)), ("ValueName", text("word"))];
    let told = look.tell(of::REGISTRY, 5, OWN, &fields);
    assert!(
        told.contains("Told(Care, Registry") && told.contains(r"Run\\word"),
        "{told}"
    );
}

#[test]
fn only_the_family_is_followed() {
    let mut look = Look::new();
    let start = |id, parent| {
        let path = text(r"\??\C:\d\a.exe");
        [
            ("ProcessID", Number(id)),
            ("ParentProcessID", Number(parent)),
            ("ImageName", path),
        ]
    };
    look.tell(of::PROCESS, 1, 5, &start(200, 5));
    assert!(!look.0.is_own(200));
    look.tell(of::PROCESS, 1, OWN, &start(201, OWN.into()));
    look.tell(of::PROCESS, 1, 201, &start(202, 201));
    assert!(look.0.is_own(201) && look.0.is_own(202));
    look.tell(of::PROCESS, 2, 201, &[("ProcessID", Number(201))]);
    assert_eq!(look.0.alive().count(), 2);
    // Its number may be given to another one.
    look.tell(of::PROCESS, 1, 5, &start(201, 5));
    assert!(!look.0.is_own(201));
}

#[test]
fn orders_of_usb_come_with_their_bytes() {
    let mut look = Look::new();
    let descriptor = Value::Bytes(vec![9, 2, 9, 0, 1, 1, 0, 0x80, 50]);
    let fields = [
        ("fid_UsbDevice", Number(7)),
        ("fid_idVendor", Number(0x1234)),
        ("fid_ConfigurationDescriptor", descriptor),
    ];
    look.tell(of::HUB, 6, 4, &fields);
    look.tell(
        of::UCX,
        6,
        4,
        &[
            ("fid_PipeHandle", Number(8)),
            ("fid_bEndpointAddress", Number(0x02)),
        ],
    );
    let mut fields = vec![
        ("fid_UsbDevice", Number(7)),
        ("fid_URB_Ptr", Number(1)),
        ("fid_PipeHandle", Number(8)),
        ("fid_URB_TransferBufferLength", Number(3)),
    ];
    assert_eq!(look.tell(of::UCX, 26, OWN, &fields), "");
    fields.push(("fid_IRP_NtStatus", Number(0)));
    assert_eq!(look.tell(of::UCX, 27, 4, &fields), "");
    fields.push(("fid_URB_TransferData", Value::Bytes(vec![1, 2, 3])));
    look.0.take(&Event::made(of::UCX, 29, 4, &fields));
    let all = look.0.said();
    assert!(matches!(&all[0].1, Record::Device(1, device) if device.vendor() == 0x1234));
    assert!(
        matches!(&all[1], (_, Record::Asks(1, 1, silobox_audit::Asks::Pipe(2)), b) if b == &[1, 2, 3])
    );
    assert!(matches!(&all[2].1, Record::Answers(1, 0, 3)));
}

#[test]
fn packets_of_bluetooth_come_with_their_way() {
    let mut look = Look::new();
    let packet = |kind, bytes: &[u8]| {
        [
            ("BIP_Type", Number(kind)),
            ("BIP_Data", Value::Bytes(bytes.to_vec())),
        ]
    };
    // An order, and what comes after it, by the hand of the system.
    let mut all = Vec::new();
    for kind in 1..=6 {
        look.0
            .take(&Event::made(of::RADIO, 402, 4, &packet(kind, &[1, 4])));
        all.extend(look.0.said().into_iter().map(|(_, record, bytes)| {
            let Record::Radio(goes) = record else {
                panic!("{record:?}")
            };
            (goes, bytes[0])
        }));
    }
    assert_eq!(
        all,
        [(true, 1), (false, 4), (false, 2), (true, 2), (false, 3)]
    );
}
