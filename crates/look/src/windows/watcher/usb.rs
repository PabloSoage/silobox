//! What goes to the devices of USB, as the driver of their controller tells it.

use std::collections::HashMap;

use silobox_audit::{Asks, Record};
use silobox_common::UsbDevice;
use silobox_engine_windows::Event;

/// The most orders that are remembered until they end.
const MOST: usize = 50_000;

#[derive(Default)]
pub struct Usb {
    /// The devices by what the driver knows them by, with the number that they get here.
    devices: HashMap<u64, (u32, UsbDevice)>,
    /// The end of the device that each pipe leads to.
    pipes: HashMap<u64, u8>,
    /// The devices that the program has used.
    used: Vec<u32>,
    /// What it has asked and has not ended.
    waiting: HashMap<u64, Order>,
    last: u64,
}

struct Order {
    device: u64,
    what: Asks,
    /// Whether the bytes come from the device.
    comes: bool,
    /// How it ended, if only its bytes are missing.
    ended: Option<(i32, usize)>,
}

type Said = Vec<(u64, Record, Vec<u8>)>;

impl Usb {
    /// Somebody says what is plugged.
    pub fn device(&mut self, event: &Event) {
        let number = |name| event.number(name).unwrap_or(0);
        let Some(id) = event
            .number("fid_UsbDevice")
            .filter(|_| matches!(event.id, 6 | 43))
        else {
            return;
        };
        let two = |name| (number(name) as u16).to_le_bytes();
        let one = |name| number(name) as u8;
        let mut descriptors = vec![18, 1];
        descriptors.extend(two("fid_bcdUSB"));
        for name in [
            "fid_bDeviceClass",
            "fid_bDeviceSubClass",
            "fid_bDeviceProtocol",
            "fid_bMaxPacketSize0",
        ] {
            descriptors.push(one(name));
        }
        for name in ["fid_idVendor", "fid_idProduct", "fid_bcdDevice"] {
            descriptors.extend(two(name));
        }
        for name in [
            "fid_iManufacturer",
            "fid_iProduct",
            "fid_iSerialNumber",
            "fid_bNumConfigurations",
        ] {
            descriptors.push(one(name));
        }
        let configuration = event
            .bytes("fid_ConfigurationDescriptor")
            .unwrap_or_default();
        descriptors.extend(configuration);
        let text = event
            .text("fid_DeviceDescription")
            .filter(|t| !t.is_empty());
        let address = self
            .devices
            .get(&id)
            .map_or(self.devices.len() as u32 + 1, |d| d.0);
        let device = UsbDevice {
            bus: 1,
            address: address as u8,
            ports: vec![one("fid_PortNumber")],
            configuration: configuration.get(5).copied().unwrap_or(1),
            descriptors,
            texts: [None, text.map(str::to_owned), None],
            ..UsbDevice::default()
        };
        self.devices.insert(id, (address, device));
    }

    pub fn take(&mut self, event: &Event, is_own: bool, time: u64, said: &mut Said) {
        let number = |name| event.number(name);
        if let (Some(pipe), Some(end)) = (number("fid_PipeHandle"), number("fid_bEndpointAddress"))
        {
            self.pipes.insert(pipe, end as u8);
        }
        let (Some(id), Some(device)) = (number("fid_URB_Ptr"), number("fid_UsbDevice")) else {
            return;
        };
        let Some(status) = number("fid_IRP_NtStatus") else {
            // It begins. Those of the drivers go in the name of the system.
            if is_own
                && self.waiting.len() < MOST
                && let Some(order) = self.order(event, device)
            {
                self.waiting.insert(id, order);
            }
            return;
        };
        let Some(order) = self.waiting.get_mut(&id) else {
            return;
        };
        let size = number("fid_URB_TransferBufferLength").unwrap_or(0) as usize;
        let status = if status == 0 { 0 } else { -5 };
        match event.bytes("fid_URB_TransferData") {
            None if size > 0 && order.ended.is_none() => order.ended = Some((status, size)),
            bytes => {
                let bytes = bytes.unwrap_or_default().to_vec();
                if let Some(order) = self.waiting.remove(&id) {
                    self.ends(order, time, (status, size.max(bytes.len())), &bytes, said);
                }
            }
        }
    }

    fn order(&self, event: &Event, device: u64) -> Option<Order> {
        let number = |name| event.number(name);
        let comes = number("fid_URB_TransferFlags").unwrap_or(0) & 1 != 0;
        if let Some(kind) = number("fid_URB_Setup_bmRequestType") {
            let two = |name| (number(name).unwrap_or(0) as u16).to_le_bytes();
            let ([v0, v1], [i0, i1], [l0, l1]) = (
                two("fid_URB_Setup_wValue"),
                two("fid_URB_Setup_wIndex"),
                two("fid_URB_Setup_wLength"),
            );
            let asks = number("fid_URB_Setup_bRequest")? as u8;
            let what = Asks::Control([kind as u8, asks, v0, v1, i0, i1, l0, l1]);
            return Some(Order {
                device,
                what,
                comes: kind & 0x80 != 0,
                ended: None,
            });
        }
        // Something to be moved; the others are only for the driver.
        number("fid_URB_TransferBufferLength")?;
        let pipe = number("fid_URB_PipeHandle").or(number("fid_PipeHandle"))?;
        let given = self
            .pipes
            .get(&pipe)
            .or_else(|| self.pipes.get(&number("fid_PipeHandle")?));
        let end = given.copied().unwrap_or(if comes { 0x80 } else { 0 });
        let is_timed = event.get("fid_URB_StartFrame").is_some();
        let what = if is_timed {
            Asks::Timed(end)
        } else {
            Asks::Pipe(end)
        };
        let comes = comes || end & 0x80 != 0;
        Some(Order {
            device,
            what,
            comes,
            ended: None,
        })
    }

    fn ends(
        &mut self,
        order: Order,
        time: u64,
        (status, size): (i32, usize),
        bytes: &[u8],
        said: &mut Said,
    ) {
        let Some((number, device)) = self.devices.get(&order.device) else {
            return;
        };
        if !self.used.contains(number) {
            self.used.push(*number);
            said.push((
                time,
                Record::Device(*number, Box::new(device.clone())),
                Vec::new(),
            ));
        }
        self.last += 1;
        let (goes, came) = if order.comes {
            (&[][..], bytes)
        } else {
            (bytes, &[][..])
        };
        said.push((
            time,
            Record::Asks(*number, self.last, order.what),
            goes.to_vec(),
        ));
        said.push((
            time,
            Record::Answers(self.last, status, size),
            came.to_vec(),
        ));
    }

    /// Tells those whose bytes never came.
    pub fn finish(&mut self, time: u64, said: &mut Said) {
        for (_, order) in std::mem::take(&mut self.waiting) {
            let ended = order.ended.unwrap_or((0, 0));
            self.ends(order, time, ended, &[], said);
        }
    }
}
