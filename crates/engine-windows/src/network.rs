//! The network of containers: one NAT network shared by all of them, managed by the Host
//! Compute Network service. It disappears when Windows restarts and is created when needed.

use std::ffi::c_void;
use std::io;
use std::net::Ipv4Addr;
use std::ptr::{NonNull, null_mut};

use serde_json::json;
use windows_sys::Win32::Foundation::{HCN_E_ENDPOINT_NOT_FOUND, HCN_E_NETWORK_NOT_FOUND};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::HostComputeNetwork::{
    HcnCloseEndpoint, HcnCloseNamespace, HcnCloseNetwork, HcnCreateEndpoint, HcnCreateNamespace,
    HcnCreateNetwork, HcnDeleteEndpoint, HcnDeleteNamespace, HcnDeleteNetwork, HcnModifyEndpoint,
    HcnModifyNamespace, HcnOpenEndpoint, HcnOpenNamespace, HcnOpenNetwork,
    HcnQueryEndpointProperties, HcnQueryNamespaceProperties,
};
use windows_sys::core::{GUID, PWSTR};

use crate::storage::format_guid;
use crate::timing::mark;
use crate::types::{Error, Port, Protocol};
use crate::win::wide;

/// Identifier of silobox's network, always the same.
const NETWORK: GUID = GUID::from_u128(0x51_10_b0_c5_7d_2e_4f_0a_9c_61_3b_8a_d4_e7_92_16);

/// What the service answers for a namespace that is not there: `ERROR_NOT_FOUND`.
const NOT_FOUND: i32 = 0x8007_0490_u32 as i32;

/// The connection is already in a namespace.
const ALREADY: i32 = 0x803b_002b_u32 as i32;

/// Copies a string of the COM allocator and frees it.
///
/// # Safety
/// `text` is null, or a NUL-terminated string from the COM allocator that nobody else frees.
unsafe fn take_com_string(text: PWSTR) -> String {
    if text.is_null() {
        return String::new();
    }
    // SAFETY: guaranteed by the caller; it is read before it is freed, once.
    unsafe {
        let length = (0..).take_while(|&i| *text.add(i) != 0).count();
        let copy = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        CoTaskMemFree(text.cast::<c_void>());
        copy
    }
}

fn parse_address(endpoint: &str) -> Option<(Ipv4Addr, u8)> {
    let endpoint: serde_json::Value = serde_json::from_str(endpoint).ok()?;
    let place = &endpoint["IpConfigurations"][0];
    let length = place["PrefixLength"].as_u64()?.try_into().ok()?;
    Some((place["IpAddress"].as_str()?.parse().ok()?, length))
}

/// Deletes silobox's network, if it is there. Containers must not be using it.
pub fn delete_network() -> Result<(), Error> {
    // SAFETY: the identifier is a constant and `record` is valid.
    let result = call("HcnDeleteNetwork", |record| unsafe {
        HcnDeleteNetwork(&NETWORK, record)
    });
    match result {
        Ok(()) | Err((HCN_E_NETWORK_NOT_FOUND, _)) => Ok(()),
        Err((_, error)) => Err(error),
    }
}

/// Calls `f` with room for the error record of the network service, and reads it.
fn call(name: &'static str, f: impl FnOnce(*mut PWSTR) -> i32) -> Result<(), (i32, Error)> {
    let mut record: PWSTR = null_mut();
    let code = f(&mut record);
    // SAFETY: the service returns a string from the COM allocator, or null.
    let details = unsafe { take_com_string(record) };
    if code < 0 {
        let error = Error::Compute {
            call: name,
            source: io::Error::from_raw_os_error(code),
            details,
        };
        return Err((code, error));
    }
    Ok(())
}

/// An open network.
struct Network(*mut c_void);

impl Drop for Network {
    fn drop(&mut self) {
        // SAFETY: opened by whoever made this value, closed once.
        unsafe { HcnCloseNetwork(self.0) };
    }
}

const NOT_SUPPORTED: i32 = 0x8007_0032_u32 as i32;

/// Opens silobox's network, creating it if it is not there. Not for two callers at once.
fn network() -> Result<Network, Error> {
    let mut handle = null_mut();
    // SAFETY: the identifier is a constant and the two pointers are writable.
    let opened = call("HcnOpenNetwork", |record| unsafe {
        HcnOpenNetwork(&NETWORK, &mut handle, record)
    });
    match opened {
        Ok(()) => return Ok(Network(handle)),
        Err((HCN_E_NETWORK_NOT_FOUND, _)) => {}
        Err((_, error)) => return Err(error),
    }
    let subnet = free_subnet(&routes()?)
        .ok_or_else(|| Error::Answer("no free range of addresses for the network".into()))?;
    let settings = json!({
        "SchemaVersion": {"Major": 2, "Minor": 0},
        "Name": "silobox",
        "Type": "NAT",
        // Not kept after a restart of Windows.
        "Flags": 8,
        "Ipams": [{
            "Type": "Static",
            "Subnets": [{
                "IpAddressPrefix": format!("{}/{}", subnet.address, subnet.length),
                "Routes": [{
                    "NextHop": Ipv4Addr::from_bits(subnet.address.to_bits() + 1),
                    "DestinationPrefix": "0.0.0.0/0",
                }],
            }],
        }],
    });
    // SAFETY: the text is NUL-terminated and the two pointers are writable.
    call("HcnCreateNetwork", |record| unsafe {
        HcnCreateNetwork(
            &NETWORK,
            wide(settings.to_string()).as_ptr(),
            &mut handle,
            record,
        )
    })
    .map_err(|(code, e)| match code {
        // `ERROR_NOT_SUPPORTED`, seen since the NAT service of Windows was restarted.
        NOT_SUPPORTED => Error::Answer(format!(
            "Windows cannot make networks with NAT now, which may take restarting it; \
             containers without network (--network none) still work. It says: {e}"
        )),
        _ => e,
    })?;
    Ok(Network(handle))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Subnet {
    address: Ipv4Addr,
    length: u8,
}

impl Subnet {
    fn overlaps(self, other: Self) -> bool {
        let shift = 32 - u32::from(self.length.min(other.length));
        let network = |s: Self| s.address.to_bits().checked_shr(shift).unwrap_or(0);
        network(self) == network(other)
    }
}

/// A private range that no route of the host leads to, so that neither the local network nor a
/// VPN loses addresses to the containers.
fn free_subnet(routes: &[Subnet]) -> Option<Subnet> {
    let large = (17..32).rev().map(|n| Subnet {
        address: Ipv4Addr::new(172, n, 240, 0),
        length: 20,
    });
    let small = (200..255).rev().map(|n| Subnet {
        address: Ipv4Addr::new(192, 168, n, 0),
        length: 24,
    });
    large.chain(small).find(|candidate| {
        // Wider routes stand for "everything else", such as those of a VPN for all traffic.
        !routes
            .iter()
            .any(|r| r.length >= 8 && r.overlaps(*candidate))
    })
}

fn routes() -> Result<Vec<Subnet>, Error> {
    // For Windows it is as any pointer, and here it cannot be used without looking at it.
    let mut table: Option<NonNull<MIB_IPFORWARD_TABLE2>> = None;
    // SAFETY: `table` is writable.
    let code = unsafe { GetIpForwardTable2(AF_INET, (&raw mut table).cast()) };
    if code != 0 {
        return Err(Error::Windows {
            call: "GetIpForwardTable2".into(),
            source: io::Error::from_raw_os_error(code as i32),
        });
    }
    let Some(table) = table.map(NonNull::as_ptr) else {
        return Ok(Vec::new());
    };
    // SAFETY: on success the table holds `NumEntries` rows, all for IPv4 as asked, and it is
    // freed once, after copying what is needed.
    unsafe {
        let rows = std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        let out = rows
            .iter()
            .map(|row| Subnet {
                address: Ipv4Addr::from_bits(u32::from_be(
                    row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr,
                )),
                length: row.DestinationPrefix.PrefixLength,
            })
            .collect();
        FreeMibTable(table.cast());
        Ok(out)
    }
}

/// The connection of one container. Dropping it disconnects it and closes its ports.
pub struct Connection {
    id: GUID,
}

impl Connection {
    /// Prepares the connection of a new container to the network, with `ports` published. `id` is the
    /// container's number. Not for two callers at once.
    pub fn new(id: u128, ports: &[Port]) -> Result<Self, Error> {
        let network = network()?;
        mark("open network");
        let id = GUID::from_u128(id);
        // Made first, so that dropping it cleans up whatever is created below.
        let connection = Self { id };

        let namespace = json!({"SchemaVersion": {"Major": 2, "Minor": 0}, "Type": "Host"});
        let mut handle = null_mut();
        // SAFETY: the text is NUL-terminated and the pointers are valid.
        call("HcnCreateNamespace", |record| unsafe {
            HcnCreateNamespace(
                &id,
                wide(namespace.to_string()).as_ptr(),
                &mut handle,
                record,
            )
        })
        .map_err(|(_, e)| e)?;
        drop(Namespace(handle));
        mark("HcnCreateNamespace");

        let endpoint = endpoint(&connection.namespace(), ports);
        let mut handle = null_mut();
        // SAFETY: the network is open, the text NUL-terminated and the pointers valid.
        call("HcnCreateEndpoint", |record| unsafe {
            HcnCreateEndpoint(network.0, &id, wide(endpoint).as_ptr(), &mut handle, record)
        })
        .map_err(|(_, e)| e)?;
        // SAFETY: just created, closed once. The endpoint itself stays.
        unsafe { HcnCloseEndpoint(handle) };
        mark("HcnCreateEndpoint");
        Ok(connection)
    }

    /// Plugs it into its namespace. Windows takes much longer to do this while it creates the
    /// container than on one that already exists.
    pub fn attach(&self) -> Result<(), Error> {
        let mut handle = null_mut();
        // SAFETY: the identifier and the two pointers are valid.
        call("HcnOpenNamespace", |record| unsafe {
            HcnOpenNamespace(&self.id, &mut handle, record)
        })
        .map_err(|(_, e)| e)?;
        let namespace = Namespace(handle);
        let request = json!({
            "ResourceType": "Endpoint",
            "RequestType": "Add",
            "Settings": {"EndpointId": format_guid(&self.id)},
        });
        let request = wide(request.to_string());
        // While the service is still deleting the connection of another container, it may not find
        // one that has just been made.
        const TIMES: u32 = 20;
        let mut left = TIMES;
        loop {
            // SAFETY: the namespace is open, the text NUL-terminated and `record` valid.
            let added = call("HcnModifyNamespace", |record| unsafe {
                HcnModifyNamespace(namespace.0, request.as_ptr(), record)
            });
            match added {
                Err((NOT_FOUND, _)) if left > 0 => left -= 1,
                // The one before did it, although it said that it had not.
                Err((ALREADY, _)) if left < TIMES => return Ok(()),
                other => return other.map_err(|(_, e)| e),
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    /// Its address in the network.
    pub fn address(&self) -> Result<Ipv4Addr, Error> {
        Ok(self.place()?.0)
    }

    /// Only lets these others of the network reach it, and it them, or all those that let it if there
    /// is no list. If `inside`, it does not reach anything else either: neither this computer nor what
    /// there is out of it.
    pub fn fence(&self, near: Option<&[Ipv4Addr]>, inside: bool) -> Result<(), Error> {
        let (address, length) = self.place()?;
        let subnet = Subnet { address, length };
        let rules = near.map_or_else(Vec::new, |near| fence(subnet, near, inside));
        let request = json!({
            "ResourceType": "Policy",
            // In the place of all those of this kind that there are.
            "RequestType": "Update",
            "Settings": {"Policies": rules},
        });
        let mut handle = null_mut();
        // SAFETY: the identifier and the two pointers are valid.
        call("HcnOpenEndpoint", |record| unsafe {
            HcnOpenEndpoint(&self.id, &mut handle, record)
        })
        .map_err(|(_, e)| e)?;
        // SAFETY: the endpoint is open, the text NUL-terminated and `record` valid.
        let changed = call("HcnModifyEndpoint", |record| unsafe {
            HcnModifyEndpoint(handle, wide(request.to_string()).as_ptr(), record)
        });
        // SAFETY: opened above, closed once.
        unsafe { HcnCloseEndpoint(handle) };
        mark("HcnModifyEndpoint");
        changed.map_err(|(_, e)| e)
    }

    /// Its address, and how much of it is that of the network.
    fn place(&self) -> Result<(Ipv4Addr, u8), Error> {
        let mut handle = null_mut();
        // SAFETY: the identifier and the two pointers are valid.
        call("HcnOpenEndpoint", |record| unsafe {
            HcnOpenEndpoint(&self.id, &mut handle, record)
        })
        .map_err(|(_, e)| e)?;
        let mut text: PWSTR = null_mut();
        // Without the version it answers in another format.
        let query = wide(r#"{"SchemaVersion":{"Major":2,"Minor":0}}"#);
        // SAFETY: the endpoint is open, the query NUL-terminated and the pointers valid.
        let asked = call("HcnQueryEndpointProperties", |record| unsafe {
            HcnQueryEndpointProperties(handle, query.as_ptr(), &mut text, record)
        });
        // SAFETY: opened above, closed once.
        unsafe { HcnCloseEndpoint(handle) };
        // SAFETY: the service returns a string from the COM allocator, or null.
        let text = unsafe { take_com_string(text) };
        asked.map_err(|(_, e)| e)?;
        parse_address(&text).ok_or_else(|| Error::Answer(format!("no address: {text}")))
    }

    /// Leaves it for [`discard_connection`] to delete.
    pub fn leave(self) {
        std::mem::forget(self);
    }

    /// Identifier of the network namespace the container is to run in.
    pub fn namespace(&self) -> String {
        format_guid(&self.id)
    }
}

/// Number of the network compartment of the container `id`: the interfaces, addresses and
/// routes that its programs see.
pub(crate) fn compartment(id: u128) -> Result<u32, Error> {
    let id = GUID::from_u128(id);
    let mut handle = null_mut();
    // SAFETY: the identifier and the two pointers are valid.
    call("HcnOpenNamespace", |record| unsafe {
        HcnOpenNamespace(&id, &mut handle, record)
    })
    .map_err(|(_, e)| e)?;
    let namespace = Namespace(handle);
    let mut text: PWSTR = null_mut();
    let query = wide(r#"{"SchemaVersion":{"Major":2,"Minor":0}}"#);
    // SAFETY: the namespace is open, the query NUL-terminated and the pointers valid.
    let asked = call("HcnQueryNamespaceProperties", |record| unsafe {
        HcnQueryNamespaceProperties(namespace.0, query.as_ptr(), &mut text, record)
    });
    // SAFETY: the service returns a string from the COM allocator, or null.
    let text = unsafe { take_com_string(text) };
    asked.map_err(|(_, e)| e)?;
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|answer| answer["NamespaceId"].as_u64()?.try_into().ok())
        // The first one is that of the computer.
        .filter(|&number| number > 1)
        .ok_or_else(|| Error::Answer(format!("no compartment: {text}")))
}

struct Namespace(*mut c_void);

impl Drop for Namespace {
    fn drop(&mut self) {
        // SAFETY: opened by whoever made this value, closed once.
        unsafe { HcnCloseNamespace(self.0) };
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Err(e) = disconnect(&self.id) {
            eprintln!("silobox: cleaning up: {e}");
        }
    }
}

/// Deletes what is left of the connection of container `id`, if anything.
pub fn discard_connection(id: u128) -> Result<(), Error> {
    disconnect(&GUID::from_u128(id))
}

fn disconnect(id: &GUID) -> Result<(), Error> {
    // SAFETY: the identifier and `record` are valid.
    let endpoint = call("HcnDeleteEndpoint", |record| unsafe {
        HcnDeleteEndpoint(id, record)
    });
    mark("HcnDeleteEndpoint");
    // SAFETY: as above.
    let namespace = call("HcnDeleteNamespace", |record| unsafe {
        HcnDeleteNamespace(id, record)
    });
    mark("HcnDeleteNamespace");
    for result in [endpoint, namespace] {
        match result {
            Ok(()) | Err((HCN_E_ENDPOINT_NOT_FOUND | NOT_FOUND, _)) => {}
            Err((_, error)) => return Err(error),
        }
    }
    Ok(())
}

/// The rules for who may be reached. The first ones, by their number, go before.
fn fence(subnet: Subnet, near: &[Ipv4Addr], inside: bool) -> Vec<serde_json::Value> {
    let mut rules = Vec::new();
    let mut rule = |priority: u16, action: &str, whom: &str| {
        for direction in ["In", "Out"] {
            rules.push(json!({
                "Type": "ACL",
                "Settings": {
                    "Action": action,
                    "Direction": direction,
                    "RemoteAddresses": whom,
                    "RuleType": "Switch",
                    "Priority": priority,
                },
            }));
        }
    };
    if !near.is_empty() {
        let near: Vec<_> = near.iter().map(|ip| format!("{ip}/32")).collect();
        rule(100, "Allow", &near.join(","));
    }
    if !inside {
        let bits = u32::MAX
            .checked_shl(32 - u32::from(subnet.length))
            .unwrap_or(0);
        let first = subnet.address.to_bits() & bits;
        // The way out, which is this computer.
        rule(
            200,
            "Allow",
            &format!("{}/32", Ipv4Addr::from_bits(first + 1)),
        );
        rule(
            300,
            "Block",
            &format!("{}/{}", Ipv4Addr::from_bits(first), subnet.length),
        );
        rule(400, "Allow", "0.0.0.0/0");
    }
    // Also in the version 6, of which they only have the addresses that reach those beside them.
    rule(500, "Block", "");
    rules
}

/// The service fills in the address and the name servers, which are those of the host.
fn endpoint(name: &str, ports: &[Port]) -> String {
    let policies: Vec<_> = ports
        .iter()
        .map(|port| {
            json!({
                "Type": "PortMapping",
                "Settings": {
                    "Protocol": match port.protocol {
                        Protocol::Tcp => 6,
                        Protocol::Udp => 17,
                    },
                    "InternalPort": port.container,
                    "ExternalPort": port.host,
                },
            })
        })
        .collect();
    json!({
        "SchemaVersion": {"Major": 2, "Minor": 0},
        "Name": name,
        // Without it the service fails, although it is also given the network itself.
        "HostComputeNetwork": format_guid(&NETWORK),
        "Policies": policies,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subnet(a: u8, b: u8, c: u8, length: u8) -> Subnet {
        Subnet {
            address: Ipv4Addr::new(a, b, c, 0),
            length,
        }
    }

    #[test]
    fn the_subnet_avoids_every_route() {
        assert_eq!(free_subnet(&[]), Some(subnet(172, 31, 240, 20)));
        // A narrower route inside, one around, and the ones for everything.
        let routes = [
            subnet(172, 31, 250, 24),
            subnet(172, 28, 0, 14),
            subnet(0, 0, 0, 0),
            subnet(128, 0, 0, 1),
        ];
        assert_eq!(free_subnet(&routes), Some(subnet(172, 27, 240, 20)));
        assert_eq!(
            free_subnet(&[subnet(172, 16, 0, 12)]),
            Some(subnet(192, 168, 254, 24))
        );
        assert_eq!(
            free_subnet(&[subnet(172, 16, 0, 12), subnet(192, 168, 0, 16)]),
            None
        );
    }

    #[test]
    fn the_host_has_routes() {
        let routes = routes().unwrap();
        assert!(routes.contains(&subnet(127, 0, 0, 8)));
    }

    #[test]
    fn the_address_is_read() {
        let text = r#"{"IpConfigurations":[{"IpAddress":"172.31.240.7","PrefixLength":20}]}"#;
        assert_eq!(
            parse_address(text),
            Some((Ipv4Addr::new(172, 31, 240, 7), 20))
        );
        assert_eq!(parse_address("{}"), None);
    }

    #[test]
    fn only_those_near_are_let_in() {
        let place = Subnet {
            address: Ipv4Addr::new(172, 31, 250, 28),
            length: 20,
        };
        let all = |near: &[Ipv4Addr], inside| {
            let rules = fence(place, near, inside);
            let text =
                |r: &serde_json::Value, key: &str| r["Settings"][key].as_str().map(String::from);
            assert!(
                rules
                    .chunks(2)
                    .all(|two| text(&two[0], "Direction") != text(&two[1], "Direction"))
            );
            let one = |r| {
                format!(
                    "{} {}",
                    text(r, "Action").unwrap(),
                    text(r, "RemoteAddresses").unwrap()
                )
            };
            rules.iter().step_by(2).map(one).collect::<Vec<_>>()
        };
        let near = [
            Ipv4Addr::new(172, 31, 240, 9),
            Ipv4Addr::new(172, 31, 241, 1),
        ];
        let them = "Allow 172.31.240.9/32,172.31.241.1/32";
        assert_eq!(all(&near, true), [them, "Block "]);
        assert_eq!(all(&[], true), ["Block "]);
        let open = [
            "Allow 172.31.240.1/32",
            "Block 172.31.240.0/20",
            "Allow 0.0.0.0/0",
            "Block ",
        ];
        assert_eq!(all(&[], false), open);
        assert_eq!(all(&near, false)[1..], open);
    }

    #[test]
    fn ports_are_published() {
        let port = Port {
            address: None,
            host: 8080,
            container: 80,
            protocol: Protocol::Udp,
        };
        let text = endpoint("n", &[port]);
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        let settings = &json["Policies"][0]["Settings"];
        assert_eq!(settings["Protocol"], 17);
        assert_eq!(settings["ExternalPort"], 8080);
        assert_eq!(settings["InternalPort"], 80);
    }
}
