//! Networks that are those of a card of this computer: its containers are in them as other computers
//! would be, with addresses of theirs. Only Linux can do it, and for root.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use silobox_engine_linux::Lan;

use crate::arguments::UsageError;

/// What is said of one of those networks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Card {
    pub lan: Lan,
    /// The first address of the network. How many bits all have in common is in the other.
    pub subnet: Ipv4Addr,
    /// The addresses to choose from for those that do not say one: the first, and its bits.
    pub range: (Ipv4Addr, u8),
}

/// What somebody writes about it.
#[derive(Debug, Default)]
pub struct Said<'a> {
    pub driver: &'a str,
    pub options: BTreeMap<String, String>,
    pub subnet: Option<&'a str>,
    pub gateway: Option<&'a str>,
    pub range: Option<&'a str>,
}

/// The first address of a range, or its last one, with that many bits in common.
fn end(address: Ipv4Addr, bits: u8, last: bool) -> u32 {
    let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
    let first = u32::from(address) & mask;
    if last { first | !mask } else { first }
}

fn range(text: &str) -> Option<(Ipv4Addr, u8)> {
    let (address, bits) = text.split_once('/')?;
    let bits = bits.parse().ok().filter(|b| (8..=30).contains(b))?;
    let address: Ipv4Addr = address.parse().ok()?;
    Some((end(address, bits, false).into(), bits))
}

impl Card {
    pub fn read(said: &Said) -> Result<Self, UsageError> {
        let failed = |why: String| Err(UsageError(why));
        let driver = said.driver;
        let mut options = said.options.clone();
        let Some(parent) = options.remove("parent") else {
            return failed(format!(
                "a network of {driver} needs -o parent=CARD, or CARD.VLAN, such as eth0.20"
            ));
        };
        let modes = ["macvlan_mode", "ipvlan_mode"].map(|m| options.remove(m));
        if modes.iter().flatten().any(|m| m != "bridge" && m != "l2") {
            return failed(
                "only the usual mode is known: bridge for macvlan, l2 for ipvlan".into(),
            );
        }
        if let Some(other) = options.keys().next() {
            return failed(format!("a network has no option {other}"));
        }
        let (parent, vlan) = match parent.rsplit_once('.') {
            Some((card, number)) if number.parse::<u16>().is_ok() => {
                let number = number.parse().ok().filter(|n| (1..=4094).contains(n));
                let Some(number) = number else {
                    return failed(format!("{parent}: a VLAN has a number from 1 to 4094"));
                };
                (card.to_owned(), Some(number))
            }
            _ => (parent, None),
        };
        // Linux takes 15 letters, and the one of a VLAN has its number too.
        let room = if vlan.is_some() { 10 } else { 15 };
        let is_good = |b: u8| b.is_ascii_alphanumeric() || b"-_.@".contains(&b);
        if parent.is_empty() || parent.len() > room || !parent.bytes().all(is_good) {
            return failed(format!("{parent}: not the name of a card"));
        }
        let wrong = |what: &str| UsageError(format!("{what}: such as 192.168.1.0/24"));
        let subnet = said.subnet.and_then(range);
        let (subnet, bits) =
            subnet.ok_or_else(|| wrong("a network of a card needs --subnet, that of the card"))?;
        let card = Self {
            range: match said.range {
                Some(text) => range(text).ok_or_else(|| wrong("not a range for --ip-range"))?,
                None => (subnet, bits),
            },
            lan: Lan {
                shares_address: driver == "ipvlan",
                parent,
                vlan,
                bits,
                gateway: match said.gateway.map(str::parse) {
                    Some(Err(_)) => return failed("--gateway: not an address".into()),
                    Some(Ok(ip)) => Some(ip),
                    None => None,
                },
            },
            subnet,
        };
        let last = Ipv4Addr::from(end(card.range.0, card.range.1, true));
        let ends = [Some(card.range.0), Some(last), card.lan.gateway];
        if let Some(out) = ends.into_iter().flatten().find(|ip| !card.has(*ip)) {
            return failed(format!("{out} is not in {subnet}/{bits}"));
        }
        Ok(card)
    }

    /// Whether an address is of the network.
    fn has(&self, address: Ipv4Addr) -> bool {
        end(address, self.lan.bits, false) == u32::from(self.subnet)
    }

    /// Whether a container can have an address: neither the first nor the last one, nor that of the
    /// gateway.
    fn is_free(&self, address: Ipv4Addr) -> bool {
        let ends = [false, true].map(|last| end(self.subnet, self.lan.bits, last));
        self.has(address)
            && !ends.contains(&u32::from(address))
            && self.lan.gateway != Some(address)
    }

    /// The address for a container: the one that it wants, or the first that nobody has. Of the
    /// other computers of the network this one knows nothing.
    pub fn choose(
        &self,
        wanted: Option<Ipv4Addr>,
        is_taken: impl Fn(Ipv4Addr) -> bool,
    ) -> Result<Ipv4Addr, String> {
        if let Some(wanted) = wanted {
            return match (self.is_free(wanted), is_taken(wanted)) {
                (false, _) => Err(format!(
                    "{wanted} is not for a container of {}/{}",
                    self.subnet, self.lan.bits
                )),
                (true, true) => Err(format!("another container has the address {wanted}")),
                _ => Ok(wanted),
            };
        }
        let (first, last) = (
            end(self.range.0, self.range.1, false),
            end(self.range.0, self.range.1, true),
        );
        (first..=last)
            .map(Ipv4Addr::from)
            .find(|ip| self.is_free(*ip) && !is_taken(*ip))
            .ok_or_else(|| "there are no free addresses in that network".into())
    }
}

/// Whether there is any of these networks, for root in Linux. Nobody else can have them.
pub fn is_used() -> bool {
    #[cfg(target_os = "linux")]
    if silobox_host::is_root() {
        let files = std::fs::read_dir("/var/lib/silobox/networks");
        return files.into_iter().flatten().flatten().any(|file| {
            let text = std::fs::read_to_string(file.path());
            text.is_ok_and(|t| t.contains("\"card\""))
        });
    }
    false
}

/// Why this computer cannot have such networks, if it cannot.
pub fn refusal() -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    if silobox_host::is_root() && !silobox_engine_linux::is_plain() {
        return None;
    }
    Some("only root in Linux can put containers in the network of a card")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(parent: &str, subnet: &str, range: Option<&str>) -> Result<Card, UsageError> {
        Card::read(&Said {
            driver: "macvlan",
            options: [("parent".into(), parent.into())].into(),
            subnet: Some(subnet),
            gateway: Some("192.168.1.1"),
            range,
        })
    }

    #[test]
    fn addresses_are_of_the_network() {
        let card = read("eth0.20", "192.168.1.77/24", Some("192.168.1.0/30")).unwrap();
        assert_eq!(
            (card.lan.parent.as_str(), card.lan.vlan),
            ("eth0", Some(20))
        );
        assert_eq!(card.subnet, Ipv4Addr::new(192, 168, 1, 0));
        let ip = |n| Ipv4Addr::new(192, 168, 1, n);
        // Neither the network nor the gateway.
        assert_eq!(card.choose(None, |_| false), Ok(ip(2)));
        assert_eq!(card.choose(None, |a| a == ip(2)), Ok(ip(3)));
        assert!(card.choose(None, |_| true).is_err());
        assert_eq!(card.choose(Some(ip(200)), |_| false), Ok(ip(200)));
        for bad in [ip(0), ip(1), ip(255), Ipv4Addr::new(192, 168, 2, 9)] {
            assert!(card.choose(Some(bad), |_| false).is_err(), "{bad}");
        }
    }

    #[test]
    fn what_makes_no_sense_is_refused() {
        assert_eq!(
            read("br-lan.x", "192.168.1.0/24", None).unwrap().lan.vlan,
            None
        );
        for (parent, subnet, range) in [
            ("eth0.0", "192.168.1.0/24", None),
            ("eth0.4095", "192.168.1.0/24", None),
            ("", "192.168.1.0/24", None),
            ("a b", "192.168.1.0/24", None),
            ("a-very-long-name.7", "192.168.1.0/24", None),
            ("eth0", "192.168.1.0", None),
            ("eth0", "192.168.1.0/31", None),
            ("eth0", "10.0.0.0/8", None),
            ("eth0", "192.168.1.0/24", Some("192.168.0.0/16")),
        ] {
            assert!(read(parent, subnet, range).is_err(), "{parent} {subnet}");
        }
    }
}
