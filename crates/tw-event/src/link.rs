//! What the wire below the IP layer says: hardware addresses and VLANs.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// A hardware (MAC) address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// Set on addresses that no maker gave out, such as the ones phones
    /// make up for each network.
    pub fn is_local(self) -> bool {
        self.0[0] & 2 != 0
    }

    /// Set on broadcast and multicast: not one device.
    pub fn is_group(self) -> bool {
        self.0[0] & 1 != 0
    }
}

impl FromStr for Mac {
    type Err = ();

    /// Six pairs of hexadecimal digits with `:` or `-` between them.
    fn from_str(s: &str) -> Result<Mac, ()> {
        let mut out = [0; 6];
        let mut parts = s.split([':', '-']);
        for b in &mut out {
            let p = parts.next().ok_or(())?;
            if p.len() != 2 || !p.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(());
            }
            *b = u8::from_str_radix(p, 16).map_err(|_| ())?;
        }
        parts.next().is_none().then_some(Mac(out)).ok_or(())
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Mac, D::Error> {
        let s = String::deserialize(d)?;
        s.parse()
            .map_err(|()| serde::de::Error::custom("not a hardware address"))
    }
}

/// The link layer of an event with a flow, as seen where the traffic was
/// captured. The hardware address of an endpoint in another network is that
/// of the router, not of the device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize)]
pub struct Link {
    pub src_mac: Option<Mac>,
    pub dst_mac: Option<Mac>,
    /// The outer VLAN, if the frame was tagged.
    pub vlan: Option<u16>,
    pub inner_vlan: Option<u16>,
}

impl Link {
    /// `None` when nothing is known.
    pub fn known(self) -> Option<Link> {
        (self != Link::default()).then_some(self)
    }
}

/// One DHCP exchange. Names are whatever the device calls itself: anyone can
/// choose any, so they prove nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize)]
pub struct Dhcp {
    pub client_mac: Option<Mac>,
    /// The address the server gave.
    pub assigned: Option<std::net::IpAddr>,
    pub requested: Option<std::net::IpAddr>,
    /// The address the client sent from.
    pub client: Option<std::net::IpAddr>,
    pub server: Option<std::net::IpAddr>,
    pub host_name: Option<String>,
    pub client_fqdn: Option<String>,
    pub lease_secs: Option<u64>,
    /// `DISCOVER`, `OFFER`, `REQUEST`, `ACK`, ... in order.
    pub messages: Vec<String>,
}

/// The device an event is about, in the words of what reported it, for events
/// without a flow. Never the reporter itself.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize)]
pub struct Client {
    pub mac: Option<Mac>,
    pub addr: Option<std::net::IpAddr>,
    /// What the device calls itself. It can choose any name.
    pub host_name: Option<String>,
    /// Its name with the reporter. Often only a copy of `host_name`.
    pub alias: Option<String>,
}

impl Client {
    /// `None` when nothing is known.
    pub fn known(self) -> Option<Client> {
        (self != Client::default()).then_some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardware_addresses() {
        let m: Mac = "02:00:5E:10:00:ff".parse().unwrap();
        assert_eq!(m.to_string(), "02:00:5e:10:00:ff");
        assert_eq!("02-00-5e-10-00-ff".parse(), Ok(m));
        assert!(m.is_local() && !m.is_group());
        for bad in [
            "",
            "-",
            "02:00:5e:10:00",
            "02:00:5e:10:00:ff:01",
            "2:0:5e:10:0:ff",
            "+2:00:5e:10:00:ff",
            "zz:00:5e:10:00:ff",
        ] {
            assert_eq!(bad.parse::<Mac>(), Err(()), "{bad}");
        }
    }
}
