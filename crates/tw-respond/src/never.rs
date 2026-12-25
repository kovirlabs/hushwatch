//! What is never touched. One address, network or hardware address on each
//! line; what follows a `#` is a remark. A line that cannot be read makes the
//! whole list unreadable, because it may be the one that matters.

use ipnet::IpNet;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use tw_event::{Mac, clean};

/// Largest list, in bytes.
const MOST: u64 = 1 << 20;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Never {
    nets: Vec<(IpNet, String)>,
    macs: Vec<(Mac, String)>,
}

/// IPv4 stays IPv4 however it is written.
fn plain(a: IpAddr) -> IpAddr {
    match a {
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or(a, IpAddr::V4),
        a => a,
    }
}

impl Never {
    pub fn parse(text: &str) -> Result<Never, String> {
        let mut out = Never::default();
        for (n, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let entry = line.split('#').next().unwrap_or("").trim();
            if entry.is_empty() {
                continue;
            }
            let named = clean(line.trim(), 80);
            if let Ok(a) = entry.parse::<IpAddr>() {
                out.nets.push((plain(a).into(), named));
            } else if let Ok(net) = entry.parse::<IpNet>() {
                if plain(net.addr()) != net.addr() {
                    return Err(format!("line {}: write it as an IPv4 network", n + 1));
                }
                out.nets.push((net.trunc(), named));
            } else if let Ok(m) = entry.parse::<Mac>() {
                out.macs.push((m, named));
            } else {
                return Err(format!(
                    "line {}: {:?} is no address, network or hardware address",
                    n + 1,
                    clean(entry, 60)
                ));
            }
        }
        // Hardware addresses alone protect nothing in tier 1.
        if out.nets.is_empty() {
            return Err("it names no address and no network".into());
        }
        Ok(out)
    }

    pub fn read(p: &Path) -> Result<Never, String> {
        let read = || {
            let mut s = String::new();
            let f = std::fs::File::open(p)?;
            f.take(MOST + 1).read_to_string(&mut s)?;
            Ok::<_, std::io::Error>(s)
        };
        let named = |e| format!("the never-touch list {}: {e}", p.display());
        let s = read().map_err(|e| named(e.to_string()))?;
        if s.len() as u64 > MOST {
            return Err(named("it is too long".into()));
        }
        Never::parse(&s).map_err(named)
    }

    /// The line that protects this address or hardware address.
    pub fn covers(&self, a: IpAddr, mac: Option<Mac>) -> Option<&str> {
        let a = plain(a);
        let net = self.nets.iter().find(|(n, _)| n.contains(&a));
        let dev = || self.macs.iter().find(|(m, _)| Some(*m) == mac);
        (net.map(|x| &x.1).or_else(|| dev().map(|x| &x.1))).map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.nets.len() + self.macs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_networks_and_hardware() {
        let n = Never::parse(
            "# mine\n\n8.8.8.8 # names\n9.9.9.77/24\n::ffff:1.1.1.1\n2a00:1::/32\n02:00:00:00:00:01\n",
        )
        .unwrap();
        assert_eq!(n.len(), 5);
        let hit = |a: &str| n.covers(a.parse().unwrap(), None).map(str::to_string);
        assert_eq!(hit("8.8.8.8").unwrap(), "8.8.8.8 # names");
        for a in ["9.9.9.1", "1.1.1.1", "::ffff:8.8.8.8", "2a00:1:5::1"] {
            assert!(hit(a).is_some(), "{a}");
        }
        assert_eq!(hit("8.8.8.9"), None);
        let mac = "02:00:00:00:00:01".parse().ok();
        assert!(n.covers("7.7.7.7".parse().unwrap(), mac).is_some());
    }

    #[test]
    fn a_list_that_says_nothing_or_is_wrong_is_no_list() {
        for bad in [
            "",
            "# only words\n",
            "8.8.8.8\n8.8.8\n",
            "8.8.8.8 9.9.9.9",
            "8.8.8.8/33",
            "router\n8.8.8.8",
            "02:00:00:00:00:01",
            "::ffff:8.8.8.0/120",
            "8.8.8.8,",
        ] {
            assert!(Never::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Never::read(Path::new("/nonexistent")).is_err());
        assert!(Never::read(Path::new("/")).is_err());
    }
}
