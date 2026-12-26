//! What is never a hit, whatever a list says: a list with mistakes, or one that
//! somebody has tampered with, must not brand the router, a resolver or half of
//! the internet.

use crate::config::Settings;
use crate::name;
use ipnet::IpNet;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::net::IpAddr;

/// Why an entry is not used.
pub type Why = &'static str;

/// Names that only this home knows, or that are no names of hosts.
const HERE: [&str; 8] = [
    "local",
    "localhost",
    "lan",
    "home",
    "internal",
    "localdomain",
    "arpa",
    "invalid",
];

pub struct Never {
    internal: Vec<IpNet>,
    networks: Vec<IpNet>,
    shared: Vec<IpNet>,
    /// With `true` for all names under it, too.
    names: HashMap<String, bool>,
}

/// Private, loopback, link-local, multicast and the like: never outside.
pub fn private(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => {
            let [x, y, ..] = a.octets();
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || x == 0
                || x == 100 && y & 0xc0 == 64
        }
        IpAddr::V6(a) => {
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_unique_local()
                || a.is_unicast_link_local()
                // The old form of site-local, and of IPv4 in IPv6.
                || a.segments()[0] & 0xffc0 == 0xfec0
                || a.segments()[..6] == [0; 6]
        }
    }
}

fn within(nets: &[IpNet], a: IpAddr) -> bool {
    nets.iter().any(|n| n.contains(&a))
}

impl Never {
    pub fn new(set: &Settings) -> Result<Never, String> {
        let mut names = HashMap::new();
        if let Some(p) = &set.popular_file {
            let says = |e: std::io::Error| format!("{}: {e}", p.display());
            let f = std::fs::File::open(p).map_err(says)?;
            let lines = BufReader::new(f.take(64 << 20)).lines();
            let mut read = 0;
            for l in lines.take(set.popular_most) {
                let l = l.map_err(says)?;
                let n = l.rsplit(',').next().unwrap_or("").trim();
                if let Some(n) = name::domain(n) {
                    names.insert(n.into_owned(), true);
                    read += 1;
                }
            }
            if read == 0 {
                return Err(format!("{}: no names in it", p.display()));
            }
        }
        // These come later, because they know where strangers have names of their own.
        for l in include_str!("popular.txt").lines() {
            if !l.starts_with('#') && !l.is_empty() {
                let n = l.trim_start_matches('=');
                names.insert(n.to_string(), n.len() == l.len());
            }
        }
        for n in &set.never_names {
            let n = name::domain(n).ok_or_else(|| format!("never_names: {n:?} is no name"))?;
            names.insert(n.into_owned(), true);
        }
        Ok(Never {
            internal: set.internal.clone(),
            networks: set.never_networks.clone(),
            shared: set.shared_networks.clone(),
            names,
        })
    }

    /// An address of this home or of no use outside of one.
    pub fn inside(&self, a: IpAddr) -> bool {
        private(a) || within(&self.internal, a)
    }

    pub fn address(&self, a: IpAddr) -> Option<Why> {
        if self.inside(a) {
            Some("private_address")
        } else if within(&self.networks, a) {
            Some("reserved_address")
        } else {
            None
        }
    }

    pub fn shared(&self, a: IpAddr) -> bool {
        within(&self.shared, a)
    }

    /// `n` in the form of [`name::domain`].
    pub fn name(&self, n: &str) -> Option<Why> {
        if HERE.contains(&n.rsplit('.').next()?) {
            return Some("private_name");
        }
        let mut above = Some(n);
        while let Some(x) = above {
            // The nearest one decides.
            match self.names.get(x) {
                Some(under) if *under || x.len() == n.len() => return Some("popular_name"),
                Some(_) => return None,
                None => above = x.split_once('.').map(|x| x.1),
            }
        }
        None
    }

    /// Whether a popular name, or one where strangers have theirs, lies under `n`.
    pub fn above_popular(&self, n: &str) -> bool {
        let under = |x: &String| x.strip_suffix(n).is_some_and(|x| x.ends_with('.'));
        self.names.keys().any(under)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let set = Settings {
            internal: vec!["2a00:1:2::/48".parse().unwrap()],
            ..Settings::default()
        };
        let n = Never::new(&set).unwrap();
        for a in [
            "10.1.2.3",
            "172.31.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.251",
            "255.255.255.255",
            "0.0.0.0",
            "100.64.0.1",
            "::",
            "::1",
            "fe80::1",
            "fd00::1",
            "ff02::fb",
            "fec0::1",
            "::192.168.1.1",
            "2a00:1:2::1",
        ] {
            assert_eq!(
                n.address(a.parse().unwrap()),
                Some("private_address"),
                "{a}"
            );
        }
        for a in [
            "192.0.2.1",
            "203.0.113.5",
            "240.0.0.1",
            "2001:db8::1",
            "64:ff9b::808:808",
            "8.8.8.8",
            "1.1.1.1",
            "9.9.9.9",
            "2606:4700:4700::1111",
        ] {
            assert_eq!(
                n.address(a.parse().unwrap()),
                Some("reserved_address"),
                "{a}"
            );
        }
        for a in ["100.128.0.1", "172.32.0.1", "2a00:1:3::1", "11.0.0.1"] {
            assert_eq!(n.address(a.parse().unwrap()), None, "{a}");
        }
    }

    #[test]
    fn names() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("popular");
        std::fs::write(&file, "1,often.example\n2,github.io\n3,seldom.example\n").unwrap();
        let set = Settings {
            never_names: vec!["Mine.example.".into()],
            popular_file: Some(file),
            popular_most: 2,
            ..Settings::default()
        };
        let n = Never::new(&set).unwrap();
        for x in [
            "google.com",
            "www.google.com",
            "mine.example",
            "a.mine.example",
            "github.io",
            "often.example",
            "www.often.example",
            "s3.amazonaws.com",
            "amazonaws.com",
        ] {
            assert_eq!(n.name(x), Some("popular_name"), "{x}");
        }
        for x in ["printer.lan", "1.0.0.10.in-addr.arpa", "x.home.arpa"] {
            assert_eq!(n.name(x), Some("private_name"), "{x}");
        }
        for x in [
            "notgoogle.com",
            "google.com.bad.example",
            "bad.github.io",
            "x.s3.amazonaws.com",
            "seldom.example",
        ] {
            assert_eq!(n.name(x), None, "{x}");
        }
        assert!(n.above_popular("com") && n.above_popular("amazonaws.com"));
        assert!(!n.above_popular("example.com") && !n.above_popular("le.com"));
    }
}
