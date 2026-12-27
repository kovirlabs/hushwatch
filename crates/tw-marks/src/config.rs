//! The settings, and how much a hit is worth.

use crate::mark::Kind;
use crate::parse::Format;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// What a hit is worth at most. Without a completed connection a vote becomes
/// [`Worth::Watch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Worth {
    /// Only counted.
    Off,
    /// Worth a look.
    Watch,
    /// A vote in the Signature channel.
    Vote,
}

/// Who says that it is bad.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    /// A list from outside.
    Feed,
    /// The list of the owner.
    Local,
}

/// The table before any setting. Why it is so stands in the README.
pub fn worth(origin: Origin, kind: Kind) -> Worth {
    match (kind, origin) {
        (Kind::AddressPort | Kind::Domain | Kind::Url | Kind::Certificate | Kind::File, _) => {
            Worth::Vote
        }
        (Kind::AddressWebPort, Origin::Local) => Worth::Vote,
        (Kind::SharedAddress, Origin::Feed) => Worth::Off,
        _ => Worth::Watch,
    }
}

/// One list from outside.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct List {
    /// Also the name of its file: small letters, digits and `-`.
    pub name: String,
    pub format: Format,
}

/// The lists that anybody may fetch without a key, by the names that the engine and the
/// program that fetches both use. SSLBL has one of fingerprints too, which its makers say
/// was never tested against harmless traffic; who wants it names it.
pub const OPEN_LISTS: [(&str, Format); 3] = [
    ("feodo", Format::FeodoCsv),
    ("sslbl-certificates", Format::SslblCertificateCsv),
    ("sslbl-addresses", Format::SslblAddressCsv),
];

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    pub lists: Vec<List>,
    /// Changes to the table, by kind.
    pub feed: BTreeMap<Kind, Worth>,
    pub local: BTreeMap<Kind, Worth>,

    /// The networks of this home. The engine puts its own `internal` here.
    pub internal: Vec<IpNet>,
    /// Never a hit, beside private, loopback, link-local and multicast addresses,
    /// which no setting allows. By default what is reserved, or meant for
    /// documentation, and the public resolvers.
    pub never_networks: Vec<IpNet>,
    /// Never a hit, with all names under them, beside those in `popular.txt`.
    pub never_names: Vec<String>,
    /// A file with popular names, one on each line, also as `rank,name`. The first
    /// `popular_most` count.
    pub popular_file: Option<PathBuf>,
    pub popular_most: usize,
    /// Networks where one address serves many customers. By default those that
    /// Cloudflare and Fastly publish.
    pub shared_networks: Vec<IpNet>,
    /// Ports where one address serves many names.
    pub web_ports: BTreeSet<u16>,
    /// An entry that its list gives less confidence, in percent, is not taken in.
    /// Beyond that the value is not used.
    pub min_confidence: u8,

    /// Days that an entry counts after it was last seen to be bad. 0 is for ever,
    /// except for addresses, which must end.
    pub address_days: u32,
    pub domain_days: u32,
    pub url_days: u32,
    pub hash_days: u32,
    /// For an address on the local list without an end date of its own.
    pub local_address_days: u32,

    /// Limits of one list. An entry can make up to three marks: a link, its name and
    /// its address with the port. A list of this size takes about as much memory again.
    pub max_bytes: usize,
    pub max_line: usize,
    pub max_marks: usize,
    /// Limits of all lists from outside together. What does not fit beside the others is not
    /// used, and named in the status. While lists are replaced, the old and the new ones are
    /// both in memory: who raises these has to give the engine more of it.
    pub max_all_bytes: usize,
    pub max_all_marks: usize,
    pub max_local: usize,
    /// A new list is refused if more than this share of its entries cannot be read,
    pub max_unreadable: f64,
    /// or if it is smaller or larger than the last good one by more than these
    /// factors, unless both have no more than `small` marks.
    pub least_share: f64,
    pub most_share: f64,
    pub small: usize,
    /// Names looked up for one event.
    pub max_names: usize,
}

fn nets(of: &[&str]) -> Vec<IpNet> {
    of.iter().filter_map(|n| n.parse().ok()).collect()
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            lists: vec![],
            feed: BTreeMap::new(),
            local: BTreeMap::new(),
            internal: vec![],
            never_networks: nets(&[
                "192.0.0.0/24",
                "192.0.2.0/24",
                "198.51.100.0/24",
                "203.0.113.0/24",
                "198.18.0.0/15",
                "240.0.0.0/4",
                "2001:db8::/32",
                "3fff::/20",
                // IPv4 inside IPv6.
                "64:ff9b::/96",
                "2002::/16",
                // Cloudflare, Google, Quad9, OpenDNS.
                "1.1.1.0/24",
                "1.0.0.0/24",
                "8.8.8.0/24",
                "8.8.4.0/24",
                "9.9.9.0/24",
                "149.112.112.0/24",
                "208.67.222.0/24",
                "208.67.220.0/24",
                "2606:4700:4700::/48",
                "2001:4860:4860::/48",
                "2620:fe::/48",
                "2620:119::/32",
            ]),
            never_names: vec![],
            popular_file: None,
            popular_most: 10_000,
            // www.cloudflare.com/ips and api.fastly.com/public-ip-list, 2026-12-25.
            shared_networks: nets(&[
                "173.245.48.0/20",
                "103.21.244.0/22",
                "103.22.200.0/22",
                "103.31.4.0/22",
                "141.101.64.0/18",
                "108.162.192.0/18",
                "190.93.240.0/20",
                "188.114.96.0/20",
                "197.234.240.0/22",
                "198.41.128.0/17",
                "162.158.0.0/15",
                "104.16.0.0/13",
                "104.24.0.0/14",
                "172.64.0.0/13",
                "131.0.72.0/22",
                "2400:cb00::/32",
                "2606:4700::/32",
                "2803:f800::/32",
                "2405:b500::/32",
                "2405:8100::/32",
                "2a06:98c0::/29",
                "2c0f:f248::/32",
                "23.235.32.0/20",
                "43.249.72.0/22",
                "90.98.0.0/17",
                "90.98.128.0/18",
                "103.244.50.0/24",
                "103.245.222.0/23",
                "103.245.224.0/24",
                "104.156.80.0/20",
                "140.248.64.0/18",
                "140.248.128.0/17",
                "146.75.0.0/17",
                "151.101.0.0/16",
                "157.52.64.0/18",
                "167.82.0.0/17",
                "167.82.128.0/20",
                "167.82.160.0/20",
                "167.82.224.0/20",
                "172.111.64.0/18",
                "185.31.16.0/22",
                "199.27.72.0/21",
                "199.232.0.0/16",
                "2a04:4e40::/32",
                "2a04:4e42::/31",
                "2a04:4e44::/32",
            ]),
            web_ports: BTreeSet::from([80, 443]),
            min_confidence: 75,
            address_days: 30,
            domain_days: 180,
            url_days: 90,
            hash_days: 0,
            local_address_days: 90,
            max_bytes: 16 << 20,
            max_line: 8 << 10,
            max_marks: 300_000,
            max_all_bytes: 32 << 20,
            max_all_marks: 600_000,
            max_local: 10_000,
            max_unreadable: 0.1,
            least_share: 0.5,
            most_share: 3.0,
            small: 100,
            max_names: 32,
        }
    }
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        let good = |n: &str| {
            let b = n.as_bytes();
            (1..=40).contains(&b.len())
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        };
        let mut seen = BTreeSet::new();
        for l in &self.lists {
            if !good(&l.name) || l.name == crate::local::NAME {
                return Err(format!(
                    "a list needs a name of small letters, digits and -, other than {}: {:?}",
                    crate::local::NAME,
                    l.name
                ));
            }
            if !seen.insert(&l.name) {
                return Err(format!("two lists are called {}", l.name));
            }
        }
        if self.address_days == 0 || self.local_address_days == 0 {
            return Err("address_days and local_address_days must be 1 or more: an address belongs to somebody else before long".into());
        }
        if self.min_confidence > 100 {
            return Err("min_confidence is in percent".into());
        }
        if !(100..=60_000).contains(&self.max_line)
            || self.max_bytes < self.max_line
            || self.max_bytes > 1 << 30
        {
            return Err(
                "max_line must be 100 to 60000, and max_bytes at least that and at most 1 GiB"
                    .into(),
            );
        }
        if self.max_marks == 0 || self.max_marks > 20_000_000 {
            return Err("max_marks must be 1 to 20 million".into());
        }
        if self.max_all_bytes < self.max_bytes || self.max_all_bytes > 1 << 30 {
            return Err("max_all_bytes must be at least max_bytes and at most 1 GiB".into());
        }
        if self.max_all_marks < self.max_marks || self.max_all_marks > 20_000_000 {
            return Err("max_all_marks must be at least max_marks and at most 20 million".into());
        }
        let share = 0.0..=1.0;
        let good = share.contains(&self.max_unreadable)
            && share.contains(&self.least_share)
            && self.most_share >= 1.0
            && self.most_share.is_finite();
        if !good {
            return Err(
                "max_unreadable and least_share must be 0 to 1, and most_share 1 or more".into(),
            );
        }
        Ok(())
    }
}
