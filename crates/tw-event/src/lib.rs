//! The normalised event: one type for every source hushwatch reads.
//!
//! A reader in `tw-ingest` turns one input record (a Zeek log line, a
//! Suricata EVE record, a Wazuh alert, a flowlanes event, an OpenCanary
//! event) into one [`Event`]. Join keys (Community ID, entity IDs) are
//! computed from it by `tw-key`. The original record is kept in
//! [`Event::raw`] as evidence.

#![forbid(unsafe_code)]

use serde::Serialize;
use std::collections::BTreeMap;
use std::net::IpAddr;

pub mod came_from;
mod link;
mod time;
pub use link::{Client, Dhcp, Link, Mac};
pub use time::{parse_timestamp, parse_zeek_ts};

/// Text of a stranger made safe to show: no control characters, nothing that is
/// invisible or changes the direction of writing, and not too long.
pub fn clean(s: &str, max: usize) -> String {
    let odd = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
    };
    let mut out = String::new();
    for c in s.chars() {
        let c = if odd(c) { '\u{fffd}' } else { c };
        if out.len() + c.len_utf8() > max {
            out.push_str("...");
            break;
        }
        out.push(c);
    }
    out
}

/// IANA protocol numbers used by the readers.
pub mod proto {
    pub const ICMP: u8 = 1;
    pub const TCP: u8 = 6;
    pub const UDP: u8 = 17;
    pub const ICMP6: u8 = 58;
    pub const SCTP: u8 = 132;

    /// Protocol number from a name as Zeek, Suricata or Sysmon write it
    /// (`tcp`, `TCP`, `udp`, `ICMP`, `IPv6-ICMP`, `icmp6`, `sctp`), or from a
    /// decimal string.
    pub fn from_name(name: &str) -> Option<u8> {
        let lower = name.trim().to_ascii_lowercase();
        match lower.as_str() {
            "tcp" => Some(TCP),
            "udp" => Some(UDP),
            "icmp" => Some(ICMP),
            "icmp6" | "icmpv6" | "ipv6-icmp" => Some(ICMP6),
            "sctp" => Some(SCTP),
            other => other.parse().ok(),
        }
    }
}

/// Which program produced the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Zeek,
    Suricata,
    Wazuh,
    Flowlanes,
    Opencanary,
    /// The decoy kit in `deploy/decoys`.
    Decoys,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Source::Zeek => "zeek",
            Source::Suricata => "suricata",
            Source::Wazuh => "wazuh",
            Source::Flowlanes => "flowlanes",
            Source::Opencanary => "opencanary",
            Source::Decoys => "decoys",
        }
    }
}

/// ICMP type and code, for the ICMP and ICMPv6 flows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Icmp {
    #[serde(rename = "type")]
    pub icmp_type: u8,
    pub code: u8,
}

/// The network flow an event is about, as the source reported it
/// (direction as reported: `src` is the originator where the source says
/// so).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Flow {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    /// IANA protocol number.
    pub proto: u8,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    /// Set for ICMP and ICMPv6 instead of ports.
    pub icmp: Option<Icmp>,
}

/// Fingerprint kinds hushwatch takes from its sources. Only methods whose
/// licence allows it and that are in Evan's set (2026-12-06, see
/// `docs/landscape.md`): JA4 is the TLS client method only; no
/// FoxIO-licensed JA4+ method is represented, and JA3 (client) is not in
/// the set. JARM is used only as threat-intel feed values (not here).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FingerprintKind {
    /// JA4 TLS client (BSD-3-Clause).
    Ja4,
    /// JA3S TLS server (BSD-3-Clause), MD5 form. Depends on the client's
    /// hello, so `tw-key` only makes an entity of it paired with the
    /// client's JA4 on the same flow, never alone.
    Ja3s,
    /// HASSH SSH client (BSD-3-Clause).
    Hassh,
    /// HASSHServer SSH server (BSD-3-Clause).
    HasshServer,
    /// Hash of an X.509 certificate as the source reports it.
    X509,
}

impl FingerprintKind {
    pub fn name(self) -> &'static str {
        match self {
            FingerprintKind::Ja4 => "ja4",
            FingerprintKind::Ja3s => "ja3s",
            FingerprintKind::Hassh => "hassh",
            FingerprintKind::HasshServer => "hassh_server",
            FingerprintKind::X509 => "x509",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Fingerprint {
    pub kind: FingerprintKind,
    pub value: String,
}

/// The TLS ServerHello as the source logged it, kept as structured fields
/// for `tw-vector` and the distribution views (Evan, 2026-12-06). Not
/// hashed, and deliberately not assembled into any JA4S-format string.
/// Zeek's default `ssl.log` gives `version`, `cipher`, `curve` and
/// `next_protocol`; the rest need Zeek's stock `ssl-log-ext` policy script
/// and are `None` without it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize)]
pub struct ServerHello {
    /// Negotiated version as written (`TLSv12`, `TLSv13`).
    pub version: Option<String>,
    /// Chosen cipher suite name as written.
    pub cipher: Option<String>,
    /// Key exchange group / curve name as written.
    pub curve: Option<String>,
    /// ALPN protocol the server chose.
    pub alpn: Option<String>,
    /// ServerHello legacy version number (`server_version`, ssl-log-ext).
    pub legacy_version: Option<u16>,
    /// Server extension types in the order sent (`ssl_server_exts`,
    /// ssl-log-ext).
    pub extensions: Option<Vec<u16>>,
    /// `supported_versions` value chosen (`server_supported_version`,
    /// ssl-log-ext; TLS 1.3).
    pub supported_version: Option<u16>,
    /// Key-share group (`server_key_share_group`, ssl-log-ext; TLS 1.3).
    pub key_share_group: Option<u16>,
}

impl ServerHello {
    pub fn is_empty(&self) -> bool {
        *self == ServerHello::default()
    }
}

/// One normalised event.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Event {
    pub source: Source,
    /// Record kind within the source: Zeek log name (`conn`, `dns`, `ssl`,
    /// `http`, `ssh`), Suricata `event_type`, `alert` for Wazuh, the
    /// flowlanes `event` field, `opencanary.<logtype>`, `decoy.<kind>`.
    pub kind: String,
    /// Event time, microseconds since the Unix epoch, UTC.
    ///
    /// For a record about a whole connection, when it began: sources write
    /// such a record when it is over, some of them much later.
    pub ts_micros: Option<i64>,
    /// When the connection was last seen, for a record about a whole one.
    pub end_micros: Option<i64>,
    pub flow: Option<Flow>,
    /// Hardware addresses and VLAN of `flow`, where the source has them.
    pub link: Option<Link>,
    /// The device it is about, where the source names one apart from `flow`.
    pub client: Option<Client>,
    /// Set for a DHCP exchange.
    pub dhcp: Option<Dhcp>,
    /// Community ID exactly as the source wrote it, if it wrote one.
    pub reported_community_id: Option<String>,
    /// The source's own record or session ID (Zeek `uid`, Suricata
    /// `flow_id`, Wazuh alert `id`).
    pub source_id: Option<String>,
    /// The host that reported the event (Wazuh agent name, OpenCanary
    /// node, flowlanes exporter, decoy), not a network endpoint.
    pub host: Option<String>,
    /// An account named by the event (user name, as written).
    pub account: Option<String>,
    /// Domain names named by the event (DNS query, TLS SNI, HTTP host).
    pub domains: Vec<String>,
    pub fingerprints: Vec<Fingerprint>,
    /// TLS ServerHello fields, when the source logged any.
    pub server_hello: Option<ServerHello>,
    /// Optional fields that no detection requires, kept by name as the
    /// source wrote them: the FoxIO-licensed JA4+ values (`ja4s`, `ja4h`,
    /// `ja4l`, `ja4t`, ...) that appear in Zeek logs only when an operator
    /// installs FoxIO's Zeek package themselves. hushwatch ships no JA4+
    /// code and computes none of these (see `docs/landscape.md`).
    pub optional_fields: BTreeMap<String, String>,
    /// One line for a human: rule description, signature, query.
    pub summary: Option<String>,
    /// The original record.
    pub raw: serde_json::Value,
}

impl Event {
    /// An event with only its source, kind and original record set.
    pub fn new(source: Source, kind: impl Into<String>, raw: serde_json::Value) -> Event {
        Event {
            source,
            kind: kind.into(),
            ts_micros: None,
            end_micros: None,
            flow: None,
            link: None,
            client: None,
            dhcp: None,
            reported_community_id: None,
            source_id: None,
            host: None,
            account: None,
            domains: Vec::new(),
            fingerprints: Vec::new(),
            server_hello: None,
            optional_fields: BTreeMap::new(),
            summary: None,
            raw,
        }
    }

    pub fn fingerprint(&self, kind: FingerprintKind) -> Option<&str> {
        self.fingerprints
            .iter()
            .find(|f| f.kind == kind)
            .map(|f| f.value.as_str())
    }

    /// Adds a fingerprint if the value is present and not empty.
    pub fn push_fingerprint(&mut self, kind: FingerprintKind, value: Option<&str>) {
        if let Some(v) = value.filter(|v| !v.is_empty() && *v != "-") {
            self.fingerprints.push(Fingerprint {
                kind,
                value: v.to_string(),
            });
        }
    }

    /// Adds a domain if present and not empty.
    pub fn push_domain(&mut self, value: Option<&str>) {
        if let Some(v) = value.filter(|v| !v.is_empty() && *v != "-") {
            self.domains.push(v.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_names() {
        assert_eq!(proto::from_name("TCP"), Some(6));
        assert_eq!(proto::from_name("udp"), Some(17));
        assert_eq!(proto::from_name("IPv6-ICMP"), Some(58));
        assert_eq!(proto::from_name("icmp"), Some(1));
        assert_eq!(proto::from_name("132"), Some(132));
        assert_eq!(proto::from_name("gre?"), None);
    }

    #[test]
    fn empty_and_dash_values_are_not_kept() {
        let mut e = Event::new(Source::Zeek, "ssl", serde_json::Value::Null);
        e.push_fingerprint(FingerprintKind::Ja3s, Some(""));
        e.push_fingerprint(FingerprintKind::Ja3s, Some("-"));
        e.push_domain(None);
        assert!(e.fingerprints.is_empty() && e.domains.is_empty());
        e.push_fingerprint(FingerprintKind::Ja4, Some("t13d"));
        assert_eq!(e.fingerprint(FingerprintKind::Ja4), Some("t13d"));
    }
}
