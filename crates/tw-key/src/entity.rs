//! Entity IDs: the things detections follow over time and the nodes of the
//! entity graph (D5). One stable string form per entity so that the same
//! host, account, address, domain or fingerprint seen by two sources gets
//! the same ID.

use serde::Serialize;
use std::fmt;
use std::net::IpAddr;
use tw_event::{Event, FingerprintKind, Mac};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum EntityId {
    /// A host by name (Wazuh agent name, sensor node), lower case.
    Host(String),
    /// A device by its hardware address.
    Mac(Mac),
    /// A device by the name it gives itself, lower case. Any device can take
    /// any name, so this is only for when nothing else is known.
    Claimed(String),
    /// An account as written by the source, lower case (`domain\user` and
    /// `user@domain` are kept as written; no guessing which forms are the
    /// same account).
    Account(String),
    /// A network address; IPv4-mapped IPv6 addresses are folded to IPv4.
    Address(IpAddr),
    /// A domain name, lower case, without a trailing dot.
    Domain(String),
    /// A fingerprint taken from a source (JA4, HASSH, HASSHServer, X.509).
    /// Never JA3S alone: see [`EntityId::TlsServerPair`].
    Fingerprint(FingerprintKind, String),
    /// A TLS server as one client type sees it: the pair (client JA4,
    /// JA3S) from the same flow. A server's hello depends on the client's,
    /// so JA3S only means something next to the JA4 that drew it (Evan,
    /// 2026-12-06).
    TlsServerPair { ja4: String, ja3s: String },
}

impl fmt::Display for EntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EntityId::Host(h) => write!(f, "host:{h}"),
            EntityId::Mac(m) => write!(f, "mac:{m}"),
            EntityId::Claimed(n) => write!(f, "claimed:{n}"),
            EntityId::Account(a) => write!(f, "account:{a}"),
            EntityId::Address(a) => write!(f, "addr:{a}"),
            EntityId::Domain(d) => write!(f, "domain:{d}"),
            EntityId::Fingerprint(k, v) => write!(f, "fp:{}:{v}", k.name()),
            EntityId::TlsServerPair { ja4, ja3s } => write!(f, "fp:ja4+ja3s:{ja4}|{ja3s}"),
        }
    }
}

fn clean(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() || t == "-" {
        None
    } else {
        Some(t.to_lowercase())
    }
}

impl EntityId {
    pub fn host(name: &str) -> Option<EntityId> {
        clean(name).map(EntityId::Host)
    }

    pub fn account(name: &str) -> Option<EntityId> {
        clean(name).map(EntityId::Account)
    }

    pub fn address(a: IpAddr) -> EntityId {
        let folded = match a {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        EntityId::Address(folded)
    }

    pub fn domain(name: &str) -> Option<EntityId> {
        clean(name)
            .map(|d| d.trim_end_matches('.').to_string())
            .filter(|d| !d.is_empty())
            .map(EntityId::Domain)
    }

    /// Fingerprint values are kept as written apart from case: JA3S, HASSH
    /// and certificate hashes are hex, JA4 is lower case by definition.
    /// `None` for JA3S: it is only an entity as part of a pair.
    pub fn fingerprint(kind: FingerprintKind, value: &str) -> Option<EntityId> {
        if kind == FingerprintKind::Ja3s {
            return None;
        }
        clean(value).map(|v| EntityId::Fingerprint(kind, v))
    }

    /// The (client JA4, JA3S) pair; `None` unless both are present.
    pub fn tls_server_pair(ja4: &str, ja3s: &str) -> Option<EntityId> {
        Some(EntityId::TlsServerPair {
            ja4: clean(ja4)?,
            ja3s: clean(ja3s)?,
        })
    }
}

/// Every entity an event names, sorted and without duplicates.
pub fn entities(e: &Event) -> Vec<EntityId> {
    let mut out = Vec::new();
    if let Some(f) = &e.flow {
        out.push(EntityId::address(f.src_ip));
        out.push(EntityId::address(f.dst_ip));
    }
    if let Some(c) = &e.client {
        out.extend(c.addr.map(EntityId::address));
        out.extend(c.mac.map(EntityId::Mac));
    }
    out.extend(e.host.as_deref().and_then(EntityId::host));
    out.extend(e.account.as_deref().and_then(EntityId::account));
    out.extend(e.domains.iter().filter_map(|d| EntityId::domain(d)));
    out.extend(
        e.fingerprints
            .iter()
            .filter_map(|f| EntityId::fingerprint(f.kind, &f.value)),
    );
    if let (Some(ja4), Some(ja3s)) = (
        e.fingerprint(FingerprintKind::Ja4),
        e.fingerprint(FingerprintKind::Ja3s),
    ) {
        out.extend(EntityId::tls_server_pair(ja4, ja3s));
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tw_event::{Flow, Source};

    #[test]
    fn normalisation() {
        assert_eq!(
            EntityId::domain("WWW.Example.COM.").unwrap().to_string(),
            "domain:www.example.com"
        );
        assert_eq!(EntityId::domain("."), None);
        assert_eq!(EntityId::host(" - "), None);
        assert_eq!(
            EntityId::account("TESTLAB\\Alice").unwrap().to_string(),
            "account:testlab\\alice"
        );
        let mapped: IpAddr = "::ffff:192.0.2.10".parse().unwrap();
        assert_eq!(EntityId::address(mapped).to_string(), "addr:192.0.2.10");
        assert_eq!(
            EntityId::fingerprint(FingerprintKind::Hassh, "ABC")
                .unwrap()
                .to_string(),
            "fp:hassh:abc"
        );
    }

    #[test]
    fn ja3s_is_only_an_entity_paired_with_ja4() {
        assert_eq!(EntityId::fingerprint(FingerprintKind::Ja3s, "abc"), None);
        assert_eq!(
            EntityId::tls_server_pair("t13d", "ABC")
                .unwrap()
                .to_string(),
            "fp:ja4+ja3s:t13d|abc"
        );
        assert_eq!(EntityId::tls_server_pair("-", "abc"), None);

        let mut e = Event::new(Source::Suricata, "tls", serde_json::Value::Null);
        e.push_fingerprint(FingerprintKind::Ja3s, Some("abc"));
        assert!(entities(&e).is_empty());
        e.push_fingerprint(FingerprintKind::Ja4, Some("t13d"));
        let ids: Vec<String> = entities(&e).iter().map(ToString::to_string).collect();
        assert_eq!(ids, ["fp:ja4:t13d", "fp:ja4+ja3s:t13d|abc"]);
    }

    #[test]
    fn entities_of_an_event_are_sorted_and_unique() {
        let mut e = Event::new(Source::Wazuh, "alert", serde_json::Value::Null);
        e.flow = Some(Flow {
            src_ip: "192.0.2.10".parse().unwrap(),
            dst_ip: "192.0.2.10".parse().unwrap(),
            proto: 6,
            src_port: Some(1),
            dst_port: Some(2),
            icmp: None,
        });
        e.host = Some("WS-01".into());
        e.domains = vec!["a.example".into(), "A.example.".into()];
        let ids: Vec<String> = entities(&e).iter().map(ToString::to_string).collect();
        assert_eq!(ids, ["host:ws-01", "addr:192.0.2.10", "domain:a.example"]);
    }
}
