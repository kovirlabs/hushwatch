//! What the engine asks for, and whether its evidence is enough.
//!
//! **Only a finished exchange counts.** A sender's address can be forged in
//! any single packet, so a lone packet, anything over UDP, and a record of a
//! connection that nobody answered say nothing about who sent it. If they led
//! to a block, anybody could have a service blocked that you need, by sending
//! packets in its name.
//!
//! So one kind of evidence is taken: a canary of OpenCanary's that was spoken
//! to in a protocol where the caller first has to read the canary's answer,
//! and then tried to sign in ([`SIGN_INS`]). The address is that of the
//! connection the system had accepted, not something the caller says.
//!
//! What is not taken, and why:
//!
//! | Evidence | Why not |
//! | --- | --- |
//! | canary: a port that was knocked at (5001 to 5005), TFTP, NTP, SNMP, SIP, LLMNR | one packet |
//! | canary: connected, and no more (4000, 4001, 6002, 9003, 18001 and on) | nothing was tried |
//! | canary: web, web proxy, git, FTP, Telnet, Redis, RDP, MongoDB | a stranger can make another service call there: many fetch any address they are given; or one message is enough |
//! | canary: SMB | the address comes from the text of another program's log |
//! | canary name or account | asked for over UDP, or told by syslog, which is UDP and holds names the caller chose |
//! | canary rule of Wazuh, `spraying`, `stuffing` | the same: text of a log, often over UDP |
//! | `host_sweep`, `port_sweep`, `late_events` | about hosts inside, and made of single packets |
//! | `signature` and `signature_and_...` | a sensor that listens believes both halves of a connection that one device on the network wrote; and what it warns of is often a connection from inside to a service you need |
//! | devices, messages, series | not about a sender outside |

use crate::address;
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::Value;
use std::net::IpAddr;
use tw_event::{Mac, clean, parse_timestamp};

/// Types of OpenCanary's events that say that somebody tried to sign in, after
/// an exchange in which he had to use what the canary had answered: SSH, MySQL,
/// SQL Server with a password and with Windows, VNC.
pub const SIGN_INS: [i64; 5] = [4002, 8001, 9001, 9002, 12001];

/// Largest request, in bytes.
pub const MOST: usize = 64 << 10;

/// As it comes from the socket.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub v: u32,
    /// The same request always has the same one.
    pub id: String,
    /// 0 is only recorded, 1 asks for a block.
    pub tier: u8,
    pub rule: String,
    /// One address in tier 1. In tier 0 whatever the detection is about.
    pub about: String,
    pub summary: String,
    /// When it was seen, microseconds since 1970.
    pub seen_micros: i64,
    #[serde(default)]
    pub mac: Option<String>,
    /// Which program told of it.
    #[serde(default)]
    pub source: Option<String>,
    /// The event as that program wrote it.
    #[serde(default)]
    pub event: Option<Value>,
}

impl Request {
    pub fn parse(b: &[u8]) -> Result<Request, String> {
        let r: Request = serde_json::from_slice(b)
            .map_err(|e| format!("it cannot be read: {}", clean(&e.to_string(), 200)))?;
        if r.v != 1 {
            return Err("it is of another version".into());
        }
        let hex = |c: char| c.is_ascii_digit() || matches!(c, 'a'..='f');
        if r.id.len() != 40 || !r.id.chars().all(hex) {
            return Err("its number is not one".into());
        }
        Ok(r)
    }

    pub fn mac(&self) -> Result<Option<Mac>, String> {
        let read = |m: &String| m.parse().map_err(|_| "its hardware address is not one");
        Ok(self.mac.as_ref().map(read).transpose()?)
    }

    /// The address to block, if the request is about one and proves who it was.
    pub fn target(&self, own: &[IpNet], lab: bool) -> Result<IpAddr, String> {
        let a = address::outside(&self.about, own, lab)?;
        self.proof(a)?;
        Ok(a)
    }

    /// What was seen, in a few words, if it is enough.
    pub fn proof(&self, a: IpAddr) -> Result<String, String> {
        if self.rule != "canary" {
            return Err(format!(
                "the rule {:?} does not prove who it was",
                clean(&self.rule, 40)
            ));
        }
        if self.source.as_deref() != Some("opencanary") {
            return Err("the evidence is not from a canary service itself".into());
        }
        let e = self.event.as_ref().ok_or("there is no evidence")?;
        let kind = e["logtype"].as_i64().ok_or("the evidence has no type")?;
        if !SIGN_INS.contains(&kind) {
            return Err(format!(
                "evidence of type {kind} does not prove a finished exchange"
            ));
        }
        let from = e["src_host"].as_str().and_then(|s| s.parse().ok());
        if from != Some(a) {
            return Err("the evidence is about another address".into());
        }
        let port = |k: &str| e[k].as_u64().is_some_and(|p| (1..=65535).contains(&p));
        if !port("src_port") || !port("dst_port") {
            return Err("the evidence has no ports, so it is no connection".into());
        }
        let at = e["utc_time"].as_str().and_then(parse_timestamp);
        if at != Some(self.seen_micros) {
            return Err("the evidence is of another time".into());
        }
        let node = clean(e["node_id"].as_str().unwrap_or("?"), 60);
        Ok(format!(
            "tried to sign in at canary {node}, port {} (type {kind}), from port {}",
            e["dst_port"], e["src_port"]
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn asks(kind: i64) -> Value {
        json!({"v": 1, "id": "a".repeat(40), "tier": 1, "rule": "canary", "about": "8.8.4.4",
            "summary": "s", "seen_micros": 1_796_119_200_000_000_i64, "source": "opencanary",
            "event": {"logtype": kind, "src_host": "8.8.4.4", "src_port": 50000,
                "dst_host": "10.0.0.5", "dst_port": 22, "node_id": "c1",
                "utc_time": "2026-12-01 10:00:00.000000", "logdata": {"USERNAME": "root"}}})
    }

    fn judged(v: &Value) -> Result<IpAddr, String> {
        Request::parse(v.to_string().as_bytes())?.target(&[], false)
    }

    #[test]
    fn a_sign_in_at_a_canary_is_proof() {
        for k in SIGN_INS {
            assert!(judged(&asks(k)).is_ok(), "{k}");
        }
    }

    #[test]
    fn no_other_type_is() {
        for k in (0..=99_010).filter(|k| !SIGN_INS.contains(k)) {
            assert!(judged(&asks(k)).is_err(), "{k}");
        }
    }

    #[test]
    fn evidence_has_to_fit() {
        let change = |f: &dyn Fn(&mut Value)| {
            let mut v = asks(4002);
            f(&mut v);
            judged(&v)
        };
        assert!(change(&|_| ()).is_ok());
        let bad: &[&dyn Fn(&mut Value)] = &[
            &|v| v["about"] = "8.8.4.5".into(),
            &|v| v["event"]["src_host"] = "8.8.4.5".into(),
            &|v| v["event"]["src_host"] = "".into(),
            &|v| v["event"]["src_port"] = (-1).into(),
            &|v| v["event"]["src_port"] = "50000".into(),
            &|v| v["event"]["dst_port"] = 0.into(),
            &|v| v["event"]["utc_time"] = "2026-12-01 10:00:01.000000".into(),
            &|v| v["event"] = Value::Null,
            &|v| v["source"] = "wazuh".into(),
            &|v| v["source"] = Value::Null,
            &|v| v["rule"] = "spraying".into(),
            &|v| v["rule"] = "signature".into(),
            &|v| v["rule"] = "signature_and_canary".into(),
            &|v| v["id"] = "x".into(),
            &|v| v["id"] = "../../../../../../../../etc/passwd12345678".into(),
            &|v| v["v"] = 2.into(),
            &|v| v["mode"] = "live".into(),
            &|v| v["secs"] = 5.into(),
        ];
        for (i, f) in bad.iter().enumerate() {
            assert!(change(f).is_err(), "{i}");
        }
    }
}
