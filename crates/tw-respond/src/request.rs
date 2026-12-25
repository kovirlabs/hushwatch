//! What the engine asks for, and whether its evidence is enough.
//!
//! **Only a finished exchange counts.** A sender's address can be forged in
//! any single packet, so a lone packet, anything over UDP, and a record of a
//! connection that nobody answered say nothing about who sent it. If they led
//! to a block, anybody could have a service blocked that you need, by sending
//! packets in its name.
//!
//! And a finished exchange is not enough either: whoever tries a canary once
//! may be a neighbour who is curious, or a program that looks around. One thing
//! is enough alone: a sign-in at a canary of OpenCanary's **with a planted
//! account name**, one that exists nowhere but where it was left to be found
//! ([`crate::planted`]). The canary has to be one where the caller first reads
//! its answer ([`SIGN_INS`]); the address is that of the connection the system
//! had accepted, not something the caller says; and the names are those in this
//! program's own settings, not in the request.
//!
//! What is not taken, and why:
//!
//! | Evidence | Why not |
//! | --- | --- |
//! | canary: a port that was knocked at (5001 to 5005), TFTP, NTP, SNMP, SIP, LLMNR | one packet |
//! | canary: a sign-in with any other name | anybody may try a door |
//! | canary: VNC | it asks for no name |
//! | canary: connected, and no more (4000, 4001, 6002, 9003, 18001 and on) | nothing was tried |
//! | canary: web, web proxy, git, FTP, Telnet, Redis, RDP, MongoDB | a stranger can make another service call there: many fetch any address they are given; or one message is enough |
//! | canary: SMB | the address comes from the text of another program's log |
//! | canary name or account | asked for over UDP, or told by syslog, which is UDP and holds names the caller chose |
//! | canary rule of Wazuh, `spraying`, `stuffing` | the same: text of a log, often over UDP |
//! | `host_sweep`, `port_sweep`, `late_events` | about hosts inside, and made of single packets |
//! | `signature` and `signature_and_...` | a sensor that listens believes both halves of a connection that one device on the network wrote; and what it warns of is often a connection from inside to a service you need |
//! | devices, messages, series | not about a sender outside |

use crate::address;
use crate::planted::Planted;
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::Value;
use std::net::IpAddr;
use tw_event::{Mac, clean, parse_timestamp};

/// Types of OpenCanary's events that say that somebody tried to sign in, after
/// an exchange in which he had to use what the canary had answered: SSH, MySQL,
/// SQL Server with a password and with Windows.
pub const SIGN_INS: [i64; 4] = [4002, 8001, 9001, 9002];

/// Most pieces of evidence in one request.
const PIECES: usize = 8;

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
    #[serde(default)]
    pub evidence: Vec<Piece>,
}

/// One thing that was seen.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Piece {
    /// Which program told of it.
    pub source: String,
    /// The event as that program wrote it.
    pub event: Value,
}

impl Request {
    pub fn parse(b: &[u8]) -> Result<Request, String> {
        let r: Request = serde_json::from_slice(b)
            // Not what is in it: that may be a name nobody is to read here.
            .map_err(|e| format!("it cannot be read, at character {}", e.column()))?;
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

    /// The address to block, if the request is about one, and what proves who it
    /// was, in a few words.
    pub fn target(
        &self,
        own: &[IpNet],
        lab: bool,
        names: &Planted,
    ) -> Result<(IpAddr, String), String> {
        let a = address::outside(&self.about, own, lab)?;
        Ok((a, self.proof(a, names)?))
    }

    /// One piece that is enough alone.
    pub fn proof(&self, a: IpAddr, names: &Planted) -> Result<String, String> {
        if self.rule != "canary" {
            return Err(format!(
                "the rule {:?} does not prove who it was",
                clean(&self.rule, 40)
            ));
        }
        if self.evidence.len() > PIECES {
            return Err("it holds too much evidence".into());
        }
        let mut why = "there is no evidence".to_string();
        for p in &self.evidence {
            match p.sign_in(a, self.seen_micros, names) {
                Ok(said) => return Ok(said),
                Err(e) => why = e,
            }
        }
        Err(why)
    }
}

impl Piece {
    /// Whether this is a sign-in at a canary with a planted name. Neither
    /// answer holds the name.
    fn sign_in(&self, a: IpAddr, seen_micros: i64, names: &Planted) -> Result<String, String> {
        if self.source != "opencanary" {
            return Err("the evidence is not from a canary service itself".into());
        }
        let e = &self.event;
        let kind = e["logtype"].as_i64().ok_or("the evidence has no type")?;
        if !SIGN_INS.contains(&kind) {
            return Err(format!(
                "evidence of type {kind} is no sign-in that proves a finished exchange"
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
        if at != Some(seen_micros) {
            return Err("the evidence is of another time".into());
        }
        if names.is_empty() {
            return Err("no planted account names are set, so nothing is proven".into());
        }
        // SQL Server's sign-in with a password has a field of its own.
        let field = if kind == 9001 { "UserName" } else { "USERNAME" };
        if !e["logdata"][field].as_str().is_some_and(|n| names.has(n)) {
            return Err(
                "somebody tried to sign in at a canary, but not with a planted account name, \
                 which alone is not enough"
                    .into(),
            );
        }
        let node = names.hide(&clean(e["node_id"].as_str().unwrap_or("?"), 60));
        Ok(format!(
            "tried to sign in with a planted account name at canary {node}, port {} (type {kind}), \
             from port {}",
            e["dst_port"], e["src_port"]
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn names() -> Planted {
        Planted::new(["svc-tape"]).unwrap()
    }

    fn asks(kind: i64, name: &str) -> Value {
        let field = if kind == 9001 { "UserName" } else { "USERNAME" };
        json!({"v": 1, "id": "a".repeat(40), "tier": 1, "rule": "canary", "about": "8.8.4.4",
            "summary": "s", "seen_micros": 1_796_119_200_000_000_i64, "evidence": [{"source": "opencanary",
            "event": {"logtype": kind, "src_host": "8.8.4.4", "src_port": 50000,
                "dst_host": "10.0.0.5", "dst_port": 22, "node_id": "c1",
                "utc_time": "2026-12-01 10:00:00.000000", "logdata": {field: name}}}]})
    }

    fn judged_by(v: &Value, names: &Planted) -> Result<String, String> {
        let r = Request::parse(v.to_string().as_bytes())?;
        Ok(r.target(&[], false, names)?.1)
    }

    fn judged(v: &Value) -> Result<String, String> {
        judged_by(v, &names())
    }

    #[test]
    fn a_sign_in_with_a_planted_name_is_proof() {
        for k in SIGN_INS {
            for n in [
                "svc-tape",
                "SVC-Tape",
                "OFFICE\\svc-tape",
                "svc-tape@office.test",
            ] {
                let said = judged(&asks(k, n)).unwrap();
                assert!(!said.to_lowercase().contains("svc-tape"), "{said}");
            }
        }
    }

    #[test]
    fn with_another_name_it_is_not() {
        for n in [
            "",
            "root",
            "svc",
            "svc-tape2",
            "asvc-tape",
            " svc-tape",
            "svc-tape\0",
            "svc-tape\\x",
            "x@svc-tape",
        ] {
            let why = judged(&asks(4002, n)).unwrap_err();
            assert!(
                why.contains("not with a planted account name"),
                "{n:?}: {why}"
            );
        }
        let mut v = asks(4002, "x");
        for bad in [
            json!(null),
            json!({"PASSWORD": "svc-tape"}),
            json!({"USERNAME": ["svc-tape"]}),
            json!("svc-tape"),
        ] {
            v["evidence"][0]["event"]["logdata"] = bad;
            assert!(judged(&v).is_err());
        }
    }

    #[test]
    fn without_names_nothing_is() {
        for n in ["", "svc-tape", "root"] {
            let why = judged_by(&asks(4002, n), &Planted::default()).unwrap_err();
            assert!(why.contains("no planted account names"), "{why}");
        }
    }

    /// Also not with the right name.
    #[test]
    fn no_other_type_is() {
        for k in (0..=99_010).filter(|k| !SIGN_INS.contains(k)) {
            let why = judged(&asks(k, "svc-tape")).unwrap_err();
            assert!(why.contains("is no sign-in"), "{k}: {why}");
        }
    }

    #[test]
    fn evidence_has_to_fit() {
        let change = |f: &dyn Fn(&mut Value, &mut Value)| {
            let mut v = asks(4002, "svc-tape");
            let mut p = v["evidence"][0].take();
            f(&mut v, &mut p);
            if v["evidence"].get(0).is_some_and(Value::is_null) {
                v["evidence"][0] = p;
            }
            judged(&v)
        };
        change(&|_, _| ()).unwrap();
        type Change<'a> = &'a dyn Fn(&mut Value, &mut Value);
        let bad: &[Change] = &[
            &|v, _| v["about"] = "8.8.4.5".into(),
            &|_, p| p["event"]["src_host"] = "8.8.4.5".into(),
            &|_, p| p["event"]["src_host"] = "".into(),
            &|_, p| p["event"]["src_port"] = (-1).into(),
            &|_, p| p["event"]["src_port"] = "50000".into(),
            &|_, p| p["event"]["dst_port"] = 0.into(),
            &|_, p| p["event"]["utc_time"] = "2026-12-01 10:00:01.000000".into(),
            &|_, p| p["event"] = Value::Null,
            &|_, p| p["source"] = "wazuh".into(),
            &|_, p| p["source"] = Value::Null,
            &|v, _| v["evidence"] = json!([]),
            &|v, _| v["rule"] = "spraying".into(),
            &|v, _| v["rule"] = "signature".into(),
            &|v, _| v["rule"] = "signature_and_canary".into(),
            &|v, _| v["id"] = "x".into(),
            &|v, _| v["id"] = "../../../../../../../../etc/passwd12345678".into(),
            &|v, _| v["v"] = 2.into(),
            &|v, _| v["mode"] = "live".into(),
            &|v, _| v["secs"] = 5.into(),
            // The names are not the request's to say.
            &|v, _| v["planted_names"] = json!(["root"]),
        ];
        for (i, f) in bad.iter().enumerate() {
            assert!(change(f).is_err(), "{i}");
        }
    }

    /// Two that are each not enough are not enough together, and one that is
    /// about somebody else does not help.
    #[test]
    fn pieces_do_not_add_up() {
        let mut v = asks(4002, "root");
        let other = asks(8001, "root")["evidence"][0].clone();
        v["evidence"].as_array_mut().unwrap().push(other);
        let mut else_ = asks(4002, "svc-tape")["evidence"][0].clone();
        else_["event"]["src_host"] = "8.8.4.5".into();
        v["evidence"].as_array_mut().unwrap().push(else_);
        assert!(judged(&v).is_err());
        let good = asks(4002, "svc-tape")["evidence"][0].clone();
        v["evidence"].as_array_mut().unwrap().push(good);
        assert!(judged(&v).is_ok());
    }

    #[test]
    fn a_mistake_does_not_repeat_what_was_sent() {
        for bad in ["{\"v\": \"svc-tape\"}", "{\"svc-tape\": 1}"] {
            let why = Request::parse(bad.as_bytes()).unwrap_err();
            assert!(!why.contains("svc-tape"), "{why}");
        }
    }
}
