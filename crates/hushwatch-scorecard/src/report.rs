//! A stored report, with what can be compared with a step.
//!
//! Its texts can hold names that strangers chose. Addresses are only taken from
//! places that the engine or a sensor filled in, never out of such a text.

use crate::journal::folded;
use crate::kinds;
use serde_json::Value;
use std::net::IpAddr;
use tw_event::{clean, parse_timestamp, parse_zeek_ts};

/// Something the report shows as evidence: who reached whom, and when.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seen {
    pub ts: Option<i64>,
    pub from: Vec<IpAddr>,
    pub to: Vec<IpAddr>,
    /// Of an entry about a device: its hardware address, and the address it uses.
    pub device: Option<String>,
    pub uses: Vec<IpAddr>,
    /// What the machine that tells of it calls itself: of a log or a decoy.
    pub machine: Option<String>,
    /// Too large to be stored, so only its start was, and nothing is known of it.
    pub cut: bool,
    /// A hit of a signature, or a line of a log, and not a connection.
    pub hit: bool,
}

#[derive(Clone, Debug)]
pub struct Report {
    pub id: String,
    pub rule: String,
    pub confidence: String,
    pub entity: String,
    /// The address it is about, if that is what it is about.
    pub who: Option<IpAddr>,
    /// Or the hardware address.
    pub mac: Option<String>,
    /// The time of the event that made the rule fire, by the clock of what saw it.
    /// Of a report that grows, that of the first one.
    pub ts: i64,
    pub summary: String,
    pub counted: String,
    pub threshold: i64,
    pub values: Vec<IpAddr>,
    pub seen: Vec<Seen>,
    /// Whether all that was counted is shown in it. Only the first ones are.
    pub whole: bool,
}

/// An address, or `ADDRESS port N` as in the reports about lists.
fn addr(v: &Value) -> Option<IpAddr> {
    let s = v.as_str()?;
    let end = s
        .split_once(" port ")
        .filter(|x| x.1.parse::<u16>().is_ok());
    end.map_or(s, |x| x.0).parse().ok().map(folded)
}

/// Follows a path with dots, but takes a name with dots first, as Zeek has them.
fn at<'a>(v: &'a Value, path: &str) -> &'a Value {
    match v.get(path) {
        Some(x) => x,
        None => path.split('.').fold(v, |v, k| &v[k]),
    }
}

fn addrs(v: &Value, paths: &[&str]) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = paths.iter().filter_map(|p| addr(at(v, p))).collect();
    out.sort();
    out.dedup();
    out
}

/// The two sides of an original event of any source, or of an entry that the
/// engine wrote itself.
fn seen(v: &Value) -> Seen {
    let text = |k: &str| v[k].as_str().and_then(parse_timestamp);
    let ts = (v["at_micros"].as_i64())
        .or_else(|| v.get("ts").and_then(parse_zeek_ts))
        .or_else(|| text("timestamp"))
        .or_else(|| text("utc_time"))
        .or_else(|| {
            let ms = v["fields"]["flowStartMilliseconds"].as_i64()?;
            ms.checked_mul(1000)
        });
    Seen {
        ts,
        device: v["device"].as_str().map(|m| clean(m, 32)),
        uses: addrs(v, &["address"]),
        machine: (v["agent"]["name"].as_str())
            .or(v["node_id"].as_str())
            .map(|n| clean(n, 64)),
        cut: v["cut"] == true,
        hit: v["event_type"] == "alert" || v["rule"].is_object(),
        from: addrs(
            v,
            &[
                "from",
                "id.orig_h",
                "src_ip",
                "src_host",
                "fields.sourceIPv4Address",
                "fields.sourceIPv6Address",
                "data.srcip",
                "data.src",
                "data.unifi_src_client_ip",
                "data.unifi_client_ip",
                "data.win.eventdata.ipAddress",
                "data.win.eventdata.sourceIp",
            ],
        ),
        to: addrs(
            v,
            &[
                "to",
                "id.resp_h",
                "dest_ip",
                "dst_host",
                "fields.destinationIPv4Address",
                "fields.destinationIPv6Address",
                "data.dstip",
                "data.dst",
                "data.win.eventdata.destinationIp",
                "agent.ip",
            ],
        ),
    }
}

/// Entries of evidence looked at.
const MOST: usize = 1000;

impl Report {
    /// `None` if it is no report as the engine writes them.
    pub fn read(hit: &Value) -> Option<Report> {
        let s = &hit["_source"];
        let text = |k: &str, most: usize| s[k].as_str().map(|t| clean(t, most));
        let rule = text("rule", 64)?;
        let entity = s["entity"].as_str()?;
        let ts = parse_timestamp(s["@timestamp"].as_str()?)?;
        let who = entity.strip_prefix("addr:").and_then(|a| a.parse().ok());
        let list = |k: &str| s[k].as_array().map_or(&[][..], |v| v);
        let seen: Vec<Seen> = list("evidence").iter().take(MOST).map(seen).collect();
        let entries = seen.iter().filter(|s| !s.cut).count();
        // Each hit of a signature is an entry, and what is counted is the signatures.
        let (n, shown) = if rule.starts_with("signature") {
            (s["weight"][3].as_u64(), entries)
        } else if rule == "list_hit" {
            // The values are marks, and connections are counted.
            (s["observed"].as_u64(), entries)
        } else {
            (s["observed"].as_u64(), entries.max(list("values").len()))
        };
        let mut values: Vec<IpAddr> = list("values").iter().filter_map(addr).collect();
        if rule.starts_with("signature") {
            // Names of signatures.
            values.clear();
        } else if rule.starts_with("slow_upload") {
            // `pair FROM > TO`, or only who sent it.
            let to = |v: &Value| {
                v.as_str()?
                    .strip_prefix("pair ")?
                    .split_once(" > ")?
                    .1
                    .parse()
                    .ok()
            };
            values.extend(list("values").iter().filter_map(to).map(folded));
        }
        let mut r = Report {
            whole: n.is_some_and(|n| n <= shown as u64),
            mac: entity.strip_prefix("mac:").map(|m| clean(m, 32)),
            id: clean(hit["_id"].as_str()?, 128),
            confidence: text("confidence", 16).unwrap_or_default(),
            entity: clean(entity, 200),
            who: who.map(folded),
            ts,
            summary: text("summary", 400).unwrap_or_default(),
            counted: text("counted", 64).unwrap_or_default(),
            threshold: s["threshold"].as_i64().unwrap_or(0),
            values,
            seen,
            rule,
        };
        // Evidence can be refused, or left out for lack of room. The text of this rule
        // is the engine's own up to there; what follows can have names of signatures.
        if ["port_sweep", "signature_and_port_sweep"].contains(&r.rule.as_str()) {
            let to = r.summary.split_once(" ports of ").map(|x| x.1);
            let to = to.and_then(|t| t.split(' ').next()?.parse().ok());
            r.values.extend(to.map(folded));
        }
        Some(r)
    }

    /// Whether this address did what is reported.
    pub fn by(&self, a: IpAddr) -> bool {
        if kinds::with_signature(&self.rule) {
            // An entry can be that of the signature.
            return self.who == Some(a);
        }
        let shown = || self.seen.iter().any(|s| s.from.contains(&a));
        match self.who {
            Some(w) if w == a => true,
            // It is about the host inside, also if that one was attacked.
            Some(_) => self.rule == "signature" && shown(),
            // About an account or a hardware address. What was counted for an account
            // are the addresses it was tried from.
            None => self.counted == "sources" && self.values.contains(&a) || shown(),
        }
    }

    /// Whether it names this address in any part.
    pub fn names(&self, a: IpAddr) -> bool {
        self.who == Some(a)
            || self.values.contains(&a)
            || (self.seen.iter()).any(|s| [&s.from, &s.to, &s.uses].iter().any(|v| v.contains(&a)))
    }

    /// The addresses that were reached, as far as it says.
    pub fn reached(&self) -> impl Iterator<Item = IpAddr> {
        let values = self.values.iter().filter(|_| self.counted != "sources");
        // With whom a signature had to do is another matter.
        let both = kinds::with_signature(&self.rule);
        let to = self.seen.iter().filter(move |s| !(both && s.hit));
        values.chain(to.flat_map(|s| &s.to)).copied()
    }

    /// Whether it can have reached more than it shows. Ports are always those of one.
    pub fn more(&self) -> bool {
        let ports = self.rule.ends_with("port_sweep") || self.counted == "ports";
        // Of what the other rule counted, only the first entries are kept.
        !ports && (!self.whole || kinds::with_signature(&self.rule))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn names_of_strangers_are_no_addresses() {
        let hit = json!({"_id": "a", "_source": {"@timestamp": "2026-12-27T10:00:00.000Z",
            "rule": "canary", "entity": "claimed:192.0.2.66", "counted": "canary touches",
            "summary": "claimed:192.0.2.66 tried 9 ports of 192.0.2.7 in 1 s\u{1b}[2J",
            "values": ["canary 192.0.2.66"], "evidence": [{"cut": true, "start": "192.0.2.66"}, 7, null]}});
        let r = Report::read(&hit).unwrap();
        assert!(!r.names("192.0.2.66".parse().unwrap()));
        assert_eq!(r.reached().count(), 0);
        assert!(!r.summary.contains('\u{1b}'));
        assert!(Report::read(&json!({"_id": "a", "_source": {"rule": 7}})).is_none());
    }
}
