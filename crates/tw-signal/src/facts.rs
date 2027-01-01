//! What one event says about whom. Depends on nothing but the event and the
//! settings, so that it is the same whenever the event is read.

use crate::follow::Follow;
use crate::key::{Feature, Key, bit, mark, name};
use crate::quiet::signs;
use crate::{Settings, Site};
use ipnet::IpNet;
use serde_json::Value;
use std::net::IpAddr;
use tw_event::{Event, FingerprintKind, Source, came_from, proto};

pub(crate) struct Fact {
    pub key: Key,
    /// More than a lone forged packet shows that it exists: it took part in a
    /// TCP connection after the other side had answered, say. Whoever can send
    /// both sides past the sensor can fake that, too.
    pub strong: bool,
    pub vlan: Option<u16>,
    pub adds: Vec<(Feature, u64)>,
    /// It belongs to the time at which the event ended, and not to its beginning.
    pub at_end: bool,
    /// The sets of slots it is noted in.
    pub marks: &'static [usize],
    /// The same for [`crate::key::sign`].
    pub signs: &'static [usize],
    /// The address of an agent's machine.
    pub addr: Option<IpAddr>,
}

pub(crate) fn within(nets: &[IpNet], a: IpAddr) -> bool {
    nets.iter().any(|n| n.contains(&a))
}

/// Whether it is the address of one machine.
pub(crate) fn single(a: IpAddr) -> bool {
    !(a.is_unspecified()
        || a.is_multicast()
        || a.is_loopback()
        || matches!(a, IpAddr::V4(x) if x.is_broadcast()))
}

/// A whole connection, as a tool saw it.
pub(crate) struct Conn {
    pub(crate) answered: bool,
    /// The one who asked has also received the answer.
    proved: bool,
    /// And then both sent data. Whoever forges the packets of one side only does
    /// not get this far: the other one takes no data without the number that it
    /// sent before.
    pub(crate) exchanged: bool,
    out: u64,
    back: u64,
}

impl Conn {
    /// What was sent and is no answer to what came.
    fn uploaded(&self) -> [(Feature, u64); 2] {
        let n = self.out.saturating_sub(self.back / 10);
        let loosely = self.answered && !self.exchanged;
        [
            (Feature::Uploaded, if self.exchanged { n } else { 0 }),
            (Feature::UploadedLoosely, if loosely { n } else { 0 }),
        ]
    }
}

pub(crate) fn conn(e: &Event, tcp: bool) -> Option<Conn> {
    let r = &e.raw;
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    match (e.source, e.kind.as_str()) {
        (Source::Zeek, "conn") => {
            // Capital letters are the side that asked: S its opening packet, A
            // an acknowledgement; h and d are the other's answer.
            let h = r["history"].as_str().unwrap_or("");
            let has = |c| h.contains(c);
            Some(Conn {
                answered: has('d') || tcp && has('h'),
                proved: tcp && has('S') && has('h') && has('A'),
                exchanged: tcp && "ShADd".chars().all(has),
                // Bytes of whole packets. Zeek's `orig_bytes` comes from
                // sequence numbers, which one odd packet can make huge.
                out: n(&r["orig_ip_bytes"]),
                back: n(&r["resp_ip_bytes"]),
            })
        }
        (Source::Suricata, "flow") => {
            let f = &r["flow"];
            let flags =
                |k: &str| u8::from_str_radix(r["tcp"][k].as_str().unwrap_or(""), 16).unwrap_or(0);
            let shaken = flags("tcp_flags_tc") & 0x12 == 0x12;
            // Acknowledged, and with data to be passed on at once.
            let data = |k| flags(k) & 0x1a == 0x1a;
            Some(Conn {
                answered: if tcp {
                    shaken || n(&f["bytes_toclient"]) > 0 && flags("tcp_flags_tc") & 0x04 == 0
                } else {
                    n(&f["pkts_toclient"]) > 0
                },
                proved: tcp && shaken && flags("tcp_flags_ts") & 0x12 == 0x12,
                exchanged: tcp && data("tcp_flags_ts") && data("tcp_flags_tc"),
                out: n(&f["bytes_toserver"]),
                back: n(&f["bytes_toclient"]),
            })
        }
        _ => None,
    }
}

/// What programs write where there is no address, or for the machine itself.
/// Anything else that is no address may stand for one.
const NO_ADDRESS: [&str; 4] = ["", "-", "local", "localhost"];

/// Something is written where an address belongs, but which one is not known.
struct Unreadable;

/// Reads an address out of an alert, if there is one. Decoders pass on what was
/// in the message, so it can be anything.
fn address(v: &Value) -> Result<Option<IpAddr>, Unreadable> {
    if v.is_null() {
        return Ok(None);
    }
    let t = v.as_str().ok_or(Unreadable)?.trim();
    if NO_ADDRESS.iter().any(|n| t.eq_ignore_ascii_case(n)) {
        return Ok(None);
    }
    // The zone says on which interface an IPv6 address is, not whose it is.
    let a = match t.split_once('%') {
        Some((a, zone)) if !zone.is_empty() => a.parse().map(IpAddr::V6),
        _ => t.parse(),
    };
    a.map(|a| Some(a.to_canonical())).map_err(|_| Unreadable)
}

/// Bytes of the longest way to write an address.
const LONGEST: usize = 45;

/// Whether an address for which `is` holds stands anywhere in this, also in the
/// middle of a text or with a port behind it.
fn mentions(v: &Value, is: &dyn Fn(IpAddr) -> bool) -> bool {
    let read = |t: &str| t.parse().is_ok_and(|a: IpAddr| is(a.to_canonical()));
    // A colon can be part of the address, or stand before it, behind it, or both.
    // Some write the port behind a dot.
    let word = |t: &str| {
        let starts = t.match_indices(':').map(|(i, _)| i + 1);
        std::iter::once(0).chain(starts).any(|from| {
            // All of it is ASCII. One more byte shows where the longest ends.
            let near = &t[from..t.len().min(from + LONGEST + 1)];
            let ends = near.match_indices([':', '.']).map(|(i, _)| i);
            let whole = (from + near.len() == t.len()).then_some(near.len());
            ends.chain(whole).any(|to| read(&near[..to]))
        })
    };
    match v {
        Value::String(t) => t
            .split(|c: char| !c.is_ascii_hexdigit() && c != '.' && c != ':')
            .any(word),
        Value::Array(all) => all.iter().any(|v| mentions(v, is)),
        Value::Object(all) => all.values().any(|v| mentions(v, is)),
        _ => false,
    }
}

/// The addresses from which an alert says that somebody came.
fn from(e: &Event) -> Result<Vec<IpAddr>, Unreadable> {
    let d = &e.raw["data"];
    let mut all = vec![];
    for path in came_from::all() {
        let v = path.split('.').try_fold(d, |v, k| v.get(k));
        all.extend(address(v.unwrap_or(&Value::Null))?);
    }
    let known = [
        e.flow.map(|f| f.src_ip),
        e.client.as_ref().and_then(|c| c.addr),
    ];
    all.extend(known.into_iter().flatten().map(|a| a.to_canonical()));
    Ok(all)
}

/// Everything an event adds to the series, all of it at the time of the event.
pub(crate) fn facts(e: &Event, set: &Settings, site: &Site, follow: &Follow) -> Vec<Fact> {
    let mut out = Vec::new();
    let vlan = e.link.and_then(|l| l.vlan);
    let fact = |key, strong, adds: &[(Feature, u64)]| Fact {
        key,
        strong,
        vlan,
        adds: adds.to_vec(),
        at_end: false,
        marks: &[],
        signs: &[],
        addr: None,
    };
    if e.source == Source::Wazuh {
        let agent = e.host.as_deref().and_then(name);
        if let Some(a) = &agent {
            let addr = address(&e.raw["agent"]["ip"]).unwrap_or(None);
            out.push(Fact {
                marks: &[mark::THERE],
                addr: addr.filter(|a| single(*a) && follow.home(*a, None)),
                ..fact(Key::Agent(a.clone()), true, &[(Feature::Events, 1)])
            });
        }
        // Who cannot be placed is treated like a guest.
        let guest = match from(e) {
            // If no field that is known tells from where, any other may, or the
            // original line.
            Ok(all) if follow.any() && !all.iter().any(|a| single(*a)) => {
                let not_home = |a| !follow.other(a, vlan);
                [&e.raw["data"], &e.raw["full_log"]]
                    .iter()
                    .any(|v| mentions(v, &not_home))
            }
            Ok(all) => all.iter().any(|a| !follow.other(*a, vlan)),
            Err(Unreadable) => follow.any(),
        };
        if let Some(who) = e.account.as_deref().filter(|_| !guest).and_then(name) {
            let groups = e.raw["rule"]["groups"].as_array();
            let failed = groups.is_some_and(|g| {
                let bad = &site.failed_sign_in_groups;
                g.iter()
                    .any(|x| x.as_str().is_some_and(|x| bad.iter().any(|b| b == x)))
            });
            let adds = [(Feature::Events, 1), (Feature::Failures, u64::from(failed))];
            // Anybody can fail to sign in under any name.
            out.push(fact(Key::Account(who.clone()), !failed, &adds));
            if let Some(a) = agent {
                out.push(Fact {
                    marks: if failed {
                        &[]
                    } else {
                        &[mark::START, mark::END]
                    },
                    ..fact(Key::AccountAt(who, a), !failed, &adds)
                });
            }
        }
        return out;
    }
    let Some(f) = e.flow else { return out };
    let (src, dst) = (f.src_ip.to_canonical(), f.dst_ip.to_canonical());
    let kept = |a: IpAddr| follow.other(a, vlan);
    let host = |a: IpAddr| single(a) && within(&site.internal, a) && follow.home(a, vlan);
    let (own, pair) = signs(e, set);
    if e.source == set.network_from.source() {
        if let Some(c) = conn(e, f.proto == proto::TCP) {
            let up = if single(dst) && !within(&site.internal, dst) {
                c.uploaded()
            } else {
                [(Feature::Uploaded, 0), (Feature::UploadedLoosely, 0)]
            };
            if host(src) {
                let failed = single(dst) && !c.answered;
                let adds = [
                    (Feature::Connections, 1),
                    (Feature::Failed, u64::from(failed)),
                    (Feature::BytesOut, c.out),
                    (Feature::BytesIn, c.back),
                    (Feature::Destinations, bit(dst)),
                    up[0],
                    up[1],
                ];
                out.push(Fact {
                    signs: own,
                    ..fact(Key::Host(src), c.proved, &adds)
                });
                if c.exchanged {
                    out.push(Fact {
                        at_end: true,
                        marks: &[mark::TOOK_PART, mark::BEGAN],
                        ..fact(Key::Host(src), true, &[(Feature::Exchanges, 1)])
                    });
                }
                if single(dst) && kept(dst) {
                    let adds = [
                        (Feature::Connections, 1),
                        (Feature::BytesOut, c.out),
                        up[0],
                        up[1],
                    ];
                    let (pair, with) = (Key::Pair(src, dst), pair);
                    if c.exchanged {
                        out.push(Fact {
                            at_end: true,
                            marks: &[mark::END],
                            ..fact(pair.clone(), true, &[])
                        });
                    }
                    out.push(Fact {
                        marks: if c.exchanged { &[mark::START] } else { &[] },
                        signs: with,
                        ..fact(pair, c.proved, &adds)
                    });
                }
            }
            // An address that says nothing may not exist: a scan asks them all.
            if host(dst) && c.answered && dst != src {
                let adds = [
                    (Feature::Served, 1),
                    (Feature::BytesOut, c.back),
                    (Feature::BytesIn, c.out),
                ];
                out.push(fact(Key::Host(dst), c.proved, &adds));
                if c.exchanged {
                    out.push(Fact {
                        at_end: true,
                        marks: &[mark::TOOK_PART],
                        ..fact(Key::Host(dst), true, &[])
                    });
                }
            }
        } else if e.kind == "dns" && host(src) && f.dst_port == Some(53) {
            // Suricata writes the answer too.
            let answer = matches!(e.raw["dns"]["type"].as_str(), Some("response" | "answer"));
            if !answer {
                // Zeek writes one line for question and answer. Of Suricata's the
                // question has to do.
                let answered = e.source != Source::Zeek || !e.raw["rcode"].is_null();
                out.push(Fact {
                    marks: if answered { &[mark::LOOKUP] } else { &[] },
                    ..fact(Key::Host(src), false, &[(Feature::Queries, 1)])
                });
            }
        }
    }
    if !own.is_empty() && host(src) {
        // By the end as well, as one that goes on for long is written as one. At the
        // end, or it would be counted once more if there is no room.
        out.push(Fact {
            at_end: true,
            signs: own,
            ..fact(Key::Host(src), false, &[])
        });
    }
    let tls = matches!(e.kind.as_str(), "tls" | "ssl");
    if tls && e.source == set.fingerprints_from.source() && kept(src) && kept(dst) {
        let ja4 = e.fingerprint(FingerprintKind::Ja4).and_then(name);
        if let Some(ja4) = ja4 {
            let inside = host(src);
            let adds = [(Feature::Connections, 1), (Feature::Destinations, bit(dst))];
            out.push(fact(Key::Fingerprint(ja4.clone()), inside, &adds));
            if host(dst) {
                let adds = [(Feature::Connections, 1)];
                out.push(fact(Key::FingerprintAt(ja4, dst), inside, &adds));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Tool;
    use serde_json::json;
    use tw_ingest::{Format, read_line};

    fn site() -> Site {
        Site {
            internal: vec!["10.0.0.0/8".parse().unwrap()],
            guests: Default::default(),
            failed_sign_in_groups: vec!["authentication_failed".into()],
            witnesses: vec![],
        }
    }

    fn of(set: &Settings, f: Format, v: Value) -> Vec<String> {
        let e = read_line(f, &v.to_string()).unwrap();
        let show = |x: &Fact| {
            let adds = x.adds.iter().filter(|a| a.0 != Feature::Destinations);
            let adds: Vec<_> = adds.map(|a| format!("{:?}={}", a.0, a.1)).collect();
            let how = if x.strong { "" } else { " weak" };
            format!("{}{how}: {}", x.key, adds.join(" "))
        };
        facts(&e, set, &site(), &Follow::new(set, &site()))
            .iter()
            .filter(|f| !f.at_end)
            .map(show)
            .collect()
    }

    /// Whose slots an event is noted in.
    fn marks(set: &Settings, f: Format, v: Value) -> Vec<String> {
        let e = read_line(f, &v.to_string()).unwrap();
        let all = facts(&e, set, &site(), &Follow::new(set, &site()));
        let all = all.iter().filter(|f| !f.marks.is_empty());
        all.map(|f| {
            let end = if f.at_end { " at its end" } else { "" };
            format!("{} {:?}{end}", f.key, f.marks)
        })
        .collect()
    }

    #[test]
    fn only_what_takes_both_sides_is_noted() {
        let mut set = Settings::default();
        let c = |p, h| marks(&set, Format::ZeekConn, zeek("10.0.0.1", "10.0.0.2", p, h));
        assert_eq!(
            c("tcp", "ShADadFf"),
            [
                "host 10.0.0.1 [0, 1] at its end",
                "pair 10.0.0.1 > 10.0.0.2 [1] at its end",
                "pair 10.0.0.1 > 10.0.0.2 [0]",
                "host 10.0.0.2 [0] at its end"
            ]
        );
        // Lone packets, a handshake that one side can fake, an answer to UDP.
        for (p, h) in [
            ("tcp", "S"),
            ("tcp", "ShA"),
            ("tcp", "ShADa"),
            ("udp", "Dd"),
        ] {
            assert_eq!(c(p, h).len(), 0, "{h}");
        }
        let ask = |more: Value| {
            let mut v = json!({"ts": 1.0, "uid": "C", "id.orig_h": "10.0.0.1", "id.orig_p": 5,
                "id.resp_h": "10.0.0.2", "id.resp_p": 53, "proto": "udp", "query": "a.example"});
            let more = more.as_object().unwrap().clone();
            v.as_object_mut().unwrap().extend(more);
            marks(&set, Format::ZeekDns, v)
        };
        assert_eq!(ask(json!({"rcode": 3})), ["host 10.0.0.1 [2]"]);
        assert_eq!(ask(json!({})).len(), 0, "nobody answered");
        let v = |ip: &str| {
            json!({"timestamp": "2026-12-01T10:00:00.000+0000", "agent": {"name": "PC", "ip": ip},
                "rule": {"id": "1", "groups": []}, "data": {}})
        };
        let at = |ip: &str| {
            let e = read_line(Format::WazuhAlerts, &v(ip).to_string()).unwrap();
            facts(&e, &set, &site(), &Follow::new(&set, &site()))[0].addr
        };
        assert_eq!(at("10.0.0.1"), "10.0.0.1".parse().ok());
        assert_eq!((at("127.0.0.1"), at("any")), (None, None));
        set.network_from = Tool::Suricata;
        let flow = |a: &str, b: &str| {
            let v = json!({"timestamp": "2026-12-01T10:00:00.000000+0000", "event_type": "flow",
                "src_ip": "10.0.0.1", "src_port": 5, "dest_ip": "192.0.2.2", "dest_port": 443,
                "proto": "TCP", "tcp": {"tcp_flags_ts": a, "tcp_flags_tc": b}});
            marks(&set, Format::SuricataEve, v).len()
        };
        assert_eq!(
            (flow("1b", "1b"), flow("13", "1b"), flow("1b", "12")),
            (3, 0, 0)
        );
    }

    fn zeek(src: &str, dst: &str, proto: &str, history: &str) -> Value {
        json!({"ts": 1.0, "uid": "C", "id.orig_h": src, "id.orig_p": 5, "id.resp_h": dst,
            "id.resp_p": 443, "proto": proto, "history": history, "orig_ip_bytes": 100,
            "resp_ip_bytes": 200, "orig_bytes": 4_000_000_000u64})
    }

    #[test]
    fn connections() {
        let set = Settings::default();
        let c = |a, b, p, h| of(&set, Format::ZeekConn, zeek(a, b, p, h));
        assert_eq!(
            c("10.0.0.1", "192.0.2.1", "tcp", "ShADadFf"),
            [
                "host 10.0.0.1: Connections=1 Failed=0 BytesOut=100 BytesIn=200 Uploaded=80 UploadedLoosely=0",
                "pair 10.0.0.1 > 192.0.2.1: Connections=1 BytesOut=100 Uploaded=80 UploadedLoosely=0"
            ]
        );
        // A server that sends much is seen to send much.
        assert_eq!(
            c("192.0.2.1", "10.0.0.1", "tcp", "ShADadFf"),
            ["host 10.0.0.1: Served=1 BytesOut=200 BytesIn=100"]
        );
        // Nobody there, refused, a forged opening packet, a lookup, a group.
        assert_eq!(c("192.0.2.1", "10.0.0.1", "tcp", "S").len(), 0);
        assert!(
            c("10.0.0.1", "192.0.2.1", "tcp", "Sr")[0].contains("weak: Connections=1 Failed=1")
        );
        assert!(
            c("10.0.0.1", "192.0.2.1", "tcp", "Shr")[0].contains("weak: Connections=1 Failed=0")
        );
        assert!(
            c("10.0.0.1", "192.0.2.1", "udp", "Dd")[0].contains("weak: Connections=1 Failed=0")
        );
        // What is uploaded over UDP is kept apart, and only counts if it was answered.
        let udp = |h| c("10.0.0.1", "192.0.2.1", "udp", h)[0].clone();
        assert!(udp("Dd").ends_with("Uploaded=0 UploadedLoosely=80"));
        assert!(udp("D").ends_with("Uploaded=0 UploadedLoosely=0"));
        let syn = c("10.0.0.1", "192.0.2.1", "tcp", "S");
        assert!(syn[0].ends_with("Uploaded=0 UploadedLoosely=0"), "{syn:?}");
        let group = c("10.0.0.1", "224.0.0.251", "udp", "D");
        assert_eq!(group.len(), 1);
        assert!(group[0].contains("Failed=0"), "{group:?}");
        assert_eq!(
            c("::ffff:10.0.0.1", "::ffff:192.0.2.1", "udp", "Dd").len(),
            2
        );
    }

    #[test]
    fn what_is_left_out() {
        let mut set = Settings {
            ignore: vec!["10.9.0.0/16".parse().unwrap()],
            ..Settings::default()
        };
        let c = |set: &Settings, a, b| of(set, Format::ZeekConn, zeek(a, b, "tcp", "ShADad"));
        assert_eq!(c(&set, "10.9.0.1", "192.0.2.1").len(), 0);
        // What the other one did is kept, but not with whom.
        let with_guest = c(&set, "10.0.0.1", "10.9.0.1");
        assert_eq!(with_guest.len(), 1, "{with_guest:?}");
        set.network_from = Tool::Suricata;
        assert_eq!(c(&set, "10.0.0.1", "192.0.2.1").len(), 0);
    }

    #[test]
    fn lookups_flows_and_fingerprints() {
        let mut set = Settings::default();
        let dns = |port: u16| {
            json!({"ts": 1.0, "uid": "C", "id.orig_h": "10.0.0.1", "id.orig_p": 5,
                "id.resp_h": "10.0.0.2", "id.resp_p": port, "proto": "udp", "query": "a.example"})
        };
        assert_eq!(
            of(&set, Format::ZeekDns, dns(53)),
            ["host 10.0.0.1 weak: Queries=1"]
        );
        // mDNS is no question to a server.
        assert_eq!(of(&set, Format::ZeekDns, dns(5353)).len(), 0);
        let eve = |kind: &str, more: Value| {
            let mut v = json!({"timestamp": "2026-12-01T10:00:00.000000+0000", "event_type": kind,
                "src_ip": "10.0.0.1", "src_port": 5, "dest_ip": "10.0.0.2", "dest_port": 53,
                "proto": "TCP"});
            v.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            v
        };
        let tls = eve("tls", json!({"tls": {"ja4": "t13d1"}}));
        assert_eq!(
            of(&set, Format::SuricataEve, tls),
            [
                "fingerprint t13d1: Connections=1",
                "fingerprint_at t13d1 > 10.0.0.2: Connections=1"
            ]
        );
        set.network_from = Tool::Suricata;
        let flow = |a: &str, b: &str| {
            eve(
                "flow",
                json!({"flow": {"bytes_toserver": 7, "bytes_toclient": 9},
                "tcp": {"tcp_flags_ts": a, "tcp_flags_tc": b}}),
            )
        };
        assert_eq!(
            of(&set, Format::SuricataEve, flow("1b", "1b")),
            [
                "host 10.0.0.1: Connections=1 Failed=0 BytesOut=7 BytesIn=9 Uploaded=0 UploadedLoosely=0",
                "pair 10.0.0.1 > 10.0.0.2: Connections=1 BytesOut=7 Uploaded=0 UploadedLoosely=0",
                "host 10.0.0.2: Served=1 BytesOut=9 BytesIn=7"
            ]
        );
        assert!(of(&set, Format::SuricataEve, flow("02", "14"))[0].contains("Failed=1"));
        for (kind, n) in [("request", 1), ("query", 1), ("response", 0), ("answer", 0)] {
            let v = eve("dns", json!({"dns": {"type": kind}}));
            assert_eq!(of(&set, Format::SuricataEve, v).len(), n, "{kind}");
        }
    }

    #[test]
    fn alerts() {
        let v = |groups: Value| {
            json!({"timestamp": "2026-12-01T10:00:00.000+0000", "agent": {"name": "PC"},
                "rule": {"id": "1", "groups": groups}, "data": {"dstuser": "Bob"}})
        };
        let set = Settings::default();
        assert_eq!(
            of(
                &set,
                Format::WazuhAlerts,
                v(json!(["authentication_failed"]))
            ),
            [
                "agent pc: Events=1",
                "account bob weak: Events=1 Failures=1",
                "account_at bob > pc weak: Events=1 Failures=1"
            ]
        );
        assert_eq!(
            of(&set, Format::WazuhAlerts, v(json!("x")))[1],
            "account bob: Events=1 Failures=0"
        );
    }
}
