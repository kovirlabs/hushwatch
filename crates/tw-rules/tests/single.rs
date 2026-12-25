//! What the rules say about a single event to others: a signature hit, a sign-in that
//! failed at the machine that tells of it, and whom a decoy proves. All of it is made up.

use serde_json::{Value, json};
use std::net::IpAddr;
use tw_event::Event;
use tw_ingest::{Format, read_line};
use tw_rules::{Config, Rules};

const INSIDE: &str = "192.0.2.10";
const OTHER: &str = "192.0.2.11";
const OUTSIDE: &str = "203.0.113.9";
const NOW: i64 = 1_796_083_200_000_000;

fn rules(more: &str) -> Rules {
    Rules::new(Config::parse(&format!("internal = ['192.0.2.0/24']\n{more}")).unwrap())
}

fn read(f: Format, v: &Value) -> Event {
    read_line(f, &v.to_string()).unwrap()
}

/// A hit in a connection from `a` to `b`, whose answer to it has the signature.
fn hit(a: &str, b: &str) -> Value {
    json!({"timestamp": "2026-12-01T00:00:00.000000+0000", "event_type": "alert", "proto": "TCP",
        "src_ip": b, "src_port": 80, "dest_ip": a, "dest_port": 50_000, "direction": "to_client",
        "app_proto": "http", "flow": {"pkts_toserver": 4, "pkts_toclient": 5, "src_ip": a, "dest_ip": b},
        "alert": {"gid": 1, "signature_id": 9_000_001, "signature": "invented\u{202e} one", "severity": 1,
            "category": "A Network Trojan was detected"}})
}

fn about(r: &Rules, v: &Value) -> Vec<String> {
    let h = r.signature_hit(&read(Format::SuricataEve, v)).unwrap();
    h.about.iter().map(IpAddr::to_string).collect()
}

#[test]
fn a_hit_is_about_who_is_inside_or_else_who_began() {
    let r = rules("");
    let h = r.signature_hit(&read(Format::SuricataEve, &hit(INSIDE, OUTSIDE)));
    let h = h.unwrap();
    assert_eq!((h.severity, h.completed), (1, true));
    assert_eq!(h.category, "A Network Trojan was detected");
    assert!(h.label.starts_with("1:9000001 invented") && !h.label.contains('\u{202e}'));
    assert_eq!(about(&r, &hit(INSIDE, OUTSIDE)), [INSIDE]);
    assert_eq!(about(&r, &hit(OUTSIDE, INSIDE)), [INSIDE]);
    assert_eq!(about(&r, &hit(INSIDE, OTHER)).len(), 2);
    assert_eq!(about(&r, &hit(INSIDE, INSIDE)), [INSIDE]);
    assert_eq!(about(&r, &hit(OUTSIDE, "198.51.100.1")), [OUTSIDE]);
    // Another spelling of the same address.
    assert_eq!(
        about(&r, &hit("::ffff:192.0.2.10", "2001:db8::1")),
        [INSIDE]
    );
}

#[test]
fn only_a_followed_tcp_connection_is_completed() {
    let r = rules("");
    let completed = |k: &str, v: Value| {
        let mut h = hit(INSIDE, OUTSIDE);
        *h.pointer_mut(k).unwrap() = v;
        let e = read(Format::SuricataEve, &h);
        r.signature_hit(&e).unwrap().completed
    };
    assert!(completed("/proto", json!("TCP")));
    assert!(!completed("/proto", json!("UDP")));
    assert!(!completed("/app_proto", json!("failed")));
    assert!(!completed("/app_proto", Value::Null));
    assert!(!completed("/flow/pkts_toclient", json!(0)));
    assert!(!completed("/flow/pkts_toserver", json!(0)));
}

#[test]
fn what_is_ignored_is_no_hit() {
    let says = |set: &str, v: &Value| {
        let e = read(Format::SuricataEve, v);
        rules(set).signature_hit(&e).map(|h| h.about.len())
    };
    let (out, inn) = (hit(INSIDE, OUTSIDE), hit(OUTSIDE, INSIDE));
    assert_eq!(says("", &out), Some(1));
    assert_eq!(says("[signatures]\nignore = [9000001]", &out), None);
    let c = "[signatures]\nignore_categories = ['a network TROJAN was detected']";
    assert_eq!(says(c, &out), None);
    // A scanner of your own: nothing about whom it looks at, either.
    assert_eq!(says("ignore_sources = ['203.0.113.0/24']", &inn), None);
    assert_eq!(says("ignore_sources = ['192.0.2.10/32']", &out), None);
    // What somebody else does to the scanner is not the scanner's.
    assert_eq!(says("ignore_sources = ['192.0.2.10/32']", &inn), Some(0));
    let mut flow = out.clone();
    flow["event_type"] = "flow".into();
    assert_eq!(says("", &flow), None);
}

#[test]
fn a_hit_of_the_gateway_is_never_completed() {
    let r = rules("[signatures]\nwazuh_rules = ['100100']\n[canary]\nwazuh_rules = ['100102']");
    let alert = |rule: &str| {
        let v = json!({"timestamp": "2026-12-01T00:00:00.000+0000", "rule": {"id": rule, "description": "x"},
            "agent": {"id": "000", "name": "manager"}, "data": {"srcip": OUTSIDE, "dstip": INSIDE,
            "srcport": "5", "dstport": "80", "protocol": "TCP", "unifi_risk": "high"}});
        r.signature_hit(&read(Format::WazuhAlerts, &v))
    };
    let h = alert("100100").unwrap();
    assert!(!h.completed && h.category.is_empty());
    assert_eq!(alert("100102"), None);
}

fn failed(agent: Value, user: &str, src: &str) -> Value {
    json!({"timestamp": "2026-12-01T00:00:00.000+0000", "agent": agent,
        "rule": {"id": "5710", "description": "failed", "groups": ["sshd", "authentication_failed"]},
        "data": {"srcip": src, "srcuser": user}})
}

#[test]
fn a_failed_sign_in_counts_only_from_the_machine_itself() {
    let r = rules("ignore_sources = ['192.0.2.77/32']\n[canary]\naccounts = ['old-admin']");
    let of = |v: &Value| r.failed_at_itself(&read(Format::WazuhAlerts, v));
    let own = json!({"id": "003", "name": "server"});
    let (who, account) = of(&failed(own.clone(), "alice", OUTSIDE)).unwrap();
    assert_eq!(who.to_string(), OUTSIDE);
    // The same account, and another one.
    assert_eq!(
        of(&failed(own.clone(), " Alice", OTHER)).unwrap().1,
        account
    );
    assert_ne!(of(&failed(own.clone(), "bob", OUTSIDE)).unwrap().1, account);
    // The manager repeats what came over syslog.
    for agent in [
        json!({"id": "000", "name": "manager"}),
        json!({"id": "0", "name": "manager"}),
        json!({"id": "", "name": "server"}),
        json!({"id": 3, "name": "server"}),
        json!({"name": "server"}),
        Value::Null,
    ] {
        assert_eq!(of(&failed(agent, "alice", OUTSIDE)), None);
    }
    assert_eq!(of(&failed(own.clone(), "alice", "192.0.2.77")), None);
    assert_eq!(of(&failed(own.clone(), "-", OUTSIDE)), None);
    assert_eq!(of(&failed(own.clone(), "alice", "nowhere")), None);
    // Reported as a canary, and nobody's typing mistake.
    assert_eq!(of(&failed(own.clone(), "old-admin", OUTSIDE)), None);
    let mut good = failed(own, "alice", OUTSIDE);
    good["rule"]["groups"] = json!(["sshd", "authentication_success"]);
    assert_eq!(of(&good), None);
    // Zeek only saw a short session.
    let v = json!({"ts": 1_796_083_200.0, "uid": "C", "id.orig_h": OUTSIDE, "id.orig_p": 5, "id.resp_h": INSIDE,
        "id.resp_p": 22, "auth_success": false, "agent": {"id": "003"}});
    assert_eq!(r.failed_at_itself(&read(Format::ZeekSsh, &v)), None);
}

/// The kit has told of it itself. What it writes leads to no report with a planted
/// name in it, and to no block.
#[test]
fn an_event_of_the_decoy_kit_is_nothing_to_the_rules() {
    let mut r = rules("[canary]\naccounts = ['planted-name']");
    let v = json!({"v": 1, "id": "0123456789abcdef", "tree": "nas", "src": OUTSIDE, "kind": "lead_used",
        "dport": 22, "user": "planted-name", "code": 4002, "ts": 1_796_083_200.0, "allowlisted": false,
        "charge": 16.0, "confirmed": 16.0});
    let mut e = read(Format::Decoys, &v);
    assert!(r.see(&e, NOW).is_empty());
    assert_eq!(r.proven(&e), None);
    // Not even if it had what a line of OpenCanary has.
    e.raw["logtype"] = 4002.into();
    let v = json!({"dst_host": INSIDE, "dst_port": 22, "src_host": OUTSIDE, "src_port": 5, "logtype": 4002,
        "node_id": "c", "utc_time": "2026-12-01 00:00:00.000000", "logdata": {"USERNAME": "root"}});
    let canary = read(Format::Opencanary, &v);
    e.flow = canary.flow;
    assert_eq!(r.proven(&e), None);
    assert!(r.proven(&canary).is_some());
    assert_eq!(r.stats().not_used["decoy_kit"], 1);
    assert_eq!(r.stats().events, 1);
}
