//! Somebody who forges packets, or makes others call, to have a service blocked
//! that the owner needs. From the lines the tools would write, through the real
//! reader and the real rules, to the decision here.

mod common;

use common::*;
use serde_json::{Value, json};
use tw_ingest::{Format, read_line};
use tw_respond::core::Answer;
use tw_respond::request::SIGN_INS;
use tw_rules::{Config as RulesConfig, PROVEN, Rules};

/// What the owner needs, and somebody wants to have blocked.
const NEEDED: &str = "8.8.4.4";

fn rules() -> Rules {
    let c = RulesConfig::parse(
        "[canary]\naccounts = ['svc-tape']\ndomains = ['vault.example.com']\nwazuh_rules = ['100201']\n",
    );
    Rules::new(c.unwrap())
}

fn canary(kind: i64, src: &str, data: Value) -> String {
    json!({"dst_host": "10.0.0.5", "dst_port": 22, "logdata": data, "logtype": kind,
        "node_id": "canary-1", "src_host": src, "src_port": 50000,
        "utc_time": "2026-12-25 01:00:00.000000"})
    .to_string()
}

const TS: &str = "1798160400.000000";

/// Each is what a tool writes after somebody forged NEEDED as the sender, or
/// had it call.
fn forged() -> Vec<(&'static str, Format, String)> {
    let conn = |state: &str, history: &str, proto: &str| {
        json!({"ts": TS.parse::<f64>().unwrap(), "uid": "C1", "id.orig_h": NEEDED, "id.orig_p": 40000,
            "id.resp_h": "10.0.0.5", "id.resp_p": 22, "proto": proto, "conn_state": state,
            "history": history, "orig_pkts": 3, "resp_pkts": 2, "orig_bytes": 10, "resp_bytes": 0})
        .to_string()
    };
    let eve = |known: Option<&str>, category: &str| {
        let mut v = json!({"timestamp": "2026-12-25T01:00:00.000000+0000", "event_type": "alert",
            "src_ip": NEEDED, "src_port": 40000, "dest_ip": "10.0.0.5", "dest_port": 22, "proto": "TCP",
            "alert": {"gid": 1, "signature_id": 9, "signature": "x", "category": category, "severity": 1},
            "flow": {"pkts_toserver": 5, "pkts_toclient": 5, "src_ip": NEEDED, "dest_ip": "10.0.0.5"}});
        if let Some(k) = known {
            v["app_proto"] = k.into();
        }
        v.to_string()
    };
    let wazuh = |rule: &str, group: &str, user: &str| {
        json!({"timestamp": "2026-12-25T01:00:00.000+0000", "id": "1", "agent": {"id": "0", "name": "m"},
            "rule": {"id": rule, "level": 5, "description": "sshd: failed", "groups": [group]},
            "data": {"srcip": NEEDED, "srcuser": user, "dstuser": user}, "location": "192.0.2.1",
            "full_log": format!("Failed password for invalid user a from {NEEDED} port 1 ssh2")})
        .to_string()
    };
    // An entry of a gateway's firewall comes over UDP too, and says who was allowed.
    let entry = |rule: &str, policy: &str| {
        json!({"timestamp": "2026-12-25T01:00:00.000+0000", "id": "1", "agent": {"id": "000", "name": "m"},
            "rule": {"id": rule, "level": 3, "description": format!("UniFi: Firewall entry by {policy}"),
                "groups": ["hushwatch", "unifi_firewall", "unifi_firewall_allowed"]},
            "data": {"srcip": NEEDED, "srcport": "40000", "dstip": "10.0.0.5", "dstport": "22", "protocol": "TCP",
                "unifi_firewall_rule": "LAN_LAN-A-1", "unifi_firewall_action": "A", "unifi_firewall_policy": policy},
            "location": "192.0.2.1",
            "full_log": format!("GW [LAN_LAN-A-1] DESCR=\"{policy}\" IN=br0 OUT=br1 SRC={NEEDED} DST=10.0.0.5 PROTO=TCP SPT=40000 DPT=22")})
        .to_string()
    };
    let mut all = vec![
        ("a firewall entry", Format::WazuhAlerts, entry("100622", "Allow")),
        ("a firewall entry with a canary's name", Format::WazuhAlerts, entry("100622", NAME)),
        ("a blocked connection", Format::WazuhAlerts, entry("100623", "Block")),
        ("a lone packet", Format::ZeekConn, conn("S0", "S", "tcp")),
        ("a half-open connection", Format::ZeekConn, conn("SH", "ShR", "tcp")),
        ("a finished record nobody answered", Format::ZeekConn, conn("SF", "SADFa", "tcp")),
        ("a UDP sender", Format::ZeekConn, conn("SF", "Dd", "udp")),
        ("a signature in a packet", Format::SuricataEve, eve(None, "A Network Trojan was detected")),
        ("a signature in a connection", Format::SuricataEve, eve(Some("ssh"), "Successful User Privilege Gain")),
        ("a canary account by syslog", Format::WazuhAlerts, wazuh("5710", "authentication_failed", NAME)),
        ("a canary rule by syslog", Format::WazuhAlerts, wazuh("100201", "x", "a")),
        ("a canary name over UDP", Format::ZeekDns,
            json!({"ts": TS.parse::<f64>().unwrap(), "uid": "C2", "id.orig_h": NEEDED, "id.orig_p": 5353,
                "id.resp_h": "10.0.0.5", "id.resp_p": 53, "proto": "udp", "query": "vault.example.com"}).to_string()),
    ];
    // Knocks, UDP services, and what others can be made to call.
    for kind in [
        2000, 2001, 12001, 3000, 3001, 3002, 3003, 4000, 4001, 5000, 5001, 5002, 5003, 5004, 5005,
        6001, 6002, 7001, 9003, 10001, 11001, 13001, 14001, 15001, 16001, 17001, 18001, 18002,
        18003, 18004, 18005, 19001, 20001, 99000,
    ] {
        all.push((
            "a canary",
            Format::Opencanary,
            canary(kind, NEEDED, json!({"USERNAME": NAME})),
        ));
    }
    all
}

/// Asks for a block all the same, as an engine would that has been taken over
/// or has a mistake in it.
fn insist(h: &Home, e: &tw_event::Event, rule: &str) -> Answer {
    let mut r = h.touch(NEEDED);
    r["rule"] = rule.into();
    r["seen_micros"] = e.ts_micros.into();
    r["evidence"] = json!([{"source": e.source.name(), "event": e.raw}]);
    h.core().ask(r.to_string().as_bytes())
}

#[test]
fn nothing_forged_leads_to_a_block() {
    for (what, format, line) in forged() {
        let e = read_line(format, &line).unwrap_or_else(|e| panic!("{what}: {e:?} {line}"));
        let mut rules = rules();
        assert_eq!(rules.proven(&e), None, "{what}: {line}");
        // A flood of it does no more.
        let mut found = vec![];
        for _ in 0..50 {
            found.extend(rules.see(&e, e.ts_micros.unwrap()));
        }
        found.extend(rules.finish());
        let h = Home::new(LIVE);
        for d in &found {
            let a = insist(&h, &e, d.rule);
            assert!(matches!(a, Answer::Refused(_)), "{what}, {}: {a:?}", d.rule);
        }
        let a = insist(&h, &e, "canary");
        assert!(matches!(a, Answer::Refused(_)), "{what}: {a:?}");
        h.core().tick();
        assert!(h.world.get().made.is_empty(), "{what}");
    }
}

/// The two that this is about, so that the test above is not empty: with real
/// evidence the same path does lead to a block.
#[test]
fn a_real_sign_in_does() {
    for kind in SIGN_INS {
        let line = canary(
            kind,
            NEEDED,
            json!({"USERNAME": NAME, "UserName": NAME, "PASSWORD": "x"}),
        );
        let e = read_line(Format::Opencanary, &line).unwrap();
        assert_eq!(rules().proven(&e), NEEDED.parse().ok());
        let h = Home::new(LIVE);
        let a = insist(&h, &e, "canary");
        assert!(matches!(a, Answer::Planned(_)), "{kind}: {a:?}");
        h.core().tick();
        assert_eq!(h.world.blocked(), [NEEDED]);
    }
}

/// Names and passwords are the caller's to choose.
#[test]
fn who_signs_in_cannot_name_another() {
    let data = json!({"USERNAME": format!("a from {NEEDED} port 22"), "PASSWORD": NEEDED,
        "src_host": NEEDED, "REMOTEVERSION": format!("\",\"src_host\":\"{NEEDED}")});
    let e = read_line(Format::Opencanary, &canary(4002, "5.5.5.5", data)).unwrap();
    assert_eq!(rules().proven(&e), "5.5.5.5".parse().ok());
    let h = Home::new(LIVE);
    assert!(matches!(insist(&h, &e, "canary"), Answer::Refused(_)));
}

#[test]
fn both_programs_mean_the_same_types() {
    assert_eq!(SIGN_INS, PROVEN);
}

#[test]
fn inside_and_ignored_are_not_asked_about() {
    let r = Rules::new(RulesConfig {
        ignore_sources: vec!["5.5.5.0/24".parse().unwrap()],
        ..RulesConfig::default()
    });
    for a in ["10.0.0.9", "192.168.1.1", "5.5.5.5"] {
        let e = read_line(Format::Opencanary, &canary(4002, a, json!({}))).unwrap();
        assert_eq!(r.proven(&e), None, "{a}");
    }
}
