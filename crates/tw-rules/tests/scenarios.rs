//! Labelled scenarios, all generated, read through `tw-ingest` as in use.
//! Every rule has scenarios it must fire on and ones it must not.

use serde_json::{Value, json};
use tw_ingest::{Format, read_line};
use tw_rules::{Config, Detection, Rules};

/// 2026-12-01T00:00:00Z.
const T0: i64 = 1_796_083_200;

fn run(cfg: Config, events: &[(Format, Value)]) -> Vec<Detection> {
    let mut r = Rules::new(cfg);
    let mut out = Vec::new();
    for (f, v) in events {
        out.extend(r.see(&read_line(*f, &v.to_string()).unwrap()));
    }
    let s = r.stats();
    assert_eq!(s.events, events.len() as u64);
    assert_eq!(s.detections.values().sum::<u64>(), out.len() as u64);
    out
}

fn fired(events: &[(Format, Value)]) -> Vec<(&'static str, String)> {
    let d = run(Config::default(), events);
    d.into_iter().map(|d| (d.rule, d.entity)).collect()
}

fn failed(at: i64, src: &str, user: &str, groups: Value) -> (Format, Value) {
    let t = format!("2026-12-01T00:{:02}:{:02}.000+0000", at / 60, at % 60);
    (
        Format::WazuhAlerts,
        json!({"timestamp": t, "rule": {"id": "5710", "level": 5, "description": "sshd: failed", "groups": groups},
            "agent": {"name": "srv"}, "id": format!("{at}.1"), "data": {"srcip": src, "srcuser": user}}),
    )
}

fn one(at: i64, src: &str, user: &str) -> (Format, Value) {
    failed(
        at,
        src,
        user,
        json!(["syslog", "sshd", "authentication_failed"]),
    )
}

fn flow(at: i64, src: &str, dst: &str, ports: (u16, u16), flags: u64) -> (Format, Value) {
    (
        Format::Flowlanes,
        json!({"event": "flow", "exporter": "192.0.2.1", "export_time": T0 + at, "fields": {
            "sourceIPv4Address": src, "destinationIPv4Address": dst, "protocolIdentifier": 6,
            "sourceTransportPort": ports.0, "destinationTransportPort": ports.1, "tcpControlBits": flags,
            "flowStartMilliseconds": (T0 + at) * 1000}}),
    )
}

fn conn(at: i64, src: &str, dst: &str, port: u16) -> (Format, Value) {
    (
        Format::ZeekConn,
        json!({"ts": (T0 + at) as f64, "uid": format!("C{at}{port}"), "id.orig_h": src, "id.orig_p": 40000,
            "id.resp_h": dst, "id.resp_p": port, "proto": "tcp"}),
    )
}

fn canary(kind: i64, src: &str) -> (Format, Value) {
    (
        Format::Opencanary,
        json!({"dst_host": "10.0.0.9", "dst_port": 22, "src_host": src, "src_port": 50000, "logtype": kind,
            "node_id": "c1", "utc_time": "2026-12-01 00:00:00.000000", "logdata": {"USERNAME": "root"}}),
    )
}

// ---- canary ----

#[test]
fn canary_fires_on_the_first_touch() {
    let d = run(
        Config::default(),
        &[
            canary(4002, "10.0.0.5"),
            canary(4002, "10.0.0.5"),
            canary(4002, "10.0.0.6"),
        ],
    );
    let who: Vec<&str> = d.iter().map(|d| d.entity.as_str()).collect();
    assert_eq!(
        who,
        ["addr:10.0.0.5", "addr:10.0.0.6"],
        "one each, not one per touch"
    );
    assert_eq!(d[0].evidence[0]["logtype"], 4002);
    assert_eq!(d[0].summary, "addr:10.0.0.5 touched canary c1 on port 22");
}

#[test]
fn canary_accounts_names_and_rules_fire() {
    let cfg = Config::parse("[canary]\naccounts = ['svc-old']\ndomains = ['files-old.example']\nwazuh_rules = ['100199']").unwrap();
    let dns = json!({"ts": T0 as f64, "uid": "D1", "id.orig_h": "10.0.0.7", "id.orig_p": 4000, "id.resp_h": "10.0.0.1",
        "id.resp_p": 53, "proto": "udp", "query": "Files-Old.example"});
    let rule = json!({"timestamp": "2026-12-01T00:00:00.000+0000", "rule": {"id": "100199", "description": "honeypot"},
        "agent": {"name": "gw"}, "data": {"srcip": "10.0.0.8"}});
    let d = run(
        cfg,
        &[
            one(0, "10.0.0.6", "SVC-OLD"),
            (Format::ZeekDns, dns),
            (Format::WazuhAlerts, rule),
        ],
    );
    let who: Vec<&str> = d.iter().map(|d| d.entity.as_str()).collect();
    assert_eq!(who, ["addr:10.0.0.6", "addr:10.0.0.7", "addr:10.0.0.8"]);
}

#[test]
fn canary_start_up_messages_do_not_fire() {
    assert_eq!(fired(&[canary(1001, ""), canary(1000, "")]), []);
}

// ---- spraying and stuffing ----

#[test]
fn spraying_fires_at_the_threshold() {
    let ev: Vec<_> = (0..8)
        .map(|i| one(i * 30, "198.51.100.7", &format!("user{i}")))
        .collect();
    assert_eq!(fired(&ev[..7]), []);
    let d = run(Config::default(), &ev);
    assert_eq!(d.len(), 1);
    assert_eq!(
        (d[0].rule, d[0].observed, d[0].threshold, d[0].window_secs),
        ("spraying", 8, 8, 600)
    );
    assert_eq!(d[0].evidence.len(), 8);
    assert_eq!(d[0].values[0], "user0");
}

#[test]
fn stuffing_fires_at_the_threshold() {
    let ev: Vec<_> = (0..8)
        .map(|i| one(i, &format!("198.51.100.{i}"), "alice"))
        .collect();
    assert_eq!(fired(&ev), [("stuffing", "account:alice".to_string())]);
}

#[test]
fn a_large_attack_is_reported_again_as_it_doubles_not_for_every_event() {
    let ev: Vec<_> = (0..40)
        .map(|i| one(i, "198.51.100.7", &format!("user{i}")))
        .collect();
    let n: Vec<usize> = run(Config::default(), &ev)
        .iter()
        .map(|d| d.observed)
        .collect();
    assert_eq!(n, [8, 16, 32]);
}

#[test]
fn ordinary_sign_in_trouble_does_not_fire() {
    // One person who forgot a password.
    let forgot: Vec<_> = (0..50).map(|i| one(i * 5, "10.0.0.5", "alice")).collect();
    assert_eq!(fired(&forgot), []);
    // Many accounts from one address, but over hours.
    let slow: Vec<_> = (0..30)
        .map(|i| one(i * 119, "10.0.0.5", &format!("user{i}")))
        .collect();
    assert_eq!(fired(&slow), []);
    // Rules that sum several failures, and successes.
    for g in [
        json!(["authentication_failures"]),
        json!(["authentication_success"]),
    ] {
        let ev: Vec<_> = (0..20)
            .map(|i| failed(i, "10.0.0.5", &format!("user{i}"), g.clone()))
            .collect();
        assert_eq!(fired(&ev), []);
    }
}

// ---- fast reconnaissance ----

#[test]
fn host_sweep_fires_from_flows_and_from_zeek() {
    let a: Vec<_> = (0..40)
        .map(|i| flow(i, "10.0.0.5", &format!("10.0.1.{i}"), (40000, 445), 2))
        .collect();
    let b: Vec<_> = (0..40)
        .map(|i| conn(i, "10.0.0.5", &format!("10.0.1.{i}"), 445))
        .collect();
    for ev in [a, b] {
        assert_eq!(fired(&ev[..39]), []);
        assert_eq!(fired(&ev), [("host_sweep", "addr:10.0.0.5".to_string())]);
    }
    // From a low source port, with no answer.
    let low: Vec<_> = (0..40)
        .map(|i| flow(i, "10.0.0.5", &format!("10.0.1.{i}"), (53, 5000), 2))
        .collect();
    assert_eq!(fired(&low), [("host_sweep", "addr:10.0.0.5".to_string())]);
}

#[test]
fn port_sweep_fires() {
    let ev: Vec<_> = (0..40)
        .map(|i| flow(i / 2, "10.0.0.5", "10.0.1.1", (40000, 100 + i as u16), 2))
        .collect();
    assert_eq!(fired(&ev), [("port_sweep", "addr:10.0.0.5".to_string())]);
}

#[test]
fn ordinary_traffic_does_not_look_like_a_sweep() {
    // Browsing: many outside hosts.
    let web: Vec<_> = (0..200)
        .map(|i| {
            flow(
                i / 10,
                "10.0.0.5",
                &format!("203.0.113.{i}"),
                (40000, 443),
                27,
            )
        })
        .collect();
    assert_eq!(fired(&web), []);
    // A busy inside server answering many clients.
    let server: Vec<_> = (0..200)
        .map(|i| flow(i / 10, "10.0.0.2", &format!("10.0.1.{i}"), (443, 50000), 27))
        .collect();
    assert_eq!(fired(&server), []);
    // The same for a service on a high port, and one busy client of it.
    let high: Vec<_> = (0..200)
        .map(|i| flow(i / 10, "10.0.0.2", "10.0.1.1", (8123, 40000 + i as u16), 27))
        .collect();
    assert_eq!(fired(&high), []);
    // One client, one service, many connections.
    let busy: Vec<_> = (0..500)
        .map(|i| flow(i / 10, "10.0.0.5", "10.0.0.2", (30000 + i as u16, 443), 27))
        .collect();
    assert_eq!(fired(&busy), []);
    // An hourly check of every host, one every two seconds.
    let slow: Vec<_> = (0..200)
        .map(|i| conn(i * 2, "10.0.0.5", &format!("10.0.1.{i}"), 22))
        .collect();
    assert_eq!(fired(&slow), []);
    // An outside host; the firewall's job, and not an inside host.
    let outside: Vec<_> = (0..200)
        .map(|i| conn(0, "203.0.113.9", &format!("10.0.1.{i}"), 22))
        .collect();
    assert_eq!(fired(&outside), []);
}

#[test]
fn own_scanners_can_be_left_out() {
    let cfg = Config::parse("ignore_sources = ['10.0.0.5/32']").unwrap();
    let ev: Vec<_> = (0..100)
        .map(|i| conn(0, "10.0.0.5", &format!("10.0.1.{i}"), 22))
        .collect();
    assert_eq!(run(cfg, &ev), []);
}

#[test]
fn the_same_events_give_the_same_detections() {
    let mut ev: Vec<_> = (0..60)
        .map(|i| conn(i / 2, "10.0.0.5", &format!("10.0.1.{i}"), 22))
        .collect();
    ev.extend((0..20).map(|i| one(i, "198.51.100.7", &format!("user{i}"))));
    let a = run(Config::default(), &ev);
    assert!(a.len() >= 3);
    assert_eq!(a, run(Config::default(), &ev));
}
