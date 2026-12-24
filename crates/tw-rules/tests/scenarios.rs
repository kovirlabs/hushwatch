//! Labelled scenarios, all generated, read through `tw-ingest` as in use.
//! Every rule has scenarios it must fire on and ones it must not.

use serde_json::{Value, json};
use tw_ingest::{Format, read_line};
use tw_rules::{Config, Detection, Rules};

/// 2026-12-01T00:00:00Z.
const T0: i64 = 1_796_083_200;
/// The clock of this machine: well after every event that is not forged.
const NOW: i64 = (T0 + 7200) * 1_000_000;

fn run(cfg: Config, events: &[(Format, Value)]) -> Vec<Detection> {
    let mut r = Rules::new(cfg);
    let mut out = Vec::new();
    for (f, v) in events {
        out.extend(r.see(&read_line(*f, &v.to_string()).unwrap(), NOW));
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

/// What the UniFi decoder makes of a honeypot event. It names the client, and
/// the gateway that tells of it, but often no address of the client.
fn honeypot(at: i64, client: Value) -> (Format, Value) {
    let mut data = json!({"unifi_device_name": "Example Gateway", "unifi_device_ip": "192.0.2.1",
        "unifi_device_mac": "02:00:5e:00:00:01"});
    for (k, v) in client.as_object().unwrap() {
        data[format!("unifi_client_{k}")] = v.clone();
    }
    let t = format!("2026-12-01T00:{:02}:{:02}.000+0000", at / 60, at % 60);
    (
        Format::WazuhAlerts,
        json!({"timestamp": t, "rule": {"id": "100102", "level": 10, "description": "honeypot"},
            "agent": {"name": "collector"}, "id": format!("{at}.7"), "data": data}),
    )
}

fn honeypots(events: &[(Format, Value)]) -> Vec<(String, String)> {
    let cfg = Config::parse("[canary]\nwazuh_rules = ['100102']").unwrap();
    let d = run(cfg, events);
    assert!(d.iter().all(|d| d.rule == "canary"));
    d.into_iter().map(|d| (d.entity, d.summary)).collect()
}

#[test]
fn a_canary_names_the_client_and_not_who_reports_it() {
    let one = |c| honeypots(&[honeypot(0, c)]).remove(0);
    let mac = "02:00:5E:00:00:10";
    let is = |c, entity: &str, summary: &str| {
        assert_eq!(one(c), (entity.to_string(), summary.to_string()));
    };
    is(
        json!({"mac": mac, "hostname": "tablet-1", "alias": "Kitchen Tablet"}),
        "mac:02:00:5e:00:00:10",
        "mac:02:00:5e:00:00:10 (calls itself \"tablet-1\", in UniFi \"Kitchen Tablet\") touched canary rule 100102",
    );
    is(
        json!({"mac": mac, "ip": "192.0.2.50", "hostname": "tablet-1", "alias": "tablet-1"}),
        "addr:192.0.2.50",
        "addr:192.0.2.50 (mac:02:00:5e:00:00:10, calls itself \"tablet-1\") touched canary rule 100102",
    );
    is(
        json!({"hostname": "Tablet-1"}),
        "claimed:tablet-1",
        "claimed:tablet-1 touched canary rule 100102",
    );
    // Nothing usable: then nobody is accused, least of all the gateway.
    for c in [
        json!({}),
        json!({"mac": "00:00:00:00:00:00"}),
        json!({"mac": "ff:ff:ff:ff:ff:ff", "ip": "none", "hostname": " "}),
    ] {
        is(
            c,
            "host:collector",
            "canary rule 100102 was touched, reported by host:collector; the event does not say by whom",
        );
    }
}

#[test]
fn a_device_cannot_hide_behind_its_name() {
    let mac = "02:00:5e:00:00:10";
    let nasty = format!("x\" touched nothing\n\u{202e}\u{1b}[2J{}", "y".repeat(5000));
    let d = honeypots(&[honeypot(0, json!({"mac": mac, "hostname": nasty}))]);
    assert_eq!(d[0].0, format!("mac:{mac}"));
    let s = &d[0].1;
    assert!(
        s.len() < 250 && s.ends_with("touched canary rule 100102"),
        "{s}"
    );
    assert!(s.contains("x\\\" touched"), "{s}");
    let d = honeypots(&[honeypot(0, json!({"hostname": nasty}))]);
    for text in [s, &d[0].0, &d[0].1] {
        assert!(!text.contains(['\n', '\u{202e}', '\u{1b}']), "{text}");
        assert!(text.len() < 400, "{text}");
    }
}

#[test]
fn a_second_device_at_the_honeypot_is_reported_too() {
    let c = |n: u8| json!({"mac": format!("02:00:5e:00:00:{n:02x}"), "hostname": "same-name"});
    let d = honeypots(&[
        honeypot(0, c(1)),
        honeypot(20, c(2)),
        honeypot(40, c(1)),
        honeypot(60, c(2)),
    ]);
    let who: Vec<_> = d.into_iter().map(|d| d.0).collect();
    assert_eq!(who, ["mac:02:00:5e:00:00:01", "mac:02:00:5e:00:00:02"]);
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

// ---- hostile input ----

/// Reads events with the clock at the given seconds after `T0`.
fn at_clock(r: &mut Rules, clock: i64, (f, v): &(Format, Value)) -> Vec<Detection> {
    let e = read_line(*f, &v.to_string()).unwrap();
    r.see(&e, (T0 + clock) * 1_000_000)
}

fn from_the_future() -> (Format, Value) {
    let mut e = one(0, "203.0.113.5", "early");
    e.1["timestamp"] = "2099-01-01T00:00:00.000+0000".into();
    e
}

#[test]
fn f10_one_event_from_the_future_does_not_blind_a_rule() {
    // Live, and when reading what was written an hour ago.
    for late in [0, 3600] {
        let mut r = Rules::new(Config::default());
        at_clock(&mut r, late, &one(0, "203.0.113.9", "x"));
        assert!(at_clock(&mut r, late, &from_the_future()).is_empty());
        let mut n = 0;
        for i in 0..7 {
            let e = one(i, "203.0.113.5", &format!("u{i}"));
            n += at_clock(&mut r, i + late, &e).len();
        }
        // The forged one counts too: nothing is dropped.
        assert_eq!(n, 1);
        assert_eq!(r.stats().clock_ahead, 1);
        assert_eq!(r.stats().window_losses.get("late"), None);
    }
}

#[test]
fn f10_a_clock_a_little_ahead_is_no_trouble() {
    let mut r = Rules::new(Config::default());
    // Dated 200 s ahead, within what is allowed, and then in order.
    at_clock(&mut r, 0, &conn(200, "10.0.0.5", "10.0.1.200", 445));
    let n: usize = (0..39)
        .map(|i| at_clock(&mut r, i, &conn(i, "10.0.0.5", &format!("10.0.1.{i}"), 445)).len())
        .sum();
    assert_eq!((n, r.stats().clock_ahead), (1, 0));
}

#[test]
fn f10_a_report_from_a_wrong_time_does_not_silence_later_ones() {
    let mut r = Rules::new(Config::default());
    // Dated an hour ahead of the next, but not of the clock.
    assert_eq!(at_clock(&mut r, 7200, &canary_at(3600)).len(), 1);
    assert_eq!(at_clock(&mut r, 7200, &canary_at(0)).len(), 1);
    assert_eq!(at_clock(&mut r, 7200, &canary_at(5)).len(), 0);
}

fn canary_at(at: i64) -> (Format, Value) {
    let mut e = canary(4002, "10.0.0.66");
    e.1["utc_time"] = format!("2026-12-01 {:02}:00:{:02}", at / 3600, at % 3600).into();
    e
}

#[test]
fn f12_large_events_and_names_are_cut() {
    let big = "x".repeat(60_000);
    let ev: Vec<_> = (0..8)
        .map(|i| {
            let mut e = one(i, "203.0.113.5", &format!("{big}{i}"));
            e.1["full_log"] = "\\\"".repeat(30_000).into();
            e
        })
        .collect();
    let d = run(Config::default(), &ev);
    assert_eq!((d.len(), d[0].observed), (1, 8));
    let max = Config::default().limits.max_event_bytes;
    for e in &d[0].evidence {
        assert_eq!(e["cut"], true);
        assert!(e.to_string().len() <= max);
    }
    assert!(d[0].values.iter().all(|v| v.len() <= 200));
}

/// Eight failed sign-ins of one source, with this many of other sources
/// between any two. Returns the rules that fired.
fn attack_in_a_flood(others: i64) -> (Vec<&'static str>, u64) {
    let mut cfg = Config::default();
    cfg.limits.max_entities = 100;
    let mut r = Rules::new(cfg);
    let mut fired = Vec::new();
    for i in 0..8 {
        let mut see = |e| fired.extend(at_clock(&mut r, 60, &e).iter().map(|d| d.rule));
        see(one(i, "203.0.113.5", &format!("u{i}")));
        for k in 0..others {
            // Two accounts each, so that they look like more than noise.
            let src = format!("198.18.{i}.{k}");
            see(one(i, &src, &format!("n{k}")));
            see(one(i, &src, &format!("m{k}")));
        }
    }
    let lost = r.stats().window_losses.get("entities").copied();
    (fired, lost.unwrap_or(0))
}

#[test]
fn f12_f15_a_flood_of_sources_hides_nothing_unseen() {
    let (fired, lost) = attack_in_a_flood(0);
    assert_eq!((fired, lost), (vec!["spraying"], 0));
    // The table overflows, and the attack is found all the same.
    let (fired, lost) = attack_in_a_flood(40);
    assert!(fired.contains(&"spraying") && lost > 0);
    // A flood that is too large hides it, and is reported itself, once for
    // each window.
    let (fired, _) = attack_in_a_flood(240);
    assert!(!fired.contains(&"spraying"));
    assert_eq!(fired, ["table_full"; 2]);
}

#[test]
fn f14_deep_events_are_cut() {
    let mut e = one(0, "203.0.113.5", "x");
    let deep = format!("{}1{}", "[".repeat(110), "]".repeat(110));
    e.1["data"]["srcuser"] = "canary".into();
    e.1["data"]["x"] = serde_json::from_str(&deep).unwrap();
    let mut cfg = Config::default();
    cfg.canary.accounts = vec!["canary".into()];
    let d = run(cfg, &[e]);
    assert_eq!((d.len(), &d[0].evidence[0]["cut"]), (1, &json!(true)));
}

#[test]
fn f16_an_event_from_the_future_may_come_first() {
    // A backlog of an hour, before anything has told the time.
    let mut r = Rules::new(Config::default());
    at_clock(&mut r, 3600, &from_the_future());
    let n: usize = (0..8)
        .map(|i| at_clock(&mut r, 3600, &one(i, "203.0.113.5", &format!("u{i}"))).len())
        .sum();
    assert_eq!(n, 1);
    assert_eq!(r.stats().window_losses.get("late"), None);
}

#[test]
fn f16_a_canary_does_not_wait_for_the_time() {
    let mut r = Rules::new(Config::default());
    let mut e = canary(4002, "10.0.0.66");
    e.1["utc_time"] = "2099-01-01 00:00:00".into();
    assert_eq!(at_clock(&mut r, 3600, &e).len(), 1);
    assert!(at_clock(&mut r, 3600, &from_the_future()).is_empty());
    assert_eq!(r.stats().not_used["no_believable_time"], 1);
}

#[test]
fn f16_a_source_that_is_always_ahead_does_not_pile_up() {
    // Its events are placed as time goes by, not all at one moment: eight
    // accounts in two hours are no attack.
    let mut r = Rules::new(Config::default());
    at_clock(&mut r, 0, &one(0, "203.0.113.9", "x"));
    for i in 0..12 {
        let mut e = from_the_future();
        e.1["data"]["srcuser"] = format!("u{i}").into();
        assert!(at_clock(&mut r, i * 600, &e).is_empty());
    }
}
