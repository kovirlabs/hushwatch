//! Signature hits as evidence: what they are matched with, in every order, and
//! what a flood of them can and cannot do. All signatures here are invented.

use serde_json::{Value, json};
use std::collections::BTreeSet;
use tw_ingest::{Format, read_line};
use tw_rules::{Confidence, Config, Detection, Rules};

/// 2026-12-01T00:00:00Z.
const T0: i64 = 1_796_083_200;
const NOW: i64 = (T0 + 86_400) * 1_000_000;
const MALWARE: &str = "A Network Trojan was detected";

type Line = (Format, Value);

struct Run {
    rules: Rules,
    out: Vec<Detection>,
}

impl Run {
    fn new(cfg: &str) -> Run {
        Run {
            rules: Rules::new(Config::parse(cfg).unwrap()),
            out: vec![],
        }
    }

    fn see(&mut self, (f, v): &Line) {
        let e = read_line(*f, &v.to_string()).unwrap();
        self.out.extend(self.rules.see(&e, NOW));
    }

    fn all(cfg: &str, lines: &[Line]) -> Vec<Detection> {
        let mut r = Run::new(cfg);
        lines.iter().for_each(|l| r.see(l));
        r.end()
    }

    fn end(mut self) -> Vec<Detection> {
        self.out.extend(self.rules.finish());
        self.out
    }
}

fn time(at: i64) -> String {
    let (h, m, s) = (at / 3600, at / 60 % 60, at % 60);
    format!("2026-12-01T{h:02}:{m:02}:{s:02}.000000+0000")
}

struct Sig {
    at: i64,
    sid: u64,
    severity: u8,
    category: &'static str,
    src: String,
    dst: String,
    followed: bool,
}

fn sig(at: i64, sid: u64, src: &str, dst: &str) -> Sig {
    Sig {
        at,
        sid,
        severity: 2,
        category: "Potentially Bad Traffic",
        src: src.into(),
        dst: dst.into(),
        followed: true,
    }
}

impl Sig {
    fn line(&self) -> Line {
        let mut v = json!({"timestamp": time(self.at), "event_type": "alert", "src_ip": self.src, "src_port": 40000,
            "dest_ip": self.dst, "dest_port": 80, "proto": "TCP", "direction": "to_server",
            "alert": {"action": "allowed", "gid": 1, "signature_id": self.sid, "rev": 1,
                "signature": format!("invented {}", self.sid), "category": self.category, "severity": self.severity},
            "flow": {"pkts_toserver": 1, "pkts_toclient": 0, "src_ip": self.src, "dest_ip": self.dst}});
        if self.followed {
            v["app_proto"] = json!("http");
            v["flow"]["pkts_toserver"] = json!(5);
            v["flow"]["pkts_toclient"] = json!(4);
        }
        (Format::SuricataEve, v)
    }
}

fn touch(at: i64, src: &str) -> Line {
    let t = time(at).replace('T', " ").replace("+0000", "");
    let v = json!({"dst_host": "10.0.0.9", "dst_port": 80, "src_host": src, "src_port": 40000, "logtype": 3000,
        "node_id": "c1", "utc_time": t, "logdata": {}});
    (Format::Opencanary, v)
}

fn failed(at: i64, src: &str, user: &str) -> Line {
    let v = json!({"timestamp": time(at), "rule": {"id": "1", "description": "failed", "groups": ["authentication_failed"]},
        "agent": {"name": "srv"}, "data": {"srcip": src, "srcuser": user}});
    (Format::WazuhAlerts, v)
}

fn conn(at: i64, src: &str, dst: &str, port: u16) -> Line {
    let v = json!({"ts": (T0 + at) as f64, "uid": "C", "id.orig_h": src, "id.orig_p": 40000, "id.resp_h": dst,
        "id.resp_p": port, "proto": "tcp"});
    (Format::ZeekConn, v)
}

const WHO: &str = "10.0.0.5";

/// Events that make each rule fire once, all about `WHO` within a minute.
fn findings(at: i64) -> Vec<(&'static str, Vec<Line>)> {
    let n = |f: &dyn Fn(i64) -> Line| (0..40).map(f).collect::<Vec<_>>();
    vec![
        ("canary", vec![touch(at, WHO)]),
        (
            "spraying",
            (0..8)
                .map(|i| failed(at + i, WHO, &format!("u{i}")))
                .collect(),
        ),
        (
            "stuffing",
            (0..8)
                .map(|i| failed(at + i, &format!("10.0.0.{}", i + 1), "root"))
                .collect(),
        ),
        (
            "host_sweep",
            n(&|i| conn(at + i, WHO, &format!("10.0.1.{i}"), 445)),
        ),
        (
            "port_sweep",
            n(&|i| conn(at + i, WHO, "10.0.1.1", 1000 + i as u16)),
        ),
    ]
}

fn of<'a>(all: &'a [Detection], rule: &str) -> Vec<&'a Detection> {
    all.iter().filter(|d| d.rule == rule).collect()
}

/// What tells two reports apart in the index.
fn ids(all: &[Detection]) -> BTreeSet<(&'static str, String, i64)> {
    let id = |d: &Detection| (d.rule, d.entity.clone(), d.ts_micros);
    all.iter().map(id).collect()
}

#[test]
fn a_hit_and_each_other_finding_make_one_report_in_every_order() {
    for (rule, events) in findings(1000) {
        // Before and after by their own time, within the window and outside.
        for (at, fits) in [
            (500, true),
            (1010, true),
            (1500, true),
            (100, false),
            (2000, false),
        ] {
            let hit = sig(at, 7, "203.0.113.4", WHO).line();
            let mut first = vec![hit.clone()];
            first.extend(events.clone());
            let mut last = events.clone();
            last.push(hit.clone());
            let mut middle = events.clone();
            middle.insert(events.len() / 2, hit);
            let name = format!("signature_and_{rule}");
            let mut seen = BTreeSet::new();
            for lines in [first, last, middle] {
                let all = Run::all("", &lines);
                assert_eq!(of(&all, rule).len(), 1, "{rule} at {at}");
                assert_eq!(all.len(), 1 + usize::from(fits), "{rule} at {at}: {all:#?}");
                if let [d] = of(&all, &name)[..] {
                    assert_eq!(d.entity, of(&all, rule)[0].entity);
                    assert_eq!(d.values, ["1:7 invented 7"]);
                    let shown = |e: &Value| e["alert"]["signature_id"] == 7;
                    assert!(d.evidence.iter().any(shown) && !d.evidence.iter().all(shown));
                    let want = if rule == "canary" {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    };
                    assert_eq!(d.confidence, want);
                }
                seen.insert(ids(&all));
            }
            assert_eq!(seen.len(), 1, "{rule} at {at}: the order made a difference");
        }
    }
}

#[test]
fn a_new_or_rare_message_counts_too() {
    let line = |at, data: Value| {
        let v = json!({"timestamp": time(at), "rule": {"id": "2", "description": "x"},
            "agent": {"id": "003", "name": "srv", "ip": "10.0.0.7"}, "full_log": "odd", "data": data});
        (Format::WazuhAlerts, v)
    };
    for rule in ["new_message", "rare_message"] {
        for (data, who, fits) in [
            (json!({"srcip": WHO}), "addr:10.0.0.5", true),
            (json!({"unifi_client_ip": WHO}), "addr:10.0.0.5", true),
            // It happened on the host that was the target.
            (json!({}), "addr:10.0.0.7", false),
        ] {
            for hit_first in [true, false] {
                let mut r = Run::new("");
                let hit = sig(900, 7, WHO, "10.0.0.99").line();
                if hit_first {
                    r.see(&hit);
                }
                let (f, v) = line(1000, data.clone());
                let e = read_line(f, &v.to_string()).unwrap();
                r.out.extend(r.rules.see(&e, NOW));
                for _ in 0..3 {
                    r.out
                        .extend(r.rules.message(rule, "odd \u{202e}<ip>", &e, NOW));
                }
                if !hit_first {
                    r.see(&hit);
                }
                r.see(&sig(1001, 8, "203.0.113.1", "10.0.0.7").line());
                let all = r.end();
                let n = ids(&all).len();
                assert_eq!(n, 1, "{all:#?}");
                assert_eq!(all[0].rule, format!("signature_and_{rule}"));
                assert_eq!(all[0].entity, who);
                assert!(!all[0].summary.contains('\u{202e}'));
                assert_eq!(
                    all.iter()
                        .any(|d| d.values.contains(&"1:7 invented 7".into())),
                    fits
                );
            }
        }
    }
}

#[test]
fn hits_that_go_with_nothing_are_only_counted() {
    let mut r = Run::new("[signatures]\nignore = [9]");
    r.see(&touch(1000, "10.0.0.66"));
    for (sid, category) in [(7, "x"), (9, "x"), (8, "generic protocol command decode")] {
        let mut s = sig(1000, sid, "10.0.0.66", WHO);
        s.category = category;
        if sid == 7 {
            s.src = "10.0.0.67".into();
        }
        r.see(&s.line());
    }
    let s = r.rules.stats();
    assert_eq!(s.not_used.get("not_relevant"), None);
    let g = s.signatures;
    assert_eq!(
        (g.events, g.by_severity["2"], g.hosts, g.kept),
        (3, 3, 2, 2)
    );
    assert_eq!(g.not_evidence["ignored_signature"], 1);
    assert_eq!(g.not_evidence["ignored_category"], 1);
    assert_eq!(g.most.len(), 3);
    let all = r.end();
    assert_eq!(all.len(), 1, "{all:#?}");
    assert_eq!(all[0].rule, "canary");
}

#[test]
fn a_scan_that_is_told_hours_late_still_finds_its_hit() {
    let mut r = Run::new("");
    r.see(&sig(1000, 7, WHO, "10.0.1.1").line());
    for i in 0..500 {
        r.see(&sig(1000 + i * 20, 8, "10.0.0.77", "10.0.1.1").line());
    }
    for i in 0..40 {
        r.see(&conn(1005 + i, WHO, &format!("10.0.1.{i}"), 445));
    }
    let all = r.end();
    assert_eq!(of(&all, "signature_and_host_sweep").len(), 1, "{all:#?}");
}

#[test]
fn repeats_are_folded_and_counted() {
    let mut lines = vec![touch(1000, WHO)];
    lines.extend((0..5000).map(|i| sig(1000 + i / 50, 7, WHO, "10.0.0.9").line()));
    lines.push(touch(5000, "10.0.0.66"));
    let all = Run::all("", &lines);
    let d = of(&all, "signature_and_canary");
    // Once when it happened, and once more with the whole number.
    assert_eq!(d.len(), 2, "{d:#?}");
    assert_eq!(ids(&all).len(), 3);
    assert_eq!((d[1].observed, d[1].evidence.len()), (1, 2));
    assert!(
        d[1].summary.contains("5000 hits of 1 signatures"),
        "{}",
        d[1].summary
    );
    assert!(
        d[1].summary.contains("in the same connection"),
        "{}",
        d[1].summary
    );
}

#[test]
fn a_flood_of_signatures_does_not_bury_a_worse_one() {
    // A scanner sets off 3000 signatures, and what matters is in the middle.
    let mut r = Run::new("");
    r.see(&touch(1000, WHO));
    for i in 0..3000 {
        r.see(&sig(1000 + i / 20, 1000 + i as u64, WHO, "10.0.0.9").line());
        if i == 1500 {
            let mut s = sig(1075, 7, WHO, "10.0.0.9");
            s.severity = 1;
            r.see(&s.line());
        }
    }
    let g = r.rules.stats().signatures;
    assert_eq!((g.hosts, g.kept), (2, 128));
    let all = r.end();
    let d = of(&all, "signature_and_canary");
    assert!(d.len() < 12, "{}", d.len());
    assert_eq!(ids(&all).len(), 2);
    let last = d.last().unwrap();
    assert_eq!(last.values[0], "1:7 invented 7");
    assert!(last.summary.contains("3001 hits"), "{}", last.summary);
    assert!(last.summary.contains("more kinds than could be kept"));
}

#[test]
fn forged_senders_push_out_nothing_but_their_like() {
    let mut r = Run::new("[signatures]\nmax_entities = 400\nmax_total = 2000");
    // Somebody real, seen in a connection, and then a flood of single packets
    // from anywhere, also in the name of hosts inside.
    r.see(&sig(1000, 7, WHO, "203.0.113.1").line());
    for i in 0..20_000u32 {
        let net = if i % 2 == 0 { "198.18" } else { "10.7" };
        let mut s = sig(
            1001,
            u64::from(i),
            &format!("{net}.{}.{}", i / 250 % 250, i % 250),
            "10.0.0.9",
        );
        s.followed = false;
        r.see(&s.line());
    }
    let g = r.rules.stats().signatures;
    assert!(g.hosts <= 400 && g.kept <= 2000, "{g:?}");
    assert!(g.lost["hosts"] > 0);
    r.see(&touch(1010, WHO));
    let all = r.end();
    assert_eq!(of(&all, "signature_and_canary").len(), 1, "{all:#?}");
    let full = of(&all, "table_full");
    assert_eq!(full[0].entity, "rule:signature");
}

#[test]
fn what_can_be_forged_is_marked() {
    let hit = |change: &dyn Fn(&mut Value)| {
        let (f, mut v) = sig(1000, 7, WHO, "10.0.0.9").line();
        change(&mut v);
        let all = Run::all("", &[touch(1000, WHO), (f, v)]);
        let d = of(&all, "signature_and_canary")[0].clone();
        (d.confidence, d.summary.contains("may be forged"))
    };
    assert_eq!(hit(&|_| {}), (Confidence::High, false));
    let weak = (Confidence::Medium, true);
    assert_eq!(hit(&|v| v["flow"]["pkts_toclient"] = json!(0)), weak);
    // Answers to a forged opening packet.
    assert_eq!(hit(&|v| v["app_proto"] = json!("failed")), weak);
    assert_eq!(hit(&|v| v["app_proto"] = Value::Null), weak);
    assert_eq!(hit(&|v| v["proto"] = json!("UDP")), weak);
}

/// A followed connection vouches for its own ends, not for those of a worse hit.
#[test]
fn a_worst_hit_that_can_be_forged_is_marked_beside_a_followed_one() {
    let told = |followed| {
        let worst = Sig {
            severity: 1,
            followed,
            ..sig(1001, 8, "203.0.113.9", WHO)
        };
        let lines = [
            sig(1000, 7, WHO, "10.0.0.9").line(),
            worst.line(),
            touch(1002, WHO),
        ];
        let all = Run::all("", &lines);
        of(&all, "signature_and_canary")[0].summary.clone()
    };
    let mark = "its addresses can be made up";
    assert!(told(false).contains(mark), "{}", told(false));
    assert!(!told(true).contains(mark), "{}", told(true));
}

#[test]
fn only_what_says_that_something_has_happened_is_reported_alone() {
    let line = |at, sid, severity, category, src: &str| {
        let s = sig(at, sid, src, "203.0.113.9");
        Sig {
            severity,
            category,
            ..s
        }
        .line()
    };
    let all = Run::all(
        "",
        &[
            line(1000, 1, 1, "Attempted Administrator Privilege Gain", WHO),
            line(1000, 2, 2, MALWARE, WHO),
        ],
    );
    assert_eq!(all, []);
    let mut lines: Vec<Line> = (0..200)
        .map(|i| line(1000 + i, 3, 1, MALWARE, WHO))
        .collect();
    lines.push(line(1100, 4, 1, MALWARE, WHO));
    let all = Run::all("", &lines);
    assert_eq!(ids(&all).len(), 1, "{all:#?}");
    let last = all.last().unwrap();
    assert_eq!(
        (last.rule, last.entity.as_str()),
        ("signature", "addr:10.0.0.5")
    );
    assert_eq!((last.confidence, last.observed), (Confidence::Medium, 2));
    assert!(
        last.summary.contains("201 hits of 2 signatures"),
        "{}",
        last.summary
    );
    // The host inside is named, whichever end it is.
    let s = sig(1000, 3, "203.0.113.9", WHO);
    let turned = Sig {
        severity: 1,
        category: MALWARE,
        ..s
    }
    .line();
    assert_eq!(Run::all("", &[turned])[0].entity, "addr:10.0.0.5");
    // Forged senders cannot make a report each.
    let forged = |i: i64| {
        let s = sig(
            1000,
            3,
            &format!("10.3.{}.{}", i / 200, i % 200),
            "203.0.113.9",
        );
        Sig {
            severity: 1,
            category: MALWARE,
            followed: false,
            ..s
        }
        .line()
    };
    let mut lines: Vec<Line> = (0..5000).map(forged).collect();
    lines.push(line(1001, 3, 1, MALWARE, WHO));
    let all = Run::all("", &lines);
    let who: BTreeSet<&str> = of(&all, "signature")
        .iter()
        .map(|d| d.entity.as_str())
        .collect();
    assert_eq!(who.len(), 101);
    assert!(
        who.contains("addr:10.0.0.5"),
        "a followed connection has places of its own"
    );
    assert!(!of(&all, "table_full").is_empty());
}

#[test]
fn ignored_sources_stay_ignored_and_canaries_loud() {
    let cfg = "ignore_sources = ['10.0.0.50/32']";
    // What a scanner of our own sets off, also in the answer.
    let (f, mut answer) = sig(1000, 7, WHO, "10.0.0.50").line();
    answer["direction"] = json!("to_client");
    answer["flow"] = json!({"pkts_toserver": 1, "pkts_toclient": 1, "src_ip": "10.0.0.50"});
    let lines = [
        touch(1000, WHO),
        sig(1000, 7, "10.0.0.50", WHO).line(),
        (f, answer),
    ];
    let mut r = Run::new(cfg);
    lines.iter().for_each(|l| r.see(l));
    assert_eq!(r.rules.stats().not_used["ignored_source"], 2);
    let all = r.end();
    assert_eq!(all.len(), 1, "{all:#?}");
    // Somebody attacks the scanner: that is about the attacker.
    let all = Run::all(
        cfg,
        &[touch(1000, WHO), sig(1000, 7, WHO, "10.0.0.50").line()],
    );
    assert_eq!(of(&all, "signature_and_canary").len(), 1);
    // No flood of hits, before or after, keeps a canary quiet.
    let mut r = Run::new("");
    for i in 0..2000 {
        r.see(&sig(1000, i, WHO, "10.0.0.9").line());
    }
    r.see(&touch(1000, WHO));
    assert_eq!(of(&r.end(), "canary").len(), 1);
}

fn threat(at: i64, rule: &str, data: Value) -> Line {
    let v = json!({"timestamp": time(at), "rule": {"id": rule, "description": "invented"},
        "agent": {"id": "000", "name": "m"}, "full_log": "x", "data": data});
    (Format::WazuhAlerts, v)
}

#[test]
fn rules_of_wazuh_can_stand_for_signatures() {
    let cfg = "[canary]\nwazuh_rules = ['3']\n[signatures]\nwazuh_rules = ['3', '4']";
    let mac = "02:00:5e:00:00:10";
    for (data, by_mac) in [
        (json!({"srcip": WHO, "dst": "10.0.0.9"}), false),
        (
            json!({"srcip": "203.0.113.4", "unifi_dst_client_ip": WHO}),
            false,
        ),
        (
            json!({"unifi_src_client_mac": mac, "dst": "10.0.0.9", "unifi_ips_signature": "invented"}),
            true,
        ),
    ] {
        let hit = threat(1000, "4", data);
        let canary = if by_mac {
            // As the gateway's honeypot tells it: without an address.
            threat(1001, "3", json!({"unifi_client_mac": mac}))
        } else {
            touch(1001, WHO)
        };
        for lines in [[hit.clone(), canary.clone()], [canary, hit]] {
            let all = Run::all(cfg, &lines);
            let d = of(&all, "signature_and_canary");
            assert_eq!((all.len(), d.len()), (2, 1), "{all:#?}");
            assert_eq!(d[0].values, ["wazuh:4 invented"]);
        }
    }
    // One event is not two: neither as a canary nor as a new message.
    let both = threat(1000, "3", json!({"srcip": WHO}));
    assert_eq!(Run::all(cfg, &[both]).len(), 1);
    let mut r = Run::new(cfg);
    let (f, v) = threat(1000, "4", json!({"srcip": WHO}));
    let e = read_line(f, &v.to_string()).unwrap();
    r.out.extend(r.rules.see(&e, NOW));
    r.out.extend(r.rules.message("new_message", "x", &e, NOW));
    assert_eq!(r.end(), []);
}

#[test]
fn a_hardware_address_from_suricata_matches_a_canary_without_an_address() {
    let cfg = "[canary]\nwazuh_rules = ['3']";
    let (f, mut v) = sig(1000, 7, WHO, "203.0.113.9").line();
    v["ether"] = json!({"src_mac": "02:00:5e:00:00:10", "dest_mac": "02:00:5e:00:00:01"});
    let touched = |mac| threat(1001, "3", json!({ "unifi_client_mac": mac }));
    let all = Run::all(cfg, &[(f, v.clone()), touched("02:00:5e:00:00:10")]);
    assert_eq!(of(&all, "signature_and_canary").len(), 1);
    // That of an outside host is the router's.
    let all = Run::all(cfg, &[(f, v), touched("02:00:5e:00:00:01")]);
    assert_eq!(all.len(), 1);
}

#[test]
fn odd_alerts_do_no_harm() {
    let (f, mut v) = sig(1000, 7, WHO, "10.0.0.9").line();
    v["alert"]["signature"] = json!(format!("a\u{1b}[31m\u{202e}\n{}", "x".repeat(9000)));
    let all = Run::all("", &[touch(1000, WHO), (f, v.clone())]);
    let d = of(&all, "signature_and_canary")[0];
    assert!(d.values[0].len() < 140 && !d.values[0].contains(['\u{1b}', '\u{202e}', '\n']));
    assert!(!d.summary.contains(['\u{1b}', '\u{202e}', '\n']) && d.summary.len() < 1000);
    for (path, bad) in [
        ("alert", json!([])),
        ("alert", json!({"severity": -4, "signature_id": "x"})),
        ("flow", json!(3)),
    ] {
        let mut v = v.clone();
        v[path] = bad;
        let all = Run::all("", &[touch(1000, WHO), (f, v)]);
        assert_eq!(of(&all, "signature_and_canary").len(), 1);
    }
    // Suricata tells of packets that are broken before their addresses.
    let none = json!({"timestamp": time(1), "event_type": "alert", "alert": {"signature_id": 1}});
    let mut r = Run::new("");
    r.see(&(f, none));
    assert_eq!(r.rules.stats().signatures.not_evidence["no_host"], 1);
}

#[test]
fn reading_again_from_any_place_makes_no_other_report() {
    // Hits and findings of many hosts, each pair once, up to 8 minutes apart.
    let mut lines: Vec<(i64, Line)> = Vec::new();
    for i in 0..60i64 {
        let who = format!("10.0.2.{}", i + 1);
        let (a, b) = (1000 + i * 31, 1000 + i * 31 + (i * 97 % 960) - 480);
        lines.push((a, touch(a, &who)));
        lines.push((b, sig(b, 7, "203.0.113.4", &who).line()));
    }
    lines.sort_by_key(|l| l.0);
    let only = |lines: &[(i64, Line)]| {
        let all: Vec<Line> = lines.iter().map(|l| l.1.clone()).collect();
        ids(&Run::all("", &all))
    };
    let whole = only(&lines);
    assert_eq!(whole.len(), 120);
    for stop in (0..lines.len()).step_by(7) {
        // Killed here, and started from 15 minutes before.
        let from = lines
            .iter()
            .position(|l| l.0 > lines[stop].0 - 900)
            .unwrap();
        let mut both = only(&lines[..stop]);
        both.extend(only(&lines[from..]));
        assert_eq!(both, whole, "stopped at {stop}");
    }
}

/// The versions of a report as they are stored one after the other must only
/// get stronger.
fn only_grows(versions: &[&Detection]) {
    let rank = |c| match c {
        Confidence::High => 2,
        Confidence::Medium => 1,
        Confidence::Low => 0,
    };
    for v in versions.windows(2) {
        assert!(rank(v[0].confidence) <= rank(v[1].confidence), "{v:#?}");
        assert!(v[0].observed <= v[1].observed, "{v:#?}");
        let named = |s: &String| v[1].values.contains(s);
        assert!(v[0].values.iter().all(named), "{v:#?}");
        let forged = |d: &Detection| d.summary.contains("may be forged");
        assert!(forged(v[0]) || !forged(v[1]), "{v:#?}");
    }
}

#[test]
fn many_other_findings_do_not_hide_a_hit_that_counts_alone() {
    for accounts in [16, 40] {
        let mut lines = Vec::new();
        for user in 0..accounts {
            // WHO takes part in stuffing every one of these accounts.
            for i in 0..8 {
                let src = format!("10.0.0.{}", i + 1);
                lines.push(failed(1000 + i, &src, &format!("account{user}")));
            }
        }
        let s = sig(1900, 3, WHO, "203.0.113.9");
        lines.push(
            Sig {
                severity: 1,
                category: MALWARE,
                ..s
            }
            .line(),
        );
        let all = Run::all("", &lines);
        assert_eq!(of(&all, "stuffing").len(), accounts);
        assert_eq!(of(&all, "signature").len(), 1, "{accounts}");
        // Room for so many findings of a host there is not, and that is said.
        assert_eq!(of(&all, "table_full").is_empty(), accounts <= 16);
    }
}

#[test]
fn a_flood_of_findings_of_one_rule_does_not_hide_another() {
    let mut lines = Vec::new();
    for user in 0..40 {
        for i in 0..8 {
            let src = format!("10.0.0.{}", i + 1);
            lines.push(failed(1000 + i, &src, &format!("account{user}")));
        }
    }
    lines.push(touch(1100, WHO));
    lines.push(sig(1200, 7, WHO, "10.0.0.9").line());
    let all = Run::all("", &lines);
    assert_eq!(of(&all, "signature_and_canary").len(), 1);
}

#[test]
fn a_host_full_of_worse_hits_still_reports_one_that_counts_alone() {
    let cfg = "[signatures]\nalone_severity = 2";
    // Also when it is told so late that it is the first to be let go of.
    for at in [5001, 1000] {
        let mut lines: Vec<Line> = (0..64)
            .map(|i| {
                Sig {
                    severity: 1,
                    ..sig(5000, 100 + i, WHO, "10.0.0.9")
                }
                .line()
            })
            .collect();
        let s = sig(at, 3, WHO, "203.0.113.9");
        lines.push(
            Sig {
                category: MALWARE,
                ..s
            }
            .line(),
        );
        let all = Run::all(cfg, &lines);
        assert_eq!(of(&all, "signature").len(), 1, "at {at}");
        assert_eq!(of(&all, "signature")[0].values, ["1:3 invented 3"]);
    }
}

#[test]
fn a_report_does_not_get_weaker_when_its_hits_are_forgotten() {
    // Two hosts have room in each part.
    let cfg = "[signatures]\nmax_entities = 8";
    let worst = |followed| {
        let s = sig(1010, 7, WHO, "10.0.0.9");
        Sig {
            severity: 1,
            category: MALWARE,
            followed,
            ..s
        }
        .line()
    };
    let others = |lines: &mut Vec<Line>| {
        for i in 0..6 {
            let (a, b) = (format!("10.0.5.{}", i + 1), format!("10.0.6.{}", i + 1));
            for followed in [true, false] {
                lines.push(
                    Sig {
                        followed,
                        ..sig(1020, 50, &a, &b)
                    }
                    .line(),
                );
            }
        }
    };
    for followed in [true, false] {
        for mild in 1..5 {
            let mut lines = vec![touch(1000, WHO), worst(followed)];
            // Also a second one, that gives the confidence but is not the worst.
            lines.push(sig(1011, 8, WHO, "10.0.0.9").line());
            others(&mut lines);
            for i in 0..mild {
                let s = sig(1030, 60 + i, WHO, "10.0.0.8");
                lines.push(
                    Sig {
                        severity: 3,
                        followed: false,
                        ..s
                    }
                    .line(),
                );
            }
            others(&mut lines);
            lines.push(
                Sig {
                    severity: 3,
                    followed: false,
                    ..sig(1040, 60, WHO, "10.0.0.8")
                }
                .line(),
            );
            lines.push(touch(9000, "10.0.0.66"));
            let all = Run::all(cfg, &lines);
            for rule in ["signature_and_canary", "signature"] {
                let d = of(&all, rule);
                assert!(!d.is_empty());
                only_grows(&d);
                let last = d.last().unwrap();
                assert_eq!(last.values[0], "1:7 invented 7", "{last:#?}");
                assert!(last.summary.contains("the worst: 1:7"), "{}", last.summary);
                let shown = |e: &Value| e["alert"]["signature_id"] == 7;
                assert!(last.evidence.iter().any(shown));
            }
        }
    }
}

#[test]
fn the_same_signature_can_come_back_worse() {
    // The rule set was updated in between, or a gateway sees a higher risk.
    let mild = sig(1010, 7, WHO, "203.0.113.9");
    let s = sig(1020, 7, WHO, "203.0.113.9");
    let worse = Sig {
        severity: 1,
        category: MALWARE,
        ..s
    };
    let all = Run::all("", &[touch(1000, WHO), mild.line(), worse.line()]);
    let d = of(&all, "signature_and_canary");
    assert_eq!(d.len(), 2, "{d:#?}");
    assert!(d[1].summary.contains("severity 1"), "{}", d[1].summary);
    assert_eq!(of(&all, "signature").len(), 1);
}
