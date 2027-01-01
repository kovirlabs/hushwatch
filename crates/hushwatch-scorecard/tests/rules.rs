//! "Caught" needs a proof as "missed" does: the red node did it (or was one end of it,
//! for a signature or a list), the time fits, and so does the target. The first test has
//! a decision for each report the engine can make.

#[path = "../../tw-device/tests/common/mod.rs"]
mod common;

use common::{Sim, mac};
use hushwatch_engine::index::document;
use hushwatch_scorecard::journal::Journal;
use hushwatch_scorecard::judge::{Clock, Device, Known, Line, Settings, Verdict, judge};
use hushwatch_scorecard::kinds;
use hushwatch_scorecard::record::{Look, Record, Status};
use hushwatch_scorecard::report::Report;
use hushwatch_scorecard::time::{DAY, SECOND, Span};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use tw_ingest::Format;

const T: i64 = 1_798_365_600; // 2026-12-27T10:00:00Z
const RED: &str = "192.0.2.66";
const OTHER: &str = "192.0.2.90";
const TARGET: &str = "192.0.2.10";
const OUT: &str = "198.51.100.20";
const RED_MAC: &str = "00:00:5e:00:53:42";
const OTHER_MAC: &str = "00:00:5e:00:53:99";

fn time(s: i64) -> jiff::Timestamp {
    jiff::Timestamp::from_second(s).unwrap()
}

/// A step of a minute that begins at `at`.
fn step(at: i64, kind: &str, to: &str, more: &str) -> String {
    format!(
        "[step]\nlabel = x\nkind = {kind}\nsource = {RED}\ntarget = {to}\nstart = {}\nend = {}\n{more}\n",
        time(at),
        time(at + 60)
    )
}

/// Hushwatch works all the time and reads from every source, and `n` reports come in
/// within 30 s after the step began.
fn record(at: i64, n: usize) -> Record {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("w");
    let mut all = String::new();
    let ids: Vec<String> = (0..n).map(|i| format!("r{i}")).collect();
    // As long as the kind that is waited for the longest.
    for i in -4..3000i64 {
        let x = i * 30;
        let lines = ["zeek", "suricata", "wazuh", "opencanary"];
        let look = Look {
            at: (at + x) * SECOND + 1,
            status: Some(Status {
                at: (at + x) * SECOND,
                events: (x + 200) as u64,
                lines: lines.map(|l| (l.to_string(), (x + 200) as u64)).into(),
                ..Status::default()
            }),
            first: i == -4,
            new: if x == 30 { ids.clone() } else { vec![] },
            error: None,
        };
        writeln!(all, "{}", serde_json::to_string(&look).unwrap()).unwrap();
    }
    std::fs::write(&p, all).unwrap();
    let mut record = Record::default();
    record.read(&p).unwrap();
    record
}

fn held(at: i64, journal: &str, docs: &[Value], devices: &[Device]) -> Line {
    held_with(&record(at, docs.len()), journal, docs, devices)
}

fn held_with(record: &Record, journal: &str, docs: &[Value], devices: &[Device]) -> Line {
    let ids: Vec<String> = (0..docs.len()).map(|i| format!("r{i}")).collect();
    let read = |(id, d): (&String, &Value)| Report::read(&json!({"_id": id, "_source": d}));
    let reports: Vec<Report> = ids.iter().zip(docs).map(|x| read(x).unwrap()).collect();
    let j = Journal::read(journal.as_bytes(), |_| i64::MAX);
    assert!(j.unusable.is_empty() && j.bad_lines == 0, "{j:?}");
    let k = Known {
        journal: &j,
        clock: Clock::new(&[], Some(SECOND)),
        reports: &reports,
        blind: None,
        record,
        status: None,
        devices,
        devices_doubt: None,
        traces: &[None],
    };
    judge(&k, &Settings::default()).steps.remove(0)
}

fn device(mac: &str, at: i64, had: &[&str]) -> Device {
    let long = Span::new(at * SECOND - DAY, at * SECOND + DAY);
    Device {
        mac: mac.into(),
        first: long.from,
        had: had.iter().map(|a| (a.parse().unwrap(), long)).collect(),
    }
}

/// What the real rules make of these connections (second, from, to, port), and alerts of
/// Suricata (second, from, to, length of what it carried).
fn engine(
    conns: &[(i64, &str, String, i64)],
    alerts: &[(i64, &str, &str, usize)],
    more: &[(Format, String)],
) -> Vec<Value> {
    let dir = tempfile::tempdir().unwrap();
    let mut conn = String::new();
    for (n, (s, from, to, port)) in conns.iter().enumerate() {
        let l = json!({"ts": (T + s) as f64, "uid": format!("C{n}"), "id.orig_h": from,
            "id.orig_p": 40000, "id.resp_h": to, "id.resp_p": port, "proto": "tcp"});
        writeln!(conn, "{l}").unwrap();
    }
    let mut eve = String::new();
    for (s, from, to, long) in alerts {
        let l = json!({"timestamp": format!("{}+0000", time(T + s).strftime("%Y-%m-%dT%H:%M:%S.000000")),
            "event_type": "alert", "src_ip": from, "src_port": 4444, "dest_ip": to, "dest_port": 80,
            "proto": "TCP", "app_proto": "http", "direction": "to_server",
            "alert": {"action": "allowed", "gid": 1, "signature_id": 2_100_498, "rev": 7, "signature": "x",
                "category": "A Network Trojan was detected", "severity": 1},
            "flow": {"pkts_toserver": 5, "pkts_toclient": 4, "src_ip": from, "dest_ip": to},
            "payload_printable": "A".repeat(*long)});
        writeln!(eve, "{l}").unwrap();
    }
    let mut files = vec![(Format::ZeekConn, conn), (Format::SuricataEve, eve)];
    files.extend(more.iter().cloned());
    let files: Vec<_> = (files.into_iter().enumerate())
        .filter(|(_, f)| !f.1.is_empty())
        .map(|(n, (f, text))| {
            let p = dir.path().join(n.to_string());
            std::fs::write(&p, text).unwrap();
            (f, p)
        })
        .collect();
    let rules = tw_rules::Config::parse("internal = ['192.0.2.0/24']").unwrap();
    let all = hushwatch_engine::run::once(rules, &files).unwrap().0;
    all.iter().map(document).collect()
}

fn rule<'a>(all: &'a [Value], name: &str) -> &'a Value {
    let mut of = all.iter().filter(|d| d["rule"] == name);
    of.next().unwrap_or_else(|| panic!("no {name}: {all:#?}"))
}

/// The red node does everything that the rules on events know, to the target.
fn attacks() -> Vec<Value> {
    let mut hosts = vec![(0, RED, TARGET.to_string(), 445)];
    hosts.extend((1..=45).map(|i| (i, RED, format!("192.0.2.{}", 100 + i), 445)));
    let ports: Vec<_> = (1..=45)
        .map(|i| (i, RED, TARGET.to_string(), 1000 + i))
        .collect();
    let mut logins = String::new();
    let mut login = |s: i64, from: &str, user: &str| {
        let at = time(T + s).strftime("%Y-%m-%dT%H:%M:%S.000+0000");
        let l = json!({"timestamp": at.to_string(), "id": format!("{s}.{user}"),
            "rule": {"id": "5710", "level": 5, "description": "failed login", "groups": ["sshd", "authentication_failed"]},
            "agent": {"name": "srv"}, "data": {"srcip": from, "srcuser": user}});
        writeln!(logins, "{l}").unwrap();
    };
    for i in 1..=9 {
        login(i, RED, &format!("user{i}"));
    }
    login(20, RED, "root");
    for i in 1..=9 {
        login(20 + i, &format!("192.0.2.{}", 70 + i), "root");
    }
    let trap = json!({"dst_host": TARGET, "dst_port": 22, "src_host": RED, "src_port": 50000, "logtype": 4002,
        "node_id": "trap", "utc_time": time(T + 5).strftime("%Y-%m-%d %H:%M:%S.000000").to_string(), "logdata": {}});
    let more = [
        (Format::WazuhAlerts, logins),
        (Format::Opencanary, trap.to_string() + "\n"),
    ];
    let alert = [(30, RED, TARGET, 10)];
    // By themselves: a sweep shows the addresses first that it left first.
    [engine(&hosts, &alert, &more), engine(&ports, &alert, &[])].concat()
}

/// What the real record of devices makes of a new one, which connects to another one
/// that never answered to anybody. With the time of each report.
fn devices() -> Vec<(i64, Value)> {
    let mut s = Sim::new(tw_device::Settings::default());
    let router = mac(false, 1);
    let (a, b) = (
        (mac(false, 10), "10.20.0.10"),
        (mac(false, 11), "10.20.0.11"),
    );
    let red = (mac(false, 66), "10.20.0.66");
    let usual = |s: &mut Sim, all: &[(tw_event::Mac, &'static str)]| {
        for (m, ip) in all {
            s.dhcp(*m, ip, "x");
            s.conn((*m, ip), (router, "203.0.113.7"), 443, 20);
        }
        s.pass(6 * 3600);
    };
    (0..64).for_each(|_| usual(&mut s, &[a, b]));
    let first = s.wall() / SECOND;
    s.dhcp(red.0, red.1, "red");
    s.conn(red, (router, "203.0.113.7"), 443, 20);
    s.pass(1200);
    (0..70).for_each(|_| usual(&mut s, &[a, b, red]));
    let then = s.wall() / SECOND;
    s.conn(red, b, 445, 20);
    s.pass(7200);
    let named = |d: &tw_rules::Detection, red_is: (tw_event::Mac, &str), to: &str| {
        let t = document(d).to_string();
        let t = t
            .replace(&red_is.0.to_string(), RED_MAC)
            .replace(red_is.1, RED);
        serde_json::from_str(&t.replace(to, TARGET)).unwrap()
    };
    let one = |rule: &str| s.found(rule).remove(0);
    let mut all = vec![
        (first, named(&one("new_device"), red, b.1)),
        (then, named(&one("new_contact"), red, b.1)),
        // It is about the one that answers.
        (then, named(&one("new_service"), b, red.1)),
    ];

    // One with a made-up address, which has no report of its own, and one that takes the
    // address of another one.
    let made_up = (mac(true, 66), "10.20.0.67");
    let new = s.wall() / SECOND;
    s.dhcp(made_up.0, made_up.1, "phone");
    s.conn(made_up, (router, "203.0.113.7"), 443, 20);
    s.pass(1200);
    let taken = s.wall() / SECOND;
    for _ in 0..2 {
        s.conn((red.0, a.1), b, 445, 20);
        s.conn(a, b, 445, 20);
        s.pass(1200);
    }
    let group = |rule: &str, entity: &str| {
        let mut all = s.found(rule).into_iter();
        all.find(|d| d.entity == entity)
            .unwrap_or_else(|| panic!("no {entity}: {:#?}", s.found(rule)))
    };
    all.extend([
        (
            new,
            named(&group("new_device", "devices:made-up"), made_up, b.1),
        ),
        (
            taken,
            named(
                &group("device_conflict", "devices:address-in-use"),
                red,
                b.1,
            ),
        ),
    ]);
    all
}

/// The others in the form in which the engine writes them.
fn written(rule: &str) -> Value {
    let conn = json!({"ts": (T + 5) as f64, "id.orig_h": RED, "id.orig_p": 40000, "id.resp_h": TARGET, "id.resp_p": 443});
    let alert = json!({"timestamp": time(T + 6).to_string(), "event_type": "alert", "src_ip": RED, "dest_ip": TARGET});
    let log = json!({"timestamp": time(T + 5).to_string(), "rule": {"id": "1"}, "agent": {"name": "srv"}, "data": {"srcip": RED}});
    let (addr, by_mac) = (format!("addr:{RED}"), format!("mac:{RED_MAC}"));
    let item = json!({"device": RED_MAC, "at_micros": (T + 5) * SECOND});
    let (entity, counted, n, values, evidence) = match rule {
        "late_events" => (addr, "ports", 25, vec!["6/22"], vec![conn]),
        "signature_and_late_events" => {
            let counted = "signatures between two hosts";
            (addr, counted, 1, vec!["1:2 x"], vec![conn, alert])
        }
        "table_full" => ("rule:port_sweep".into(), "entities", 9, vec![], vec![]),
        "new_destination" => (by_mac, "new names", 1, vec!["x.example"], vec![item]),
        "device_conflict" => (by_mac, "places at once", 1, vec!["x"], vec![item]),
        "device_returned" => (by_mac, "returns", 1, vec!["x"], vec![item]),
        "devices_full" => ("network".into(), "events", 1, vec![], vec![]),
        "devices_learned" => ("devices:learned".into(), "devices", 1, vec![], vec![item]),
        "new_message" | "rare_message" => ("srv".into(), "messages", 1, vec!["x"], vec![log]),
        "catalogue_full" => ("srv".into(), "messages without room", 1, vec![], vec![]),
        // Its evidence is a line that nobody can read.
        "unreadable_message" => ("srv".into(), "lines", 1, vec!["x"], vec![json!("x")]),
        "signature_and_new_message" | "signature_and_rare_message" => {
            let counted = "signatures between two hosts";
            (addr, counted, 1, vec!["1:2 x"], vec![log, alert])
        }
        "regular_contact" => (addr, "contacts looked at", 1, vec!["10:00:05"], vec![conn]),
        "slow_upload" | "slow_upload_udp" => {
            let pair = "pair 192.0.2.66 > 192.0.2.10";
            (addr, "days since it began", 9, vec![pair], vec![])
        }
        "agent_silent" => (
            "agent:srv".into(),
            "minutes without a sign",
            90,
            vec![],
            vec![],
        ),
        "lookups_silent" | "announcements_silent" | "time_sync_silent" => {
            let values = vec!["host 192.0.2.66"];
            (addr, "minutes without a sign", 90, values, vec![])
        }
        "connects_without_lookup" | "time_server_new" => {
            let values = vec!["host 192.0.2.66", "pair 192.0.2.66 > 192.0.2.10"];
            (addr, "five-minute stretches", 30, values, vec![])
        }
        "sensor_deaf" | "events_missing" | "input_unusable" => (
            "sensor:zeek".into(),
            "minutes without a sign",
            90,
            vec![],
            vec![],
        ),
        "job_missed" | "fading" => (
            "agent:srv".into(),
            "minutes without a sign",
            90,
            vec![],
            vec![],
        ),
        "habit_changed" | "habit_changed_unproved" => (addr, "", 1, vec![], vec![]),
        "habits_full" => ("habits:places".into(), "", 1, vec![], vec![]),
        "reflex_watch" | "reflex_act" => {
            let why = json!({"what": "port_sweep", "at": T + 5});
            (addr, "", 1, vec!["port_sweep"], vec![why])
        }
        "profile_notice" => (
            by_mac,
            "records that do not fit",
            1,
            vec![TARGET],
            vec![conn],
        ),
        "profile_unchecked" => (by_mac, "", 1, vec![], vec![]),
        "list_hit" => {
            let e = json!({"ts": time(T + 5).to_string(), "from": format!("{RED} port 40000"), "to": format!("{TARGET} port 443")});
            (
                addr,
                "connections with something on this list, certain or not",
                1,
                vec!["x"],
                vec![e],
            )
        }
        "reflex_watches"
        | "reflex_lost"
        | "profile_notices"
        | "profile_unchecked_more"
        | "profile_file"
        | "list_hits"
        | "list_trouble" => ("network".into(), "", 1, vec![], vec![]),
        "source_silent" | "source_heard_again" => ("source:zeek".into(), "", 1, vec![], vec![]),
        _ => panic!("no report of {rule} to try: add one, and decide what it proves"),
    };
    json!({"@timestamp": time(T + 5).to_string(), "rule": rule, "entity": entity, "summary": "s",
        "counted": counted, "observed": n, "threshold": 1, "weight": [254, 1, 0, 1, 1, 0],
        "values": values, "evidence": evidence})
}

fn cut(d: &Value) -> Value {
    let mut d = d.clone();
    for e in d["evidence"].as_array_mut().unwrap() {
        let text = e.to_string();
        *e = json!({"cut": true, "bytes": 9000, "start": &text[..text.len().min(1300)]});
    }
    d
}

fn refused(d: &Value) -> Value {
    let mut d = d.clone();
    d["evidence"] = json!([]);
    d["evidence_refused"] = true.into();
    d
}

/// With each of these in place of the one before it.
fn renamed(d: &Value, all: &[(&str, &str)]) -> Value {
    let mut t = d.to_string();
    for (n, (from, _)) in all.iter().enumerate() {
        t = t.replace(from, &format!("<{n}>"));
    }
    for (n, (_, to)) in all.iter().enumerate() {
        t = t.replace(&format!("<{n}>"), to);
    }
    serde_json::from_str(&t).unwrap()
}

/// For each report, first for a step with a target and then for one without: what comes
/// of it when it is whole, when its evidence was cut, when it has none, when another
/// computer did the same, and when that one did it to the red node (and is the target of
/// the step). C is caught, U is reported with the target unclear, M is missed, and - is
/// none of them. A name in brackets is that of a report about a group.
#[rustfmt::skip]
const DECIDED: [(&str, &str, &str); 61] = [
    // The decoy that was touched is only in the evidence, and may be an inner address.
    // That one is missed needs a target.
    ("canary",                     "CUUM-", "CCC--"),
    ("signature_and_canary",       "CUUM-", "CCC--"),
    // These logs name only the machine; with its address it would be caught.
    ("spraying",                   "UUUMM", "CCCMM"),
    ("signature_and_spraying",     "UUUMM", "CCCMM"),
    // About an account. When the red node tried it is only in the evidence.
    ("stuffing",                   "U--MM", "C--MM"),
    // Its first three sources only, so it proves nothing. The one above comes with it.
    ("signature_and_stuffing",     "-----", "-----"),
    // Who was reached is in its values, and of ports in its text.
    ("host_sweep",                 "CCCMM", "CCCMM"),
    ("port_sweep",                 "CCCMM", "CCCMM"),
    ("signature_and_port_sweep",   "CCCMM", "CCCMM"),
    // Only the evidence has the target.
    ("signature_and_host_sweep",   "C--MM", "CCCMM"),
    ("late_events",                "C--MM", "CCCMM"),
    ("signature_and_late_events",  "C--MM", "CCCMM"),
    // The red node can be either end. If it was only reached, there has to be a target.
    ("signature",                  "C--MC", "C--M-"),
    ("list_hit",                   "C---C", "C----"),
    // These depend on what was learned, so nothing is missed.
    ("new_contact",                "C----", "CCC--"),
    // It tells who answered, and the target of a step is not the one who asked.
    ("new_service",                "-----", "CCC--"),
    ("regular_contact",            "C----", "CCC--"),
    ("slow_upload",                "CCC--", "CCC--"),
    ("slow_upload_udp",            "CCC--", "CCC--"),
    ("profile_notice",             "CCC--", "CCC--"),
    ("connects_without_lookup",    "CCC--", "CCC--"),
    ("time_server_new",            "CCC--", "CCC--"),
    // By their nature they name no target.
    ("new_device",                 "CCC--", "CCC--"),
    ("new_destination",            "CCC--", "CCC--"),
    ("device_conflict",            "CCC--", "CCC--"),
    ("device_returned",            "CCC--", "CCC--"),
    ("habit_changed",              "CCC--", "CCC--"),
    ("habit_changed_unproved",     "CCC--", "CCC--"),
    ("reflex_watch",               "CCC--", "CCC--"),
    ("reflex_act",                 "CCC--", "CCC--"),
    ("profile_unchecked",          "CCC--", "CCC--"),
    ("lookups_silent",             "CCC--", "CCC--"),
    ("announcements_silent",       "CCC--", "CCC--"),
    ("time_sync_silent",           "CCC--", "CCC--"),
    // About several devices, and which ones is only in the evidence.
    ("new_device (devices:made-up)", "C----", "C----"),
    ("device_conflict (devices:address-in-use)", "C----", "C----"),
    ("devices_learned", "C----", "C----"),
    // About a log. Who is behind it is only in the evidence.
    ("new_message",                "C----", "C----"),
    ("rare_message",               "C----", "C----"),
    ("signature_and_new_message",  "CCC--", "CCC--"),
    ("signature_and_rare_message", "CCC--", "CCC--"),
    // About hushwatch itself, or about many: never about the red node alone.
    ("table_full",                 "-----", "-----"),
    ("devices_full",               "-----", "-----"),
    ("catalogue_full",             "-----", "-----"),
    ("unreadable_message",         "-----", "-----"),
    ("agent_silent",               "-----", "-----"),
    ("sensor_deaf",                "-----", "-----"),
    ("events_missing",             "-----", "-----"),
    ("job_missed",                 "-----", "-----"),
    ("fading",                     "-----", "-----"),
    ("input_unusable",             "-----", "-----"),
    ("habits_full",                "-----", "-----"),
    ("reflex_watches",             "-----", "-----"),
    ("reflex_lost",                "-----", "-----"),
    ("profile_notices",            "-----", "-----"),
    ("profile_unchecked_more",     "-----", "-----"),
    ("profile_file",               "-----", "-----"),
    ("list_hits",                  "-----", "-----"),
    ("list_trouble",               "-----", "-----"),
    ("source_silent",              "-----", "-----"),
    ("source_heard_again",         "-----", "-----"),
];

#[test]
fn each_report_has_a_decision() {
    let decided: BTreeMap<&str, (&str, &str)> = DECIDED.iter().map(|d| (d.0, (d.1, d.2))).collect();
    let known: BTreeSet<&str> = kinds::rules().collect();
    let rule_of = |name: &'static str| name.split(' ').next().unwrap();
    let both: BTreeSet<&str> = decided.keys().map(|n| rule_of(n)).collect();
    assert_eq!(
        both, known,
        "each report needs a decision here, and no other"
    );

    let mut real: BTreeMap<String, (i64, Value)> = BTreeMap::new();
    let events = attacks().into_iter().map(|d| (T, d));
    for (at, d) in events.chain(devices()) {
        let mut name = d["rule"].as_str().unwrap().to_string();
        let entity = d["entity"].as_str().unwrap();
        if entity.starts_with("devices:") {
            name = format!("{name} ({entity})");
        }
        real.entry(name).or_insert((at, d));
    }
    assert_eq!(real.len(), 16, "{:?}", real.keys());
    let mut wrong = Vec::new();
    let mut records: BTreeMap<i64, Record> = BTreeMap::new();
    for name in decided.keys().copied() {
        let rule = rule_of(name);
        let made = || {
            assert_eq!(rule, name, "the group has to be made by the real rules");
            (T, written(rule))
        };
        let (at, whole) = real.get(name).cloned().unwrap_or_else(made);
        let record = &*(records.entry(at)).or_insert_with(|| record(at - 2, 1));
        let had = [device(RED_MAC, at, &[RED]), device(OTHER_MAC, at, &[OTHER])];
        let others = [
            (RED, OTHER),
            (OTHER, RED),
            (RED_MAC, OTHER_MAC),
            (OTHER_MAC, RED_MAC),
        ];
        let to_red = [(RED, OTHER), (TARGET, RED), (RED_MAC, OTHER_MAC)];
        let all = [
            (whole.clone(), TARGET),
            (cut(&whole), TARGET),
            (refused(&whole), TARGET),
            (renamed(&whole, &others), TARGET),
            (renamed(&whole, &to_red), OTHER),
        ];
        let result = |with_target: bool| -> (String, Vec<Line>) {
            let of = |(d, to): &(Value, &str)| {
                let to = if with_target { to } else { "" };
                let j = step(at - 2, "other", to, &format!("expect = {rule}"));
                held_with(record, &j, std::slice::from_ref(d), &had)
            };
            let lines: Vec<Line> = all.iter().map(of).collect();
            let sign = |l: &Line| match l.verdict {
                Verdict::Caught => 'C',
                Verdict::Missed => 'M',
                Verdict::TargetNotCompared => 'U',
                _ => '-',
            };
            (lines.iter().map(sign).collect(), lines)
        };
        for (with_target, want) in [(true, decided[name].0), (false, decided[name].1)] {
            let (is, lines) = result(with_target);
            println!("{name:28} {with_target:5} {is}");
            if is != want {
                let why = lines.iter().map(|l| (l.verdict, &l.why));
                let why: Vec<_> = why.collect();
                wrong.push(format!(
                    "{name}, target {with_target}: {is}, not {want}: {why:?}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The real rule stores of a long alert only the start, without an address or a time.
#[test]
fn an_alert_that_was_cut_does_not_show_with_whom() {
    for (from, to) in [(OUT, RED), (RED, OUT)] {
        let long = engine(&[], &[(5, from, to, 6000)], &[]);
        let short = engine(&[], &[(5, from, to, 10)], &[]);
        let (long, short) = (rule(&long, "signature"), rule(&short, "signature"));
        assert_eq!(long["evidence"][0]["cut"], true, "{long}");
        assert_eq!(short["evidence"][0]["src_ip"], from, "{short}");
        for target in ["198.51.100.9", "", "nas.example", OUT] {
            for (kind, more) in [("other", "expect = signature"), ("listed-address", "")] {
                for d in [long.clone(), refused(short)] {
                    let l = held(T, &step(T, kind, target, more), &[d], &[]);
                    assert_eq!(l.verdict, Verdict::NotKnown, "'{target}' {l:#?}");
                    assert!(l.why[0].contains("does not show with whom"), "{l:#?}");
                    assert_eq!((l.reports.len(), l.unclear.len()), (0, 1), "{l:#?}");
                }
            }
        }
        // One that is whole is caught as before.
        let j = step(T, "other", OUT, "expect = signature");
        let l = held(T, &j, std::slice::from_ref(short), &[]);
        assert_eq!(l.verdict, Verdict::Caught, "{l:#?}");
    }
    // Of two, the one that is shown is about somebody else.
    let mut both = engine(&[], &[(5, OTHER, OUT, 10)], &[]).remove(0);
    let blank = json!({"cut": true, "bytes": 9000, "start": "{"});
    both["evidence"].as_array_mut().unwrap().push(blank);
    both["weight"][3] = 2.into();
    let l = held(
        T,
        &step(T, "other", OTHER, "expect = signature"),
        &[both],
        &[],
    );
    assert_eq!(l.verdict, Verdict::NotKnown, "{l:#?}");
}

/// Another computer does a lot and touches the red node with one alert, and what the red
/// node does itself is too little to be reported.
#[test]
fn what_another_computer_did_is_not_a_step_of_the_red_node() {
    let one = |n: i64| format!("192.0.2.{}", 100 + n);
    let small = |by: &str| -> Vec<(i64, String, String, i64)> {
        (1..=10).map(|i| (i, by.to_string(), one(i), 445)).collect()
    };
    let hosts = (1..=45).map(|i| (i, OTHER.to_string(), one(i), 445));
    let ports = (1..=45).map(|i| (i, OTHER.to_string(), "192.0.2.50".to_string(), 1000 + i));
    let alert = [(30, OTHER, RED, 10)];
    let run = |c: Vec<(i64, String, String, i64)>, alerts: &[(i64, &str, &str, usize)]| {
        let c: Vec<_> = c
            .iter()
            .map(|c| (c.0, c.1.as_str(), c.2.clone(), c.3))
            .collect();
        engine(&c, alerts, &[])
    };
    for (kind, name, theirs, targets) in [
        (
            "host-scan",
            "signature_and_host_sweep",
            hosts.collect::<Vec<_>>(),
            ["192.0.2.0/24", ""],
        ),
        (
            "port-scan",
            "signature_and_port_sweep",
            ports.collect(),
            [OTHER, ""],
        ),
    ] {
        let all = run([theirs, small(RED)].concat(), &alert);
        assert_eq!(rule(&all, name)["entity"], format!("addr:{OTHER}"));
        for to in targets {
            let l = held(T, &step(T, kind, to, ""), &all, &[]);
            assert_eq!(l.verdict, Verdict::Missed, "{kind} '{to}' {l:#?}");
            assert!(l.reports.is_empty() && l.unclear.is_empty(), "{l:#?}");
        }
    }
    // Somebody else touches the decoy, and the alert is about him and the red node.
    let d = renamed(rule(&attacks(), "signature_and_canary"), &[(RED, OTHER)]);
    let l = held(T, &step(T, "decoy", TARGET, ""), &[d], &[]);
    assert_eq!(l.verdict, Verdict::Missed, "{l:#?}");

    // An alert about another decoy does not show that this one works.
    let mut d = renamed(rule(&attacks(), "signature_and_canary"), &[(RED, OTHER)]);
    let hit = d["evidence"].as_array_mut().unwrap().last_mut().unwrap();
    assert_eq!(hit["event_type"], "alert", "{hit}");
    hit["dest_ip"] = "192.0.2.11".into();
    let l = held(T, &step(T, "decoy", "192.0.2.11", ""), &[d], &[]);
    assert_eq!(l.verdict, Verdict::NotKnown, "{l:#?}");

    // The large scan of the red node itself.
    let large = (1..=45)
        .map(|i| (i, RED.to_string(), one(i), 445))
        .collect();
    let all = run(large, &[(30, RED, "192.0.2.101", 10)]);
    for to in ["192.0.2.0/24", ""] {
        let l = held(T, &step(T, "host-scan", to, ""), &all, &[]);
        assert_eq!((l.verdict, l.reports.len()), (Verdict::Caught, 2), "{l:#?}");
    }
}

/// A signature at the same time does not show whom a sweep has reached, nor when.
#[test]
fn an_alert_is_no_target_of_the_sweep_beside_it() {
    let conns = |to: &str| -> Vec<(i64, &str, String, i64)> {
        (1..=45)
            .map(|i| (i, RED, to.to_string(), 1000 + i))
            .collect()
    };
    let all = engine(&conns("192.0.2.50"), &[(30, RED, TARGET, 10)], &[]);
    let both = rule(&all, "signature_and_port_sweep");
    let of = |to: &str, d: &Value| {
        held(
            T,
            &step(T, "port-scan", to, ""),
            std::slice::from_ref(d),
            &[],
        )
    };
    assert_ne!(of(TARGET, both).verdict, Verdict::Caught);
    assert_eq!(of("192.0.2.50", both).verdict, Verdict::Caught);
    assert_eq!(of("192.0.2.50", &refused(both)).verdict, Verdict::Caught);
    // The sweep was an hour before, and the alert is of now.
    let mut old = both.clone();
    old["@timestamp"] = time(T - 3600).to_string().into();
    assert_ne!(of("192.0.2.50", &old).verdict, Verdict::Caught);
    // What a signature is called is no address.
    let mut named = refused(rule(&attacks(), "signature_and_host_sweep"));
    named["values"] = json!([TARGET]);
    let l = held(T, &step(T, "host-scan", TARGET, ""), &[named], &[]);
    assert_eq!(l.verdict, Verdict::NotKnown, "{l:#?}");
    assert!(l.why[0].contains("does not show with whom"), "{l:#?}");
}

#[test]
fn a_sweep_that_shows_only_some_of_what_it_reached() {
    let conns: Vec<_> = (1..=45)
        .map(|i| (i, RED, format!("192.0.2.{}", 100 + i), 445))
        .collect();
    let all = engine(&conns, &[], &[]);
    let d = rule(&all, "host_sweep");
    assert!(d["values"].as_array().unwrap().len() < 45, "{d}");
    let on = |to: &str| held(T, &step(T, "host-scan", to, ""), &all, &[]);
    assert_eq!(on("192.0.2.101").verdict, Verdict::Caught);
    // This one was reached as well.
    let l = on("192.0.2.145");
    assert_eq!(l.verdict, Verdict::NotKnown, "{l:#?}");
    assert!(l.why[0].contains("more than it shows"), "{l:#?}");
}

#[test]
fn the_red_nodes_own_address_is_another_target() {
    let second = "192.0.2.77";
    let conns: Vec<_> = (1..=45)
        .map(|i| (i, RED, second.to_string(), 1000 + i))
        .collect();
    let all = engine(&conns, &[], &[]);
    let had = [device(RED_MAC, T, &[RED, second])];
    for to in [TARGET, "nas.example"] {
        let l = held(T, &step(T, "port-scan", to, ""), &all, &had);
        assert!(l.reports.is_empty() && l.unclear.is_empty(), "{l:#?}");
        let n = l.something_else.iter().chain(&l.earlier).next().unwrap();
        assert!(
            n.note.contains("an address of the red node itself"),
            "{l:#?}"
        );
    }
    // Without a target, it is a scan as any other.
    let l = held(T, &step(T, "port-scan", "", ""), &all, &had);
    assert_eq!(l.verdict, Verdict::Caught, "{l:#?}");
}

#[test]
fn a_note_has_only_the_addresses_of_that_time() {
    let mut d = engine(&[], &[(5, RED, OUT, 10)], &[]).remove(0);
    let mut old = d["evidence"][0].clone();
    old["dest_ip"] = "203.0.113.7".into();
    old["timestamp"] = time(T - 3000).to_string().into();
    d["evidence"].as_array_mut().unwrap().push(old);
    d["weight"][3] = 2.into();
    let on = |to: &str| {
        let j = step(T, "other", to, "expect = signature");
        held(T, &j, std::slice::from_ref(&d), &[])
    };
    let l = on("nas.example");
    assert_eq!(l.verdict, Verdict::TargetNotCompared, "{l:#?}");
    let n = &l.reports[0].note;
    assert!(n.contains(OUT) && !n.contains("203.0.113.7"), "{n}");
    let n = &on("198.51.100.9").something_else[0].note;
    assert!(n.contains(OUT) && !n.contains("203.0.113.7"), "{n}");
}

/// What a report leaves open in one part of it.
#[test]
fn one_part_that_is_open_is_no_proof() {
    let base = engine(&[], &[(5, RED, OUT, 10)], &[]).remove(0);
    let entry = |from: &str, to: &str| {
        let mut e = base["evidence"][0].clone();
        (e["src_ip"], e["dest_ip"]) = (from.into(), to.into());
        e
    };
    let of = |about: &str, all: Vec<Value>| {
        let mut d = base.clone();
        d["entity"] = format!("addr:{about}").into();
        d["weight"][3] = all.len().into();
        d["evidence"] = all.into();
        d
    };
    let on = |to: &str, d: Value| {
        let j = step(T, "other", to, "expect = signature");
        held(T, &j, &[d], &[])
    };
    let blank = json!({"timestamp": time(T + 5).to_string()});
    // One about another target, and one that does not show with whom.
    let l = on(
        OUT,
        of(RED, vec![entry(RED, "198.51.100.9"), blank.clone()]),
    );
    assert_eq!(l.verdict, Verdict::NotKnown, "{l:#?}");
    // One about others, and one that does not say about whom.
    let l = on(OTHER, of(OTHER, vec![entry(OTHER, OUT), blank]));
    assert_eq!(l.verdict, Verdict::NotKnown, "{l:#?}");
    // Two without a time: the report has that of the first one only.
    let mut two = [entry(RED, OUT), entry(RED, "198.51.100.9")];
    for e in &mut two {
        e.as_object_mut().unwrap().remove("timestamp");
    }
    let l = on(OUT, of(RED, two.to_vec()));
    assert_eq!(l.verdict, Verdict::NotKnown, "{l:#?}");
    assert!(l.why[0].contains("without a time"), "{l:#?}");
    // One from long before, of which only the start is there, may hold it.
    let mut old = cut(&base);
    old["@timestamp"] = time(T - 3000).to_string().into();
    let j = step(T, "other", OUT, "expect = signature");
    let l = held_with(&record(T, 0), &j, &[old], &[]);
    assert_eq!(l.verdict, Verdict::NotKnown, "{l:#?}");
    assert!(l.why[0].contains("does not show all of it"), "{l:#?}");
}

#[test]
fn what_the_other_rule_found_is_told_apart_from_the_signature() {
    // Three of the forty computers are shown.
    let hosts: Vec<_> = (1..=45)
        .map(|i| (i, RED, format!("192.0.2.{}", 100 + i), 445))
        .collect();
    let all = engine(&hosts, &[(30, RED, "192.0.2.101", 10)], &[]);
    let d = rule(&all, "signature_and_host_sweep").clone();
    let l = held(T, &step(T, "host-scan", "192.0.2.110", ""), &[d], &[]);
    assert_eq!(l.verdict, Verdict::NotKnown, "{l:#?}");
    assert!(l.why[0].contains("more than it shows"), "{l:#?}");

    let ports = |by| -> Vec<(i64, &str, String, i64)> {
        (1..=45)
            .map(|i| (i, by, "192.0.2.50".to_string(), 1000 + i))
            .collect()
    };
    // Whoever writes the signatures can call them what he likes.
    let all = engine(&ports(RED), &[(30, RED, "192.0.2.50", 10)], &[]);
    let mut d = rule(&all, "signature_and_port_sweep").clone();
    let text = d["summary"].as_str().unwrap();
    assert!(text.contains("2100498 x ("), "{text}");
    d["summary"] = text
        .replace("2100498 x (", &format!("2100498 9 ports of {TARGET} in ("))
        .into();
    let l = held(T, &step(T, "port-scan", TARGET, ""), &[d], &[]);
    assert_ne!(l.verdict, Verdict::Caught, "{l:#?}");

    // The red node began what the signature is about, and another one did the sweep.
    let all = engine(&ports(OTHER), &[(30, RED, OTHER, 10)], &[]);
    let l = held(T, &step(T, "port-scan", OTHER, ""), &all, &[]);
    assert_eq!(l.verdict, Verdict::Missed, "{l:#?}");
    let notes: Vec<&str> = l.something_else.iter().map(|s| &*s.note).collect();
    assert!(
        notes.contains(&"names the red node, but another one did it"),
        "{l:#?}"
    );

    // Logins that came late name their target no better than those in time.
    let mut late = written("late_events");
    late["counted"] = "accounts".into();
    late["evidence"] = json!([]);
    let l = held(T, &step(T, "login-attempts", TARGET, ""), &[late], &[]);
    assert_eq!(l.verdict, Verdict::TargetNotCompared, "{l:#?}");
}

/// One login each to these accounts of a machine, as Wazuh stores it (second, from,
/// account, address of the machine).
fn logins(all: &[(i64, &str, String, Option<&str>)]) -> Vec<Value> {
    let mut out = String::new();
    for (s, from, user, ip) in all {
        let at = time(T + s).strftime("%Y-%m-%dT%H:%M:%S.000+0000");
        let mut l = json!({"timestamp": at.to_string(), "id": format!("{s}.{user}"),
            "rule": {"id": "5710", "level": 5, "description": "failed login", "groups": ["sshd", "authentication_failed"]},
            "agent": {"name": "srv"}, "data": {"srcip": from, "srcuser": user}});
        if let Some(ip) = ip {
            l["agent"]["ip"] = (*ip).into();
        }
        writeln!(out, "{l}").unwrap();
    }
    engine(&[], &[], &[(Format::WazuhAlerts, out)])
}

#[test]
fn logins_are_caught_if_the_log_has_the_address_of_the_target() {
    let spray = |ip: Option<&'static str>| {
        let all: Vec<_> = (1..=9).map(|i| (i, RED, format!("user{i}"), ip)).collect();
        logins(&all)
    };
    let others: Vec<String> = (1..=9).map(|i| format!("192.0.2.{}", 70 + i)).collect();
    // Those of the others are to the target, whatever the red node did.
    let stuff = |ip: Option<&'static str>| {
        let mut all = vec![(1, RED, "root".to_string(), ip)];
        let more = others.iter().zip(2..);
        all.extend(more.map(|(a, s)| (s, a.as_str(), "root".to_string(), Some(TARGET))));
        logins(&all)
    };
    let on = |to: &str, d: &[Value]| held(T, &step(T, "login-attempts", to, ""), d, &[]);
    for (name, of) in [
        (
            "spraying",
            &spray as &dyn Fn(Option<&'static str>) -> Vec<Value>,
        ),
        ("stuffing", &stuff),
    ] {
        let d = of(Some(TARGET));
        rule(&d, name);
        assert_eq!(on(TARGET, &d).verdict, Verdict::Caught, "{name}");
        for (ip, shown) in [(Some("192.0.2.30"), "192.0.2.30"), (None, "\"srv\"")] {
            let d = of(ip);
            let l = on(TARGET, &d);
            assert_eq!(l.verdict, Verdict::TargetNotCompared, "{name} {l:#?}");
            assert!(l.reports[0].note.contains(shown), "{l:#?}");
            assert!(l.why[0].contains("inner address"), "{l:#?}");
            assert_eq!(on("", &d).verdict, Verdict::Caught, "{name}");
        }
    }
    // The target was tried before the step, and another one during it.
    let all: Vec<_> = (0..9)
        .map(|i| {
            let (s, ip) = if i < 4 {
                (i - 200, TARGET)
            } else {
                (i, "192.0.2.30")
            };
            (s, RED, format!("user{i}"), Some(ip))
        })
        .collect();
    let l = on(TARGET, &logins(&all));
    assert_eq!(l.verdict, Verdict::TargetNotCompared, "{l:#?}");
    assert!(!l.reports[0].note.contains(TARGET), "{l:#?}");
}

/// The decoy is known by one address outside, and gives an inner one itself.
#[test]
fn a_decoy_that_knows_only_an_inner_address() {
    let inner = "198.51.100.9";
    let touched = |by: &str| {
        let t = time(T + 5).strftime("%Y-%m-%d %H:%M:%S.000000").to_string();
        let e = json!({"dst_host": inner, "dst_port": 22, "src_host": by, "src_port": 50000,
            "logtype": 4002, "node_id": "trap\u{1b}[2J", "utc_time": t, "logdata": {}});
        engine(&[], &[], &[(Format::Opencanary, e.to_string() + "\n")])
    };
    let on = |to: &str, by: &str| held(T, &step(T, "decoy", to, ""), &touched(by), &[]);
    let l = on(TARGET, RED);
    assert_eq!(l.verdict, Verdict::TargetNotCompared, "{l:#?}");
    let n = &l.reports[0].note;
    assert!(n.contains(inner) && n.contains("trap"), "{n}");
    assert!(!n.contains('\u{1b}'), "{n:?}");
    // Both addresses, or only the one it gives.
    let both = format!("{TARGET}, {inner}");
    for to in [both.as_str(), inner] {
        assert_eq!(on(to, RED).verdict, Verdict::Caught, "{to}");
    }
    // Only another computer touched it. That it works is shown for the inner address, and
    // of two addresses nobody knows that they are one decoy.
    assert_eq!(on(inner, OTHER).verdict, Verdict::Missed);
    for to in [both.as_str(), TARGET] {
        let l = on(to, OTHER);
        assert_eq!(l.verdict, Verdict::NotKnown, "{l:#?}");
        assert!(l.why[0].contains("this decoy"), "{l:#?}");
    }
}

/// A habit is judged for a whole day, and the report has the time of its beginning. That
/// is no reason to doubt the clock first.
#[test]
fn a_report_about_a_whole_day_is_dated_at_midnight() {
    for rule in ["habit_changed", "slow_upload"] {
        let mut d = written(rule);
        d["@timestamp"] = time(T - T % 86_400).to_string().into();
        let j = step(T, "other", "", &format!("expect = {rule}"));
        let l = held(T, &j, &[d], &[]);
        assert_eq!(l.verdict, Verdict::NotKnown, "{l:#?}");
        let why = &l.unclear[0].note;
        let (day, clock) = (why.find("a whole day"), why.find("clock"));
        assert!(day.is_some() && day < clock, "{why}");
    }
}

/// Devices with a made-up address have one report for all of a day. Which ones they are
/// is only in its evidence.
#[test]
fn a_group_of_new_devices_is_about_each_of_them() {
    let mut s = Sim::new(tw_device::Settings::default());
    let router = mac(false, 1);
    let known = (mac(false, 10), "10.20.0.10");
    for _ in 0..64 {
        s.dhcp(known.0, known.1, "x");
        s.conn(known, (router, "203.0.113.7"), 443, 20);
        s.pass(6 * 3600);
    }
    // Another one first, and the red node five hours later.
    let mut came = |n: u32, ip: &'static str| {
        let at = s.wall() / SECOND;
        s.dhcp(mac(true, n), ip, &format!("phone{n}"));
        s.conn((mac(true, n), ip), (router, "203.0.113.7"), 443, 20);
        s.pass(5 * 3600);
        let all = s.found("new_device");
        assert_eq!(all.len(), 1, "{all:#?}");
        (at, document(&all[0]))
    };
    let (first, alone) = came(7, "10.20.0.70");
    let (then, both) = came(66, "10.20.0.66");
    assert_eq!(alone["entity"], "devices:made-up", "{alone:#?}");
    assert_eq!(both["evidence"].as_array().unwrap().len(), 2, "{both:#?}");
    let red = |more: &str| format!("mac = {}\n{more}", mac(true, 66));
    let on = |at: i64, d: &Value, new: usize| {
        let j = step(at - 5, "new-device", "", &red(""));
        held_with(&record(at - 5, new), &j, std::slice::from_ref(d), &[])
    };
    // Also if the report was there before, and only grew.
    for new in [1, 0] {
        let l = on(then, &both, new);
        assert_eq!(l.verdict, Verdict::Caught, "{l:#?}");
        // At that time only the other one came.
        let l = on(first, &both, new);
        assert_ne!(l.verdict, Verdict::Caught, "{l:#?}");
        assert!(l.reports.is_empty(), "{l:#?}");
    }
    // The other one alone is not the red node.
    let l = on(first, &alone, 1);
    assert_eq!(l.verdict, Verdict::NotKnown, "{l:#?}");
    assert!(l.reports.is_empty(), "{l:#?}");
}

/// These two show whom the device reached. Of another address than that of the step they
/// prove nothing, and as they do not show all, neither that the step was not seen.
#[test]
fn an_address_that_nobody_looked_up_has_to_be_that_of_the_step() {
    for rule in ["connects_without_lookup", "time_server_new"] {
        let d = renamed(&written(rule), &[(TARGET, "192.0.2.77")]);
        let j = step(T, "other", TARGET, &format!("expect = {rule}"));
        let l = held(T, &j, &[d], &[]);
        assert_eq!(l.verdict, Verdict::NotKnown, "{rule} {l:#?}");
        assert_eq!((l.reports.len(), l.unclear.len()), (0, 1), "{l:#?}");
    }
}
