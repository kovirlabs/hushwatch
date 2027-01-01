//! Reports as the real rules make them, for each kind of step that they know, held
//! against a journal. No index: the document is what the engine would store.

#[path = "../../tw-device/tests/common/mod.rs"]
mod common;

use common::{Sim, mac};
use hushwatch_engine::index::document;
use hushwatch_scorecard::journal::Journal;
use hushwatch_scorecard::judge::{Clock, Device, Known, Settings, Verdict, judge};
use hushwatch_scorecard::record::{Learning, Record, Status};
use hushwatch_scorecard::report::Report;
use hushwatch_scorecard::time::{DAY, SECOND, Span};
use serde_json::json;
use std::fmt::Write as _;
use std::net::IpAddr;
use tw_ingest::Format;
use tw_rules::Detection;

const T: i64 = 1_798_365_600; // 2026-12-27T10:00:00Z

fn reports(all: &[Detection]) -> Vec<Report> {
    let hit = |(i, d): (usize, &Detection)| json!({"_id": format!("r{i}"), "_source": document(d)});
    all.iter()
        .enumerate()
        .map(|x| Report::read(&hit(x)).expect("a report"))
        .collect()
}

fn step(kind: &str, at: i64, from: &str, to: &str) -> String {
    let t = |t: i64| jiff::Timestamp::from_second(t).unwrap();
    format!(
        "[step]\nlabel = {kind}\nkind = {kind}\nsource = {from}\ntarget = {to}\nstart = {}\nend = {}\n",
        t(at),
        t(at + 60)
    )
}

struct Seen {
    verdicts: Vec<(String, Verdict)>,
    rules: Vec<Vec<String>>,
    why: Vec<String>,
}

fn held(journal: &str, r: &[Report], status: Option<&Status>, devices: &[Device]) -> Seen {
    let j = Journal::read(journal.as_bytes(), |_| i64::MAX);
    assert!(j.unusable.is_empty() && j.bad_lines == 0, "{j:?}");
    let k = Known {
        journal: &j,
        clock: Clock::new(&[], Some(SECOND)),
        reports: r,
        blind: None,
        record: &Record::default(),
        status,
        devices,
        devices_doubt: None,
        traces: &[],
    };
    let c = judge(&k, &Settings::default());
    Seen {
        verdicts: c
            .steps
            .iter()
            .map(|l| (l.kind.to_string(), l.verdict))
            .collect(),
        rules: c
            .steps
            .iter()
            .map(|l| l.reports.iter().map(|r| r.rule.clone()).collect())
            .collect(),
        why: c.steps.iter().map(|l| l.why.join("; ")).collect(),
    }
}

fn attacks(dir: &std::path::Path) -> Vec<Detection> {
    let at = |s: i64, f: &str| {
        jiff::Timestamp::from_second(T + s)
            .unwrap()
            .strftime(f)
            .to_string()
    };
    let mut conn = String::new();
    let mut c = |i: i64, from: &str, to: String, port: i64| {
        let l = json!({"ts": (T + i) as f64, "uid": format!("C{i}{port}"), "id.orig_h": from,
            "id.orig_p": 40000, "id.resp_h": to, "id.resp_p": port, "proto": "tcp"});
        writeln!(conn, "{l}").unwrap();
    };
    for i in 1..=45 {
        c(i, "192.0.2.61", format!("192.0.2.{}", 100 + i), 445);
        c(i, "192.0.2.62", "192.0.2.10".into(), 1000 + i);
    }
    let mut logins = String::new();
    let mut l = |i: i64, from: String, user: String| {
        let v = json!({"timestamp": at(i, "%Y-%m-%dT%H:%M:%S.000+0000"), "id": format!("{i}.{user}"),
            "rule": {"id": "5710", "level": 5, "description": "failed login", "groups": ["sshd", "authentication_failed"]},
            "agent": {"name": "srv"}, "data": {"srcip": from, "srcuser": user}});
        writeln!(logins, "{v}").unwrap();
    };
    for i in 1..=9 {
        l(i, "192.0.2.63".into(), format!("user{i}"));
        l(i + 20, format!("192.0.2.{}", 70 + i), "root".into());
    }
    let trap = json!({"dst_host": "198.51.100.9", "dst_port": 22, "src_host": "192.0.2.64", "src_port": 50000,
        "logtype": 4002, "node_id": "trap", "utc_time": at(5, "%Y-%m-%d %H:%M:%S.000000"), "logdata": {}});
    let files = [
        (Format::ZeekConn, "conn", conn),
        (Format::WazuhAlerts, "alerts", logins),
        (Format::Opencanary, "trap", trap.to_string() + "\n"),
    ];
    let files = files.map(|(f, n, t)| {
        std::fs::write(dir.join(n), t).unwrap();
        (f, dir.join(n))
    });
    let rules = tw_rules::Config::parse("internal = ['192.0.2.0/24']").unwrap();
    hushwatch_engine::run::once(rules, &files).unwrap().0
}

#[test]
fn each_kind_is_caught_by_its_own_reports() {
    let d = tempfile::tempdir().unwrap();
    let r = reports(&attacks(d.path()));
    assert_eq!(r.len(), 5, "{r:?}");
    // The decoy knows only an inner address of its own, and the logins only the name of
    // the machine.
    let j = step("host-scan", T, "192.0.2.61", "192.0.2.0/24")
        + &step("port-scan", T, "192.0.2.62", "192.0.2.10")
        + &step("login-attempts", T, "192.0.2.63", "192.0.2.10")
        + &step("login-attempts", T, "192.0.2.75", "192.0.2.10")
        + &step("decoy", T, "192.0.2.64", "192.0.2.20");
    let s = held(&j, &r, None, &[]);
    let rules: Vec<&str> = s
        .rules
        .iter()
        .map(|r| r.join(","))
        .map(|s| &*s.leak())
        .collect();
    assert_eq!(
        rules,
        ["host_sweep", "port_sweep", "spraying", "stuffing", "canary"]
    );
    use Verdict::*;
    let of = |s: &Seen| -> Vec<Verdict> { s.verdicts.iter().map(|v| v.1).collect() };
    let unclear = TargetNotCompared;
    assert_eq!(of(&s), [Caught, Caught, unclear, unclear, unclear]);

    // The same without the evidence, which can be refused. But when the red node was one
    // of several sources is only there.
    let bare: Vec<Detection> = attacks(d.path())
        .into_iter()
        .map(|d| Detection {
            evidence: vec![],
            ..d
        })
        .collect();
    let s = held(&j, &reports(&bare), None, &[]);
    assert_eq!(of(&s), [Caught, Caught, unclear, NotKnown, unclear]);
    assert!(s.why[3].contains("or not when"), "{:?}", s.why);

    // The same as if it were something else, from others or an hour later.
    for (kind, at, from, to) in [
        ("host-scan", T, "192.0.2.62", "192.0.2.10"),
        ("port-scan", T, "192.0.2.10", "192.0.2.62"),
        ("port-scan", T, "192.0.2.65", "192.0.2.10"),
        ("port-scan", T + 3600, "192.0.2.62", "192.0.2.10"),
        ("port-scan", T - 3600, "192.0.2.62", "192.0.2.10"),
        ("decoy", T, "192.0.2.62", "192.0.2.20"),
        ("login-attempts", T, "192.0.2.64", "192.0.2.10"),
    ] {
        let s = held(&step(kind, at, from, to), &r, None, &[]);
        assert_eq!(s.verdicts[0].1, Verdict::NotKnown, "{kind} {from} {to}");
        assert!(s.why[0].contains("nobody watched"), "{}", s.why[0]);
    }
    // The right kind, but elsewhere, as far as it shows: 20 of 40 computers.
    let s = held(
        &step("host-scan", T, "192.0.2.61", "198.51.100.0/24"),
        &r,
        None,
        &[],
    );
    assert_eq!(s.verdicts[0].1, Verdict::NotKnown);
    assert!(
        s.why[0].contains("takes in more than it shows"),
        "{}",
        s.why[0]
    );
    // It is dated a few minutes after the step.
    let s = held(
        &step("port-scan", T - 200, "192.0.2.62", "192.0.2.10"),
        &r,
        None,
        &[],
    );
    assert_eq!(s.verdicts[0].1, Verdict::NotKnown);
    assert!(s.why[0].contains("shortly after"), "{}", s.why[0]);
}

/// A device that has had this address since then, as in hushwatch's record.
fn device(mac: &str, address: &str, first: i64) -> Device {
    let had = (
        address.parse::<IpAddr>().unwrap(),
        Span::new(first, first + 400 * DAY),
    );
    Device {
        mac: mac.into(),
        first,
        had: vec![had],
    }
}

#[test]
fn devices_are_known_by_their_hardware_address() {
    let mut s = Sim::new(tw_device::Settings::default());
    let router = mac(false, 1);
    let (a, b, c) = (
        (mac(false, 10), "10.20.0.10"),
        (mac(false, 11), "10.20.0.11"),
        (mac(false, 12), "10.20.0.12"),
    );
    let red = (mac(false, 66), "10.20.0.66");
    let usual = |s: &mut Sim, all: &[(tw_event::Mac, &'static str)]| {
        for (m, ip) in all {
            s.dhcp(*m, ip, "x");
            s.conn((*m, ip), (router, "203.0.113.7"), 443, 20);
        }
        s.pass(6 * 3600);
    };
    (0..64).for_each(|_| usual(&mut s, &[a, b, c]));
    let at = s.wall() / SECOND;
    s.dhcp(red.0, red.1, "red");
    s.conn(red, (router, "203.0.113.7"), 443, 20);
    s.pass(1200);
    // The report names no address, only the hardware address.
    let r = reports(&s.found("new_device"));
    assert_eq!(r.len(), 1, "{r:?}");
    let j = step("new-device", at - 5, red.1, "");
    let id = red.0.to_string();
    let red_is = device(&id, red.1, at * SECOND);
    let other = device("00:00:5e:00:53:99", red.1, at * SECOND);
    let h = held(&j, &r, None, std::slice::from_ref(&red_is));
    assert_eq!(h.verdicts[0].1, Verdict::Caught, "{:?}", h.why);
    // Written in the journal, it needs no record.
    let own = j.clone() + &format!("mac = {}\n", id.to_uppercase());
    assert_eq!(held(&own, &r, None, &[]).verdicts[0].1, Verdict::Caught);
    // The address was that of another device, of two, or nobody knows.
    let late = device(&id, red.1, (at + 3600) * SECOND);
    for d in [
        vec![other.clone()],
        vec![red_is.clone(), other.clone()],
        vec![late],
        vec![],
    ] {
        let h = held(&j, &r, None, &d);
        assert_eq!(h.verdicts[0].1, Verdict::NotKnown, "{d:?}");
        assert!(h.rules[0].is_empty());
    }

    (0..70).for_each(|_| usual(&mut s, &[a, b, c, red]));
    // Learned by now: a contact, and two hours later another one in the same report.
    let t1 = s.wall() / SECOND;
    s.conn(red, b, 445, 20);
    s.pass(7200);
    let t2 = s.wall() / SECOND;
    s.conn(red, c, 445, 20);
    s.pass(1200);
    let r = reports(&s.found("new_contact"));
    assert_eq!((r.len(), r[0].seen.len()), (1, 2), "{r:?}");
    let caught = |at: i64, to: &str| {
        let h = held(&step("new-connection", at - 5, red.1, to), &r, None, &[]);
        h.verdicts[0].1 == Verdict::Caught
    };
    assert!(caught(t1, b.1) && caught(t2, c.1));
    // At that time it was the other target.
    assert!(!caught(t2, b.1) && !caught(t1, c.1));

    // It says who answered, and not who asked.
    let r = reports(&s.found("new_service"));
    assert!(!r.is_empty());
    for more in ["", "expect = new_service\n"] {
        let j = step("new-connection", t1 - 5, red.1, b.1) + more;
        let h = held(&j, &r, None, &[]);
        assert_eq!(h.verdicts[0].1, Verdict::NotKnown, "{:?}", h.why);
    }
    // Nor did the one that answered connect to anybody.
    let of = [device(&b.0.to_string(), b.1, at * SECOND)];
    let h = held(&step("new-connection", t1 - 5, b.1, ""), &r, None, &of);
    assert_ne!(h.verdicts[0].1, Verdict::Caught);
}

#[test]
fn what_is_told_once_covers_what_follows() {
    let mut s = Sim::new(tw_device::Settings::default());
    let router = mac(false, 1);
    let (a, b, c) = (
        (mac(false, 10), "10.20.0.10"),
        (mac(false, 11), "10.20.0.11"),
        (mac(false, 12), "10.20.0.12"),
    );
    let usual = |s: &mut Sim| {
        for (m, ip) in [a, b, c] {
            s.dhcp(m, ip, "x");
            s.conn((m, ip), (router, "203.0.113.7"), 443, 20);
        }
        s.conn(c, b, 445, 20);
        s.pass(6 * 3600);
    };
    (0..60).for_each(|_| usual(&mut s));
    let at = s.wall() / SECOND;
    s.conn(a, b, 445, 20);
    (0..4).for_each(|_| usual(&mut s));
    let r = reports(&s.found("new_contact"));
    assert_eq!(r.len(), 1, "{r:?}");

    let j = step("new-connection", at - 10, a.1, b.1);
    let h = held(&j, &r, None, &[]);
    assert_eq!(h.verdicts[0].1, Verdict::Caught, "{:?} {r:?}", h.why);
    let later = step("new-connection", at + 5 * 86_400, a.1, b.1);
    let h = held(&later, &r, None, &[]);
    assert_eq!(h.verdicts[0].1, Verdict::CoveredByEarlier);
    // Another target was never told.
    let later = step("new-connection", at + 5 * 86_400, a.1, c.1);
    let h = held(&later, &r, None, &[]);
    assert_eq!(h.verdicts[0].1, Verdict::NotKnown);

    // Known for less than two weeks, and for longer.
    for (days, v) in [(3, Verdict::StillLearning), (20, Verdict::NotKnown)] {
        let first = (at - days * 86_400) * SECOND;
        let of = [device(&a.0.to_string(), a.1, first)];
        let h = held(&step("new-connection", at, a.1, c.1), &[], None, &of);
        assert_eq!(h.verdicts[0].1, v, "{:?}", h.why);
        let h = held(&step("new-device", at, a.1, c.1), &[], None, &of);
        assert_eq!(h.verdicts[0].1, Verdict::NotKnown);
        assert!(h.why[0].contains("known already"), "{:?}", h.why);
    }
}

#[test]
fn slow_parts_are_learning_or_off_and_never_miss() {
    let off = Learning {
        off: true,
        ..Learning::default()
    };
    let learning = Learning {
        learning: 1,
        ..Learning::default()
    };
    let ready = Learning {
        ready: 1,
        ..Learning::default()
    };
    for (l, v, why) in [
        (off, Verdict::NotKnown, "switched off"),
        (learning, Verdict::StillLearning, "days of learning"),
        (ready, Verdict::NotKnown, ""),
    ] {
        let s = Status {
            rhythms: l,
            uploads: l,
            messages: l,
            devices: l,
            ..Status::default()
        };
        for kind in ["regular-contact", "slow-upload", "log-message"] {
            let h = held(
                &step(kind, T, "192.0.2.66", "203.0.113.1"),
                &[],
                Some(&s),
                &[],
            );
            assert_eq!(h.verdicts[0].1, v, "{kind}");
            assert!(h.why[0].contains(why), "{}", h.why[0]);
        }
    }
}
