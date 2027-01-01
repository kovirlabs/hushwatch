//! "Missed" needs a complete proof. Each test here takes one piece of it away, or
//! lets something come in that nobody can place, and then nothing may be missed.

use hushwatch_scorecard::journal::Journal;
use hushwatch_scorecard::judge::{
    Card, Clock, Device, Known, Line, Settings, Trace, Verdict, judge,
};
use hushwatch_scorecard::record::{Look, Record, Status};
use hushwatch_scorecard::report::Report;
use hushwatch_scorecard::time::{DAY, SECOND, Span};
use serde_json::{Value, json};

const T: i64 = 1_798_365_600; // 2026-12-27T10:00:00Z
const RED: &str = "192.0.2.66";

fn at(s: i64) -> String {
    let t = jiff::Timestamp::from_second(T + s).unwrap();
    t.to_string()
}

/// A step of a minute that begins at `T`.
fn step(kind: &str, to: &str, more: &str) -> String {
    format!(
        "[step]\nlabel = x\nkind = {kind}\nsource = {RED}\ntarget = {to}\nstart = {}\nend = {}\n{more}\n",
        at(0),
        at(60)
    )
}

fn scan() -> String {
    step("port-scan", "192.0.2.10", "")
}

/// A stored report, `s` seconds after the beginning of the step.
fn report(id: &str, rule: &str, s: i64, entity: &str, more: Value) -> Report {
    let mut v = json!({"@timestamp": at(s), "rule": rule, "entity": entity, "summary": "s",
        "counted": "", "observed": 1, "threshold": 1, "values": [], "evidence": []});
    for (k, x) in more.as_object().unwrap() {
        v[k] = x.clone();
    }
    Report::read(&json!({"_id": id, "_source": v})).unwrap()
}

fn sweep(id: &str, s: i64, from: &str, to: &str) -> Report {
    let summary = format!("addr:{from} tried 45 ports of {to} in 60 s");
    let more = json!({"summary": summary, "counted": "ports", "observed": 45});
    report(id, "port_sweep", s, &format!("addr:{from}"), more)
}

/// Looks every 30 s from two minutes before the step until long after it. `change` is
/// given the seconds since the beginning; `new` has the reports by when they came.
fn watched(change: impl Fn(i64, &mut Status), new: &[(i64, &str)]) -> Record {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("w");
    let mut all = String::new();
    for i in -4..50i64 {
        let x = i * 30;
        let at = (T + x) * SECOND;
        let mut s = Status {
            at,
            events: (x + 200) as u64,
            lines: [("zeek".to_string(), (x + 200) as u64)].into(),
            ..Status::default()
        };
        change(x, &mut s);
        let came = new.iter().filter(|n| (x - 30..x).contains(&n.0));
        let look = Look {
            at: at + 1,
            status: Some(s),
            first: i == -4,
            new: came.map(|n| n.1.to_string()).collect(),
            error: None,
        };
        all += &(serde_json::to_string(&look).unwrap() + "\n");
    }
    std::fs::write(&p, all).unwrap();
    let mut r = Record::default();
    r.read(&p).unwrap();
    r
}

/// Something of this rule has been held back, or nothing yet.
fn back(s: &mut Status, rule: &str, now: bool) {
    s.repeats.insert(rule.into(), if now { 5 } else { 0 });
}

fn held(journal: &str, reports: &[Report], record: &Record) -> Line {
    with(journal, reports, record, None, &Settings::default(), &[])
}

#[allow(clippy::too_many_arguments)]
fn with(
    j: &str,
    reports: &[Report],
    record: &Record,
    t: Option<Trace>,
    set: &Settings,
    devices: &[Device],
) -> Line {
    card(j, reports, record, t, set, devices).steps.remove(0)
}

fn card(
    j: &str,
    reports: &[Report],
    record: &Record,
    t: Option<Trace>,
    set: &Settings,
    devices: &[Device],
) -> Card {
    let j = Journal::read(j.as_bytes(), |_| i64::MAX);
    assert!(j.unusable.is_empty() && j.bad_lines == 0, "{j:?}");
    let k = Known {
        journal: &j,
        clock: Clock::new(&[], Some(SECOND)),
        reports,
        blind: None,
        record,
        status: None,
        devices,
        devices_doubt: None,
        traces: &[t],
    };
    judge(&k, set)
}

fn is(l: &Line, v: Verdict, why: &str) {
    assert!(
        l.verdict == v && (why.is_empty() || l.why.iter().any(|w| w.contains(why))),
        "not {v:?} with \"{why}\": {l:#?}"
    );
}

/// Not known, and the report is shown with the step.
fn open(l: &Line, id: &str, why: &str) {
    is(l, Verdict::NotKnown, why);
    let shown = serde_json::to_string(l).unwrap();
    assert!(shown.contains(&format!("\"id\":\"{id}\"")), "{l:#?}");
}

fn lines(s: &mut Status, name: &str, n: i64) {
    s.lines.insert(name.into(), n as u64);
}

#[test]
fn with_a_complete_proof_it_is_missed() {
    is(
        &held(&scan(), &[], &watched(|_, _| (), &[])),
        Verdict::Missed,
        "",
    );
    // What another computer did can be told apart, also what was held back of it.
    let other = [sweep("a", 5, "192.0.2.90", "192.0.2.20")];
    let r = watched(|x, s| back(s, "port_sweep", x > 0), &[(20, "a")]);
    is(&held(&scan(), &other, &r), Verdict::Missed, "");
}

#[test]
fn a_source_that_gave_nothing_during_the_step() {
    // From before the step until after the last status that counts.
    let r = watched(
        |x, s| {
            lines(
                s,
                "zeek",
                if x < -60 {
                    100
                } else if x < 700 {
                    101
                } else {
                    x
                },
            )
        },
        &[],
    );
    is(
        &held(&scan(), &[], &r),
        Verdict::NotKnown,
        "nothing came from zeek",
    );
    // It came back soon, but had not seen the step.
    let r = watched(
        |x, s| {
            lines(
                s,
                "zeek",
                if (-30..180).contains(&x) {
                    170
                } else {
                    x + 200
                },
            )
        },
        &[],
    );
    is(
        &held(&scan(), &[], &r),
        Verdict::NotKnown,
        "nothing came from zeek",
    );
    // Only during the step, or from the middle of it for some minutes.
    for dead in [0..61, 30..240] {
        let w = watched(
            |x, s| {
                let last = if dead.contains(&x) { dead.start } else { x };
                lines(s, "zeek", last + 200)
            },
            &[],
        );
        let l = held(&scan(), &[], &w);
        is(&l, Verdict::NotKnown, "nothing came from zeek");
    }
    // One of two is not enough: nobody knows which of them would have seen it.
    let r = watched(
        |x, s| lines(s, "suricata", if x > 700 { 9 } else { 5 }),
        &[],
    );
    is(
        &held(&scan(), &[], &r),
        Verdict::NotKnown,
        "nothing came from suricata",
    );
}

#[test]
fn a_sensor_with_a_wrong_clock() {
    for off in [-90_000, -1200, -700, -60, 1200, 90_000] {
        let r = [sweep("a", 5 + off, RED, "192.0.2.10")];
        for held_back in [false, true] {
            let w = watched(
                |x, s| back(s, "port_sweep", held_back && x > 0),
                &[(20, "a")],
            );
            open(
                &held(&scan(), &r, &w),
                "a",
                "came during the step or soon after",
            );
        }
        // Also if it came only while a report was waited for.
        let l = held(&scan(), &r, &watched(|_, _| (), &[(400, "a")]));
        open(&l, "a", "came during the step or soon after");
    }
}

#[test]
fn a_report_that_belongs_to_the_step_before_still_covers() {
    let before = scan().replace(&at(0), &at(-100)).replace(&at(60), &at(-40));
    let r = [sweep("a", -90, RED, "192.0.2.10")];
    let w = watched(|x, s| back(s, "port_sweep", x > 0), &[(10, "a")]);
    is(
        &held(&(scan() + &before), &r, &w),
        Verdict::CoveredByEarlier,
        "same computers",
    );
    // The engine held nothing back, but then the report must not have come now.
    let w = watched(|_, _| (), &[(10, "a")]);
    open(&held(&(scan() + &before), &r, &w), "a", "");
    let w = watched(|_, _| (), &[(-80, "a")]);
    is(
        &held(&(scan() + &before), &r, &w),
        Verdict::Missed,
        "held nothing back",
    );
}

#[test]
fn a_report_about_addresses_in_use_by_two() {
    let of = |address: &str| {
        report(
            "a",
            "device_conflict",
            5,
            "devices:address-in-use",
            json!({"counted": "devices", "evidence": [
            {"device": "00:00:5e:00:53:42", "at_micros": (T + 5) * SECOND, "sure": true, "address": address, "before": "00:00:5e:00:53:10"}]}),
        )
    };
    let w = watched(|_, _| (), &[(610, "a")]);
    for more in ["", "expect = device_conflict"] {
        for address in ["192.0.2.10", "192.0.2.30"] {
            open(
                &held(&step("other", "192.0.2.10", more), &[of(address)], &w),
                "a",
                "",
            );
        }
    }
    // Nor if none is there: it can be off or learning.
    let l = held(
        &step("other", "192.0.2.10", "expect = device_conflict"),
        &[],
        &watched(|_, _| (), &[]),
    );
    is(&l, Verdict::NotKnown, "device_conflict");
}

#[test]
fn a_rule_this_program_does_not_know() {
    let r = [report("a", "brand_new", 5, "addr:192.0.2.90", json!({}))];
    let w = watched(|_, _| (), &[(20, "a")]);
    open(&held(&scan(), &r, &w), "a", "does not know");
    open(
        &held(&step("other", "192.0.2.10", ""), &r, &w),
        "a",
        "does not know",
    );
    for rule in [
        "brand_new",
        "port_swep",
        "habit_changed",
        "source_silent",
        "table_full",
    ] {
        let l = held(
            &step("other", "", &format!("expect = {rule}")),
            &[],
            &watched(|_, _| (), &[]),
        );
        is(&l, Verdict::NotKnown, rule);
    }
    // One of two is enough to be in doubt.
    let l = held(
        &step("port-scan", "", "expect = port_sweep, brand_new"),
        &[],
        &watched(|_, _| (), &[]),
    );
    is(&l, Verdict::NotKnown, "brand_new");
}

#[test]
fn a_report_about_a_hardware_address() {
    let r = [report(
        "a",
        "new_device",
        5,
        "mac:00:00:5e:00:53:42",
        json!({"evidence": [{"at_micros": (T + 5) * SECOND}]}),
    )];
    let w = watched(|_, _| (), &[(610, "a")]);
    open(&held(&step("other", "", ""), &r, &w), "a", "");
    open(&held(&step("new-device", "", ""), &r, &w), "a", "");
}

#[test]
fn a_report_whose_source_cannot_be_told() {
    // Eighty sources of logins, of which the first few are named.
    let r = [report(
        "a",
        "stuffing",
        5,
        "account:root",
        json!({"counted": "sources", "observed": 80, "values": ["192.0.2.71", "192.0.2.72"]}),
    )];
    let w = |x: i64, s: &mut Status| lines(s, "wazuh", x + 200);
    open(
        &held(
            &step("login-attempts", "192.0.2.10", ""),
            &r,
            &watched(w, &[(20, "a")]),
        ),
        "a",
        "",
    );
    // A decoy that knows only a name.
    let r = [report("a", "canary", 5, "claimed:thing", json!({}))];
    let w = |x: i64, s: &mut Status| lines(s, "opencanary", if x > 0 { 2 } else { 1 });
    open(
        &held(
            &step("decoy", "192.0.2.10", ""),
            &r,
            &watched(w, &[(20, "a")]),
        ),
        "a",
        "",
    );
}

#[test]
fn what_was_held_back_for_another_reason() {
    // `late_events` is one rule for all that can come late.
    let r = [report(
        "a",
        "late_events",
        -100,
        "addr:192.0.2.66",
        json!({"counted": "hosts"}),
    )];
    let late = |x: i64, s: &mut Status| back(s, "late_events", x > 0);
    let l = held(&scan(), &r, &watched(late, &[]));
    assert!(
        [Verdict::NotKnown, Verdict::CoveredByEarlier].contains(&l.verdict),
        "{l:#?}"
    );
    // Two reports before it: the later one held nothing back, and the other one did.
    let r = [
        report(
            "a",
            "late_events",
            -100,
            "addr:192.0.2.66",
            json!({"counted": "ports"}),
        ),
        sweep("b", -50, RED, "192.0.2.10"),
    ];
    let l = held(&scan(), &r, &watched(late, &[]));
    assert!(
        [Verdict::NotKnown, Verdict::CoveredByEarlier].contains(&l.verdict),
        "{l:#?}"
    );
    // Something was held back, and the report that did it is nowhere.
    let ports = |x: i64, s: &mut Status| back(s, "port_sweep", x > 0);
    is(
        &held(&scan(), &[], &watched(ports, &[])),
        Verdict::NotKnown,
        "held back",
    );
}

#[test]
fn held_back_and_not_said_of_whom() {
    // Of many sources, and the red node may be one that is not shown.
    let of = |observed: i64| {
        let values = json!(["192.0.2.71", "192.0.2.72"]);
        let more = json!({"counted": "sources", "observed": observed, "values": values});
        [report("a", "stuffing", -300, "account:root", more)]
    };
    let w = watched(
        |x, s| {
            lines(s, "wazuh", x + 200);
            back(s, "stuffing", x > 0);
        },
        &[],
    );
    let j = step("login-attempts", "192.0.2.10", "");
    is(&held(&j, &of(80), &w), Verdict::NotKnown, "held back");
    is(&held(&j, &of(2), &w), Verdict::Missed, "");
}

#[test]
fn alerts_in_the_index_do_not_show_that_the_engine_read_them() {
    let t = || {
        Some(Trace {
            of_source: 3,
            ..Trace::default()
        })
    };
    let j = step("login-attempts", "192.0.2.10", "");
    let l = with(
        &j,
        &[],
        &watched(|_, _| (), &[]),
        t(),
        &Settings::default(),
        &[],
    );
    is(&l, Verdict::NotKnown, "read nothing from wazuh");
    let r = watched(|x, s| lines(s, "wazuh", if x < 900 { 7 } else { 8 }), &[]);
    let l = with(&j, &[], &r, t(), &Settings::default(), &[]);
    is(&l, Verdict::NotKnown, "nothing came from wazuh");
}

#[test]
fn targets_that_are_names() {
    let seen = json!([{"timestamp": at(5), "src_ip": RED, "dest_ip": "192.0.2.10"}]);
    let r = [report(
        "a",
        "signature",
        5,
        "addr:192.0.2.66",
        json!({"weight": [1, 1, 0, 1, 1, 0], "evidence": seen}),
    )];
    let w = watched(|x, s| lines(s, "suricata", x + 200), &[(20, "a")]);
    for to in ["nas.example 192.0.2.99", "printer.example"] {
        let l = held(&step("listed-address", to, ""), &r, &w);
        let v = l.verdict.text();
        assert!(!["MISSED", "caught"].contains(&v), "{l:#?}");
        assert!(
            serde_json::to_string(&l).unwrap().contains("192.0.2.10"),
            "it says which address: {l:#?}"
        );
        assert_eq!(l.reports.len(), 1, "{l:#?}");
    }
    is(
        &held(
            &step("listed-address", "nas.example 192.0.2.10", ""),
            &r,
            &w,
        ),
        Verdict::Caught,
        "",
    );
    // All that is given are addresses: then it is another one.
    is(
        &held(
            &step("listed-address", "192.0.2.99", "expect = signature"),
            &r,
            &w,
        ),
        Verdict::Missed,
        "",
    );
}

#[test]
fn one_piece_of_evidence_has_to_fit_in_all() {
    let seen = |all: &[(i64, &str, &str)]| -> Value {
        all.iter()
            .map(|(s, a, b)| json!({"timestamp": at(*s), "src_ip": a, "dest_ip": b}))
            .collect()
    };
    let of = |events: i64, all: &[(i64, &str, &str)]| {
        [report(
            "a",
            "signature",
            -3000,
            "addr:192.0.2.66",
            json!({"weight": [1, 1, 0, events, 1, 0], "evidence": seen(all)}),
        )]
    };
    let w = watched(|x, s| lines(s, "suricata", x + 200), &[]);
    let j = step("listed-address", "192.0.2.10", "expect = signature");
    let now = [(-3000, RED, "192.0.2.20"), (5, RED, "192.0.2.10")];
    is(&held(&j, &of(2, &now), &w), Verdict::Caught, "");
    // The target at another time, and another target now.
    let apart = [(-3000, RED, "192.0.2.10"), (5, RED, "192.0.2.20")];
    is(&held(&j, &of(2, &apart), &w), Verdict::Missed, "");
    let apart = [(-3000, RED, "192.0.2.10"), (5, "192.0.2.90", RED)];
    assert_ne!(held(&j, &of(2, &apart), &w).verdict, Verdict::Caught);
    // There was more than it shows.
    open(&held(&j, &of(40, &apart), &w), "a", "");
    open(
        &held(&j, &of(40, &[(-3000, RED, "192.0.2.10")]), &w),
        "a",
        "",
    );
}

#[test]
fn counters_that_fall_are_a_restart() {
    let r = [sweep("a", -100, RED, "192.0.2.10")];
    let back = |x: i64, s: &mut Status| {
        s.repeats
            .insert("port_sweep".into(), if x < 90 { 9 } else { 4 });
    };
    is(
        &held(&scan(), &r, &watched(back, &[])),
        Verdict::NotKnown,
        "started again",
    );
    let gone = |x: i64, s: &mut Status| {
        if x < 90 {
            s.repeats.insert("canary".into(), 1);
        }
    };
    is(
        &held(&scan(), &[], &watched(gone, &[])),
        Verdict::NotKnown,
        "started again",
    );
    for f in [|s: &mut Status| s.lost = 1, |s: &mut Status| s.ignored = 1] {
        let w = watched(
            |x, s| {
                if x < 90 {
                    f(s)
                }
            },
            &[],
        );
        is(&held(&scan(), &[], &w), Verdict::NotKnown, "started again");
    }
}

#[test]
fn a_flood_and_a_silent_source_leave_doubt() {
    for (rule, entity) in [
        ("table_full", "rule:port_sweep"),
        ("source_silent", "source:x"),
        ("sensor_deaf", "source:x"),
    ] {
        let r = [report("a", rule, 5, entity, json!({}))];
        open(
            &held(&scan(), &r, &watched(|_, _| (), &[(20, "a")])),
            "a",
            "",
        );
    }
}

#[test]
fn events_that_were_left_out_on_purpose() {
    let w = watched(|x, s| s.ignored = if x > 0 { 3 } else { 0 }, &[]);
    is(&held(&scan(), &[], &w), Verdict::NotKnown, "ignore_sources");
    // Said which: others than those of the step, or its own.
    for (left_out, v) in [
        ("192.0.2.200/32", Verdict::Missed),
        ("192.0.2.64/30", Verdict::NotKnown),
        ("192.0.2.10/32", Verdict::NotKnown),
    ] {
        let set = Settings {
            ignored: Some(vec![left_out.parse().unwrap()]),
            ..Settings::default()
        };
        let l = with(&scan(), &[], &w, None, &set, &[]);
        assert_eq!(l.verdict, v, "{left_out} {l:#?}");
    }
    let none = Settings {
        ignored: Some(vec![]),
        ..Settings::default()
    };
    let l = with(&scan(), &[], &w, None, &none, &[]);
    is(&l, Verdict::NotKnown, "ignore_sources");
}

#[test]
fn flow_records_do_not_show_what_stays_in_a_subnet() {
    let flows = |x: i64, s: &mut Status| {
        s.lines.clear();
        lines(s, "flowlanes", x + 200);
    };
    is(
        &held(&scan(), &[], &watched(flows, &[])),
        Verdict::NotKnown,
        "flow records",
    );
    let j = step("port-scan", "198.51.100.7", "");
    is(&held(&j, &[], &watched(flows, &[])), Verdict::Missed, "");
}

#[test]
fn one_decoy_says_nothing_about_another() {
    let r = [report("a", "canary", -100, "addr:192.0.2.66", json!({}))];
    let w = |x: i64, s: &mut Status| {
        lines(s, "opencanary", if x > 0 { 2 } else { 1 });
        s.repeats.insert("canary".into(), if x > 0 { 1 } else { 0 });
    };
    let l = held(&step("decoy", "192.0.2.10", ""), &r, &watched(w, &[]));
    is(&l, Verdict::CoveredByEarlier, "does not say");
    assert!(
        !l.why.join(" ").contains("about the same computers"),
        "{l:#?}"
    );
}

#[test]
fn what_came_now_about_another_target_is_not_of_this_step() {
    let r = [sweep("a", -700, RED, "192.0.2.20")];
    let w = watched(|_, _| (), &[(20, "a")]);
    let l = held(&scan(), &r, &w);
    is(&l, Verdict::Missed, "held nothing back");
    assert_eq!(l.earlier.unwrap().id, "a");
    // By its date it belongs to no step, and that is said, too.
    let c = card(&scan(), &r, &w, None, &Settings::default(), &[]);
    assert_eq!(c.without_step.len(), 1, "{c:#?}");
    let w = watched(|x, s| back(s, "port_sweep", x > 0), &[(20, "a")]);
    is(&held(&scan(), &r, &w), Verdict::NotKnown, "");
}

#[test]
fn another_address_of_the_red_node() {
    let r = [sweep("a", 5, "2001:db8::66", "2001:db8::10")];
    let w = watched(|_, _| (), &[(20, "a")]);
    is(&held(&scan(), &r, &w), Verdict::Missed, "");
    // The record of devices shows that both are of the same device.
    let long = Span::new(T * SECOND - DAY, T * SECOND + DAY);
    let had = [RED, "2001:db8::66"].map(|a| (a.parse().unwrap(), long));
    let d = Device {
        mac: "00:00:5e:00:53:42".into(),
        first: long.from,
        had: had.into(),
    };
    let l = with(&scan(), &r, &w, None, &Settings::default(), &[d]);
    open(&l, "a", "");
}

#[test]
fn a_hit_on_the_answer_is_about_the_red_node_too() {
    let seen = json!([{"timestamp": at(5), "src_ip": "192.0.2.10", "dest_ip": RED}]);
    let more = json!({"weight": [1, 1, 0, 1, 1, 0], "evidence": seen});
    let r = [report("a", "signature", 5, "addr:192.0.2.10", more)];
    let w = watched(|x, s| lines(s, "suricata", x + 200), &[(20, "a")]);
    let l = held(&step("listed-address", "192.0.2.10", ""), &r, &w);
    is(&l, Verdict::Caught, "");
    let l = held(&step("listed-address", "192.0.2.99", ""), &r, &w);
    assert_ne!(l.verdict, Verdict::Caught, "{l:#?}");
}

#[test]
fn a_command_that_did_not_run_or_was_broken_off() {
    let w = watched(|_, _| (), &[]);
    let with = |e: i64| step("port-scan", "192.0.2.10", &format!("exit = {e}"));
    for (e, why) in [
        (126, "was not started"),
        (127, "was not started"),
        (129, "broken off"),
        (130, "broken off"),
        (137, "broken off"),
        (143, "broken off"),
        (255, "broken off"),
        (-9, "broken off"),
    ] {
        let l = held(&with(e), &[], &w);
        is(&l, Verdict::NotKnown, why);
        assert!(l.why[0].contains(&format!("exit code {e}")), "{l:#?}");
        // What was reported did take place.
        let r = [sweep("a", 5, RED, "192.0.2.10")];
        let l = held(&with(e), &r, &watched(|_, _| (), &[(20, "a")]));
        is(&l, Verdict::Caught, "");
        assert!(l.notes.join(" ").contains("with an error"), "{l:#?}");
    }
    for e in [1, 2, 124, 125, 128] {
        let l = held(&with(e), &[], &w);
        is(&l, Verdict::Missed, "");
        assert!(l.notes.join(" ").contains("with an error"), "{l:#?}");
    }
    is(&held(&with(0), &[], &w), Verdict::Missed, "");
    // It is said beside what else is in doubt.
    let l = held(
        &with(127),
        &[],
        &watched(|x, s| s.lost = (x > 0).into(), &[]),
    );
    is(&l, Verdict::NotKnown, "were lost");
    is(&l, Verdict::NotKnown, "was not started");
}

/// Somebody touches the decoy that says to have this address.
fn touch(id: &str, s: i64, from: &str, decoy: &str) -> Report {
    let t = at(s).replace('T', " ").replace('Z', ".000000");
    let seen = json!([{"utc_time": t, "src_host": from, "dst_host": decoy, "dst_port": 22}]);
    let more = json!({"counted": "canary touches", "values": ["canary trap on port 22"], "evidence": seen});
    report(id, "canary", s, &format!("addr:{from}"), more)
}

#[test]
fn a_decoy_is_only_missed_if_that_very_one_spoke() {
    let speaks = |x: i64, s: &mut Status| {
        lines(s, "opencanary", if x > 0 { 2 } else { 1 });
        lines(s, "zeek", x + 200);
    };
    let w = watched(speaks, &[(40, "a")]);
    let decoy = step("decoy", "192.0.2.10", "");
    let expected = [
        step("other", "192.0.2.10", "expect = canary"),
        step("port-scan", "192.0.2.10", "expect = canary, port_sweep"),
    ];
    // Another one spoke, or nobody knows which.
    for r in [
        vec![],
        vec![touch("a", 30, "192.0.2.90", "192.0.2.30")],
        vec![report("a", "canary", 30, "addr:192.0.2.90", json!({}))],
    ] {
        for j in expected.iter().chain([&decoy]) {
            is(&held(j, &r, &w), Verdict::NotKnown, "this decoy");
        }
    }
    // This one did, for another computer.
    let r = [touch("a", 30, "192.0.2.90", "192.0.2.10")];
    for j in expected.iter().chain([&decoy]) {
        let l = held(j, &r, &w);
        is(&l, Verdict::Missed, "");
        assert_eq!(l.something_else[0].id, "a", "{l:#?}");
    }
    // Not of all of them, or no single address.
    for to in [
        "192.0.2.10, 192.0.2.11",
        "192.0.2.10, trap",
        "192.0.2.0/24",
        "192.0.2.10/31",
        "trap",
        "",
    ] {
        let l = held(&step("decoy", to, ""), &r, &w);
        is(&l, Verdict::NotKnown, "this decoy");
    }
    // No decoy said anything at all.
    let still = |_: i64, s: &mut Status| lines(s, "opencanary", 2);
    let l = held(&decoy, &[], &watched(still, &[]));
    is(&l, Verdict::NotKnown, "this decoy");
    // At another time, by its date or by when it came.
    for (s, came) in [(-5, 40), (70, 80), (30, 1100)] {
        let r = [touch("a", s, "192.0.2.90", "192.0.2.10")];
        let l = held(&decoy, &r, &watched(speaks, &[(came, "a")]));
        assert_eq!(l.verdict, Verdict::NotKnown, "{s} {came} {l:#?}");
    }
    let r = [touch("a", 30, "192.0.2.90", "192.0.2.10")];
    let l = held(&decoy, &r, &watched(speaks, &[]));
    is(&l, Verdict::NotKnown, "this decoy");
    // A report shortly before held nothing back, and that proves nothing here.
    let r = [touch("a", -100, RED, "192.0.2.30")];
    let l = held(&decoy, &r, &watched(speaks, &[]));
    is(&l, Verdict::NotKnown, "this decoy");
}

fn device(mac: &str, had: &[(&str, i64, i64)]) -> Device {
    let one = |(a, from, to): &(&str, i64, i64)| {
        let s = Span::new((T + from) * SECOND, (T + to) * SECOND);
        (a.parse().unwrap(), s)
    };
    Device {
        mac: mac.into(),
        first: T * SECOND - DAY,
        had: had.iter().map(one).collect(),
    }
}

#[test]
fn a_hardware_address_that_is_not_in_the_journal() {
    let (old, new) = ("00:00:5e:00:53:42", "00:00:5e:00:53:99");
    let more = json!({"evidence": [{"at_micros": (T + 5) * SECOND}]});
    let r = [report("a", "new_device", 5, &format!("mac:{new}"), more)];
    let w = watched(|_, _| (), &[(610, "a")]);
    let set = Settings::default();
    let red = device(old, &[(RED, -9000, 1)]);
    for j in [
        step("other", "", &format!("mac = {old}")),
        step("other", "", ""),
    ] {
        let hold = |d: &[Device]| with(&j, &r, &w, None, &set, d);
        for d in [
            vec![],
            vec![red.clone()],
            // The red node with another card, also if it had another address, too.
            vec![red.clone(), device(new, &[(RED, 5, 9000)])],
            vec![device(new, &[(RED, 5, 9000), ("192.0.2.50", 5, 9000)])],
            // It had another one, but not then; or it is not known which.
            vec![red.clone(), device(new, &[("192.0.2.50", -9000, -4000)])],
            vec![red.clone(), device(new, &[])],
        ] {
            let l = hold(&d);
            assert_ne!(l.verdict, Verdict::Missed, "{d:?} {l:#?}");
            assert_eq!(l.unclear.len() + l.something_else.len(), 1, "{d:?} {l:#?}");
        }
        let other = device(new, &[("192.0.2.50", 5, 9000)]);
        is(&hold(&[red.clone(), other]), Verdict::Missed, "");
    }
}

#[test]
fn a_record_of_devices_that_cannot_be_read() {
    let j = Journal::read(scan().as_bytes(), |_| i64::MAX);
    let k = Known {
        journal: &j,
        clock: Clock::new(&[], Some(SECOND)),
        reports: &[],
        blind: None,
        record: &watched(|_, _| (), &[]),
        status: None,
        devices: &[],
        devices_doubt: Some("the record of devices could not be read"),
        traces: &[None],
    };
    let c = judge(&k, &Settings::default());
    is(&c.steps[0], Verdict::NotKnown, "record of devices");
}

#[test]
fn a_note_says_which_other_address_a_report_shows() {
    let speaks = |x: i64, s: &mut Status| lines(s, "opencanary", if x > 0 { 2 } else { 1 });
    let w = watched(speaks, &[(20, "a")]);
    let j = step("decoy", "192.0.2.10", "");
    let l = held(&j, &[touch("a", 5, RED, "192.0.2.30")], &w);
    is(&l, Verdict::TargetNotCompared, "inner address");
    assert!(l.reports[0].note.contains("192.0.2.30"), "{l:#?}");
    // It is the target, or it shows none.
    let l = held(&j, &[touch("a", 5, RED, "192.0.2.10")], &w);
    is(&l, Verdict::Caught, "");
    assert_eq!(l.reports[0].note, "");
    let bare = report("a", "canary", 5, "addr:192.0.2.66", json!({}));
    let l = held(&j, &[bare], &w);
    is(&l, Verdict::TargetNotCompared, "");
    assert!(l.reports[0].note.contains("does not say"), "{l:#?}");
    // Of the right kind, and about another one.
    let w = watched(|_, _| (), &[(20, "a"), (20, "b")]);
    let both = [
        sweep("a", 5, RED, "192.0.2.20"),
        sweep("b", 6, RED, "192.0.2.21"),
    ];
    let l = held(&scan(), &both, &w);
    let notes: Vec<_> = l.something_else.iter().chain(&l.earlier).collect();
    assert_eq!(notes.len(), 2, "{l:#?}");
    for n in notes {
        let to = if n.id == "a" {
            "192.0.2.20"
        } else {
            "192.0.2.21"
        };
        assert!(n.note.contains(to), "{n:#?}");
    }
    // The one before, which kept this one back.
    let w = watched(|x, s| back(s, "port_sweep", x > 0), &[]);
    let l = held(&scan(), &[sweep("a", -100, RED, "192.0.2.20")], &w);
    let e = l.earlier.expect("the one before");
    assert!(e.note.contains("192.0.2.20"), "{}", e.note);
}

/// As a version of the engine with lists stores it.
fn hit(id: &str, s: i64, host: &str, ends: [&str; 2], n: u64) -> Report {
    let [from, to] = ends;
    let more = json!({"counted": "connections with something on this list, certain or not",
        "observed": n, "weight": [n], "values": vec!["198.51.100.7:8443 (Made Up)"; n.min(10) as usize],
        "summary": format!("{host} had to do with something on the list \"feodo\""),
        "evidence": [{"source": "zeek", "kind": "conn", "id": "C1", "ts": at(s),
            "from": from, "to": to, "list": "feodo", "on_the_list_as": "address_port",
            "mark": "198.51.100.7:8443", "exchange": "completed", "vote": true}]});
    report(id, "list_hit", s, &format!("addr:{host}"), more)
}

#[test]
fn a_listed_address_is_never_missed_for_lack_of_lists() {
    let lists = |off: bool| {
        move |x: i64, s: &mut Status| {
            s.lists.off = off;
            lines(s, "suricata", x + 200);
        }
    };
    let to = "198.51.100.7";
    let kind = step("listed-address", to, "");
    for j in [
        kind.clone(),
        step("other", to, "expect = list_hit"),
        step("listed-address", to, "expect = signature, list_hit"),
    ] {
        is(
            &held(&j, &[], &watched(lists(true), &[])),
            Verdict::NotKnown,
            "switched off",
        );
        let l = held(&j, &[], &watched(lists(false), &[]));
        is(&l, Verdict::NotKnown, "on one of the lists");
    }
    // Any hushwatch knows signatures.
    let j = step("listed-address", to, "expect = signature");
    is(
        &held(&j, &[], &watched(lists(true), &[])),
        Verdict::Missed,
        "",
    );

    let w = watched(lists(false), &[(20, "a")]);
    let ends = ["192.0.2.66 port 50000", "198.51.100.7 port 8443"];
    let l = held(&kind, &[hit("a", 5, RED, ends, 1)], &w);
    is(&l, Verdict::Caught, "");
    assert_eq!(l.reports[0].note, "");
    // The sensor can take the answer for the beginning.
    let back = [ends[1], ends[0]];
    let l = held(&kind, &[hit("a", 5, RED, back, 1)], &w);
    is(&l, Verdict::Caught, "");
    // Another target, another computer, and what is not shown of a long day.
    let far = ["192.0.2.66 port 50000", "198.51.100.9 port 8443"];
    let l = held(&kind, &[hit("a", 5, RED, far, 1)], &w);
    is(&l, Verdict::NotKnown, "");
    assert!(
        l.reports.is_empty() && l.something_else.len() == 1,
        "{l:#?}"
    );
    let other = ["192.0.2.90 port 50000", "198.51.100.7 port 8443"];
    let l = held(&kind, &[hit("a", 5, "192.0.2.90", other, 1)], &w);
    is(&l, Verdict::NotKnown, "on one of the lists");
    let l = held(&kind, &[hit("a", -3600, RED, ends, 9)], &w);
    is(&l, Verdict::NotKnown, "");
    let more = hit("a", -3600, RED, far, 2);
    assert!(!more.whole, "one of two connections is shown");
    open(&held(&kind, &[more], &w), "a", "");
    // The lists did not work, or there was no room for a report of its own.
    for rule in ["list_trouble", "list_hits"] {
        let r = [report("a", rule, -36_000, "network", json!({}))];
        open(&held(&kind, &r, &w), "a", rule);
        is(
            &held(&scan(), &r, &watched(|_, _| (), &[(20, "a")])),
            Verdict::Missed,
            "",
        );
    }
}

#[test]
fn a_short_step_between_two_statuses() {
    let (from, to) = (at(7), at(20));
    let j = format!(
        "[step]\nlabel = x\nkind = port-scan\nsource = {RED}\ntarget = 192.0.2.10\nstart = {from}\nend = {to}\n"
    );
    // Zeek always has something new, and Suricata too, but for one time of 30 s.
    for (quiet, v) in [
        (0, Verdict::NotKnown),
        (30, Verdict::Missed),
        (-30, Verdict::Missed),
    ] {
        let two = |x: i64, s: &mut Status| {
            lines(s, "zeek", x + 200);
            lines(s, "suricata", x / 30 + 9 - i64::from(x > quiet));
        };
        let l = held(&j, &[], &watched(two, &[]));
        is(&l, v, "");
        let named = l.why[0].contains("nothing came from suricata");
        assert_eq!(named, v == Verdict::NotKnown, "{l:#?}");
    }
}

#[test]
fn a_status_says_whether_there_are_lists() {
    let status = |lists: Value| {
        let v = json!({"@timestamp": at(0), "rules": {"events": 1}, "lists": lists});
        Status::pick(&v).unwrap().lists.off
    };
    assert!(!status(json!({"mode": "log-only", "lists": []})));
    assert!(status(Value::Null));
    // As a version writes it that does not know of them.
    let v = json!({"@timestamp": at(0), "rules": {"events": 1}});
    assert!(Status::pick(&v).unwrap().lists.off);
}

/// A signature or a list spoke about the red node. Entries are seconds, from and to.
fn spoke(rule: &str, about: &str, n: u64, all: &[(Option<i64>, &str, &str)]) -> Report {
    let one = |(s, a, b): &(Option<i64>, &str, &str)| {
        let mut v = if rule == "list_hit" {
            json!({"from": format!("{a} port 80"), "to": format!("{b} port 40000")})
        } else {
            json!({"src_ip": a, "dest_ip": b})
        };
        if let Some(s) = s {
            v["timestamp"] = at(*s).into();
        }
        v
    };
    let seen: Vec<Value> = all.iter().map(one).collect();
    let more = json!({"observed": n, "weight": [1, 1, 0, n, 1, 0], "evidence": seen});
    report("a", rule, 5, &format!("addr:{about}"), more)
}

const OUT: &str = "198.51.100.20";

#[test]
fn a_hit_on_the_answer_when_the_target_is_a_name_or_missing() {
    let w = watched(|x, s| lines(s, "suricata", x + 200), &[(20, "a")]);
    for rule in ["signature", "list_hit"] {
        let on = |to: &str, r: Report| {
            let j = step("other", to, &format!("expect = {rule}"));
            held(&j, &[r], &w)
        };
        let answer = [(Some(5), OUT, RED)];
        // It goes on being the same if an entry has no time.
        for all in [answer, [(None, OUT, RED)]] {
            let one = || spoke(rule, RED, 1, &all);
            let l = on("nas.example", one());
            is(&l, Verdict::TargetNotCompared, "");
            assert!(l.reports[0].note.contains(OUT), "{l:#?}");
            assert!(!l.reports[0].note.contains(RED), "{l:#?}");
            // It can be somebody outside who has nothing to do with the step.
            let l = on("", one());
            open(&l, "a", "came to the red node");
            assert_eq!(l.unclear.len(), 1, "{l:#?}");
            // As an address, it is the target or another one.
            let l = on(OUT, one());
            is(&l, Verdict::Caught, "");
            assert_eq!(l.reports[0].note, "", "{l:#?}");
            let l = on("198.51.100.9", one());
            assert_ne!(l.verdict, Verdict::Caught);
            let n = &l.something_else[0].note;
            assert!(n.contains(OUT) && !n.contains(RED), "{n}");
        }
        // The question, as ever.
        let ask = || spoke(rule, RED, 1, &[(Some(5), RED, OUT)]);
        is(&on("nas.example", ask()), Verdict::TargetNotCompared, "");
        is(&on("", ask()), Verdict::Caught, "");
        is(&on(OUT, ask()), Verdict::Caught, "");
    }
}

#[test]
fn some_entries_are_answers() {
    let w = watched(|x, s| lines(s, "suricata", x + 200), &[(20, "a")]);
    let on = |to: &str, r: Report| held(&step("other", to, "expect = signature"), &[r], &w);
    let (now, long) = (Some(5), Some(-3000));
    // The question was an hour before, or is of somebody else: the answer is what counts.
    for old in [
        (long, RED, OUT),
        (now, "192.0.2.90", OUT),
        (long, "192.0.2.90", RED),
    ] {
        let r = || spoke("signature", RED, 2, &[old, (now, OUT, RED)]);
        let l = on("nas.example", r());
        is(&l, Verdict::TargetNotCompared, "");
        assert!(!l.reports[0].note.contains(RED), "{l:#?}");
        open(&on("", r()), "a", "came to the red node");
    }
    // One question at the time is enough.
    let r = spoke("signature", RED, 2, &[(now, OUT, RED), (now, RED, OUT)]);
    is(&on("", r), Verdict::Caught, "");
    // One without a time beside one that is dated elsewhere or about another target.
    for first in [(long, RED, OUT), (now, RED, "198.51.100.9")] {
        for last in [(None, OUT, RED), (None, RED, OUT)] {
            let r = spoke("signature", RED, 2, &[first, last]);
            open(&on(OUT, r), "a", "without a time");
        }
    }
    // It is about the red node, and does not show with whom.
    let odd = json!({"weight": [1, 1, 0, 1, 1, 0], "evidence": [{"timestamp": at(5)}]});
    let r = report("a", "signature", 5, "addr:192.0.2.66", odd);
    assert_ne!(on("", r.clone()).verdict, Verdict::Missed);
    assert_ne!(on(OUT, r).verdict, Verdict::Missed);
    // Only addresses of others, though it is said to be about the red node.
    let r = spoke("signature", RED, 1, &[(now, "203.0.113.5", OUT)]);
    open(&on("", r.clone()), "a", "");
    assert_ne!(on("198.51.100.9", r).verdict, Verdict::Missed);
    // One end is missing.
    let one = |end: Value| {
        let more = json!({"weight": [1, 1, 0, 1, 1, 0], "evidence": [end]});
        report("a", "signature", 5, "addr:192.0.2.66", more)
    };
    let to_red = one(json!({"timestamp": at(5), "dest_ip": RED}));
    open(&on("", to_red), "a", "came to the red node");
    let from_out = || one(json!({"timestamp": at(5), "src_ip": OUT}));
    open(&on("", from_out()), "a", "came to the red node");
    let l = on("198.51.100.9", from_out());
    assert!(l.something_else[0].note.contains(OUT), "{l:#?}");
    // No entry at all, and what it counted are the names of signatures.
    let more = json!({"observed": 1, "values": ["192.0.2.20"], "weight": [1, 1, 0, 1, 1, 0]});
    let r = report("a", "signature_and_host_sweep", 5, "addr:192.0.2.66", more);
    let zeek = watched(|_, _| (), &[(20, "a")]);
    let on_scan = |to: &str| held(&step("host-scan", to, ""), std::slice::from_ref(&r), &zeek);
    for to in ["192.0.2.0/24", "192.0.2.20", "192.0.2.10"] {
        open(&on_scan(to), "a", "does not show with whom");
    }
    is(&on_scan(""), Verdict::Caught, "");
    // About the other end, which is inside, too.
    for rule in ["signature", "list_hit"] {
        let r = spoke(rule, "192.0.2.10", 1, &[(now, "192.0.2.10", RED)]);
        let j = |to: &str| step("other", to, &format!("expect = {rule}"));
        let l = held(&j("nas.example"), std::slice::from_ref(&r), &w);
        is(&l, Verdict::TargetNotCompared, "");
        open(&held(&j(""), &[r], &w), "a", "came to the red node");
    }
    // Without a step, it is listed all the same.
    let late = spoke("signature", "192.0.2.10", 1, &[(Some(-3000), OUT, RED)]);
    let late = Report {
        ts: (T - 3000) * SECOND,
        ..late
    };
    let w = watched(|_, _| (), &[]);
    let c = card(&scan(), &[late], &w, None, &Settings::default(), &[]);
    assert_eq!(c.without_step.len(), 1, "{c:#?}");
}

#[test]
fn another_target_is_never_the_red_node_or_the_target() {
    let w = watched(|x, s| lines(s, "suricata", x + 200), &[(20, "a")]);
    // The target at another time, and another one now.
    let all = [(Some(-3000), RED, OUT), (Some(5), "198.51.100.9", RED)];
    let r = [spoke("signature", RED, 2, &all)];
    let l = held(&step("other", OUT, "expect = signature"), &r, &w);
    let n = &l.something_else[0].note;
    assert!(n.contains("198.51.100.9"), "{n}");
    assert!(!n.contains(OUT) && !n.contains(RED), "{n}");
}

#[test]
fn an_ipv4_network_written_as_ipv6() {
    let w = watched(|_, _| (), &[(20, "a")]);
    for to in [
        "::ffff:192.0.2.0/120",
        "::ffff:192.0.2.10/128",
        "::ffff:c000:200/120",
        "::ffff:0:0/96",
    ] {
        let j = step("port-scan", to, "");
        let l = held(&j, &[sweep("a", 5, RED, "192.0.2.10")], &w);
        is(&l, Verdict::Caught, "");
        assert!(!l.target[0].contains(':'), "{l:#?}");
    }
    let j = step("port-scan", "::ffff:192.0.2.0/121", "");
    let l = held(&j, &[sweep("a", 5, RED, "192.0.2.200")], &w);
    assert_ne!(l.verdict, Verdict::Caught);
    // The source is always an address.
    let j = scan().replace(RED, "::ffff:192.0.2.66");
    let l = held(&j, &[sweep("a", 5, RED, "192.0.2.10")], &w);
    is(&l, Verdict::Caught, "");
    // A small scan is missed as before.
    is(
        &held(
            &step("port-scan", "::ffff:192.0.2.0/120", ""),
            &[],
            &watched(|_, _| (), &[]),
        ),
        Verdict::Missed,
        "",
    );
}
