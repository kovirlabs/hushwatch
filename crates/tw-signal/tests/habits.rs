//! The gate of S8: what is usual is locked, a slow rise that a moving baseline follows is
//! found against it, and ordinary life mostly is not. All of it is generated.

mod life;

use life::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tw_event::{Event, Source};
use tw_rules::Detection;
use tw_signal::{Book, Feature, Habits, Key, Memory, Settings, Site, Witness, moving};

type Told = Vec<(usize, Detection)>;

const PROVED: &str = "habit_changed";
const LOOSE: &str = "habit_changed_unproved";

/// How many homes; more with `SEEDS=40`.
fn seeds() -> u64 {
    let n = std::env::var("SEEDS").ok().and_then(|s| s.parse().ok());
    n.unwrap_or(5)
}

/// The same where a file is written many times: a disk that is busy takes long.
fn few() -> u64 {
    let more = std::env::var("SEEDS").is_ok();
    if more { seeds() } else { 2 }
}

fn run(home: &mut Home, set: &Habits, days: usize) -> Told {
    let dir = tempfile::tempdir().unwrap();
    play(&memory(dir.path(), set, "UTC"), home, 1..days + 1)
}

/// A home with one device of a kind, at 10.0.0.10.
fn only(kind: &str, seed: u64, days: usize) -> Home {
    let mut h = Home {
        end: days * 24,
        ..Home::default()
    };
    h.hosts.insert(
        host(10),
        device(kind, seed, days, ORDINARY, &vec![false; days]),
    );
    h
}

fn me(h: &mut Home) -> &mut Vec<Hour> {
    h.hosts.get_mut(&host(10)).unwrap()
}

fn proved(t: &Told) -> Vec<&(usize, Detection)> {
    t.iter().filter(|r| r.1.rule == PROVED).collect()
}

fn file(dir: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(dir.join("habits.json")).unwrap()).unwrap()
}

/// The references of a device in the file, for each feature.
fn locked(dir: &Path, i: usize) -> Vec<Value> {
    file(dir)["habits"][i]["locked"].as_array().unwrap().clone()
}

/// What each feature is called in a report.
const NAMES: [&str; 5] = [
    "completed TCP connections: ",
    "data sent to the outside: ",
    "connections begun, answered or not: ",
    "different addresses asked: ",
    "DNS lookups: ",
];

#[test]
fn a_slow_rise_is_found_against_the_locked_reference_and_not_by_a_moving_one() {
    let set = Habits::default();
    for seed in 0..seeds() {
        for kind in ["camera", "server"] {
            let mut h = only(kind, 300 + seed, 180);
            grows(me(&mut h), 14, 1.05, &mut Dice::new(seed));
            let told = run(&mut h, &set, 180);
            let mine = proved(&told);
            let (day, r) = mine.first().expect(kind);
            assert!((45..=180).contains(day), "{kind} on day {day}");
            assert_eq!(r.entity, "addr:10.0.0.10");
            assert!(
                r.summary.contains("hours of 14 days had more"),
                "{}",
                r.summary
            );
            assert!(r.observed >= 60 && r.threshold == 60);
            // It goes on for months, and that is no news each day.
            for name in NAMES {
                let is = |r: &&(usize, Detection)| r.1.summary.contains(name);
                let days: Vec<usize> = told.iter().filter(is).map(|r| r.0).collect();
                assert!(days.len() <= 3, "{kind}: {told:#?}");
                assert!(days.windows(2).all(|d| d[1] >= d[0] + 14), "{days:?}");
            }
            for d in 43..=180 {
                h.end = d * 24 + 2;
                let found = moving(&h, &host(10), START / DAY + d as i64, &set, true);
                assert_eq!(found, Some(false), "{kind} on day {d}");
            }
        }
    }
}

#[test]
fn work_that_moves_to_the_night_is_found_at_the_same_daily_total() {
    let mut found = [0; 3];
    for seed in 0..seeds() {
        for (i, kind) in ["laptop", "phone", "television"].into_iter().enumerate() {
            let mut h = only(kind, 400 + seed, 70);
            let before: u64 = me(&mut h).iter().flatten().map(|n| n[0]).sum();
            moves_to_the_night(me(&mut h), 40);
            let after: u64 = me(&mut h).iter().flatten().map(|n| n[0]).sum();
            assert_eq!(before, after);
            let told = run(&mut h, &Habits::default(), 70);
            let Some((day, r)) = proved(&told).first().copied().cloned() else {
                continue;
            };
            assert!((43..=70).contains(&day), "{kind} on day {day}");
            found[i] += 1;
            // It says when: from eleven at night to noon, but for an odd hour.
            let when = r.summary.split("mostly ").nth(1).unwrap();
            let when = when.split([';', '.']).next().unwrap();
            let (mut all, mut odd) = (0, 0);
            for part in when.split(" and ") {
                let hour = |s: &str| s.split(':').next().unwrap().parse::<u32>().unwrap();
                let (a, b) = part.split_once(" to ").expect(when);
                let end = if hour(b) <= hour(a) {
                    hour(b) + 24
                } else {
                    hour(b)
                };
                all += end - hour(a);
                odd += (hour(a)..end)
                    .filter(|h| (12..23).contains(&(h % 24)))
                    .count();
            }
            assert!(odd <= 1 && all as usize > odd, "{when}");
        }
    }
    println!("work by night, found of {}: {found:?}", seeds());
    // A laptop is off on some days, and does not reach the limit each time.
    assert_eq!(found[1], seeds());
    assert!(found.iter().all(|n| *n * 2 > seeds()), "{found:?}");
}

/// Exactly the same each day, and then at night.
#[test]
fn a_shift_to_the_night_is_told_with_its_hours() {
    let hour = |i: usize| {
        let by_day = (8..16).contains(&(i % 24));
        let by_night = !(6..22).contains(&(i % 24));
        Some(
            [if if i < 40 * 24 { by_day } else { by_night } {
                100
            } else {
                0
            }; 5],
        )
    };
    let mut h = Home::default();
    h.hosts.insert(host(10), (0..70 * 24).map(hour).collect());
    let told = run(&mut h, &Habits::default(), 70);
    let mine = proved(&told);
    assert_eq!(mine.len(), 1, "{told:#?}");
    // 8 hours a day: 60 are reached on the eighth day.
    assert_eq!((mine[0].0, mine[0].1.observed), (48, 64));
    assert!(
        mine[0].1.summary.contains("mostly 22:00 to 6:00"),
        "{}",
        mine[0].1.summary
    );
}

/// At the weekend it does at noon what it only did on working days.
#[test]
fn a_weekend_has_hours_of_its_own() {
    let hour = |i: usize| {
        let (d, h) = (i / 24, i % 24);
        let long = d % 7 < 5 || d >= 40;
        Some([if (h >= 4) == long { 100 } else { 0 }; 5])
    };
    let mut h = Home::default();
    h.hosts.insert(host(10), (0..70 * 24).map(hour).collect());
    let told = run(&mut h, &Habits::default(), 70);
    let mine = proved(&told);
    assert_eq!(mine.len(), 1, "{told:#?}");
    assert!(
        mine[0].1.summary.contains("mostly 4:00 to 0:00"),
        "{}",
        mine[0].1.summary
    );
}

/// Whoever grows from the first day on is in the reference with the first two weeks and
/// with little more, however slowly he goes.
#[test]
fn drift_does_not_get_into_a_finer_reference() {
    let set = Habits::default();
    let mut finer = [0, 0];
    for seed in 0..few() {
        for (i, a_week) in [1.0, 1.01, 1.02, 1.03, 1.05, 1.1, 1.3, 0.95]
            .into_iter()
            .enumerate()
        {
            for kind in ["phone", "camera", "server"] {
                let dir = tempfile::tempdir().unwrap();
                let mut h = only(kind, 500 + seed, 100);
                grows(me(&mut h), 0, a_week, &mut Dice::new(seed));
                let m = memory(dir.path(), &set, "UTC");
                play(&m, &mut h, 1..20);
                let first = locked(dir.path(), 0);
                play(&m, &mut h, 20..101);
                for (l, was) in locked(dir.path(), 0).iter().zip(&first) {
                    assert_eq!(l["first"], was["first"], "the first one stays as it is");
                    let Some(f) = l.get("finer") else { continue };
                    finer[usize::from(i > 0)] += 1;
                    // Nothing can be usual by it that is outside by the first one.
                    let least = if l["feature"] == "uploaded" { 1e5 } else { 5.0 };
                    let (new, old) = (&f["hours"], &l["first"]["hours"]);
                    let new = new.as_array().unwrap();
                    for (at, v) in new.iter().enumerate() {
                        let weekend = at / 24 >= if new.len() == 168 { 5 } else { 1 };
                        let old = &old[usize::from(weekend) * 24 + at % 24];
                        let high = |v: &Value| v[3].as_f64().unwrap();
                        let edge = (high(old) * 1.75).max(least);
                        assert!(high(v) <= edge, "{kind} {a_week}: {v} {old}");
                    }
                }
            }
        }
    }
    println!("finer references without drift and with it: {finer:?}");
    assert!(finer[0] > 0, "none was ever made finer");
}

/// Each step is small against the one before it, and the last is not against the first.
#[test]
fn what_makes_a_reference_finer_has_to_fit_the_first_one() {
    for (last, places) in [(170, 168), (180, 48)] {
        let level = |d: usize| match d {
            0..15 => 100,
            15..71 => 160,
            _ => last,
        };
        let all = (0..95 * 24)
            .map(|i| {
                let n = level(i / 24);
                Some([n, n << 20, n, n, n])
            })
            .collect();
        let mut h = Home {
            hosts: [(host(10), all)].into(),
            ..Home::default()
        };
        let dir = tempfile::tempdir().unwrap();
        let m = memory(dir.path(), &Habits::default(), "UTC");
        assert_eq!(play(&m, &mut h, 1..95), vec![]);
        for l in &locked(dir.path(), 0) {
            assert_eq!(l["first"]["days"], 14);
            let finer = l["finer"]["hours"].as_array().unwrap().len();
            assert_eq!(finer, places, "{last}");
        }
    }
}

/// Whoever changed in one number is not learned from in the others that are as well proved.
#[test]
fn nothing_is_learned_from_somebody_who_changed() {
    let hour = |i: usize| Some([if i < 18 * 24 { 100 } else { 300 }, 1 << 24, 500, 9, 100]);
    let mut h = Home::default();
    h.hosts.insert(host(10), (0..40 * 24).map(hour).collect());
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    let told = play(&m, &mut h, 1..40);
    assert_eq!(told.len(), 1, "{told:#?}");
    assert!(
        (19..29).contains(&told[0].0),
        "before it is time to be finer"
    );
    let finer = locked(dir.path(), 0);
    let finer: Vec<bool> = finer.iter().map(|l| l.get("finer").is_some()).collect();
    // Connections and uploads; then what may be forged, of which nothing is known.
    assert_eq!(finer, [false, false, true, true, true]);
}

#[test]
fn a_finer_reference_rests_on_more_days() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = only("camera", 11, 90);
    let m = memory(dir.path(), &Habits::default(), "UTC");
    let days = |dir: &Path| {
        let l = &locked(dir, 0)[0];
        (
            l["first"]["days"].clone(),
            l.get("finer").map(|f| f["days"].clone()),
        )
    };
    play(&m, &mut h, 1..16);
    // The first day is not used: when on that day it came is not known.
    assert_eq!(days(dir.path()), (json!(14), None));
    assert_eq!(m.status()["series_locked"]["first"], 5);
    play(&m, &mut h, 16..30);
    assert_eq!(days(dir.path()), (json!(14), Some(json!(28))));
    assert_eq!(m.status()["series_locked"]["four_weeks"], 5);
    play(&m, &mut h, 30..91);
    assert_eq!(days(dir.path()), (json!(14), Some(json!(75))));
    assert_eq!(m.status()["series_locked"]["by_hour_of_the_week"], 5);
}

/// Two weeks nobody is there: laptop and phone are gone, the television is not used.
#[test]
fn two_weeks_of_holiday() {
    let quiet = Ways {
        events: false,
        ..ORDINARY
    };
    let all = |seed| {
        let mut h = home(seed, 90, quiet);
        let gone: Vec<bool> = (0..90).map(|d| (45..59).contains(&d)).collect();
        let events = Ways {
            events: true,
            ..ORDINARY
        };
        for (i, kind) in ["laptop", "phone", "television"].into_iter().enumerate() {
            let seed = seed * 1000 + i as u64;
            h.hosts
                .insert(host(10 + i as u8), device(kind, seed, 90, events, &gone));
        }
        h
    };
    let less = Habits {
        less: true,
        ..Habits::default()
    };
    let mut fewer = 0;
    for seed in 600..600 + seeds() {
        let told = run(&mut all(seed), &Habits::default(), 90);
        println!("holiday, home {seed}: {} reports", told.len());
        let during = told.iter().filter(|r| (45..75).contains(&r.0));
        assert_eq!(during.count(), 0, "{told:#?}");
        let told = run(&mut all(seed), &less, 90);
        for (d, r) in told.iter().filter(|r| (46..75).contains(&r.0)) {
            println!(
                "holiday, home {seed}, less is told, day {d}: {} {}",
                r.rule, r.entity
            );
            let people = ["addr:10.0.0.10", "addr:10.0.0.11", "addr:10.0.0.12"];
            assert!(people.contains(&r.entity.as_str()));
            fewer += 1;
        }
    }
    assert!(fewer > 0, "with `less` it is told");
}

/// The clocks are put back on 2026-10-25, day 20: what people do moves by an hour in UTC,
/// and what a machine does at a time in UTC moves by an hour on the wall.
#[test]
fn the_change_of_the_clocks_is_no_change_of_habit() {
    for seed in 0..seeds() {
        for (kind, by_the_wall) in [
            ("laptop", true),
            ("television", true),
            ("server", true),
            ("server", false),
        ] {
            for zone in ["Europe/Berlin", "UTC"] {
                let mut h = only(kind, 700 + seed, 60);
                if by_the_wall {
                    me(&mut h).insert(20 * 24, Some([0; 5]));
                }
                let dir = tempfile::tempdir().unwrap();
                let m = memory(dir.path(), &Habits::default(), zone);
                let told = play(&m, &mut h, 1..60);
                let hours = told
                    .iter()
                    .filter(|r| r.1.summary.contains("hours of 14 days had more"));
                assert_eq!(hours.count(), 0, "{kind} {zone}: {told:#?}");
                // The machines were learned before it. The laptop is not used on some days.
                let to = locked(dir.path(), 0)[0]["first"]["to"].as_i64();
                assert!(
                    kind == "laptop" || to < Some(START / DAY + 20),
                    "{kind} {zone}: {to:?}"
                );
            }
        }
    }
}

/// Something that runs in every other hour on the wall: by the time in UTC it changes all
/// its hours when the clocks do.
#[test]
fn hours_are_those_on_the_wall() {
    for (zone, reports) in [("Europe/Berlin", 0), ("UTC", 1)] {
        // Two hours ahead of UTC until day 20 at 1:00, then one.
        let hour = |i: usize| {
            let ahead = if i < 20 * 24 + 1 { 2 } else { 1 };
            Some(
                [if (i + ahead).is_multiple_of(2) {
                    100
                } else {
                    0
                }; 5],
            )
        };
        let mut h = Home::default();
        h.hosts.insert(host(10), (0..50 * 24).map(hour).collect());
        let dir = tempfile::tempdir().unwrap();
        let m = memory(dir.path(), &Habits::default(), zone);
        let told = play(&m, &mut h, 1..50);
        assert_eq!(proved(&told).len(), reports, "{zone}");
    }
}

#[test]
fn a_few_connections_in_an_empty_hour_are_nothing() {
    for (n, reports) in [(4, 0), (5, 1)] {
        let hour = |i: usize| {
            let by_day = (8..16).contains(&(i % 24));
            Some(
                [if by_day {
                    100
                } else if i < 30 * 24 {
                    0
                } else {
                    n
                }; 5],
            )
        };
        let mut h = Home::default();
        h.hosts.insert(host(10), (0..60 * 24).map(hour).collect());
        let told = run(&mut h, &Habits::default(), 60);
        assert_eq!(proved(&told).len(), reports, "{n}");
    }
}

#[test]
fn days_without_a_sensor_are_not_quiet_days() {
    let less = Habits {
        less: true,
        ..Habits::default()
    };
    for off in [5..9, 20..30, 40..46, 60..80] {
        let mut h = only("camera", 12, 90);
        unknown(&mut h, off.clone());
        // On these it was off for a part of the day only.
        let part = [33, 34, 35, 52, 53];
        for d in part {
            me(&mut h)[d * 24 + 3..d * 24 + 20].fill(None);
        }
        let dir = tempfile::tempdir().unwrap();
        let m = memory(dir.path(), &less, "UTC");
        let mut little = 0;
        for d in 1..91 {
            assert_eq!(play(&m, &mut h, d..d + 1), vec![], "{off:?}");
            little += m.status()["last_day"]["too_little_known"]
                .as_u64()
                .unwrap_or(0);
        }
        assert!(m.save());
        // It is learned from days that are known, and from four of the weekend.
        let first = &locked(dir.path(), 0)[0]["first"];
        let (from, to) = (
            first["from"].as_i64().unwrap(),
            first["to"].as_i64().unwrap(),
        );
        let gone = off
            .clone()
            .filter(|d| (from..=to).contains(&(START / DAY + *d as i64)));
        assert_eq!(
            first["days"],
            to - from + 1 - gone.count() as i64,
            "{off:?}"
        );
        assert_eq!(m.status()["gone"], 0);
        // The first weekend is missing, so the third one is waited for.
        if off.start == 5 {
            assert_eq!(first["days"], 16);
        }
        // With fewer than 8 known days of the last 14 nothing is said.
        let known = |d: &i64| !off.contains(&(*d as usize)) && !part.contains(&(*d as usize));
        let few = |d: &i64| (d - 14..*d).filter(known).count() < 8;
        let judged = to - START / DAY + 1..=90;
        assert_eq!(little, judged.filter(few).count() as u64, "{off:?}");
    }
    // What goes on behind an outage is still found.
    let mut h = only("camera", 12, 130);
    grows(me(&mut h), 14, 1.05, &mut Dice::new(1));
    unknown(&mut h, 40..60);
    assert!(!proved(&run(&mut h, &less, 130)).is_empty());
}

#[test]
fn a_new_device_is_learned_first() {
    let mut h = home(13, 90, ORDINARY);
    let mut new = device("server", 5, 90, ORDINARY, &[]);
    new[..40 * 24 + 7].fill(Some([0; 5]));
    h.hosts.insert(host(50), new);
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    let told = play(&m, &mut h, 1..90);
    assert!(
        told.iter().all(|r| r.1.entity != "addr:10.0.0.50"),
        "{told:#?}"
    );
    let all = file(dir.path());
    let all = all["habits"].as_array().unwrap();
    let mine = all
        .iter()
        .find(|x| x["key"] == json!({"host": "10.0.0.50"}));
    // From the day after it came, so nothing of before is taken for its quiet time.
    assert_eq!(
        mine.unwrap()["locked"][0]["first"]["from"],
        START / DAY + 41
    );
}

/// A phone that has another address every five days is never known. Neither is anybody
/// who was there on too few days.
#[test]
fn a_phone_with_changing_addresses_gets_no_reference() {
    let phone = device("phone", 6, 90, ORDINARY, &[]);
    let mut h = Home {
        end: 90 * 24,
        ..Home::default()
    };
    for i in 0..18 {
        let mut one = vec![Some([0; 5]); 90 * 24];
        let mine = i * 5 * 24..(i + 1) * 5 * 24;
        one[mine.clone()].copy_from_slice(&phone[mine]);
        h.hosts.insert(host(100 + i as u8), one);
    }
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    assert_eq!(play(&m, &mut h, 1..90), vec![]);
    assert_eq!(m.status()["locked"], 0);
    assert_eq!(file(dir.path())["habits"], json!([]));
}

/// Only accepting moves a reference, also if nobody was at the address for a month: another
/// one there is told. When no series is left of it, nothing is left at all.
#[test]
fn whoever_was_gone_is_still_who_it_was() {
    let build = |gone: usize| {
        let mut h = only("plug", 14, 200);
        let server = device("server", 15, 200, ORDINARY, &[]);
        me(&mut h)[30 * 24..(30 + gone) * 24].fill(Some([0; 5]));
        me(&mut h)[(30 + gone) * 24..].copy_from_slice(&server[(30 + gone) * 24..]);
        h
    };
    for gone in [5, 35] {
        let dir = tempfile::tempdir().unwrap();
        let m = memory(dir.path(), &Habits::default(), "UTC");
        let told = play(&m, &mut build(gone), 1..30 + gone + 15);
        assert_eq!(proved(&told).len(), 1, "{gone}: {told:#?}");
        let to = &locked(dir.path(), 0)[0]["first"]["to"];
        assert_eq!(to.as_i64(), Some(START / DAY + 14));
        assert_eq!(m.status()["gone"], 0);
    }
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    // Of a home with no other device it could not be said that the sensor was there.
    let mut h = build(150);
    h.hosts
        .insert(host(11), device("plug", 16, 200, ORDINARY, &[]));
    assert_eq!(play(&m, &mut h, 1..175), vec![]);
    assert_eq!(
        (&m.status()["gone"], &m.status()["locked"]),
        (&json!(1), &json!(1))
    );
    let left = file(dir.path())["habits"][0]["key"].clone();
    assert_eq!(left, json!({"host": "10.0.0.11"}));
}

/// Something to be told about several devices, on different days.
fn eventful(days: usize) -> Home {
    let mut h = home(16, days, ORDINARY);
    let of = |h: &mut Home, i: u8, f: &dyn Fn(&mut [Hour])| f(h.hosts.get_mut(&host(i)).unwrap());
    of(&mut h, 11, &|v| moves_to_the_night(v, 40));
    of(&mut h, 13, &|v| grows(v, 14, 1.08, &mut Dice::new(1)));
    of(&mut h, 14, &|v| grows(v, 30, 1.2, &mut Dice::new(2)));
    h
}

#[test]
fn a_kill_at_any_moment_changes_nothing() {
    let days = 95;
    let want = tempfile::tempdir().unwrap();
    let m = memory(want.path(), &Habits::default(), "UTC");
    let told = play(&m, &mut eventful(days), 1..days + 1);
    assert!(m.save());
    assert!(told.len() >= 4, "{told:#?}");
    let id = |r: &Detection| (r.rule, r.entity.clone(), r.ts_micros, r.summary.clone());
    let want_told: Vec<_> = told.iter().map(|r| id(&r.1)).collect();
    for seed in 0..few() {
        let mut r = Dice::new(900 + seed);
        let dir = tempfile::tempdir().unwrap();
        let mut h = eventful(days);
        let mut index: Vec<(_, bool)> = vec![];
        let mut d = 1;
        while d <= days {
            h.end = d * 24 + 2;
            for last in [false, false, true] {
                let m = memory(dir.path(), &Habits::default(), "UTC");
                let wall = START + h.end as i64 * HOUR;
                // Killed after a part of the days that are to be made up for.
                while m.look_at(&h, wall) && (last || r.often(0.7)) {}
                let step = if last { 3 } else { r.0.range(0, 3) };
                if step == 0 {
                    continue;
                }
                // It is in the file from here on.
                let c = m.reports();
                if step == 1 {
                    continue;
                }
                for x in c.reports.iter().map(id) {
                    match index.iter_mut().find(|y| y.0 == x) {
                        // Told twice only if the first was not known to be stored.
                        Some(y) => assert!(!y.1, "{x:?}"),
                        None => index.push((x, false)),
                    }
                }
                if step == 3 {
                    m.stored(&c);
                    assert!(m.save());
                    index.iter_mut().for_each(|y| y.1 = true);
                }
            }
            // Now and then the engine is off for days.
            d += if r.often(0.1) {
                r.0.range(2, 12) as usize
            } else {
                1
            };
        }
        // The last days, if it was off at the end.
        h.end = days * 24 + 2;
        let m = memory(dir.path(), &Habits::default(), "UTC");
        while m.look_at(&h, START + h.end as i64 * HOUR) {}
        let c = m.reports();
        index.extend(c.reports.iter().map(|x| (id(x), true)));
        m.stored(&c);
        assert!(m.save());
        let got: Vec<_> = index.into_iter().map(|x| x.0).collect();
        assert_eq!(got, want_told, "seed {seed}");
        assert_eq!(file(dir.path()), file(want.path()), "seed {seed}");
    }
}

#[test]
fn nothing_is_handed_out_that_is_not_in_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    let mut h = only("server", 17, 60);
    grows(me(&mut h), 30, 1.5, &mut Dice::new(1));
    // The disk refuses.
    std::fs::create_dir(dir.path().join("habits.new")).unwrap();
    assert_eq!(play(&m, &mut h, 1..50), vec![]);
    assert!(m.status()["write_errors"].as_u64() > Some(0));
    assert!(m.status()["reports_waiting"].as_u64() > Some(0));
    assert!(!dir.path().join("habits.json").exists());
    std::fs::remove_dir(dir.path().join("habits.new")).unwrap();
    let c = m.reports();
    assert!(!c.reports.is_empty());
    assert_eq!(
        file(dir.path())["reports"].as_array().unwrap().len(),
        c.reports.len()
    );
}

#[test]
fn only_accepting_moves_a_reference() {
    let dir = tempfile::tempdir().unwrap();
    let set = Habits::default();
    let mut h = only("server", 18, 140);
    let twice = |v: &mut [Hour], from: usize, times: u64| {
        let all = v.iter_mut().skip(from * 24).flatten().flatten();
        all.for_each(|n| *n *= times);
    };
    twice(me(&mut h), 40, 3);
    twice(me(&mut h), 80, 8);
    let m = memory(dir.path(), &set, "UTC");
    let at = |d: usize| START + d as i64 * DAY + 9 * HOUR;
    let key = host(10);
    // Nothing is locked yet, or it is somebody unknown.
    play(&m, &mut h, 1..5);
    assert!(m.accept(&key, PROVED, "ann", "new job", at(5)).is_err());
    let told = play(&m, &mut h, 5..61);
    assert_eq!(proved(&told).len(), 1, "{told:#?}");
    let refs = |d: &Path| -> Vec<Value> {
        let all = locked(d, 0).into_iter();
        all.map(|l| json!([l["first"], l["finer"]])).collect()
    };
    let first = refs(dir.path());
    assert_eq!(first[0][0]["to"], START / DAY + 14);
    assert!(
        m.accept(&host(99), PROVED, "ann", "new job", at(60))
            .is_err()
    );
    for (who, why) in [("", "new job"), ("ann", "  ")] {
        assert!(m.accept(&key, PROVED, who, why, at(60)).is_err());
    }
    // If the disk refuses it is not done.
    std::fs::create_dir(dir.path().join("habits.new")).unwrap();
    assert!(m.accept(&key, PROVED, "ann", "new job", at(60)).is_err());
    std::fs::remove_dir(dir.path().join("habits.new")).unwrap();
    assert_eq!(m.status()["accepted"], 0);
    assert_eq!(m.status()["learning_anew"], 0);
    m.accept(
        &key,
        PROVED,
        "ann\u{1b}[2J",
        &"a new job ".repeat(100),
        at(60),
    )
    .unwrap();
    // What may be forged was reported by itself, and is accepted by itself.
    m.accept(&key, LOOSE, "ann", "new job", at(60)).unwrap();
    // Killed at once: it is in the file, with who, when and why, and safe to show.
    drop(m);
    let a = &file(dir.path())["accepted"][0];
    assert_eq!(
        (&a["key"], &a["at"]),
        (&json!({"host": "10.0.0.10"}), &json!(at(60)))
    );
    assert_eq!(a["who"], "ann\u{fffd}[2J");
    assert!(a["why"].as_str().unwrap().len() < 310);
    let m = memory(dir.path(), &set, "UTC");
    // Until there is a new one, the old one stays.
    assert_eq!(play(&m, &mut h, 61..74), vec![]);
    assert_eq!(refs(dir.path()), first);
    assert_eq!(play(&m, &mut h, 74..80), vec![]);
    let new = locked(dir.path(), 0);
    assert_eq!(new[0]["first"]["from"], START / DAY + 61);
    // Three times as much is usual now, and eight times that is not.
    let told = play(&m, &mut h, 80..100);
    assert_eq!(proved(&told).len(), 1, "{told:#?}");
    assert_eq!(m.status()["accepted"], 2);
}

/// While a new reference is learned, whoever does much more than what was accepted is
/// found by the old one.
#[test]
fn nobody_is_out_of_sight_after_accepting() {
    let hour = |i: usize| {
        let work = match i / 24 {
            0..40 => 12..18,
            40..67 => 18..24,
            _ => 0..24,
        };
        Some([if work.contains(&(i % 24)) { 100 } else { 0 }; 5])
    };
    let mut h = Home::default();
    h.hosts.insert(host(10), (0..90 * 24).map(hour).collect());
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    assert_eq!(proved(&play(&m, &mut h, 1..67)).len(), 1);
    m.accept(&host(10), PROVED, "ann", "backup", START + 66 * DAY)
        .unwrap();
    let told = play(&m, &mut h, 67..80);
    assert_eq!(proved(&told).len(), 1, "{told:#?}");
}

#[test]
fn three_on_one_day_are_one_report() {
    for n in [2, 3, 5] {
        let mut h = Home {
            end: 60 * 24,
            ..Home::default()
        };
        for i in 0..5 {
            let mut one = device("camera", 20, 60, ORDINARY, &[]);
            if i < n {
                let all = one.iter_mut().skip(40 * 24).flatten().flatten();
                all.for_each(|x| *x *= 3);
            }
            h.hosts.insert(host(10 + i), one);
        }
        let told = run(&mut h, &Habits::default(), 60);
        // Each feature is told on the day on which it is found.
        let mut days: BTreeMap<_, usize> = BTreeMap::new();
        for r in &told {
            *days.entry((r.0, r.1.rule)).or_default() += 1;
        }
        assert!(!days.is_empty());
        for reports in days.values() {
            assert_eq!(*reports, if n == 2 { 2 } else { 1 }, "{n}: {told:#?}");
        }
        let named = |i: u8| {
            told.iter()
                .any(|r| r.1.summary.contains(&format!("10.0.0.{}", 10 + i)))
        };
        assert!((0..5).all(|i| named(i) == (i < n)));
        if n >= 3 {
            assert_eq!(told[0].1.entity, "many:habit_changed");
            assert_eq!(told[0].1.observed, usize::from(n));
        }
    }
}

/// Lone packets and lookups in the name of others, before, during and all the time, also
/// on days on which the device is not there.
#[test]
fn a_forger_changes_nothing_about_what_is_proved() {
    let set = Habits::default();
    let (mut added, mut found) = (0, 0);
    for seed in 0..seeds() {
        for (kind, night) in [("camera", false), ("laptop", true)] {
            let mut h = only(kind, 800 + seed, 90);
            if night {
                moves_to_the_night(me(&mut h), 40);
            } else {
                grows(me(&mut h), 14, 1.08, &mut Dice::new(seed));
            }
            let dir = tempfile::tempdir().unwrap();
            let without = play(&memory(dir.path(), &set, "UTC"), &mut h, 1..91);
            found += proved(&without).len();
            // `Exchanges` and `Uploaded` come first.
            let refs = |d: &Path| locked(d, 0)[..2].to_vec();
            for when in [0..40, 40..90, 0..90] {
                let mut r = Dice::new(seed + 50);
                let mut f = Home {
                    end: h.end,
                    ..Home::default()
                };
                let mut v = me(&mut h).clone();
                for n in &mut v[when.start * 24..when.end * 24] {
                    if let (Some(n), true) = (n, r.often(0.5)) {
                        for x in &mut n[2..] {
                            *x += r.0.range(0, 5000);
                        }
                    }
                }
                f.hosts.insert(host(10), v);
                let two = tempfile::tempdir().unwrap();
                let with = play(&memory(two.path(), &set, "UTC"), &mut f, 1..91);
                assert_eq!(proved(&with), proved(&without), "{kind} {when:?}");
                assert_eq!(refs(two.path()), refs(dir.path()), "{kind} {when:?}");
                added += with.iter().filter(|r| r.1.rule == LOOSE).count();
            }
        }
    }
    // Or there would be nothing to hide.
    assert!(found as u64 >= seeds(), "{found}");
    println!("{added} reports were added by the forger, all of them as unproved");
    assert!(added > 0, "the forger did something");
}

/// Packets in the name of an address that is not in use yet do not make it known.
#[test]
fn a_forger_cannot_be_there_first_for_another() {
    let mut v = device("server", 25, 60, ORDINARY, &[]);
    for n in v[..20 * 24].iter_mut().flatten() {
        (n[0], n[1]) = (0, 0);
    }
    let mut h = Home::default();
    h.hosts.insert(host(10), v);
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    assert_eq!(play(&m, &mut h, 1..60), vec![]);
    assert_eq!(locked(dir.path(), 0)[0]["first"]["from"], START / DAY + 21);
}

#[test]
fn what_may_be_forged_says_so_and_waits_behind_what_is_proved() {
    let mut h = only("camera", 21, 80);
    // Only lookups, and from day 60 on real connections, too.
    for (i, n) in me(&mut h).iter_mut().enumerate().skip(40 * 24) {
        let n = n.as_mut().unwrap();
        n[4] *= 5;
        if i >= 60 * 24 {
            n[0] *= 5;
            n[2] *= 5;
        }
    }
    let told = run(&mut h, &Habits::default(), 80);
    let rules: Vec<&str> = told.iter().map(|r| r.1.rule).collect();
    assert_eq!(rules, [LOOSE, PROVED], "{told:#?}");
    assert!(told[0].1.summary.contains("may be forged"));
    assert!(told[0].1.summary.contains("DNS lookups: "));
    assert!(told[1].1.summary.contains("completed TCP connections"));
    assert!(!told[1].1.summary.contains("forged"));
    assert!(
        told.iter()
            .all(|r| r.1.confidence == tw_rules::Confidence::Low)
    );
}

#[test]
fn failed_sign_ins_that_become_more() {
    let mut r = Dice::new(22);
    let mut h = Home {
        end: 80 * 24,
        ..Home::default()
    };
    let all = (0..80 * 24).map(|i| Some(r.count(if i < 40 * 24 { 0.05 } else { 1.0 })));
    let key = Key::Account("bob".into());
    h.accounts.insert(key, all.collect());
    let told = run(&mut h, &Habits::default(), 80);
    assert_eq!(told.len(), 1, "{told:#?}");
    let r = &told[0].1;
    assert_eq!((r.rule, r.entity.as_str()), (LOOSE, "account:bob"));
}

#[test]
fn when_there_is_no_room_it_is_counted() {
    let set = Habits {
        places: 4,
        ..Habits::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &set, "UTC");
    let mut h = home(23, 40, ORDINARY);
    let four = |i: usize| Some(u64::from(i < 4 * 24));
    h.accounts
        .insert(Key::Account("bob".into()), (0..40 * 24).map(four).collect());
    play(&m, &mut h, 1..41);
    let s = m.status();
    assert_eq!(
        (&s["locked"], &s["last_day"]["without_room"]),
        (&json!(5), &json!(2)),
        "four devices, and the account is not pushed out by the others"
    );
    // Whoever tries many names takes no room from devices.
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &set, "UTC");
    let mut h = home(23, 40, ORDINARY);
    h.hosts.retain(|k, _| *k >= host(12));
    let new = h.hosts.remove(&host(12)).unwrap();
    h.hosts.insert(
        host(12),
        [vec![Some([0; 5]); 5 * 24], new[5 * 24..].to_vec()].concat(),
    );
    for i in 0..9 {
        h.accounts
            .insert(Key::Account(format!("a{i}")), vec![Some(1); 40 * 24]);
    }
    play(&m, &mut h, 1..41);
    let s = m.status();
    assert_eq!(
        (&s["locked"], &s["last_day"]["accounts_without_room"]),
        (&json!(8), &json!(5))
    );
    let all = file(dir.path())["habits"].to_string();
    assert!((12..16).all(|i| all.contains(&format!("10.0.0.{i}"))));
}

#[test]
fn a_clock_that_was_wrong_stops_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    let mut h = eventful(90);
    let want = run(&mut eventful(90), &Habits::default(), 90);
    let mut told = play(&m, &mut h, 1..50);
    // A year ahead, and events that say the same; then right again.
    let mut ahead = h.clone();
    ahead.end = 80 * 24;
    unknown(&mut ahead, 50..80);
    while m.look_at(&ahead, START + 400 * DAY) {}
    h.end = 45 * 24;
    assert!(!m.look_at(&h, START + 45 * DAY));
    let c = m.reports();
    m.stored(&c);
    told.extend(c.reports.into_iter().map(|r| (51, r)));
    told.extend(play(&m, &mut h, 50..91));
    let id = |t: &Told| -> BTreeSet<_> {
        t.iter()
            .map(|r| (r.1.rule, r.1.entity.clone(), r.1.ts_micros))
            .collect()
    };
    assert_eq!(id(&told), id(&want));
    assert_eq!(told.len(), want.len(), "none twice");
}

#[test]
fn ordinary_life_is_mostly_quiet() {
    let homes = seeds() * 4;
    let mut n = 0;
    for seed in 0..homes {
        for (d, r) in run(
            &mut home(20_000 + seed, 90, ORDINARY),
            &Habits::default(),
            90,
        ) {
            println!("home {seed}, day {d}: {} {}", r.rule, r.summary);
            n += 1;
        }
    }
    println!("{n} reports from {homes} homes in 90 days each");
    assert!(n <= homes / 8, "{n}");
}

/// One device that does each thing in the hours given for that day: connections that
/// were answered, uploads, all connections, addresses, lookups.
fn exact(days: usize, when: impl Fn(usize) -> [Vec<std::ops::Range<usize>>; 5]) -> Home {
    let mut h = Home::default();
    let hour = |i: usize| {
        let all = when(i / 24);
        let is = |f: usize| all[f].iter().any(|r| r.contains(&(i % 24)));
        let of = |f: usize| if is(f) { 100 } else { 0 };
        Some([of(0), of(1) << 20, of(2), of(3), of(4)])
    };
    h.hosts.insert(host(10), (0..days * 24).map(hour).collect());
    h
}

fn only_in(hours: std::ops::Range<usize>) -> Vec<std::ops::Range<usize>> {
    std::iter::once(hours).collect()
}

/// By day it works, and from day `from` on also in the hours of `more`.
fn also(d: usize, from: usize, more: std::ops::Range<usize>) -> Vec<std::ops::Range<usize>> {
    if d < from {
        only_in(8..16)
    } else {
        vec![8..16, more]
    }
}

#[test]
fn something_new_is_told_while_what_was_told_is_quiet() {
    // Connections at night are told on day 50. What is sent in the evening from day 52 on
    // is another change, and it is there when the first one settles.
    let mut h = exact(90, |d| {
        let night = also(d, 40, 0..6);
        let usual = also(d, 99, 0..6);
        [
            night.clone(),
            also(d, 52, 16..24),
            night,
            usual.clone(),
            usual,
        ]
    });
    let told = run(&mut h, &Habits::default(), 90);
    let mine = proved(&told);
    assert_eq!(mine.len(), 2, "{told:#?}");
    assert_eq!((mine[0].0, mine[1].0), (50, 60));
    assert!(mine[0].1.summary.contains("completed TCP connections: "));
    assert!(!mine[0].1.summary.contains("data sent"));
    assert!(mine[1].1.summary.contains("data sent to the outside: "));
    assert!(!mine[1].1.summary.contains("completed TCP connections: "));
}

#[test]
fn a_new_direction_is_told_while_the_other_is_quiet() {
    let set = Habits {
        less: true,
        ..Habits::default()
    };
    // More at night from day 40 on, and nothing by day from day 52 on.
    let mut h = exact(90, |d| {
        let all = if d < 52 {
            also(d, 40, 0..6)
        } else {
            only_in(0..6)
        };
        std::array::from_fn(|_| all.clone())
    });
    let told = run(&mut h, &set, 90);
    let mine = proved(&told);
    assert_eq!(mine.len(), 2, "{told:#?}");
    assert_eq!((mine[0].0, mine[1].0), (50, 60));
    assert!(
        mine[1].1.summary.contains("had less than"),
        "{}",
        mine[1].1.summary
    );
}

#[test]
fn what_is_proved_leaves_out_only_what_it_explains() {
    let usual = |d| also(d, 99, 0..6);
    // Connections at night, and lookups that have nothing to do with them.
    let mut h = exact(90, |d| {
        let night = also(d, 40, 0..6);
        [
            night.clone(),
            usual(d),
            night,
            usual(d),
            also(d, 45, 16..24),
        ]
    });
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    let told = play(&m, &mut h, 1..91);
    let rules: Vec<&str> = told.iter().map(|r| r.1.rule).collect();
    assert_eq!(rules, [PROVED, LOOSE], "{told:#?}");
    assert!(told[1].1.summary.contains("DNS lookups: "));
    assert!(!told[1].1.summary.contains("connections begun"));
    assert!(
        m.status()["last_day"]["explained"].as_u64() > Some(0),
        "it is counted"
    );
    // Many more connections begun than were answered: that is a search, not the same.
    let mut h = exact(90, |d| {
        let mut begun = also(d, 40, 0..6);
        if d >= 60 {
            begun.push(16..24);
        }
        [also(d, 40, 0..6), usual(d), begun, usual(d), usual(d)]
    });
    let told = run(&mut h, &Habits::default(), 90);
    let rules: Vec<&str> = told.iter().map(|r| r.1.rule).collect();
    assert_eq!(rules, [PROVED, LOOSE], "{told:#?}");
    assert!(told[1].1.summary.contains("connections begun"));
}

#[test]
fn every_hour_stays_watched_when_a_reference_becomes_finer() {
    // From day 16 on the sensor is off on each Monday.
    let mut h = exact(110, |d| {
        let all = also(d, 99, 0..6);
        std::array::from_fn(|_| all.clone())
    });
    for d in (21..90).step_by(7) {
        unknown(&mut h, d..d + 1);
    }
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    play(&m, &mut h, 1..92);
    for l in locked(dir.path(), 0) {
        let all = l["finer"]["hours"].as_array().unwrap();
        assert_eq!(all.len(), 168);
        for (i, band) in all.iter().enumerate() {
            assert!(
                band[0].as_u64() >= Some(4),
                "hour {i} is not judged: {band}"
            );
        }
    }
}

/// Names that a stranger tried once or twice, and one of ours that comes late.
#[test]
fn names_that_were_made_up_take_no_room() {
    let set = Habits {
        places: 3,
        ..Habits::default()
    };
    let ours = Key::Account("zoe".into());
    let one = |days: &[usize]| -> Vec<Option<u64>> {
        let is = |i: usize| i % 24 == 9 && days.contains(&(i / 24));
        (0..60 * 24).map(|i| Some(u64::from(is(i)))).collect()
    };
    let mut h = Home::default();
    for i in 0..9 {
        // Once, and on one day more.
        let days = [0, 20 + i];
        h.accounts.insert(Key::Account(format!("a{i}")), one(&days));
    }
    h.accounts.insert(ours.clone(), one(&[1, 30]));
    let work: Vec<usize> = (1..60).collect();
    h.logins.insert(ours, one(&work));
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &set, "UTC");
    play(&m, &mut h, 1..50);
    let all = file(dir.path())["habits"].clone();
    let all = all.as_array().unwrap();
    assert_eq!(
        all.len(),
        1,
        "only ours: {:?}",
        all.iter().map(|x| &x["key"]).collect::<Vec<_>>()
    );
    assert_eq!(all[0]["key"], json!({"account": "zoe"}));
}

#[test]
fn accepting_what_may_be_forged_changes_nothing_that_is_proved() {
    // Somebody provokes a report about lookups, and connects at night when it is accepted.
    let usual = |d| also(d, 99, 0..6);
    let mut h = exact(100, |d| {
        let night = also(d, 57, 0..6);
        [
            night.clone(),
            night.clone(),
            night,
            usual(d),
            also(d, 40, 16..24),
        ]
    });
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    let told = play(&m, &mut h, 1..57);
    assert_eq!(told.len(), 1, "{told:#?}");
    assert_eq!(told[0].1.rule, LOOSE);
    let before = locked(dir.path(), 0);
    m.accept(&host(10), LOOSE, "ann", "a new resolver", START + 56 * DAY)
        .unwrap();
    let told = play(&m, &mut h, 57..100);
    assert_eq!(proved(&told).len(), 1, "{told:#?}");
    let after = locked(dir.path(), 0);
    for i in 0..4 {
        assert_eq!(after[i]["first"], before[i]["first"], "{i}");
    }
    assert_ne!(after[4]["first"], before[4]["first"]);
}

/// A failed sign-in at nine on each of these days.
fn tried(days: impl Fn(usize) -> bool) -> Vec<Option<u64>> {
    let is = |i: usize| i % 24 == 9 && days(i / 24);
    (0..480 * 24).map(|i| Some(u64::from(is(i)))).collect()
}

fn account(name: &str) -> Key {
    Key::Account(name.into())
}

const FULL: &str = "habits_full";

#[test]
fn nobody_pushes_out_whoever_is_learned() {
    let set = Habits {
        places: 2,
        ..Habits::default()
    };
    let mut h = Home::default();
    // One of ours has a few failures. Then a stranger tries names on each day until day 100.
    h.accounts
        .insert(account("bob"), tried(|d| [0, 5, 12, 60].contains(&d)));
    for i in 0..6 {
        let key = account(&format!("a{i}"));
        h.accounts.insert(key, tried(|d| (20..100).contains(&d)));
    }
    // Another of ours comes when all is full, and is there each day.
    h.accounts.insert(account("zoe"), tried(|d| d >= 50));
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &set, "UTC");
    let who = || -> Vec<String> {
        m.save();
        let all = file(dir.path())["habits"].clone();
        let name = |h: &Value| h["key"]["account"].as_str().unwrap().to_string();
        all.as_array().unwrap().iter().map(name).collect()
    };
    play(&m, &mut h, 1..30);
    assert_eq!(who(), ["bob"]);
    let bob = file(dir.path())["habits"][0]["locked"].clone();
    let told = play(&m, &mut h, 30..90);
    assert_eq!(who(), ["a0", "bob"], "whoever was learned stays");
    let same = file(dir.path())["habits"][1]["locked"][0]["first"].clone();
    assert_eq!(same, bob[0]["first"]);
    assert_eq!(m.status()["last_day"]["accounts_without_room"], 6);
    // One report on each day, with the number and no names.
    let full: Vec<_> = told.iter().filter(|r| r.1.rule == FULL).collect();
    let days: BTreeSet<usize> = full.iter().map(|r| r.0).collect();
    assert!(
        full.len() > 50 && days.len() == full.len(),
        "{}",
        full.len()
    );
    let last = &full.last().unwrap().1;
    assert_eq!((last.observed, last.threshold), (6, 2));
    assert!(last.values.is_empty() && !last.summary.contains("zoe"));
    // 90 days after the third last sign there is room again, for whoever is still there.
    let told = play(&m, &mut h, 90..230);
    assert_eq!(who(), ["zoe"]);
    let last = told.iter().filter(|r| r.1.rule == FULL).map(|r| r.0).max();
    assert!(last < Some(200), "{last:?}");
    assert_eq!(m.status()["last_day"]["accounts_without_room"], 0);
}

#[test]
fn a_name_that_is_tried_now_and_then_does_not_stay() {
    let mut h = Home::default();
    // On five days, and then once in each month and a half.
    let days = |d: usize| d < 5 || d.is_multiple_of(45);
    h.accounts.insert(account("eve"), tried(days));
    h.accounts.insert(account("ann"), tried(|d| d < 5));
    h.accounts
        .insert(account("bob"), tried(|d| d.is_multiple_of(25)));
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    let who = |n: usize| {
        let all = file(dir.path())["habits"].to_string();
        let all = ["ann", "bob", "eve"].iter().filter(|x| all.contains(**x));
        assert_eq!(all.count(), n, "{}", m.status());
    };
    play(&m, &mut h, 1..90);
    who(3);
    play(&m, &mut h, 90..98);
    who(1);
    assert_eq!(m.status()["gone"], 2);
    play(&m, &mut h, 98..250);
    who(1);
}

/// Of whom something is missing it cannot be said that it was not there. `from` to `to`
/// are the days that are not known; `lost` is when the series were lost.
#[test]
fn nobody_loses_a_place_through_missing_days() {
    let days = |d: usize| [0, 5, 12, 60].contains(&d);
    for (what, unknown, lost, still, gone) in [
        ("all is known", 0..0, 0, 90, 105),
        ("a few days after a sign", 70..73, 0, 155, 165),
        ("before the first sign that is left", 20..23, 0, 105, 118),
        ("one day", 70..71, 0, 155, 165),
        (
            "unknown for long, but others were seen",
            62..160,
            0,
            240,
            241,
        ),
        ("the series were lost", 0..0, 80, 165, 175),
    ] {
        let mut h = Home::default();
        let mut bob = tried(days);
        bob[unknown.start * 24..unknown.end * 24].fill(None);
        h.accounts.insert(account("bob"), bob);
        // Somebody else, or there would be no series at all.
        h.accounts.insert(account("zoe"), tried(|_| true));
        let dir = tempfile::tempdir().unwrap();
        let m = memory(dir.path(), &Habits::default(), "UTC");
        play(&m, &mut h, 1..80);
        h.lost = lost;
        let bob = || {
            assert!(m.save());
            file(dir.path())["habits"].to_string().contains("bob")
        };
        play(&m, &mut h, 80..still + 1);
        assert!(bob(), "{what}: gone by day {still}");
        play(&m, &mut h, still + 1..gone + 1);
        assert!(!bob(), "{what}: still there on day {gone}");
    }
}

/// Whoever completes connections under many addresses can fill free places, and no more.
#[test]
fn no_device_is_pushed_out() {
    let set = Habits {
        places: 2,
        ..Habits::default()
    };
    let mut h = Home::default();
    let days = |from: usize, to: usize| -> Vec<Hour> {
        let is = |d: usize| if (from..to).contains(&d) { 100 } else { 0 };
        (0..120 * 24).map(|i| Some([is(i / 24); 5])).collect()
    };
    // There on 20 days only; the others on many more.
    h.hosts.insert(host(200), days(0, 20));
    for i in 0..5 {
        h.hosts.insert(host(20 + i), days(21, 120));
    }
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &set, "UTC");
    let told = play(&m, &mut h, 1..80);
    let all = file(dir.path())["habits"].clone();
    let all = all.as_array().unwrap().iter();
    let who: Vec<&Value> = all.map(|h| &h["key"]["host"]).collect();
    assert_eq!(who, ["10.0.0.20", "10.0.0.200"]);
    assert_eq!(m.status()["last_day"]["without_room"], 4);
    let last = told.iter().rfind(|r| r.1.rule == FULL).unwrap();
    assert_eq!((last.0, last.1.observed), (79, 4));
    // Of the 90 days there are two left with a sign of it, and then none.
    play(&m, &mut h, 80..108);
    assert!(
        file(dir.path())["habits"]
            .to_string()
            .contains("10.0.0.200")
    );
    play(&m, &mut h, 108..112);
    assert!(
        !file(dir.path())["habits"]
            .to_string()
            .contains("10.0.0.200")
    );
}

#[test]
fn addresses_that_were_made_up_take_no_room() {
    let set = Habits {
        places: 2,
        ..Habits::default()
    };
    let mut h = Home::default();
    // Lone packets on each day, or a real connection on two days only.
    for i in 0..9 {
        let hour = |d: usize| {
            let real = if i % 2 == 0 && [0, 16].contains(&d) {
                100
            } else {
                0
            };
            Some([real, real << 20, 100, 100, 100])
        };
        h.hosts
            .insert(host(20 + i), (0..40 * 24).map(|x| hour(x / 24)).collect());
    }
    h.hosts
        .insert(host(200), device("server", 31, 40, ORDINARY, &[]));
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &set, "UTC");
    play(&m, &mut h, 1..41);
    let all = file(dir.path())["habits"].clone();
    assert_eq!(all.as_array().unwrap().len(), 1);
    assert_eq!(all[0]["key"], json!({"host": "10.0.0.200"}));
    let s = m.status();
    assert_eq!(s["last_day"]["without_room"], 0);
    assert_eq!(s["last_day"]["too_seldom"], 5);
}

#[test]
fn what_was_not_reported_has_to_be_named_to_be_accepted() {
    use tw_signal::Feature::{Connections, Destinations, Exchanges, Queries, Uploaded};
    // Connections at night from day 40 on, and a few more lookups than usual.
    let mut h = exact(100, |d| {
        let night = also(d, 40, 0..6);
        let usual = also(d, 99, 0..6);
        [
            night.clone(),
            usual.clone(),
            night,
            usual,
            also(d, 40, 20..22),
        ]
    });
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    let at = START + 60 * DAY;
    assert_eq!(m.present(&host(10)), vec![]);
    let told = play(&m, &mut h, 1..61);
    assert_eq!(told.len(), 1, "{told:#?}");
    assert!(told[0].1.summary.contains("accepted with it"));
    let of = |all: &[tw_signal::Hours]| -> Vec<_> {
        all.iter().map(|h| (h.feature, h.above, h.below)).collect()
    };
    let now = [
        (Exchanges, 84, 0),
        (Uploaded, 0, 0),
        (Connections, 84, 0),
        (Destinations, 0, 0),
        (Queries, 28, 0),
    ];
    assert_eq!(of(&m.present(&host(10))), now);
    // Nothing was reported of what may be forged.
    assert!(m.accept(&host(10), LOOSE, "ann", "night", at).is_err());
    assert!(m.accept(&host(10), "habit", "ann", "night", at).is_err());
    assert!(m.accept_also(&host(10), &[], "ann", "night", at).is_err());
    let other = [tw_signal::Feature::Failures];
    assert!(
        m.accept_also(&host(10), &other, "ann", "night", at)
            .is_err()
    );
    assert!(
        m.accept_also(&host(9), &[Queries], "ann", "night", at)
            .is_err()
    );
    let anew = || -> Vec<bool> {
        let all = locked(dir.path(), 0).into_iter();
        all.map(|l| l.get("anew").is_some()).collect()
    };
    assert_eq!(anew(), [false; 5]);
    let what = m.accept(&host(10), PROVED, "ann", "night", at).unwrap();
    assert_eq!(of(&what), [now[0], now[2]]);
    assert_eq!(anew(), [true, false, true, false, false]);
    let what = m
        .accept_also(&host(10), &[Queries], "ann", "night", at)
        .unwrap();
    assert_eq!(of(&what), [now[4]]);
    assert_eq!(anew(), [true, false, true, false, true]);
    let all = file(dir.path())["accepted"].clone();
    assert_eq!(
        all[1]["what"],
        json!([{"feature": "queries", "above": 28, "below": 0}])
    );
    // It is usual now, and nothing is left to be told.
    assert_eq!(play(&m, &mut h, 61..98), vec![]);
    assert_eq!(m.status()["learning_anew"], 0);
}

/// A connection is counted when it begins, and a completed one when it ends.
#[test]
fn a_connection_that_ends_an_hour_later_is_the_same_one() {
    // One each second hour, the last of them over midnight.
    let every = |d: usize, first: usize| -> Vec<std::ops::Range<usize>> {
        let more = (0..5).map(|i| (first + 2 * i) % 24).map(|h| h..h + 1);
        only_in(8..16)
            .into_iter()
            .chain(more.filter(|_| d >= 40))
            .collect()
    };
    let mut h = exact(90, |d| {
        let usual = also(d, 99, 0..6);
        [
            every(d, 18),
            usual.clone(),
            every(d, 17),
            usual.clone(),
            usual,
        ]
    });
    let told = run(&mut h, &Habits::default(), 90);
    let rules: Vec<&str> = told.iter().map(|r| r.1.rule).collect();
    assert_eq!(rules, [PROVED], "{told:#?}");
}

#[test]
fn more_of_one_does_not_explain_less_of_the_other() {
    let set = Habits {
        less: true,
        ..Habits::default()
    };
    // Both more at night, and later less by day. Of the completed ones less in 56 hours,
    // which is not told; of those begun in 70.
    let mut h = exact(90, |d| {
        let usual = also(d, 99, 0..6);
        let but = |from: usize| match d {
            0..40 => usual.clone(),
            40..60 => also(d, 40, 0..6),
            _ => vec![0..6, from..16],
        };
        [
            but(12),
            usual.clone(),
            but(13),
            usual.clone(),
            usual.clone(),
        ]
    });
    let told = run(&mut h, &set, 90);
    let rules: Vec<&str> = told.iter().map(|r| r.1.rule).collect();
    assert_eq!(rules, [PROVED, LOOSE], "{told:#?}");
    assert!(told[1].1.summary.contains("had less than"));
}

// From here on with events, through the series.

fn site(guests: &[&str]) -> Site {
    let internal = vec!["10.0.0.0/8".parse().unwrap()];
    let d = tw_device::Settings {
        guest_networks: guests.iter().map(|g| g.parse().unwrap()).collect(),
        ..tw_device::Settings::default()
    };
    Site {
        guests: tw_device::Guests::new(&d, &internal),
        internal,
        failed_sign_in_groups: vec!["authentication_failed".into()],
        witnesses: vec![Witness {
            name: "zeek".into(),
            tools: vec![Source::Zeek],
            silent_secs: 2 * 3600,
        }],
    }
}

fn open(dir: &Path, guests: &[&str]) -> (Book, Memory) {
    let set = Settings {
        enabled: true,
        ..Settings::default()
    };
    let book = Book::open(dir, set, site(guests), Instant::now()).unwrap();
    let m = Memory::open(dir, Habits::default(), &book).unwrap();
    (book, m)
}

fn connection(i: u8, t: i64, whole: bool) -> Event {
    let v = json!({"ts": 1.0, "uid": "C", "id.orig_h": format!("10.0.0.{i}"),
        "id.orig_p": 5000, "id.resp_h": "198.18.0.1", "id.resp_p": 443, "proto": "tcp",
        "history": if whole { "ShADadFf" } else { "S" },
        "orig_ip_bytes": 5000, "resp_ip_bytes": 500});
    let mut e = tw_ingest::read_line(tw_ingest::Format::ZeekConn, &v.to_string()).unwrap();
    (e.ts_micros, e.end_micros) = (Some(t), Some(t));
    e
}

/// Day `d` of two devices with eight connections in each hour from 8 to 18, the first of
/// them at night from day 30 on; and of a forger who sends lone packets at night.
fn see(book: &Book, d: i64, now: Instant) {
    let (mut line, day) = (0, START + d * DAY);
    for h in 0..24 {
        let t = day + h * HOUR;
        line += 1;
        book.said((&format!("stats{d}"), line), "zeek", (t, Some(100)), t, now);
        for i in [10, 11] {
            let work = if i == 10 && d >= 30 {
                !(6..20).contains(&h)
            } else {
                (8..18).contains(&h)
            };
            for k in 0..8 {
                let whole = work;
                if work || i == 11 {
                    line += 1;
                    let e = connection(i, t + k * 60_000_000, whole);
                    book.see((&format!("conn{d}"), line), "zeek", &e, t + HOUR, now);
                }
            }
        }
    }
}

fn next(book: &Book, d: i64, now: Instant) -> i64 {
    let t = START + d * DAY;
    // A sensor that is silent for longer than it may be was away.
    for (line, t) in [(1, t), (2, t + 90 * 60_000_000)] {
        book.said((&format!("next{d}"), line), "zeek", (t, Some(100)), t, now);
    }
    t + 90 * 60_000_000
}

#[test]
fn from_events_to_the_report() {
    let dir = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let mut told = vec![];
    for d in 0..45 {
        // Another process each day.
        let (book, m) = open(dir.path(), &[]);
        see(&book, d, now);
        book.work(now, true);
        // The day is not over, or not long enough.
        let early = START + (d + 1) * DAY - HOUR;
        assert!(!m.look(&book, None, early, now));
        let wall = next(&book, d + 1, now);
        book.work(now, true);
        let later = |s| now + Duration::from_secs(s);
        assert!(!m.look(&book, Some("lines"), wall, later(100)));
        assert_eq!(m.status()["waits_for"], "lines");
        let before = (d > 0).then(|| tw_signal_date(START + d * DAY));
        assert_eq!(
            m.status()["judged_to"],
            json!(before),
            "nothing is judged yet"
        );
        m.look(&book, None, wall, later(200));
        let day = tw_signal_date(START + (d + 1) * DAY);
        assert_eq!(m.status()["judged_to"], day.as_str());
        let c = m.reports();
        m.stored(&c);
        assert!(m.save());
        told.extend(c.reports.into_iter().map(|r| (d as usize + 1, r)));
    }
    assert_eq!(told.len(), 1, "{told:#?}");
    let (day, r) = &told[0];
    assert!((32..=36).contains(day), "{day}");
    assert_eq!((r.rule, r.entity.as_str()), (PROVED, "addr:10.0.0.10"));
    assert!(r.summary.contains("mostly 20:00 to 6:00"), "{}", r.summary);
    // The numbers for the index name nobody.
    let (_, m) = open(dir.path(), &[]);
    assert_eq!(m.status()["locked"], 2);
    assert!(!m.status().to_string().contains("10.0.0"));
}

fn tw_signal_date(t: i64) -> String {
    let t = jiff::Timestamp::from_microsecond(t).unwrap();
    t.strftime("%Y-%m-%d").to_string()
}

#[test]
fn days_are_made_up_for_one_by_one() {
    let dir = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let (book, m) = open(dir.path(), &[]);
    (0..45).for_each(|d| see(&book, d, now));
    let wall = next(&book, 45, now);
    let mut days = 1;
    while m.look(&book, None, wall, now) {
        // Of the 14 days after the first one all are over on day 15, and not before,
        // although what comes later is known by now.
        assert_eq!(
            m.status()["locked"],
            if days < 15 { 0 } else { 2 },
            "{days}"
        );
        days += 1;
    }
    assert_eq!(days, 45);
    let c = m.reports();
    assert_eq!(c.reports.len(), 1);
    // The day on which it could be known, and not today.
    let on = (c.reports[0].ts_micros - START) / DAY;
    assert!((32..=36).contains(&on), "{on}");
    // Nothing more until another day is over, or the minute is.
    assert!(!m.look(&book, None, wall, now));
}

/// `authentication_failures` is the group of rules that sum several failures: an event, but
/// not one in the list of failures. It is no sign-in, and neither is any other group.
#[test]
fn an_alert_that_is_no_listed_failure_is_no_sign_in() {
    let dir = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let mut site = site(&[]);
    site.witnesses.push(Witness {
        name: "wazuh".into(),
        tools: vec![Source::Wazuh],
        silent_secs: 2 * 3600,
    });
    let set = Settings {
        enabled: true,
        ..Settings::default()
    };
    let book = Book::open(dir.path(), set, site, now).unwrap();
    let m = Memory::open(dir.path(), Habits::default(), &book).unwrap();
    let mut line = 0;
    let mut alert = |who: Option<&str>, group: &str, t: i64| {
        let v = json!({"timestamp": "2026-12-01T10:00:00.000+0000", "agent": {"name": "pc"},
            "rule": {"id": "1", "groups": [group]}, "data": {"dstuser": who}});
        let mut e = tw_ingest::read_line(tw_ingest::Format::WazuhAlerts, &v.to_string()).unwrap();
        (e.ts_micros, e.end_micros) = (Some(t), Some(t));
        line += 1;
        assert!(book.see(("alerts", line), "wazuh", &e, t, now));
    };
    for d in 0..30 {
        for h in 0..24 {
            let t = START + d * DAY + h * HOUR;
            alert(None, "syslog", t);
            if (d, h) == (1, 9) {
                (0..8).for_each(|_| alert(Some("eve"), "authentication_failed", t));
                alert(Some("eve"), "authentication_failures", t);
                alert(Some("sum"), "authentication_failures", t);
                alert(Some("mal"), "a_group_nobody_knows", t);
            }
            if (1..4).contains(&d) && h == 9 {
                alert(Some("bob"), "authentication_success", t);
            }
        }
    }
    let wall = START + 30 * DAY + HOUR;
    alert(None, "syslog", START + 30 * DAY);
    alert(None, "syslog", wall);
    while m.look(&book, None, wall, now) {}
    assert!(m.save());
    let all = file(dir.path())["habits"].clone();
    let all = all.as_array().unwrap().iter();
    let who: Vec<&str> = all.filter_map(|h| h["key"]["account"].as_str()).collect();
    assert_eq!(who, ["bob"], "only whoever was there on three days");
    assert_eq!(m.status()["last_day"]["too_seldom"], 3);
}

/// Whether there is something locked for `who` when day `d` is judged.
fn learned(m: &Memory, dir: &Path, who: &str) -> bool {
    assert!(m.save());
    file(dir)["habits"].to_string().contains(who)
}

/// A burst of names that find no room in the series makes a day unknown for others.
#[test]
fn bursts_of_names_keep_no_place_for_ever() {
    let mut h = Home::default();
    let mut eve = tried(|d| d < 5);
    for d in (70..480).step_by(80) {
        eve[d * 24..(d + 1) * 24].fill(None);
    }
    h.accounts.insert(account("eve"), eve);
    h.accounts.insert(account("zoe"), tried(|_| true));
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    // The last sign is on day 4. After it there are 180 whole days up to day 184.
    play(&m, &mut h, 1..185);
    assert!(learned(&m, dir.path(), "eve"));
    play(&m, &mut h, 185..186);
    assert!(!learned(&m, dir.path(), "eve"));
}

#[test]
fn an_outage_of_200_days_takes_nobody_away() {
    let mut h = Home::default();
    let there = |d: usize| d < 40;
    // One of ours comes back 80 days after the sensor, one never.
    h.accounts
        .insert(account("bob"), tried(|d| there(d) || d >= 320));
    h.accounts.insert(account("eve"), tried(there));
    h.accounts
        .insert(account("zoe"), tried(|d| there(d) || d >= 240));
    let hour = |on: bool| {
        Some(if on {
            [100, 1 << 20, 100, 100, 100]
        } else {
            [0; 5]
        })
    };
    for (i, back) in [(10, 320), (11, 480), (12, 240)] {
        let all = (0..480 * 24).map(|x| hour(there(x / 24) || x / 24 >= back));
        h.hosts.insert(host(i), all.collect());
    }
    unknown(&mut h, 40..240);
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    let is = |who: &str| learned(&m, dir.path(), who);
    play(&m, &mut h, 1..40);
    let before = file(dir.path())["habits"].clone();
    play(&m, &mut h, 40..320);
    for who in ["bob", "eve", "zoe", "10.0.0.10", "10.0.0.11", "10.0.0.12"] {
        assert!(is(who), "{who}");
    }
    play(&m, &mut h, 320..345);
    for who in ["bob", "zoe", "10.0.0.10", "10.0.0.12"] {
        assert!(is(who), "{who}");
    }
    assert!(
        !is("eve") && !is("10.0.0.11"),
        "they had 90 days to come back"
    );
    let after = file(dir.path())["habits"].clone();
    let first = |v: &Value, who: &str| {
        let all = v.as_array().unwrap().iter();
        let mine = all.filter(|h| h["key"].to_string().contains(who));
        let mine: Vec<Value> = mine.map(|h| h["locked"][0]["first"].clone()).collect();
        mine[0].clone()
    };
    for who in ["bob", "10.0.0.10"] {
        assert_eq!(first(&before, who), first(&after, who), "{who}");
    }
}

/// Quiet for a while, there once more, and then the sensor is away: the first quiet time
/// is over and does not count any more.
#[test]
fn a_new_sign_ends_the_silence() {
    let mut h = Home::default();
    let hour = |on: bool| {
        Some(if on {
            [100, 1 << 20, 100, 100, 100]
        } else {
            [0; 5]
        })
    };
    let days = |on: &dyn Fn(usize) -> bool| (0..260 * 24).map(|x| hour(on(x / 24))).collect();
    h.hosts.insert(host(10), days(&|d| d < 40 || d == 100));
    h.hosts.insert(host(11), days(&|_| true));
    unknown(&mut h, 101..201);
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    play(&m, &mut h, 1..240);
    assert!(learned(&m, dir.path(), "10.0.0.10"));
}

/// A day on the wall is not one of the days by which series are kept.
#[test]
fn a_name_tried_on_some_days_expires_in_every_time_zone() {
    for zone in [
        "Europe/Berlin",
        "America/New_York",
        "Pacific/Auckland",
        "Pacific/Honolulu",
    ] {
        let mut h = Home::default();
        h.accounts.insert(account("eve"), tried(|d| d < 5));
        h.accounts.insert(account("zoe"), tried(|_| true));
        let dir = tempfile::tempdir().unwrap();
        let m = memory(dir.path(), &Habits::default(), zone);
        play(&m, &mut h, 1..80);
        assert_eq!(m.status()["locked"], 2, "{zone}");
        play(&m, &mut h, 80..98);
        assert_eq!(m.status()["locked"], 1, "{zone}");
    }
}

/// The same with a real store: somebody deletes the series, and the habits stay.
#[test]
fn a_store_that_was_deleted_takes_no_account_away() {
    let dir = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let open = || {
        let mut site = site(&[]);
        site.witnesses.push(Witness {
            name: "wazuh".into(),
            tools: vec![Source::Wazuh],
            silent_secs: 2 * 3600,
        });
        let set = Settings {
            enabled: true,
            ..Settings::default()
        };
        let book = Book::open(dir.path(), set, site, now).unwrap();
        let m = Memory::open(dir.path(), Habits::default(), &book).unwrap();
        (book, m)
    };
    let day = |book: &Book, d: i64| {
        for h in 0..24 {
            let t = START + d * DAY + h * HOUR;
            let bob = (1..4).contains(&d) && h == 9;
            for who in [Some("zoe"), bob.then_some("bob")].into_iter().flatten() {
                let v = json!({"timestamp": "2026-12-01T10:00:00.000+0000",
                    "agent": {"name": "pc"}, "data": {"dstuser": who},
                    "rule": {"id": "1", "groups": ["authentication_failed"]}});
                let format = tw_ingest::Format::WazuhAlerts;
                let mut e = tw_ingest::read_line(format, &v.to_string()).unwrap();
                (e.ts_micros, e.end_micros) = (Some(t), Some(t));
                let line = (d * 100 + h * 2) as u64 + u64::from(who == "bob") + 1;
                assert!(book.see(("alerts", line), "wazuh", &e, t, now));
            }
        }
    };
    let look = |book: &Book, m: &Memory, d: i64| {
        while m.look(
            book,
            None,
            START + d * DAY + 23 * HOUR,
            now + Duration::from_secs(120 * d as u64),
        ) {}
        assert!(m.save());
        file(dir.path())["habits"].to_string().contains("bob")
    };
    let (book, m) = open();
    (0..30).for_each(|d| day(&book, d));
    assert!(look(&book, &m, 29));
    drop((book, m));
    for f in std::fs::read_dir(dir.path()).unwrap() {
        let f = f.unwrap().path();
        if !f.ends_with("habits.json") {
            let _ = std::fs::remove_dir_all(&f).or_else(|_| std::fs::remove_file(&f));
        }
    }
    let (book, m) = open();
    for d in 30..121 {
        day(&book, d);
        // Everything since the loss is known for 88 days on the 119th.
        let there = look(&book, &m, d);
        assert!(there || d > 115, "gone on day {d}");
    }
    (121..125).for_each(|d| day(&book, d));
    assert!(!look(&book, &m, 124));
}

#[test]
fn guests_are_not_in_the_file() {
    let now = Instant::now();
    let has = |dir: &Path| {
        let mut s = file(dir);
        // The rule that leaves them out is written down itself.
        s.as_object_mut().unwrap().remove("follow");
        s.to_string().contains("10.0.0.10")
    };
    let play = |dir: &Path, guests: &[&str]| {
        let (book, m) = open(dir, guests);
        (0..45).for_each(|d| see(&book, d, now));
        let wall = next(&book, 45, now);
        while m.look(&book, None, wall, now) {}
        let n = m.reports().reports.len();
        if n > 0 {
            m.accept(&host(10), PROVED, "ann", "works at night", wall)
                .unwrap();
        }
        assert!(m.save());
        book.work(now, true);
        while !book.saved_up_to(now) {
            book.work(now, true);
        }
        n
    };
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(play(dir.path(), &["10.0.0.10/32"]), 0);
    assert!(!has(dir.path()));
    assert_eq!(file(dir.path())["habits"].as_array().unwrap().len(), 1);
    // Named only after something was found and before it was stored.
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(play(dir.path(), &[]), 1);
    assert!(has(dir.path()));
    let (_, m) = open(dir.path(), &["10.0.0.10/32"]);
    assert_eq!(m.reports().reports, vec![]);
    assert!(m.save() && !has(dir.path()));
    // The other one keeps what is known of it.
    assert_eq!(file(dir.path())["habits"].as_array().unwrap().len(), 1);
}

#[test]
fn a_damaged_file_is_noticed() {
    let dir = tempfile::tempdir().unwrap();
    let m = memory(dir.path(), &Habits::default(), "UTC");
    let mut h = only("camera", 24, 40);
    play(&m, &mut h, 1..30);
    let good = std::fs::read(dir.path().join("habits.json")).unwrap();
    let put = |b: &[u8]| std::fs::write(dir.path().join("habits.json"), b).unwrap();
    let mut wrong: Value = serde_json::from_slice(&good).unwrap();
    wrong["habits"][0]["locked"][0]["first"]["hours"] = json!([]);
    for bad in [&good[..good.len() / 2], b"{}", wrong.to_string().as_bytes()] {
        put(bad);
        let (_, m) = open(dir.path(), &[]);
        assert_eq!(m.status()["bad_files"], 1);
        assert_eq!(m.status()["locked"], 0);
        assert_eq!(std::fs::read(dir.path().join("habits.bad")).unwrap(), bad);
        std::fs::remove_file(dir.path().join("habits.bad")).unwrap();
        // It may name a guest.
        put(bad);
        let (_, m) = open(dir.path(), &["10.0.9.0/24"]);
        assert_eq!(m.status()["bad_files"], 1);
        assert!(!dir.path().join("habits.bad").exists());
    }
    put(&good);
    let (_, m) = open(dir.path(), &[]);
    assert_eq!(
        (&m.status()["bad_files"], &m.status()["locked"]),
        (&json!(0), &json!(1))
    );
}

#[test]
fn settings_are_checked_and_it_can_be_switched_off() {
    assert_eq!(Habits::default().check(), Ok(()));
    let bad = |f: fn(&mut Habits)| {
        let mut s = Habits::default();
        f(&mut s);
        s.check().unwrap_err()
    };
    assert!(bad(|s| s.learn_days = 7).starts_with("learn_days"));
    assert!(bad(|s| s.known_days = 15).starts_with("known_days"));
    assert!(bad(|s| s.beyond_percent = f64::NAN).starts_with("beyond_percent"));
    assert!(bad(|s| s.hours = 337).starts_with("hours"));
    assert!(bad(|s| s.fit = 1.1).starts_with("fit"));
    assert!(bad(|s| s.least_events = 0).starts_with("least_events"));
    let dir = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let (book, _) = open(dir.path(), &[]);
    (0..3).for_each(|d| see(&book, d, now));
    let off = Habits {
        enabled: false,
        ..Habits::default()
    };
    let m = Memory::open(dir.path(), off, &book).unwrap();
    let wall = next(&book, 3, now);
    assert!(!m.look(&book, None, wall, now));
    assert!(m.status()["judged_to"].is_null());
}

/// One connection in each hour of `days`, of each of so many devices. From day `night` on
/// those of the first one are at night only, and more.
fn busy(book: &Book, hosts: u8, days: std::ops::Range<i64>, night: i64, now: Instant) {
    for h in days.start * 24..days.end * 24 {
        let t = START + h * HOUR;
        book.said(("stats", h as u64 + 1), "zeek", (t, Some(100)), t, now);
        for i in 0..hosts {
            let work = if i == 0 && h / 24 >= night {
                !(6..20).contains(&(h % 24))
            } else {
                (8..18).contains(&(h % 24))
            };
            for k in 0..if work { 8 } else { 0 } {
                let line = (h as u64 * 200 + u64::from(i)) * 10 + k + 1;
                let e = connection(i + 1, t, true);
                book.see(("conn", line), "zeek", &e, t + HOUR, now);
            }
        }
    }
}

/// A day takes long with many devices. An event waits for a part of it at most.
#[test]
fn events_are_taken_in_while_a_day_is_judged() {
    let dir = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let (book, m) = open(dir.path(), &[]);
    busy(&book, 100, 0..30, 99, now);
    let wall = next(&book, 30, now);
    let (stop, taken) = (AtomicBool::new(false), AtomicU64::new(0));
    let (mut days, mut least) = (0, u64::MAX);
    std::thread::scope(|s| {
        s.spawn(|| {
            while !stop.load(Ordering::Relaxed) {
                let n = taken.fetch_add(1, Ordering::Relaxed) + 1;
                book.see(("more", n), "zeek", &connection(1, wall, true), wall, now);
            }
        });
        let mut more = true;
        while more {
            let before = taken.load(Ordering::Relaxed);
            more = m.look(&book, None, wall, now);
            least = least.min(taken.load(Ordering::Relaxed) - before);
            days += 1;
        }
        stop.store(true, Ordering::Relaxed);
    });
    assert_eq!(days, 30);
    // One can be on its way when it begins, and one when it ends.
    assert!(least > 2, "only {least} got in");
}

/// Judged while events come in, also late ones for the days before, or all at rest: the
/// same is found, and the same is kept.
#[test]
fn what_comes_in_meanwhile_changes_no_day_that_is_over() {
    let play = |at_once: bool| {
        let dir = tempfile::tempdir().unwrap();
        let now = Instant::now();
        let (book, m) = open(dir.path(), &[]);
        busy(&book, 8, 0..45, 28, now);
        let wall = next(&book, 45, now);
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            if !at_once {
                s.spawn(|| {
                    let mut n = 0;
                    while !stop.load(Ordering::Relaxed) {
                        n += 1;
                        let i = (n % 200) as u8 + 1;
                        let e = connection(i, wall, n % 2 == 0);
                        book.see(("more", n), "zeek", &e, wall, now);
                        book.clock(wall, now);
                    }
                });
            }
            loop {
                let more = if at_once {
                    let copy = book.store();
                    m.look_at(&*copy, wall)
                } else {
                    m.look(&book, None, wall, now)
                };
                if !more {
                    break;
                }
            }
            stop.store(true, Ordering::Relaxed);
        });
        let c = m.reports();
        assert!(m.save());
        (c.reports, file(dir.path()))
    };
    let (told, kept) = play(true);
    assert_eq!(told.len(), 1, "{told:#?}");
    assert_eq!((told, kept), play(false));
}

/// The sensor and this machine share a clock that is ahead for a few hours, by 40 days or by
/// more than series are kept. What is locked stays, days that never were say nothing, and
/// what changes later is found on its day.
#[test]
fn a_clock_that_jumps_ahead_and_back() {
    for ahead in [40, 400] {
        let dir = tempfile::tempdir().unwrap();
        let start = Instant::now();
        let (book, m) = open(dir.path(), &[]);
        let at = |d: i64| start + Duration::from_secs(d as u64 * 86_400);
        let mut told = vec![];
        let mut look = |d: i64, wall: i64, now: Instant| {
            book.clock(wall, now);
            for _ in 0..1000 {
                if !m.look(&book, None, wall, now) {
                    break;
                }
            }
            let c = m.reports();
            m.stored(&c);
            told.extend(c.reports.into_iter().map(|r| (d, r)));
        };
        let day = |d: i64| {
            // The engine tells it the time twice a second.
            book.clock(START + d * DAY, at(d));
            see(&book, d, at(d));
            next(&book, d + 1, at(d + 1))
        };
        for d in 0..20 {
            let wall = day(d);
            look(d, wall, at(d + 1));
        }
        let first = |f: Value| f["habits"][0]["locked"][0]["first"].clone();
        assert!(m.save());
        let before = first(file(dir.path()));
        assert!(before.is_object());
        // For an hour and a half, on a day by which the last ones are over.
        let wall = next(&book, 20 + ahead, at(20));
        look(20, wall, at(20) + Duration::from_secs(300));
        for d in 20..45 {
            let wall = day(d);
            look(d, wall, at(d + 1));
            let judged = tw_signal_date(START + (d + 1) * DAY);
            assert_eq!(m.status()["judged_to"], judged.as_str(), "{ahead}");
        }
        assert!(m.save());
        assert_eq!(first(file(dir.path())), before, "{ahead}");
        assert_eq!(told.len(), 1, "{ahead}: {told:#?}");
        assert!((32..=37).contains(&told[0].0), "{ahead}: {}", told[0].0);
        assert_eq!(told[0].1.entity, "addr:10.0.0.10");
    }
}

/// What a person writes who has a report before him.
#[test]
fn devices_and_features_by_name() {
    for s in ["10.0.0.10", "addr:10.0.0.10", "::ffff:10.0.0.10"] {
        assert_eq!(Key::from_entity(s), Some(host(10)), "{s}");
    }
    assert_eq!(Key::from_entity("account:Ann"), Some(account("ann")));
    for s in [
        "",
        "ann",
        "account:",
        "10.0.0",
        "many:habit_changed",
        "habits:places",
    ] {
        assert_eq!(Key::from_entity(s), None, "{s}");
    }
    for f in life::FEATURES {
        assert_eq!(Feature::from_name(&f.name()), Some(f));
    }
    assert_eq!(Feature::BytesOut.name(), "bytes_out");
}

/// 45 days of `hosts` devices that all work by night from day 28 on, judged; what is told waits.
fn by_night_together(dir: &Path, hosts: u8) -> Value {
    let now = Instant::now();
    let (book, m) = open(dir, &[]);
    for h in 0..45 * 24 {
        let t = START + h * HOUR;
        book.said(("stats", h as u64 + 1), "zeek", (t, Some(100)), t, now);
        let day = (8..18).contains(&(h % 24));
        for i in 0..if day == (h < 28 * 24) { hosts } else { 0 } {
            for k in 0..8 {
                let line = (h as u64 * 200 + u64::from(i)) * 10 + k + 1;
                book.see(("conn", line), "zeek", &connection(i + 1, t, true), t, now);
            }
        }
    }
    let wall = next(&book, 45, now);
    while m.look(&book, None, wall, now) {}
    let _ = m.reports();
    assert!(m.save());
    file(dir)
}

/// Everything in the file but the rule that leaves them out, which is written down itself.
fn but_the_rule(dir: &Path) -> String {
    let mut f = file(dir);
    f.as_object_mut().unwrap().remove("follow");
    f.to_string()
}

/// A network for guests in which nobody ever was. Devices at home are known by their address
/// alone; an account may have been used by a guest, so it goes, and that is counted.
#[test]
fn naming_guests_takes_no_more_than_it_must_and_says_how_much() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = by_night_together(dir.path(), 1);
    let told = json!({"key": f["habits"][0]["key"], "at": START, "who": "ann", "why": "night",
        "what": []});
    let mut account = f["habits"][0].clone();
    account["key"] = json!({"account": "ann"});
    f["habits"].as_array_mut().unwrap().push(account.clone());
    let mut other = told.clone();
    other["key"] = account["key"].clone();
    f["accepted"] = json!([told, other]);
    std::fs::write(dir.path().join("habits.json"), f.to_string()).unwrap();
    // Nothing is left of the days in which the device was seen.
    std::fs::remove_dir_all(dir.path().join("series")).ok();
    for _ in 0..2 {
        let (_, m) = open(dir.path(), &["10.0.9.0/24"]);
        assert!(m.save());
        let now = file(dir.path());
        assert_eq!(now["habits"], json!([f["habits"][0]]));
        assert_eq!(now["accepted"], json!([told]));
        assert_eq!(now["notes"], f["notes"]);
        assert_eq!(now["reports"], f["reports"]);
        let s = m.status();
        let lost = json!({"devices": 0, "accounts": 1, "accepted": 1});
        assert_eq!(s["left_out"], lost, "{s}");
        assert_eq!(s["accepted"], 1);
    }
}

/// One of those in a report that waits becomes a guest. The others changed all the same.
#[test]
fn a_report_that_waits_is_told_without_the_guest() {
    let all = tempfile::tempdir().unwrap();
    let f = by_night_together(all.path(), 4);
    assert_eq!(
        f["reports"].as_array().unwrap().len(),
        1,
        "{}",
        f["reports"]
    );
    assert_eq!(f["reports"][0]["about"].as_array().unwrap().len(), 4);
    for (guests, entities) in [
        (&["10.0.0.2/32"][..], &["many:habit_changed"][..]),
        (
            &["10.0.0.2/32", "10.0.0.3/32"],
            &["addr:10.0.0.1", "addr:10.0.0.4"],
        ),
        (&["10.0.0.0/29"], &[]),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("habits.json"), f.to_string()).unwrap();
        let (_, m) = open(dir.path(), guests);
        let c = m.reports();
        let told: Vec<&str> = c.reports.iter().map(|r| r.entity.as_str()).collect();
        assert_eq!(told, entities);
        for r in &c.reports {
            assert_eq!(r.rule, PROVED);
            assert_eq!(r.ts_micros / DAY, f["reports"][0]["day"].as_i64().unwrap());
            let text = format!("{r:?}");
            assert!(text.contains("10.0.0.1") || text.contains("10.0.0.4"));
            for g in guests {
                assert!(!text.contains(g.split('/').next().unwrap()), "{text}");
            }
            if r.entity.starts_with("many") {
                assert!(r.summary.starts_with("3 devices"), "{}", r.summary);
                assert_eq!((r.observed, r.values.len()), (3, 3));
            } else {
                assert!(r.observed >= 60, "{r:?}");
            }
        }
        assert!(m.save());
        for g in guests {
            let a = g.split('/').next().unwrap();
            assert!(!but_the_rule(dir.path()).contains(a), "{a}");
        }
        m.stored(&c);
        assert!(m.reports().reports.is_empty());
    }
}

/// The clock of this machine is wrong when somebody accepts something. Behind, it would learn
/// from the days before the change was accepted.
#[test]
fn nothing_is_accepted_with_a_clock_that_is_behind() {
    let dir = tempfile::tempdir().unwrap();
    by_night_together(dir.path(), 1);
    let now = START + 45 * DAY + 2 * HOUR;
    let accept = |wall: i64| {
        let (_, m) = open(dir.path(), &[]);
        let r = m.accept(&host(1), PROVED, "ann", "night", wall);
        let anew = file(dir.path())["habits"][0]["locked"][0]["anew"].as_i64();
        (r, anew.map(|d| d - START / DAY))
    };
    for days in [2, 30, 5000] {
        let before = file(dir.path());
        let (r, _) = accept(now - days * DAY);
        let e = r.unwrap_err();
        assert!(e.contains("clock"), "{e}");
        assert_eq!(file(dir.path()), before);
    }
    // Midnight is not everywhere at once: a little is no reason to refuse.
    let (r, anew) = accept(now - DAY);
    assert!(r.is_ok());
    assert_eq!(anew, Some(46), "not a day that is over");
    let (r, anew) = accept(now);
    assert!(r.is_ok());
    assert_eq!(anew, Some(46));
    // After a long outage the days since then are still to be judged.
    let (r, anew) = accept(now + 60 * DAY);
    assert!(r.is_ok());
    assert_eq!(anew, Some(106));
}
