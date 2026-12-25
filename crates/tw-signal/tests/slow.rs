//! The gate of S3 for what leaves slowly: something that sends 2 percent of what a
//! device sends, for ten days, is told once; ordinary life is not. All of it is
//! generated.

mod home;

use home::*;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};
use tw_rules::Detection;
use tw_signal::{Absence, Book, Slow, Watcher};

/// How many homes; more with `SEEDS=40`.
fn seeds() -> u64 {
    let n = std::env::var("SEEDS").ok().and_then(|s| s.parse().ok());
    n.unwrap_or(3)
}

fn quiet() -> Absence {
    Absence {
        enabled: false,
        ..Absence::default()
    }
}

fn open(dir: &Path) -> (Book, Watcher) {
    let book = Book::open(dir, set(), site(), Instant::now()).unwrap();
    let w = Watcher::open(dir, quiet(), Slow::default(), &book).unwrap();
    (book, w)
}

/// Looks at the beginning of day `d`.
fn look(book: &Book, w: &Watcher, d: i64, now: Instant) -> Vec<Detection> {
    // The first event of the day tells that the one before is over.
    let t = START + d * DAY + HOUR;
    book.said((&format!("next{d}"), 1), "zeek", (t, Some(1000)), t, now);
    w.look(book, None, t, now + Duration::from_secs(d as u64 * 86400));
    let h = w.reports();
    w.stored(&h);
    h.reports
}

/// All reports, with the day on which each came.
fn play(all: &[Conn], days: i64) -> Vec<(i64, Detection)> {
    let dir = tempfile::tempdir().unwrap();
    let (book, w) = open(dir.path());
    let now = Instant::now();
    let mut out = vec![];
    for d in 0..days {
        see(&book, all, d, now);
        out.extend(look(&book, &w, d + 1, now).into_iter().map(|r| (d + 1, r)));
    }
    out
}

/// A device of each kind, with addresses from 10 on.
fn everybody(seed: u64, days: i64) -> Vec<Conn> {
    let all = KINDS.iter().enumerate();
    all.flat_map(|(i, k)| device(k, 10 + i as u8, seed * 100 + i as u64, days))
        .collect()
}

/// Days of the ten on which a device is there.
fn there(all: &[Conn], src: u8) -> usize {
    let mine = all.iter().filter(|c| c.src == src);
    let days: BTreeSet<i64> = mine.map(|c| (c.t - START) / DAY).collect();
    days.range(40..50).count()
}

#[test]
fn two_percent_to_one_address_for_ten_days_is_told_once() {
    let to = address(999);
    let (mut told_of, mut cases) = (0, 0);
    for seed in 0..seeds() {
        for (i, kind) in KINDS.iter().enumerate() {
            let src = 10 + i as u8;
            let all = device(kind, src, seed * 100 + i as u64, 55);
            let bytes = usual(&all, src, START + 40 * DAY) * 0.02;
            for how in [How::Even, How::Hidden, How::Once] {
                let mut r = Dice::new(seed);
                let more = theft(&all, src, (40, 10), bytes, how, true, &mut r);
                let with = [&all[..], &more].concat();
                let told = play(&with, 55);
                let mine: Vec<_> = (told.iter())
                    .filter(|(_, d)| d.summary.contains(&to))
                    .collect();
                assert!(mine.len() <= 1, "{seed} {kind} {how:?}: {told:#?}");
                cases += 1;
                told_of += mine.len();
                // Too little for a word, or switched off for too long.
                if bytes > 1.1e6 && there(&all, src) > 7 {
                    assert_eq!(mine.len(), 1, "{seed} {kind} {how:?} {bytes}: {told:#?}");
                }
                for (d, r) in mine {
                    let who = format!("addr:10.0.0.{src}");
                    assert_eq!((r.rule, &r.entity), ("slow_upload", &who));
                    assert!((46..=52).contains(d), "{kind} on day {d}");
                }
            }
        }
    }
    println!("{told_of} of {cases} were told");
    assert!(told_of * 2 > cases);
}

/// An address that always got something is only news when it gets more than twice as
/// much and a megabyte.
#[test]
fn an_address_that_was_used_before_has_to_get_twice_as_much() {
    let base = device("server", 10, 21, 55);
    let steady = |days, bytes| {
        let mut r = Dice::new(2);
        theft(&base, 10, days, bytes, How::Once, true, &mut r)
    };
    for (then, now, news) in [(4e6, 5.5e6, 0), (4e6, 16e6, 1), (0.1e6, 0.9e6, 0)] {
        let all = [&base[..], &steady((0, 40), then), &steady((40, 15), now)].concat();
        let told = play(&all, 55);
        assert_eq!(told.len(), news, "{then} and then {now}: {told:#?}");
        if let Some((_, r)) = told.first() {
            assert!(r.summary.contains("4.0 MB were usual"), "{}", r.summary);
        }
    }
}

/// A service that moves gets about as much at its new address. Whatever gets more
/// cannot hide behind one that stops.
#[test]
fn only_an_address_that_gets_as_much_takes_the_place_of_another() {
    let base = device("server", 10, 22, 55);
    let mut old = theft(&base, 10, (0, 40), 2e6, How::Once, true, &mut Dice::new(3));
    old.iter_mut().for_each(|c| c.dst = 998);
    for (now, news) in [(2.5e6, 0), (20e6, 1)] {
        let new = theft(&base, 10, (40, 15), now, How::Once, true, &mut Dice::new(4));
        let told = play(&[&base[..], &old, &new].concat(), 55);
        assert_eq!(told.len(), news, "{now}: {told:#?}");
    }
}

/// What goes to an address that was told is no news about the device as a whole.
#[test]
fn one_upload_is_one_report() {
    let mut all = device("camera", 10, 23, 60);
    let bytes = usual(&all, 10, START + 40 * DAY) * 0.3;
    let more = theft(
        &all,
        10,
        (40, 20),
        bytes,
        How::Once,
        true,
        &mut Dice::new(5),
    );
    all.extend(more);
    let told = play(&all, 60);
    assert_eq!(told.len(), 1, "{told:#?}");
    assert!(told[0].1.summary.contains(&address(999)));
}

/// So many bytes on each of these days, to the same address.
fn sends(base: &[Conn], days: std::ops::Range<i64>, bytes: f64, seed: u64) -> Vec<Conn> {
    let days = (days.start, days.end - days.start);
    theft(base, 10, days, bytes, How::Once, true, &mut Dice::new(seed))
}

/// Whoever is told with a little cannot send a lot behind it.
#[test]
fn an_upload_that_outgrows_its_report_is_told_again() {
    let base = device("server", 10, 27, 90);
    let little = sends(&base, 40..60, 1.5e6, 1);
    let to = address(999);
    for (bytes, news) in [(4e6, 1), (1e9, 2)] {
        let told = play(
            &[&base[..], &little, &sends(&base, 60..90, bytes, 2)].concat(),
            90,
        );
        let mine: Vec<_> = told.iter().filter(|x| x.1.summary.contains(&to)).collect();
        assert_eq!(mine.len(), news, "{bytes}: {told:#?}");
        if let Some((d, r)) = mine.get(1) {
            assert!((65..=68).contains(d), "{d}");
            assert!(
                r.summary.contains("1.5 MB were reported before"),
                "{}",
                r.summary
            );
        }
    }
    // One odd day is no growth, even a very large one, while the look still finds it.
    let odd = sends(&base, 49..50, 1e9, 2);
    let steady = sends(&base, 40..90, 1.5e6, 1);
    let told = play(&[&base[..], &steady, &odd].concat(), 90);
    assert_eq!(told.len(), 1, "{told:#?}");
}

/// The same for a device that sends to a new address each time.
#[test]
fn a_device_that_outgrows_its_report_is_told_again() {
    let base = device("plug", 10, 28, 90);
    let send = |days, bytes| {
        let mut r = Dice::new(3);
        theft(&base, 10, days, bytes, How::Even, false, &mut r)
    };
    let little = send((40, 20), 3e6);
    let first = play(&[&base[..], &little].concat(), 60);
    let told = play(&[&base[..], &little, &send((60, 30), 1e9)].concat(), 90);
    assert_eq!((first.len(), told.len()), (1, 2), "{told:#?}");
    assert!(told[1].1.summary.contains("in all, where"), "{told:#?}");
}

/// A backup whose size differs a lot from day to day is told, and then it is known.
#[test]
fn a_backup_that_varies_is_told_once() {
    let mut told = BTreeMap::new();
    for seed in 0..seeds() * 4 {
        let mut all = device("server", 10, 700 + seed, 120);
        let (mut r, mut own) = (Dice::new(seed), vec![]);
        for d in 40..120 {
            let bytes = r.mb(200.0, 0.8);
            own.extend(sends(&all, d..d + 1, bytes, seed * 1000 + d as u64));
        }
        all.extend(own);
        let to = address(999);
        let mine = play(&all, 120);
        let n = mine.iter().filter(|x| x.1.summary.contains(&to)).count();
        *told.entry(n).or_insert(0) += 1;
    }
    println!("reports about one backup, and how often: {told:?}");
    assert_eq!(told.keys().copied().collect::<Vec<_>>(), [1]);
}

/// Killed around the second report; and the notes of an older version, which did not
/// say how much was told.
#[test]
fn growth_is_told_once_over_a_kill_and_an_update() {
    let base = device("server", 10, 27, 90);
    let little = sends(&base, 40..60, 1.5e6, 1);
    let all = [&base[..], &little, &sends(&base, 60..90, 1e9, 2)].concat();
    let id = |r: &Detection| (r.entity.clone(), r.ts_micros, r.summary.clone());
    let want: BTreeSet<_> = play(&all, 90).iter().map(|x| id(&x.1)).collect();
    assert_eq!(want.len(), 2);
    let now = Instant::now();
    for update in [None, Some(55), Some(80)] {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("absence.json");
        let (mut got, mut all_of_them) = (BTreeSet::new(), 0);
        for d in 0..90 {
            let (book, _) = open(dir.path());
            see(&book, &all, d, now);
            book.work(now, true);
            let t = START + (d + 1) * DAY + HOUR;
            book.said((&format!("next{}", d + 1), 1), "zeek", (t, Some(1)), t, now);
            // Killed before it is written, before it is stored, and after that.
            for step in 0..3 {
                let w = Watcher::open(dir.path(), quiet(), Slow::default(), &book).unwrap();
                w.look(&book, None, t, now);
                if step == 0 {
                    continue;
                }
                let h = w.reports();
                got.extend(h.reports.iter().map(id));
                all_of_them += h.reports.len();
                if step == 2 {
                    w.stored(&h);
                    assert!(w.save());
                }
            }
            if update == Some(d) {
                let b = std::fs::read(&file).unwrap();
                let mut s: serde_json::Value = serde_json::from_slice(&b).unwrap();
                for n in s["notes"].as_array_mut().unwrap() {
                    assert!(n.as_object_mut().unwrap().remove("sent").is_some());
                }
                std::fs::write(&file, s.to_string()).unwrap();
            }
        }
        // Each was handed out before and after the kill, and not after it was stored.
        assert_eq!(all_of_them, 4, "{update:?}");
        assert_eq!(got, want, "{update:?}");
    }
}

/// When a device came on its first day is not known. A lone packet in its name must
/// not make that day look whole, and so be the one that is missing to judge it.
#[test]
fn a_lone_packet_does_not_make_the_first_day_whole() {
    let base = device("plug", 10, 29, 40);
    let real: Vec<Conn> = (base.into_iter())
        .filter(|c| c.t >= START + 5 * DAY + 12 * HOUR)
        .collect();
    let lone = Conn {
        t: START + 5 * DAY,
        src: 10,
        dst: 999,
        out: 0,
        back: 0,
        tcp: true,
        whole: false,
    };
    // The first day on which enough is known.
    let judged = |all: &[Conn]| {
        let dir = tempfile::tempdir().unwrap();
        let (book, w) = open(dir.path());
        let now = Instant::now();
        (0..40).find(|d| {
            see(&book, all, *d, now);
            look(&book, &w, d + 1, now);
            w.status()["uploads"]["judged"] == 1
        })
    };
    let without = judged(&real);
    assert!(without.is_some());
    assert_eq!(judged(&[&[lone][..], &real].concat()), without);
}

/// It grows for ten weeks to 70 times as much: that is a handful of reports. When it
/// comes back after more than a month, that is news, too.
#[test]
fn what_goes_on_is_told_once_and_again_after_a_long_break() {
    let base = device("plug", 10, 26, 150);
    let mut all = base.clone();
    let mut r = Dice::new(9);
    for d in 40..110 {
        let bytes = 2e6 * (d - 39) as f64;
        all.extend(theft(&base, 10, (d, 1), bytes, How::Once, false, &mut r));
    }
    let told = play(&all, 110);
    assert!((2..=4).contains(&told.len()), "{told:#?}");
    let mut all = base.clone();
    for from in [40, 100] {
        all.extend(theft(&base, 10, (from, 10), 9e6, How::Once, true, &mut r));
    }
    let told = play(&all, 115);
    assert_eq!(told.len(), 2, "{told:#?}");
}

/// More pairs than there is room for, all of them made up.
#[test]
fn a_flood_of_made_up_pairs_hides_no_upload() {
    let mut all = device("plug", 10, 24, 55);
    let more = theft(&all, 10, (40, 10), 5e6, How::Once, true, &mut Dice::new(6));
    all.extend(more);
    let mut r = Dice::new(7);
    for d in 0..55 {
        for i in 0..60 {
            all.push(Conn {
                t: START + d * DAY + r.0.range(0, 86_000) as i64 * SECOND,
                src: 10,
                dst: 60_000 + (d * 60 + i) as u32,
                out: 500,
                back: 0,
                tcp: true,
                whole: false,
            });
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let mut set = set();
    set.pairs = 40;
    let now = Instant::now();
    let book = Book::open(dir.path(), set, site(), now).unwrap();
    let w = Watcher::open(dir.path(), quiet(), Slow::default(), &book).unwrap();
    let mut told = vec![];
    for d in 0..55 {
        see(&book, &all, d, now);
        told.extend(look(&book, &w, d + 1, now));
    }
    assert!(book.store().status()["kinds"]["pair"]["days_without_room"].as_u64() > Some(20));
    assert_eq!(told.len(), 1, "{told:#?}");
    assert!(told[0].summary.contains(&address(999)));
}

/// On some days the sensor ran, but not when it happened.
#[test]
fn a_day_that_was_partly_seen_is_no_quiet_day() {
    let mut all = device("plug", 10, 25, 55);
    let mut more = theft(&all, 10, (40, 10), 5e6, How::Once, true, &mut Dice::new(8));
    more.iter_mut()
        .for_each(|c| c.t = c.t / DAY * DAY + 20 * HOUR);
    all.extend(more);
    let dir = tempfile::tempdir().unwrap();
    let (book, w) = open(dir.path());
    let now = Instant::now();
    let mut told = vec![];
    for d in 0..55 {
        if (43..46).contains(&d) {
            let noon = START + d * DAY + 12 * HOUR;
            let half: Vec<Conn> = all.iter().filter(|c| c.t < noon).copied().collect();
            see_until(&book, &half, d, 24, now);
        } else {
            see(&book, &all, d, now);
        }
        told.extend(look(&book, &w, d + 1, now));
    }
    assert_eq!(told.len(), 1, "{told:#?}");
}

/// Without an address to hold on to it takes hours that were empty, or more.
#[test]
fn a_new_address_each_time_is_found_by_the_hours_and_by_the_days() {
    for seed in 0..seeds() {
        for (kind, how, share, says) in [
            ("server", How::Even, 0.02, "used to be empty"),
            ("phone", How::Even, 0.02, "used to be empty"),
            ("camera", How::Once, 0.2, "on three of four days"),
            ("server", How::Once, 0.5, "on three of four days"),
        ] {
            let mut all = device(kind, 10, 700 + seed, 55);
            let bytes = usual(&all, 10, START + 40 * DAY) * share;
            all.extend(theft(
                &all,
                10,
                (40, 10),
                bytes,
                how,
                false,
                &mut Dice::new(seed),
            ));
            let told = play(&all, 55);
            let mine = told.iter().filter(|(_, r)| r.summary.contains(says));
            assert_eq!(mine.count(), 1, "{seed} {kind}: {told:#?}");
        }
    }
}

/// What a forger on the network can send: anything from anybody, but no side of it
/// answers. Over UDP both sides can be faked.
fn forged(r: &mut Dice, src: u8, days: std::ops::Range<i64>, each_day: u64) -> Vec<Conn> {
    let mut out = vec![];
    for d in days {
        for _ in 0..each_day {
            let tcp = r.often(0.5);
            out.push(Conn {
                t: START + d * DAY + r.0.range(0, 86_000) as i64 * SECOND,
                src,
                dst: if r.often(0.5) {
                    999
                } else {
                    r.0.range(50_000, 120_000) as u32
                },
                out: r.0.range(0, 40_000_000),
                back: 500,
                tcp,
                whole: false,
            });
        }
    }
    out
}

#[test]
fn a_forger_can_add_reports_and_take_none_away() {
    let proved = |told: &[(i64, Detection)]| -> Vec<(i64, String, String)> {
        let all = told.iter().filter(|(_, r)| r.rule == "slow_upload");
        all.map(|(d, r)| (*d, r.entity.clone(), r.summary.clone()))
            .collect()
    };
    let mut added = 0;
    for seed in 0..seeds().div_ceil(3) {
        for (kind, how, one) in [
            ("server", How::Once, true),
            ("phone", How::Even, false),
            ("camera", How::Hidden, true),
        ] {
            let mut all = device(kind, 10, 800 + seed, 55);
            let bytes = usual(&all, 10, START + 40 * DAY) * 0.02;
            all.extend(theft(
                &all,
                10,
                (40, 10),
                bytes,
                how,
                one,
                &mut Dice::new(seed),
            ));
            let without = play(&all, 55);
            assert_eq!(proved(&without).len(), 1, "{kind}: {without:#?}");
            // Before, to make it look usual; while it goes on; and all the time.
            for when in [0..40, 40..55, 0..55, 30..42] {
                let mut r = Dice::new(seed + 7);
                let with = [&all[..], &forged(&mut r, 10, when.clone(), 40)].concat();
                let told = play(&with, 55);
                assert_eq!(proved(&told), proved(&without), "{kind} {when:?}");
                added += told.len() - 1;
            }
        }
    }
    println!("{added} reports over UDP were added by the forger");
    assert!(added > 0, "the forger did something");
}

/// The sensor only listens. Whoever sends both sides of a connection past it is
/// believed, and can hide an upload before it begins or as it begins. This shows how
/// little that takes.
#[test]
fn limit_both_sides_forged_hide_an_upload() {
    let base = device("server", 10, 41, 55);
    let bytes = 60e6;
    let mut all = base.clone();
    all.extend(theft(
        &base,
        10,
        (40, 10),
        bytes,
        How::Once,
        true,
        &mut Dice::new(1),
    ));
    let to = address(999);
    let told = |more: &[Conn]| {
        let all = [&all[..], more].concat();
        play(&all, 55).iter().any(|(_, r)| r.summary.contains(&to))
    };
    let fake = |d: i64, dst: u32| Conn {
        t: START + d * DAY + 5 * HOUR,
        src: 10,
        dst,
        out: bytes as u64,
        back: 500,
        tcp: true,
        whole: true,
    };
    assert!(told(&[]));
    // To the same address, before. One a day is an upload itself, and told.
    let every =
        |step: i64, n: i64| -> Vec<Conn> { (1..=n).map(|i| fake(40 - i * step, 999)).collect() };
    assert!(told(&every(1, 20)));
    // On each third day it is not, and makes it look usual.
    let least = (1..=12).find(|n| !told(&every(3, *n)));
    // One a day to another address that stops when it begins: a service that moved.
    let moved = |n: i64| (40 - n..40).map(|d| fake(d, 998)).collect::<Vec<_>>();
    let instead = (1..=20).find(|n| !told(&moved(*n)));
    println!("hidden by {least:?} forged connections to the address, or {instead:?} to another");
    assert!(least.is_some() && instead.is_some());
    // Begun at the same time or later they hide nothing.
    let after: Vec<Conn> = (40..55).map(|d| fake(d, 998)).collect();
    assert!(told(&after));
}

/// A sensor that is off for days is no quiet time, and coming back is no growth.
#[test]
fn days_without_a_sensor_say_nothing() {
    let run = |all: &[Conn], off: std::ops::Range<i64>| {
        let dir = tempfile::tempdir().unwrap();
        let (book, w) = open(dir.path());
        let now = Instant::now();
        let mut out = vec![];
        for d in (0..60).filter(|d| !off.contains(d)) {
            see(&book, all, d, now);
            out.extend(look(&book, &w, d + 1, now));
        }
        out
    };
    // Not the camera: if the address of its service changes meanwhile, nobody can see
    // that one took the place of the other.
    let mut all = everybody(31, 60);
    all.retain(|c| c.src != 13);
    for off in [20..30, 38..47, 45..50] {
        assert_eq!(run(&all, off.clone()), vec![], "{off:?}");
    }
    // It goes on for longer than the sensor is away.
    let mut all = device("server", 14, 5, 60);
    let bytes = usual(&all, 14, START + 40 * DAY) * 0.02;
    let more = theft(
        &all,
        14,
        (40, 14),
        bytes,
        How::Once,
        true,
        &mut Dice::new(1),
    );
    all.extend(more);
    let told = run(&all, 43..48);
    assert_eq!(told.len(), 1, "{told:#?}");
    assert!(told[0].summary.contains(&address(999)));
}

#[test]
fn nothing_is_said_before_enough_is_known() {
    // It has been there from the first day on: that is what is usual here.
    let mut all = device("server", 10, 3, 60);
    let bytes = usual(&all, 10, START + 60 * DAY) * 0.02;
    let more = theft(&all, 10, (0, 60), bytes, How::Once, true, &mut Dice::new(1));
    all.extend(more);
    assert_eq!(play(&all, 60), vec![]);
    // A device that came a few days ago.
    let new: Vec<Conn> = device("camera", 10, 4, 60)
        .into_iter()
        .filter(|c| c.t >= START + 45 * DAY)
        .collect();
    let all = [&device("plug", 11, 4, 60)[..], &new].concat();
    assert_eq!(play(&all, 60), vec![]);
    // One that is known for longer than a week and not for two.
    let mut all = device("server", 10, 6, 55);
    all.retain(|c| c.t >= START + 31 * DAY);
    let more = theft(&all, 10, (45, 10), 1e7, How::Once, true, &mut Dice::new(1));
    all.extend(more);
    let all = [&device("plug", 11, 4, 55)[..], &all].concat();
    assert_eq!(play(&all, 55), vec![]);
}

/// Killed after each step: every report gets out, always as the same one.
#[test]
fn a_kill_at_any_moment_loses_and_doubles_nothing() {
    let mut all = vec![];
    for (i, kind) in ["server", "phone"].iter().enumerate() {
        let src = 10 + i as u8;
        let mut one = device(kind, src, 60 + i as u64, 56);
        let bytes = usual(&one, src, START + 40 * DAY) * 0.05;
        let from = 40 + 2 * i as i64;
        let more = theft(
            &one,
            src,
            (from, 12),
            bytes,
            How::Once,
            true,
            &mut Dice::new(1),
        );
        one.extend(more);
        all.extend(one);
    }
    let id = |r: &Detection| (r.rule, r.entity.clone(), r.ts_micros);
    let want: BTreeSet<_> = play(&all, 56).iter().map(|(_, r)| id(r)).collect();
    assert_eq!(want.len(), 2);
    let dir = tempfile::tempdir().unwrap();
    let mut r = Dice::new(9);
    let now = Instant::now();
    let mut index: BTreeMap<_, Vec<String>> = BTreeMap::new();
    for d in 0..56 {
        let (book, w) = open(dir.path());
        see(&book, &all, d, now);
        book.work(now, true);
        let t = START + (d + 1) * DAY + HOUR;
        book.said((&format!("next{}", d + 1), 1), "zeek", (t, Some(1)), t, now);
        for _ in 0..4 {
            let w = Watcher::open(dir.path(), quiet(), Slow::default(), &book).unwrap();
            w.look(&book, None, t, now);
            let step = r.0.range(0, 3);
            if step == 0 {
                continue;
            }
            let h = w.reports();
            if step > 1 {
                for x in &h.reports {
                    index.entry(id(x)).or_default().push(x.summary.clone());
                }
            }
            if step > 2 {
                w.stored(&h);
                w.save();
            }
        }
        drop(w);
    }
    // What was not stored by then is still in the file.
    let (_, w) = open(dir.path());
    for x in w.reports().reports {
        index.entry(id(&x)).or_default().push(x.summary);
    }
    assert_eq!(index.keys().cloned().collect::<BTreeSet<_>>(), want);
    for v in index.values() {
        assert!(v.iter().all(|x| *x == v[0]), "{v:#?}");
    }
}

#[test]
fn guests_are_in_no_report() {
    let mut all = device("server", 10, 5, 55);
    let bytes = usual(&all, 10, START + 40 * DAY) * 0.05;
    let more = theft(
        &all,
        10,
        (40, 10),
        bytes,
        How::Once,
        true,
        &mut Dice::new(1),
    );
    all.extend(more);
    let guest = || {
        let mut s = site();
        let d = tw_device::Settings {
            guest_networks: vec!["10.0.0.10/32".parse().unwrap()],
            ..tw_device::Settings::default()
        };
        s.guests = tw_device::Guests::new(&d, &s.internal);
        s
    };
    let now = Instant::now();
    let dir = tempfile::tempdir().unwrap();
    let book = Book::open(dir.path(), set(), guest(), now).unwrap();
    let w = Watcher::open(dir.path(), quiet(), Slow::default(), &book).unwrap();
    for d in 0..55 {
        see(&book, &all, d, now);
        assert_eq!(look(&book, &w, d + 1, now), vec![]);
    }
    // Named only after something was found and before it was stored.
    let dir = tempfile::tempdir().unwrap();
    let (book, w) = open(dir.path());
    for d in 0..50 {
        see(&book, &all, d, now);
    }
    book.said(
        ("next", 1),
        "zeek",
        (START + 50 * DAY + HOUR, Some(1)),
        START + 50 * DAY + HOUR,
        now,
    );
    w.look(&book, None, START + 50 * DAY + HOUR, now);
    assert_eq!(w.reports().reports.len(), 1);
    book.work(now, true);
    let file = dir.path().join("absence.json");
    // The network of guests itself is written down, with its length.
    let has = || {
        let s = std::fs::read_to_string(&file).unwrap();
        s.contains("addr:10.0.0.10") || s.contains("\"10.0.0.10\"") || s.contains("10.0.0.10 ")
    };
    assert!(has());
    let book = Book::open(dir.path(), set(), guest(), now).unwrap();
    let w = Watcher::open(dir.path(), quiet(), Slow::default(), &book).unwrap();
    assert_eq!(w.reports().reports, vec![]);
    assert!(w.save() && !has());
}

/// The same change everywhere, such as a new program for backups.
#[test]
fn many_on_one_day_are_one_report_that_names_all() {
    let mut all = vec![];
    for i in 0..4 {
        let mut one = device("server", 10 + i, 90 + u64::from(i), 55);
        let mut r = Dice::new(1);
        one.extend(theft(&one, 10 + i, (40, 15), 2e8, How::Once, true, &mut r));
        all.extend(one);
    }
    let told = play(&all, 55);
    assert_eq!(told.len(), 1, "{told:#?}");
    let r = &told[0].1;
    assert_eq!(r.entity, "many:slow_upload");
    for i in 0..4 {
        assert!(
            r.summary.contains(&format!("10.0.0.{}: ", 10 + i)),
            "{}",
            r.summary
        );
    }
}

#[test]
fn settings_are_checked_and_it_can_be_switched_off() {
    assert_eq!(Slow::default().check(), Ok(()));
    let bad = |f: fn(&mut Slow)| {
        let mut s = Slow::default();
        f(&mut s);
        s.check().unwrap_err()
    };
    assert!(bad(|s| s.days = 15).starts_with("days"));
    assert!(bad(|s| s.address_days = 0).starts_with("address_days"));
    assert!(bad(|s| s.least_mb = f64::NAN).starts_with("least_mb"));
    assert!(bad(|s| s.hours_share = 0.0).starts_with("hours_share"));
    let dir = tempfile::tempdir().unwrap();
    let off = Slow {
        enabled: false,
        ..Slow::default()
    };
    let book = Book::open(dir.path(), set(), site(), Instant::now()).unwrap();
    let w = Watcher::open(dir.path(), quiet(), off, &book).unwrap();
    see(&book, &device("plug", 10, 1, 2), 0, Instant::now());
    look(&book, &w, 1, Instant::now());
    // What is missing is told by the other half, which is off here.
    w.unusable("zeek", 100, 60, "x", START + DAY);
    assert_eq!(w.reports().reports, vec![]);
    assert!(w.status()["uploads"].is_null());
}

#[test]
fn ordinary_life_is_quiet() {
    let mut n = BTreeMap::new();
    for seed in 0..seeds() {
        for (d, r) in play(&everybody(seed + 500, 80), 80) {
            println!("home {seed}, day {d}: {}", r.summary);
            *n.entry(r.entity).or_insert(0) += 1;
        }
    }
    let all: usize = n.values().sum();
    println!("{all} reports from {} homes in 80 days each", seeds());
    assert!(all as u64 <= seeds() / 3, "{n:?}");
}
