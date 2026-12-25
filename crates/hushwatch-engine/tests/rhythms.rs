//! Devices that ask somebody outside at regular times: what is reported, what is
//! not, and what somebody who forges packets can do about it.

mod home;

use home::*;
use hushwatch_engine::rhythms::{Settings, State, What};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;
use tw_event::Event;
use tw_testgen::message::Rng;

const VICTIM: &str = "10.0.0.2";
/// The same in the generated home.
const AT_HOME: &str = "fd00::2";
const ADDRESS: &str = "198.51.100.7";

/// Nothing is learned first, so everything is new.
fn at_once() -> Settings {
    Settings {
        learn_days: 0,
        ..Settings::default()
    }
}

fn three_days() -> Settings {
    Settings {
        learn_days: 3,
        ..Settings::default()
    }
}

/// The file after three days of learning.
fn learned() -> &'static [u8] {
    static ONCE: OnceLock<Vec<u8>> = OnceLock::new();
    ONCE.get_or_init(|| {
        let d = tempfile::tempdir().unwrap();
        let mut s = Sim::new(d.path(), three_days());
        s.run(&home::home(0, 3));
        assert!(s.log.is_empty(), "while learning: {:?}", s.log);
        s.save();
        std::fs::read(d.path().join("rhythms.json")).unwrap()
    })
}

fn after_learning(dir: &Path) -> Sim {
    std::fs::write(dir.join("rhythms.json"), learned()).unwrap();
    Sim::new(dir, three_days())
}

fn beacon(secs: f64, jitter: f64, grid: bool) -> Beacon {
    Beacon { secs, jitter, grid }
}

/// Connections to one address that are answered, or are not.
fn plain(times: &[i64], src: &str, dst: &str, history: &str) -> Vec<(i64, Event)> {
    let one = |t: &i64| (*t, conn(*t, src, dst, "tcp", 8080, history));
    times.iter().map(one).collect()
}

fn sorted(mut v: Vec<(i64, Event)>) -> Vec<(i64, Event)> {
    v.sort_by_key(|e| e.0);
    v
}

/// The gate: every beat goes to another address, and the home goes on around it.
#[test]
fn a_beacon_with_rotating_addresses_is_caught_by_fingerprint_and_timing() {
    for (secs, jitter, grid, most) in [
        (60.0, 0.0, false, 10),
        (60.0, 0.3, false, 30),
        (60.0, 0.3, true, 45),
        (3600.0, 0.1, false, 15),
        (3600.0, 0.3, true, 45),
    ] {
        let d = tempfile::tempdir().unwrap();
        let mut s = after_learning(d.path());
        let from = START + 3 * DAY + 8 * HOUR;
        let at = beacon(secs, jitter, grid).times(&mut Rng::new(3), from, most);
        let mut all = home::home(3, 6);
        for (n, t) in at.iter().enumerate() {
            all.extend(whole(*t, AT_HOME, &rotating(n), IMPLANT));
        }
        all.retain(|e| e.0 <= at[most - 1] + HOUR / 60);
        s.run(&sorted(all));
        let what = format!("{secs} s, {jitter}, {grid}");
        let found = s.reports("regular_contact", AT_HOME);
        let mine: Vec<_> = found
            .iter()
            .filter(|d| d.summary.contains(IMPLANT))
            .collect();
        assert_eq!(mine.len(), 1, "{what}: {found:?}");
        let d = mine[0];
        assert!(d.observed >= 6 && d.observed <= most, "{what}: {d:?}");
        assert!(d.summary.contains("addresses") && d.values.len() >= 6);
        assert!(!d.evidence.is_empty(), "{what}");
        assert_eq!(d.evidence[0]["tls"]["ja4"], IMPLANT, "{what}");
        // No address was asked twice, so none could tell.
        let by_address = |d: &&&tw_rules::Detection| d.summary.contains("2001:db8:6:");
        assert_eq!(found.iter().filter(by_address).count(), 0, "{what}");
    }
}

#[test]
fn what_was_there_before_is_usual_and_listed_and_said_once() {
    let d = tempfile::tempdir().unwrap();
    let mut s = after_learning(d.path());
    let usual = |s: &Sim, from: &str, print: bool| {
        s.book.found().iter().any(|(k, f)| {
            let p = matches!(k.what, What::Print(_));
            f.state == State::Usual && k.from.to_string() == from && p == print
        })
    };
    // Updates and the television by fingerprint, the camera by address.
    assert!(usual(&s, "fd00::1", true) && usual(&s, "fd00::5", true));
    assert!(usual(&s, "fd00::6", false) && usual(&s, "fd00::12", false));
    s.run(&home::home(3, 8));
    let told = s.reports("regular_contacts_learned", "network");
    assert_eq!(told.len(), 1);
    assert!(told[0].observed >= 14, "{told:?}");
    // Only the time servers that changed are new.
    let new = s.reports("regular_contact", "");
    assert!(new.iter().all(|d| d.summary.contains("udp 123")), "{new:?}");
    assert!(!new.is_empty() && new.len() <= 6, "{new:?}");
}

#[test]
fn one_beacon_is_one_report() {
    let d = tempfile::tempdir().unwrap();
    let mut s = Sim::new(d.path(), at_once());
    let at = beacon(300.0, 0.1, false).times(&mut Rng::new(1), START, 100);
    let all = at.iter().flat_map(|t| whole(*t, VICTIM, ADDRESS, IMPLANT));
    s.run(&sorted(all.collect()));
    assert_eq!(s.reports("regular_contact", "").len(), 1, "{:?}", s.index);
    let same = |f: &(_, hushwatch_engine::rhythms::Found)| f.1.state == State::Same;
    assert_eq!(s.book.found().iter().filter(|f| same(f)).count(), 1);
    // Another period of the same program is something new.
    let from = at[99] + HOUR;
    let at = beacon(40.0, 0.1, false).times(&mut Rng::new(1), from, 200);
    let all = at.iter().flat_map(|t| whole(*t, VICTIM, ADDRESS, IMPLANT));
    s.run(&sorted(all.collect()));
    assert_eq!(s.reports("regular_contact", "").len(), 2, "{:?}", s.index);
}

#[test]
fn an_address_that_many_use_is_listed_and_not_reported() {
    // Three devices, on three days each, with whole connections or without.
    for (devices, days, history, common) in [
        (3, 3, "ShADadFf", true),
        (2, 3, "ShADadFf", false),
        (3, 2, "ShADadFf", false),
        (3, 3, "S", false),
        (3, 3, "Sh", false),
        (200, 9, "S", false),
    ] {
        let d = tempfile::tempdir().unwrap();
        let mut s = Sim::new(d.path(), at_once());
        let mut all = vec![];
        for day in 0..days {
            for n in 0..devices {
                let t = START + day * DAY + n * 977 * SECOND;
                all.extend(plain(&[t], &format!("10.0.1.{n}"), ADDRESS, history));
            }
        }
        let from = START + 9 * DAY + HOUR;
        let at = beacon(600.0, 0.1, false).times(&mut Rng::new(2), from, 40);
        // By address and by fingerprint, with others between them.
        all.extend(at.iter().flat_map(|t| whole(*t, VICTIM, ADDRESS, IMPLANT)));
        all.extend(plain(&at, "10.0.0.3", ADDRESS, "ShADad"));
        s.run(&sorted(all));
        let what = format!("{devices} {days} {history}");
        let n = s.reports("regular_contact", "").len();
        assert_eq!(n, if common { 0 } else { 2 }, "{what}: {:?}", s.index);
        let found = s.book.found();
        let listed = found.iter().filter(|f| f.1.state == State::Common);
        assert_eq!(listed.count(), if common { 2 } else { 0 }, "{what}");
    }
}

/// Packets in the name of a device that nobody answers.
fn forged(r: &mut Rng, from: i64, to: i64, secs: f64, dst: &str) -> Vec<(i64, Event)> {
    let mut out = vec![];
    let mut t = from;
    while t < to {
        out.extend(plain(&[t], VICTIM, dst, "S"));
        t += wait(r, secs);
    }
    out
}

#[test]
fn forged_packets_take_no_report_away() {
    for seed in 0..12 {
        let mut r = Rng::new(seed);
        let secs = [60.0, 300.0, 1800.0][seed as usize % 3];
        let from = START + 4 * DAY;
        let at = beacon(secs, 0.3, seed % 2 == 0).times(&mut r, from, 60);
        let end = at[59] + HOUR;
        let real = plain(&at, VICTIM, ADDRESS, "ShADad");
        let mut more = vec![];
        // Noise at the same address, before and meanwhile.
        more.extend(forged(&mut r, from - DAY / 4, end, secs / 4.0, ADDRESS));
        // The same beat, as if it were usual, while everything is learned; from
        // somebody else, too, so that the address looks common.
        for n in 0..5 {
            let src = if n == 0 {
                VICTIM.into()
            } else {
                format!("10.0.1.{n}")
            };
            let t: Vec<i64> = (0..2000).map(|i| START + i * (secs * 1e6) as i64).collect();
            let t: Vec<i64> = t.into_iter().filter(|t| *t < START + 3 * DAY).collect();
            more.extend(plain(&t, &src, ADDRESS, "S"));
        }
        // Events from tomorrow.
        for t in &at {
            more.push((*t, conn(*t + DAY, VICTIM, ADDRESS, "tcp", 8080, "ShADad")));
        }
        // Many addresses that take all the room there is.
        for i in 0..3000 {
            let src = format!("fd00::2:{}", i % 200);
            more.extend(plain(
                &[from - HOUR + i * SECOND],
                &src,
                &outside(8, i as u64),
                "S",
            ));
        }
        let set = Settings {
            groups: 400,
            ..three_days()
        };
        let run = |all: Vec<(i64, Event)>| {
            let d = tempfile::tempdir().unwrap();
            let mut s = Sim::new(d.path(), set.clone());
            // Learning lasts as long either way.
            let days: Vec<i64> = (0..4).map(|d| START + d * DAY).collect();
            s.run(&sorted(
                [plain(&days, "10.0.0.9", "192.0.2.9", "S"), all].concat(),
            ));
            s
        };
        let (alone, both) = (run(real.clone()), run([real, more].concat()));
        let sure = |s: &Sim| {
            let all = s.reports("regular_contact", VICTIM);
            let mut all: Vec<i64> = all
                .iter()
                .filter(|d| !d.summary.contains("not all answered"))
                .map(|d| d.ts_micros)
                .collect();
            all.sort_unstable();
            all
        };
        assert_eq!(sure(&alone).len(), 1, "seed {seed}");
        // Not even later.
        assert_eq!(sure(&alone), sure(&both), "seed {seed}");
        assert_eq!(both.book.status()["events"]["clock_ahead"], 60);
        assert_eq!(both.reports("regular_contacts_full", "").len(), 1);
    }
}

/// One device that asks very many, answered or not, takes no room from another.
#[test]
fn a_flood_leaves_room_for_the_others() {
    for history in ["ShADad", "S"] {
        for real in ["ShADad", "S"] {
            let d = tempfile::tempdir().unwrap();
            let set = Settings {
                groups: 400,
                ..at_once()
            };
            let mut s = Sim::new(d.path(), set);
            let flood = |i: i64| (START + i * SECOND, format!("fd00:1::{i}"));
            for i in 0..2000 {
                let (t, _) = flood(i);
                let e = conn(t, "fd00::9", &outside(8, i as u64), "tcp", 443, history);
                s.see(t, &e);
            }
            let groups = s.book.status()["groups"].as_u64().unwrap();
            assert!(groups <= 100, "{history}: one device has {groups}");
            let at = beacon(300.0, 0.0, false).times(&mut Rng::new(1), START + HOUR, 20);
            s.run(&plain(&at, VICTIM, ADDRESS, real));
            let found = s.reports("regular_contact", VICTIM);
            assert_eq!(found.len(), 1, "{history} {real}: {:?}", s.index);
            // Many devices that nobody answers leave three quarters to the others.
            for i in 0..2000 {
                let (t, src) = flood(i + 5000);
                s.see(t, &conn(t, &src, "2001:db8:8::1", "tcp", 443, "S"));
            }
            let groups = s.book.status()["groups"].as_u64().unwrap();
            assert!(groups <= 200, "{history}: there are {groups}");
        }
    }
}

/// Known limit. One machine whose packets pass the sensor can send both sides of a
/// connection, in the name of anybody.
#[test]
fn limit_both_sides_forged_make_an_address_common() {
    let d = tempfile::tempdir().unwrap();
    let mut s = Sim::new(d.path(), at_once());
    // Nine connections are enough.
    let mut all = vec![];
    for day in 0..3 {
        for n in 0..3 {
            let t = START + day * DAY + n * 977 * SECOND;
            all.extend(whole(t, &format!("10.0.1.{n}"), ADDRESS, BROWSER));
        }
    }
    let from = START + 3 * DAY;
    let at = beacon(300.0, 0.1, false).times(&mut Rng::new(1), from, 60);
    all.extend(at.iter().flat_map(|t| whole(*t, VICTIM, ADDRESS, IMPLANT)));
    s.run(&sorted(all));
    assert_eq!(s.reports("regular_contact", "").len(), 0);
    let common = |s: &Sim| {
        let all = s.book.found();
        all.iter().filter(|f| f.1.state == State::Common).count()
    };
    // It is still in the list. A new address for each beat is not hidden by it.
    assert_eq!(common(&s), 1);
    let at = beacon(300.0, 0.1, false).times(&mut Rng::new(2), from + DAY, 60);
    let beats = at.iter().enumerate();
    let all = beats.flat_map(|(n, t)| whole(*t, "fd00::3", &rotating(n), IMPLANT));
    s.run(&sorted(all.collect()));
    assert_eq!(s.reports("regular_contact", "fd00::3").len(), 1);
}

/// Known limit, as above: how often a beacon is still reported when somebody forges
/// so many answered connections of the victim for each beat.
#[test]
fn limit_both_sides_forged_spoil_a_rhythm() {
    for (forged, least, most) in [(0.0, 20, 20), (0.5, 18, 20), (4.0, 0, 2)] {
        let (mut by_address, mut by_print) = (0, 0);
        for seed in 0..20 {
            let mut r = Rng::new(seed);
            let at = beacon(300.0, 0.1, false).times(&mut r, START, 100);
            let mut noise = vec![];
            let mut t = START;
            while forged > 0.0 && t < at[99] {
                t += wait(&mut r, 300.0 / forged);
                noise.push(t);
            }
            let run = |all: Vec<(i64, Event)>| {
                let d = tempfile::tempdir().unwrap();
                let mut s = Sim::new(d.path(), at_once());
                s.run(&sorted(all));
                usize::from(!s.reports("regular_contact", "").is_empty())
            };
            let all = [
                plain(&at, VICTIM, ADDRESS, "ShADad"),
                plain(&noise, VICTIM, ADDRESS, "ShADad"),
            ];
            by_address += run(all.concat());
            let both = at.iter().chain(&noise).enumerate();
            let all = both.flat_map(|(n, t)| whole(*t, AT_HOME, &rotating(n), IMPLANT));
            by_print += run(all.collect());
        }
        println!("{forged} forged for each beat: {by_address} and {by_print} of 20 reported");
        for n in [by_address, by_print] {
            assert!((least..=most).contains(&n), "{forged}: {n}");
        }
    }
}

/// Known limit, as above: seven beats while the usual is learned make it usual, and
/// many addresses take the room of the victim. Only the second is told.
#[test]
fn limit_both_sides_forged_make_it_usual_or_take_the_room() {
    let real = |from| {
        let at = beacon(300.0, 0.1, false).times(&mut Rng::new(1), from, 60);
        plain(&at, VICTIM, ADDRESS, "ShADad")
    };
    let days = |n: i64| {
        let t: Vec<i64> = (0..n).map(|d| START + d * DAY).collect();
        plain(&t, "10.0.0.9", "192.0.2.9", "S")
    };
    let d = tempfile::tempdir().unwrap();
    let mut s = Sim::new(d.path(), three_days());
    let at = beacon(300.0, 0.0, false).times(&mut Rng::new(1), START, 7);
    let forged = plain(&at, VICTIM, ADDRESS, "ShADad");
    s.run(&sorted([days(5), forged, real(START + 4 * DAY)].concat()));
    assert_eq!(s.reports("regular_contact", "").len(), 0);
    assert!(s.book.found().iter().any(|f| f.1.state == State::Usual));

    let d = tempfile::tempdir().unwrap();
    let set = Settings {
        groups: 400,
        ..at_once()
    };
    let mut s = Sim::new(d.path(), set);
    // A quarter of the room for what is answered.
    let many = (0..75).map(|i| {
        let t = START + i * SECOND;
        (
            t,
            conn(t, AT_HOME, &outside(8, i as u64), "tcp", 443, "ShADad"),
        )
    });
    s.run(&many.collect::<Vec<_>>());
    let at = beacon(300.0, 0.1, false).times(&mut Rng::new(1), START + HOUR, 60);
    s.run(&plain(&at, AT_HOME, &outside(7, 7), "ShADad"));
    assert_eq!(s.reports("regular_contact", "").len(), 0);
    assert_eq!(s.reports("regular_contacts_full", "").len(), 1);
}

#[test]
fn a_server_that_is_down_does_not_hide_the_beat() {
    let d = tempfile::tempdir().unwrap();
    let mut s = Sim::new(d.path(), at_once());
    let at = beacon(300.0, 0.1, false).times(&mut Rng::new(4), START, 40);
    // Every other beat finds nobody, so neither half has gaps of one length.
    let mut r = Rng::new(9);
    let mut all = vec![];
    for t in &at {
        let h = if r.range(0, 1) == 0 { "S" } else { "ShADad" };
        all.extend(plain(&[*t], VICTIM, ADDRESS, h));
    }
    s.run(&all);
    let found = s.reports("regular_contact", VICTIM);
    assert!(!found.is_empty());
    assert!(found[0].summary.contains("may be forged"), "{found:?}");
    assert!(found[0].observed <= 25, "{found:?}");
}

#[test]
fn ends_and_starts_at_any_moment_change_nothing() {
    let at = beacon(120.0, 0.2, false).times(&mut Rng::new(6), START, 60);
    let mut all: Vec<_> = at
        .iter()
        .enumerate()
        .flat_map(|(n, t)| whole(*t, AT_HOME, &rotating(n), IMPLANT))
        .collect();
    all.extend(plain(&at, "10.0.0.3", ADDRESS, "ShADad"));
    let all = sorted(all);
    let ids = |s: &Sim| s.index.keys().cloned().collect::<Vec<_>>();
    let d = tempfile::tempdir().unwrap();
    let mut live = Sim::new(d.path(), at_once());
    live.run(&all);
    assert_eq!(live.reports("regular_contact", "").len(), 2);
    for seed in 0..10 {
        let d = tempfile::tempdir().unwrap();
        let mut r = Rng::new(seed);
        let mut s = Sim::new(d.path(), at_once());
        // The place from which it goes on is one that is in the file.
        let (mut i, mut place) = (0, 0);
        while i < all.len() {
            s.see(all[i].0, &all[i].1);
            i += 1;
            match r.range(0, 40) {
                0..=5 => {
                    s.store(all[i - 1].0);
                }
                6..=9 => {
                    s.save();
                    place = i;
                }
                // The index has it, and the engine is killed before it knows.
                10 => {
                    for h in s.book.reports().reports {
                        s.index
                            .insert((h.rule.into(), h.entity.clone(), h.ts_micros), h);
                    }
                    let index = std::mem::take(&mut s.index);
                    s = Sim::new(d.path(), at_once());
                    s.index = index;
                    i = r.range(0, place as u64) as usize;
                    s.line = i as u64;
                }
                _ => {}
            }
        }
        s.store(0);
        assert_eq!(ids(&s), ids(&live), "seed {seed}");
    }
}

/// After a start the inputs may be read in another order. So a report has to be in
/// the file before anybody is told, or it would be found at another time.
#[test]
fn two_inputs_read_in_another_order_after_a_kill() {
    for seed in 0..20 {
        let at = beacon(300.0, 0.2, false).times(&mut Rng::new(seed), START, 40);
        let all = plain(&at, VICTIM, ADDRESS, "ShADad");
        // Every other beat is told by the other tool.
        let read = |s: &Sim, from: (u64, u64), until: usize, mixed: bool| {
            let mut order: Vec<usize> = (0..until).collect();
            if !mixed {
                order.sort_by_key(|i| i % 2);
            }
            for i in order {
                let n = i as u64 / 2 + 1;
                let (name, last) = [("x", from.0), ("y", from.1)][i % 2];
                if n > last {
                    s.book.see((name, n), &all[i].1, at[39], Instant::now());
                }
                let told = s.book.reports().reports;
                if told.iter().any(|d| d.rule == "regular_contact") {
                    return;
                }
            }
            panic!("seed {seed}: nothing found");
        };
        let d = tempfile::tempdir().unwrap();
        let mut s = Sim::new(d.path(), at_once());
        read(&s, (0, 0), 40, true);
        // The index has it, and the engine is killed before it knows.
        let first = s.book.reports().reports;
        s = Sim::new(d.path(), at_once());
        let from = (s.book.last_line("x"), s.book.last_line("y"));
        if s.book.reports().single() == 0 {
            read(&s, from, 40, false);
        }
        s.store(0);
        assert_eq!(s.reports("regular_contact", "").len(), 1, "seed {seed}");
        let again = s.reports("regular_contact", "")[0];
        let first: Vec<_> = (first.iter())
            .filter(|d| d.rule == "regular_contact")
            .collect();
        assert_eq!(
            (again.ts_micros, &again.summary),
            (first[0].ts_micros, &first[0].summary)
        );
    }
}

#[test]
fn nothing_is_told_that_is_not_in_the_file() {
    let d = tempfile::tempdir().unwrap();
    let mut s = Sim::new(d.path(), at_once());
    std::fs::create_dir(d.path().join("rhythms.new")).unwrap();
    let at = beacon(60.0, 0.0, false).times(&mut Rng::new(1), START, 20);
    s.run(&plain(&at, VICTIM, ADDRESS, "ShADad"));
    assert!(s.log.is_empty(), "{:?}", s.log);
    std::fs::remove_dir(d.path().join("rhythms.new")).unwrap();
    s.store(at[19]);
    assert_eq!(s.reports("regular_contact", VICTIM).len(), 1);
    // And not again.
    assert_eq!(s.store(at[19]), 0);
}

#[test]
fn what_is_not_on_the_disk_is_said_to_be_open() {
    let d = tempfile::tempdir().unwrap();
    let mut s = Sim::new(d.path(), at_once());
    let now = Instant::now();
    assert!(s.book.saved_up_to(now));
    s.see(START, &plain(&[START], VICTIM, ADDRESS, "S")[0].1);
    let now = Instant::now();
    assert!(!s.book.saved_up_to(now));
    // The disk is full. It is tried again.
    std::fs::create_dir(d.path().join("rhythms.new")).unwrap();
    s.book.work(now, false);
    assert!(!s.book.saved_up_to(now));
    assert_eq!(s.book.status()["save_errors"], 1);
    std::fs::remove_dir(d.path().join("rhythms.new")).unwrap();
    s.book.work(now, false);
    assert!(s.book.saved_up_to(now));
    // A file that cannot be understood is put aside.
    std::fs::write(d.path().join("rhythms.json"), "{").unwrap();
    let s = Sim::new(d.path(), at_once());
    assert_eq!(s.line, 0);
    assert!(d.path().join("rhythms.bad").exists());
}

#[test]
fn guests_leave_nothing_and_go_when_they_are_named() {
    let d = tempfile::tempdir().unwrap();
    let at = beacon(60.0, 0.0, false).times(&mut Rng::new(1), START, 20);
    let mut s = Sim::new(d.path(), at_once());
    s.run(&plain(&at, "10.50.0.7", ADDRESS, "ShADad"));
    assert_eq!(s.reports("regular_contact", "10.50.0.7").len(), 1);
    s.save();
    let line = s.line;
    let text = || std::fs::read_to_string(d.path().join("rhythms.json")).unwrap();
    assert!(text().contains("10.50.0.7"));
    let devices = tw_device::Settings {
        guest_networks: vec!["10.50.0.0/24".parse().unwrap()],
        ..tw_device::Settings::default()
    };
    let mut site = site();
    site.guests = tw_device::Guests::new(&devices, &site.internal);
    let open = || {
        let now = Instant::now();
        hushwatch_engine::rhythms::Book::open(d.path(), at_once(), site.clone(), now).unwrap()
    };
    let b = open();
    b.work(Instant::now(), false);
    assert!(!text().contains("10.50.0.7"), "{}", text());
    // And no line is read twice for that.
    assert_eq!(b.last_line("x"), line);
    for (i, (t, e)) in plain(&at, "10.50.0.8", ADDRESS, "ShADad")
        .iter()
        .enumerate()
    {
        b.see(("x", line + 1 + i as u64), e, *t, Instant::now());
    }
    assert_eq!(b.status()["events"]["not_used"]["guests"], 20);
    assert!(
        b.reports()
            .reports
            .iter()
            .all(|d| d.rule != "regular_contact")
    );
    // A damaged file may name them.
    std::fs::write(d.path().join("rhythms.json"), "{").unwrap();
    drop(open());
    assert!(!d.path().join("rhythms.bad").exists());
}

#[test]
fn many_at_once_are_put_together() {
    let d = tempfile::tempdir().unwrap();
    let set = Settings {
        reports_per_day: 5,
        ..at_once()
    };
    let mut s = Sim::new(d.path(), set);
    let mut all = vec![];
    for n in 0..30 {
        let at = beacon(60.0, 0.0, false).times(&mut Rng::new(n), START + n as i64 * SECOND, 20);
        all.extend(plain(&at, &format!("10.0.3.{n}"), ADDRESS, "ShADad"));
    }
    s.run(&sorted(all));
    assert_eq!(s.reports("regular_contact", "").len(), 5);
    let joined = s.reports("regular_contacts", "network");
    assert_eq!((joined.len(), joined[0].observed), (1, 25), "{joined:?}");
    assert_eq!(joined[0].values.len(), 20);
    // The next day there is room again.
    let at = beacon(60.0, 0.0, false).times(&mut Rng::new(1), START + DAY, 20);
    s.run(&plain(&at, "10.0.3.99", ADDRESS, "ShADad"));
    assert_eq!(s.reports("regular_contact", "10.0.3.99").len(), 1);
}

#[test]
fn late_lines_and_two_tools_count_once() {
    let d = tempfile::tempdir().unwrap();
    let mut s = Sim::new(d.path(), at_once());
    let mut r = Rng::new(8);
    let at = beacon(600.0, 0.05, false).times(&mut r, START, 12);
    let mut all = vec![];
    for t in &at {
        // Written at its end, up to an hour later, and by a second tool.
        for _ in 0..2 {
            let written = *t + r.range(0, 3600) as i64 * SECOND;
            let begun = *t + r.range(0, 9000) as i64;
            all.push((written, conn(begun, VICTIM, ADDRESS, "tcp", 8080, "ShADad")));
        }
    }
    s.run(&sorted(all));
    assert_eq!(s.reports("regular_contact", VICTIM).len(), 1);
    assert_eq!(s.book.status()["beats"], 12);
}

#[test]
fn a_program_that_stops_for_long_is_forgotten() {
    let d = tempfile::tempdir().unwrap();
    let mut s = Sim::new(d.path(), at_once());
    let beat = |from| beacon(60.0, 0.0, false).times(&mut Rng::new(1), from, 20);
    s.run(&plain(&beat(START), VICTIM, ADDRESS, "ShADad"));
    s.run(&plain(&beat(START + 60 * DAY), VICTIM, ADDRESS, "ShADad"));
    assert_eq!(s.reports("regular_contact", "").len(), 1);
    s.run(&plain(&beat(START + 160 * DAY), VICTIM, ADDRESS, "ShADad"));
    assert_eq!(s.reports("regular_contact", "").len(), 2);
    // A group without a rhythm goes after a day and a half.
    s.run(&plain(&[START + 170 * DAY], "10.0.0.4", ADDRESS, "ShADad"));
    s.run(&plain(&[START + 172 * DAY], "10.0.0.5", ADDRESS, "ShADad"));
    assert_eq!(s.book.status()["groups"], 2);
}
