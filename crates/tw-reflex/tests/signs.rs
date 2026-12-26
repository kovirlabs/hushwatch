//! What leads to Watch: the table, how long a sign stands, and that nothing is counted.

mod common;
use common::*;
use tw_reflex::*;

const S: fn(Sign) -> Evidence = Evidence::Sign;

/// The list in the README.
#[test]
fn which_signs_are_strong() {
    let all: Vec<&str> = (Sign::ALL.into_iter().filter(|s| strong(*s)))
        .map(Sign::name)
        .collect();
    assert_eq!(
        all,
        [
            "host_sweep",
            "port_sweep",
            "decoy_touched",
            "spraying",
            "canary",
            "device_returned",
            "device_conflict"
        ]
    );
}

#[test]
fn each_name_is_there_once_and_leads_back() {
    let names: Vec<_> = Evidence::all().map(Evidence::name).collect();
    let mut once = names.clone();
    once.sort_unstable();
    once.dedup();
    assert_eq!(once.len(), names.len());
    assert_eq!(names.len(), Sign::ALL.len() + 4);
    for e in Evidence::all() {
        assert_eq!(Evidence::from_name(e.name()), Some(e));
        assert_eq!(e.votes(), !matches!(e, Evidence::Sign(_)));
    }
    assert_eq!(Evidence::from_name("reflex_act"), None);
    assert_eq!(Sign::from_name("decoy"), None);
}

/// Any two things at the same moment, also the same one twice, in either order.
#[test]
fn the_table() {
    for a in Evidence::all() {
        for b in Evidence::all() {
            let mut h = host();
            hit(&mut h, 0.0, a);
            let is = hit(&mut h, 1.0, b);
            let planted = [a, b].contains(&Evidence::PlantedLogin);
            let alone = |e| match e {
                Evidence::Sign(s) => strong(s),
                _ => true,
            };
            let want = match (a, b) {
                _ if planted => Level::Act,
                (Evidence::Vote(x), Evidence::Vote(y)) if x != y => Level::Act,
                _ if alone(a) || alone(b) || a != b => Level::Watch,
                _ => Level::Quiet,
            };
            assert_eq!(is, want, "{a:?} {b:?}");
        }
    }
}

#[test]
fn one_weak_sign_stays_quiet_however_often() {
    for s in Sign::ALL.into_iter().filter(|s| !strong(*s)) {
        let mut h = host();
        for i in 0..10_000 {
            // All at once, and then for days.
            let secs = f64::from((i - 1000).max(0)) * 60.0;
            assert_eq!(hit(&mut h, secs, S(s)), Level::Quiet, "{s:?}");
        }
        assert_eq!(h.standing(Now(at(9000.0 * 60.0))).len(), 1);
    }
}

#[test]
fn two_weak_signs_have_to_stand_at_the_same_moment() {
    let (a, b) = (S(Sign::SignatureSeen), S(Sign::NewContact));
    for (gap, want) in [(HOUR - 0.001, Level::Watch), (HOUR, Level::Quiet)] {
        let mut h = host();
        hit(&mut h, 0.0, a);
        assert_eq!(hit(&mut h, gap, b), want, "{gap}");
    }
    // It ends with the first of them.
    let mut h = host();
    hit(&mut h, 0.0, a);
    hit(&mut h, 1800.0, b);
    assert_eq!(h.level(Now(at(HOUR) - 1)), Level::Watch);
    assert_eq!(h.level(Now(at(HOUR))), Level::Quiet);
    // Taking turns without ever meeting.
    let mut h = host();
    for i in 0..100 {
        let e = if i % 2 == 0 { a } else { b };
        assert_eq!(hit(&mut h, f64::from(i) * HOUR, e), Level::Quiet, "{i}");
    }
}

/// To the microsecond, from the time in the event, for every sign and vote.
#[test]
fn everything_ends_when_it_says() {
    let set = Settings::default();
    for e in Evidence::all() {
        let hold = match e {
            Evidence::Sign(Sign::DeviceReturned) | Evidence::Vote(_) | Evidence::PlantedLogin => {
                24 * 3600 * SECOND
            }
            Evidence::Sign(_) => 3600 * SECOND,
        };
        if let Evidence::Sign(s) = e {
            assert_eq!(set.hold(s), hold);
        }
        let mut h = host();
        h.event(Now(T0), T0 - 100 * SECOND, e);
        h.event(Now(at(60.0)), at(50.0), e);
        // Told late: it moves nothing back.
        h.event(Now(at(60.0)), at(-200.0), e);
        let s = Standing {
            what: e,
            since: at(-200.0),
            last: at(50.0),
            until: at(50.0) + hold,
        };
        assert_eq!(h.standing(Now(at(60.0))), [s]);
        assert_eq!(h.standing(Now(s.until - 1)), [s]);
        assert_eq!(h.standing(Now(s.until)), []);
        assert_eq!(h.level(Now(s.until)), Level::Quiet);
        // What comes then is a new one.
        h.event(Now(s.until), s.until, e);
        assert_eq!(h.standing(Now(s.until))[0].since, s.until);
    }
}

/// `look` tells that it is over; `level` knows without being told.
#[test]
fn the_end_is_told_once() {
    let mut h = host();
    let up = h.event(Now(T0), T0, S(Sign::HostSweep)).unwrap();
    assert_eq!((up.from, up.to), (Level::Quiet, Level::Watch));
    assert_eq!(h.event(Now(at(1.0)), at(1.0), S(Sign::HostSweep)), None);
    assert_eq!(h.look(Now(at(HOUR))), None);
    let down = h.look(Now(at(HOUR + 1.0))).unwrap();
    assert_eq!((down.from, down.to), (Level::Watch, Level::Quiet));
    assert_eq!(h.look(Now(at(HOUR + 2.0))), None);
}

/// Against the rule written down the slow way, over random events.
#[test]
fn the_level_is_what_the_table_says_at_every_moment() {
    let set = Settings::default();
    let mut seen = [0; 3];
    for seed in 0..300 {
        let mut r = Rng(seed);
        let mut h = host();
        let mut all: Vec<(i64, Evidence)> = vec![];
        let mut t = T0;
        for _ in 0..60 {
            t += r.below(2 * 3600 * SECOND as u64) as i64;
            let e = match r.below(40) {
                0 => Evidence::PlantedLogin,
                n @ 1..=3 => Evidence::Vote(Channel::ALL[n as usize - 1]),
                _ => S(Sign::ALL[7 + r.below(10) as usize]),
            };
            let e = if r.below(12) == 0 { r.sign() } else { e };
            let from = t - r.below(250 * SECOND as u64) as i64;
            h.event(Now(t), from, e);
            all.push((from, e));
            for ask in [t, t + r.below(3600 * SECOND as u64) as i64] {
                let hold = |e| match e {
                    Evidence::Sign(s) => set.hold(s),
                    _ => set.vote_holds,
                };
                let mut on: Vec<Evidence> = (all.iter())
                    .filter(|(from, e)| ask - from < hold(*e))
                    .map(|x| x.1)
                    .collect();
                on.sort();
                on.dedup();
                let votes = on.iter().filter(|e| matches!(e, Evidence::Vote(_))).count();
                let strongs = on
                    .iter()
                    .any(|e| matches!(e, Evidence::Sign(s) if strong(*s)));
                let want = if votes >= 2 || on.contains(&Evidence::PlantedLogin) {
                    Level::Act
                } else if votes == 1 || strongs || on.len() >= 2 {
                    Level::Watch
                } else {
                    Level::Quiet
                };
                assert_eq!(h.level(Now(ask)), want, "seed {seed}: {on:?}");
                seen[want as usize] += 1;
            }
        }
    }
    assert!(seen.iter().all(|n| *n > 1000), "{seen:?}");
}

/// Same time, any order, any of them twice.
#[test]
fn order_and_repetition_do_not_matter() {
    for seed in 0..500 {
        let mut r = Rng(seed);
        let every: Vec<_> = Evidence::all().collect();
        let mut events: Vec<(i64, Evidence)> = (0..8)
            .map(|_| {
                let from = T0 - r.below(300 * SECOND as u64) as i64;
                (from, every[r.below(every.len() as u64) as usize])
            })
            .collect();
        let run = |events: &[(i64, Evidence)]| {
            let mut h = host();
            for (from, e) in events {
                h.event(Now(T0), *from, *e);
            }
            h.standing(Now(T0))
        };
        let first = run(&events);
        for i in (1..events.len()).rev() {
            events.swap(i, r.below(i as u64 + 1) as usize);
        }
        events.extend_from_within(..3);
        assert_eq!(run(&events), first, "seed {seed}");
    }
}

#[test]
fn settings_change_what_is_strong_and_how_long_it_stands() {
    let mut set = Settings::default();
    set.set_strength(Sign::Canary, Strength::Weak);
    set.set_strength(Sign::Stuffing, Strength::Strong);
    set.set_hold(Sign::Stuffing, 600 * SECOND);
    let mut h = HostReflex::new(Config::new(set).unwrap().into(), Now(T0));
    assert_eq!(hit(&mut h, 0.0, S(Sign::Canary)), Level::Quiet);
    assert_eq!(hit(&mut h, HOUR, S(Sign::Stuffing)), Level::Watch);
    assert_eq!(h.level(Now(at(HOUR + 599.0))), Level::Watch);
    assert_eq!(h.level(Now(at(HOUR + 600.0))), Level::Quiet);
}

#[test]
fn settings_that_cannot_work_are_refused() {
    let bad = |f: &dyn Fn(&mut Settings)| {
        let mut s = Settings::default();
        f(&mut s);
        Config::new(s).err().map(|e| e.0)
    };
    assert_eq!(bad(&|_| {}), None);
    assert_eq!(bad(&|s| s.max_age = -1), Some("max_age"));
    assert_eq!(bad(&|s| s.max_age = i64::MAX), Some("max_age"));
    // It would be over before it is told.
    assert_eq!(bad(&|s| s.vote_holds = s.max_age), Some("vote_holds"));
    assert_eq!(bad(&|s| s.vote_holds = i64::MAX), Some("vote_holds"));
    let short = |s: &mut Settings| s.set_hold(Sign::Canary, s.max_age);
    assert_eq!(bad(&short), Some("canary"));
    assert_eq!(bad(&|s| s.set_hold(Sign::Canary, -5)), Some("canary"));
}

// ---- restart ----

/// At any moment, any number of times: the same as without.
#[test]
fn a_restart_changes_nothing() {
    for seed in 0..300 {
        let mut r = Rng(seed);
        let (mut a, mut b) = (host(), host());
        let every: Vec<_> = Evidence::all().collect();
        let mut t = T0;
        for _ in 0..100 {
            t += r.below(3 * 3600 * SECOND as u64) as i64;
            let e = every[r.below(every.len() as u64) as usize];
            let from = r.stamp(t);
            assert_eq!(a.event(Now(t), from, e), b.event(Now(t), from, e));
            t += r.below(7200 * SECOND as u64) as i64;
            assert_eq!(a.standing(Now(t)), b.standing(Now(t)), "seed {seed}");
            assert_eq!(a.level(Now(t)), b.level(Now(t)));
            if r.below(3) == 0 {
                b = HostReflex::resume(config(), Now(t), &b.standing(Now(t)));
                // Neither tells what ended meanwhile a second time.
                a.look(Now(t));
                assert_eq!(b.look(Now(t)), None);
            }
        }
    }
}

/// What is read from a file may be anything.
#[test]
fn a_restart_with_times_that_make_no_sense() {
    let all = |since, last| Standing {
        what: Evidence::PlantedLogin,
        since,
        last,
        until: i64::MAX,
    };
    // From the future: from now on, and no longer.
    let h = HostReflex::resume(config(), Now(T0), &[all(i64::MAX, i64::MAX)]);
    assert_eq!(h.level(Now(at(DAY) - 1)), Level::Act);
    assert_eq!(h.level(Now(at(DAY))), Level::Quiet);
    // It is the hold of now that counts, not what the file says.
    let h = HostReflex::resume(config(), Now(T0), &[all(i64::MIN, T0 - 24 * 3600 * SECOND)]);
    assert_eq!(h.level(Now(T0)), Level::Quiet);
    let h = HostReflex::resume(config(), Now(T0), &[all(i64::MAX, T0 - SECOND)]);
    assert_eq!(h.standing(Now(T0))[0].since, T0 - SECOND);
}
