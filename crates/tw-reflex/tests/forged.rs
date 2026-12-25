//! What can be forged, and what is only unusual, never leads to Act, and never helps
//! an attacker to stay low.

mod common;
use common::*;
use tw_reflex::*;

const ACT: Level = Level::Act;

#[test]
fn touches_of_three_decoys_and_a_sweep_stay_at_watch() {
    let mut h = host::<1>();
    for t in [0.0, 1.0, 2.0, 35.0, 36.0, 37.0] {
        assert_eq!(hit(&mut h, t, Evidence::one_way(4.0)), Level::Watch);
    }
    h.tick(Now(at(40.0)), [0.0]);
    for i in 0..1000 {
        hit(&mut h, 41.0 + f64::from(i), Evidence::one_way(4.0));
        assert_eq!(h.level(Now(at(41.0 + f64::from(i)))), Level::Watch);
    }
}

/// One step of a random history.
#[derive(Clone, Copy, Debug)]
enum Step {
    Event(i64, Evidence),
    Tick([f64; 2]),
    Open(u64, i64, f64),
    Close(u64, i64, f64, Basis),
}

const BASES: [Basis; 2] = [Basis::Exchange, Basis::OneWay];

struct World {
    host: HostReflex<2>,
    pending: Pending<u64>,
}

impl World {
    fn new(cap: usize) -> World {
        World {
            host: host(),
            pending: Pending::new(Now(T0), cap, 300.0, 600 * SECOND, 1000, 4.0).unwrap(),
        }
    }
    fn go(&mut self, now: i64, s: Step) -> Level {
        let n = Now(now);
        let e = match s {
            Step::Event(at, e) => self.host.event(n, at, e),
            Step::Tick(x) => self.host.tick(n, x),
            Step::Open(key, start, score) => {
                let o = self.pending.open(n, key, start, score);
                self.host.event(n, now, o.evidence)
            }
            Step::Close(key, start, score, basis) => {
                let s = self.pending.close(n, &key, start, score, basis);
                self.host.event(n, now, s.evidence)
            }
        };
        let level = self.host.level(n);
        if let Some(e) = e {
            assert_eq!(e.to, level);
        }
        level
    }
}

fn charge(r: &mut Rng) -> f64 {
    match r.below(12) {
        0 => 0.0,
        1 => 1e-300,
        2 => 1e300,
        3 => [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -5.0][r.below(4) as usize],
        4 => 16.0,
        _ => r.unit() * 6.0,
    }
}

fn forged(r: &mut Rng, now: i64) -> Step {
    let key = r.below(6);
    let start = now / (300 * SECOND) * (300 * SECOND) + r.below(3) as i64 * 900;
    match r.below(4) {
        0 => Step::Open(key, start, charge(r)),
        1 => Step::Close(key, start, charge(r), Basis::OneWay),
        _ => Step::Event(r.stamp(now), Evidence::one_way(charge(r))),
    }
}

/// Any number at all, and also a host whose traffic somebody steers: usual for long,
/// then none, a burst, or a little more than usual.
fn samples(r: &mut Rng, mood: &mut u64) -> [f64; 2] {
    if r.below(200) == 0 {
        *mood = r.below(5);
    }
    std::array::from_fn(|_| match *mood {
        0 | 1 => 20.0 + r.gauss(),
        2 => 0.0,
        3 => 500.0 * r.unit(),
        _ => match r.below(4) {
            0 => f64::from_bits(r.next()),
            1 => [f64::NAN, f64::INFINITY, -1e200, 1e150][r.below(4) as usize],
            _ => 22.0 + r.gauss(),
        },
    })
}

/// A clock that is mostly right, but is put back or ahead at times.
fn jump(r: &mut Rng) -> i64 {
    match r.below(300) {
        0 => -(r.below(90_000) as i64) * SECOND,
        1 => r.below(90_000) as i64 * SECOND,
        _ => r.below(12 * SECOND as u64) as i64,
    }
}

#[test]
fn no_samples_and_no_forged_events_lead_to_act() {
    for seed in 0..300 {
        let mut r = Rng(seed);
        let mut w = World::new(4);
        let (mut now, mut mood, mut watched) = (T0, 0, false);
        for _ in 0..4000 {
            now += jump(&mut r);
            let s = if r.below(3) == 0 {
                forged(&mut r, now)
            } else {
                Step::Tick(samples(&mut r, &mut mood))
            };
            let level = w.go(now, s);
            assert_ne!(level, ACT, "seed {seed}");
            watched |= level == Level::Watch;
        }
        assert!(watched);
    }
}

/// Three hosts with the same proofs: one with nothing else and no tick at all, one
/// that is ticked with zeros, and one with any samples and forged events. With a
/// clock that is put back, only the last two: a tick also tells what time it is.
#[test]
fn proof_leads_to_act_exactly_as_without_samples() {
    let (mut acts, mut other) = (0, 0);
    for seed in 0..600 {
        let mut r = Rng(seed);
        let jumps = seed % 2 == 0;
        let (mut bare, mut quiet, mut noisy) = (host::<2>(), host::<2>(), World::new(4));
        let (mut now, mut mood) = (T0, 0);
        for _ in 0..1500 {
            now += if jumps {
                jump(&mut r)
            } else {
                r.below(25 * SECOND as u64) as i64
            };
            let n = Now(now);
            match r.below(8) {
                0 => {
                    let (at, e) = (r.stamp(now), Evidence::exchange(r.unit() * 7.0));
                    bare.event(n, at, e);
                    quiet.event(n, at, e);
                    noisy.go(now, Step::Event(at, e));
                }
                1..5 => {
                    quiet.tick(n, [0.0; 2]);
                    noisy.go(now, Step::Tick(samples(&mut r, &mut mood)));
                }
                _ => {
                    noisy.go(now, forged(&mut r, now));
                }
            }
            let (q, l) = (quiet.level(n), noisy.host.level(n));
            assert_eq!(q == ACT, l == ACT, "seed {seed}: Act differs");
            // Nor do samples take anything away from Watch.
            assert!(l >= q, "seed {seed}");
            if !jumps {
                assert_eq!(bare.level(n) == ACT, l == ACT, "seed {seed}: no ticks");
                assert!(l >= bare.level(n), "seed {seed}");
            }
            acts += usize::from(l == ACT);
            other += usize::from(l != ACT);
        }
    }
    assert!(acts > 10_000 && other > 10_000, "{acts} {other}");
}

fn real(r: &mut Rng, now: i64) -> Step {
    let key = r.below(6);
    let start = now / (300 * SECOND) * (300 * SECOND) + r.below(3) as i64 * 900;
    let basis = BASES[r.below(2) as usize];
    match r.below(6) {
        0 => Step::Open(key, start, r.unit() * 2.0),
        1 => Step::Close(key, start, r.unit() * 4.0, basis),
        2 => Step::Tick([20.0 + r.gauss() + r.below(20) as f64, 5.0 + r.gauss()]),
        _ => Step::Event(r.stamp(now), Evidence::new(charge(r).min(7.0), basis)),
    }
}

/// The same attack twice, once with forged events in between.
#[test]
fn forged_events_never_hold_an_attack_down() {
    let (mut acts, mut raised) = (0, 0);
    for seed in 0..600 {
        let mut r = Rng(seed);
        // Few attacks are strong; the interesting ones are close to a threshold.
        let gap = 1 + r.below(120);
        let (mut alone, mut with) = (World::new(1000), World::new(1000));
        let mut now = T0;
        for _ in 0..800 {
            for _ in 0..r.below(4) {
                now += r.below(gap * SECOND as u64 / 4 + 1) as i64;
                // Not through the table of guesses: that has a test of its own.
                let e = Evidence::one_way(charge(&mut r));
                with.go(now, Step::Event(r.stamp(now), e));
            }
            now += r.below(gap * SECOND as u64) as i64;
            let s = real(&mut r, now);
            let (a, b) = (alone.go(now, s), with.go(now, s));
            assert!(b >= a, "seed {seed}: {a:?} alone, {b:?} with forged events");
            assert_eq!(a == ACT, b == ACT, "seed {seed}: Act differs");
            acts += usize::from(a == ACT);
            raised += usize::from(b > a);
        }
    }
    assert!(acts > 1000 && raised > 1000, "{acts} {raised}");
}

/// Forged packets in the table of guesses, with a clock that jumps, times that are
/// wrong, and other traffic of the kind that anybody can make: Act stays the same.
#[test]
fn act_is_the_same_whatever_is_forged() {
    let mut acts = 0;
    for seed in 0..400 {
        let mut r = Rng(seed);
        let (mut alone, mut with) = (World::new(4), World::new(4));
        let mut now = T0;
        for _ in 0..800 {
            if r.below(60) == 0 {
                now += r.below(7200) as i64 * SECOND - 3600 * SECOND;
            }
            for _ in 0..r.below(6) {
                now += r.below(3 * SECOND as u64) as i64;
                with.go(now, forged(&mut r, now));
            }
            now += r.below(20 * SECOND as u64) as i64;
            let a = real(&mut r, now);
            let b = match a {
                Step::Tick([x, y]) => Step::Tick([x, y + charge(&mut r)]),
                same => same,
            };
            let (a, b) = (alone.go(now, a), with.go(now, b));
            assert_eq!(a == ACT, b == ACT, "seed {seed}: Act differs");
            acts += usize::from(a == ACT);
        }
    }
    assert!(acts > 1000, "{acts}");
}

/// Forged first packets for a connection that is real, and a flood of others: what
/// the host is charged in the end is never less, up to rounding and to what drains
/// in the time by which two starts may differ.
#[test]
fn forged_guesses_do_not_make_a_connection_count_less() {
    for seed in 0..5000 {
        let mut r = Rng(seed);
        let (guess, last) = (r.unit() * 2.0, r.unit() * 4.0);
        let long = r.below(900) as i64 * SECOND;
        let total = |forged: Option<(f64, i64)>, flood: u64| {
            let mut p = Pending::new(Now(T0), 4, 300.0, 3600 * SECOND, 1000, 4.0).unwrap();
            let left = |e: Evidence, t: i64| {
                e.charge() * (-((T0 + long - t) as f64) / SECOND as f64 / 300.0).exp()
            };
            let mut sum = 0.0;
            if let Some((score, before)) = forged {
                let e = p.open(Now(T0 - before), 1, T0 - before, score).evidence;
                sum += left(e, T0 - before);
            }
            sum += left(p.open(Now(T0), 1, T0, guess).evidence, T0);
            for k in 0..flood {
                let _ = p.open(Now(T0), 100 + k, T0, 2.0);
            }
            let s = p.close(Now(T0 + long), &1, T0, last, Basis::Exchange);
            assert_eq!(s.evidence.proven(), last);
            sum + s.evidence.charge()
        };
        let alone = total(None, 0);
        let f = (charge(&mut r).min(2.0), r.below(1000) as i64);
        assert!(total(Some(f), 0) >= alone - 1e-4, "seed {seed}");
        assert!(total(None, 9) >= alone - 1e-9, "seed {seed}");
    }
}

#[test]
fn a_finished_record_that_nobody_answered_is_no_proof() {
    let mut p = Pending::new(Now(T0), 9, 300.0, SECOND, 0, 4.0).unwrap();
    let s = p.close(Now(T0), &1, T0, 4.0, Basis::OneWay);
    assert_eq!((s.evidence.charge(), s.evidence.proven()), (4.0, 0.0));
}

/// Learning is part of it: an hour of forged touches before an attack must not use
/// up the time for which a baseline stops learning.
#[test]
fn forged_touches_neither_stop_nor_start_learning() {
    let run = |forge: bool| {
        let mut r = Rng(7);
        let mut h = host::<2>();
        let mut seen = Vec::new();
        for i in 0..10_000 {
            let t = f64::from(i) * 10.0;
            if forge && (8600..9800).contains(&i) {
                hit(&mut h, t - 1.0, Evidence::one_way(20.0));
            }
            // Rises, but so little that it takes the slow detector.
            let more = if i > 9000 { 1.5 } else { 0.0 };
            h.tick(Now(at(t)), [20.0 + more + r.gauss(), 5.0 + r.gauss()]);
            // The forged ones themselves are gone after 20 minutes.
            seen.push(h.level(Now(at(t))) > Level::Quiet && !(8600..9950).contains(&i));
        }
        seen
    };
    let alone = run(false);
    assert!(alone.contains(&true));
    assert_eq!(alone, run(true));
}

/// Where Watch ends: traffic that somebody steers can also teach what is usual. If
/// one of these fails, the README is out of date.
#[test]
fn known_limit_traffic_that_grows_slowly_is_not_noticed() {
    const END: i32 = 110_000;
    let level = |forge: bool| {
        let mut r = Rng(1);
        let mut h = host::<1>();
        let mut top = Level::Quiet;
        for i in 0..END + 10 {
            let t = Now(at(f64::from(i) * 10.0));
            // A little more every day for eleven days, then the attack: 10 more.
            let more = match i {
                END.. => 10.0,
                _ if forge => f64::from(i) / 10_000.0,
                _ => 0.0,
            };
            h.tick(t, [20.0 + more + r.gauss()]);
            if i >= END {
                top = top.max(h.level(t));
            }
        }
        top
    };
    assert_eq!(level(false), Level::Watch);
    assert_eq!(level(true), Level::Quiet);
}

#[test]
fn known_limit_what_lasts_or_swings_hides_a_burst() {
    // What the samples are for a while; whether 40 is noticed then, in a minute and
    // in an hour.
    let noticed = |ticks: u32, before: fn(u32) -> f64| {
        let mut r = Rng(3);
        let mut h = host::<1>();
        let mut i = 0;
        let mut go = |ticks: u32, level: &dyn Fn(u32) -> f64| {
            let mut top = Level::Quiet;
            for k in 0..ticks {
                i += 1;
                let now = Now(at(f64::from(i) * 10.0));
                h.tick(now, [level(k) + r.gauss()]);
                top = top.max(h.level(now));
            }
            top
        };
        go(9000, &|_| 20.0);
        go(ticks, &before);
        (go(6, &|_| 40.0), go(354, &|_| 40.0))
    };
    const NO: Level = Level::Quiet;
    const YES: Level = Level::Watch;
    assert_eq!(noticed(2160, |_| 20.0), (YES, YES));
    // The same level for two days.
    assert_eq!(noticed(17_280, |_| 40.0), (NO, NO));
    // Up and down every minute for six hours: a short burst is hidden.
    assert_eq!(noticed(2160, |k| f64::from(k / 6 % 2) * 40.0), (NO, YES));
}
