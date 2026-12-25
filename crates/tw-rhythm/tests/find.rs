//! What is called a rhythm, and what is not. All series are generated.

use tw_rhythm::{MOST, Rhythm, Search, by_phase, find};
use tw_testgen::message::Rng;

const SECOND: f64 = 1e6;

fn even(r: &mut Rng) -> f64 {
    r.range(0, 1 << 52) as f64 / (1u64 << 52) as f64
}

fn wait(r: &mut Rng, secs: f64) -> f64 {
    -secs * (1.0 - even(r)).max(1e-15).ln()
}

/// Beats in seconds, on a grid or each counted from the last.
fn beats(r: &mut Rng, period: f64, jitter: f64, grid: bool, n: usize) -> Vec<f64> {
    let mut last = 0.0;
    let mut out = vec![];
    for i in 1..=n {
        let off = period * jitter * (2.0 * even(r) - 1.0);
        last = if grid {
            i as f64 * period
        } else {
            last + period + off
        };
        out.push(if grid { last + off } else { last });
    }
    out
}

fn micros(v: &[f64]) -> Vec<i64> {
    let mut v: Vec<i64> = v.iter().map(|t| (t * SECOND) as i64).collect();
    v.sort_unstable();
    v
}

fn close(found: f64, real: f64) -> bool {
    (found / real - 1.0).abs() < 0.15
}

#[test]
fn both_kinds_are_found_at_all_periods() {
    let mut missed = 0;
    for period in [15.0, 60.0, 300.0, 3600.0, 21_600.0] {
        for (jitter, n) in [(0.0, 10), (0.1, 20), (0.3, 50)] {
            for grid in [false, true] {
                for seed in 0..10 {
                    let v = beats(&mut Rng::new(seed), period, jitter, grid, n);
                    let f = find(&micros(&v), &Search::default());
                    let ok = f.is_some_and(|f| close(f.period, period));
                    missed += usize::from(!ok);
                }
            }
        }
    }
    assert!(missed <= 6, "{missed} of 300");
}

#[test]
fn a_grid_with_jitter_is_found_among_other_events() {
    let mut ok = 0;
    for seed in 0..20 {
        let mut r = Rng::new(seed);
        let mut v = beats(&mut r, 300.0, 0.05, true, 100);
        let mut t = 0.0;
        while t < 30_000.0 {
            t += wait(&mut r, 400.0);
            v.push(t);
        }
        let v = micros(&v);
        let right = |f: Option<Rhythm>| f.is_some_and(|f| close(f.period, 300.0));
        // The grid is seen by itself, whichever look is surer in the end.
        ok += usize::from(right(by_phase(&v, &Search::default())));
        assert!(right(find(&v, &Search::default())), "seed {seed}");
    }
    assert!(ok >= 18, "{ok}");
}

#[test]
fn chance_is_no_rhythm() {
    let mut called = 0;
    for seed in 0..200 {
        let mut r = Rng::new(seed);
        // An even rate, one that changes a thousandfold, and bursts.
        let mut all = [vec![], vec![], vec![]];
        let (mut a, mut b, mut c) = (0.0, 0.0, 0.0);
        for i in 0..200 {
            a += wait(&mut r, 100.0);
            all[0].push(a);
            b += wait(&mut r, 10f64.powi(1 + (i / 50) % 4));
            all[1].push(b);
            c += wait(&mut r, if i % 10 == 0 { 5000.0 } else { 2.0 });
            all[2].push(c);
        }
        for v in &all {
            called += usize::from(find(&micros(v), &Search::default()).is_some());
        }
    }
    assert_eq!(called, 0);
}

/// Awake for sixteen hours and busier in the evening: not a beat of twelve hours.
#[test]
fn the_day_of_a_person_is_no_rhythm() {
    for seed in 0..200 {
        let mut r = Rng::new(seed);
        let (mut v, mut t) = (vec![], 0.0);
        while v.len() < 128 {
            t += wait(&mut r, 5000.0);
            let hour = (t / 3600.0) % 24.0;
            if hour < 7.0 {
                // The first thing in the morning. With the evening this makes two
                // times a day, which twelve hours fit better than a day does.
                t += (7.0 - hour + even(&mut r) / 5.0) * 3600.0;
                v.push(t);
            } else if hour >= 17.0 || even(&mut r) > 0.6 {
                v.push(t);
            }
        }
        let v = micros(&v);
        for n in (16..=128).step_by(8) {
            let f = find(&v[..n], &Search::default());
            assert!(f.is_none(), "seed {seed}, {n}: {f:?}");
        }
    }
}

#[test]
fn an_exact_beat_has_its_own_period_and_not_a_part_of_it() {
    for period in [60.0, 3600.0, 40_000.0] {
        for n in 7..60 {
            let v = beats(&mut Rng::new(1), period, 0.0, true, n);
            let f = find(&micros(&v), &Search::default()).unwrap();
            assert!(close(f.period, period), "{period} {n}: {f:?}");
        }
    }
}

/// Only the look at the grid leaves them out.
#[test]
fn a_real_beat_of_twelve_hours_is_found() {
    for (jitter, n) in [(0.0, 8), (0.1, 20)] {
        let v = beats(&mut Rng::new(1), 43_000.0, jitter, true, n);
        let f = find(&micros(&v), &Search::default());
        assert!(
            f.is_some_and(|f| close(f.period, 43_000.0)),
            "{jitter}: {f:?}"
        );
    }
}

/// It is not enough to be unlikely in one place: there are many to look at.
#[test]
fn how_many_beats_it_takes_at_least() {
    let v = micros(&beats(&mut Rng::new(1), 300.0, 0.0, true, 7));
    assert!(find(&v[..6], &Search::default()).is_none());
    assert!(find(&v, &Search::default()).is_some());
}

#[test]
fn a_rhythm_that_begins_late_is_found() {
    let mut r = Rng::new(3);
    let (mut v, mut t) = (vec![], 0.0);
    for _ in 0..150 {
        t += wait(&mut r, 500.0);
        v.push(t);
    }
    let later = beats(&mut r, 120.0, 0.1, false, 40);
    v.extend(later.iter().map(|b| b + t));
    let f = find(&micros(&v), &Search::default()).unwrap();
    assert!(close(f.period, 120.0), "{f:?}");
    assert!(f.first >= micros(&v)[120], "{f:?}");
}

#[test]
fn several_connections_at_a_beat_are_one_beat() {
    let mut r = Rng::new(4);
    let mut v = beats(&mut r, 300.0, 0.1, false, 20);
    for t in v.clone() {
        v.extend([t + 0.2, t + 0.5]);
    }
    let f = find(&micros(&v), &Search::default()).unwrap();
    assert!(close(f.period, 300.0) && f.beats <= 20, "{f:?}");
}

#[test]
fn only_periods_that_are_asked_for() {
    let v = micros(&beats(&mut Rng::new(5), 60.0, 0.0, false, 100));
    let s = |shortest, longest| Search {
        shortest,
        longest,
        ..Search::default()
    };
    assert!(find(&v, &s(10.0, 3600.0)).is_some());
    for (a, b) in [(100.0, 3600.0), (10.0, 50.0)] {
        if let Some(f) = find(&v, &s(a, b)) {
            panic!("{a} to {b}: {f:?}");
        }
    }
    let few = Search {
        least: 101,
        ..Search::default()
    };
    assert!(find(&v, &few).is_none());
}

#[test]
fn odd_input_does_no_harm() {
    let s = Search::default();
    assert!(find(&[], &s).is_none());
    assert!(find(&[7], &s).is_none());
    assert!(find(&[7; 300], &s).is_none());
    let far = [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX];
    let _ = find(&far, &s);
    // More than it looks at, and out of order.
    let v = micros(&beats(&mut Rng::new(6), 60.0, 0.1, false, 3 * MOST));
    assert!(find(&v, &s).is_some_and(|f| close(f.period, 60.0) && f.beats <= MOST));
    let mut back = v[..60].to_vec();
    back.reverse();
    let _ = find(&back, &s);
}
