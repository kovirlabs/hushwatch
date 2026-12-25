//! A host that was away and comes back is not an attack.

mod common;
use common::*;
use tw_reflex::*;

const HOUR: u32 = 360;
const DAY: u32 = 24 * HOUR;

struct Run {
    h: HostReflex<1>,
    r: Rng,
    i: u32,
}

impl Run {
    fn new(seed: u64) -> Run {
        let (h, r) = (host(), Rng(seed));
        Run { h, r, i: 0 }
    }
    /// So many ticks around `level`, 0 being silence; the highest level reached.
    fn go(&mut self, ticks: u32, level: f64) -> Level {
        let mut top = Level::Quiet;
        for _ in 0..ticks {
            let now = Now(at(f64::from(self.i) * 10.0));
            let noise = if level == 0.0 { 0.0 } else { self.r.gauss() };
            self.h.tick(now, [level + noise]);
            top = top.max(self.h.level(now));
            self.i += 1;
        }
        top
    }
}

#[test]
fn coming_back_after_a_silence_is_no_attack() {
    for seed in 0..20 {
        for hours in [1, 2, 5, 12, 72, 14 * 24] {
            let mut w = Run::new(seed);
            w.go(2 * DAY, 20.0);
            assert!(w.go(hours * HOUR, 0.0) < Level::Act);
            let back = w.go(6 * HOUR, 20.0);
            assert!(back < Level::Act, "seed {seed}, {hours} hours");
        }
    }
}

#[test]
fn on_by_day_and_off_by_night() {
    for seed in 0..20 {
        for on in [2, 8, 16] {
            let mut w = Run::new(seed);
            for day in 0..8 {
                let top = w.go(on * HOUR, 20.0).max(w.go((24 - on) * HOUR, 0.0));
                assert!(top < Level::Act, "seed {seed}, {on} hours, day {day}");
            }
        }
    }
}

/// What is seen every day is not forgotten.
#[test]
fn on_and_off_for_longer_than_it_is_remembered() {
    for on in [2, 8, 16] {
        let mut w = Run::new(1);
        for day in 0..45 {
            let top = w.go(on * HOUR, 20.0).max(w.go((24 - on) * HOUR, 0.0));
            assert!(top < Level::Act, "{on} hours, day {day}");
        }
    }
}

#[test]
fn a_real_burst_after_a_silence_still_acts() {
    for seed in 0..20 {
        for hours in [1, 5, 72] {
            // At once, and after an hour of the usual.
            for usual in [0, HOUR] {
                let mut w = Run::new(seed);
                w.go(2 * DAY, 20.0);
                w.go(hours * HOUR, 0.0);
                w.go(usual, 20.0);
                assert_eq!(w.go(6, 40.0), Level::Act, "seed {seed}, {hours} hours");
            }
        }
    }
}

#[test]
fn a_new_host_proves_nothing_by_its_samples() {
    for seed in 0..20 {
        // First heard of while idle, or on for less than an hour and then off.
        for (first, on) in [(HOUR, 0), (3 * HOUR, 0), (0, 80), (0, 300)] {
            let mut w = Run::new(seed);
            w.go(first, 0.0);
            w.go(on, 20.0);
            w.go(5 * HOUR, 0.0);
            assert!(w.go(4 * HOUR, 20.0) < Level::Act, "seed {seed}");
            for _ in 0..3 {
                w.go(16 * HOUR, 0.0);
                assert!(w.go(8 * HOUR, 20.0) < Level::Act, "seed {seed}");
            }
        }
    }
    // What it does in completed exchanges counts from the beginning.
    let mut h = host();
    hit(&mut h, 0.0, Evidence::exchange(16.0));
    assert_eq!(hit(&mut h, 40.0, Evidence::exchange(1.0)), Level::Act);
}

/// Less than before for good: it becomes usual, quietly. A return to the old level
/// is Watch while that is remembered, and more than that is Act at any time. When
/// the old level is forgotten, going back to it is a burst like any other.
#[test]
fn a_host_that_does_less_for_good() {
    for seed in 0..3 {
        let mut w = Run::new(seed);
        w.go(2 * DAY, 20.0);
        assert_eq!(w.go(HOUR, 8.0), Level::Watch);
        w.go(DAY, 8.0);
        assert_eq!(w.go(1, 8.0), Level::Quiet, "seed {seed}");
        assert_eq!(w.go(10, 20.0), Level::Watch, "seed {seed}");
        w.go(DAY, 8.0);
        assert_eq!(w.go(10, 40.0), Level::Act, "seed {seed}");
        w.go(DAY, 8.0);
        assert_eq!(w.go(10, 20.0), Level::Watch, "seed {seed}");
        w.go(36 * DAY, 8.0);
        assert_eq!(w.go(10, 20.0), Level::Act, "seed {seed}");
    }
}

/// Where it ends: longer away than it is remembered.
#[test]
fn known_limit_away_for_longer_than_it_is_remembered() {
    let mut w = Run::new(1);
    w.go(2 * DAY, 20.0);
    w.go(36 * DAY, 0.0);
    assert_eq!(w.go(HOUR, 20.0), Level::Act);
}
