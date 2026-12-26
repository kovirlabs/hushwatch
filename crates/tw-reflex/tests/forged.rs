//! Signs can be forged. What that can do, and what it cannot.

mod common;
use common::*;
use tw_reflex::*;

/// A clock that mostly goes on, and sometimes is put back or ahead.
fn step(r: &mut Rng) -> i64 {
    match r.below(200) {
        0 => -(r.below(7200 * SECOND as u64) as i64),
        1 => r.below(7200 * SECOND as u64) as i64,
        _ => r.below(60 * SECOND as u64) as i64,
    }
}

#[test]
fn no_signs_lead_to_act() {
    for seed in 0..300 {
        let mut r = Rng(seed);
        let mut h = host();
        let mut t = T0;
        for _ in 0..4000 {
            t += step(&mut r);
            h.event(Now(t), r.stamp(t), r.sign());
            assert!(h.level(Now(t)) < Level::Act, "seed {seed}");
        }
        assert_eq!(h.votes(Now(t)), Votes::default());
    }
}

/// With a clock that jumps, too: signs do not even move the time of the votes. And an
/// attack is never seen less because of them.
#[test]
fn signs_neither_hasten_nor_delay_nor_end_act_nor_lower_a_level() {
    let mut acts = 0;
    for seed in 0..600 {
        let mut r = Rng(seed);
        let (mut a, mut b) = (host(), host());
        let every: Vec<_> = Evidence::all().collect();
        let mut t = T0;
        for _ in 0..400 {
            t += step(&mut r) * 20;
            for _ in 0..r.below(4) {
                b.event(Now(t + step(&mut r)), r.stamp(t), r.sign());
            }
            if r.below(10) == 0 {
                let e = every[r.below(4) as usize];
                let from = r.stamp(t);
                a.event(Now(t), from, e);
                b.event(Now(t), from, e);
            }
            assert_eq!(a.votes(Now(t)), b.votes(Now(t)), "seed {seed}");
            let (x, y) = (a.level(Now(t)), b.level(Now(t)));
            assert!(y >= x, "seed {seed}");
            assert_eq!(x == Level::Act, y == Level::Act);
            acts += u32::from(x == Level::Act);
        }
    }
    assert!(acts > 10_000, "{acts}");
}

/// Real signs with forged ones in between, by a clock that goes on: never a lower
/// level, and none of the real ones is gone earlier.
#[test]
fn forged_signs_hide_no_real_ones() {
    for seed in 0..300 {
        let mut r = Rng(seed);
        let (mut a, mut b) = (host(), host());
        let mut t = T0;
        for _ in 0..500 {
            t += r.below(900 * SECOND as u64) as i64;
            b.event(Now(t), r.stamp(t), r.sign());
            if r.below(3) == 0 {
                let (e, from) = (r.sign(), t - r.below(400 * SECOND as u64) as i64);
                a.event(Now(t), from, e);
                b.event(Now(t), from, e);
            }
            assert!(b.level(Now(t)) >= a.level(Now(t)), "seed {seed}");
            let more = b.standing(Now(t));
            for s in a.standing(Now(t)) {
                let same = more.iter().find(|x| x.what == s.what).unwrap();
                assert!(same.until >= s.until, "seed {seed}");
            }
        }
    }
}

/// Forged ones can bring any host to Watch and keep it there. More than that they
/// cannot do, and it is over an hour after the last.
#[test]
fn known_limit_forged_signs_keep_a_host_at_watch() {
    let mut h = host();
    for i in 0..1000 {
        let e = Evidence::Sign(Sign::DecoyTouched);
        assert_eq!(hit(&mut h, f64::from(i) * 3000.0, e), Level::Watch);
    }
    assert_eq!(h.level(Now(at(999.0 * 3000.0 + HOUR))), Level::Quiet);
}
