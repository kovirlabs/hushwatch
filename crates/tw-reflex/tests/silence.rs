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
        let (h, r) = (host::<1>(), Rng(seed));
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

/// Its usual traffic stands out then, which is watched and no more, and is usual
/// again within a day.
#[test]
fn coming_back_after_a_silence() {
    for seed in 0..20 {
        for hours in [1, 5, 12, 72] {
            let mut w = Run::new(seed);
            w.go(2 * DAY, 20.0);
            assert_eq!(w.go(hours * HOUR, 0.0), Level::Watch);
            assert_eq!(w.go(HOUR, 20.0), Level::Watch, "seed {seed}");
            w.go(DAY, 20.0);
            assert_eq!(w.go(1, 20.0), Level::Quiet, "seed {seed}, {hours} hours");
        }
    }
}

/// A burst is noticed also when it comes right after a silence.
#[test]
fn a_burst_after_a_silence_is_watched() {
    for seed in 0..20 {
        let mut w = Run::new(seed);
        w.go(2 * DAY, 20.0);
        w.go(5 * HOUR, 0.0);
        assert_eq!(w.go(6, 40.0), Level::Watch, "seed {seed}");
    }
}

/// Less than before for good becomes usual, and so does more.
#[test]
fn a_host_that_does_less_for_good() {
    for seed in 0..3 {
        let mut w = Run::new(seed);
        w.go(2 * DAY, 20.0);
        assert_eq!(w.go(HOUR, 8.0), Level::Watch);
        w.go(DAY, 8.0);
        assert_eq!(w.go(1, 8.0), Level::Quiet, "seed {seed}");
        assert_eq!(w.go(10, 20.0), Level::Watch, "seed {seed}");
    }
}
