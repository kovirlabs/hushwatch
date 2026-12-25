//! Settings. The defaults were tried on generated noise only.

use crate::SECOND;

#[derive(Debug, Clone, PartialEq)]
pub struct Settings<const N: usize> {
    /// For each number that is sampled at a tick, the smallest spread to reckon with,
    /// so that a very steady host does not stand out by a trifle.
    pub min_std: [f64; N],
    /// Weight of a new sample in the baseline for sudden changes.
    pub fast_alpha: f64,
    /// The same in the baseline for slow drift.
    pub slow_alpha: f64,
    /// Samples before each of them gives a score.
    pub fast_warmup: u32,
    pub slow_warmup: u32,
    /// CUSUM: drift to ignore, sum at which it fires, limit for one sample.
    pub cusum_k: f64,
    pub cusum_h: f64,
    pub cusum_clip: f64,
    /// A z-score adds what it exceeds this by,
    pub z_floor: f64,
    /// and at most this much.
    pub z_cap: f64,
    /// Added each time CUSUM fires.
    pub drift_charge: f64,
    /// Seconds in which charge drains to 37 percent.
    pub tau: f64,
    /// The most charge a host can hold.
    pub most: f64,
    pub watch_on: f64,
    pub watch_off: f64,
    /// An event has a vote on Act if its charge is at least this. Never learned.
    pub decoy_from: f64,
    pub signature_from: f64,
    pub log_from: f64,
    /// Seconds for which a vote stands.
    pub vote_holds: f64,
    /// An event counts as at most this many seconds old. So a clock that is wrong
    /// makes evidence weaker, and never makes it vanish.
    pub max_age: f64,
    /// Ticks after which a baseline learns again although something is odd.
    pub max_freeze: u32,
}

impl<const N: usize> Settings<N> {
    pub fn new(min_std: [f64; N]) -> Self {
        Settings {
            min_std,
            fast_alpha: 0.02,
            slow_alpha: 0.0005,
            fast_warmup: 60,
            slow_warmup: 360,
            cusum_k: 0.5,
            cusum_h: 10.0,
            cusum_clip: 4.0,
            z_floor: 3.0,
            z_cap: 4.0,
            drift_charge: 4.0,
            tau: 300.0,
            most: 20.0,
            watch_on: 4.0,
            watch_off: 2.0,
            decoy_from: 2.0,
            signature_from: 2.0,
            log_from: 2.0,
            vote_holds: 86_400.0,
            max_age: 300.0,
            max_freeze: 360,
        }
    }
}

/// The setting that cannot be used, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadSetting(pub &'static str);

impl std::fmt::Display for BadSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for BadSetting {}

/// Settings that were checked. All hosts share one.
#[derive(Debug, Clone)]
pub struct Config<const N: usize> {
    pub(crate) set: Settings<N>,
    pub(crate) drain: Drain,
    pub(crate) vote_holds: i64,
    pub(crate) max_age: i64,
}

/// How charge drains.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Drain {
    pub(crate) tau: f64,
    pub(crate) span: i64,
}

/// Longest time for a setting: ten years.
const LONG: f64 = 315_360_000.0;

impl Drain {
    /// So many `tau` between two marks; see `Charge`.
    pub(crate) const TAUS: f64 = 32.0;

    pub(crate) fn new(tau: f64) -> Result<Drain, BadSetting> {
        if !(1.0..=LONG).contains(&tau) {
            return Err(BadSetting("tau must be from 1 second to 10 years"));
        }
        let tau = (tau * SECOND as f64).round();
        let span = (tau * Self::TAUS) as i64;
        Ok(Drain { tau, span })
    }

    /// What is left of 1 after `t`.
    pub(crate) fn left(&self, t: i64) -> f64 {
        (-(t as f64) / self.tau).exp()
    }
}

impl<const N: usize> Config<N> {
    pub fn new(set: Settings<N>) -> Result<Self, BadSetting> {
        let s = &set;
        let need = |ok: bool, why| if ok { Ok(()) } else { Err(BadSetting(why)) };
        let positive = |x: f64| x > 0.0 && x.is_finite();
        let share = |a: f64| a > 0.0 && a <= 1.0;
        need(
            s.min_std.iter().all(|x| positive(*x)),
            "min_std must be above 0",
        )?;
        need(
            share(s.fast_alpha) && share(s.slow_alpha),
            "fast_alpha and slow_alpha must be above 0 and at most 1",
        )?;
        need(
            s.cusum_k >= 0.0 && positive(s.cusum_h) && positive(s.cusum_clip),
            "cusum_k must not be negative, cusum_h and cusum_clip must be above 0",
        )?;
        need(s.cusum_clip > s.cusum_k, "cusum_clip must be above cusum_k")?;
        need(
            s.z_floor >= 0.0 && s.z_floor.is_finite() && positive(s.z_cap),
            "z_floor must not be negative, z_cap must be above 0",
        )?;
        need(positive(s.drift_charge), "drift_charge must be above 0")?;
        need(
            0.0 < s.watch_off && s.watch_off < s.watch_on,
            "watch_off must be above 0 and below watch_on",
        )?;
        need(
            s.watch_on <= s.most && s.most.is_finite(),
            "most must be at least watch_on",
        )?;
        need(
            positive(s.decoy_from) && positive(s.signature_from) && positive(s.log_from),
            "decoy_from, signature_from and log_from must be above 0",
        )?;
        let time = |x: f64| (0.0..=LONG).contains(&x);
        need(
            time(s.vote_holds) && time(s.max_age) && s.vote_holds > s.max_age,
            "vote_holds and max_age must be from 0 to 10 years, and vote_holds the longer",
        )?;
        Ok(Config {
            drain: Drain::new(s.tau)?,
            vote_holds: (s.vote_holds * SECOND as f64) as i64,
            max_age: (s.max_age * SECOND as f64) as i64,
            set,
        })
    }

    pub fn settings(&self) -> &Settings<N> {
        &self.set
    }
}
