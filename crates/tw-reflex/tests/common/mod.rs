//! What the tests share. All data is generated.
#![allow(dead_code)]

use std::sync::Arc;
use tw_reflex::*;

pub const T0: i64 = 1_800_000_000 * SECOND;

/// Seeded, so that every run is the same.
#[derive(Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub fn gauss(&mut self) -> f64 {
        let u = 1.0 - self.unit();
        (-2.0 * u.ln()).sqrt() * (std::f64::consts::TAU * self.unit()).cos()
    }
    /// A time in an event: mostly right, sometimes anything at all.
    pub fn stamp(&mut self, now: i64) -> i64 {
        match self.below(8) {
            0 => now.saturating_add(86_400 * SECOND),
            1 => now.saturating_sub(86_400 * SECOND),
            2 => self.next() as i64,
            3 => [i64::MIN, i64::MAX, 0, -1][self.below(4) as usize],
            _ => now - self.below(5 * SECOND as u64) as i64,
        }
    }
}

pub fn feature(basis: Basis) -> Feature {
    Feature {
        min_std: 0.1,
        basis,
    }
}

pub fn config<const N: usize>(basis: [Basis; N]) -> Arc<Config<N>> {
    Arc::new(Config::new(Settings::new(basis.map(feature))).unwrap())
}

pub fn host() -> HostReflex<1> {
    HostReflex::new(config([Basis::Exchange]), Now(T0))
}

/// `T0` and so many seconds.
pub fn at(secs: f64) -> i64 {
    T0 + (secs * SECOND as f64) as i64
}

/// An event whose time is right.
pub fn hit<const N: usize>(h: &mut HostReflex<N>, secs: f64, e: Evidence) -> Level {
    h.event(Now(at(secs)), at(secs), e);
    h.level(Now(at(secs)))
}
