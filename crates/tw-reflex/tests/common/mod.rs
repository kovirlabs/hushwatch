//! What the tests share. All data is generated.
#![allow(dead_code)]

use std::sync::Arc;
use tw_reflex::*;

pub const T0: i64 = 1_800_000_000 * SECOND;
pub const HOUR: f64 = 3600.0;
pub const DAY: f64 = 86_400.0;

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
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub fn sign(&mut self) -> Evidence {
        Evidence::Sign(Sign::ALL[self.below(Sign::ALL.len() as u64) as usize])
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

pub fn config() -> Arc<Config> {
    Arc::new(Config::new(Settings::default()).unwrap())
}

pub fn host() -> HostReflex {
    HostReflex::new(config(), Now(T0))
}

/// `T0` and so many seconds.
pub fn at(secs: f64) -> i64 {
    T0 + (secs * SECOND as f64) as i64
}

/// An event whose time is right.
pub fn hit(h: &mut HostReflex, secs: f64, e: Evidence) -> Level {
    h.event(Now(at(secs)), at(secs), e);
    h.level(Now(at(secs)))
}

pub fn strong(s: Sign) -> bool {
    Settings::default().strength(s) == Strength::Strong
}
