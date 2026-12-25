//! The part of the gate of S3 that is about rhythm: a beacon every 6 hours with 30
//! percent jitter is flagged. The detector for regular contacts does that. Whether a
//! look at the times that the series keep of each pair would find more is counted
//! here, with the same search.

mod home;

use home::*;
use hushwatch_engine::rhythms::Settings;
use std::time::Instant;
use tw_event::{Event, Source};
use tw_rhythm::{Search, find};
use tw_signal::{Book, Key, Witness};
use tw_testgen::message::Rng;

const DEVICE: &str = "fd00::2";
const ADDRESS: &str = "2001:db8:7::7";
const BEATS: usize = 40;

fn seeds() -> u64 {
    let n = std::env::var("SEEDS").ok().and_then(|s| s.parse().ok());
    n.unwrap_or(10)
}

/// Beats until the times kept of the pair have a rhythm, looked at after each.
fn by_series(all: &[(i64, Event)]) -> Option<usize> {
    let dir = tempfile::tempdir().unwrap();
    let set = tw_signal::Settings {
        enabled: true,
        ..Default::default()
    };
    let site = tw_signal::Site {
        internal: vec!["fd00::/8".parse().unwrap()],
        witnesses: vec![Witness {
            name: "zeek".into(),
            tools: vec![Source::Zeek],
            silent_secs: 900,
        }],
        ..Default::default()
    };
    let now = Instant::now();
    let book = Book::open(dir.path(), set, site, now).unwrap();
    let k = Key::Pair(DEVICE.parse().unwrap(), ADDRESS.parse().unwrap());
    let mut beats = 0;
    for (i, (t, e)) in all.iter().enumerate() {
        book.see(("conn", i as u64 + 1), "zeek", e, *t, now);
        // Of the two lines of a beat only one is a connection.
        beats += i % 2;
        if i % 2 == 1 && find(&book.store().times(&k), &Search::default()).is_some() {
            return Some(beats);
        }
    }
    None
}

fn by_detector(all: &[(i64, Event)]) -> Option<usize> {
    let dir = tempfile::tempdir().unwrap();
    let set = Settings {
        learn_days: 0,
        ..Settings::default()
    };
    let mut s = Sim::new(dir.path(), set);
    for (i, beat) in all.chunks(2).enumerate() {
        s.run(beat);
        if !s.reports("regular_contact", DEVICE).is_empty() {
            return Some(i + 1);
        }
    }
    None
}

#[test]
fn a_beacon_every_six_hours_with_30_percent_jitter_is_flagged() {
    for grid in [false, true] {
        for rotates in [false, true] {
            let (mut detector, mut series, mut only) = (vec![], vec![], 0);
            for seed in 0..seeds() {
                let b = Beacon {
                    secs: 6.0 * 3600.0,
                    jitter: 0.3,
                    grid,
                };
                let at = b.times(&mut Rng::new(seed + 1), START, BEATS);
                let beat = |(n, t): (usize, &i64)| {
                    let to = if rotates { rotating(n) } else { ADDRESS.into() };
                    whole(*t, DEVICE, &to, IMPLANT)
                };
                let all: Vec<_> = at.iter().enumerate().flat_map(beat).collect();
                let (d, s) = (by_detector(&all), by_series(&all));
                only += usize::from(d.is_none() && s.is_some());
                detector.extend(d);
                series.extend(s);
            }
            detector.sort_unstable();
            series.sort_unstable();
            let half = |v: &[usize]| v.get(v.len() / 2).copied();
            println!(
                "grid {grid}, new addresses {rotates}: detector {} of {}, half after {:?} beats, most {:?}; times of the pair {}, half after {:?}, most {:?}; only by the latter {only}",
                detector.len(),
                seeds(),
                half(&detector),
                detector.last(),
                series.len(),
                half(&series),
                series.last()
            );
            assert_eq!(detector.len() as u64, seeds(), "grid {grid}, {rotates}");
            assert_eq!(only, 0, "the series would add something");
        }
    }
}
