//! How the settings for rare messages do on generated sources.
//!
//! ```text
//! cargo run --release -p hushwatch-engine --example rare -- MACHINE > runs/...json
//! ```
//!
//! Each source has 30 kinds of ordinary messages, of which the first is the
//! most frequent (the k-th has a share of 1/k), five daily jobs, three weekly
//! ones, two monthly ones, and five messages that are said once while the source
//! is learned and once more at least 30 days later. Only the last five are what
//! the rule is for. Nothing here comes from a real network.

use hushwatch_engine::catalogue::{Catalogue, Settings};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::process::Command;
use std::time::{Duration, Instant};
use tw_rules::Detection;
use tw_template::TemplateId;
use tw_template::alert::{Found, Source};
use tw_testgen::message::Rng;

const DAY: u64 = 86_400;
const DAYS: u64 = 74;
const SEEDS: u64 = 10;
const WALL: i64 = 1_796_083_200_000_000;

/// Seconds and kinds of all messages of a source with about `each_day`
/// ordinary messages.
fn messages(each_day: u64, seed: u64) -> Vec<(u64, String)> {
    let mut r = Rng::new(seed * 1000 + each_day);
    let weights: Vec<f64> = (1..=30).map(|k| 1.0 / f64::from(k)).collect();
    let all: f64 = weights.iter().sum();
    let mut out = Vec::new();
    for _ in 0..each_day * DAYS {
        let mut x = r.range(0, 1 << 40) as f64 / (1u64 << 40) as f64 * all;
        let k = weights.iter().position(|w| {
            x -= w;
            x <= 0.0
        });
        let at = r.range(0, DAYS * DAY - 1);
        out.push((at, format!("ordinary {}", k.unwrap_or(29))));
    }
    for (name, n, every) in [("daily", 5, 1), ("weekly", 3, 7), ("monthly", 2, 30)] {
        for i in 0..n {
            let mut at = r.range(0, every.min(14) * DAY);
            while at < DAYS * DAY {
                // Up to an hour late.
                out.push((at + r.range(0, 3600), format!("{name} {i}")));
                at += every * DAY;
            }
        }
    }
    for i in 0..5 {
        let first = r.range(0, 14 * DAY);
        let again = r.range(first + 30 * DAY, DAYS * DAY);
        out.push((first, format!("returning {i}")));
        out.push((again, format!("returning {i}")));
    }
    out.sort();
    out
}

/// Templates reported as rare, by group.
fn run(set: &Settings, each_day: u64) -> BTreeMap<String, u64> {
    let mut found = BTreeMap::new();
    for seed in 0..SEEDS {
        let dir = std::env::temp_dir().join(format!("hushwatch-rare-{}", std::process::id()));
        let start = Instant::now();
        let mut c = Catalogue::open(&dir, set.clone(), 1, start).expect("a folder to write to");
        let mut hour = 0;
        let mut reports = BTreeMap::new();
        for (line, (at, kind)) in messages(each_day, seed).into_iter().enumerate() {
            let now = start + Duration::from_secs(at);
            c.tick(now, now);
            if at / 3600 != hour {
                hour = at / 3600;
                // Not written anywhere: only what is reported matters here.
                let rare = |d: &Detection| d.rule == "rare_message";
                for d in c.collect(now, true).reports.into_iter().filter(rare) {
                    // A report that has grown comes again.
                    reports.insert(d.ts_micros, d.values);
                }
            }
            let f = Found {
                id: TemplateId::of(&kind),
                text: kind,
                cut: false,
                source: Source::default(),
            };
            let wall = WALL + at as i64 * 1_000_000;
            let line = ("generated", line as u64 + 1);
            c.add(line, &f, &Value::Null, Some(wall), wall, now);
        }
        for v in reports.into_values().flatten() {
            let words: Vec<&str> = v.rsplitn(3, ' ').collect();
            *found.entry(words[1].to_string()).or_default() += 1;
        }
        let _ = std::fs::remove_dir_all(dir);
    }
    found
}

fn says(program: &str, arg: &str) -> String {
    let out = Command::new(program).arg(arg).output();
    out.map_or(String::new(), |o| {
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    })
}

fn main() {
    let machine = std::env::args().nth(1).unwrap_or("unnamed".into());
    let mut results = Vec::new();
    for each_day in [10, 50, 200, 1000, 5000] {
        // The second leaves the score alone to decide.
        for rare_below in [1.0, 1e9] {
            for bits in [6, 8, 10, 12, 14] {
                let set = Settings {
                    rare_bits: f64::from(bits),
                    rare_below,
                    ..Settings::default()
                };
                let found = run(&set, each_day);
                results.push(json!({
                    "ordinary_messages_each_day": each_day,
                    "rare_bits": bits,
                    "rare_below": rare_below,
                    "reported": found,
                    "returning_in_all": 5 * SEEDS,
                }));
            }
        }
    }
    let run = json!({
        "what": "templates reported as rare, on generated sources",
        "machine": machine,
        "os": says("uname", "-srm"),
        "rust": says("rustc", "--version"),
        "command": "cargo run --release -p hushwatch-engine --example rare -- MACHINE",
        "sources": SEEDS,
        "days": DAYS,
        "days_learned": 14,
        "results": results,
    });
    println!("{run:#}");
}
