//! For how long the page "What needs attention" holds the lock of reflex, for which events
//! wait: with every place for a host taken and all of them at Watch, each with several
//! signs. Beside it the time to make the report, which holds no lock. All is made up.
//!
//! `cargo run --release -p hushwatch-engine --example attention -- MACHINE`

use hushwatch_engine::attention::{Whose, view};
use hushwatch_engine::reflex::{Book, Line, Settings, Site};
use serde_json::{Map, Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;
use tw_ingest::{Format, read_line};
use tw_rules::{Config, Rules};

/// 2026-12-27 12:00 UTC in microseconds.
const NOW: i64 = 1_798_372_800_000_000;
const ROUNDS: usize = 2000;

fn run(c: &str, args: &[&str]) -> String {
    let o = std::process::Command::new(c).args(args).output();
    let o = o.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    o.unwrap_or_default()
}

/// Half of the calls took less than the first number, and one more than the last.
fn times(mut f: impl FnMut()) -> Value {
    let one = |_| {
        let t = Instant::now();
        f();
        t.elapsed().as_secs_f64() * 1e6
    };
    let mut all: Vec<f64> = (0..ROUNDS).map(one).collect();
    all.sort_by(f64::total_cmp);
    json!({"middle": all[ROUNDS / 2].round(), "one_in_a_hundred": all[ROUNDS * 99 / 100].round(),
        "longest": all[ROUNDS - 1].round()})
}

fn main() {
    let machine = std::env::args().nth(1).unwrap_or_else(|| "unknown".into());
    let dir = tempfile::tempdir().expect("a folder");
    let rules = Rules::new(Config::parse("internal = ['10.0.0.0/8']").expect("settings"));
    let set = Settings::default();
    let (inside, outside, page) = (set.inside, set.outside, set.page_hosts);
    let site = Site {
        internal: vec!["10.0.0.0/8".parse().expect("a network")],
        ..Site::default()
    };
    let now = Instant::now();
    let book = Book::open(dir.path(), set, site, NOW, now).expect("a book");
    let address = |base: u32, n: usize| {
        IpAddr::from(Ipv4Addr::from(
            base + u32::try_from(n).expect("a small number"),
        ))
    };
    let homes = (1..=inside).map(|n| address(0x0a00_0000, n));
    // Each in another /24, because one network outside has only a share of the places.
    let others = (1..=outside).map(|n| address(0x2c00_0000, n * 256 + 9));
    let mut number = 0;
    for who in homes.chain(others) {
        for (kind, code) in [("touch", None), ("interaction", Some(3000))] {
            let mut v = json!({"v": 1, "id": "0123456789abcdef", "tree": "nas", "src": who,
                "kind": kind, "dport": 80, "ts": NOW as f64 / 1e6, "allowlisted": false,
                "charge": 6.0, "confirmed": 6.0});
            if let Some(c) = code {
                v["code"] = json!(c);
            }
            let event = read_line(Format::Decoys, &v.to_string()).expect("a generated event");
            number += 1;
            let line = Line {
                input: "x",
                number,
                event: &event,
                found: &[],
                hits: &[],
            };
            book.see(line, &rules, NOW, now);
        }
    }
    let a = book.attention(NOW);
    let raised = a.hosts.len() + a.left_out[0] + a.left_out[1];
    let lock = times(|| drop(std::hint::black_box(book.attention(NOW))));
    let report = || view(&a, |_| Whose::Unknown, Map::new(), NOW);
    let text = times(|| drop(std::hint::black_box(report().to_string())));
    let v = json!({
        "what": "how long the page about attention holds the lock that events need, with all places taken",
        "machine": machine,
        "os": run("uname", &["-srm"]),
        "rust": run("rustc", &["--version"]),
        "command": "cargo run --release -p hushwatch-engine --example attention -- MACHINE",
        "load_average": std::fs::read_to_string("/proc/loadavg").unwrap_or_default().trim(),
        "places": {"inside": inside, "outside": outside},
        "hosts_above_quiet": raised,
        "hosts_handed_over": a.hosts.len(),
        "page_hosts": page,
        "calls": ROUNDS,
        "microseconds_with_the_lock": lock,
        "microseconds_to_make_the_report_without_it": text,
        "bytes_of_the_hosts_and_texts": report().to_string().len(),
        "every_seconds": 5,
    });
    println!("{}", serde_json::to_string_pretty(&v).expect("numbers"));
}
