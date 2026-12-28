//! What the lists of known bad marks cost the engine: the time of an event, and how long an
//! event waits while a list is replaced, both read in place under the lock that events need
//! ("before") and read beside the ones in use, as the engine does it ("after"). Everything
//! is made up.
//!
//! `cargo run --release -p hushwatch-engine --example lists -- MACHINE [ENTRIES]`

use hushwatch_engine::lists::{Book, Line, Settings, Site};
use serde_json::{Value, json};
use std::fmt::Write;
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tw_event::Event;
use tw_ingest::{Format as Log, read_line};
use tw_marks::{Format, List, Store};

/// 2026-12-26 12:00 UTC in microseconds.
const NOW: i64 = 1_798_286_400_000_000;
const EVENTS: u32 = 300_000;
const ROUNDS: usize = 9;
/// Times that the list is replaced.
const CHANGES: u32 = 5;

fn run(c: &str, args: &[&str]) -> String {
    let o = std::process::Command::new(c).args(args).output();
    let o = o.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    o.unwrap_or_default()
}

fn load() -> String {
    let l = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    l.trim().into()
}

/// Addresses, with another first and last one each time.
fn list(n: u32, change: u32) -> String {
    let mut s = String::from("# Firstseen,DstIP,DstPort\n");
    for i in 0..n {
        let ip = Ipv4Addr::from(0xf000_0000 + i + change);
        let _ = writeln!(s, "2026-12-24 12:00:00,{ip},8443");
    }
    s
}

fn event(f: Log, to: Ipv4Addr, more: Value) -> Event {
    let mut v = json!({"ts": NOW as f64 / 1e6, "uid": "C", "id.orig_h": "10.0.0.5",
        "id.orig_p": 50000, "id.resp_h": to.to_string(), "id.resp_p": 443, "proto": "tcp"});
    let all = v.as_object_mut().expect("an object");
    all.extend(more.as_object().expect("an object").clone());
    read_line(f, &v.to_string()).expect("a generated event")
}

fn visits() -> Vec<Event> {
    let one = |i: u32| {
        let to = Ipv4Addr::from(0x0800_0000 + i.wrapping_mul(7919) % 0x00ff_ffff);
        let name = format!("www.cdn{}.service{}.example", i % 5_003, i % 307);
        [
            event(Log::ZeekConn, to, json!({"history": "ShADadFf"})),
            event(
                Log::ZeekSsl,
                to,
                json!({"version": "TLSv12", "server_name": name, "established": true,
                    "cert_chain_fps": ["ab".repeat(32)]}),
            ),
        ]
    };
    (0..EVENTS / 2).flat_map(one).collect()
}

fn settings(dir: &Path, enabled: bool) -> Settings {
    let feeds = vec![List {
        name: "made-up".into(),
        format: Format::SslblAddressCsv,
    }];
    let marks = tw_marks::Settings {
        never_networks: vec![],
        max_bytes: 1 << 30,
        max_all_bytes: 1 << 30,
        max_marks: 2_000_000,
        max_all_marks: 2_000_000,
        ..tw_marks::Settings::default()
    };
    Settings {
        enabled,
        dir: dir.join("lists"),
        feeds,
        marks,
        ..Settings::default()
    }
}

/// Nanoseconds an event takes, both steps of the engine together.
fn cost(b: &Book, events: &[Event], number: &mut u64, hits: bool) -> Value {
    let mut all: Vec<f64> = (0..ROUNDS)
        .map(|_| {
            let t = Instant::now();
            for e in events {
                *number += 1;
                let hits = b.look(e, NOW);
                let l = Line {
                    input: "zeek",
                    number: *number,
                    event: e,
                    hits: &hits,
                };
                b.see(l, NOW, t);
                black_box(hits);
            }
            t.elapsed().as_nanos() as f64 / events.len() as f64
        })
        .collect();
    let hit = b.status(NOW)["events"]["hit"].as_u64().unwrap_or(0) > 0;
    assert_eq!(hit, hits, "{}", b.status(NOW));
    all.sort_by(f64::total_cmp);
    json!({"median": all[ROUNDS / 2].round(), "least": all[0].round(), "most": all[ROUNDS - 1].round()})
}

/// Looks at one event after the other while `change` runs, and says how long each took.
fn waits(events: &[Event], look: impl Fn(&Event) + Sync, change: impl FnOnce()) -> Value {
    let done = AtomicBool::new(false);
    let mut all = std::thread::scope(|s| {
        let t = s.spawn(|| {
            let mut all = vec![];
            for e in events.iter().cycle() {
                if done.load(Ordering::Relaxed) {
                    break;
                }
                let t = Instant::now();
                look(e);
                all.push(t.elapsed().as_secs_f64() * 1e3);
                // About as in a home, only much busier: the lock has to be free now and then.
                std::thread::sleep(Duration::from_micros(200));
            }
            all
        });
        change();
        done.store(true, Ordering::Relaxed);
        t.join().expect("no panic")
    });
    all.sort_by(f64::total_cmp);
    let over = |ms: f64| all.iter().filter(|t| **t > ms).count();
    json!({
        "events": all.len(),
        "ms_median": (all[all.len() / 2] * 1e4).round() / 1e4,
        "ms_longest": (all[all.len() - 1] * 1e3).round() / 1e3,
        "over_1_ms": over(1.0),
        "over_10_ms": over(10.0),
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let machine = args.first().map_or("MACHINE", |m| m);
    let entries: u32 = args
        .get(1)
        .map_or(200_000, |n| n.parse().expect("a number"));
    let load_at_start = load();
    let dir = tempfile::tempdir().expect("a folder");
    let set = settings(dir.path(), true);
    let marks = tw_marks::Settings {
        lists: set.feeds.clone(),
        ..set.marks.clone()
    };
    let store = Store::open(&set.dir, marks).expect("a store");
    let events = visits();
    let open = || {
        let site = Site {
            internal: vec!["10.0.0.0/8".parse().expect("a network")],
            ignore: vec![],
            guests: Default::default(),
        };
        let state = dir.path().join("state");
        Book::open(&state, set.clone(), site, NOW, Instant::now()).expect("a book")
    };
    let mut number = 0;
    let empty = cost(&open(), &events, &mut number, false);
    let mut wall = NOW - 3_600_000_000;
    let mut offer = |change: u32| {
        wall += 1_000_000;
        let o = store.offer("made-up", list(entries, change).as_bytes(), wall, true);
        assert_eq!(
            o.expect("a disk").verdict,
            tw_marks::Verdict::Taken,
            "a new list"
        );
    };
    offer(0);
    let book = open();
    let filled = cost(&book, &events, &mut number, false);

    let quiet = waits(
        &events,
        |e| drop(book.look(e, NOW)),
        || std::thread::sleep(Duration::from_secs(3)),
    );
    // Only the exchange is timed with events, not the making of the list.
    let mut merged = |refresh: &dyn Fn(), look: &(dyn Fn(&Event) + Sync)| {
        let mut all = vec![];
        for change in 1..=CHANGES {
            offer(change);
            let mut took = Duration::ZERO;
            let mut v = waits(&events, look, || {
                let t = Instant::now();
                refresh();
                took = t.elapsed();
            });
            v["ms_the_change_took"] = json!((took.as_secs_f64() * 1e3).round());
            all.push(v);
        }
        all
    };
    let matcher = Mutex::new(store.load(NOW));
    let before = merged(
        &|| {
            assert_eq!(
                store
                    .refresh(&mut matcher.lock().expect("a lock"), NOW)
                    .len(),
                1
            )
        },
        &|e| drop(matcher.lock().expect("a lock").look(e, NOW)),
    );
    let after = merged(&|| book.refresh(NOW, Instant::now()), &|e| {
        drop(book.look(e, NOW));
    });
    let v = json!({
        "what": "lists of known bad marks in the engine: cost of an event, and how long one waits while a list is replaced",
        "machine": machine,
        "os": run("uname", &["-srm"]),
        "rust": run("rustc", &["--version"]),
        "command": format!("cargo run --release -p hushwatch-engine --example lists -- MACHINE {entries}"),
        "load_average_at_start": load_at_start,
        "load_average_at_end": load(),
        "entries": entries,
        "events": events.len(),
        "rounds": ROUNDS,
        "nanoseconds_per_event": {"switched_on_and_no_list": empty, "with_the_list": filled},
        "an_event_waits": {
            "while_nothing_changes": quiet,
            "before_read_in_place_under_the_lock": before,
            "after_read_beside_and_exchanged": after,
        },
    });
    println!("{}", serde_json::to_string_pretty(&v).expect("numbers"));
}
