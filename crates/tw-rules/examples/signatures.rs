//! What a signature hit costs, on generated events.
//!
//! ```text
//! cargo run --release -p tw-rules --example signatures -- MACHINE > runs/...json
//! ```
//!
//! Reading the line is not included, except where it says so. Each case starts
//! with new rules and is run five times; the middle one is given, the fastest
//! and the slowest beside it.

use serde_json::{Value, json};
use std::hint::black_box;
use std::process::Command;
use std::time::Instant;
use tw_event::Event;
use tw_ingest::{Format, read_line};
use tw_rules::{Config, Rules};

const NOW: i64 = 1_796_083_200_000_000 + 86_400_000_000;
const EVENTS: usize = 50_000;

fn hit(i: usize, sid: usize, src: &str, followed: bool) -> String {
    let second = i / 1000;
    let mut v = json!({"timestamp": format!("2026-12-01T10:{:02}:{:02}.{:06}+0000", second / 60, second % 60, i % 1000 * 1000),
        "event_type": "alert", "src_ip": src, "src_port": 40000, "dest_ip": "10.0.0.9", "dest_port": 80, "proto": "TCP",
        "community_id": format!("1:{i}"), "direction": "to_server",
        "alert": {"action": "allowed", "gid": 1, "signature_id": sid, "rev": 1, "signature": format!("invented signature number {sid}"),
            "category": "Potentially Bad Traffic", "severity": 2},
        "http": {"hostname": "www.example.com", "url": "/an/invented/path?with=arguments", "http_user_agent": "generated"},
        "flow": {"pkts_toserver": 5, "pkts_toclient": 4, "bytes_toserver": 900, "bytes_toclient": 4000, "src_ip": src, "dest_ip": "10.0.0.9"}});
    if followed {
        v["app_proto"] = json!("http");
    }
    v.to_string()
}

fn conn(i: usize) -> String {
    json!({"ts": 1_796_119_200.0 + i as f64 / 1000.0, "uid": format!("C{i}"), "id.orig_h": format!("10.0.{}.{}", i / 200 % 50, i % 200),
        "id.orig_p": 1024 + i % 60_000, "id.resp_h": "203.0.113.9", "id.resp_p": 443, "proto": "tcp", "history": "ShADad"})
    .to_string()
}

fn forged(i: usize) -> String {
    let (a, b, c) = (i / 40_000 % 200, i / 200 % 200, i % 200);
    hit(i, i, &format!("10.{}.{b}.{c}", a + 1), false)
}

fn touch() -> Event {
    let v = json!({"dst_host": "10.0.0.9", "dst_port": 80, "src_host": "10.0.0.5", "src_port": 40000, "logtype": 3000,
        "node_id": "c1", "utc_time": "2026-12-01 10:00:00.000000", "logdata": {}});
    read_line(Format::Opencanary, &v.to_string()).expect("a generated event")
}

fn read(f: Format, lines: &[String]) -> Vec<Event> {
    let one = |l: &String| read_line(f, l).expect("a generated event");
    lines.iter().map(one).collect()
}

/// Nanoseconds for each of the events, and the reports they made.
fn time(before: &[Event], events: &[Event]) -> Value {
    let mut ns = Vec::new();
    let mut reports = 0;
    for _ in 0..5 {
        let mut r = Rules::new(Config::default());
        before.iter().for_each(|e| drop(r.see(e, NOW)));
        let t = Instant::now();
        reports = events.iter().map(|e| black_box(r.see(e, NOW)).len()).sum();
        ns.push(t.elapsed().as_nanos() as f64 / events.len() as f64);
    }
    ns.sort_by(f64::total_cmp);
    json!({"ns_per_event": ns[2].round(), "fastest": ns[0].round(), "slowest": ns[4].round(), "reports_stored": reports})
}

/// Resident memory in KiB, where the system tells.
fn memory() -> Option<i64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmRSS"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

fn says(program: &str, arg: &str) -> String {
    let out = Command::new(program).arg(arg).output();
    out.map_or(String::new(), |o| {
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    })
}

fn main() {
    let machine = std::env::args().nth(1).unwrap_or("unnamed".into());
    let make = |f: &dyn Fn(usize) -> String| (0..EVENTS).map(f).collect::<Vec<_>>();
    let same = make(&|i| hit(i, 7, "10.0.0.5", true));

    // First, while this program has used no memory that could be used again.
    // Every line is read when it is needed and then dropped.
    let mut r = Rules::new(Config::default());
    let empty = memory();
    // Many hosts with 10 signatures each: inside and outside, followed or not.
    for i in 0..400_000 {
        let (n, part) = (i / 40, i % 4);
        let net = if part < 2 { "10.200" } else { "203.0" };
        let src = format!("{net}.{}.{}", n / 200 % 200, n % 200);
        let line = hit(i / 4, i, &src, part % 2 == 0);
        let e = read_line(Format::SuricataEve, &line).expect("a generated event");
        r.see(&e, NOW);
    }
    let full = memory();
    let s = r.stats().signatures;
    let t = Instant::now();
    (0..1000).for_each(|_| drop(black_box(r.stats())));
    let status_ns = t.elapsed().as_nanos() / 1000;
    drop(r);

    let t = Instant::now();
    let same_events = read(Format::SuricataEve, &same);
    let reading = t.elapsed().as_nanos() / EVENTS as u128;
    let other = read(Format::SuricataEve, &make(&|i| hit(i, i, "10.0.0.5", true)));
    let forged = read(Format::SuricataEve, &make(&forged));
    let conns = read(Format::ZeekConn, &make(&conn));
    let run = json!({
        "what": "cost of a signature hit in the rules, on generated events",
        "machine": machine,
        "os": says("uname", "-srm"),
        "rust": says("rustc", "--version"),
        "command": "cargo run --release -p tw-rules --example signatures -- MACHINE",
        "events": EVENTS,
        "reading_a_hit_ns": reading as u64,
        "the_same_signature_again": time(&[], &same_events),
        "always_another_signature_between_two_hosts": time(&[], &other),
        "always_another_signature_and_a_canary_touched": time(&[touch()], &other),
        "always_another_forged_sender": time(&[], &forged),
        "connections_without_hits": time(&[], &conns),
        "connections_after_the_forged_senders": time(&forged, &conns),
        "status_after_a_flood_ns": status_ns as u64,
        "memory_after_a_flood": {
            "hosts": s.hosts, "hits": s.kept, "lost": s.lost,
            "kib_before": empty, "kib_after": full,
        },
    });
    println!("{run:#}");
}
