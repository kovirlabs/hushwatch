//! What looking for silences costs: time each minute and once a day, and memory,
//! for a home and with every place taken. Prints a run file. Linux only, as it
//! reads /proc.

use serde_json::{Value, json};
use std::process::Command;
use std::time::{Duration, Instant};
use tw_event::{Event, Source};
use tw_ingest::{Format, read_line};
use tw_signal::{Absence, Book, Settings, Site, Slow, Watcher, Witness};

const SECOND: i64 = 1_000_000;
const MINUTE: i64 = 60 * SECOND;
const DAY: i64 = 1440 * MINUTE;
/// 2026-06-01T00:00:00Z
const START: i64 = 1_780_272_000 * SECOND;

fn conn(src: u32, dst: u32) -> Event {
    let ip = |n: u32| std::net::Ipv4Addr::from(0x0a00_0001 + n).to_string();
    let v = json!({"ts": 1.0, "uid": "C", "id.orig_h": ip(src), "id.orig_p": 5000,
        "id.resp_h": ip(dst), "id.resp_p": 443, "proto": "tcp", "duration": 0.1,
        "history": "ShADad", "orig_ip_bytes": 123_456, "resp_ip_bytes": 7_654_321});
    read_line(Format::ZeekConn, &v.to_string()).unwrap()
}

fn dns(src: u32) -> Event {
    let ip = std::net::Ipv4Addr::from(0x0a00_0001 + src).to_string();
    let v = json!({"ts": 1.0, "uid": "C", "id.orig_h": ip, "id.orig_p": 5,
        "id.resp_h": "10.9.9.9", "id.resp_p": 53, "proto": "udp", "query": "a.example", "rcode": 0});
    read_line(Format::ZeekDns, &v.to_string()).unwrap()
}

fn alert(n: u32) -> Event {
    let ip = std::net::Ipv4Addr::from(0x0a00_0001 + n).to_string();
    let v = json!({"timestamp": "2026-06-01T00:00:00.000+0000",
        "agent": {"name": format!("pc{n}"), "ip": ip}, "rule": {"id": "1", "groups": []}, "data": {}});
    read_line(Format::WazuhAlerts, &v.to_string()).unwrap()
}

/// From /proc/self/status, in KiB.
fn memory(what: &str) -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let l = s.lines().find(|l| l.starts_with(what));
    let n = l.and_then(|l| l.split_whitespace().nth(1));
    n.and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// `hosts` devices that ask `asks` others each, half of them only once a night, and
/// `agents` agents, every ten minutes for as long as the series are kept.
fn run(what: &str, hosts: u32, asks: u32, agents: u32) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let w = |name: &str, tool| Witness {
        name: name.into(),
        tools: vec![tool],
        silent_secs: 900,
    };
    let site = Site {
        internal: vec!["10.0.0.0/8".parse().unwrap()],
        witnesses: vec![w("zeek", Source::Zeek), w("wazuh", Source::Wazuh)],
        ..Site::default()
    };
    let set = Settings {
        enabled: true,
        ..Settings::default()
    };
    let now = Instant::now();
    let book = Book::open(dir.path(), set.clone(), site, now).unwrap();
    let mut all: Vec<(&str, &str, Event)> = vec![];
    let mut nightly = vec![];
    for h in 0..hosts {
        // Within one's own network, so that each pair may be a job.
        let ask = |a: u32| conn(h, (h + a) % hosts);
        all.extend((1..=asks / 2).map(|a| ("conn", "zeek", ask(a))));
        nightly.extend((asks / 2 + 1..=asks).map(|a| ("conn", "zeek", ask(a))));
        all.push(("dns", "zeek", dns(h)));
    }
    all.extend((0..agents).map(|n| ("alerts", "wazuh", alert(n))));
    let mut line = 0;
    let days = i64::from(set.days);
    let end = START + days * DAY;
    for i in 0..days * 288 {
        let t = START + i * 5 * MINUTE;
        line += 1;
        book.said(("stats", line), "zeek", (t, Some(1000)), t, now);
        if i % 2 == 0 {
            let jobs = if i % 288 == 24 {
                &mut nightly[..]
            } else {
                &mut []
            };
            for (input, source, e) in all.iter_mut().chain(jobs) {
                line += 1;
                (e.ts_micros, e.end_micros) = (Some(t), Some(t));
                book.see((input, line), source, e, t, now);
            }
        }
        if i % 288 == 0 {
            book.work(now, true);
        }
    }
    let before = memory("VmRSS");
    let watcher = Watcher::open(dir.path(), Absence::default(), Slow::default(), &book).unwrap();
    let at = |m: u64| now + Duration::from_secs(60 * m);
    let look = |wall: i64, m: u64| {
        let t = Instant::now();
        watcher.look(&book, None, wall, at(m));
        t.elapsed().as_secs_f64() * 1e3
    };
    // Twice what the first look of a day does: at the start, and at midnight.
    let first = look(end - DAY, 0);
    let midnight = look(end - 5 * MINUTE, 2);
    let mut each: Vec<f64> = (2..22).map(|m| look(end - 5 * MINUTE, 2 * m)).collect();
    each.sort_by(f64::total_cmp);
    let h = watcher.reports();
    let status = watcher.status();
    json!({
        "what": what,
        "devices": hosts,
        "others_each_asks": asks,
        "agents": agents,
        "events": line,
        "ms_first_look": first,
        "ms_first_look_of_a_day": midnight,
        "ms_each_minute_median": each[each.len() / 2],
        "ms_each_minute_most": each[each.len() - 1],
        "resident_kib_with_series": before,
        "resident_kib_after": memory("VmRSS"),
        "resident_kib_most": memory("VmHWM"),
        "file_bytes": std::fs::metadata(dir.path().join("absence.json")).map_or(0, |m| m.len()),
        "reports": h.reports.len(),
        "watched": status["watched"],
        "jobs": status["jobs"],
    })
}

fn says(program: &str, arg: &str) -> String {
    let out = Command::new(program).arg(arg).output();
    out.map_or(String::new(), |o| {
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    })
}

fn main() {
    let machine = std::env::args().nth(1).unwrap_or("unnamed".into());
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let results = [
        run("a home: 30 devices, 5 agents", 30, 10, 5),
        run("every place taken", 500, 8, 100),
    ];
    let run = json!({
        "what": "cost of looking for silences, over 90 days of generated events",
        "machine": machine,
        "os": says("uname", "-srm"),
        "rust": says("rustc", "--version"),
        "command": "cargo run --release -p tw-signal --example absence -- MACHINE",
        "load_average_at_start": load.trim(),
        "results": results,
    });
    println!("{run:#}");
}
