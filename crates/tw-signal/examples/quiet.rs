//! What the rules about quiet devices cost on top of the others: time of an event, of a
//! look each minute and of the first one of a day, memory and files, for a home and with
//! every place taken. Prints a run file. Linux only, as it reads /proc. Each case is a
//! process of its own, so that the memory of one is not that of another.
//!
//! `cargo run --release -p tw-signal --example quiet -- MACHINE`

use serde_json::{Value, json};
use std::process::Command;
use std::time::{Duration, Instant};
use tw_event::{Event, Source};
use tw_ingest::{Format, read_line};
use tw_signal::{Absence, Book, QuietDevices, Settings, Site, Slow, Watcher, Witness};

const MINUTE: i64 = 60_000_000;
const DAY: i64 = 1440 * MINUTE;
/// 2026-06-01T00:00:00Z
const START: i64 = 1_780_272_000_000_000;
const DAYS: i64 = 32;

fn ip(base: u32, n: u32) -> String {
    std::net::Ipv4Addr::from(base + n).to_string()
}

fn event(f: Format, src: u32, to: (String, u16), more: Value) -> Event {
    let mut v = json!({"ts": 1.0, "uid": "C", "id.orig_h": ip(0x0a00_0001, src),
        "id.orig_p": 5000, "id.resp_h": to.0, "id.resp_p": to.1});
    for (k, x) in more.as_object().unwrap() {
        v[k] = x.clone();
    }
    read_line(f, &v.to_string()).unwrap()
}

/// From /proc/self/status, in KiB.
fn memory(what: &str) -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let l = s.lines().find(|l| l.starts_with(what));
    let n = l.and_then(|l| l.split_whitespace().nth(1));
    n.and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// Each of `hosts` devices reaches `each` addresses a day and looks up all but one, and
/// `more` addresses are looked up that nobody reaches.
fn run(on: bool, hosts: u32, each: u32, more: u32) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let site = Site {
        internal: vec!["10.0.0.0/8".parse().unwrap()],
        witnesses: vec![Witness {
            name: "zeek".into(),
            tools: vec![Source::Zeek],
            silent_secs: 900,
        }],
        ..Site::default()
    };
    let set = Settings {
        enabled: true,
        quiet: QuietDevices {
            enabled: on,
            ..QuietDevices::default()
        },
        ..Settings::default()
    };
    let now = Instant::now();
    let book = Book::open(dir.path(), set, site, now).unwrap();
    let (mut line, mut spent) = (0u64, Duration::ZERO);
    for d in 0..DAYS {
        let mut all: Vec<(i64, &str, Event)> = vec![];
        for i in 0..288 {
            let t = START + d * DAY + i * 5 * MINUTE;
            line += 1;
            book.said(("stats", line), "zeek", (t, Some(1000)), t, now);
        }
        let whole = json!({"proto": "tcp", "history": "ShADad", "orig_ip_bytes": 900, "resp_ip_bytes": 900});
        for h in 0..hosts {
            for a in 0..each {
                let t = START + d * DAY + i64::from(a % 144) * 10 * MINUTE;
                let to = ip(0xc612_0000, h * 7 + a);
                all.push((
                    t,
                    "conn",
                    event(Format::ZeekConn, h, (to.clone(), 443), whole.clone()),
                ));
                if a > 0 {
                    let v =
                        json!({"proto": "udp", "query": "a.example", "rcode": 0, "answers": [to]});
                    all.push((
                        t,
                        "dns",
                        event(Format::ZeekDns, h, ("10.9.9.9".into(), 53), v),
                    ));
                }
            }
            for i in 0..48 {
                let t = START + d * DAY + i * 30 * MINUTE;
                let v = json!({"proto": "udp", "history": "D"});
                all.push((
                    t,
                    "conn",
                    event(Format::ZeekConn, h, ("224.0.0.251".into(), 5353), v),
                ));
                let v = json!({"proto": "udp", "history": "Dd"});
                all.push((
                    t,
                    "conn",
                    event(Format::ZeekConn, h, ("198.51.100.123".into(), 123), v),
                ));
            }
        }
        for a in 0..more {
            let t = START + d * DAY + i64::from(a % 288) * 5 * MINUTE;
            let v = json!({"proto": "udp", "query": "a.example", "rcode": 0, "answers": [ip(0xc613_0000, a)]});
            all.push((
                t,
                "dns",
                event(Format::ZeekDns, 0, ("10.9.9.9".into(), 53), v),
            ));
        }
        all.sort_by_key(|x| x.0);
        for (t, input, mut e) in all {
            line += 1;
            (e.ts_micros, e.end_micros) = (Some(t), Some(t));
            let begin = Instant::now();
            book.see((input, line), "zeek", &e, t, now);
            spent += begin.elapsed();
        }
        book.work(now, true);
    }
    let before = memory("VmRSS");
    let watcher = Watcher::open(dir.path(), Absence::default(), Slow::default(), &book).unwrap();
    let end = START + DAYS * DAY;
    let look = |wall: i64, m: u64| {
        let t = Instant::now();
        watcher.look(&book, None, wall, now + Duration::from_secs(60 * m));
        t.elapsed().as_secs_f64() * 1e3
    };
    look(end - DAY, 0);
    let midnight = look(end - 5 * MINUTE, 2);
    let mut each_ms: Vec<f64> = (2..22).map(|m| look(end - 5 * MINUTE, 2 * m)).collect();
    each_ms.sort_by(f64::total_cmp);
    let files = std::fs::read_dir(dir.path().join("series")).unwrap();
    let bytes: u64 = files.map(|f| f.unwrap().metadata().unwrap().len()).sum();
    json!({
        "switched_on": on, "devices": hosts, "addresses_each_reaches_a_day": each,
        "other_addresses_looked_up_a_day": more, "days": DAYS, "events": line,
        "us_an_event_mean": spent.as_secs_f64() * 1e6 / line as f64,
        "ms_first_look_of_a_day": midnight,
        "ms_each_minute_median": each_ms[each_ms.len() / 2],
        "ms_each_minute_most": each_ms[each_ms.len() - 1],
        "resident_kib_with_series": before, "resident_kib_after": memory("VmRSS"),
        "resident_kib_most": memory("VmHWM"), "bytes_of_all_days": bytes,
        "noted": book.status()["noted_for_quiet_devices"], "rules": watcher.status()["without_lookup"],
    })
}

fn says(cmd: &str, args: &[&str]) -> String {
    let o = Command::new(cmd).args(args).output();
    let o = o.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    o.unwrap_or_default()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if let [_, one, on, n @ ..] = &a[..]
        && one == "case"
    {
        let n: Vec<u32> = n.iter().map(|n| n.parse().unwrap()).collect();
        println!("{}", run(on == "on", n[0], n[1], n[2]));
        return;
    }
    let me = std::env::current_exe().unwrap();
    let mut all = vec![];
    for n in [["30", "20", "3000"], ["500", "16", "25000"]] {
        for on in ["off", "on"] {
            let o = Command::new(&me)
                .args(["case", on])
                .args(n)
                .output()
                .unwrap();
            all.push(serde_json::from_slice::<Value>(&o.stdout).unwrap());
        }
    }
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let v = json!({
        "what": "quiet devices: cost, on generated events",
        "machine": a.get(1), "os": says("uname", &["-srm"]), "rustc": says("rustc", &["--version"]),
        "command": "cargo run --release -p tw-signal --example quiet -- MACHINE",
        "load": load.trim(), "cases": all,
    });
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
}
